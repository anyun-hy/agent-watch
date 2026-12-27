use agent_watch_core::{
    channel::{
        BackendCoverageScope, NetworkBackendKind, PolicyVersion,
    },
    cli::Request,
    error::{CoreError, Result},
    policy::PolicyCatalog,
    vpn::VpnExpectation,
};
#[cfg(test)]
use agent_watch_core::channel::ChannelMonitorSnapshot;
use agent_watch_runtime::{
    alert_gate::AlertGate,
    channel_enforcer::{
        register_production_enforcer, unregister_production_enforcer, BypassBlockedNotice,
        ChannelEnforcer, LocalTunnelEnforcer,
    },
    channel_supervisor::{AsyncAuditRequest, ChannelSupervisor, SupervisionEvent},
    channel_diagnostics::ChannelDiagnostics,
    config_store::ConfigStore,
    controlled::Controller,
    daemon::{DaemonLease, PROCESS_INTERVAL},
    desktop_native::{DesktopRuntime, NativeDesktop},
    events::{Alert, EventFields, EventStore, Severity},
    macos::Authority,
    native::{self, Observer},
    native_notifications::{AlertDispatcher, NativeNotifier},
    sampler::{pinned_node, Sampler},
    sandbox_launch::{
        build_helper_verifier_from_manifest, default_registration_socket_path,
        lookup_packaged_network_backend, SandboxLaunchRegistry,
    },
    snapshot_publication::SnapshotPublisher,
    storage::{Paths, StateStore},
    vpn_observer::{
        resolve_vpn_controller_credentials, HttpControllerVpnReader, VpnObserver, VpnSourceReader,
    },
};
use agent_watch_system::network_events::{NetworkEventKind, NetworkEventWatcher};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    os::{fd::AsFd, unix::net::UnixStream},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, Sender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

/// A single ownership-transfer slot: newer producer rounds replace pending
/// ones. Consumed rounds are never retained here or timestamped again.
#[derive(Default)]
struct ActiveGuardState {
    active_families: std::sync::Mutex<std::collections::BTreeSet<String>>,
    needs_immediate_probe: AtomicBool,
}

impl ActiveGuardState {
    fn update_families(&self, families: Vec<String>) -> bool {
        let next: std::collections::BTreeSet<String> = families.into_iter().collect();
        let mut guard = self.active_families.lock().unwrap_or_else(|e| e.into_inner());
        let added = next.iter().any(|family| !guard.contains(family));
        *guard = next;
        if added {
            self.needs_immediate_probe.store(true, Ordering::Release);
        }
        added
    }

    fn request_immediate_probe(&self) {
        self.needs_immediate_probe.store(true, Ordering::Release);
    }

    fn take_immediate_probe(&self) -> bool {
        self.needs_immediate_probe.swap(false, Ordering::AcqRel)
    }

    fn active_families(&self) -> std::collections::BTreeSet<String> {
        self.active_families.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[derive(Default)]
struct GuardRoundHandoff {
    state: std::sync::Mutex<GuardRoundState>,
    ready: std::sync::Condvar,
}
#[derive(Default)]
struct GuardRoundState {
    pending: Option<(f64, Result<agent_watch_runtime::sampler::ProcessRound>)>,
    closed: bool,
}
impl GuardRoundHandoff {
    fn publish(&self, round: Result<agent_watch_runtime::sampler::ProcessRound>) {
        let observed_at = round.as_ref().map_or_else(|_| native::now(), |round| round.observed_at);
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !state.closed {
            state.pending = Some((observed_at, round));
            self.ready.notify_one();
        }
    }
    fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        state.pending = None;
        self.ready.notify_all();
    }
    fn take(&self) -> Option<(f64, Result<agent_watch_runtime::sampler::ProcessRound>)> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        self.ready.wait_while(state, |s| s.pending.is_none() && !s.closed)
            .unwrap_or_else(|error| error.into_inner()).pending.take()
    }
    fn unchanged(
        &self,
        current: &agent_watch_runtime::sampler::ProcessRound,
        backend: &std::path::Path,
        owner_pid: Option<u32>,
    ) -> bool {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        match state.pending.as_ref() {
            Some((_, Ok(newer))) => agent_watch_runtime::macos::guard_round_matches_for_owner(
                current, newer, backend, owner_pid,
            ),
            Some((_, Err(_))) => false,
            None => agent_watch_runtime::macos::guard_round_matches_for_owner(
                current, current, backend, owner_pid,
            ),
        }
    }
}

#[cfg(test)]
#[path = "../../watch-runtime/tests/support/hardened_helper.rs"]
mod hardened_helper;

#[cfg(all(test, target_os = "macos"))]
#[path = "../tests/support/queued_channel_fixture.rs"]
mod queued_channel_contracts;

pub struct ProductionChannelStack {
    stop: Arc<AtomicBool>,
    pub packaged_backend: Option<NetworkBackendKind>,
    pub enforcer: Arc<LocalTunnelEnforcer>,
    pub sandbox_registry: Option<Arc<SandboxLaunchRegistry>>,
    pub supervisor: ChannelSupervisor,
    #[allow(dead_code)]
    pub event_tx: Sender<SupervisionEvent>,
    pub event_rx: Receiver<SupervisionEvent>,
    pub vpn_wake_handle: Option<UnixStream>,
    last_vpn_refresh_signal: Option<Instant>,
    pub lease_watchdog: thread::JoinHandle<()>,
    pub async_audit_worker: agent_watch_runtime::channel_supervisor::AuditWorker,
    process_disposition_worker: Option<thread::JoinHandle<()>>,
    pub sandbox_registration_worker: Option<agent_watch_system::ListenerWorker>,
    pub vpn_observer_worker: Option<thread::JoinHandle<()>>,
    mihomo_stream_worker: Option<thread::JoinHandle<()>>,
    egress_watch_handle: Option<Arc<agent_watch_runtime::egress_watch::EgressWatchHandle>>,
    egress_watch_worker: Option<thread::JoinHandle<()>>,
    pre_dial_gate: Option<Arc<agent_watch_runtime::egress_watch::PreDialEgressGate>>,
    pub last_policy_version: Option<PolicyVersion>,
    activate_local_interception: bool,
    local_proxy_worker: Option<agent_watch_system::ListenerWorker>,
    target_refresh_worker: Option<thread::JoinHandle<()>>,
    target_refresh_cancel: Option<UnixStream>,
    sampling_wake: Option<UnixStream>,
    backend_refresh_requested: bool,
    active_guard: Arc<ActiveGuardState>,
    auto_adopt_handoff_seen: BTreeSet<(u32, u64, u32)>,
    #[cfg(all(test, target_os = "macos"))]
    private_loopback_backend: bool,
}

fn refresh_and_stage_production_targets(
    storage: &StateStore,
    resources_dir: Option<&std::path::Path>,
    registry: &SandboxLaunchRegistry,
    event_tx: &Sender<SupervisionEvent>,
) -> Result<()> {
    use agent_watch_runtime::target_discovery::DiscoveryHandle;
    let discovery = DiscoveryHandle::for_home(&storage.paths.home);
    let runner = super::runtime::runner()?;
    let snapshot = discovery.observation_snapshot(runner.as_ref(), native::now());
    stage_discovery_snapshot(storage, resources_dir, registry, event_tx, &discovery, &snapshot)
}

fn stage_discovery_snapshot(
    storage: &StateStore, resources_dir: Option<&std::path::Path>, registry: &SandboxLaunchRegistry,
    event_tx: &Sender<SupervisionEvent>, discovery: &agent_watch_runtime::target_discovery::DiscoveryHandle,
    snapshot: &agent_watch_runtime::target_discovery::DiscoverySnapshot,
) -> Result<()> {
    use agent_watch_runtime::managed_entry::stage_deliverable_entries;
    let manifest = discovery.approved_manifest(snapshot)?;
    for family in registry.replace_discovery_approvals(manifest.targets, manifest.children, manifest.cli_sources, manifest.script_combos) {
        // Only Supervisor emits network commands. Identity loss precedes disk staging.
        let _ = event_tx.send(SupervisionEvent::ProcessInventoryUnavailable { family, observed_at: native::now() });
    }
    let entries_root = storage.paths.watch().join("entries");
    let discovered_specs = manifest.desktop_specs;
    let watch_engine_bin = resources_dir
        .map(|d| d.join("watch-engine"))
        .filter(|p| p.is_file())
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("/usr/bin/true"));
    let launcher_bin = resources_dir
        .map(|d| d.join("watch-sandbox-launcher"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| watch_engine_bin.with_file_name("watch-sandbox-launcher"));
    let controlled_entry_macho = resources_dir
        .map(|d| d.join("ControlledEntry"))
        .filter(|p| p.is_file());
    let (approval_boot, script_approvals) = registry.script_launch_approval_view();
    agent_watch_runtime::target_discovery::publish_runtime_snapshot(storage, snapshot,
        &manifest.selection_issues, manifest.needs_verification_retry, &approval_boot, &script_approvals)?;
    stage_deliverable_entries(
        &entries_root,
        &discovered_specs,
        &watch_engine_bin,
        &launcher_bin,
        controlled_entry_macho.as_deref(),
    )?;
    if manifest.needs_verification_retry {
        // Valid scopes and revocations above are already applied. Do not let
        // the refresh worker cache this revision as fully staged: a temporary
        // read failure can recover without any further metadata change.
        return Err(CoreError::new("target_approval_pending", "部分安装文件待重新验证，其他目标已分别更新"));
    }
    Ok(())
}

/// Shared discovery revision plus exact runtime components; no private second
/// scanner and no content hashing on an unchanged refresh round.
fn target_metadata_signature(storage: &StateStore, resources_dir: Option<&std::path::Path>) -> Vec<(PathBuf, Vec<i128>, Option<PathBuf>)> {
    use std::os::unix::fs::MetadataExt;
    let discovery=agent_watch_runtime::target_discovery::DiscoveryHandle::for_home(&storage.paths.home);
    let revision=super::runtime::runner().map(|runner|discovery.observation_snapshot(runner.as_ref(),native::now()).revision.clone()).unwrap_or_default();
    let mut out=vec![(storage.paths.watch().join("state/target-discovery-revision"),revision.bytes().map(i128::from).collect(),None)];
    if let Some(resources)=resources_dir {
        for name in ["watch-engine","watch-sandbox-launcher","ControlledEntry"] {
            let path=resources.join(name);
            let values=std::fs::metadata(&path).map(|m|vec![m.dev() as i128,m.ino() as i128,m.len() as i128,m.mtime() as i128,
                m.mtime_nsec() as i128,m.ctime() as i128,m.ctime_nsec() as i128,m.mode() as i128]).unwrap_or_else(|_|vec![-1]);
            out.push((path.clone(),values,std::fs::canonicalize(path).ok()));
        }
    }
    out
}

fn notify_sampling_wake(wake: &Option<UnixStream>) {
    if let Some(stream) = wake {
        use std::io::Write;
        let _ = (&*stream).write(&[1]);
    }
}

fn spawn_target_refresh_worker(
    storage: StateStore,
    resources_dir: Option<PathBuf>,
    registry: Arc<SandboxLaunchRegistry>,
    stop: Arc<AtomicBool>,
    event_tx: Sender<SupervisionEvent>,
    sampling_wake: Option<UnixStream>,
) -> Result<(thread::JoinHandle<()>, UnixStream)> {
    let error = |_| CoreError::new("target_refresh_worker_failed", "受控目标通知通道无法启动");
    let (cancel, cancellation) = UnixStream::pair().map_err(error)?;
    let discovery = agent_watch_runtime::target_discovery::DiscoveryHandle::for_home(&storage.paths.home);
    let mut publications = discovery.subscribe_publications().map_err(error)?;
    let mut registrations = registry.subscribe_changes().map_err(error)?;
    let worker = thread::Builder::new().name("channel-target-refresh".into()).spawn(move || {
        let mut watcher = NetworkEventWatcher::new(&[]);
        let mut previous = None;
        while !stop.load(Ordering::Acquire) {
            // Publish already-known identity/metadata loss before any slow content read.
            registry.reconcile_process_trees(native::now());
            for family in registry.take_invalidated_families() {
                let _ = event_tx.send(SupervisionEvent::ProcessInventoryUnavailable { family, observed_at: native::now() });
            }
            let current = target_metadata_signature(&storage, resources_dir.as_deref());
            let mut retry = false;
            if previous.as_ref() != Some(&current) {
                if refresh_and_stage_production_targets(&storage, resources_dir.as_deref(), &registry, &event_tx).is_ok() {
                    let mut paths = discovery.installed_target_paths();
                    paths.extend(current.iter().skip(1).map(|(path, _, _)| path.clone()));
                    watcher.set_watched_files(paths);
                    previous = Some(current);
                } else { retry = true; }
            }
            for family in registry.refresh_executable_verifications() {
                let _ = event_tx.send(SupervisionEvent::ProcessInventoryUnavailable {
                    family, observed_at: native::now(),
                });
            }
            // A partially staged image needs an explicit retry. Live process
            // identities have the same evidence budget as protection verdicts.
            let interval = if retry {
                Some(PROCESS_INTERVAL)
            } else if registry.has_live_instances() {
                Some(Duration::from_secs_f64(agent_watch_core::channel::MAX_ENFORCEMENT_RECEIPT_AGE / 2.0))
            } else { None };
            let (_, ready) = watcher.wait_with_readers(interval,
                &[cancellation.as_fd(), publications.as_fd(), registrations.as_fd()]);
            if ready == Some(0) { break; }
            let mut buffer = [0; 256];
            use std::io::Read;
            if ready == Some(1) { let _ = publications.read(&mut buffer); }
            if ready == Some(2) {
                let _ = registrations.read(&mut buffer);
                notify_sampling_wake(&sampling_wake);
            }
        }
    }).map_err(|_| CoreError::new("target_refresh_worker_failed", "受控目标刷新线程启动失败"))?;
    Ok((worker, cancel))
}

fn locate_runtime_resources_dir(storage: &StateStore) -> Option<PathBuf> {
    for candidate in [
        storage.paths.watch().join("runtime"),
        storage.paths.base().join("bin"),
    ] {
        if candidate.join("BuildInfo.plist").is_file()
            || candidate.join("components.json").is_file()
            || candidate.join("watch-sandbox-launcher").is_file()
        {
            return Some(candidate);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.join("BuildInfo.plist").is_file()
                || parent.join("components.json").is_file()
                || parent.join("watch-sandbox-launcher").is_file()
            {
                return Some(parent.to_path_buf());
            }
        }
    }
    None
}

#[cfg(test)]
mod m5_tests {
    use super::*;
    use agent_watch_core::processes::{Identity,LaunchTarget};
    use agent_watch_runtime::{commands::{ReadCommand,ReadRunner,ObserverAction,Output,SystemRunner},
        managed_entry::{prepare_desktop_managed_launch,DesktopEntryPreparation},target_discovery::*};
    use std::{fs,os::unix::fs::PermissionsExt,time::Duration};
    struct Registry(PathBuf);
    impl ApplicationRegistry for Registry {
        fn locations(&self,id:&str)->Result<agent_watch_system::application_locations::ApplicationLocations> {
            Ok(agent_watch_system::application_locations::ApplicationLocations { paths:if id==DESKTOP_IDS[0].0{vec![self.0.clone()]}else{vec![]},complete:true })
        }
    }
    struct Reader { metadata:SystemRunner, identity:Identity,bundle:PathBuf }
    impl ReadRunner for Reader {
        fn run(&self,command:ReadCommand,input:&[u8],timeout:Duration,limit:usize)->Result<Output> {
            let now=native::now();let mut value=json!({"schema":1,"status":"ok","uid":self.identity.uid,"started_at":now,"finished_at":now});
            match command {
                ReadCommand::Plist(path)=>return self.metadata.run(ReadCommand::Plist(path),input,timeout,limit),
                ReadCommand::PlistXml(path)=>return self.metadata.run(ReadCommand::PlistXml(path),input,timeout,limit),
                ReadCommand::Observer(ObserverAction::Inventory)=>{
                    let mut row=json!(self.identity);row["bundle_path"]=json!(self.bundle);row["bundle_id"]=Value::Null;
                    value["state"]=json!("ok");value["truncated"]=json!(false);value["requested_count"]=json!(1);
                    value["processes"]=json!([row]);value["unavailable"]=json!([]);value["exited"]=json!([]);
                }
                ReadCommand::Observer(ObserverAction::Arguments)=>{
                    let request:Value=serde_json::from_slice(input).unwrap();value["round_id"]=request["round_id"].clone();
                    value["argument_prefixes"]=json!([{"pid":self.identity.pid,"state":"ok","identity":self.identity,
                        "arguments":[self.identity.executable],"cwd":"/fixture","truncated":false}]);
                }
                _=>panic!("M5 staging fixture must not run AI, user shell, VPN or process control"),
            }
            Ok(Output {status:0,stdout:serde_json::to_vec(&value).unwrap(),stderr:vec![]})
        }
    }

    #[test]
    fn idle_discovery_worker_observes_cli_installation_and_replacement() {
        use std::{io::Read, os::unix::fs::symlink};
        let root = PathBuf::from("/private/tmp").join(format!("cw-discovery-event-{}", uuid::Uuid::new_v4()));
        let bin = root.join(".local/bin");
        let versions = root.join(".local/share/claude/versions");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&versions).unwrap();
        let image = versions.join("current");
        symlink(&image, bin.join("claude")).unwrap();
        let mut inputs = DiscoveryInputs::for_home(&root);
        inputs.caller_path = vec![bin.clone()];
        inputs.overrides.clear();
        let discovery = DiscoveryHandle::with_registry(inputs, Arc::new(Registry(root.join("absent"))));
        let runner = Arc::new(SystemRunner::new(native::built_observer_path().unwrap()).unwrap());
        let mut changes = discovery.subscribe_publications().unwrap();
        let mut events = NetworkEventWatcher::new(&[]);
        let mut next = || {
            let (_, ready) = events.wait_with_readers(Duration::from_millis(1500), &[changes.as_fd()]);
            assert_eq!(ready, Some(0), "the directory event must beat both the retry and registry deadlines");
            assert!(changes.read(&mut [0; 64]).unwrap() > 0);
            discovery.observation_snapshot(runner.as_ref(), native::now())
        };
        let worker = DiscoveryWorker::start(discovery.clone(), runner.clone(), Arc::new(AtomicBool::new(false))).unwrap();
        let initial = next();
        assert!(initial.complete && initial.targets.is_empty(), "{initial:?}");
        let mut revision = initial.revision.clone();
        for version in [1, 2] {
            let staged_image = root.join("private-image");
            fs::write(&staged_image, [0xcf, 0xfa, 0xed, 0xfe, version]).unwrap();
            fs::set_permissions(&staged_image, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(staged_image, &image).unwrap();
            let snapshot = next();
            assert_ne!(revision, snapshot.revision);
            assert!(snapshot.complete && snapshot.targets.iter().any(|item| item.valid() && item.executable.as_ref() == Some(&image)), "{snapshot:?}");
            revision = snapshot.revision.clone();
        }
        drop(worker);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_discovery_stages_custom_claude_and_binds_the_controlled_request() {
        let root=PathBuf::from("/private/tmp").join(format!("cw-m5-stage-{}",uuid::Uuid::new_v4()));
        let home=root.join("home");fs::create_dir_all(&home).unwrap();
        let bundle=root.join("Custom & Sources/Claude 'Renamed'.app");fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        let executable=bundle.join("Contents/MacOS/Agent & Main");fs::write(&executable,b"private native discovery fixture").unwrap();
        fs::set_permissions(&executable,fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(bundle.join("Contents/Info.plist"),r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string><key>CFBundleExecutable</key><string>Agent &amp; Main</string></dict></plist>"#).unwrap();
        let store=StateStore::new(Paths::new(&home).unwrap());
        let reader=Reader {metadata:SystemRunner::new(native::built_observer_path().unwrap()).unwrap(),bundle:bundle.clone(),
            identity:Identity {pid:4100,parent:1,uid:agent_watch_system::effective_uid(),executable:executable.to_string_lossy().into_owned(),
                start_seconds:100,start_microseconds:1,start_stamp:"private-stage".into()} };
        let mut inputs=DiscoveryInputs::for_home(&home);inputs.application_roots.clear();inputs.query_registry=true;
        let discovery=DiscoveryHandle::with_registry(inputs,Arc::new(Registry(bundle.clone())));
        discovery.observed_process_bundles([(bundle.clone(),None)]);
        let snapshot=discovery.refresh(&reader,native::now());
        let policy=PolicyVersion {policy_digest:"m5-policy".into(),guard_policy_digest:"m5-guard".into()};
        let registry=SandboxLaunchRegistry::new("m5-boot",policy.clone(),agent_watch_system::SandboxPeerVerifier {
            expected_uid:agent_watch_system::effective_uid(),expected_helper_executable:"/fixture/helper".into(),
            expected_helper_sha256:"fixture".into(),expected_helper_cdhash:"0".repeat(40) },None);
        let (tx,rx)=std::sync::mpsc::channel();
        stage_discovery_snapshot(&store,None,&registry,&tx,&discovery,&snapshot).unwrap();
        assert!(rx.try_recv().is_err());registry.refresh_executable_verifications();assert_eq!(registry.executable_verification_counts().1,1);
        let mut desktop=NativeDesktop::new(&reader,native::built_process_control_path().unwrap().into(),Authority::ReadOnly).unwrap();
        desktop.set_discovery(discovery.clone());desktop.select_target(LaunchTarget::ClaudeDesktop).unwrap();
        let spec=desktop.build_managed_entry_spec().unwrap();assert_eq!(spec.target_executable,executable);
        let request=match prepare_desktop_managed_launch(&spec,&[],&registry,"m5-boot",&policy,None,"127.0.0.1:1021".parse().unwrap(),vec![]).unwrap() {
            DesktopEntryPreparation::ReadyToLaunch {request}=>request,other=>panic!("unexpected preparation: {other:?}"),
        };
        assert_eq!(request.target_executable,executable.to_string_lossy());assert_eq!(request.target_fingerprint,agent_watch_system::sha256_file_hex(&executable).unwrap());
        let mut sampler=Sampler::new(&reader,store.paths.clone());sampler.set_discovery(discovery.clone());let round=sampler.processes().unwrap();
        assert_eq!(round.targets.len(),1);assert_eq!(round.targets[0].identity.executable,request.target_executable);
        assert_eq!(round.discovery.as_ref().unwrap()["revision"],snapshot.revision);
        assert_eq!(desktop.desktops().unwrap().len(),1,"actual validated path works without NSRunningApplication bundle-id presentation");
        let staged=store.paths.watch().join("entries/apps/Claude (Controlled).app");
        let info=reader.run(ReadCommand::Plist(staged.join("Contents/Info.plist")),&[],Duration::from_secs(3),128*1024).unwrap();
        let info:Value=serde_json::from_slice(&info.stdout).unwrap();
        assert_eq!(info["CWTargetBundlePath"],json!(bundle));assert_eq!(info["CWTargetExecutable"],request.target_executable);
        let script=fs::read_to_string(staged.join("Contents/MacOS/ControlledEntry")).unwrap();
        assert!(script.contains("--target-bundle") && script.contains("'\\''Renamed'\\''"));
        let parsed=agent_watch_core::cli::Request::parse(&["launch".into(),"--target".into(),"claude-desktop".into(),"--target-bundle".into(),bundle.to_string_lossy().into_owned(),"--apply".into()]).unwrap();
        assert_eq!(parsed.value("target-bundle"),bundle.to_str());
        for (target,path) in [("claude-cli",bundle.to_string_lossy().into_owned()),("claude-desktop","relative.app".into()),("claude-desktop","/tmp/control\n.app".into())] {
            assert!(agent_watch_core::cli::Request::parse(&["launch".into(),"--target".into(),target.into(),"--target-bundle".into(),path,"--apply".into()]).is_err(),"bundle binding requires a desktop target and an absolute, non-control path");
        }
        let enforcer=LocalTunnelEnforcer::new("m5-boot");enforcer.configure_seatbelt_backend(false,native::now()).unwrap();
        assert!(!enforcer.sandbox_ready().unwrap());assert!(registry.instances().is_empty(),"discovery/staging/preparation creates no sandbox or protected instance");
        if let Some(dir)=std::env::var_os("CW_CHANNEL_CONTRACT_DIR") {
            fs::create_dir_all(&dir).unwrap();fs::write(std::path::Path::new(&dir).join("target-discovery-staging.json"),
                serde_json::to_vec_pretty(&json!({"snapshot":snapshot.as_ref(),"entry_info":info,"request":request,"i03_ready":false})).unwrap()).unwrap();
        }
        println!("M5 production vertical: registered custom renamed Claude -> production staging and content approval -> same NativeDesktop/Sampler revision -> bound controlled request; I03 remains closed");
        fs::remove_dir_all(root).unwrap();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_vpn_observation_worker(
    storage: StateStore,
    packaged_backend: Option<NetworkBackendKind>,
    stop: Arc<AtomicBool>,
    event_tx: Sender<SupervisionEvent>,
    lease_watchdog: thread::Thread,
    enforcer: Arc<LocalTunnelEnforcer>,
    pre_dial_gate: Option<Arc<agent_watch_runtime::egress_watch::PreDialEgressGate>>,
    custom_reader: Option<Arc<dyn VpnSourceReader>>,
) -> Result<(thread::JoinHandle<()>, UnixStream)> {
    const STEADY_STATE_VPN_CHECK_INTERVAL: Duration = Duration::from_secs(15);
    const TRANSIENT_VPN_RETRY_DELAY: Duration = Duration::from_secs(1);
    const MAX_TRANSIENT_VPN_FAILURES: u32 = 2;

    let obs_boot_id = format!(
        "vpn-obs-{}-{}",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let watcher = NetworkEventWatcher::default();
    let (wake_handle, mut cancellation) = UnixStream::pair()
        .map_err(|_| CoreError::new("vpn_observer_worker_failed", "VPN 观察停止通道无法启动"))?;
    let _ = wake_handle.set_nonblocking(true);
    let _ = cancellation.set_nonblocking(true);
    let listener_stream = custom_reader.is_none().then(super::runtime::listener_stream).flatten();
    let mut frames = listener_stream.as_ref().map(|stream| stream.subscribe_frames()).transpose()?;
    let handle = thread::Builder::new()
        .name("channel-vpn-observer".into())
        .spawn(move || {
            let mut observer = VpnObserver::new(obs_boot_id, Some(storage.clone()));
            let mut watcher = watcher;
            let mut first = true;
            let mut awaiting_revision = None;
            let mut retry_after: Option<Instant> = None;
            let mut last_steady_check: Option<Instant> = None;
            let mut consecutive_transient_failures: u32 = 0;
            let seen_failure = std::cell::Cell::new(0);
            let failure_tx = event_tx.clone();
            let notice: Arc<agent_watch_runtime::native_listener::ListenerFailureNotice> = Arc::new(move |error| {
                let _ = failure_tx.send(SupervisionEvent::VpnObservationUnavailable {
                    reason: error.code.clone(), observed_at: native::now(),
                });
            });
            if let Some(stream) = &listener_stream { stream.subscribe_failures(&notice); }
            let mut live_reader = None;
            let config_store = ConfigStore { storage: storage.clone() };
            if custom_reader.is_none() {
                let _ = agent_watch_runtime::managed_vpn::sweep_orphan_managed_vpn(&storage);
            }
            watcher.watch_file(storage.paths.config());
            let initial_cfg = config_store.resolve_runtime_config_state(packaged_backend).config;
            let mut active_vpn_mode = initial_cfg.effective_vpn_source_mode();
            let mut active_managed_cfg = initial_cfg.managed_vpn.clone().unwrap_or_default();
            let mut last_pushed_cfg = initial_cfg.clone();
            let mut managed_state_written =
                active_vpn_mode == agent_watch_core::vpn_profile::VpnSourceMode::Managed;
            let mut expectation = initial_cfg.vpn_expectation.unwrap_or_else(VpnExpectation::unconfigured);
            let mut managed_proc: Option<agent_watch_runtime::managed_vpn::ManagedVpnProcess> = None;
            let mut managed_epoch_gen: u64 = 0;
            let mut managed_sample_seq: u64 = 0;
            let mut managed_last_obs_at: Option<f64> = None;
            let mut managed_last_err_code: Option<String> = None;
            let managed_boot_id = format!("managed-{}", uuid::Uuid::new_v4().simple());
            let watch_configs = |watcher: &mut NetworkEventWatcher, expectation: &VpnExpectation| {
                let mut files = agent_watch_runtime::vpn_observer::vpn_controller_config_paths(
                    &storage.paths.home, &expectation.proxy_mode);
                files.push(storage.paths.config());
                files.push(storage.paths.watch().join("vpn-vault.json"));
                files.push(storage.paths.home.join("Library/Application Support/com.tag.lab.v2/dns_config.yaml"));
                watcher.set_watched_files(files);
            };
            let sync_watched_pid = |watcher: &mut NetworkEventWatcher, observer: &VpnObserver| {
                if let Some(pid) = observer.observed_listener_pid() {
                    watcher.set_watched_pids(&[pid]);
                } else {
                    watcher.set_watched_pids(&[]);
                }
            };
            watch_configs(&mut watcher, &expectation);
            let read_route_fingerprint = || -> Option<String> {
                use agent_watch_runtime::commands::{ReadCommand, ReadRunner};
                let runner = super::runtime::runner().ok()?;
                let out = runner
                    .run(ReadCommand::RouteDefaultV4, &[], Duration::from_millis(500), 8 * 1024)
                    .ok()?;
                if out.status != 0 {
                    return None;
                }
                let text = out.text().ok()?;
                let mut gw = "";
                let mut iface = "";
                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some(v) = trimmed.strip_prefix("gateway:") {
                        gw = v.trim();
                    } else if let Some(v) = trimmed.strip_prefix("interface:") {
                        iface = v.trim();
                    }
                }
                (!iface.is_empty()).then(|| format!("{iface}|{gw}"))
            };
            let mut last_route_fingerprint: Option<String> = None;
            while !stop.load(Ordering::Acquire) {
                use agent_watch_runtime::vpn_observer::{DEFAULT_VPN_OBSERVATION_TTL_SECONDS, VPN_OBSERVATION_RENEWAL_LEAD_SECONDS};
                let now = native::now();
                let current_obs = observer.state.current_observation();
                let expiry = current_obs.map(|obs| obs.valid_until);
                let renewal_at = current_obs.map(|obs| {
                    let ttl = (obs.valid_until - obs.observed_at).max(0.0);
                    let lead = VPN_OBSERVATION_RENEWAL_LEAD_SECONDS.min(ttl / 2.0);
                    (obs.valid_until - lead).max(obs.observed_at + 0.1)
                });
                let mut timeout = if first {
                    Some(Duration::ZERO)
                } else if awaiting_revision.is_some() {
                    // Actively waiting on the listener stream socket for the requested frame;
                    // keep a bounded wakeup against the safety-net deadline so we never stall.
                    expiry.map(|at| Duration::from_secs_f64((at - now).clamp(0.1, DEFAULT_VPN_OBSERVATION_TTL_SECONDS)))
                } else if let Some(at) = renewal_at {
                    Some(Duration::from_secs_f64((at - now).clamp(0.0, DEFAULT_VPN_OBSERVATION_TTL_SECONDS)))
                } else if frames.is_some() {
                    None
                } else {
                    Some(Duration::from_secs_f64(DEFAULT_VPN_OBSERVATION_TTL_SECONDS))
                };
                if !first && active_vpn_mode == agent_watch_core::vpn_profile::VpnSourceMode::Managed && custom_reader.is_none() {
                    let managed_wait = Duration::from_secs(10);
                    timeout = Some(timeout.map_or(managed_wait, |budget| budget.min(managed_wait)));
                } else if !first && awaiting_revision.is_none() && custom_reader.is_none()
                    && expectation.configured
                    && observer.observed_listener_pid().is_some()
                {
                    let steady_wait = last_steady_check.map_or(STEADY_STATE_VPN_CHECK_INTERVAL, |at| {
                        STEADY_STATE_VPN_CHECK_INTERVAL.saturating_sub(at.elapsed())
                    });
                    timeout = Some(timeout.map_or(steady_wait, |budget| budget.min(steady_wait)));
                }
                if let Some(at) = retry_after {
                    let retry = at.saturating_duration_since(Instant::now());
                    timeout = Some(timeout.map_or(retry, |budget| budget.min(retry)));
                }
                let mut readers = vec![cancellation.as_fd()];
                if let Some(frames) = &frames { readers.push(frames.as_fd()); }
                let (events, ready) = watcher.wait_with_readers(timeout, &readers);
                let mut requested_refresh = false;
                if ready == Some(0) {
                    use std::io::Read;
                    let mut buffer = [0u8; 64];
                    let mut peer_closed = false;
                    loop {
                        match cancellation.read(&mut buffer) {
                            Ok(0) => {
                                peer_closed = true;
                                break;
                            }
                            Ok(_) => {
                                requested_refresh = true;
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                peer_closed = true;
                                break;
                            }
                        }
                    }
                    if peer_closed || stop.load(Ordering::Acquire) {
                        break;
                    }
                } else if stop.load(Ordering::Acquire) {
                    break;
                }
                if ready == Some(1) {
                    use std::io::Read;
                    let mut buffer = [0; 256];
                    if let Some(stream) = &mut frames { let _ = stream.read(&mut buffer); }
                }
                let now = native::now();
                let send = |observation: agent_watch_core::vpn::VpnObservation| {
                    let _ = event_tx.send(SupervisionEvent::VpnObservationUpdated {
                        observation, observed_at: native::now(),
                    });
                };
                let collector_loss = || {
                    let (revision, error) = listener_stream.as_ref()?.failure_since(seen_failure.get())?;
                    seen_failure.set(revision);
                    Some(error)
                };
                let starting = first;
                let retry = retry_after.is_some_and(|at| Instant::now() >= at);
                if retry { retry_after = None; }
                let mut refresh = starting;
                first = false;
                if let Some(error) = collector_loss() {
                    // The stream already withdrew the supervisor's evidence at receipt.
                    if expectation.configured {
                        observer.invalidate_if_changed(&error.code, &expectation, now);
                        sync_watched_pid(&mut watcher, &observer);
                    }
                }
                let mut invalidation = None;
                let mut wake = false;
                let mut sync_config_event = |invalidation: &mut Option<String>, refresh: &mut bool| {
                    let resolved_cfg = config_store.resolve_runtime_config_state(packaged_backend);
                    let updated = resolved_cfg
                        .config
                        .vpn_expectation
                        .clone()
                        .unwrap_or_else(VpnExpectation::unconfigured);
                    let next_mode = resolved_cfg.config.effective_vpn_source_mode();
                    let next_managed = resolved_cfg.config.managed_vpn.clone().unwrap_or_default();
                    let vpn_changed = updated != expectation
                        || next_mode != active_vpn_mode
                        || next_managed != active_managed_cfg;
                    let cfg_changed = resolved_cfg.config != last_pushed_cfg;
                    if vpn_changed {
                        expectation = updated;
                        active_vpn_mode = next_mode;
                        active_managed_cfg = next_managed;
                        watch_configs(&mut watcher, &expectation);
                        *invalidation = Some("vpn_expectation_changed".into());
                        *refresh = true;
                    }
                    if cfg_changed && resolved_cfg.blocking_reason().is_none() {
                        last_pushed_cfg = resolved_cfg.config.clone();
                        let _ = event_tx.send(SupervisionEvent::PolicyUpdated {
                            config: resolved_cfg.config,
                            observed_at: now,
                        });
                    }
                };
                for event in events {
                    match event {
                        NetworkEventKind::WatchedFileChanged(path) if path == storage.paths.config() => {
                            sync_config_event(&mut invalidation, &mut refresh);
                        }
                        NetworkEventKind::DarwinNotification(name)
                            if name == agent_watch_system::network_events::CHANNEL_UPDATE_NOTIFICATION =>
                        {
                            // Ignore self-triggered supervision publications unless `config.json`
                            // itself changed (e.g., dual-mode switch or opt-in policy update).
                            sync_config_event(&mut invalidation, &mut refresh);
                        }
                        NetworkEventKind::WatchedFileChanged(path) => {
                            let file = path.file_name().and_then(|s| s.to_str()).unwrap_or("watched_file");
                            invalidation = Some(format!("watched_file_changed:{file}"));
                        }
                        NetworkEventKind::WatchedProcessExited(pid) => {
                            invalidation = Some(format!("vpn_listener_exited:{pid}"));
                        }
                        NetworkEventKind::DarwinNotification(name) => {
                            if name == "com.apple.system.clock_set" { lease_watchdog.unpark(); }
                            // Never let a plain `network_change` mask a stronger reason from the
                            // same batch: the fast path below only applies when it is the sole cause.
                            if name != "com.apple.system.config.network_change" || invalidation.is_none() {
                                invalidation = Some(format!("darwin_notification:{name}"));
                            }
                        }
                        NetworkEventKind::ClockDiscontinuity => {
                            lease_watchdog.unpark();
                            invalidation = Some("clock_discontinuity".into());
                        }
                        NetworkEventKind::WakeSignal => { lease_watchdog.unpark(); wake = true; }
                        NetworkEventKind::Timeout => {}
                    }
                }
                if wake { invalidation = Some("system_wake".into()); }
                // 0ms Pre-Debounce Gate: engage `LocalTunnelEnforcer` transition hold and cut
                // active sockets immediately BEFORE any route/controller check or Managed VPN
                // reconcile so 0 bytes leak across a changing route or VPN selector!
                if let Some(ref hold_reason) = invalidation {
                    let _ = enforcer.set_transition_hold(hold_reason, Duration::from_secs(5), now);
                    if let Some(ref gate) = pre_dial_gate {
                        gate.invalidate();
                    }
                } else if requested_refresh {
                    if let Some(ref gate) = pre_dial_gate {
                        gate.invalidate();
                    }
                }
                // Managed isolated VPN mode (`watch-vpn-core` non-TUN loopback tunnel):
                // supervise our own child process directly and publish authoritative
                // `VpnObservation` into the exact same `ChannelSupervisor` pipeline.
                if custom_reader.is_none()
                    && active_vpn_mode == agent_watch_core::vpn_profile::VpnSourceMode::Managed
                {
                    managed_state_written = true;
                    use agent_watch_core::vpn::VpnEpoch;
                    use agent_watch_runtime::managed_vpn::{
                        self, ManagedVpnProcess, ManagedVpnRuntimeState,
                    };
                    use agent_watch_runtime::vpn_vault::VpnVaultStore;

                    let now = native::now();
                    if wake {
                        let _ = event_tx.send(SupervisionEvent::LeaseExpired {
                            observed_at: now,
                            woke_from_sleep: true,
                        });
                    }
                    let selected_id = active_managed_cfg.selected_node_id.clone();
                    let vault = VpnVaultStore::new(storage.clone());
                    let resolved_node = selected_id
                        .as_deref()
                        .and_then(|id| vault.node_by_id(id).ok().flatten());
                    let core_res = managed_vpn::locate_verified_core(&storage);

                    let fail_managed = |code: &str,
                                        msg: &str,
                                        state_label: &str,
                                        managed_proc: &mut Option<ManagedVpnProcess>,
                                        watcher: &mut NetworkEventWatcher,
                                        managed_epoch_gen: &mut u64,
                                        managed_sample_seq: &mut u64,
                                        managed_last_obs_at: &mut Option<f64>,
                                        managed_last_err_code: &mut Option<String>,
                                        retry_after: &mut Option<Instant>| {
                        if managed_proc.take().is_some() {
                            *managed_epoch_gen = managed_epoch_gen.saturating_add(1);
                        }
                        watcher.set_watched_pids(&[]);
                        managed_vpn::write_runtime_state(
                            &storage,
                            &ManagedVpnRuntimeState {
                                schema: 1,
                                mode: "managed".into(),
                                state: state_label.into(),
                                updated_at: now,
                                error_code: Some(code.into()),
                                error_message: Some(msg.into()),
                                ..ManagedVpnRuntimeState::default()
                            },
                        );
                        if managed_last_err_code.as_deref() != Some(code)
                            || managed_last_obs_at.is_none()
                        {
                            *managed_epoch_gen = managed_epoch_gen.saturating_add(1).max(1);
                            *managed_sample_seq = managed_sample_seq.saturating_add(1);
                            let obs = managed_vpn::build_managed_error_observation(
                                code,
                                now,
                                *managed_sample_seq,
                                VpnEpoch::new(managed_boot_id.clone(), *managed_epoch_gen),
                            );
                            send(obs);
                            *managed_last_obs_at = Some(now);
                            *managed_last_err_code = Some(code.into());
                        }
                        *retry_after = Some(Instant::now() + Duration::from_secs(5));
                    };

                    let Some(node) = resolved_node else {
                        let code = if selected_id.is_some() {
                            "managed_vpn_node_missing"
                        } else {
                            "managed_vpn_node_unselected"
                        };
                        let msg = if selected_id.is_some() {
                            "已选定的内置 VPN 节点不存在，请重新选择或导入"
                        } else {
                            "尚未选择内置独立 VPN 节点，请在「代理与连接」中导入并选定节点"
                        };
                        fail_managed(
                            code,
                            msg,
                            "inactive",
                            &mut managed_proc,
                            &mut watcher,
                            &mut managed_epoch_gen,
                            &mut managed_sample_seq,
                            &mut managed_last_obs_at,
                            &mut managed_last_err_code,
                            &mut retry_after,
                        );
                        continue;
                    };

                    let core = match core_res {
                        Ok(c) => c,
                        Err(err) => {
                            fail_managed(
                                &err.code,
                                &err.message,
                                "core_missing",
                                &mut managed_proc,
                                &mut watcher,
                                &mut managed_epoch_gen,
                                &mut managed_sample_seq,
                                &mut managed_last_obs_at,
                                &mut managed_last_err_code,
                                &mut retry_after,
                            );
                            continue;
                        }
                    };

                    let desired_rev = node.fingerprint_digest();
                    let current_own_port = managed_proc.as_ref().map(ManagedVpnProcess::port);
                    let desired_route = match managed_vpn::resolve_managed_outbound_route(
                        &storage,
                        current_own_port,
                    ) {
                        Ok(r) => r,
                        Err(err) => {
                            fail_managed(
                                &err.code,
                                &err.message,
                                "error",
                                &mut managed_proc,
                                &mut watcher,
                                &mut managed_epoch_gen,
                                &mut managed_sample_seq,
                                &mut managed_last_obs_at,
                                &mut managed_last_err_code,
                                &mut retry_after,
                            );
                            continue;
                        }
                    };
                    let still_healthy = !wake
                        && managed_proc.as_mut().is_some_and(|p| {
                            p.node_id() == node.id
                                && p.node_revision() == desired_rev
                                && p.outbound_route() == Some(&desired_route)
                                && p.is_healthy()
                        });

                    if still_healthy {
                        let renew_due = managed_last_obs_at
                            .is_none_or(|at| now - at >= 35.0)
                            || requested_refresh
                            || invalidation.is_some();
                        if renew_due {
                            if let Some(ref p) = managed_proc {
                                managed_sample_seq = managed_sample_seq.saturating_add(1);
                                managed_vpn::write_runtime_state(&storage, &p.to_runtime_state(now));
                                let obs = p.to_observation(
                                    now,
                                    managed_sample_seq,
                                    VpnEpoch::new(managed_boot_id.clone(), managed_epoch_gen.max(1)),
                                );
                                send(obs);
                                managed_last_obs_at = Some(now);
                                managed_last_err_code = None;
                            }
                        }
                        retry_after = None;
                        continue;
                    }

                    // Need a fresh managed core process (first start, node switch, crash, or wake).
                    drop(managed_proc.take());
                    watcher.set_watched_pids(&[]);
                    managed_epoch_gen = managed_epoch_gen.saturating_add(1).max(1);
                    managed_vpn::write_runtime_state(
                        &storage,
                        &ManagedVpnRuntimeState {
                            schema: 1,
                            mode: "managed".into(),
                            state: "starting".into(),
                            node_id: Some(node.id.clone()),
                            node_name: Some(node.name.clone()),
                            protocol_label: Some(node.protocol_label()),
                            updated_at: now,
                            ..ManagedVpnRuntimeState::default()
                        },
                    );
                    match ManagedVpnProcess::start_with_route(
                        &core,
                        &node,
                        Some(desired_route.clone()),
                    ) {
                        Ok(mut proc) => {
                            let pid = proc.pid();
                            watcher.set_watched_pids(&[pid]);
                            managed_sample_seq = managed_sample_seq.saturating_add(1);
                            managed_vpn::write_runtime_state(
                                &storage,
                                &ManagedVpnRuntimeState {
                                    schema: 1,
                                    mode: "managed".into(),
                                    state: "verifying".into(),
                                    pid: Some(pid),
                                    node_id: Some(node.id.clone()),
                                    node_name: Some(node.name.clone()),
                                    protocol_label: Some(node.protocol_label()),
                                    outbound_interface: proc.outbound_interface().map(str::to_owned),
                                    host_relay_target: proc.host_relay_target(),
                                    upstream_endpoint: Some(proc.upstream_endpoint()),
                                    started_at: Some(proc.started_at()),
                                    updated_at: now,
                                    ..ManagedVpnRuntimeState::default()
                                },
                            );
                            // Explicitly hold traffic closed while verifying end-to-end
                            // tunnel connectivity before publishing Matched evidence.
                            let verifying_obs = managed_vpn::build_managed_error_observation(
                                "managed_vpn_verifying",
                                now,
                                managed_sample_seq,
                                VpnEpoch::new(managed_boot_id.clone(), managed_epoch_gen),
                            );
                            send(verifying_obs);
                            match proc.verify_tunnel_connectivity() {
                                Ok((egress_ip, country)) => {
                                    let verified_at = native::now();
                                    let _ = vault.record_probe_stats(
                                        &node.id,
                                        agent_watch_core::vpn_profile::NodeProbeStats {
                                            latency_ms: Some(
                                                ((verified_at - now).max(0.0) * 1000.0) as u64,
                                            ),
                                            egress_ip: Some(egress_ip),
                                            country,
                                            region: None,
                                            isp: None,
                                            checked_at: Some(verified_at),
                                            error: None,
                                        },
                                    );
                                    managed_sample_seq = managed_sample_seq.saturating_add(1);
                                    managed_vpn::write_runtime_state(
                                        &storage,
                                        &proc.to_runtime_state(verified_at),
                                    );
                                    let obs = proc.to_observation(
                                        verified_at,
                                        managed_sample_seq,
                                        VpnEpoch::new(managed_boot_id.clone(), managed_epoch_gen),
                                    );
                                    send(obs);
                                    managed_proc = Some(proc);
                                    managed_last_obs_at = Some(verified_at);
                                    managed_last_err_code = None;
                                    retry_after = None;
                                }
                                Err(err) => {
                                    drop(proc);
                                    let detail = format!(
                                        "独立节点「{}」远端握手或出口连通失败，保持阻断未放行（{}）",
                                        node.name, err.message
                                    );
                                    fail_managed(
                                        "managed_vpn_connectivity_failed",
                                        &detail,
                                        "error",
                                        &mut managed_proc,
                                        &mut watcher,
                                        &mut managed_epoch_gen,
                                        &mut managed_sample_seq,
                                        &mut managed_last_obs_at,
                                        &mut managed_last_err_code,
                                        &mut retry_after,
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            fail_managed(
                                &err.code,
                                &err.message,
                                "error",
                                &mut managed_proc,
                                &mut watcher,
                                &mut managed_epoch_gen,
                                &mut managed_sample_seq,
                                &mut managed_last_obs_at,
                                &mut managed_last_err_code,
                                &mut retry_after,
                            );
                        }
                    }
                    continue;
                } else if managed_proc.is_some() || managed_state_written {
                    // User switched back to External mode: immediately terminate our managed core
                    // and clear any stale managed error state from disk.
                    drop(managed_proc.take());
                    managed_last_obs_at = None;
                    managed_last_err_code = None;
                    managed_state_written = false;
                    agent_watch_runtime::managed_vpn::write_runtime_state(
                        &storage,
                        &agent_watch_runtime::managed_vpn::ManagedVpnRuntimeState {
                            schema: 1,
                            mode: "external".into(),
                            state: "inactive".into(),
                            updated_at: now,
                            ..agent_watch_runtime::managed_vpn::ManagedVpnRuntimeState::default()
                        },
                    );
                }
                // Fast-path debounce for spurious macOS `network_change` broadcasts and no-op
                // external VPN config touches (`watched_file_changed:*`, e.g. TAGv2 periodic YAML
                // flushes): verify default route + kernel listener PID + freshly reloaded local
                // VPN controller state in ~30-50ms BEFORE revoking the active channel epoch.
                let is_watched_vpn_file = invalidation
                    .as_deref()
                    .is_some_and(|r| r.starts_with("watched_file_changed:"));
                if !wake
                    && (invalidation.as_deref() == Some("darwin_notification:com.apple.system.config.network_change")
                        || is_watched_vpn_file)
                    && custom_reader.is_none()
                    && expectation.configured
                    && observer.observed_listener_pid().is_some()
                    && last_route_fingerprint.is_some()
                {
                    let current_route = read_route_fingerprint();
                    if current_route.is_some() && current_route == last_route_fingerprint {
                        if is_watched_vpn_file {
                            // Force re-reading controller endpoint/secret from disk in case the YAML
                            // touch actually modified controller credentials or ports.
                            live_reader = None;
                        }
                        if live_reader.is_none() {
                            if let Ok(credentials) = resolve_vpn_controller_credentials(&storage, &expectation.proxy_mode) {
                                live_reader = Some(
                                    HttpControllerVpnReader::new_live(expectation.proxy_mode.clone(), credentials)
                                        .with_live_kernel_tun_probe()
                                        .with_listener_snapshot_result(Box::new(|timeout| {
                                            let runner = super::runtime::runner()?;
                                            agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(runner.as_ref(), timeout)
                                        })),
                                );
                            }
                        }
                        if let Some(reader) = &live_reader {
                            let prev_epoch = observer.state.current_epoch();
                            let mut fast_verified = false;
                            if let Ok(true) = observer.observe_steady_state_controller(
                                reader,
                                &expectation,
                                native::now(),
                                collector_loss,
                                |obs| {
                                    let publish = || send(obs.clone());
                                    if let Some(stream) = &listener_stream {
                                        stream.send_if_no_new_failure(seen_failure.get(), publish)
                                    } else {
                                        publish();
                                        Ok(())
                                    }
                                },
                            ) {
                                fast_verified = observer.state.current_epoch() == prev_epoch
                                    && observer.state.current_observation().is_some_and(
                                        agent_watch_runtime::vpn_observer::VpnObservationState::healthy,
                                    );
                            }
                            if fast_verified {
                                consecutive_transient_failures = 0;
                                retry_after = None;
                                last_steady_check = Some(Instant::now());
                                sync_watched_pid(&mut watcher, &observer);
                                let _ = enforcer.clear_transition_hold();
                                // Renewed in place: fall through without invalidating so lease
                                // renewal and explicit refresh requests in this round still run.
                                invalidation = None;
                            }
                        }
                    }
                }
                let source_changed = invalidation.is_some();
                if let Some(reason) = invalidation {
                    consecutive_transient_failures = 0;
                    last_steady_check = None;
                    last_route_fingerprint = None;
                    watcher.set_watched_pids(&[]);
                    if expectation.configured {
                        if let Some(obs) = observer.invalidate_network_event(&reason, &expectation, now) { send(obs); }
                    }
                    refresh = true;
                }
                if wake {
                    let _ = event_tx.send(SupervisionEvent::LeaseExpired { observed_at: now, woke_from_sleep: true });
                }
                let due = renewal_at.is_some_and(|at| now >= at);
                let steady_due = !source_changed
                    && awaiting_revision.is_none()
                    && custom_reader.is_none()
                    && observer.observed_listener_pid().is_some()
                    && last_steady_check.is_none_or(|at| at.elapsed() >= STEADY_STATE_VPN_CHECK_INTERVAL);
                if !refresh && !due && !steady_due && !retry && !requested_refresh && ready != Some(1) { continue; }

                if let Some(reader) = &custom_reader {
                    if let Ok(transition) = observer.observe_from_reader(reader.as_ref(), &expectation, false, now) {
                        send(transition.observation);
                    }
                } else if expectation.configured {
                    // Event-driven steady-state check: when no local invalidation occurred
                    // and we already have a kernel-verified listener PID, verify PID birth
                    // time + read TAG controller directly without contending on the shared
                    // `watch-native-collector` stream.
                    let can_try_steady = !source_changed
                        && !starting
                        && awaiting_revision.is_none()
                        && (due || steady_due || retry || requested_refresh)
                        && observer.observed_listener_pid().is_some();
                    if can_try_steady {
                        if live_reader.is_none() {
                            match resolve_vpn_controller_credentials(&storage, &expectation.proxy_mode) {
                                Ok(credentials) => {
                                    live_reader = Some(HttpControllerVpnReader::new_live(expectation.proxy_mode.clone(), credentials)
                                        .with_live_kernel_tun_probe()
                                        .with_listener_snapshot_result(Box::new(|timeout| {
                                            let runner = super::runtime::runner()?;
                                            agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(runner.as_ref(), timeout)
                                        })));
                                }
                                Err(_error) => {
                                    live_reader = None;
                                    let sys_reader =
                                        agent_watch_runtime::vpn_observer::SystemNetworkVpnReader::new(
                                            storage.clone(),
                                        )
                                        .with_listener_snapshot_result(Box::new(|timeout| {
                                            let runner = super::runtime::runner()?;
                                            agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(
                                                runner.as_ref(),
                                                timeout,
                                            )
                                        }));
                                    if let Ok(transition) = observer.observe_from_reader(
                                        &sys_reader,
                                        &expectation,
                                        false,
                                        native::now(),
                                    ) {
                                        send(transition.observation);
                                        sync_watched_pid(&mut watcher, &observer);
                                    }
                                    retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                    continue;
                                }
                            }
                        }
                        if let Some(reader) = &live_reader {
                            let steady_result = observer.observe_steady_state_controller(
                                reader,
                                &expectation,
                                native::now(),
                                collector_loss,
                                |obs| {
                                    let publish = || send(obs.clone());
                                    if let Some(stream) = &listener_stream {
                                        stream.send_if_no_new_failure(seen_failure.get(), publish)
                                    } else {
                                        publish();
                                        Ok(())
                                    }
                                },
                            );
                            match steady_result {
                                Ok(true) => {
                                    consecutive_transient_failures = 0;
                                    retry_after = None;
                                    last_steady_check = Some(Instant::now());
                                    if last_route_fingerprint.is_none() {
                                        last_route_fingerprint = read_route_fingerprint();
                                    }
                                    sync_watched_pid(&mut watcher, &observer);
                                    continue;
                                }
                                Ok(false) => {
                                    // No kernel-verified listener frame yet; fall through to full observation.
                                }
                                Err(error) if error.code == "vpn_listener_owner_changed_during_sample" => {
                                    // Confirmed listener PID exit/restart: fail closed immediately and re-sample.
                                    consecutive_transient_failures = 0;
                                    last_steady_check = None;
                                    watcher.set_watched_pids(&[]);
                                    if let Some(obs) = observer.invalidate_network_event(&error.code, &expectation, native::now()) { send(obs); }
                                    if let Some(stream) = &listener_stream {
                                        if let Ok(revision) = stream.request_sample() {
                                            awaiting_revision = Some(revision);
                                        } else {
                                            retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                        }
                                    } else {
                                        retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                    }
                                    continue;
                                }
                                Err(error) => {
                                    consecutive_transient_failures = consecutive_transient_failures.saturating_add(1);
                                    if consecutive_transient_failures < MAX_TRANSIENT_VPN_FAILURES
                                        && observer.state.current_observation().is_some_and(|obs| obs.is_fresh(native::now()) && obs.source_error.is_none())
                                    {
                                        retry_after = Some(Instant::now() + TRANSIENT_VPN_RETRY_DELAY);
                                        continue;
                                    }
                                    watcher.set_watched_pids(&[]);
                                    if let Some(obs) = observer.invalidate_if_changed(&error.code, &expectation, native::now()) { send(obs); }
                                    retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                    continue;
                                }
                            }
                        }
                    }

                    if let Some(stream) = &listener_stream {
                        // Authentication requests the startup frame. A route/config change
                        // requires a strictly post-change frame (`request_sample`); routine
                        // recovery/renewal can join an already in-flight frame (`request_or_join_sample`).
                        if source_changed {
                            match stream.request_sample() {
                                Ok(revision) => { awaiting_revision = Some(revision); }
                                Err(error) => {
                                    watcher.set_watched_pids(&[]);
                                    if let Some(obs) = observer.invalidate_if_changed(&error.code, &expectation, now) { send(obs); }
                                    retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                    continue;
                                }
                            }
                        } else if awaiting_revision.is_none() && (due || retry || requested_refresh) {
                            match stream.request_or_join_sample() {
                                Ok(revision) => { awaiting_revision = Some(revision); }
                                Err(error) => {
                                    consecutive_transient_failures = consecutive_transient_failures.saturating_add(1);
                                    if consecutive_transient_failures < MAX_TRANSIENT_VPN_FAILURES
                                        && observer.state.current_observation().is_some_and(|obs| obs.is_fresh(native::now()) && obs.source_error.is_none())
                                    {
                                        retry_after = Some(Instant::now() + TRANSIENT_VPN_RETRY_DELAY);
                                        continue;
                                    }
                                    watcher.set_watched_pids(&[]);
                                    if let Some(obs) = observer.invalidate_if_changed(&error.code, &expectation, now) { send(obs); }
                                    retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                    continue;
                                }
                            }
                        }
                        if let Some(required) = awaiting_revision {
                            if !stream.wait_for_revision(0, Duration::ZERO).is_ok_and(|revision| revision >= required) {
                                continue;
                            }
                            awaiting_revision = None;
                            refresh = true;
                        }
                    }
                    if live_reader.is_none() || refresh || due || requested_refresh {
                        match resolve_vpn_controller_credentials(&storage, &expectation.proxy_mode) {
                            Ok(credentials) => {
                                live_reader = Some(HttpControllerVpnReader::new_live(expectation.proxy_mode.clone(), credentials)
                                    .with_live_kernel_tun_probe()
                                    .with_listener_snapshot_result(Box::new(|timeout| {
                                        let runner = super::runtime::runner()?;
                                        agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(runner.as_ref(), timeout)
                                    })));
                            }
                            Err(_error) => {
                                live_reader = None;
                                let sys_reader =
                                    agent_watch_runtime::vpn_observer::SystemNetworkVpnReader::new(
                                        storage.clone(),
                                    )
                                    .with_listener_snapshot_result(Box::new(|timeout| {
                                        let runner = super::runtime::runner()?;
                                        agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(
                                            runner.as_ref(),
                                            timeout,
                                        )
                                    }));
                                if let Ok(transition) = observer.observe_from_reader(
                                    &sys_reader,
                                    &expectation,
                                    false,
                                    native::now(),
                                ) {
                                    send(transition.observation);
                                    sync_watched_pid(&mut watcher, &observer);
                                }
                                retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                                continue;
                            }
                        }
                    }
                    let Some(reader) = &live_reader else { continue };
                    let result = observer.observe_listener_event(reader, &expectation, refresh || due || requested_refresh,
                        native::now(), collector_loss, |obs| {
                            let publish = || send(obs.clone());
                            if let Some(stream) = &listener_stream { stream.send_if_no_new_failure(seen_failure.get(), publish) }
                            else { publish(); Ok(()) }
                        });
                    if let Err(error) = result {
                        consecutive_transient_failures = consecutive_transient_failures.saturating_add(1);
                        if !source_changed
                            && consecutive_transient_failures < MAX_TRANSIENT_VPN_FAILURES
                            && observer.state.current_observation().is_some_and(|obs| obs.is_fresh(native::now()) && obs.source_error.is_none())
                        {
                            retry_after = Some(Instant::now() + TRANSIENT_VPN_RETRY_DELAY);
                        } else {
                            watcher.set_watched_pids(&[]);
                            if let Some(obs) = observer.invalidate_if_changed(&error.code, &expectation, native::now()) { send(obs); }
                            retry_after = Some(Instant::now() + PROCESS_INTERVAL);
                        }
                    } else {
                        consecutive_transient_failures = 0;
                        retry_after = None;
                        last_steady_check = Some(Instant::now());
                        last_route_fingerprint = read_route_fingerprint();
                        sync_watched_pid(&mut watcher, &observer);
                    }
                } else {
                    awaiting_revision = None;
                    last_steady_check = None;
                    consecutive_transient_failures = 0;
                    // Even before `VpnExpectation` is pinned (`!expectation.configured`), observe
                    // live external VPN / system-proxy / pure-TUN / direct transitions so `EgressWatch`
                    // wakes in 0ms on Darwin `network_change` while `compare_vpn` preserves its
                    // strict `vpn_expectation_unconfigured` gate.
                    if let Ok(credentials) =
                        resolve_vpn_controller_credentials(&storage, &expectation.proxy_mode)
                    {
                        let reader = HttpControllerVpnReader::new_live(
                            if expectation.proxy_mode.is_empty() {
                                "auto".into()
                            } else {
                                expectation.proxy_mode.clone()
                            },
                            credentials,
                        )
                        .with_live_kernel_tun_probe()
                        .with_listener_snapshot_result(Box::new(|timeout| {
                            let runner = super::runtime::runner()?;
                            agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(
                                runner.as_ref(),
                                timeout,
                            )
                        }));
                        if let Ok(transition) =
                            observer.observe_from_reader(&reader, &expectation, false, now)
                        {
                            send(transition.observation);
                            sync_watched_pid(&mut watcher, &observer);
                        }
                    } else {
                        let sys_reader =
                            agent_watch_runtime::vpn_observer::SystemNetworkVpnReader::new(
                                storage.clone(),
                            )
                            .with_listener_snapshot_result(Box::new(|timeout| {
                                let runner = super::runtime::runner()?;
                                agent_watch_runtime::vpn_observer::read_vpn_kernel_snapshot_checked(
                                    runner.as_ref(),
                                    timeout,
                                )
                            }));
                        if let Ok(transition) =
                            observer.observe_from_reader(&sys_reader, &expectation, false, now)
                        {
                            send(transition.observation);
                            sync_watched_pid(&mut watcher, &observer);
                        }
                    }
                    retry_after = Some(Instant::now() + Duration::from_secs(15));
                }
            }
        })
        .map_err(|_| CoreError::new("vpn_observer_worker_failed", "VPN 状态只读观察线程启动失败"))?;
    Ok((handle, wake_handle))
}

#[cfg(test)]
pub fn assemble_production_channel_stack<F>(
    storage: StateStore,
    stop: Arc<AtomicBool>,
    activate_local_interception: bool,
    run_audit: F,
) -> Result<ProductionChannelStack>
where
    F: Fn(&AsyncAuditRequest) -> Result<(Value, Value, f64)> + Send + Sync + 'static,
{
    assemble_production_channel_stack_with_vpn_reader(
        storage,
        stop,
        activate_local_interception,
        None,
        run_audit,
    )
}

#[cfg(test)]
pub fn assemble_production_channel_stack_with_vpn_reader<F>(
    storage: StateStore,
    stop: Arc<AtomicBool>,
    activate_local_interception: bool,
    custom_vpn_reader: Option<Arc<dyn VpnSourceReader>>,
    run_audit: F,
) -> Result<ProductionChannelStack>
where
    F: Fn(&AsyncAuditRequest) -> Result<(Value, Value, f64)> + Send + Sync + 'static,
{
    let diagnostics = ChannelDiagnostics::new(storage.clone());
    assemble_channel_stack_with_diagnostics(
        storage,
        stop,
        activate_local_interception,
        custom_vpn_reader,
        diagnostics,
        std::sync::mpsc::channel(),
        Arc::new(ActiveGuardState::default()),
        None,
        run_audit,
    )
}

fn assemble_channel_stack_with_diagnostics<F>(
    storage: StateStore, stop: Arc<AtomicBool>, activate_local_interception: bool,
    custom_vpn_reader: Option<Arc<dyn VpnSourceReader>>, diagnostics: ChannelDiagnostics,
    (event_tx, event_rx): (Sender<SupervisionEvent>, Receiver<SupervisionEvent>),
    active_guard: Arc<ActiveGuardState>,
    sampling_wake: Option<UnixStream>,
    run_audit: F,
) -> Result<ProductionChannelStack>
where F: Fn(&AsyncAuditRequest) -> Result<(Value, Value, f64)> + Send + Sync + 'static,
{
    let resources_dir = locate_runtime_resources_dir(&storage);
    let packaged_backend = resources_dir
        .as_deref()
        .and_then(lookup_packaged_network_backend);
    let resolved_cfg = ConfigStore {
        storage: storage.clone(),
    }
    .resolve_runtime_config_state(packaged_backend);
    let config = resolved_cfg.config.clone();
    let config_blocking_reason = resolved_cfg.blocking_reason();
    let initial_policy_version = ChannelSupervisor::compute_policy_version(&config)?;
    let boot_id = format!(
        "daemon-{}-{}",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let enforcer = Arc::new(LocalTunnelEnforcer::new(boot_id.clone()));
    enforcer.set_clock(native::now)?;
    enforcer.set_pending_admission_wait(std::time::Duration::from_secs(6))?;
    enforcer.set_diagnostics(diagnostics.clone())?;
    enforcer.set_event_store(storage.clone())?;
    enforcer.set_strict_peer_verification(activate_local_interception);

    let sandbox_registry: Option<Arc<SandboxLaunchRegistry>> = None;
    let sandbox_registration_worker: Option<agent_watch_system::ListenerWorker> = None;

    let now_ts = native::now();
    enforcer.configure_seatbelt_backend(false, now_ts)?;
    if let Some(ref reason) = config_blocking_reason {
        enforcer.record_activation_failure(reason, now_ts)?;
    }

    let _ = enforcer.publish_protocol_coverage(&storage);
    register_production_enforcer(&storage.paths.watch(), enforcer.clone());


    // Wire receipt sink: Active and closed flows immediately emit events to supervisor
    let sink_tx = event_tx.clone();
    let _ = enforcer.set_receipt_event_sink(move |receipt| {
        let received_at = native::now();
        let _ = sink_tx.send(SupervisionEvent::EnforcementReceiptArrived {
            receipt,
            received_at,
        });
    });

    let lease_watchdog = enforcer.spawn_lease_watchdog(stop.clone(), native::now)?;

    let live_production_watch = activate_local_interception && custom_vpn_reader.is_none();
    let pre_dial_gate = if live_production_watch {
        use agent_watch_runtime::egress_watch::{
            format_vpn_epoch_id, LiveEgressSnapshot, PreDialEgressGate,
        };
        use agent_watch_runtime::network_client::{NetworkClient, UreqTransport};
        let trace_probe_store = storage.clone();
        let trace_probe = Arc::new(move |proxy_url: &str| -> Result<(String, String, f64)> {
            let client = NetworkClient::new(Arc::new(UreqTransport), None)
                .map_err(|e| CoreError::new(&e.code, &e.detail))?
                .with_state_store(trace_probe_store.clone())
                .with_timeout(Duration::from_secs(3))
                .with_connect_timeout(Duration::from_millis(1500));
            let receipt = client.fast_egress_via(Some(proxy_url));
            let data = receipt
                .data
                .ok_or_else(|| CoreError::new("pre_dial_trace_failed", "拨号前出口快速核验未完成"))?;
            let ip = data["ip"]
                .as_str()
                .and_then(agent_watch_core::network::public_unicast)
                .ok_or_else(|| CoreError::new("pre_dial_trace_invalid", "拨号前出口 IP 无效"))?;
            let cc = data["country"]
                .as_str()
                .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
                .ok_or_else(|| CoreError::new("pre_dial_trace_invalid", "拨号前出口国家无效"))?
                .to_string();
            let at = data["observed_at"].as_f64().unwrap_or_else(native::now);
            Ok((ip, cc, at))
        });

        let baseline_store = storage.clone();
        let baseline_lookup =
            Arc::new(move |family: &str, expected_sid: Option<&str>| -> Option<(String, String)> {
                let spec = PolicyCatalog::family(family)?;
                let s = agent_watch_runtime::session_store::SessionStore::for_family(baseline_store.clone(), spec.id)
                    .load(native::now())
                    .ok()??;
                if !matches!(s.state, agent_watch_core::session::Phase::Active | agent_watch_core::session::Phase::Locked) {
                    return None;
                }
                if expected_sid.is_some_and(|sid| sid != s.session_id) {
                    return None;
                }
                Some((s.baseline.ip, s.baseline.country))
            });

        let ctrl_store = storage.clone();
        let ctrl_cache: Arc<std::sync::Mutex<Option<(Instant, Option<agent_watch_core::vpn::VpnEpoch>, std::result::Result<(), String>)>>> =
            Arc::new(std::sync::Mutex::new(None));
        let controller_check = Arc::new(
            move |input: &agent_watch_runtime::channel_enforcer::PreDialCheckInput|
                  -> std::result::Result<(), String> {
                if let Ok(guard) = ctrl_cache.lock() {
                    if let Some((at, ref ep, ref res)) = *guard {
                        if at.elapsed() < Duration::from_millis(80) && *ep == input.vpn_epoch {
                            return res.clone();
                        }
                    }
                }
                let cfg = ConfigStore {
                    storage: ctrl_store.clone(),
                }
                .load()
                .ok();
                let is_external = cfg.as_ref().is_some_and(|c| {
                    c.effective_vpn_source_mode()
                        == agent_watch_core::vpn_profile::VpnSourceMode::External
                });
                let result = if is_external {
                    let proxy_mode = cfg
                        .as_ref()
                        .map(|c| c.proxy_mode.as_str())
                        .unwrap_or("tag");
                    let proxy_group = cfg
                        .as_ref()
                        .map(|c| c.proxy_group.as_str())
                        .unwrap_or("");
                    let stored_obs = ctrl_store
                        .read_json(&ctrl_store.paths.base().join("vpn-observation.json"), Value::Null)
                        .ok()
                        .and_then(|v| serde_json::from_value::<agent_watch_core::vpn::VpnObservation>(v).ok());
                    match (
                        stored_obs.filter(|o| Some(&o.epoch) == input.vpn_epoch.as_ref()),
                        resolve_vpn_controller_credentials(&ctrl_store, proxy_mode).ok(),
                    ) {
                        (Some(expected_obs), Some(creds)) => {
                            agent_watch_runtime::vpn_observer::verify_controller_matches_observation(
                                creds,
                                proxy_group,
                                &expected_obs,
                            )
                        }
                        _ => Ok(()),
                    }
                } else {
                    Ok(())
                };
                if let Ok(mut guard) = ctrl_cache.lock() {
                    *guard = Some((Instant::now(), input.vpn_epoch.clone(), result.clone()));
                }
                result
            },
        );

        let drift_tx = event_tx.clone();
        let drift_store = storage.clone();
        let drift_sink = Arc::new(
            move |input: &agent_watch_runtime::channel_enforcer::PreDialCheckInput,
                  ip: &str,
                  country: &str,
                  observed_at: f64,
                  _reason: &str| {
                let cfg = ConfigStore {
                    storage: drift_store.clone(),
                }
                .load()
                .unwrap_or_default();
                let vpn_mode = match cfg.effective_vpn_source_mode() {
                    agent_watch_core::vpn_profile::VpnSourceMode::Managed => "managed".to_string(),
                    agent_watch_core::vpn_profile::VpnSourceMode::External => "external".to_string(),
                };
                let net_res = NetworkClient::new(Arc::new(UreqTransport), None);
                let meta = match net_res {
                    Ok(net) => {
                        let net = net.with_state_store(drift_store.clone());
                        agent_watch_runtime::egress_watch::resolve_ip_geo_metadata(
                            &drift_store,
                            &net,
                            Some(&input.upstream_endpoint),
                            "",
                            ip,
                            observed_at,
                        )
                    }
                    Err(_) => Default::default(),
                };
                let _ = drift_tx.send(SupervisionEvent::LiveEgressUpdated {
                    snapshot: LiveEgressSnapshot {
                        ip: ip.to_string(),
                        country: country.to_string(),
                        city: meta.city,
                        asn: meta.asn,
                        is_hosting: meta.is_hosting,
                        observed_at,
                        vpn_mode,
                        selected_node: None,
                        proxy_chain: Vec::new(),
                        context_id: None,
                        vpn_epoch_id: format_vpn_epoch_id(input.vpn_epoch.as_ref()),
                    },
                    observed_at,
                });
            },
        );

        let gate = PreDialEgressGate::with_callbacks(
            trace_probe,
            baseline_lookup,
            Some(controller_check),
            Some(drift_sink),
        );
        let gate_for_enforcer = gate.clone();
        enforcer.set_pre_dial_verifier(move |input| gate_for_enforcer.verify_before_dial(input))?;
        Some(gate)
    } else {
        None
    };

    let (vpn_observer_worker, vpn_wake_handle) =
        if activate_local_interception || custom_vpn_reader.is_some() {
            let (worker, wake) = spawn_vpn_observation_worker(
                storage.clone(),
                packaged_backend,
                stop.clone(),
                event_tx.clone(),
                lease_watchdog.thread().clone(),
                enforcer.clone(),
                pre_dial_gate.clone(),
                custom_vpn_reader,
            )?;
            (Some(worker), Some(wake))
        } else {
            (None, None)
        };

    let mihomo_stream_worker = if live_production_watch {
        if let Some(ref wake) = vpn_wake_handle {
            if let Ok(wake_clone) = wake.try_clone() {
                let stream_store = storage.clone();
                let stream_enforcer = enforcer.clone();
                let stream_gate = pre_dial_gate.clone();
                agent_watch_runtime::vpn_observer::spawn_mihomo_log_stream_watcher(
                    stop.clone(),
                    move || {
                        let cfg = ConfigStore {
                            storage: stream_store.clone(),
                        }
                        .load()
                        .ok()?;
                        if cfg.effective_vpn_source_mode()
                            != agent_watch_core::vpn_profile::VpnSourceMode::External
                        {
                            return None;
                        }
                        resolve_vpn_controller_credentials(&stream_store, &cfg.proxy_mode).ok()
                    },
                    move || {
                        let _ = stream_enforcer.set_transition_hold(
                            "mihomo_log_stream",
                            Duration::from_secs(3),
                            native::now(),
                        );
                        if let Some(ref gate) = stream_gate {
                            gate.invalidate();
                        }
                        use std::io::Write as _;
                        let _ = (&wake_clone).write(b"R");
                    },
                )
                .ok()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let (egress_watch_handle, egress_watch_worker) = if live_production_watch {
        use agent_watch_runtime::egress_watch::{
            spawn_egress_watch_worker_with_clear, ActiveUpstreamTarget, IpGeoMetadata,
        };
        use agent_watch_runtime::network_client::{NetworkClient, UreqTransport};
        let probe_store = storage.clone();
        let meta_store = storage.clone();
        let watch_tx = event_tx.clone();
        let clear_tx = event_tx.clone();
        let watch_gate = pre_dial_gate.clone();
        let drop_enforcer = enforcer.clone();
        let drop_gate = pre_dial_gate.clone();
        let drop_active = active_guard.clone();
        let direct_geo_hint: Arc<std::sync::Mutex<Option<(String, IpGeoMetadata)>>> =
            Arc::new(std::sync::Mutex::new(None));
        let direct_geo_writer = direct_geo_hint.clone();
        let direct_geo_reader = direct_geo_hint;
        let (ew_handle, ew_worker) = spawn_egress_watch_worker_with_clear(
            stop.clone(),
            None,
            move |target_endpoint: &str| {
                let client = NetworkClient::new(Arc::new(UreqTransport), None)
                    .map_err(|e| CoreError::new(&e.code, &e.detail))?
                    .with_state_store(probe_store.clone())
                    .with_timeout(Duration::from_secs(3))
                    .with_connect_timeout(Duration::from_millis(1500));
                if target_endpoint == "direct://host" {
                    return Err(CoreError::new(
                        "direct_host_probe_disabled",
                        "外部代理未确认就绪，已拒绝绕过代理裸测宿主机直连公网 IP",
                    ));
                }
                let receipt = if target_endpoint.starts_with("tun://") {
                    client.fast_egress_overseas_direct()
                } else {
                    client.fast_egress_via(Some(target_endpoint))
                };
                let data = receipt
                    .data
                    .ok_or_else(|| CoreError::new("egress_watch_trace_failed", "出口采样未完成"))?;
                let ip = data["ip"]
                    .as_str()
                    .and_then(agent_watch_core::network::public_unicast)
                    .ok_or_else(|| CoreError::new("egress_watch_trace_invalid", "出口 IP 无效"))?;
                let cc = data["country"]
                    .as_str()
                    .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
                    .ok_or_else(|| CoreError::new("egress_watch_trace_invalid", "出口国家无效"))?
                    .to_string();
                let hint_city = data
                    .get("city")
                    .or_else(|| data.get("region"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let hint_asn = agent_watch_core::slot_passport::normalize_asn(
                    data.get("asn").and_then(Value::as_str),
                );
                if hint_city.is_some() || hint_asn.is_some() {
                    if let Ok(mut guard) = direct_geo_writer.lock() {
                        *guard = Some((
                            ip.clone(),
                            IpGeoMetadata {
                                city: hint_city,
                                asn: hint_asn,
                                is_hosting: false,
                            },
                        ));
                    }
                }
                let at = data["observed_at"].as_f64().unwrap_or_else(native::now);
                Ok((ip, cc, at))
            },
            move |target: &ActiveUpstreamTarget, ip: &str, observed_at: f64| {
                let hinted = direct_geo_reader
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().filter(|(hip, _)| hip == ip).map(|(_, m)| m.clone()));
                if let Some(ref m) = hinted {
                    if m.city.is_some() && (m.asn.is_some() || target.vpn_mode == "direct") {
                        return m.clone();
                    }
                }
                let Ok(net) = NetworkClient::new(Arc::new(UreqTransport), None) else {
                    return hinted.unwrap_or_default();
                };
                let net = net.with_state_store(meta_store.clone());
                let proxy_opt = agent_watch_core::config::valid_loopback_proxy(&target.upstream_endpoint)
                    .then_some(target.upstream_endpoint.as_str());
                let mut resolved = agent_watch_runtime::egress_watch::resolve_ip_geo_metadata(
                    &meta_store,
                    &net,
                    proxy_opt,
                    target.context_id.as_deref().unwrap_or(""),
                    ip,
                    observed_at,
                );
                if let Some(h) = hinted {
                    if resolved.city.is_none() {
                        resolved.city = h.city;
                    }
                    if resolved.asn.is_none() {
                        resolved.asn = h.asn;
                    }
                }
                resolved
            },
            move |snap, target| {
                if target.vpn_mode == "direct"
                    || snap.vpn_mode == "direct"
                    || target.upstream_endpoint == "direct://host"
                {
                    return;
                }
                if agent_watch_core::config::valid_loopback_proxy(&target.upstream_endpoint) {
                    if let Some(ref gate) = watch_gate {
                        gate.record_verified_sample(
                            &target.upstream_endpoint,
                            target.vpn_epoch.as_ref(),
                            &snap.ip,
                            &snap.country,
                            snap.observed_at,
                        );
                    }
                }
                let observed_at = snap.observed_at;
                let _ = watch_tx.send(SupervisionEvent::LiveEgressUpdated {
                    snapshot: snap,
                    observed_at,
                });
            },
            move |reason| {
                let _ = clear_tx.send(SupervisionEvent::LiveEgressCleared {
                    reason: reason.to_string(),
                    observed_at: native::now(),
                });
            },
            move |reason| {
                let _ = drop_enforcer.set_transition_hold(
                    reason,
                    Duration::from_secs(3),
                    native::now(),
                );
                if let Some(ref gate) = drop_gate {
                    gate.invalidate();
                }
                drop_active.request_immediate_probe();
            },
        )?;
        (Some(Arc::new(ew_handle)), Some(ew_worker))
    } else {
        (None, None)
    };

    let (audit_req_tx, async_audit_worker) =
        ChannelSupervisor::spawn_async_audit_worker(stop.clone(), event_tx.clone(), run_audit)?;

    let mut supervisor = ChannelSupervisor::new_with_config(
        storage.clone(),
        config,
        config_blocking_reason,
        Some(enforcer.clone()),
        Some(audit_req_tx),
    )?;

    supervisor.set_diagnostics(diagnostics);
    supervisor.set_inline_receipt_clock(native::now);
    let process_disposition_worker = if activate_local_interception {
        let (dispatcher, worker) = agent_watch_runtime::process_disposition::ProcessDispositionDispatcher::start(
            storage, stop.clone(), event_tx.clone())?;
        supervisor.install_process_disposition_dispatcher(dispatcher);
        Some(worker)
    } else { None };

    let mut stack = ProductionChannelStack {
        stop,
        packaged_backend,
        enforcer,
        sandbox_registry,
        supervisor,
        event_tx,
        event_rx,
        vpn_wake_handle,
        last_vpn_refresh_signal: None,
        lease_watchdog,
        async_audit_worker,
        process_disposition_worker,
        sandbox_registration_worker,
        vpn_observer_worker,
        mihomo_stream_worker,
        egress_watch_handle,
        egress_watch_worker,
        pre_dial_gate,
        last_policy_version: Some(initial_policy_version),
        activate_local_interception,
        local_proxy_worker: None,
        target_refresh_worker: None,
        target_refresh_cancel: None,
        sampling_wake,
        backend_refresh_requested: false,
        active_guard,
        auto_adopt_handoff_seen: BTreeSet::new(),
        #[cfg(all(test, target_os = "macos"))]
        private_loopback_backend: false,
    };
    stack.reconcile_controlled_backend(now_ts)?;
    Ok(stack)
}

impl ProductionChannelStack {
    fn backend_workers_ready(&self) -> bool {
        self.supervisor.config_blocking_reason().is_none()
            && self.target_refresh_worker.as_ref().is_some_and(|worker| !worker.is_finished())
            && (!self.activate_local_interception
                || (self.sandbox_registration_worker.as_ref().is_some_and(|worker| !worker.is_finished())
                    && self.local_proxy_worker.as_ref().is_some_and(|worker| !worker.is_finished())))
    }

    fn listener_exit_notice(&self) -> impl FnOnce() + Send + 'static {
        let stop = self.stop.clone();
        let events = self.event_tx.clone();
        move || {
            if !stop.load(Ordering::Acquire) {
                // Wake the authority to check the terminated component and review live leases.
                let _ = events.send(SupervisionEvent::LeaseExpired { observed_at: native::now(), woke_from_sleep: false });
            }
        }
    }

    fn deliver_background_event(&mut self, event: SupervisionEvent) -> Result<()> {
        self.deliver_event_at(event, native::now())
    }

    #[cfg(test)]
    pub fn drain_background_events(&mut self) -> Result<()> {
        while let Ok(ev) = self.event_rx.try_recv() {
            self.deliver_background_event(ev)?;
        }
        Ok(())
    }

    /// Initial assembly and later recovery share one registry and independent component state.
    pub fn reconcile_controlled_backend(&mut self, now: f64) -> Result<()> {
        #[cfg(all(test, target_os = "macos"))]
        if self.private_loopback_backend {
            return self.reconcile_controlled_backend_with_listeners(now,
                |reg, path, stop| reg.start_registration_listener(path, stop),
                |enforcer, stop, now| enforcer.start_local_proxy_listener("127.0.0.1:0", stop, now));
        }
        self.reconcile_controlled_backend_with_listeners(now,
            |reg, path, stop| reg.start_registration_listener(path, stop),
            |enforcer, stop, now| {
                let verified = agent_watch_system::launchd_gateway::acquire_gateway_listener()
                    .map_err(|error| CoreError::new("gateway_endpoint_unverified_i03", &format!("系统托管网关不可用：{error}")))?;
                enforcer.start_verified_proxy_listener(verified, stop, now)
            })
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn start_private_loopback_backend(&mut self) -> Result<()> {
        if !super::entry_ready_fixture::is_private_fixture_home(&self.supervisor.storage.paths.home) {
            return Err(CoreError::new("fixture_home_required", "只允许为本轮自有临时目录绑定回环端口"));
        }
        self.private_loopback_backend = true;
        self.activate_local_interception = true;
        self.enforcer.set_strict_peer_verification(true);
        self.reconcile_controlled_backend(native::now())
    }

    fn synchronize_runtime_policy(&mut self, config: agent_watch_core::config::Config, now: f64) -> Result<()> {
        let version = ChannelSupervisor::compute_policy_version(&config)?;
        if self.supervisor.saved_policy_version() != &version {
            self.supervisor.handle_event(SupervisionEvent::PolicyUpdated { config, observed_at: now })?;
        }
        if let Some(reg) = &self.sandbox_registry { reg.update_policy_version(version.clone()); }
        self.last_policy_version = Some(version);
        Ok(())
    }

    fn reconcile_controlled_backend_with_listeners<R, P>(&mut self, now: f64, start_registration: R, start_proxy: P) -> Result<()>
    where R: FnOnce(&Arc<SandboxLaunchRegistry>, &std::path::Path, Arc<AtomicBool>) -> Result<agent_watch_system::ListenerWorker>,
          P: FnOnce(&Arc<LocalTunnelEnforcer>, Arc<AtomicBool>, f64) -> Result<(std::net::SocketAddr, agent_watch_system::ListenerWorker)>,
    {
        let resolved = (ConfigStore { storage: self.supervisor.storage.clone() })
            .resolve_runtime_config_state(self.packaged_backend);
        if let Some(reason) = resolved.blocking_reason() {
            self.supervisor.set_config_blocking_reason(Some(reason), now)?;
            let _ = self.enforcer.publish_protocol_coverage(&self.supervisor.storage);
            return Ok(());
        }
        self.synchronize_runtime_policy(resolved.config, now)?;
        self.supervisor.set_config_blocking_reason(None, now)?;
        let resources = locate_runtime_resources_dir(&self.supervisor.storage);
        if self.sandbox_registry.is_none() {
            let verifier = resources.as_deref().ok_or_else(|| CoreError::new("helper_manifest_missing", "缺少受控运行组件目录"))
                .and_then(|dir| build_helper_verifier_from_manifest(dir, &dir.join("watch-sandbox-launcher")));
            let verifier = match verifier {
                Ok(v) => v,
                Err(err) => {
                    self.enforcer.configure_seatbelt_backend(false, now)?;
                    self.enforcer.record_activation_failure(&err.code, now)?;
                    let _ = self.enforcer.publish_protocol_coverage(&self.supervisor.storage);
                    return Ok(());
                }
            };
            let reg = Arc::new(SandboxLaunchRegistry::new(self.enforcer.boot_id()?,
                self.supervisor.saved_policy_version().clone(), verifier, Some(self.supervisor.storage.clone())));
            let attribution_registry = Arc::clone(&reg);
            self.enforcer.set_accepted_connection_attributor(move |ctx| attribution_registry.attribute_accepted_connection(ctx, native::now()))?;
            let subtree_registry = Arc::clone(&reg);
            self.enforcer.set_dynamic_subtree_verifier(move |family, allowed, candidate| {
                subtree_registry.verifies_live_child_of_allowed(family, allowed, candidate)
            })?;
            // Retain this exact Arc even when only one listener starts successfully.
            self.sandbox_registry = Some(reg);
        }
        let reg = self.sandbox_registry.as_ref().unwrap().clone();
        self.supervisor.set_process_disposition_registry(reg.clone());
        if self.target_refresh_worker.as_ref().is_some_and(|h| h.is_finished()) {
            let _ = self.target_refresh_worker.take().unwrap().join();
        }
        if self.target_refresh_worker.is_none() {
            let (worker, cancel) = spawn_target_refresh_worker(
                self.supervisor.storage.clone(),
                resources,
                reg.clone(),
                self.stop.clone(),
                self.event_tx.clone(),
                self.sampling_wake.as_ref().and_then(|s| s.try_clone().ok()),
            )?;
            self.target_refresh_worker = Some(worker);
            self.target_refresh_cancel = Some(cancel);
        }
        let mut component_error = None;
        if self.activate_local_interception {
            if self.sandbox_registration_worker.as_ref().is_some_and(|h| h.is_finished()) {
                let _ = self.sandbox_registration_worker.take().unwrap().join();
            }
            if self.local_proxy_worker.as_ref().is_some_and(|h| h.is_finished()) {
                let _ = self.local_proxy_worker.take().unwrap().join();
            }
            if self.sandbox_registration_worker.is_none() {
                match start_registration(&reg, &default_registration_socket_path(&self.supervisor.storage.paths.watch()), self.stop.clone()) {
                    Ok(worker) => {
                        worker.on_exit(self.listener_exit_notice());
                        self.sandbox_registration_worker = Some(worker);
                    }
                    Err(err) => component_error = Some(err.code),
                }
            }
            if self.local_proxy_worker.is_none() {
                match start_proxy(&self.enforcer, self.stop.clone(), now) {
                    Ok((_, worker)) => {
                        worker.on_exit(self.listener_exit_notice());
                        self.local_proxy_worker = Some(worker);
                    }
                    Err(err) => component_error = Some(err.code),
                }
            }
        }
        let components_ready = self.sandbox_registration_worker.as_ref().is_some_and(|worker| !worker.is_finished())
            && self.local_proxy_worker.as_ref().is_some_and(|worker| !worker.is_finished());
        reg.set_gateway_endpoint_protection(self.enforcer.gateway_endpoint_protection()?);
        // The kernel attribution callback was installed on this same registry
        // above. Individual connections still require their own live evidence.
        let report = reg.identity_report(true, components_ready, true);
        let sandbox_ready = self.apply_backend_identity_gate(&report, components_ready, now)?;
        if let Some(code) = component_error { self.enforcer.record_activation_failure(&code, now)?; }
        let _ = self.enforcer.publish_protocol_coverage(&self.supervisor.storage);
        // Configuration/registration metadata is not an execution receipt or an applied policy.
        reg.publish_runtime_state(self.supervisor.saved_policy_version(), self.enforcer.local_proxy_port(),
            components_ready, components_ready && sandbox_ready && self.enforcer.sandbox_ready()?, &report, now)?;
        Ok(())
    }

    fn apply_backend_identity_gate(
        &self, report: &agent_watch_runtime::sandbox_launch::SandboxGatewayIdentityReport,
        _components_ready: bool, now: f64,
    ) -> Result<bool> {
        #[cfg(all(test, target_os = "macos"))]
        if self.private_loopback_backend {
            // The loopback fixture substitutes only for the broker boundary.
            // Keep the actual identity report; it still lacks I03 proof.
            self.enforcer.configure_seatbelt_backend(_components_ready, now)?;
            return self.enforcer.sandbox_ready();
        }
        self.enforcer.configure_seatbelt_backend_with_identity_gate(report, now)
    }

    fn deliver_event_at(&mut self, mut event: SupervisionEvent, delivered_at: f64) -> Result<()> {
        if matches!(&event, SupervisionEvent::PolicyUpdated { .. } | SupervisionEvent::ExecutorRestarted { .. }) {
            self.backend_refresh_requested = true;
        }
        if let SupervisionEvent::ProcessInventoryUpdated { family, desktops, processes, .. } = &mut event {
            if let Some(reg) = &self.sandbox_registry {
                let auto_adopt = self.supervisor.config().auto_adopt_desktop_for_family(family);
                let verified_tokens = reg.verified_family_tokens(family, delivered_at);
                // Prune snapshot entries that belonged to a sandboxed instance and already
                // exited in the kernel between sampler capture and `deliver_event_at`, so normal
                // shutdown never flashes `unmanaged_existing_processes` or dead-PID receipts.
                let mut exited_sandbox_pids = std::collections::BTreeSet::new();
                processes.retain(|token| {
                    let keep = verified_tokens
                        .iter()
                        .any(|verified| verified.same_verified_kernel_identity(token))
                        || !reg.is_exited_sandbox_family_snapshot_token(
                            family,
                            token,
                            delivered_at,
                        );
                    if !keep {
                        exited_sandbox_pids.insert((
                            token.pid,
                            token.start_seconds,
                            token.start_microseconds,
                        ));
                    }
                    keep
                });
                if !exited_sandbox_pids.is_empty() {
                    desktops.retain(|(d, _, _)| {
                        !exited_sandbox_pids.contains(&(
                            d.pid,
                            d.start_seconds,
                            d.start_microseconds,
                        ))
                    });
                }
                for verified in &verified_tokens {
                    if !processes
                        .iter()
                        .any(|existing| existing.same_verified_kernel_identity(verified))
                    {
                        processes.push(verified.clone());
                    }
                    if verified.role == agent_watch_core::processes::ProcessRole::DesktopMain
                        && !desktops.iter().any(|(d, _, _)| {
                            d.pid == verified.pid
                                && d.start_seconds == verified.start_seconds
                                && d.start_microseconds == verified.start_microseconds
                        })
                    {
                        desktops.push((
                            agent_watch_core::session::Desktop {
                                pid: verified.pid,
                                start_seconds: verified.start_seconds,
                                start_microseconds: verified.start_microseconds,
                            },
                            true,
                            format!(
                                "u{}:{}:{}",
                                verified.uid, verified.start_seconds, verified.start_microseconds
                            ),
                        ));
                    }
                }
                let mut protected_pids: Vec<u32> = processes
                    .iter()
                    .filter(|token| {
                        verified_tokens
                            .iter()
                            .any(|verified| verified.same_verified_kernel_identity(token))
                    })
                    .map(|t| t.pid)
                    .collect();
                protected_pids.sort_unstable();
                protected_pids.dedup();
                if auto_adopt && self.activate_local_interception {
                    let now_whole_sec = if delivered_at.is_finite() && delivered_at > 0.0 {
                        delivered_at as u64
                    } else {
                        0
                    };
                    let foreground_launch_busy = self.supervisor.storage.lock("launch", None).is_err()
                        || self.supervisor.storage.lock("operation", None).is_err();
                    if !foreground_launch_busy {
                        for (desktop, _is_main, _) in desktops {
                            if protected_pids.contains(&desktop.pid) {
                                continue;
                            }
                            // Give newly spawned processes a 4-second grace window to finish
                            // `watch-sandbox-launcher` registration before assuming an unmanaged Dock launch.
                            if now_whole_sec > 0
                                && now_whole_sec.saturating_sub(desktop.start_seconds) < 4
                            {
                                continue;
                            }
                            let key = (desktop.pid, desktop.start_seconds, desktop.start_microseconds);
                            if !self.auto_adopt_handoff_seen.insert(key) {
                                continue;
                            }
                            if self.auto_adopt_handoff_seen.len() > 128 {
                                self.auto_adopt_handoff_seen.clear();
                                self.auto_adopt_handoff_seen.insert(key);
                            }
                            let store_for_handoff = self.supervisor.storage.clone();
                            let home_dir = store_for_handoff.paths.home.clone();
                            let family_owned = family.clone();
                            let desktop_copy = desktop.clone();
                            let _ = thread::Builder::new()
                                .name("auto-adopt-handoff".into())
                                .spawn(move || {
                                    if store_for_handoff.lock("launch", None).is_err()
                                        || store_for_handoff.lock("operation", None).is_err()
                                    {
                                        return;
                                    }
                                    let Some(identity) = agent_watch_system::inspect_process_identity(desktop_copy.pid) else {
                                        return;
                                    };
                                    if identity.start_seconds != desktop_copy.start_seconds
                                        || identity.start_microseconds != desktop_copy.start_microseconds
                                    {
                                        return;
                                    }
                                    let target_flag = if family_owned == "claude" {
                                        "claude-desktop"
                                    } else if family_owned == "antigravity" {
                                        if identity
                                            .executable_path
                                            .to_ascii_lowercase()
                                            .contains("antigravity ide.app")
                                        {
                                            "antigravity-ide"
                                        } else {
                                            "antigravity-desktop"
                                        }
                                    } else if identity.executable_path.to_ascii_lowercase().contains("codex.app") {
                                        "codex-desktop"
                                    } else {
                                        "chatgpt-desktop"
                                    };
                                    let descendants: Vec<_> =
                                        agent_watch_system::list_descendant_pids(
                                            &[identity.pid],
                                            identity.uid,
                                        )
                                        .into_iter()
                                        .filter_map(agent_watch_system::inspect_process_identity)
                                        .filter(|c| c.uid == identity.uid)
                                        .collect();
                                    let signal = agent_watch_system::terminate_bound_process(&identity);
                                    if !matches!(
                                        signal,
                                        agent_watch_system::BoundSignalResult::Sent
                                            | agent_watch_system::BoundSignalResult::AlreadyExited
                                    ) {
                                        return;
                                    }
                                    let wait_until = Instant::now() + Duration::from_secs(3);
                                    while !agent_watch_system::bound_lifetime_exited(&identity) {
                                        if Instant::now() >= wait_until {
                                            return;
                                        }
                                        thread::sleep(Duration::from_millis(50));
                                    }
                                    let helper_deadline = Instant::now() + Duration::from_secs(2);
                                    while !descendants
                                        .iter()
                                        .all(agent_watch_system::bound_lifetime_exited)
                                        && Instant::now() < helper_deadline
                                    {
                                        thread::sleep(Duration::from_millis(50));
                                    }
                                    if store_for_handoff.lock("launch", None).is_err() {
                                        return;
                                    }
                                    if let Ok(engine) = std::env::current_exe() {
                                        let _ = std::process::Command::new(engine)
                                            .env_remove("CW_NATIVE_LISTENER_STREAM")
                                            .env_remove("CW_NATIVE_LISTENER_SOCKET")
                                            .env_remove("CW_NATIVE_LISTENER_SUPERVISOR_PID")
                                            .args([
                                                "launch",
                                                "--home",
                                                &home_dir.to_string_lossy(),
                                                "--target",
                                                target_flag,
                                                "--apply",
                                            ])
                                            .stdin(std::process::Stdio::null())
                                            .stdout(std::process::Stdio::null())
                                            .stderr(std::process::Stdio::null())
                                            .status();
                                    }
                                });
                        }
                    }
                }
                let mut unprotected_pids: Vec<u32> = processes.iter()
                    .filter(|t| !protected_pids.contains(&t.pid)).map(|t| t.pid).collect();
                unprotected_pids.sort_unstable();
                unprotected_pids.dedup();
                // All identities from the verified inventory enter supervision.
                // Sandbox registration determines gateway coverage only.
                let id_report = reg.identity_report(true, true, true);
                self.supervisor.set_family_unmanaged_pids(family, unprotected_pids.clone(), delivered_at);
                self.supervisor.set_family_coverage_scope(family, Some(BackendCoverageScope {
                    backend: NetworkBackendKind::Seatbelt, configured_entries: vec![family.to_owned()],
                    protected_pids, unprotected_pids,
                    uncovered_boundaries: vec!["unmanaged_existing_processes".into(),
                        "direct_launch_outside_controlled_entry".into()],
                    server_identity_verified: id_report.gateway_server_identity_verified,
                    gateway_endpoint_protection_verified: id_report.gateway_endpoint_protection_verified,
                    gateway_endpoint_protection_method: id_report.gateway_endpoint_protection_method,
                }), delivered_at);
            }
        }
        let prev_vpn_epoch = self.supervisor.latest_vpn_observation().map(|o| o.epoch.clone());
        let prev_vpn_healthy = self.supervisor.latest_vpn_observation().is_some_and(|o| o.source_error.is_none());
        let clears_hold = matches!(
            &event,
            SupervisionEvent::VpnObservationUpdated { .. }
                | SupervisionEvent::VpnObservationUnavailable { .. }
                | SupervisionEvent::LiveEgressUpdated { .. }
                | SupervisionEvent::LiveEgressCleared { .. }
                | SupervisionEvent::EnvironmentUpdated { .. }
        );
        let trigger_hint = matches!(
            &event,
            SupervisionEvent::PolicyUpdated { .. }
                | SupervisionEvent::NetworkContextChanged { .. }
                | SupervisionEvent::ExecutorRestarted { .. }
                | SupervisionEvent::LeaseExpired { woke_from_sleep: true, .. }
        );
        self.supervisor.handle_queued_event(event, delivered_at)?;
        if clears_hold {
            let _ = self.enforcer.clear_transition_hold();
        }
        let next_vpn_epoch = self.supervisor.latest_vpn_observation().map(|o| o.epoch.clone());
        let next_vpn_healthy = self.supervisor.latest_vpn_observation().is_some_and(|o| o.source_error.is_none());
        let vpn_changed = next_vpn_epoch != prev_vpn_epoch || next_vpn_healthy != prev_vpn_healthy;
        if vpn_changed {
            if let Some(ref gate) = self.pre_dial_gate {
                gate.invalidate();
            }
        }
        let mut clear_stale_managed_egress = false;
        if let Some(ref ew) = self.egress_watch_handle {
            use agent_watch_runtime::egress_watch::ActiveUpstreamTarget;
            use agent_watch_runtime::vpn_observer::{
                resolve_effective_probe_route_nonblocking, EffectiveProbeRoute,
            };
            let cfg = self.supervisor.config();
            let obs = self.supervisor.latest_vpn_observation();
            let epoch = obs.map(|o| o.epoch.clone());
            let target = match resolve_effective_probe_route_nonblocking(&self.supervisor.storage, cfg, obs) {
                EffectiveProbeRoute::ManagedProxy {
                    endpoint,
                    selected_node,
                } => Some(ActiveUpstreamTarget {
                    upstream_endpoint: endpoint,
                    vpn_mode: "managed".into(),
                    selected_node,
                    proxy_chain: obs
                        .and_then(|o| o.proxy_chain.known().cloned())
                        .unwrap_or_default(),
                    context_id: None,
                    vpn_epoch: epoch,
                }),
                EffectiveProbeRoute::ManagedInactiveFailClosed { .. }
                | EffectiveProbeRoute::DirectHost => {
                    clear_stale_managed_egress = self.supervisor.latest_live_egress().is_some();
                    None
                }
                EffectiveProbeRoute::ExternalProxy {
                    endpoint,
                    selected_node,
                    proxy_chain,
                } => Some(ActiveUpstreamTarget {
                    upstream_endpoint: endpoint,
                    vpn_mode: "external".into(),
                    selected_node,
                    proxy_chain,
                    context_id: None,
                    vpn_epoch: epoch,
                }),
                EffectiveProbeRoute::ExternalPureTun { interface } => Some(ActiveUpstreamTarget {
                    upstream_endpoint: format!("tun://{interface}"),
                    vpn_mode: "external".into(),
                    selected_node: Some(format!("TUN ({interface})")),
                    proxy_chain: Vec::new(),
                    context_id: None,
                    vpn_epoch: epoch,
                }),
            };
            ew.update_target(target, trigger_hint || vpn_changed);
        }
        if clear_stale_managed_egress {
            self.supervisor.handle_queued_event(
                SupervisionEvent::LiveEgressCleared {
                    reason: "managed_vpn_inactive".into(),
                    observed_at: delivered_at,
                },
                delivered_at,
            )?;
        }
        let families_added = self.active_guard.update_families(self.supervisor.active_managed_families());
        if trigger_hint || vpn_changed || families_added {
            self.active_guard.request_immediate_probe();
        }
        if self.supervisor.needs_proactive_vpn_refresh(delivered_at) {
            self.request_vpn_refresh_now();
        }
        Ok(())
    }

    fn request_vpn_refresh_now(&mut self) {
        const MIN_ON_DEMAND_VPN_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
        if self
            .last_vpn_refresh_signal
            .is_some_and(|at| at.elapsed() < MIN_ON_DEMAND_VPN_REFRESH_INTERVAL)
        {
            return;
        }
        if let Some(stream) = self.vpn_wake_handle.as_mut() {
            use std::io::Write;
            if stream.write(b"R").is_ok() {
                self.last_vpn_refresh_signal = Some(Instant::now());
            }
        }
    }

    /// Production authority loop: slow network/process reads and guard_ticks
    /// live on a separate collector thread. Deadlines and VPN updates never wait
    /// for that thread to finish a round.
    fn run_authority_loop(
        &mut self, stop: &AtomicBool,
        worker_finished: impl Fn() -> bool,
        producer: Option<&agent_watch_core::processes::Identity>,
    ) -> Result<()> {
        let mut next_reconcile = (!self.backend_workers_ready()).then(|| Instant::now() + PROCESS_INTERVAL);
        let mut backend_retry = PROCESS_INTERVAL;
        let mut reviewed_at = None;
        let mut retry_review = None;
        let mut next_heartbeat = producer.map(|_| Instant::now());
        let mut last_proactive_egress_request: Option<Instant> = None;
        let pulse_event = |event: &SupervisionEvent| matches!(event,
            SupervisionEvent::VpnObservationUpdated { .. } | SupervisionEvent::VpnObservationUnavailable { .. }
            | SupervisionEvent::PolicyUpdated { .. } | SupervisionEvent::ExecutorRestarted { .. });
        while !stop.load(Ordering::Acquire) {
            if worker_finished() {
                return Err(CoreError::new("guard_collector_failed", "保护采集线程已退出"));
            }
            // Bound each drain so an event burst cannot starve lease checks.
            // Preserve the former loop's fail-closed/retry behavior on a bad
            // state read instead of terminating every background worker.
            for _ in 0..64 {
                let Ok(event) = self.event_rx.try_recv() else { break; };
                if producer.is_some() && pulse_event(&event) { next_heartbeat = Some(Instant::now()); }
                let result = self.deliver_background_event(event);
                self.retain_authority_after_error(result)?;
            }
            // Only authority progress renews the service pulse. Collector
            // receipts and permissions keep their independent observation times.
            if let Some(producer) = producer.filter(|_| next_heartbeat.is_some_and(|at| Instant::now() >= at)) {
                agent_watch_runtime::services::record_guard_heartbeat(&self.supervisor.storage, producer, native::now())?;
                next_heartbeat = Some(Instant::now() + agent_watch_runtime::macos::GUARD_SERVICE_PULSE_MAX_AGE * 2 / 3);
            }
            let now = native::now();
            if self
                .supervisor
                .next_proactive_egress_renewal_at()
                .is_some_and(|due| now >= due)
                && last_proactive_egress_request
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(30))
            {
                self.active_guard.request_immediate_probe();
                if let Some(ref mut wake) = self.sampling_wake {
                    use std::io::Write;
                    let _ = wake.write(&[1]);
                }
                last_proactive_egress_request = Some(Instant::now());
            }
            let rollback = reviewed_at.is_some_and(|at| now < at);
            let due = reviewed_at.and_then(|at| self.supervisor.next_evidence_deadline(at));
            if reviewed_at.is_none() || rollback || due.is_some_and(|at| now >= at)
                || retry_review.is_some_and(|at| Instant::now() >= at) {
                let result = self.deliver_background_event(SupervisionEvent::LeaseExpired {
                    observed_at: now, woke_from_sleep: rollback,
                });
                retry_review = result.is_err().then(|| Instant::now() + PROCESS_INTERVAL);
                self.retain_authority_after_error(result)?;
                reviewed_at = Some(now);
            }
            let backend_due = next_reconcile.map_or_else(|| !self.backend_workers_ready(), |at| Instant::now() >= at);
            if !stop.load(Ordering::Acquire) && (self.backend_refresh_requested || backend_due) {
                if self.backend_refresh_requested { backend_retry = PROCESS_INTERVAL; }
                self.backend_refresh_requested = false;
                let result = self.reconcile_controlled_backend(native::now());
                let failed = result.is_err();
                self.retain_authority_after_error(result)?;
                let receipt_lifetime = Duration::from_secs_f64(agent_watch_core::channel::MAX_ENFORCEMENT_RECEIPT_AGE);
                next_reconcile = if !failed && self.backend_workers_ready() {
                    backend_retry = PROCESS_INTERVAL;
                    None
                } else {
                    let at = Instant::now() + backend_retry;
                    backend_retry = (backend_retry * 2).min(receipt_lifetime);
                    Some(at)
                };
            }
            let mut wait = [next_reconcile, next_heartbeat, retry_review].into_iter().flatten().min()
                .map(|at| at.saturating_duration_since(Instant::now()));
            if let Some(at) = reviewed_at.and_then(|last| self.supervisor.next_evidence_deadline(last)) {
                let due = Duration::from_secs_f64((at - native::now()).max(0.0));
                wait = Some(wait.map_or(due, |budget| budget.min(due)));
            }
            if let Some(egress_due_at) = self.supervisor.next_proactive_egress_renewal_at() {
                let cooldown_floor = last_proactive_egress_request
                    .map(|t| Duration::from_secs(30).saturating_sub(t.elapsed()))
                    .unwrap_or(Duration::ZERO);
                let due = Duration::from_secs_f64((egress_due_at - native::now()).max(0.0))
                    .max(cooldown_floor);
                wait = Some(wait.map_or(due, |budget| budget.min(due)));
            }
            let received = match wait {
                Some(wait) => self.event_rx.recv_timeout(wait),
                None => self.event_rx.recv().map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
            };
            match received {
                Ok(event) => {
                    if stop.load(Ordering::Acquire) { break; }
                    if producer.is_some() && pulse_event(&event) { next_heartbeat = Some(Instant::now()); }
                    let result = self.deliver_background_event(event);
                    self.retain_authority_after_error(result)?;
                },
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {},
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) =>
                    return Err(CoreError::new("supervision_channel_closed", "保护事件通道已关闭")),
            }
        }
        Ok(())
    }

    fn retain_authority_after_error(&self, result: Result<()>) -> Result<()> {
        if result.is_err() {
            let now = native::now();
            for family in PolicyCatalog::families() {
                self.enforcer.revoke_family(family.id, "authority_evidence_unavailable", now)?;
            }
        }
        Ok(())
    }

    /// Tests supply observation inputs to the actual authority ingestion path.
    #[cfg(test)]
    pub(crate) fn step_with_observations(&mut self, observations: Vec<SupervisionEvent>, now: f64) -> Result<ChannelMonitorSnapshot> {
        self.drain_background_events()?;
        self.reconcile_controlled_backend(now)?;
        for observation in observations { self.deliver_event_at(observation, now)?; }
        self.drain_background_events()?;
        Ok(self.supervisor.snapshot(now))
    }

    #[cfg(test)]
    pub fn wait_or_drain(&mut self, deadline: Instant, stop: &AtomicBool) {
        while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
            let wait_for = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100));
            match self.event_rx.recv_timeout(wait_for) {
                Ok(ev) => {
                    let _ = self.deliver_background_event(ev);
                    let _ = self.drain_background_events();
                    break;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    thread::sleep(wait_for);
                }
            }
        }
    }

    pub fn shutdown(self) {
        // The guard loop can leave on error while the daemon is still alive.
        // Signal the owned workers before joining; callers need not do it first.
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = &self.sandbox_registration_worker { worker.cancel(); }
        if let Some(worker) = &self.local_proxy_worker { worker.cancel(); }
        self.lease_watchdog.thread().unpark();
        let now = native::now();
        for family in PolicyCatalog::families() {
            let _ = self.enforcer.revoke_family(family.id, "daemon_shutdown", now);
        }
        unregister_production_enforcer(&self.supervisor.storage.paths.watch());
        drop(self.supervisor);
        let _ = self.lease_watchdog.join();
        let _ = self.async_audit_worker.join();
        if let Some(worker) = self.process_disposition_worker { let _ = worker.join(); }
        if let Some(worker) = self.sandbox_registration_worker { let _ = worker.join(); }
        if let Some(worker) = self.local_proxy_worker { let _ = worker.join(); }
        drop(self.target_refresh_cancel);
        if let Some(worker) = self.target_refresh_worker { let _ = worker.join(); }
        drop(self.vpn_wake_handle);
        if let Some(worker) = self.vpn_observer_worker { let _ = worker.join(); }
        if let Some(worker) = self.mihomo_stream_worker { let _ = worker.join(); }
        if let Some(ref ew) = self.egress_watch_handle { ew.request_immediate_probe(); }
        drop(self.egress_watch_handle);
        if let Some(worker) = self.egress_watch_worker { let _ = worker.join(); }
    }
}

/// `PROCESS_INTERVAL` rounds of continuous degradation before the user is
/// interrupted (15 × 2 s ≈ 30 s).
const SUSTAINED_SAMPLING_ROUNDS: u32 = 15;
/// While an outage continues, remind at most once per half hour.
const SAMPLING_QUIET: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
struct ProtectionNoticeGate {
    incidents: std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)>,
}
impl ProtectionNoticeGate {
    fn pending(&mut self, receipt: &Value) -> Vec<(String, String, String)> {
        let rows: Vec<&Value> = receipt["families"].as_array()
            .map(|v| v.iter().collect()).unwrap_or_else(|| vec![receipt]);
        let mut pending = Vec::new();
        for row in rows {
            let family = row["family"].as_str().unwrap_or("claude");
            if PolicyCatalog::family(family).is_none() { continue; }
            if row["status"] == "disabled" || row["channel_supervision"]["verdict"] == "forwarding_verified" {
                self.incidents.remove(family);
                continue;
            }
            if !matches!(row["action"].as_str(), Some("close-desktop" | "disconnect-channel"
                | "disconnect-and-force-quit" | "disconnect-and-partial-force-quit")) { continue; }
            let reason = row["channel_permit"]["reason_code"].as_str()
                .or_else(|| row["session_guard"]["reason"]["code"].as_str()).unwrap_or("unknown");
            let cause = if matches!(reason, "vpn_observation_stale" | "vpn_observation_unknown") {
                "VPN 观测证据暂不可确认"
            } else if reason == "permit_lease_expired" { "通道许可已到期" }
            else { "保护条件未满足" };
            let verdict = row["channel_supervision"]["verdict"].as_str().unwrap_or("unconfirmed");
            let (outcome, result) = if row["process_execution_state"] == "partially_terminated" {
                ("partially_terminated", "部分进程已退出，其余进程的处置尚未确认")
            } else if row["process_preserved"] == false
                && matches!(row["process_execution_state"].as_str(), Some("confirmed" | "already_exited")) {
                ("terminated", "已确认进程退出")
            } else if verdict == "isolated_keep_process" {
                ("blocked", "通道已确认阻断，进程保留")
            } else if verdict == "pending_isolation" {
                ("pending", "已请求阻断，等待执行结果")
            } else { ("unconfirmed", "当前执行结果待核验") };
            // Command numbers and observation times are not new incidents.
            let reason_key = if reason.starts_with("vpn_observation_") { "vpn_observation_unavailable" } else { reason };
            let incident = json!([row["channel_permit"]["session_id"], reason_key]).to_string();
            if self.incidents.get(family).is_some_and(|(prior, seen)| prior == &incident && seen.contains(outcome)) {
                continue;
            }
            let key = json!([incident, outcome]).to_string();
            let name = if family == "claude" { "Claude" } else { "ChatGPT / Codex" };
            pending.push((family.into(), key, format!("{name}：{cause}；{result}。")));
        }
        pending
    }
    fn accept(&mut self, pending: Vec<(String, String, String)>) {
        for (family, key, _) in pending {
            let (incident, outcome): (String, String) = serde_json::from_str(&key).expect("internal incident key");
            let entry = self.incidents.entry(family).or_default();
            if entry.0 != incident { entry.0 = incident; entry.1.clear(); }
            entry.1.insert(outcome);
        }
    }
}
/// Stable identity of a non-empty evidence set.
///
/// `None` means "nothing to report". Two equal signatures describe the same
/// standing fact, so the owner reports it once instead of once per sampling
/// round.
#[cfg(test)]
fn evidence_signature(rows: &Value) -> Option<String> {
    let rows = rows.as_array()?;
    if rows.is_empty() {
        return None;
    }
    Some(Value::Array(rows.clone()).to_string())
}

/// Deduplicated `(pid, category)` signature for sensitive-directory alerts so
/// opening/closing individual FD numbers within an already-reported `(pid, category)`
/// does not re-trigger alert notifications every round.
fn sensitive_files_signature(rows: &Value) -> Option<String> {
    let rows = rows.as_array()?;
    if rows.is_empty() {
        return None;
    }
    let pairs: std::collections::BTreeSet<(u64, &str)> = rows
        .iter()
        .filter_map(|r| Some((r["pid"].as_u64()?, r["category"].as_str().unwrap_or(""))))
        .collect();
    if pairs.is_empty() {
        return None;
    }
    Some(serde_json::to_string(&pairs).ok()?)
}

/// A process inventory has no reliable global launch notification for CLI
/// processes. Keep its existing evidence budget, wake early on route changes,
/// and wake immediately when a sandboxed process registers or gets attributed.
fn wait_for_sampling_event(watcher: &mut NetworkEventWatcher, mut frames: Option<&mut UnixStream>,
    mut sampling_wake: Option<&mut UnixStream>,
    source: Option<&agent_watch_runtime::native_listener::ListenerStream>, last_revision: &mut u64,
    requested: &mut Option<u64>, mut deadline: Instant, stop: &AtomicBool, shutdown: &UnixStream) -> Result<bool> {
    use std::io::Read;
    let mut network_changed = false;
    while !stop.load(Ordering::Acquire) {
        let pending = source.map(|s| s.wait_for_revision(0, Duration::ZERO)).transpose()?
            .is_some_and(|revision| revision > *last_revision);
        let source_deadline = source.map(|s| s.pending_sample_deadline()).transpose()?.flatten();
        let wake_at = source_deadline.map_or(deadline, |at| at.min(deadline));
        let timeout = if pending { Duration::ZERO } else { wake_at.saturating_duration_since(Instant::now()) };
        let mut readers = vec![shutdown.as_fd()];
        let frames_index = frames.as_ref().map(|fd| {
            readers.push(fd.as_fd());
            readers.len() - 1
        });
        let wake_index = sampling_wake.as_ref().map(|fd| {
            readers.push(fd.as_fd());
            readers.len() - 1
        });
        let (events, ready) = watcher.wait_with_readers(timeout, &readers);
        if ready == Some(0) || stop.load(Ordering::Acquire) { break; }
        if frames_index.is_some() && ready == frames_index {
            if let Some(stream) = &mut frames { let _ = stream.read(&mut [0; 256]); }
        }
        if wake_index.is_some() && ready == wake_index {
            if let Some(stream) = &mut sampling_wake { let _ = stream.read(&mut [0; 256]); }
            break;
        }
        let change = events.iter().any(|event| {
            !matches!(event, NetworkEventKind::Timeout)
                && !matches!(
                    event,
                    NetworkEventKind::DarwinNotification(name)
                        if name == agent_watch_system::network_events::CHANNEL_UPDATE_NOTIFICATION
                )
        });
        network_changed |= change;
        let expired = Instant::now() >= deadline;
        let Some(source) = source else {
            if change || expired { break; }
            continue;
        };
        source.pending_sample_deadline()?;
        let revision = source.wait_for_revision(0, Duration::ZERO)?;
        let demand = change || (expired && requested.is_none() && revision == *last_revision);
        if demand {
            // A frame coalesced with a route change predates that change.
            // Even a disconnected source must reconnect and capture again.
            *requested = Some(revision + 1);
            *requested = Some(source.request_sample()?);
            deadline = Instant::now() + Duration::from_secs_f64(agent_watch_runtime::process_disposition::INTENT_TTL / 2.0);
        }
        if let Some((at, error)) = source.failure_since(*last_revision) {
            *last_revision = at;
            if at == revision && requested.is_none_or(|required| at >= required) {
                // This request produced an unavailable listener observation. The
                // listener reader exposes its error, while independent process and
                // network sources still need a normal, separately verified round.
                *requested = None;
                break;
            }
            return Err(error);
        }
        if revision > *last_revision {
            *last_revision = revision;
            if requested.is_none_or(|required| revision >= required) {
                *requested = None;
                break;
            }
        }
        if expired && !demand {
            return Err(CoreError::new("native_observation_unavailable", "等待新的原生监听采样超时"));
        }
    }
    Ok(network_changed)
}

// An online baseline can take much longer than a guard heartbeat interval.
// Collect it independently so login/reboot cannot stall the guard worker.
fn spawn_baseline<F>(stop: Arc<AtomicBool>, mut collect: F) -> Result<thread::JoinHandle<()>>
where
    F: FnMut() -> Result<bool> + Send + 'static,
{
    thread::Builder::new()
        .name("claude-environment-baseline".into())
        .spawn(move || {
            for _ in 0..3 {
                if stop.load(Ordering::Acquire) || collect().is_ok() {
                    break;
                }
            }
        })
        .map_err(|_| CoreError::new("baseline_start_failed", "后台环境采样线程无法启动"))
}
// Discovery reads application metadata and may hash executable contents. It
// must never hold the process/proxy publisher or the risk loop behind its lock.
// The owner also cancels/joins on early daemon errors, not just normal shutdown.
struct DiscoveryWorker {
    discovery: agent_watch_runtime::target_discovery::DiscoveryHandle,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl DiscoveryWorker {
    fn start<R: agent_watch_runtime::commands::ReadRunner + Send + Sync + 'static>(
        discovery: agent_watch_runtime::target_discovery::DiscoveryHandle,
        runner: R,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        let mut requests = discovery.subscribe_background_requests()
            .map_err(|_| CoreError::new("discovery_worker_failed", "应用发现变更通知通道无法启动"))?;
        discovery.cancel_pending_when(stop.clone());
        discovery.enable_background_observation();
        let cancelled = stop.clone();
        let worker_handle = discovery.clone();
        let worker = thread::Builder::new().name("watch-installation-discovery".into()).spawn(move || {
            use std::io::Read;
            let mut watcher = NetworkEventWatcher::new(&[]);
            let mut inputs = worker_handle.background_watch_paths();
            watcher.set_watched_files(inputs.clone());
            let mut last_incomplete_revision: Option<String> = None;
            let mut incomplete_streak: u32 = 0;
            while !cancelled.load(Ordering::Acquire) {
                let started = Instant::now();
                let snapshot = worker_handle.refresh(&runner, native::now());
                let updated = worker_handle.background_watch_paths();
                if inputs != updated {
                    watcher.set_watched_files(updated.clone());
                    inputs = updated;
                }
                let maximum_age = if snapshot.complete {
                    last_incomplete_revision = None;
                    incomplete_streak = 0;
                    agent_watch_runtime::target_discovery::APPLICATION_REGISTRY_MAX_AGE
                } else {
                    if last_incomplete_revision.as_deref() == Some(snapshot.revision.as_str()) {
                        incomplete_streak = incomplete_streak.saturating_add(1).min(4);
                    } else {
                        last_incomplete_revision = Some(snapshot.revision.clone());
                        incomplete_streak = 0;
                    }
                    PROCESS_INTERVAL
                        .saturating_mul(1u32 << incomplete_streak)
                        .min(agent_watch_runtime::target_discovery::APPLICATION_REGISTRY_MAX_AGE)
                };
                let (events, ready) = watcher.wait_with_readers(maximum_age.saturating_sub(started.elapsed()), &[requests.as_fd()]);
                if events.iter().any(|event| !matches!(event, NetworkEventKind::Timeout)) || ready.is_some() {
                    last_incomplete_revision = None;
                    incomplete_streak = 0;
                }
                if ready.is_some() {
                    let mut bytes = [0; 1024];
                    while let Ok(n) = requests.read(&mut bytes) {
                        if n == 0 { return; }
                    }
                }
            }
        }).map_err(|_| CoreError::new("discovery_worker_failed", "应用发现工作线程无法启动"))?;
        Ok(Self { discovery, stop, worker: Some(worker) })
    }
}
impl Drop for DiscoveryWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.discovery.request_background_refresh();
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

fn ensure_default_auto_update_enabled<R, T, M>(
    store: &StateStore,
    host: &mut agent_watch_runtime::macos::Macos<R, T, M>,
) where
    R: agent_watch_runtime::commands::ReadRunner,
    T: agent_watch_runtime::network_client::Transport,
    M: agent_watch_runtime::macos::Mutator,
{
    use agent_watch_runtime::services::ServiceSystem;
    let marker = store.paths.watch().join("state/auto-update-default-v1");
    if marker.exists() || !store.paths.watch().join("runtime/watch-engine").is_file() {
        return;
    }
    let config_store = ConfigStore {
        storage: store.clone(),
    };
    let Ok(mut cfg) = config_store.load() else {
        return;
    };
    if agent_watch_core::release_source::resolve_update_source(
        &cfg.update_url,
        &cfg.update_public_key,
    )
    .is_none()
    {
        return;
    }
    if !cfg.auto_update {
        cfg.auto_update = true;
        let Ok(val) = cfg.value() else { return };
        if config_store.save(val).is_err() {
            return;
        }
    }
    let _ = host.apply_service(&json!({"id": "updater", "after": true}));
    let _ = store.atomic_bytes(&marker, b"1\n", 0o600);
}

fn install_bypass_blocked_handler(
    enforcer: &LocalTunnelEnforcer,
    storage: StateStore,
    alerts: Option<Arc<AlertDispatcher>>,
) -> Result<()> {
    const ALERT_COOLDOWN_SECONDS: f64 = 15.0;
    let last_alert_by_key: std::sync::Mutex<std::collections::BTreeMap<(String, String), f64>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    enforcer.set_bypass_blocked_sink(move |notice: BypassBlockedNotice| {
        let valid_pid = (notice.pid > 1 && notice.pid <= i32::MAX as u32).then_some(notice.pid);
        let valid_family = PolicyCatalog::family(&notice.family).map(|_| notice.family.clone());
        let _ = EventStore::new(storage.clone()).append(
            "external-bypass-blocked",
            EventFields {
                operation: Some(notice.tool.clone()),
                family: valid_family,
                pid: valid_pid,
                status: Some("blocked".into()),
                code: Some("external_bypass_blocked".into()),
                ..Default::default()
            },
            notice.observed_at,
        );
        if let Some(ref dispatcher) = alerts {
            let should_alert = {
                let mut guard = last_alert_by_key
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let key = (notice.family.clone(), notice.tool.clone());
                let allow = guard
                    .get(&key)
                    .is_none_or(|prev| notice.observed_at - *prev >= ALERT_COOLDOWN_SECONDS);
                if allow {
                    guard.insert(key, notice.observed_at);
                    if guard.len() > 64 {
                        guard.clear();
                    }
                }
                allow
            };
            if should_alert {
                dispatcher.enqueue(Alert {
                    title: "Agent Watch：已拒绝沙箱外旁路请求".into(),
                    message: format!(
                        "受控进程尝试调用外部 {}（脱离受控网关，可能暴露真实网络；建议保持拒绝），已自动拦截。",
                        notice.tool
                    ),
                    severity: Severity::Warning,
                });
            }
        }
        native::notify_channel_update();
    })
}

pub fn run(request: &Request, paths: Paths) -> Result<Value> {
    request.require_apply()?;
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown_signals = agent_watch_runtime::daemon::shutdown_signals(stop.clone())?;
    let runner = super::runtime::runner()?;
    let inventory = Observer {
        runner: runner.as_ref(),
    }
    .inventory()?;
    let producer = inventory
        .processes
        .get(&std::process::id())
        .ok_or_else(|| CoreError::new("daemon_identity_unavailable", "后台自身身份不可读取"))?
        .identity
        .clone();
    let identities = inventory
        .processes
        .into_iter()
        .map(|(pid, p)| (pid, p.identity))
        .collect();
    let storage = StateStore::new(paths.clone());
    if stop.load(Ordering::Acquire) {
        return Ok(json!({"status":"stopped","rounds":0}));
    }
    let owner = DaemonLease::acquire(storage.clone(), producer.clone(), &identities)?;
    agent_watch_runtime::update::finalize_relaunch_update_progress(&storage, native::now());
    // Authenticate/publish the native collector relationship first. Cold
    // discovery must not hide an otherwise live, unready publisher for tens
    // of seconds. The normal snapshot reader still verifies this producer.
    // The publisher retries a failed bootstrap cache write on the current
    // frame. Storage errors are visible in snapshot health independently of
    // the authenticated in-memory observations used by the protection loop.
    let _ = runner.publish_listeners(&storage);
    let mut listener_publisher = runner.start_listener_publisher(storage.clone())?;
    owner.publish_initial_inventory(&identities, native::now())?;
    let sampler = Sampler::new(runner.clone(), paths.clone());
    let discovery_worker = DiscoveryWorker::start(sampler.discovery(), runner.clone(), stop.clone())?;
    let mut publisher = SnapshotPublisher::new(
        storage.clone(),
        sampler,
        producer,
    )?;
    let alerts = if request.flag("observe-only") {
        None
    } else {
        Some(Arc::new(AlertDispatcher::new(
            storage.clone(),
            Arc::new(NativeNotifier::system()),
        )))
    };
    let diagnostic_queue = super::diagnostic_queue::DiagnosticQueue::new(storage.clone());
    let channel_diagnostics = ChannelDiagnostics::new(storage.clone());
    let events = EventStore::new(storage.clone());
    events.append(
        "daemon-start",
        EventFields {
            operation: Some("native-daemon".into()),
            pid: Some(std::process::id()),
            version: Some(agent_watch_runtime::monitor_snapshot::VERSION.into()),
            ..Default::default()
        },
        native::now(),
    )?;
    let baseline = if request.flag("observe-only") {
        None
    } else {
        let paths = paths.clone();
        let store = storage.clone();
        let auto_enable_updater = !request.flag("once");
        let mut runtime = None;
        let mut last_cache_prune: Option<Instant> = None;
        Some(spawn_baseline(stop.clone(), move || {
            agent_watch_runtime::update::finalize_relaunch_update_progress(&store, native::now());
            if last_cache_prune
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(6 * 3600))
            {
                agent_watch_runtime::network_client::prune_stale_network_meta_caches(
                    &store,
                    Duration::from_secs(48 * 3600),
                );
                last_cache_prune = Some(Instant::now());
            }
            // Construct the adapter once inside this independent worker. A
            // failed observation must never terminate the guard worker.
            if runtime.is_none() {
                let mut host = super::runtime::host(paths.clone(), Authority::ExplicitPermit)?;
                if auto_enable_updater {
                    ensure_default_auto_update_enabled(&store, &mut host);
                }
                let desktop = NativeDesktop::new(
                    host.runner.clone(),
                    super::runtime::process_component()?,
                    Authority::ExplicitPermit,
                )?;
                runtime = Some((host, desktop));
            }
            let (host, desktop) = runtime.as_mut().unwrap();
            let network = host.network.clone();
            DesktopRuntime {
                desktop,
                system: host,
                network,
                storage: store.clone(),
                started: Instant::now(),
                cli: None,
            }
            .ensure_baseline_audit()
        })?)
    };
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    // One immutable handoff, not a second observation cache. A slow collector
    // cannot hold up the authority or accumulate unbounded stale rounds.
    let guard_rounds = Arc::new(GuardRoundHandoff::default());
    let active_guard = Arc::new(ActiveGuardState::default());
    let (mut sampling_wake_rx, sampling_wake_tx) = UnixStream::pair()
        .map_err(|_| CoreError::new("sampling_wake_failed", "进程采样唤醒通道无法启动"))?;
    let _ = sampling_wake_rx.set_nonblocking(true);
    let _ = sampling_wake_tx.set_nonblocking(true);
    let guard = if request.flag("observe-only") {
        drop(sampling_wake_tx);
        None
    } else {
        let guard_diagnostics = diagnostic_queue.clone();
        let mut host = super::runtime::host(paths.clone(), Authority::ExplicitPermit)?;
        let mut desktop = NativeDesktop::new(
            host.runner.clone(),
            super::runtime::process_component()?,
            Authority::ExplicitPermit,
        )?;
        let store = storage.clone();
        let stop = stop.clone();
        let guard_alerts = alerts.clone();
        let guard_channel_diagnostics = channel_diagnostics.clone();
        let audit_paths = paths.clone();
        let guard_producer = owner.producer.clone();
        let guard_events = event_tx.clone();
        let shutdown_rounds = guard_rounds.clone();
        let collector_rounds = guard_rounds.clone();
        let guard_active = active_guard.clone();
        let guard_sampling_wake = sampling_wake_tx;
        Some(
            thread::Builder::new()
                .name("claude-session-guard".into())
                .spawn(move || -> Result<()> {
                    let mut channel_stack = assemble_channel_stack_with_diagnostics(
                        store.clone(),
                        stop.clone(),
                        true,
                        None,
                        guard_channel_diagnostics,
                        (guard_events.clone(), event_rx),
                        guard_active.clone(),
                        Some(guard_sampling_wake),
                        move |req| {
                            let enforcer = agent_watch_runtime::channel_enforcer::registered_production_enforcer(&audit_paths.watch())
                                .ok_or_else(|| CoreError::new("controlled_channel_missing", "受控诊断执行器不可用，保持待验证"))?;
                            super::channel_audit::run(&audit_paths, &enforcer, req)
                        },
                    )?;
                    let collector_stop = stop.clone();
                    let collector_owner_pid = guard_producer.pid;
                    let collector_active = guard_active;
                    let enforcer = channel_stack.enforcer.clone();
                    install_bypass_blocked_handler(&enforcer, store.clone(), guard_alerts.clone())?;
                    if let Ok(flow_logger) =
                        agent_watch_runtime::gateway_flow_log::GatewayFlowLogger::start(
                            store.clone(),
                        )
                    {
                        let _ = enforcer.set_flow_logger(flow_logger);
                    }
                    let collector = thread::Builder::new().name("watch-guard-collector".into())
                        .spawn(move || -> Result<()> {
                            let controller = Controller::new(store.clone());
                            let network = host.network.clone();
                            let mut runtime = DesktopRuntime {
                                desktop: &mut desktop, system: &mut host, network, storage: store,
                                started: Instant::now(), cli: None,
                            };
                            let mut guard_history = super::diagnostic_queue::GuardHistory::default();
                            let mut notices = ProtectionNoticeGate::default();
                            let mut unknown_gate = AlertGate::new(SUSTAINED_SAMPLING_ROUNDS, SAMPLING_QUIET);
                            let families: Vec<_> = PolicyCatalog::families().iter()
                                .filter(|family| PolicyCatalog::guard_target(family).is_some())
                                .map(|family| family.id).collect();
                            let mut last_probed_at: Option<Instant> = None;
                            let mut last_probed_families: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
                            let mut last_was_unknown = false;
                            while !collector_stop.load(Ordering::Acquire) {
                                let Some((observed_at, round)) = collector_rounds.take() else { break; };
                                let active_set = collector_active.active_families();
                                let immediate = collector_active.take_immediate_probe();
                                let families_changed = !active_set.is_empty() && active_set != last_probed_families;
                                // Keep controlled-path egress evidence continuously warm (< 400s < 600s TTL)
                                // even while idle so any newly launched desktop, CLI, or controlled browser
                                // session transitions immediately (< 20ms) to Permitted without an initial audit block.
                                let proactive_renewal_due = last_probed_at.is_some_and(|at| {
                                    at.elapsed()
                                        >= Duration::from_secs_f64(
                                            agent_watch_core::session::GUARD_EGRESS_TTL
                                                * 2.0
                                                / 3.0,
                                        )
                                });
                                let should_probe = last_probed_at.is_none()
                                    || immediate
                                    || last_was_unknown
                                    || round.is_err()
                                    || families_changed
                                    || proactive_renewal_due;
                                if should_probe {
                                    let probe_families: Vec<&str> = if active_set.is_empty() || proactive_renewal_due {
                                        families.clone()
                                    } else {
                                        families.iter().copied().filter(|f| active_set.contains(*f)).collect()
                                    };
                                    let (mut egress, mut local_guard) = match &round {
                                        Ok(round) => runtime.sample_guard_environment(&enforcer, &probe_families, round),
                                        Err(error) => (probe_families.iter().map(|family| ((*family).to_owned(),
                                            agent_watch_core::channel::transient_probe_failure_egress(Some(family), &error.code, native::now()))).collect(),
                                            json!({"proxy":"unknown","tun":"unknown","code":error.code})),
                                    };
                                    if round.as_ref().is_ok_and(|round| !collector_rounds.unchanged(round, &runtime.storage.paths.watch().join("runtime/watch-engine"), Some(collector_owner_pid))) {
                                        egress = probe_families.iter().map(|family| ((*family).to_owned(),
                                            agent_watch_core::channel::transient_probe_failure_egress(Some(family), "process_observation_changed", native::now()))).collect();
                                        local_guard = json!({"proxy":"unknown","tun":"unknown","code":"process_observation_changed","process_observed_at":observed_at});
                                    }
                                    let observed_at = observed_at.min(local_guard["environment_observed_at"].as_f64().unwrap_or(observed_at));
                                    let round_unknown = local_guard["proxy"] == "unknown" || local_guard["tun"] == "unknown";
                                    if round_unknown {
                                        last_was_unknown = true;
                                    } else {
                                        last_was_unknown = false;
                                        last_probed_at = Some(Instant::now());
                                        last_probed_families = active_set;
                                    }
                                    guard_events.send(SupervisionEvent::EnvironmentUpdated {
                                        egress: json!({"families":egress}), local_guard, observed_at,
                                    }).map_err(|_| CoreError::new("guard_authority_closed", "保护监督器已关闭"))?;
                                }
                                if collector_stop.load(Ordering::Acquire) { break; }
                                let receipt = controller.guard_tick(&mut runtime)?;
                                guard_history.observe(&guard_diagnostics, &receipt, native::now());
                                if let Some(alerts) = &guard_alerts {
                                    let pending = notices.pending(&receipt);
                                    if !pending.is_empty() {
                                        unknown_gate.observe(false);
                                        let message = pending.iter().map(|(_, _, text)| text.as_str())
                                            .collect::<Vec<_>>().join("；");
                                        if alerts.enqueue(Alert {
                                            title: "Agent Watch：保护状态变化".into(), message,
                                            severity: Severity::Warning,
                                        }) { notices.accept(pending); }
                                    } else if unknown_gate.observe(receipt["status"] == "unknown") {
                                        alerts.enqueue(Alert {
                                            title: "Agent Watch：保护采样异常".into(),
                                            message: "保护证据持续未能完整取得，后台正在重试。详情见环境状态。".into(),
                                            severity: Severity::Critical,
                                        });
                                    }
                                }
                            }
                            Ok(())
                        });
                    let collector = match collector {
                        Ok(worker) => worker,
                        Err(_) => {
                            channel_stack.shutdown();
                            return Err(CoreError::new("guard_collector_start_failed", "保护采集线程无法启动"));
                        }
                    };
                    let loop_result = channel_stack.run_authority_loop(
                        &stop, || collector.is_finished(), Some(&guard_producer));
                    stop.store(true, Ordering::Release);
                    // Keep the registry alive until the slow collector is no longer
                    // reading it. All workers share the same cancellation flag.
                    shutdown_rounds.close();
                    let collector_result = collector.join().unwrap_or_else(|_| Err(
                        CoreError::new("guard_collector_panicked", "保护采集线程异常退出")));
                    channel_stack.shutdown();
                    collector_result.and(loop_result)
                })
                .map_err(|_| CoreError::new("guard_start_failed", "后台保护工作线程无法启动"))?,
        )
    };
    let evidence = if request.flag("observe-only") {
        None
    } else {
        match super::evidence_run::spawn(paths, stop.clone()) {
            Ok(worker) => Some(worker),
            Err(error) => {
                stop.store(true, Ordering::Release);
                if let Some(guard) = guard {
                    let _ = guard.join();
                }
                return Err(error);
            }
        }
    };
    let mut sampling_history = super::diagnostic_queue::SamplingHistory::default();
    let mut sampling_gate = AlertGate::new(SUSTAINED_SAMPLING_ROUNDS, SAMPLING_QUIET);
    // Last reported sensitive-file evidence set.
    let mut reported_files: Option<String> = None;
    // Subscribe before collecting. A route/config change invalidates cached
    // network evidence even when the observed process identities are identical.
    let mut sampling_events = NetworkEventWatcher::default();
    sampling_events.watch_file(storage.paths.config());
    let mut network_changed = false;
    let outcome = (|| {
        let source = super::runtime::listener_stream();
        let mut frames = source.as_ref().map(|stream| stream.subscribe_frames()).transpose()?;
        let mut last_revision = source.as_ref().map(|stream| stream.wait_for_revision(0, Duration::ZERO)).transpose()?.unwrap_or(0);
        let mut requested_revision = None;
        let mut missing_frame = None;
        let mut rounds = 0u64;
        let mut last_verified_family_inventory: std::collections::BTreeMap<
            &'static str,
            (
                Vec<(agent_watch_core::session::Desktop, bool, String)>,
                Vec<agent_watch_core::channel::BoundProcessToken>,
            ),
        > = std::collections::BTreeMap::new();
        let mut transient_incomplete_streak: std::collections::BTreeMap<&'static str, u8> =
            std::collections::BTreeMap::new();
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(json!({"status":"stopped","rounds":rounds}));
            }
            if source.as_ref().is_some_and(|stream| stream.is_finished()) {
                return Err(CoreError::new("native_listener_worker_failed", "原生监听采集线程已退出，等待后台重新启动"));
            }
            if discovery_worker.worker.as_ref().is_some_and(|worker| worker.is_finished()) {
                return Err(CoreError::new(
                    "discovery_worker_failed",
                    "应用发现线程异常退出，后台停止发布正常心跳",
                ));
            }
            if evidence.as_ref().is_some_and(|worker| worker.is_finished()) {
                return Err(CoreError::new(
                    "evidence_worker_failed",
                    "保护证据线程异常退出，等待后台重新启动",
                ));
            }
            if guard.as_ref().is_some_and(|g| g.is_finished()) {
                return Err(CoreError::new(
                    "guard_worker_failed",
                    "保护循环已退出，后台停止发布正常心跳",
                ));
            }
            let started = Instant::now();
            let config = ConfigStore {
                storage: storage.clone(),
            }
            .load()?;
            let pin = pinned_node(&storage.paths, &config.proxy_group);
            let mut publish_inventory = |result: std::result::Result<&agent_watch_runtime::sampler::ProcessRound, &CoreError>| {
                if guard.is_none() { return; }
                guard_rounds.publish(result.cloned().map_err(Clone::clone));
                let at = result.as_ref().map_or_else(|_| native::now(), |round| round.observed_at);
                for family in PolicyCatalog::families() {
                    let Some(target) = PolicyCatalog::guard_target(family) else { continue; };
                    let provider = target.provider();
                    let observation = match result {
                        Ok(round) => match agent_watch_runtime::desktop_native::supervision_inventory(round, provider) {
                            Ok((desktops, processes)) => {
                                transient_incomplete_streak.insert(family.id, 0);
                                last_verified_family_inventory
                                    .insert(family.id, (desktops.clone(), processes.clone()));
                                SupervisionEvent::ProcessInventoryUpdated {
                                    family: family.id.into(),
                                    desktops,
                                    processes,
                                    observed_at: at,
                                }
                            }
                            Err(_) => {
                                let streak = transient_incomplete_streak
                                    .get(family.id)
                                    .copied()
                                    .unwrap_or(0);
                                let preserved = (streak == 0)
                                    .then(|| last_verified_family_inventory.get(family.id))
                                    .flatten()
                                    .and_then(|prev| {
                                        agent_watch_runtime::desktop_native::preserve_verified_inventory_on_transient_round(
                                            round, provider, prev,
                                        )
                                    });
                                if let Some((desktops, processes)) = preserved {
                                    transient_incomplete_streak.insert(family.id, 1);
                                    SupervisionEvent::ProcessInventoryUpdated {
                                        family: family.id.into(),
                                        desktops,
                                        processes,
                                        observed_at: at,
                                    }
                                } else {
                                    transient_incomplete_streak
                                        .insert(family.id, streak.saturating_add(1));
                                    last_verified_family_inventory.remove(family.id);
                                    SupervisionEvent::ProcessInventoryUnavailable {
                                        family: family.id.into(),
                                        observed_at: at,
                                    }
                                }
                            }
                        },
                        Err(_) => {
                            let streak = transient_incomplete_streak
                                .get(family.id)
                                .copied()
                                .unwrap_or(0);
                            transient_incomplete_streak.insert(family.id, streak.saturating_add(1));
                            last_verified_family_inventory.remove(family.id);
                            SupervisionEvent::ProcessInventoryUnavailable {
                                family: family.id.into(),
                                observed_at: at,
                            }
                        }
                    };
                    let _ = event_tx.send(observation);
                }
            };
            let sample = if let Some(error) = missing_frame.take() {
                publish_inventory(Err(&error));
                Err(error)
            } else {
                publisher.collect_with_inventory(&config.proxy_group, &pin, std::mem::take(&mut network_changed),
                    guard.is_some(), publish_inventory)
            };
            if stop.load(Ordering::Acquire) {
                return Ok(json!({"status":"stopped","rounds":rounds}));
            }
            let mut log_error = diagnostic_queue.health_message();
            if let Some(e) = listener_publisher.as_ref().and_then(|publisher| publisher.check().err()) {
                let note = format!("系统监听采样缓存发布异常（{}）", e.code);
                log_error = Some(log_error.map(|existing| format!("{existing}；{note}")).unwrap_or(note));
            }
            if let Some(note) = channel_diagnostics.health_message() {
                log_error = Some(log_error.map(|existing| format!("{existing}；{note}")).unwrap_or(note));
            }
            if let Some(count) = alerts.as_ref().map(|a| a.record_failures()).filter(|n| *n > 0) {
                let note = format!("本次后台运行的通知事件记录或冷却写入失败 {count} 次。");
                log_error = Some(log_error.map(|existing| format!("{existing}；{note}")).unwrap_or(note));
            }
            let snapshot = owner.publish_with_log_health(sample, native::now(), log_error.as_deref())?;
            sampling_history.observe(&diagnostic_queue, &snapshot, native::now());
            if let Some(alerts) = &alerts {
                // `quality` is a per-round verdict: one missing `lsof` sample
                // or an empty traffic counter flips it to "degraded" and the
                // next round usually restores it. Alerting on the first bad
                // round turned the watchdog into a recurring pop-up, because
                // the queue only suppresses an alert that is still pending or
                // on screen — dismissing one let the next round raise it
                // again. Require a sustained streak, then one reminder per
                // quiet period. The control panel keeps showing live state.
                if sampling_gate.observe(snapshot["health"]["state"] != "running") {
                    alerts.enqueue(Alert {
                        title: "Agent Watch：监控采样异常".into(),
                        message:
                            "本轮进程或连接观察未完成，采样仍会继续。请查看事件记录中的具体来源。"
                                .into(),
                        severity: Severity::Critical,
                    });
                }
                // Report each distinct sensitive-file evidence set once;
                // service-name candidates remain in the event log only.
                let files_signature = sensitive_files_signature(&snapshot["activity"]["files"]["rows"]);
                if files_signature.is_some() && files_signature != reported_files {
                    alerts.enqueue(Alert{title:"Agent Watch：敏感目录文件描述符".into(),message:"未关联会话的进程持有敏感目录文件描述符；这不是完整的文件读取记录。详情见事件记录。".into(),severity:Severity::Warning});
                }
                reported_files = files_signature;
            }
            rounds = rounds.saturating_add(1);
            if request.flag("once") {
                return Ok(
                    json!({"status":"ok","rounds":rounds,"protection":if request.flag("observe-only"){"observation_only"}else{"enabled"},"snapshot":snapshot}),
                );
            }
            let inventory_budget = if snapshot["samplingDiagnostics"]["process_complete"] == true
                && snapshot["targetDiscovery"]["complete"] != false && snapshot["health"]["state"] == "running" {
                Duration::from_secs(5)
            } else { PROCESS_INTERVAL };
            let mut deadline = started + inventory_budget;
            if snapshot["samplingDiagnostics"]["network_reused"].is_boolean() {
                if let Some(review) = publisher.next_network_review() { deadline = deadline.min(review); }
            }
            match wait_for_sampling_event(&mut sampling_events, frames.as_mut(), Some(&mut sampling_wake_rx),
                source.as_deref(), &mut last_revision, &mut requested_revision, deadline, &stop, &shutdown_signals.wake) {
                Ok(changed) => {
                    if changed { active_guard.request_immediate_probe(); }
                    network_changed |= changed;
                }
                Err(error) => {
                    active_guard.request_immediate_probe();
                    missing_frame = Some(error);
                    network_changed = true;
                }
            }
        }
    })();
    stop.store(true, Ordering::Release);
    let _ = event_tx.send(SupervisionEvent::LeaseExpired { observed_at: native::now(), woke_from_sleep: false });
    let listener_result = listener_publisher.as_mut().map_or(Ok(()), |publisher| publisher.finish());
    let outcome = outcome.and_then(|result| listener_result.map(|()| result));
    let _ = events.append(
        "daemon-stop",
        EventFields {
            operation: Some("native-daemon".into()),
            status: Some(if outcome.is_err() { "error" } else { "stopped" }.into()),
            code: outcome.as_ref().err().map(|error| {
                match error.code.as_str() {
                    "native_listener_worker_failed" => "native_listener_worker_failed",
                    _ => "backend_error",
                }
                .into()
            }),
            ..Default::default()
        },
        native::now(),
    );
    let guard_result = if let Some(guard) = guard {
        match guard.join() {
            Ok(result) => result,
            Err(_) => Err(CoreError::new("guard_worker_failed", "保护循环异常退出")),
        }
    } else {
        Ok(())
    };
    // Always finish helper cancellation, even if the guard worker failed.
    if let Some(evidence) = evidence {
        let _ = evidence.join();
    }
    if let Some(baseline) = baseline {
        // A display-only HTTPS baseline has bounded requests but cannot be
        // interrupted mid-request. It must not delay launchd stop/replacement.
        if baseline.is_finished() {
            let _ = baseline.join();
        }
    }
    guard_result?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_round_handoff_keeps_latest_time_and_rejects_inflight_changes() {
        use agent_watch_runtime::sampler::{ProcessRound, ProcessTableObservation};
        let handoff = GuardRoundHandoff::default();
        let at = native::now();
        let row = json!({"uid":501,"executable":"/Applications/Surge.app/Contents/MacOS/Surge","stamp":"same-start"});
        let mut round = ProcessRound {
            id:"initial".into(), uid:501, targets:vec![], identities:Default::default(), roles:json!({}),
            match_evidence:Default::default(), unavailable:vec![], diagnostic_reasons:Default::default(),
            confirmed_exited_count:0, complete:true, observed_at:at, discovery:None,
            system_processes:Some(ProcessTableObservation { observed_at:at, processes:Ok([(42,row.clone())].into()), root_starts:Default::default() }),
        };
        for sequence in 0..100 {
            round.id = sequence.to_string();
            handoff.publish(Ok(round.clone()));
        }
        let (source_at, current) = handoff.take().unwrap();
        let current = current.unwrap();
        assert_eq!(current.id, "99");
        assert_eq!(source_at, at);
        assert_eq!(current.observed_at, at, "overwriting queued rounds must never renew their source time");
        let backend = std::path::Path::new("/fixture/runtime/watch-engine");
        handoff.publish(Ok(current.clone()));
        assert!(handoff.unchanged(&current, backend, Some(77)));
        let mut with_audit_child = current.clone();
        with_audit_child
            .system_processes
            .as_mut()
            .unwrap()
            .processes
            .as_mut()
            .unwrap()
            .insert(
                88,
                json!({"uid":501,"executable":"/fixture/runtime/watch-engine","stamp":"child-start"}),
            );
        handoff.publish(Ok(with_audit_child));
        assert!(
            handoff.unchanged(&current, backend, Some(77)),
            "transient same-binary audit/CLI workers must not invalidate daemon guard rounds"
        );
        round.system_processes.as_mut().unwrap().processes.as_mut().unwrap().insert(43, row);
        handoff.publish(Ok(round.clone()));
        assert!(!handoff.unchanged(&current, backend, Some(77)), "a newly observed candidate invalidates in-flight results");
        let mut stale = current.clone(); stale.observed_at -= 9.0;
        handoff.publish(Ok(stale));
        assert!(!handoff.unchanged(&current, backend, Some(77)));
        handoff.publish(Err(CoreError::new("sampling_failed", "fixture input")));
        assert!(!handoff.unchanged(&current, backend, Some(77)));
        let (failed_at, failed) = handoff.take().unwrap();
        assert!(failed.is_err());
        assert!(failed_at >= at && failed_at <= native::now());
        let started = Instant::now();
        handoff.close();
        assert!(handoff.take().is_none());
        assert!(started.elapsed() < Duration::from_millis(500), "empty handoff must leave stop checks bounded");
    }

    #[test]
    fn wait_for_sampling_event_wakes_immediately_on_sampling_wake_signal() {
        let mut watcher = NetworkEventWatcher::new(&[]);
        let (shutdown_rx, _shutdown_tx) = UnixStream::pair().unwrap();
        let (mut wake_rx, wake_tx) = UnixStream::pair().unwrap();
        let _ = shutdown_rx.set_nonblocking(true);
        let _ = wake_rx.set_nonblocking(true);
        let _ = wake_tx.set_nonblocking(true);
        let stop = AtomicBool::new(false);
        let mut last_revision = 0u64;
        let mut requested = None;
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            notify_sampling_wake(&Some(wake_tx));
        });
        let started = Instant::now();
        let changed = wait_for_sampling_event(
            &mut watcher,
            None,
            Some(&mut wake_rx),
            None,
            &mut last_revision,
            &mut requested,
            Instant::now() + Duration::from_secs(5),
            &stop,
            &shutdown_rx,
        )
        .unwrap();
        sender.join().unwrap();
        assert!(!changed, "sandbox registration wake must not trigger a slow network rescan");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "sampling loop must wake immediately on sandbox registration instead of waiting for 5s deadline (elapsed {:?})",
            started.elapsed()
        );
    }

    #[test]
    fn slow_collector_does_not_delay_vpn_events_or_expiry() {
        use agent_watch_core::vpn::{ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnObservation};
        let root = std::env::temp_dir().join(format!("cw-authority-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let storage = StateStore::new(Paths::new(&root).unwrap());
        let mut config = agent_watch_core::config::Config::default_for_new_install();
        config.proxy_mode = "clash-verge".into();
        config.proxy_url = "http://127.0.0.1:17890".into();
        config.proxy_group = "AI-Group".into();
        let mut expectation = VpnExpectation::unconfigured();
        expectation.configured = true;
        expectation.running_mode = Some("rule".into());
        expectation.expected_node = Some("US-West-01".into());
        expectation.expected_chain = vec!["AI-Group".into(), "US-West-01".into()];
        config.vpn_expectation = Some(expectation);
        storage.atomic_json(&storage.paths.config(), &config.value().unwrap()).unwrap();
        let resources = storage.paths.watch().join("runtime");
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::write(resources.join("components.json"), json!({"network_backend":"seatbelt"}).to_string()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut stack = assemble_production_channel_stack(storage.clone(), stop.clone(), false,
            |_| panic!("no audit is needed without a protected process")).unwrap();
        let old_guard = json!({"status":"unknown","time":native::now()-77.0});
        storage.atomic_json(&storage.paths.base().join("guard-heartbeat.json"),&old_guard).unwrap();
        let sender = stack.event_tx.clone();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        // A collector stuck in an expensive system read remains blocked through
        // both checks. The production authority loop must keep making progress.
        let collector = thread::spawn(move || release_rx.recv_timeout(Duration::from_secs(5)));
        let loop_stop = stop.clone();
        let authority = thread::spawn(move || {
            let producer = agent_watch_core::processes::Identity {
                pid: 123, parent: 1, uid: 501, executable: "/fixture/watch-engine".into(),
                start_seconds: 100, start_microseconds: 0, start_stamp: "fixture-start".into(),
            };
            let result = stack.run_authority_loop(&loop_stop, || collector.is_finished(), Some(&producer));
            stack.shutdown();
            let _ = collector.join();
            result
        });
        let now = native::now();
        let observation = VpnObservation {
            source: "clash-verge".into(), source_instance: Some("fixture-instance".into()),
            source_revision: Some("fixture-revision".into()),
            upstream_endpoint: Some("http://127.0.0.1:17890".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("rule".into()),
            tun_enabled: ObservedField::Known(false), system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known("AI-Group".into()),
            selected_node: ObservedField::Known("US-West-01".into()),
            proxy_chain: ObservedField::Known(vec!["AI-Group".into(), "US-West-01".into()]),
            rules_digest: ObservedField::Unknown("not_required".into()),
            sample_started_at: now, observed_at: now, valid_until: now + 0.5,
            consistency: ObservationConsistency::RevisionVerified, source_error: None,
            sample_seq: 17, epoch: VpnEpoch::new("fixture-observer", 1),
        };
        sender.send(SupervisionEvent::VpnObservationUpdated { observation: observation.clone(), observed_at: now }).unwrap();
        let read = || agent_watch_runtime::channel_policy_status::read_frame(&storage)["vpn_supervision"].clone();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut matched = false;
        let mut expired = false;
        while Instant::now() < deadline {
            let state = read();
            if state["observation"]["sample_seq"] == 17 && state["vpn_match"]["verdict"] == "matched" {
                matched = true;
            }
            if matched && state["vpn_match"]["verdict"] == "stale" { expired = true; break; }
            thread::sleep(Duration::from_millis(10));
        }
        let final_state = read();
        let live_pulse = storage.read_json(
            &storage.paths.watch().join("state/guard-service-heartbeat.json"), Value::Null,
        ).unwrap();
        // An unreadable session must fail closed without killing the authority;
        // once repaired, a subsequent valid event must still be consumed.
        std::fs::write(storage.paths.session(), b"{invalid").unwrap();
        sender.send(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(), desktops: vec![], processes: vec![], observed_at: native::now(),
        }).unwrap();
        thread::sleep(Duration::from_millis(150));
        std::fs::remove_file(storage.paths.session()).unwrap();
        let refreshed_at = native::now();
        let mut recovered = observation;
        recovered.sample_seq = 18;
        recovered.sample_started_at = refreshed_at;
        recovered.observed_at = refreshed_at;
        recovered.valid_until = refreshed_at + 3.5;
        let sent = sender.send(SupervisionEvent::VpnObservationUpdated {
            observation: recovered, observed_at: refreshed_at,
        }).is_ok();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut resumed = false;
        while sent && Instant::now() < deadline {
            if read()["observation"]["sample_seq"] == 18 { resumed = true; break; }
            thread::sleep(Duration::from_millis(10));
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut pulse_advanced = false;
        while Instant::now() < deadline {
            let pulse = storage.read_json(&storage.paths.watch().join("state/guard-service-heartbeat.json"),Value::Null).unwrap();
            if pulse["time"].as_f64() > live_pulse["time"].as_f64() {
                pulse_advanced = true; break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let retained_guard = storage.read_json(&storage.paths.base().join("guard-heartbeat.json"),Value::Null).unwrap();
        // Always release/join before assertions, including the regression case.
        stop.store(true, Ordering::Release);
        let _ = release_tx.send(());
        let result = authority.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
        result.unwrap();
        assert!(matched, "fresh VPN event waited behind collector: {final_state}");
        assert!(expired, "deadline waited behind collector: {final_state}");
        assert!(resumed, "transient session error terminated authority");
        assert!(pulse_advanced,"slow collector prevented independent authority heartbeat renewal");
        assert_eq!(retained_guard,old_guard,"service liveness must not freshen protection evidence");
        assert_eq!(live_pulse["schema"], 1);
        assert_eq!(live_pulse["pid"], 123);
        assert_eq!(live_pulse["start_stamp"], "fixture-start");
        assert!(live_pulse["time"].as_f64().is_some_and(|at| at >= now - 1.0));
    }

    #[test]
    fn protection_notice_tracks_incidents_and_requires_confirmed_outcomes() {
        let mut gate = ProtectionNoticeGate::default();
        let sid = uuid::Uuid::new_v4().to_string();
        let row = |verdict: &str, seq: u64| json!({"family":"claude", "action":"disconnect-channel",
            "channel_permit":{"session_id":sid,"reason_code":"vpn_observation_stale","command_seq":seq},
            "channel_supervision":{"verdict":verdict}, "process_preserved":true});
        let first = gate.pending(&row("unconfirmed", 1));
        assert_eq!(first.len(), 1);
        assert!(first[0].2.contains("待核验"));
        assert!(!first[0].2.contains("已确认阻断"));
        // A queue rejection must remain retryable.
        assert_eq!(gate.pending(&row("unconfirmed", 1)).len(), 1);
        gate.accept(first);
        assert!(gate.pending(&row("unconfirmed", 2)).is_empty());
        gate.pending(&json!({"family":"claude","status":"unknown","action":"observe"}));
        assert!(gate.pending(&row("unconfirmed", 3)).is_empty());
        let confirmed = gate.pending(&row("isolated_keep_process", 3));
        assert_eq!(confirmed.len(), 1);
        assert!(confirmed[0].2.contains("已确认阻断"));
        gate.accept(confirmed);
        assert!(gate.pending(&row("isolated_keep_process", 4)).is_empty());
        // A transient read mismatch cannot replay previously reported outcomes.
        assert!(gate.pending(&row("unconfirmed", 4)).is_empty());
        assert!(gate.pending(&row("isolated_keep_process", 4)).is_empty());
        let mut partial = row("isolated_keep_process", 4);
        partial["action"] = json!("disconnect-and-partial-force-quit");
        partial["process_preserved"] = json!(false);
        partial["process_execution_state"] = json!("partially_terminated");
        let notices = gate.pending(&partial);
        assert_eq!(notices.len(), 1);
        assert!(notices[0].2.contains("部分进程已退出"));
        assert!(!notices[0].2.contains("进程保留"));
        // Only positive forwarding evidence clears the standing incident.
        gate.pending(&json!({"family":"claude","channel_supervision":{"verdict":"forwarding_verified"}}));
        assert_eq!(gate.pending(&row("isolated_keep_process", 5)).len(), 1);
        let mut other = row("isolated_keep_process", 5);
        other["family"] = json!("openai");
        assert_eq!(gate.pending(&json!({"families":[row("isolated_keep_process",5),other]})).len(), 2);
    }

    #[test]
    fn blocked_baseline_does_not_block_other_guard_work() {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let worker = spawn_baseline(stop, move || {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            Ok(true)
        })
        .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let guard_work = thread::spawn(|| "guard tick");
        assert_eq!(guard_work.join().unwrap(), "guard tick");
        release_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    /// No evidence means nothing to report — not an empty alert.
    #[test]
    fn an_empty_evidence_set_is_not_reported() {
        assert!(evidence_signature(&json!([])).is_none());
    }

    #[test]
    fn an_unreadable_evidence_set_is_not_reported() {
        assert!(evidence_signature(&Value::Null).is_none());
        assert!(evidence_signature(&json!({"state": "unavailable"})).is_none());
    }

    /// A standing fact must produce one alert, not one per sampling round:
    /// identical rows have to compare equal so the caller can skip repeats.
    #[test]
    fn the_same_rows_yield_the_same_signature() {
        let first = json!([{"pid": 7, "label": "com.example.helper", "ownership": "unconfirmed"}]);
        let again = json!([{"pid": 7, "label": "com.example.helper", "ownership": "unconfirmed"}]);
        assert_eq!(evidence_signature(&first), evidence_signature(&again));
    }

    /// A new process appearing is a new fact and must be reported again.
    #[test]
    fn a_changed_row_set_yields_a_new_signature() {
        let before = json!([{"pid": 7, "label": "com.example.helper", "ownership": "unconfirmed"}]);
        let after = json!([
            {"pid": 7, "label": "com.example.helper", "ownership": "unconfirmed"},
            {"pid": 9, "label": "com.example.other", "ownership": "unconfirmed"}
        ]);
        assert_ne!(evidence_signature(&before), evidence_signature(&after));
    }

    #[test]
    fn production_assembly_rejects_missing_retired_and_legacy_backend_inputs_without_fallback() {
        use agent_watch_core::{channel::ChannelPermitState, config::Config};
        for (backend, config, expected) in [
            (None, None, "packaged_network_backend_missing"),
            (Some("invalid"), Some(Config::default_for_new_install().value().unwrap()), "packaged_network_backend_missing"),
            (Some("network-extension"), Some(Config::default_for_new_install().value().unwrap()), "legacy_network_backend_removed"),
            (Some("seatbelt"), Some(json!({"schema":1})), "legacy_config_migration_required"),
            (Some("seatbelt"), Some(json!({"schema":2,"network_backend":"network_extension"})), "legacy_config_migration_required"),
        ] {
            let root = PathBuf::from("/private/tmp").join(format!("cw-no-ne-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let store = StateStore::new(Paths::new(&root).unwrap());
            if let Some(config) = config {
                store.atomic_json(&store.paths.config(), &config).unwrap();
            }
            // Even missing/invalid metadata gets a local candidate, so the
            // fixture can never discover unrelated metadata beside the test binary.
            let runtime = store.paths.watch().join("runtime");
            std::fs::create_dir_all(&runtime).unwrap();
            std::fs::write(runtime.join("components.json"), json!({"network_backend":backend}).to_string()).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let mut stack = assemble_production_channel_stack(store.clone(), stop.clone(), false,
                |_| panic!("blocked backend must not request a recovery audit")).unwrap();
            assert_eq!(stack.supervisor.config_blocking_reason(), Some(expected));
            assert_eq!(stack.enforcer.activation_error_code().unwrap().as_deref(), Some(expected));
            assert!(!stack.enforcer.is_ready().unwrap());
            assert!(stack.enforcer.local_proxy_port().is_none());
            assert!(stack.sandbox_registry.is_none());
            // Reconciliation must preserve the error, not silently reopen a backend.
            stack.reconcile_controlled_backend(native::now()).unwrap();
            assert_eq!(stack.supervisor.config_blocking_reason(), Some(expected));
            assert!(stack.supervisor.snapshot(native::now()).families.values()
                .all(|family| family.permit_state != ChannelPermitState::Permitted));
            stack.shutdown();
            assert!(stop.load(Ordering::Acquire));
            assert!(agent_watch_runtime::channel_enforcer::registered_production_enforcer(&store.paths.watch()).is_none());
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn seatbelt_production_assembly_wires_registry_vpn_observer_and_enforces_i03_gate() {
        use agent_watch_core::{
            channel::{BoundProcessToken, NetworkBackendKind},
            config::Config,
            processes::ProcessRole,
            session::Desktop,
            vpn::{
                ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnExpectation,
                VpnObservation,
            },
        };

        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let root = std::path::PathBuf::from("/tmp").join(format!("cwdsb-{short_id}"));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());

        // Save schema-2 seatbelt config first so `StateStore` initializes `watch/` with 0o700 permissions
        let mut cfg = Config::default_for_new_install();
        cfg.enabled = true;
        cfg.guard_enabled = true;
        cfg.proxy_mode = "tag".into();
        cfg.proxy_url = "http://127.0.0.1:17890".into();
        cfg.proxy_group = "TAG".into();
        let mut exp = VpnExpectation::unconfigured();
        exp.configured = true;
        exp.proxy_mode = "tag".into();
        exp.proxy_url = "http://127.0.0.1:17890".into();
        exp.proxy_group = "TAG".into();
        exp.running_mode = Some("rule".into());
        exp.expected_node = Some("JP-01".into());
        cfg.vpn_expectation = Some(exp);
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();

        let runtime_dir = store.paths.watch().join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Stage a manifest-bound helper binary (`watch-sandbox-launcher`) and `components.json`
        let current_exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .unwrap();
        let helper_path = runtime_dir.join("watch-sandbox-launcher");
        hardened_helper::copy_signed(&current_exe, &helper_path);
        std::fs::write(
            runtime_dir.join("components.json"),
            hardened_helper::components(&helper_path).to_string(),
        )
        .unwrap();

        struct MockLiveVpnReader;
        impl VpnSourceReader for MockLiveVpnReader {
            fn read_observation(
                &self,
                _expectation: &VpnExpectation,
                _include_rules: bool,
                sample_seq: u64,
                epoch: VpnEpoch,
                now: f64,
            ) -> VpnObservation {
                let me = agent_watch_system::inspect_process_identity(std::process::id()).unwrap();
                VpnObservation {
                    source: "tag".into(),
                    source_instance: Some(format!(
                        "pid:{}:{}:{}",
                        me.pid, me.start_seconds, me.start_microseconds
                    )),
                    source_revision: Some("rev-prod-1".into()),
                    upstream_endpoint: Some("http://127.0.0.1:17890".into()),
                    upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
                    running_mode: ObservedField::Known("rule".into()),
                    tun_enabled: ObservedField::Known(false),
                    system_proxy_enabled: ObservedField::Unknown("system_proxy_not_sampled".into()),
                    selected_group: ObservedField::Known("TAG".into()),
                    selected_node: ObservedField::Known("JP-01".into()),
                    proxy_chain: ObservedField::Known(vec!["TAG".into(), "JP-01".into()]),
                    rules_digest: ObservedField::Unknown("controller_rules_not_sampled".into()),
                    sample_started_at: now,
                    observed_at: now,
                    valid_until: now + 5.0,
                    consistency: ObservationConsistency::RevisionVerified,
                    source_error: None,
                    sample_seq,
                    epoch,
                }
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mut stack = assemble_production_channel_stack_with_vpn_reader(
            store.clone(),
            stop.clone(),
            false,
            Some(Arc::new(MockLiveVpnReader)),
            |_req| Err(CoreError::new("unused", "unused")),
        )
        .expect("assemble production seatbelt stack");

        // 1. Verify Seatbelt registration service, staged deliverable entries, and VPN observer were wired in production assembly
        assert!(
            stack.sandbox_registry.is_some(),
            "Seatbelt production assembly must initialize SandboxLaunchRegistry"
        );
        assert!(
            stack.vpn_wake_handle.is_some(),
            "Seatbelt production assembly must initialize VPN observer wake handle"
        );
        let entry_deadline = Instant::now() + Duration::from_secs(3);
        while !store.paths.watch().join("entries/entries-manifest.json").is_file() {
            assert!(Instant::now() < entry_deadline, "background entry staging did not finish");
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            store.paths.watch().join("entries/bin/claude").is_file()
                && store.paths.watch().join("entries/entries-manifest.json").is_file(),
            "Production Seatbelt assembly must stage deliverable CLI shims and entries-manifest.json"
        );
        // 2. Verify I03 identity gate blocked production enablement (`sandbox_ready == false`)
        assert!(
            !stack.enforcer.sandbox_ready().unwrap(),
            "Production Seatbelt assembly must keep sandbox_ready=false while I03 is unverified"
        );
        let rt_meta = store
            .read_json(
                &store.paths.watch().join("state/seatbelt-runtime.json"),
                Value::Null,
            )
            .unwrap();
        assert_eq!(rt_meta["backend"], "seatbelt");
        assert_eq!(rt_meta["sandbox_ready"], false);
        assert_eq!(
            rt_meta["identity_report"]["blocker_code"],
            "gateway_server_identity_unverified_i03"
        );

        // External identities enter supervision without gaining gateway coverage.
        let deadline = Instant::now() + Duration::from_secs(2);
        let snap = loop {
            let now = native::now();
            let observation = SupervisionEvent::ProcessInventoryUpdated { family:"claude".into(),
                desktops:vec![(Desktop { pid:4100,start_seconds:900,start_microseconds:1 },true,"fixture".into())],
                processes:vec![BoundProcessToken::with_system_identity(4100,501,900,1,ProcessRole::DesktopMain)
                    .with_audit_token([501,501,20,501,20,4100,0,9])], observed_at:now };
            let s=stack.step_with_observations(vec![observation],now).unwrap();
            if s.families["claude"].vpn_epoch.is_some() { break s; }
            assert!(Instant::now()<deadline,"VPN observation worker did not deliver sample");
            stack.wait_or_drain(deadline,&stop);
        };
        assert_eq!(snap.families["claude"].backend, NetworkBackendKind::Seatbelt);
        assert!(!snap.families["claude"].sandbox_ready);
        assert!(
            snap.families["claude"]
                .unmanaged_member_pids
                .contains(&4100),
            "unregistered process must appear in unmanaged_member_pids"
        );
        assert_eq!(snap.families["claude"].active_members.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![4100]);
        assert!(snap.families["claude"].coverage_scope.protected_pids.is_empty());

        // Codex already running at the first round, a later launch, then exit.
        let codex = |pid| BoundProcessToken::with_system_identity(pid, 501, 901, 1, ProcessRole::Cli)
            .with_audit_token([501, 501, 20, 501, 20, pid, 0, 9]);
        for pids in [vec![4200], vec![4200, 4201], vec![4201]] {
            let now = native::now();
            let s = stack.step_with_observations(vec![SupervisionEvent::ProcessInventoryUpdated {
                family: "openai".into(), desktops: vec![],
                processes: pids.iter().map(|pid| codex(*pid)).collect(), observed_at: now,
            }], now).unwrap();
            let family = &s.families["openai"];
            assert_eq!(family.active_members.iter().map(|p| p.pid).collect::<Vec<_>>(), pids);
            assert_eq!(family.unmanaged_member_pids, pids);
            assert!(family.coverage_scope.protected_pids.is_empty());
            assert!(!family.sandbox_ready, "monitoring cannot bypass the I03 identity gate");
            assert_eq!(s.families["claude"].active_members.len(), 1, "families remain independent");
        }

        stack.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod r1_tests {
    use super::*;
    use agent_watch_core::config::Config;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn cli_metadata_and_inventory_share_local_codex_retarget_and_removal() {
        use std::{collections::BTreeMap, os::unix::fs::symlink};
        let root = PathBuf::from("/private/tmp").join(format!("cwm-cli-meta-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        fs::create_dir_all(root.join(".local/bin")).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let registry = SandboxLaunchRegistry::new("metadata", PolicyVersion { policy_digest:"p".into(), guard_policy_digest:"g".into() },
            agent_watch_system::SandboxPeerVerifier { expected_uid:agent_watch_system::effective_uid(), expected_helper_executable:"/fixture/helper".into(),
                expected_helper_sha256:"fixture".into(), expected_helper_cdhash:"0".repeat(40) }, None);
        let (tx, _rx) = std::sync::mpsc::channel();
        let a = root.join("image-a"); let b = root.join("image-b");
        for (path, bytes) in [(&a, b"a"), (&b, b"b")] { fs::write(path, bytes).unwrap(); fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap(); }
        let alias = root.join(".local/bin/codex");
        let absent = target_metadata_signature(&store, None);
        symlink(&a, &alias).unwrap();
        let first = target_metadata_signature(&store, None); assert_ne!(first, absent);
        refresh_and_stage_production_targets(&store, None, &registry, &tx).unwrap(); registry.refresh_executable_verifications();
        assert_eq!(registry.executable_verification_counts().1, 1);
        fs::remove_file(&alias).unwrap(); symlink(&b, &alias).unwrap();
        assert_ne!(first, target_metadata_signature(&store, None));
        refresh_and_stage_production_targets(&store, None, &registry, &tx).unwrap(); registry.refresh_executable_verifications();
        assert_eq!(registry.executable_verification_counts().1, 1, "old canonical path must not accumulate");
        fs::remove_file(&alias).unwrap();
        refresh_and_stage_production_targets(&store, None, &registry, &tx).unwrap(); registry.refresh_executable_verifications();
        assert_eq!(registry.executable_verification_counts(), (registry.executable_verification_counts().0, 0, 0));
        assert!(registry.replace_approved_targets(BTreeMap::new(), BTreeMap::new()).is_empty());
        let broken=root.join("Applications/Unreadable.app/Contents/MacOS/Main");
        fs::create_dir_all(broken.parent().unwrap()).unwrap();fs::write(&broken,b"private native fixture").unwrap();
        fs::set_permissions(&broken,fs::Permissions::from_mode(0o111)).unwrap();
        assert!(fs::File::open(&broken).is_err());
        fs::write(broken.parent().unwrap().parent().unwrap().join("Info.plist"),
            r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string><key>CFBundleExecutable</key><string>Main</string></dict></plist>"#).unwrap();
        symlink(&b,&alias).unwrap();
        assert_eq!(refresh_and_stage_production_targets(&store,None,&registry,&tx).unwrap_err().code,"target_approval_pending");
        registry.refresh_executable_verifications();
        assert_eq!(registry.executable_verification_counts().1,1,"normal Codex must stage despite unreadable Claude");
        let state=store.read_json(&store.paths.watch().join("state/target-discovery.json"),Value::Null).unwrap();
        assert_eq!(state["verification_pending"],true);
        assert!(state["selection_issues"].as_array().unwrap().contains(&json!("claude-desktop:target_fingerprint_failed")));
        fs::set_permissions(&broken,fs::Permissions::from_mode(0o755)).unwrap();
        refresh_and_stage_production_targets(&store,None,&registry,&tx).unwrap();registry.refresh_executable_verifications();
        assert_eq!(registry.executable_verification_counts().1,2,"recovered image must become verifiable on retry");
        assert_eq!(store.read_json(&store.paths.watch().join("state/target-discovery.json"),Value::Null).unwrap()["verification_pending"],false);
        fs::remove_dir_all(root).unwrap();
    }

    struct Fixture { root: PathBuf, stack: Option<ProductionChannelStack>, store: StateStore }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(stack) = self.stack.take() { stack.shutdown(); }
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn fixture(invalid_config: bool) -> Fixture {
        let root = PathBuf::from("/tmp").join(format!("cwr1-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.atomic_json(&store.paths.config(), &Config::default_for_new_install().value().unwrap()).unwrap();
        let runtime = store.paths.watch().join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let helper = runtime.join("watch-sandbox-launcher");
        hardened_helper::copy_signed(std::path::Path::new("/usr/bin/true"), &helper);
        fs::write(runtime.join("components.json"), hardened_helper::components(&helper).to_string()).unwrap();
        if invalid_config { fs::write(store.paths.config(), b"{").unwrap(); }
        let stack = assemble_production_channel_stack(store.clone(), Arc::new(AtomicBool::new(false)), false,
            |_| Err(CoreError::new("unused_fixture_audit", "unused"))).unwrap();
        Fixture { root, stack: Some(stack), store }
    }

    #[test]
    fn partial_listener_failures_retry_on_the_same_registry() {
        for registration_fails_first in [true, false] {
            let mut f = fixture(false);
            let stack = f.stack.as_mut().unwrap();
            stack.activate_local_interception = true;
            let original = stack.sandbox_registry.as_ref().unwrap().clone();
            stack.reconcile_controlled_backend_with_listeners(native::now(),
                |reg, path, stop| {
                    assert!(Arc::ptr_eq(reg, &original));
                    if registration_fails_first { Err(CoreError::new("fixture_registration_failure", "injected")) }
                    else { reg.start_registration_listener(path, stop) }
                },
                |enforcer, stop, now| {
                    if !registration_fails_first { Err(CoreError::new("fixture_proxy_failure", "injected")) }
                    else { enforcer.start_local_proxy_listener("127.0.0.1:0", stop, now) }
                }).unwrap();
            assert_eq!(stack.sandbox_registration_worker.is_none(), registration_fails_first);
            assert_eq!(stack.local_proxy_worker.is_some(), registration_fails_first);
            assert!(Arc::ptr_eq(stack.sandbox_registry.as_ref().unwrap(), &original));
            // Retry the same injected component listeners. The production
            // default now requires root launchd endpoint ownership and must
            // not silently fall back to a local bind when no service exists.
            stack.reconcile_controlled_backend_with_listeners(native::now(),
                |reg, path, stop| reg.start_registration_listener(path, stop),
                |enforcer, stop, now| enforcer.start_local_proxy_listener("127.0.0.1:0", stop, now)).unwrap();
            assert!(Arc::ptr_eq(stack.sandbox_registry.as_ref().unwrap(), &original));
            assert!(stack.sandbox_registration_worker.is_some());
            assert!(stack.local_proxy_worker.is_some());
            let port = stack.enforcer.local_proxy_port().unwrap();
            stack.reconcile_controlled_backend_with_listeners(native::now(),
                |_, _, _| panic!("must not duplicate a live registration listener"),
                |_, _, _| panic!("must not duplicate a live proxy listener")).unwrap();
            assert_eq!(stack.enforcer.local_proxy_port(), Some(port));
            assert!(!stack.enforcer.sandbox_ready().unwrap(), "I03 stays closed");
            assert!(stack.backend_workers_ready());
            let listener = if registration_fails_first { &stack.sandbox_registration_worker } else { &stack.local_proxy_worker };
            listener.as_ref().unwrap().cancel();
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let notice = stack.event_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).unwrap();
                if matches!(notice, SupervisionEvent::LeaseExpired { woke_from_sleep: false, .. }) { break; }
            }
            assert!(!stack.backend_workers_ready(), "listener exit must wake the authority after the worker has stopped");
        }
    }

    #[test]
    fn corrected_startup_config_updates_supervisor_before_registry_version() {
        let mut f = fixture(true);
        assert!(f.stack.as_ref().unwrap().sandbox_registry.is_none());
        let mut cfg = Config::default_for_new_install();
        cfg.proxy_url = "http://127.0.0.1:18765".into();
        cfg.enabled = true;
        // Simulate an explicit external repair; ConfigStore::save correctly refuses to
        // merge into a corrupt file, and this test must not weaken that protection.
        f.store.atomic_json(&f.store.paths.config(), &cfg.value().unwrap()).unwrap();
        let saved = ConfigStore { storage: f.store.clone() }.load().unwrap();
        let expected = ChannelSupervisor::compute_policy_version(&saved).unwrap();
        let stack = f.stack.as_mut().unwrap();
        // No VPN observer/file-change event exists in this fixture: the recovery path must apply it itself.
        stack.reconcile_controlled_backend(native::now()).unwrap();
        assert!(stack.sandbox_registry.is_some());
        assert_eq!(stack.supervisor.saved_policy_version(), &expected);
        assert_eq!(stack.last_policy_version.as_ref(), Some(&expected));
        assert_eq!(stack.supervisor.config().proxy_url, saved.proxy_url);
        assert!(stack.supervisor.config_blocking_reason().is_none());
        assert!(!stack.enforcer.sandbox_ready().unwrap());
    }

    #[test]
    fn metadata_refresh_preserves_unchanged_entries_and_observes_target_changes() {
        let f = fixture(false);
        let target = f.root.join("Applications/Claude.app/Contents/MacOS/Claude");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(f.root.join("Applications/Claude.app/Contents/Info.plist"),
            r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string><key>CFBundleExecutable</key><string>Claude</string></dict></plist>"#).unwrap();
        fs::write(&target, b"fixture-a").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let signature = target_metadata_signature(&f.store, Some(&f.store.paths.watch().join("runtime")));
        assert_eq!(signature, target_metadata_signature(&f.store, Some(&f.store.paths.watch().join("runtime"))));
        let entry = f.store.paths.watch().join("entries/apps/Claude (Controlled).app/Contents/Info.plist");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !entry.is_file() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(80));
        let modified = fs::metadata(&entry).unwrap().modified().unwrap();
        thread::sleep(Duration::from_millis(1200));
        assert_eq!(fs::metadata(&entry).unwrap().modified().unwrap(), modified,
            "unchanged metadata must not recopy/rewrite entries on every poll");
        fs::write(&target, b"fixture-b").unwrap();
        assert_ne!(signature, target_metadata_signature(&f.store, Some(&f.store.paths.watch().join("runtime"))));
        let sha = agent_watch_system::sha256_file_hex(&target).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !fs::read_to_string(&entry).unwrap().contains(&sha) {
            assert!(Instant::now() < deadline, "changed target was not refreshed");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn vpn_observer_worker_refreshes_immediately_on_wake_byte_without_exiting() {
        use agent_watch_core::vpn::{ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnObservation};
        use agent_watch_runtime::vpn_observer::VpnSourceReader;
        use std::io::Write;
        use std::sync::atomic::AtomicUsize;

        struct CountingReader(AtomicUsize);
        impl VpnSourceReader for CountingReader {
            fn read_observation(
                &self,
                _expectation: &VpnExpectation,
                _include_rules: bool,
                sample_seq: u64,
                epoch: VpnEpoch,
                now: f64,
            ) -> VpnObservation {
                self.0.fetch_add(1, Ordering::SeqCst);
                VpnObservation {
                    source: "clash-verge".into(),
                    source_instance: Some("inst-wake".into()),
                    source_revision: Some("rev-1".into()),
                    upstream_endpoint: Some("http://127.0.0.1:17890".into()),
                    upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
                    running_mode: ObservedField::Known("rule".into()),
                    tun_enabled: ObservedField::Known(false),
                    system_proxy_enabled: ObservedField::Known(false),
                    selected_group: ObservedField::Known("AI-Group".into()),
                    selected_node: ObservedField::Known("US-West-01".into()),
                    proxy_chain: ObservedField::Known(vec!["AI-Group".into(), "US-West-01".into()]),
                    rules_digest: ObservedField::Unknown("fixture".into()),
                    sample_started_at: now,
                    observed_at: now,
                    valid_until: now + 60.0,
                    consistency: ObservationConsistency::RevisionVerified,
                    source_error: None,
                    sample_seq,
                    epoch,
                }
            }
        }

        let root = std::env::temp_dir().join(format!("cw-vpn-wake-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let mut cfg = Config::default_for_new_install();
        cfg.proxy_mode = "clash-verge".into();
        cfg.proxy_url = "http://127.0.0.1:17890".into();
        let mut exp = VpnExpectation::unconfigured();
        exp.configured = true;
        exp.proxy_mode = "clash-verge".into();
        exp.proxy_url = "http://127.0.0.1:17890".into();
        cfg.vpn_expectation = Some(exp);
        store.atomic_json(&store.paths.config(), &cfg.value().unwrap()).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = Arc::new(CountingReader(AtomicUsize::new(0)));
        let (handle, mut wake_handle) = spawn_vpn_observation_worker(
            store,
            None,
            stop.clone(),
            tx,
            thread::current(),
            Arc::new(LocalTunnelEnforcer::new("vpn-wake-fixture")),
            None,
            Some(reader.clone()),
        )
        .unwrap();

        // 1. Initial sample arrives immediately on startup.
        let first = rx.recv_timeout(Duration::from_secs(2)).expect("initial VPN observation");
        let first_seq = match first {
            SupervisionEvent::VpnObservationUpdated { observation, .. } => observation.sample_seq,
            other => panic!("unexpected event: {other:?}"),
        };
        assert_eq!(first_seq, 1);

        // 2. Writing a refresh byte wakes the worker immediately without exiting.
        wake_handle.write_all(b"R").unwrap();
        let second = rx.recv_timeout(Duration::from_secs(2)).expect("on-demand refreshed VPN observation");
        let second_seq = match second {
            SupervisionEvent::VpnObservationUpdated { observation, .. } => observation.sample_seq,
            other => panic!("unexpected event: {other:?}"),
        };
        assert_eq!(second_seq, 2);
        assert!(!handle.is_finished(), "refresh wake byte must not terminate VPN observer thread");
        assert!(reader.0.load(Ordering::SeqCst) >= 2);

        // 3. Shutdown still stops cleanly when stop flag is set and wake handle drops.
        stop.store(true, Ordering::Release);
        drop(wake_handle);
        handle.join().expect("VPN observer worker must exit cleanly on shutdown");
        let _ = fs::remove_dir_all(&root);
    }
}

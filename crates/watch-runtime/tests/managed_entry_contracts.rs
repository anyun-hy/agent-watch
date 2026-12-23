#[path = "support/hardened_helper.rs"]
mod hardened_helper;

use agent_watch_core::{
    channel::PolicyVersion,
    controlled_launch::{
        AcceptedConnectionContext, ControlledLaunchRequest, ManagedInstanceState,
        ProxyAdaptationKind,
    },
    processes::LaunchTarget,
    vpn::VpnEpoch,
};
use agent_watch_runtime::{
    managed_entry::{
        classify_process_protection_state, is_script_file, prepare_desktop_managed_launch,
        resolve_script_launcher_context, snapshot_running_processes,
        stage_cli_entry_shim, stage_desktop_entry_bundle, DesktopEntryPreparation,
        DesktopManagedEntrySpec,
    },
    sandbox_launch::{
        build_helper_verifier_for_path, generate_nono_seatbelt_profile,
        register_helper_with_daemon, SandboxLaunchRegistry,
    },
    storage::{Paths, StateStore},
};
use agent_watch_system::{effective_uid, sha256_file_hex, SandboxPeerVerifier};
use std::{
    fs,
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

struct TempRoot(PathBuf);
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_store(prefix: &str) -> (TempRoot, StateStore) {
    let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let dir = std::env::temp_dir().join(format!("{prefix}-{short_id}"));
    fs::create_dir_all(&dir).unwrap();
    let store = StateStore::new(Paths::new(&dir).unwrap());
    (TempRoot(dir), store)
}

fn test_policy_version() -> PolicyVersion {
    PolicyVersion {
        policy_digest: "policy-entry-v1".into(),
        guard_policy_digest: "guard-entry-v1".into(),
    }
}

/// Read only the supplied installed build. No application or helper is executed.
#[test]
#[ignore = "requires a read-only path to the observed ChatGPT build 28661"]
fn chatgpt_28661_installed_components_block_both_desktop_aliases() {
    use agent_watch_core::processes::Kind;
    use agent_watch_runtime::{commands::SystemRunner, desktop_native::NativeDesktop, macos::Authority,
        target_discovery::DiscoveryHandle};
    use agent_watch_runtime::managed_entry_activation::{EntrySource, ManagedEntryActivationManager};
    let installed = std::env::var_os("CW_COMPATIBILITY_TEST_BUNDLE").expect("set the installed bundle path");
    let (tmp, storage) = make_temp_store("cw-aperitif-preflight");
    let helper = tmp.0.join("watch-process-control");
    fs::write(&helper, []).unwrap();
    let mut desktop = NativeDesktop::new(SystemRunner::development().unwrap(), helper, Authority::ExplicitPermit).unwrap();
    desktop.set_discovery(DiscoveryHandle::for_home(&storage.paths.home));
    let manager = ManagedEntryActivationManager::new(storage, "/unused".into(), "/unused".into(), None);
    for target in [LaunchTarget::ChatgptDesktop, LaunchTarget::CodexDesktop] {
        desktop.select_target_source(target, Path::new(&installed)).unwrap();
        let spec = desktop.build_managed_entry_spec().unwrap();
        let error = spec.check_seatbelt_compatibility().unwrap_err();
        assert_eq!(error.code, "desktop_sandbox_incompatible");
        let refused = desktop.open_via_sandbox_launcher(
            &tmp.0.join("absent-launcher"), &tmp.0.join("absent-socket"), "127.0.0.1:1", "fixture",
            test_policy_version(), None, None,
        ).unwrap_err();
        assert_eq!(refused.code, error.code);
        let source = EntrySource::Desktop { spec: spec.clone(), kind: Kind::OpenaiMain };
        let preview = manager.preview(target, &source).unwrap();
        assert!(preview.conflict_detected && preview.conflict_reason == Some(error.message));
        assert_eq!(manager.activate(target, &source, &Default::default()).unwrap_err().code, "desktop_sandbox_incompatible");
        assert!(!preview.destination_path.exists());
        let mut changed = spec;
        changed.target_fingerprint = "f".repeat(64);
        assert_eq!(changed.check_seatbelt_compatibility().unwrap_err().code, "desktop_sandbox_incompatible");
    }
}

#[test]
fn chatgpt_known_main_with_changed_aperitif_components_is_unverified() {
    let (tmp, _) = make_temp_store("cw-aperitif-update");
    let framework = tmp.0.join("Contents/Frameworks/Codex Framework.framework/Versions/Current");
    let helper = framework.join("Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)");
    let library = framework.join("Libraries/libaperitif.dylib");
    let mut spec = DesktopManagedEntrySpec {
        entry_bundle_id: DesktopManagedEntrySpec::entry_bundle_id_for(LaunchTarget::ChatgptDesktop).into(),
        target: LaunchTarget::ChatgptDesktop, target_bundle_id: "com.openai.codex".into(),
        target_bundle_path: fs::canonicalize(&tmp.0).unwrap(), target_executable: tmp.0.join("Contents/MacOS/ChatGPT"),
        target_fingerprint: "00305cecf34970bd6fffcd108812bb88888fbb89447ffb7d3bf966a43319a13f".into(),
        proxy_adaptation: ProxyAdaptationKind::EnvAndElectronSwitches,
    };
    assert_eq!(spec.check_seatbelt_compatibility().unwrap_err().code, "desktop_compatibility_unverified");
    for (path, size) in [(&helper, 51_568), (&library, 85_456)] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; size]).unwrap();
    }
    assert_eq!(spec.check_seatbelt_compatibility().unwrap_err().code, "desktop_compatibility_unverified");
    // Updated builds (e.g. 29513 / 29803 with a new main executable SHA/size) that
    // bundle Aperitif components are permitted via Upgrade B2 compatibility mode.
    spec.target_fingerprint = "f".repeat(64);
    assert!(DesktopManagedEntrySpec::bundle_has_aperitif_components(&spec.target_bundle_path));
    assert!(spec.check_seatbelt_compatibility().is_ok());
    assert!(spec.requires_no_sandbox_compat());
    // Once Aperitif components are absent, standard mode is used without --no-sandbox.
    fs::remove_file(&helper).unwrap();
    fs::remove_file(&library).unwrap();
    assert!(!DesktopManagedEntrySpec::bundle_has_aperitif_components(&spec.target_bundle_path));
    assert!(spec.check_seatbelt_compatibility().is_ok());
    assert!(!spec.requires_no_sandbox_compat());
}

#[test]
fn d02_already_running_unmanaged_desktop_is_reported_unprotected_and_never_claimed_protected() {
    let (tmp, store) = make_temp_store("cw-entry-d02");
    let app_bundle = tmp.0.join("Claude.app");
    let macos_dir = app_bundle.join("Contents/MacOS");
    fs::create_dir_all(&macos_dir).unwrap();
    let exe_path = macos_dir.join("Claude");
    // Copy a real Mach-O binary (`/bin/sleep`) so kernel proc_pidpath matches `Claude.app/Contents/MacOS/Claude`!
    fs::copy("/bin/sleep", &exe_path).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let spec = DesktopManagedEntrySpec::resolve_from_app_bundle(
        LaunchTarget::ClaudeDesktop,
        &app_bundle,
        "com.anthropic.claudefordesktop",
        "Claude",
    )
    .expect("resolve spec");
    assert_eq!(
        spec.entry_bundle_id,
        "io.local.watchpanel.entry.claude-desktop"
    );
    assert_eq!(
        spec.proxy_adaptation,
        ProxyAdaptationKind::EnvAndElectronSwitches
    );

    let exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap();
    let verifier = SandboxPeerVerifier {
        expected_uid: effective_uid(),
        expected_helper_executable: exe.to_string_lossy().into_owned(),
        expected_helper_sha256: sha256_file_hex(&exe).unwrap(),
        expected_helper_cdhash: "0".repeat(40),
    };
    let pv = test_policy_version();
    let registry = SandboxLaunchRegistry::new("boot-d02", pv.clone(), verifier, Some(store));

    // Spawn a REAL unmanaged process running `Claude.app/Contents/MacOS/Claude` (`D02`)
    let mut unmanaged_child = Command::new(&spec.target_executable)
        .arg("30")
        .spawn()
        .expect("spawn real unmanaged desktop process");
    let unmanaged_pid = unmanaged_child.id();

    let running = snapshot_running_processes().expect("live running process snapshot");
    let gw: SocketAddr = "127.0.0.1:18901".parse().unwrap();
    let prep = prepare_desktop_managed_launch(
        &spec,
        &running,
        &registry,
        "boot-d02",
        &pv,
        Some(VpnEpoch::new("vpn-1", 1)),
        gw,
        vec![],
    )
    .expect("prepare with real unmanaged process");

    match prep {
        DesktopEntryPreparation::AlreadyRunningUnmanaged {
            code,
            state,
            unmanaged_pids,
            ..
        } => {
            assert_eq!(code, "already_running_unmanaged");
            assert_eq!(state, ManagedInstanceState::RunningUnprotected);
            assert!(
                unmanaged_pids.contains(&unmanaged_pid),
                "expected live unmanaged pid {unmanaged_pid} in {unmanaged_pids:?}"
            );
        }
        other => panic!("expected AlreadyRunningUnmanaged, got: {other:?}"),
    }
    // Verify the unmanaged process is STILL alive (never killed automatically)
    assert!(
        unmanaged_child.try_wait().unwrap().is_none(),
        "unmanaged process must never be killed by prepare_desktop_managed_launch"
    );
    let _ = unmanaged_child.kill();
    let _ = unmanaged_child.wait();

    assert!(
        registry.instances().is_empty(),
        "unmanaged process must never be registered as a protected instance"
    );

    // Case 2: After unmanaged instance exits, `snapshot_running_processes()` -> ReadyToLaunch
    let running_after = snapshot_running_processes().expect("running after exit");
    let prep_clean = prepare_desktop_managed_launch(
        &spec,
        &running_after,
        &registry,
        "boot-d02",
        &pv,
        Some(VpnEpoch::new("vpn-1", 1)),
        gw,
        vec!["--flag".into()],
    )
    .expect("prepare clean");
    match prep_clean {
        DesktopEntryPreparation::ReadyToLaunch { request } => {
            assert_eq!(request.entry_id, "io.local.watchpanel.entry.claude-desktop");
            assert_eq!(request.target, LaunchTarget::ClaudeDesktop);
            assert_eq!(request.args, vec!["--flag".to_string()]);
        }
        other => panic!("expected ReadyToLaunch, got: {other:?}"),
    }
}

#[test]
fn d03_and_d04_direct_child_inherits_protection_while_out_of_tree_launchd_process_stays_unprotected() {
    if !hardened_helper::hardened_test_process("d03_and_d04_direct_child_inherits_protection_while_out_of_tree_launchd_process_stays_unprotected") {
        return;
    }
    // A failed assertion must not leave the unapproved long-running child
    // holding the hardened worker's captured output open.
    struct FixtureChild(std::process::Child);
    impl Drop for FixtureChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() && self.0.kill().is_err() {
                return;
            }
            let _ = self.0.wait();
        }
    }
    let (tmp, store) = make_temp_store("cw-entry-d03-d04");
    let exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap();
    let exe_str = exe.to_string_lossy().into_owned();
    let exe_sha = sha256_file_hex(&exe).unwrap();
    let verifier = SandboxPeerVerifier {
        expected_uid: effective_uid(),
        expected_helper_executable: exe_str.clone(),
        expected_helper_sha256: exe_sha.clone(),
        expected_helper_cdhash: hardened_helper::cdhash(&exe),
    };
    let pv = test_policy_version();
    let boot_id = "boot-d03";
    let registry = Arc::new(SandboxLaunchRegistry::new(
        boot_id,
        pv.clone(),
        verifier,
        Some(store),
    ));
    registry.approve_target_executable(&exe_str, &exe_sha);
    let sleep_real = fs::canonicalize("/bin/sleep").unwrap();
    registry.approve_target_executable(
        sleep_real.to_string_lossy(),
        sha256_file_hex(&sleep_real).unwrap(),
    );

    // Register current process and promote to ExecVerified via live loopback TCP socket
    let sock_path = tmp.0.join("reg-d03.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let reg_handle = registry
        .start_registration_listener(&sock_path, Arc::clone(&stop))
        .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let sbpl = generate_nono_seatbelt_profile(gw_addr, &[7890]).unwrap();

    let req = ControlledLaunchRequest {
        entry_id: "io.local.watchpanel.entry.claude-desktop".into(),
        target: LaunchTarget::ClaudeDesktop,
        target_executable: exe_str.clone(),
        target_fingerprint: exe_sha,
        args: vec![],
        cwd: None,
        proxy_adaptation: ProxyAdaptationKind::EnvAndElectronSwitches,
        gateway_endpoint: gw_addr.to_string(),
        policy_version: pv.clone(),
        vpn_epoch: Some(VpnEpoch::new("vpn-d03", 1)),
        launch_nonce: "nonce-d03-001".into(),
        executor_boot_id: boot_id.into(),
        script_entry: None,
        script_fingerprint: None,
        interpreter: None,
        interpreter_fingerprint: None,
        script_source: None,
        desktop_sandbox_compat_no_sandbox: false,
        extra_deny_read_write_paths: vec![],
        block_external_bypasses: true,
        allow_loopback_oauth_callback: false,
        isolated_browser_profile_dir: None,
    };
    let resp = register_helper_with_daemon(&sock_path, req, true, &sbpl).unwrap();
    assert!(resp.accepted, "owned hardened peer registration: {resp:?}");

    let client = TcpStream::connect(gw_addr).unwrap();
    let peer_addr = client.local_addr().unwrap();
    let (_accepted, _) = gw_listener.accept().unwrap();
    let ctx = AcceptedConnectionContext {
        connection_id: 1,
        protocol: agent_watch_core::channel::FlowTransportProtocol::TcpIpv4,
        peer_addr,
        local_addr: gw_addr,
        listener_boot_id: boot_id.into(),
        accepted_at: 1_700_000_200.0,
        socket_fd: None,
    };
    let attr = registry
        .attribute_accepted_connection(&ctx, 1_700_000_200.0)
        .expect("attribute main process");
    assert_eq!(attr.0, "claude");

    // D03: Spawn a REAL child process (`fork` + `exec` of `/bin/sleep`) from this registered parent
    let mut real_child = FixtureChild(Command::new(&sleep_real)
        .arg("30")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn real child process"));
    let real_child_pid = real_child.0.id();

    // D04: Spawn a detached/out-of-tree process whose parent exits immediately (so its ppid becomes 1 / launchd)
    let out_of_tree_pid_file = tmp.0.join("out_of_tree.pid");
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "/bin/sleep 30 >/dev/null 2>&1 & echo $! > '{}'",
            out_of_tree_pid_file.display()
        ))
        .status()
        .expect("spawn detached out-of-tree process");
    assert!(status.success());
    let out_of_tree_pid: u32 = fs::read_to_string(&out_of_tree_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Also spawn a non-bundled tool child (`/usr/bin/tail -f /dev/null`) inside the
    // Seatbelt-confined subtree and verify it is admitted by kernel lineage while an
    // out-of-tree process remains classified as RunningUnprotected.
    let mut in_tree_tool_child = FixtureChild(Command::new("/usr/bin/tail")
        .args(["-f", "/dev/null"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn in-tree tool child"));
    let in_tree_tool_pid = in_tree_tool_child.0.id();

    // Reconcile live kernel process trees and snapshot real running processes
    registry.reconcile_process_trees(1_700_000_201.0);
    let managed = registry.instances();
    assert_eq!(managed.len(), 1);
    assert!(
        managed[0]
            .controlled_subtree_pids
            .contains(&real_child_pid),
        "real forked child PID {real_child_pid} with approved SHA-256 must be registered in managed instance controlled_subtree_pids"
    );
    assert!(
        managed[0]
            .controlled_subtree_pids
            .contains(&in_tree_tool_pid),
        "in-tree non-bundled tool child PID {in_tree_tool_pid} inherits Seatbelt and must be registered in controlled_subtree_pids"
    );

    let live_procs = snapshot_running_processes().expect("live processes");
    let live_child_snap = live_procs
        .iter()
        .find(|p| p.pid == real_child_pid)
        .expect("find real child in kernel process table");
    assert_eq!(
        classify_process_protection_state(live_child_snap, &managed, boot_id, &pv),
        ManagedInstanceState::ExecVerified
    );

    let live_tool_snap = live_procs
        .iter()
        .find(|p| p.pid == in_tree_tool_pid)
        .expect("find in-tree tool child in kernel process table");
    assert_eq!(
        classify_process_protection_state(live_tool_snap, &managed, boot_id, &pv),
        ManagedInstanceState::ExecVerified,
        "in-tree tool child inherits Seatbelt and must be classified as ExecVerified"
    );

    let live_out_of_tree_snap = live_procs
        .iter()
        .find(|p| p.pid == out_of_tree_pid)
        .expect("find detached process in kernel process table");
    assert_eq!(
        classify_process_protection_state(live_out_of_tree_snap, &managed, boot_id, &pv),
        ManagedInstanceState::RunningUnprotected,
        "out-of-tree process (ppid != managed tree) must be classified as RunningUnprotected"
    );

    // Clean up real children and verify `reconcile_process_trees` prunes exited children
    let _ = real_child.0.kill();
    let _ = real_child.0.wait();
    let _ = in_tree_tool_child.0.kill();
    let _ = in_tree_tool_child.0.wait();
    unsafe {
        libc::kill(out_of_tree_pid as i32, libc::SIGKILL);
    }
    registry.reconcile_process_trees(1_700_000_202.0);
    assert!(
        !registry.instances()[0]
            .controlled_subtree_pids
            .contains(&real_child_pid),
        "exited child PID must be pruned from controlled_subtree_pids"
    );
    assert!(
        !registry.instances()[0]
            .controlled_subtree_pids
            .contains(&in_tree_tool_pid),
        "exited in-tree tool PID must be pruned from controlled_subtree_pids"
    );

    stop.store(true, Ordering::Release);
    let _ = reg_handle.join();
}

#[test]
fn staged_cli_shims_preserve_the_callers_arguments_stdio_and_environment() {
    use std::io::Write;
    let (tmp, _) = make_temp_store("cw-entry-cli");
    let work = fs::canonicalize(&tmp.0).unwrap();
    let engine = tmp.0.join("engine fixture");
    fs::write(&engine, br#"#!/bin/sh
printf '%s\0' "$PWD" "$CW_FIXTURE_MARKER" "$CW_SHIM_EXECUTABLE" "$@"
cat >&2
exit 42
"#).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    for (target, name) in [(LaunchTarget::ClaudeCli, "claude-cli"), (LaunchTarget::CodexCli, "codex-cli")] {
        let shim = stage_cli_entry_shim(&tmp.0.join("shims"), target, &engine).unwrap();
        let literal = "two words\n$(literal)";
        let mut child = Command::new(&shim)
            .args(["--home", literal, ""])
            .current_dir(&work)
            .env("CW_FIXTURE_MARKER", "inherited")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"fixture stdin\n").unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(42));
        assert_eq!(output.stderr, b"fixture stdin\n");
        let expected = [
            work.to_str().unwrap(), "inherited", shim.to_str().unwrap(),
            "launch", "--target", name, "--apply", "--", "--home", literal, "",
        ].join("\0") + "\0";
        assert_eq!(output.stdout, expected.as_bytes());
    }
}

#[test]
fn controlled_entry_async_batches_keep_later_file_receipts_out_of_earlier_actions() {
    let (tmp, _) = make_temp_store("cw-entry-batch");
    let production_source = include_str!("../../../monitor/ControlledEntry/ControlledEntryApp.swift");
    let main_marker = "@main\nstruct ControlledEntryApp";
    assert_eq!(production_source.matches(main_marker).count(), 1);
    // Compile the real production batch state in the same Swift file, making
    // private state accessible to this narrow regression without a public hook.
    let mut source = production_source.replacen(main_marker, "struct ControlledEntryApp", 1);
    source.push_str(r#"
extension ControlledEntryDelegate {
    static func assertIndependentBatches() async {
        let entry = ControlledEntryDelegate()
        entry.enqueueURLs([URL(string: "cw-fixture://first")!])
        let first = entry.takePendingActionBatch()
        precondition(first.urls == ["cw-fixture://first"] && first.files.isEmpty)
        precondition(first.incomingReplies.isEmpty)
        // These opaque IDs are state-only markers and are never passed to
        // AppKit. A separate real event fixture verifies suspend/resume.
        // Model an AppKit file event arriving while the prior action is awaiting
        // its target reply. The prior batch must not acknowledge that new file.
        let arrival = Task { @MainActor in
            entry.enqueueFiles(["/private/tmp/next-document.md"])
            entry.pendingIncomingReplies.append(IncomingAppleEventReply(
                suspensionID: OpaquePointer(bitPattern: 1)!, returnID: 101))
        }
        await arrival.value
        precondition(first.incomingReplies.isEmpty && first.files.isEmpty)
        precondition(entry.pendingIncomingReplies.map(\.returnID) == [101])
        let second = entry.takePendingActionBatch()
        precondition(second.files == ["/private/tmp/next-document.md"])
        precondition(second.incomingReplies.map(\.returnID) == [101] && second.urls.isEmpty)
        precondition(entry.pendingIncomingReplies.isEmpty)
        // A third request remains independent of the file operation's result;
        // finishing/failing the immutable second batch cannot consume it.
        entry.enqueueFiles(["/private/tmp/third-document.md"])
        entry.pendingIncomingReplies.append(IncomingAppleEventReply(
            suspensionID: OpaquePointer(bitPattern: 2)!, returnID: 102))
        precondition(second.files == ["/private/tmp/next-document.md"])
        let third = entry.takePendingActionBatch()
        precondition(third.files == ["/private/tmp/third-document.md"] && third.incomingReplies.map(\.returnID) == [102])
        let empty = entry.takePendingActionBatch()
        precondition(empty.files.isEmpty && empty.urls.isEmpty && empty.incomingReplies.isEmpty)
        print("BATCH_REPLY_OWNERSHIP_OK")
    }

    static func assertLaunchReceiptWakesWaiter() async throws {
        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? files.removeItem(at: root) }
        let executable = root.appendingPathComponent("owned-sleeper")
        try files.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: executable)
        let process = Process()
        process.executableURL = executable
        process.arguments = ["10"]
        try process.run()
        defer { if process.isRunning { process.terminate() }; process.waitUntilExit() }

        let entry = ControlledEntryDelegate()
        entry.targetBundleId = "example.fixture." + UUID().uuidString
        entry.targetExecutable = executable.path
        entry.watchStateDir = root.path
        let pid = process.processIdentifier
        let identity = entry.inspectKernelProcessIdentity(pid: pid)!
        let runtime = root.appendingPathComponent("seatbelt-runtime.json")
        let records = root.appendingPathComponent("managed-launch-instances.json")
        try JSONSerialization.data(withJSONObject: ["executor_boot_id":"current"]).write(to: runtime, options: .atomic)
        func publish(_ boot: String) throws {
            let record: [String: Any] = ["instance_id":"owned", "entry_id":"fixture", "target":entry.target,
                "pid":pid, "uid":identity.uid, "start_seconds":identity.startSec,
                "start_microseconds":identity.startUsec, "expected_executable":executable.path,
                "state":"exec_verified", "executor_boot_id":boot]
            try JSONSerialization.data(withJSONObject: [record]).write(to: records, options: .atomic)
        }
        try publish("previous")
        let waiter = Task { await entry.waitForVerifiedInstance() }
        try await Task.sleep(for: .milliseconds(150))
        try publish("current")
        let verified = await waiter.value
        precondition(verified?.pid == pid && verified?.instanceId == "owned")
        try publish("previous")
        let unavailable = await entry.waitForVerifiedInstance()
        precondition(unavailable == nil, "unchanged stale registration must time out")
    }
}
@main struct ControlledEntryBatchRegression {
    @MainActor static func main() async throws {
        await ControlledEntryDelegate.assertIndependentBatches()
        try await ControlledEntryDelegate.assertLaunchReceiptWakesWaiter()
    }
}
"#);
    let source_path = tmp.0.join("ControlledEntryBatchRegression.swift");
    let binary = tmp.0.join("ControlledEntryBatchRegression");
    let cache = tmp.0.join("swift-module-cache");
    fs::create_dir_all(&cache).unwrap();
    fs::write(&source_path, source).unwrap();
    let compile = Command::new("xcrun").args(["swiftc", "-swift-version", "5", "-parse-as-library",
        "-module-cache-path", cache.to_str().unwrap(), source_path.to_str().unwrap(),
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../monitor/Sources/BoundedDiagnosticLog.swift"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../monitor/Sources/MonitorPublicationObserver.swift"),
        "-framework", "AppKit", "-framework", "Foundation", "-o", binary.to_str().unwrap()])
        .output().expect("compile actual entry batch state");
    assert!(compile.status.success(), "{}", String::from_utf8_lossy(&compile.stderr));
    let run = Command::new(&binary).output().expect("run batch state regression");
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert!(String::from_utf8_lossy(&run.stdout).contains("BATCH_REPLY_OWNERSHIP_OK"));
}

#[test]
fn controlled_entry_appkit_component_reopens_real_window_and_checks_standard_event_results() {
    // Acceptance requirement remains explicit. A received/read file without a
    // standard completion reply does NOT satisfy it, even when the wrapper
    // correctly reports that uncertainty. Do not ignore or weaken this case.
    run_controlled_entry_appkit_fixture(true);
}

#[test]
fn controlled_entry_async_transport_preserves_file_completion_uncertainty_without_retry() {
    // A separate negative case reads the file but deliberately suspends the
    // standard reply. Delivery alone must never be promoted to completion.
    run_controlled_entry_appkit_fixture(false);
}

fn run_controlled_entry_appkit_fixture(require_file_completion: bool) {
    let (tmp, store) = make_temp_store("cw-entry-d01");
    let current_exe = std::env::current_exe().unwrap();
    let debug_dir = current_exe.parent().unwrap().parent().unwrap();
    let launcher_bin = hardened_helper::copy_signed(&debug_dir.join("watch-sandbox-launcher"), &tmp.0.join("watch-sandbox-launcher"));
    assert!(
        launcher_bin.is_file(),
        "expected watch-sandbox-launcher at {}",
        launcher_bin.display()
    );

    // 1. Compile the real `ControlledEntry` binary from `monitor/ControlledEntry/ControlledEntryApp.swift`
    let swift_src = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../monitor/ControlledEntry/ControlledEntryApp.swift"
    ));
    let plist_tpl = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../monitor/ControlledEntry/Info.plist.in"
    ));
    let controlled_entry_bin = tmp.0.join("ControlledEntry");
    let module_cache = tmp.0.join("swift-module-cache");
    fs::create_dir_all(&module_cache).unwrap();
    let min_macos = include_str!("../../../monitor/macos-minimum.txt").trim();
    let swift_target = format!("arm64-apple-macosx{min_macos}");
    let compile_status = Command::new("swiftc")
        .args([
            "-module-cache-path",
            &module_cache.to_string_lossy(),
            "-target",
            swift_target.as_str(),
            "-O",
            "-parse-as-library",
            &swift_src.to_string_lossy(),
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../monitor/Sources/BoundedDiagnosticLog.swift"),
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../monitor/Sources/MonitorPublicationObserver.swift"),
            "-o",
            &controlled_entry_bin.to_string_lossy(),
            "-framework",
            "AppKit",
            "-framework",
            "Foundation",
        ])
        .status()
        .expect("compile ControlledEntryApp.swift");
    assert!(compile_status.success(), "swiftc failed to compile ControlledEntryApp.swift");

    // 2. Build a self-owned AppKit target with an actual window and standard
    //    document/URL handlers. It stays alive only while our fixture flag exists.
    let orig_app = tmp.0.join("WatchFixture.app");
    let orig_macos = orig_app.join("Contents/MacOS");
    fs::create_dir_all(&orig_macos).unwrap();
    let orig_exe = orig_macos.join("WatchFixture");
    fs::write(orig_app.join("Contents/Info.plist"),
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>io.local.watchpanel.fixture.target</string><key>CFBundleExecutable</key><string>WatchFixture</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>").unwrap();
    let document_file = tmp.0.join("document.md");
    fs::write(&document_file, "controlled-entry-document").unwrap();
    let window_state_file = tmp.0.join("window_state.txt");
    let keep_alive_file = tmp.0.join("keep_alive.flag");
    fs::write(&keep_alive_file, "1").unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let target_src = tmp.0.join("MockDesktopTarget.swift");
    fs::write(
        &target_src,
        r#"import AppKit
let app = NSApplication.shared
app.setActivationPolicy(.regular)
let env = ProcessInfo.processInfo.environment
let stateFile = env["CW_MOCK_WINDOW_STATE"] ?? ""
let keepAliveFile = env["CW_MOCK_KEEP_ALIVE"] ?? ""
let closeFile = keepAliveFile + ".close"
let myPid = ProcessInfo.processInfo.processIdentifier
func record(_ line: String) {
    let previous = (try? String(contentsOfFile: stateFile, encoding: .utf8)) ?? ""
    try? (previous + line + "\n").write(toFile: stateFile, atomically: true, encoding: .utf8)
}
final class MockAppDelegate: NSObject, NSApplicationDelegate {
    var documentWindows: [NSWindow] = []
    let window = NSWindow(contentRect: NSRect(x: 120, y: 120, width: 360, height: 180),
                          styleMask: [.titled, .closable], backing: .buffered, defer: false)
    override init() {
        super.init()
        window.title = "Watch controlled entry fixture"
        window.isReleasedWhenClosed = false
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        window.makeKeyAndOrderFront(nil)
        record("RECEIVED_REOPEN_PID=\(myPid) VISIBLE=\(window.isVisible ? 1 : 0)")
        return window.isVisible
    }
    @objc func handleOpenDocuments(_ event: NSAppleEventDescriptor, reply: NSAppleEventDescriptor) {
        let err = AEKeyword(keyErrorNumber)
        record("ODOC_HANDLER_PID=\(myPid) REPLY_TYPE=\(reply.descriptorType)")
        guard let list = event.paramDescriptor(forKeyword: AEKeyword(keyDirectObject)),
              list.descriptorType == DescType(typeAEList), list.numberOfItems > 0 else {
            reply.setParam(NSAppleEventDescriptor(int32: -1700), forKeyword: err)
            return
        }
        let filenames = (1...list.numberOfItems).compactMap { index -> String? in
            guard let item = list.atIndex(index) else { return nil }
            record("ODOC_ITEM_TYPE=\(item.descriptorType)")
            return (item.fileURLValue ?? item.coerce(toDescriptorType: DescType(typeFileURL))?.fileURLValue)?.path
        }
        guard filenames.count == list.numberOfItems else {
            reply.setParam(NSAppleEventDescriptor(int32: -1700), forKeyword: err)
            return
        }
        let contents = filenames.map { try? String(contentsOfFile: $0, encoding: .utf8) }
        let readable = !contents.isEmpty && contents.allSatisfy { $0 == "controlled-entry-document" }
        record("RECEIVED_FILES_PID=\(myPid) FILES=\(filenames.joined(separator: ",")) READABLE=\(readable ? 1 : 0)")
        guard readable else {
            reply.setParam(NSAppleEventDescriptor(int32: -10000), forKeyword: err)
            return
        }
        guard env["CW_MOCK_PRESENT_DOCUMENT"] == "1" else {
            guard NSAppleEventManager.shared().suspendCurrentAppleEvent() != nil else { exit(91) }
            record("DOCUMENT_REPLY_SUSPENDED_PID=\(myPid)")
            return
        }
        // The former delegate opened the window but its open/print reply
        // never reached the sender. Complete the real odoc reply descriptor
        // directly, after the fixture actually presents the document.
        let document = NSWindow(contentRect: NSRect(x: 160, y: 160, width: 360, height: 180),
                                styleMask: [.titled, .closable], backing: .buffered, defer: false)
        document.isReleasedWhenClosed = false
        document.title = "Watch document fixture"
        let text = NSTextView(frame: document.contentView!.bounds)
        text.string = contents[0] ?? ""
        document.contentView = text
        documentWindows.append(document)
        document.makeKeyAndOrderFront(nil)
        record("DOCUMENT_OPENED_PID=\(myPid) VISIBLE=\(document.isVisible ? 1 : 0)")
        reply.setParam(NSAppleEventDescriptor(int32: document.isVisible ? 0 : -10000), forKeyword: err)
    }
    @objc func handleGetURL(_ event: NSAppleEventDescriptor, reply: NSAppleEventDescriptor) {
        guard let url = event.paramDescriptor(forKeyword: AEKeyword(keyDirectObject))?.stringValue else {
            reply.setParam(NSAppleEventDescriptor(int32: -1700), forKeyword: AEKeyword(keyErrorNumber))
            return
        }
        if url == "cw-fixture://reject" {
            record("TARGET_REJECTED_URL_PID=\(myPid)")
            // Use a handled-but-failed result. -1708 means not handled and
            // can trigger another AppKit dispatch, not a sender retry.
            reply.setParam(NSAppleEventDescriptor(int32: -10000), forKeyword: AEKeyword(keyErrorNumber))
        } else {
            record("RECEIVED_URL_PID=\(myPid) URL=\(url)")
            reply.setParam(NSAppleEventDescriptor(int32: 0), forKeyword: AEKeyword(keyErrorNumber))
        }
    }
}
let delegate = MockAppDelegate()
app.delegate = delegate
NSAppleEventManager.shared().setEventHandler(delegate,
    andSelector: #selector(MockAppDelegate.handleGetURL(_:reply:)),
    forEventClass: AEEventClass(kInternetEventClass), andEventID: AEEventID(kAEGetURL))
app.finishLaunching()
DispatchQueue.main.async {
    NSAppleEventManager.shared().setEventHandler(delegate,
        andSelector: #selector(MockAppDelegate.handleOpenDocuments(_:reply:)),
        forEventClass: AEEventClass(kCoreEventClass), andEventID: AEEventID(kAEOpenDocuments))
    delegate.window.makeKeyAndOrderFront(nil)
    record("WINDOW_READY=\(delegate.window.isVisible ? 1 : 0) PID=\(myPid)")
    record("PROXY=\(env["HTTP_PROXY"] ?? "") SANDBOX=\(env["CW_CONTROLLED_SANDBOX"] ?? "")")
}
let lifecycleTimer = Timer.scheduledTimer(withTimeInterval: 0.025, repeats: true) { _ in
    guard FileManager.default.fileExists(atPath: keepAliveFile) else { exit(0) }
    if FileManager.default.fileExists(atPath: closeFile) {
        try? FileManager.default.removeItem(atPath: closeFile)
        delegate.window.close()
        record("WINDOW_CLOSED_PID=\(myPid) VISIBLE=\(delegate.window.isVisible ? 1 : 0)")
    }
}
app.run()
"#,
    )
    .unwrap();
    let target_compile = Command::new("swiftc")
        .args([
            "-module-cache-path",
            &module_cache.to_string_lossy(),
            "-target",
            swift_target.as_str(),
            "-O",
            target_src.to_str().unwrap(),
            "-o",
            orig_exe.to_str().unwrap(),
        ])
        .status()
        .expect("compile MockDesktopTarget.swift");
    assert!(target_compile.success(), "swiftc failed to compile MockDesktopTarget.swift");
    let orig_sha_before = sha256_file_hex(&orig_exe).unwrap();

    // 3. Start the real registry listener and helper. The shell adapter below
    //    substitutes for watch-engine, so this is not production engine acceptance.
    let verifier = build_helper_verifier_for_path(&launcher_bin).expect("helper verifier");
    let pv = test_policy_version();
    let boot_id = "boot-d01-real";
    let state_dir = store.paths.watch().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    store
        .atomic_json(
            &state_dir.join("seatbelt-runtime.json"),
            &serde_json::json!({
                "executor_boot_id": boot_id,
                "gateway_endpoint": gw_addr.to_string(),
                "sandbox_ready": true
            }),
        )
        .unwrap();
    let registry = Arc::new(SandboxLaunchRegistry::new(
        boot_id,
        pv.clone(),
        verifier,
        Some(store.clone()),
    ));
    let orig_exe_canon = fs::canonicalize(&orig_exe).unwrap();
    registry.approve_target_executable(
        orig_exe_canon.to_string_lossy(),
        &orig_sha_before,
    );

    let reg_sock = tmp.0.join("reg-d01.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let reg_handle = registry
        .start_registration_listener(&reg_sock, Arc::clone(&stop))
        .unwrap();

    // Create a thin watch-engine launch adapter that spawns the real `watch-sandbox-launcher`
    // in the background (matching desktop `.app` launch behavior) and waits until the window is ready.
    let req_template = ControlledLaunchRequest {
        entry_id: "io.local.watchpanel.entry.claude-desktop".into(),
        target: LaunchTarget::ClaudeDesktop,
        target_executable: orig_exe_canon.to_string_lossy().into_owned(),
        target_fingerprint: orig_sha_before.clone(),
        args: vec![],
        cwd: None,
        proxy_adaptation: ProxyAdaptationKind::EnvAndElectronSwitches,
        gateway_endpoint: gw_addr.to_string(),
        policy_version: pv.clone(),
        vpn_epoch: Some(VpnEpoch::new("vpn-d01", 1)),
        launch_nonce: "nonce-d01-real-001".into(),
        executor_boot_id: boot_id.into(),
        script_entry: None,
        script_fingerprint: None,
        interpreter: None,
        interpreter_fingerprint: None,
        script_source: None,
        desktop_sandbox_compat_no_sandbox: false,
        extra_deny_read_write_paths: vec![],
        block_external_bypasses: true,
        allow_loopback_oauth_callback: false,
        isolated_browser_profile_dir: None,
    };
    let req_json = serde_json::to_string(&req_template).unwrap();
    let real_helper_dispatch = tmp.0.join("watch-helper-dispatch");
    let events_log_file = tmp.0.join("forwarded_events.log");
    let target_stdout = tmp.0.join("target.stdout");
    let target_stderr = tmp.0.join("target.stderr");
    fs::write(
        &real_helper_dispatch,
        format!(
            "#!/bin/sh\nCW_MOCK_PRESENT_DOCUMENT='{}' CW_MOCK_WINDOW_STATE='{}' CW_MOCK_KEEP_ALIVE='{}' '{}' --launch-json '{}' --registration-socket '{}' >'{}' 2>'{}' &\nfixture_pid=$!\nattempt=0\nwhile [ \"$attempt\" -lt 160 ]; do\n  if /usr/bin/grep -q '^WINDOW_READY=1 ' '{}' 2>/dev/null; then echo '{{\"status\":\"ok\"}}'; exit 0; fi\n  if ! kill -0 \"$fixture_pid\" 2>/dev/null; then echo 'owned AppKit target exited before readiness' >&2; exit 71; fi\n  attempt=$((attempt + 1))\n  sleep 0.05\ndone\necho 'owned AppKit target did not confirm a visible window before deadline' >&2\nexit 72\n",
            if require_file_completion { "1" } else { "0" },
            window_state_file.display(),
            keep_alive_file.display(),
            launcher_bin.display(),
            req_json,
            reg_sock.display(),
            target_stdout.display(),
            target_stderr.display(),
            window_state_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&real_helper_dispatch, fs::Permissions::from_mode(0o755)).unwrap();

    // 4. Stage the real `Claude (Controlled).app` bundle using production `stage_desktop_entry_bundle`
    let spec = DesktopManagedEntrySpec::resolve_from_app_bundle(
        LaunchTarget::ClaudeDesktop,
        &orig_app,
        "io.local.watchpanel.fixture.target",
        "WatchFixture",
    )
    .expect("resolve spec for D01");
    let _ = plist_tpl;
    let apps_dir = store.paths.watch().join("entries/apps");
    let wrapper_app = stage_desktop_entry_bundle(
        &apps_dir,
        &spec,
        &real_helper_dispatch,
        &launcher_bin,
        Some(&controlled_entry_bin),
    )
    .expect("stage desktop entry bundle");
    let wrapper_exe = wrapper_app.join("Contents/MacOS/ControlledEntry");
    assert!(wrapper_exe.is_file());

    // Component smoke uses the generated plist without state-dir overrides.
    // Finder and the actual engine/production identity gate are not exercised here.
    // 5. Execute the staged controlled-entry binary:
    //    `ControlledEntry -> fixture adapter -> watch-sandbox-launcher -> Seatbelt -> WatchFixture`
    let output = Command::new(&wrapper_exe)
        .env("CW_ENTRY_TARGET", "claude-desktop")
        .env("CW_TARGET_EXECUTABLE", &orig_exe_canon)
        .env("CW_WATCH_BINARY", &real_helper_dispatch)
        .env("CW_TARGET_STATE_FILE", &window_state_file)
        .env("CW_ENTRY_EVENT_LOG", &events_log_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run staged ControlledEntry");
    assert!(
        output.status.success(),
        "ControlledEntry launch failed: status={:?}, stdout={}, stderr={}, events={}, target_stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&events_log_file).unwrap_or_default(),
        fs::read_to_string(&target_stderr).unwrap_or_default()
    );

    // Verify target desktop `.app` ran inside Seatbelt and wrote its window state file!
    let window_state = fs::read_to_string(&window_state_file).expect("read window_state.txt");
    assert!(window_state.contains("WINDOW_READY=1"));
    assert!(window_state.contains(&format!("PROXY=http://{gw_addr}")));
    assert!(window_state.contains("SANDBOX=\n") || window_state.ends_with("SANDBOX="));

    // Verify `SandboxLaunchRegistry` recorded the registered desktop instance,
    // and transition it to `ExecVerified` via `reconcile_process_trees()` (R3/R5.2)
    let instances_before = registry.instances();
    assert_eq!(instances_before.len(), 1);
    assert_eq!(instances_before[0].state, ManagedInstanceState::SandboxApplied);
    registry.reconcile_process_trees(1_700_000_300.0);
    let instances = registry.instances();
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].state, ManagedInstanceState::ExecVerified);
    let managed_pid = instances[0].pid;

    // Close a real NSWindow inside the live target, then reopen the same PID.
    fs::write(keep_alive_file.with_extension("flag.close"), "close").unwrap();
    let mut closed_state = String::new();
    for _ in 0..80 {
        closed_state = fs::read_to_string(&window_state_file).unwrap_or_default();
        if closed_state.contains(&format!("WINDOW_CLOSED_PID={managed_pid} VISIBLE=0")) { break; }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(closed_state.contains(&format!("WINDOW_CLOSED_PID={managed_pid} VISIBLE=0")), "actual target window was not closed: {closed_state}");
    let reopen_out = Command::new(&wrapper_exe)
        .env("CW_ENTRY_EVENT_LOG", &events_log_file)
        .args(["--reopen", "--open-url", "cw-fixture://open"])
        .output().expect("run controlled window reopen and standard URL delivery");
    let events_logged = fs::read_to_string(&events_log_file).unwrap_or_default();
    assert!(reopen_out.status.success(), "entry failed: {:?}, stderr={}, log={events_logged}, target_state={}, target_stderr={}",
        reopen_out.status.code(), String::from_utf8_lossy(&reopen_out.stderr),
        fs::read_to_string(&window_state_file).unwrap_or_default(),
        fs::read_to_string(&target_stderr).unwrap_or_default());
    let target_received = fs::read_to_string(&window_state_file).unwrap();
    assert!(target_received.contains(&format!("RECEIVED_REOPEN_PID={managed_pid} VISIBLE=1")), "window was not reopened in same target: {target_received}");
    assert!(target_received.contains(&format!("RECEIVED_URL_PID={managed_pid} URL=cw-fixture://open")), "target did not receive URL: {target_received}");
    eprintln!("AppKit fixture: real window closed/reopened in same PID; standard URL received");

    // A delivered AppleEvent can still contain an application-level error.
    // It must fail the wrapper, without retrying and duplicating the action.
    let rejected = Command::new(&wrapper_exe)
        .env("CW_ENTRY_EVENT_LOG", &events_log_file)
        .args(["--open-url", "cw-fixture://reject"])
        .output().expect("send rejected URL event");
    assert_eq!(rejected.status.code(), Some(74));
    let target_after_rejection = fs::read_to_string(&window_state_file).unwrap();
    assert_eq!(target_after_rejection.matches("TARGET_REJECTED_URL_PID=").count(), 1, "target_state={target_after_rejection}, wrapper_log={}", fs::read_to_string(&events_log_file).unwrap_or_default());
    let error_log = fs::read_to_string(&events_log_file).unwrap();
    assert!(error_log.contains("apple_event_target_failed") && error_log.contains("-10000"), "target error was not surfaced: {error_log}");
    eprintln!("AppKit fixture: target errn=-10000 surfaced once with wrapper exit 74");

    let file_out = Command::new(&wrapper_exe)
        .env("CW_ENTRY_EVENT_LOG", &events_log_file)
        .args(["--open-file", document_file.to_str().unwrap()])
        .output().expect("deliver one standard file event");
    let target_received = fs::read_to_string(&window_state_file).unwrap();
    let file_events = fs::read_to_string(&events_log_file).unwrap_or_default();
    let received_file = target_received.lines().find_map(|line| {
        line.strip_prefix(&format!("RECEIVED_FILES_PID={managed_pid} FILES="))
            .and_then(|value| value.strip_suffix(" READABLE=1"))
    }).unwrap_or_else(|| panic!("AppKit must receive and read the standard file event: status={:?}, target_state={target_received}, wrapper_log={file_events}, target_stderr={}",
        file_out.status.code(), fs::read_to_string(&target_stderr).unwrap_or_default()));
    assert_eq!(fs::canonicalize(received_file).unwrap(), fs::canonicalize(&document_file).unwrap(), "AppKit must decode the requested file URL");
    assert_eq!(target_received.matches("RECEIVED_FILES_PID=").count(), 1, "one input file event must be delivered once");
    eprintln!("AppKit fixture: standard file URL decoded/read exactly once by the managed PID");
    if require_file_completion {
        assert!(target_received.contains(&format!("DOCUMENT_OPENED_PID={managed_pid} VISIBLE=1")),
            "successful document open must present its window: {target_received}");
        assert!(file_out.status.success(), "standard file reply unconfirmed: status={:?}, wrapper_log={file_events}, target_state={target_received}", file_out.status.code());
        let events: Vec<serde_json::Value> = file_events.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let forwarded_files: Vec<_> = events.iter().filter(|event| event["event"] == "forward_open_items" && event["file_count"].as_u64().is_some_and(|count| count > 0)).collect();
        assert_eq!(forwarded_files.len(), 1);
        assert_eq!(forwarded_files[0]["apple_event_reply_confirmed"], true);
        assert_eq!(forwarded_files[0]["status"], "ok");
        eprintln!("AppKit fixture: actual document window opened and standard completion reply confirmed");
    } else {
        assert!(!target_received.contains("DOCUMENT_OPENED_PID="));
        assert!(target_received.contains(&format!("DOCUMENT_REPLY_SUSPENDED_PID={managed_pid}")));
        assert_eq!(file_out.status.code(), Some(74), "missing completion must not become success: {file_events}");
        let events: Vec<serde_json::Value> = file_events.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(events.iter().filter(|event| event["error"] == "apple_event_reply_timeout" && event["outcome"] == "unconfirmed").count(), 1,
            "one missing reply must produce one unconfirmed timeout: {file_events}");
        let forwarded_files: Vec<_> = events.iter().filter(|event| event["event"] == "forward_open_items" && event["file_count"].as_u64().is_some_and(|count| count > 0)).collect();
        assert_eq!(forwarded_files.len(), 1, "file delivery must not retry: {file_events}");
        assert_eq!(forwarded_files[0]["apple_event_reply_confirmed"], false);
        assert_ne!(forwarded_files[0]["status"], "ok");
        eprintln!("AppKit transport: missing file completion remains unconfirmed/74, no retry or false success");
    }

    // Clean up background desktop script
    let _ = fs::remove_file(&keep_alive_file);

    // 7. Verify original `.app` binary was NEVER modified
    let orig_sha_after = sha256_file_hex(&orig_exe).unwrap();
    assert_eq!(
        orig_sha_before, orig_sha_after,
        "original .app binary must never be modified by the wrapper entry"
    );

    // 8. Verify R5.1 `stage_deliverable_entries` creates `<watch_dir>/entries/{apps,bin}` and `entries-manifest.json`
    let deliverables = agent_watch_runtime::managed_entry::stage_deliverable_entries(
        &store.paths.watch().join("entries"),
        std::slice::from_ref(&spec),
        &real_helper_dispatch,
        &launcher_bin,
        Some(&controlled_entry_bin),
    )
    .expect("stage deliverable entries");
    assert_eq!(deliverables.desktop_bundles.len(), 1);
    assert!(Path::new(&deliverables.desktop_bundles[0]).is_dir());
    assert_eq!(deliverables.cli_shims.len(), 3);
    assert!(store
        .paths
        .watch()
        .join("entries/entries-manifest.json")
        .is_file());

    stop.store(true, Ordering::Release);
    let _ = reg_handle.join();
}

#[test]
fn n2_managed_entry_activation_lifecycle_preview_activate_status_deactivate() {
    use agent_watch_runtime::managed_entry_activation::{EntryActivity, EntryShell, EntrySource, ManagedEntryActivationManager};
    let (tmp, store) = make_temp_store("cw-n2-activation");
    let root = fs::canonicalize(&tmp.0).unwrap();
    let shims = root.join("bin");
    let original = root.join("native-original");
    fs::copy("/bin/sleep", &original).unwrap();
    let original_bytes = fs::read(&original).unwrap();
    let rc = root.join(".zshrc");
    fs::write(&rc, b"# user bytes without newline").unwrap();
    let source = EntrySource::Cli { entry_path: original.clone(), executable: original.clone(),
        sha256: sha256_file_hex(&original).unwrap(), kind: agent_watch_core::processes::Kind::ClaudeCode, script: false };
    let mut manager = ManagedEntryActivationManager::new(store, root.join("watch-engine"), root.join("watch-sandbox-launcher"), None);
    manager.set_shims_dir(shims.clone());
    manager.set_shell(EntryShell::Zsh);
    let preview = manager.preview(LaunchTarget::ClaudeCli, &source).unwrap();
    assert_eq!(preview.destination_path, shims.join("claude"));
    assert_eq!(preview.shell_config_path.as_deref(), Some(rc.as_path()));
    assert!(!preview.conflict_detected && !shims.exists());
    assert_eq!(fs::read(&rc).unwrap(), b"# user bytes without newline");
    assert!(!manager.status(LaunchTarget::ClaudeCli, EntryActivity::default()).unwrap().entry_generated);
    for _ in 0..2 {
        let result = manager.activate(LaunchTarget::ClaudeCli, &source, &EntryActivity::default()).unwrap();
        assert_eq!(result.status, "activated");
        assert!(result.activation_configured);
    }
    let status = manager.status(LaunchTarget::ClaudeCli, EntryActivity::default()).unwrap();
    assert!(status.entry_generated && status.activation_configured);
    assert!(!status.current_invocation_verified);
    assert_ne!(status.shell_resolution, "verified");
    let mut bytes = fs::read(&rc).unwrap();
    bytes.extend(b"# user edit outside managed block\n");
    fs::write(&rc, &bytes).unwrap();
    assert!(manager.deactivate(LaunchTarget::ClaudeCli).unwrap().was_present);
    assert!(!manager.deactivate(LaunchTarget::ClaudeCli).unwrap().was_present);
    assert_eq!(fs::read(&rc).unwrap(), b"# user bytes without newline# user edit outside managed block\n");
    assert_eq!(fs::read(&original).unwrap(), original_bytes);
}

#[test]
fn n3a_script_cli_dual_fingerprint_binding_and_tamper_detection() {
    let (tmp, _store) = make_temp_store("n3a");
    let script_dir = tmp.0.join("bin");
    fs::create_dir_all(&script_dir).unwrap();

    // 1. Create a valid script CLI with a standard /bin/sh shebang
    let script_path = script_dir.join("test_script.sh");
    fs::write(&script_path, b"#!/bin/sh\necho \"script_arg=$1\"\nexit 0\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(is_script_file(&script_path));
    let script_sha = sha256_file_hex(&script_path).unwrap();

    // Resolve script launcher context
    let search_paths = vec![script_dir.clone(), PathBuf::from("/bin"), PathBuf::from("/usr/bin")];
    let ctx = resolve_script_launcher_context(&script_path, &script_sha, &search_paths).unwrap();

    // Verify dual binding: script entry + interpreter
    assert_eq!(ctx.target_executable, script_path.to_string_lossy());
    assert_eq!(ctx.target_fingerprint, script_sha);
    assert_eq!(ctx.script_entry, Some(script_path.to_string_lossy().into_owned()));
    assert_eq!(ctx.script_fingerprint, Some(script_sha.clone()));
    assert!(ctx.interpreter.is_some());
    let interp = ctx.interpreter.unwrap();
    assert!(interp.ends_with("/sh") || interp.ends_with("/bash"));
    assert!(ctx.interpreter_fingerprint.is_some());

    // 2. Non-script binary returns single target binding without script/interpreter fields
    let echo_path = PathBuf::from("/bin/echo");
    if echo_path.is_file() {
        let echo_sha = sha256_file_hex(&echo_path).unwrap();
        let non_script_ctx = resolve_script_launcher_context(&echo_path, &echo_sha, &search_paths).unwrap();
        assert_eq!(non_script_ctx.script_entry, None);
        assert_eq!(non_script_ctx.script_fingerprint, None);
        assert_eq!(non_script_ctx.interpreter, None);
        assert_eq!(non_script_ctx.interpreter_fingerprint, None);
    }

    // 3. Unsupported interpreter (e.g. python, perl, ruby) fails closed with unsupported_launcher
    let py_script = script_dir.join("test_py.py");
    fs::write(&py_script, b"#!/usr/bin/env python3\nprint('hello')\n").unwrap();
    fs::set_permissions(&py_script, fs::Permissions::from_mode(0o755)).unwrap();
    let py_sha = sha256_file_hex(&py_script).unwrap();
    let py_err = resolve_script_launcher_context(&py_script, &py_sha, &search_paths).unwrap_err();
    assert_eq!(py_err.code, "unsupported_launcher");

    // 4. Missing / invalid shebang without supported extension fails closed
    let broken_script = script_dir.join("broken");
    fs::write(&broken_script, b"#!\n").unwrap();
    fs::set_permissions(&broken_script, fs::Permissions::from_mode(0o755)).unwrap();
    let broken_sha = sha256_file_hex(&broken_script).unwrap();
    let broken_err = resolve_script_launcher_context(&broken_script, &broken_sha, &search_paths).unwrap_err();
    assert_eq!(broken_err.code, "unsupported_launcher");
}

#[test]
fn n3b_legacy_script_fields_cannot_replace_current_approval() {
    let (tmp, store) = make_temp_store("n3b");
    let bin_dir = tmp.0.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // 1. Create a mock Claude script CLI
    let script_claude = bin_dir.join("claude");
    fs::write(&script_claude, b"#!/bin/sh\necho \"script_ok\"\nexit 0\n").unwrap();
    fs::set_permissions(&script_claude, fs::Permissions::from_mode(0o755)).unwrap();
    let script_canon = fs::canonicalize(&script_claude).unwrap();
    let script_sha = sha256_file_hex(&script_canon).unwrap();

    let search_paths = vec![bin_dir.clone(), PathBuf::from("/bin")];
    let script_ctx = resolve_script_launcher_context(&script_canon, &script_sha, &search_paths).unwrap();

    let current_exe = std::env::current_exe().unwrap();
    let debug_dir = current_exe.parent().unwrap().parent().unwrap();
    let launcher_bin = hardened_helper::copy_signed(&debug_dir.join("watch-sandbox-launcher"), &tmp.0.join("watch-sandbox-launcher"));

    let verifier = build_helper_verifier_for_path(&launcher_bin).expect("helper verifier");
    let pv = test_policy_version();
    let boot_id = "boot-n3b";
    let registry = SandboxLaunchRegistry::new(boot_id, pv.clone(), verifier, Some(store));

    // Register script CLI in approved_targets
    registry.approve_target_executable(script_canon.to_string_lossy(), &script_sha);

    // 2. Verify that attempting to register interpreter directly in approved_targets is prohibited
    let interp_path = script_ctx.interpreter.clone().unwrap();

    // Registry correctly maps script target to approved targets without approving interpreter globally
    assert!(registry.is_target_approved(&script_canon.to_string_lossy()));
    assert!(!registry.is_target_approved(&interp_path));

    // 3. Construct ControlledLaunchRequest with dual script + interpreter binding
    let req = ControlledLaunchRequest {
        entry_id: "io.local.watchpanel.entry.claude-cli".into(),
        target: LaunchTarget::ClaudeCli,
        target_executable: script_ctx.target_executable,
        target_fingerprint: script_ctx.target_fingerprint,
        args: vec!["test-arg".into()],
        cwd: None,
        proxy_adaptation: ProxyAdaptationKind::EnvOnly,
        gateway_endpoint: "127.0.0.1:18955".into(),
        policy_version: pv.clone(),
        vpn_epoch: Some(VpnEpoch::new("vpn-n3b", 1)),
        launch_nonce: "nonce-n3b-001".into(),
        executor_boot_id: boot_id.into(),
        script_entry: script_ctx.script_entry.clone(),
        script_fingerprint: script_ctx.script_fingerprint.clone(),
        interpreter: script_ctx.interpreter.clone(),
        interpreter_fingerprint: script_ctx.interpreter_fingerprint.clone(),
        script_source: None,
        desktop_sandbox_compat_no_sandbox: false,
        extra_deny_read_write_paths: vec![],
        block_external_bypasses: true,
        allow_loopback_oauth_callback: false,
        isolated_browser_profile_dir: None,
    };
    assert_eq!(req.validate().unwrap_err().code, "invalid_script_launch_contract");

    // 4. Invalidation when script changes on disk
    fs::write(&script_canon, b"#!/bin/sh\necho \"tampered\"\nexit 1\n").unwrap();
    let tampered_sha = sha256_file_hex(&script_canon).unwrap();
    assert_ne!(script_sha, tampered_sha);
}

#[test]
fn n2b_managed_entry_safety_conflicts_symlinks_tamper_rejection() {
    use agent_watch_runtime::managed_entry_activation::{EntryActivity, EntrySource, ManagedEntryActivationManager};
    use agent_watch_core::processes::Kind;
    use std::os::unix::fs::symlink;
    let (tmp, store) = make_temp_store("cw-n2b-conflicts");
    let root = fs::canonicalize(&tmp.0).unwrap();
    let shims = root.join("shims");
    fs::create_dir(&shims).unwrap();
    let dest = shims.join("claude");
    let original = root.join("original");
    fs::copy("/bin/sleep", &original).unwrap();
    let original_bytes = fs::read(&original).unwrap();
    let source = EntrySource::Cli { entry_path: original.clone(), executable: original.clone(),
        sha256: sha256_file_hex(&original).unwrap(), kind: Kind::ClaudeCode, script: false };
    let mut manager = ManagedEntryActivationManager::new(store, root.join("watch-engine"), root.join("watch-sandbox-launcher"), None);
    manager.set_shims_dir(shims.clone());
    let target = LaunchTarget::ClaudeCli;
    let blocked = || {
        assert!(manager.preview(target, &source).unwrap().conflict_detected);
        assert!(manager.activate(target, &source, &EntryActivity::default()).is_err());
        assert!(manager.deactivate(target).is_err());
    };
    let forged = b"#!/bin/sh\n# AGENT WATCH MANAGED CLI ENTRY SHIM v2\nuser bytes\n";
    fs::write(&dest, forged).unwrap();
    blocked();
    assert_eq!(fs::read(&dest).unwrap(), forged);
    fs::remove_file(&dest).unwrap();
    for link in [&original, &root.join("missing")] {
        symlink(link, &dest).unwrap();
        blocked();
        assert_eq!(fs::read_link(&dest).unwrap(), *link);
        assert_eq!(fs::read(&original).unwrap(), original_bytes);
        fs::remove_file(&dest).unwrap();
    }
    fs::remove_dir(&shims).unwrap();
    let outside = root.join("unrelated-dir");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("claude"), b"unrelated command").unwrap();
    symlink(&outside, &shims).unwrap();
    blocked();
    assert_eq!(fs::read(outside.join("claude")).unwrap(), b"unrelated command");
    fs::remove_file(&shims).unwrap();

    manager.activate(target, &source, &EntryActivity::default()).unwrap();
    let mut tampered = fs::read(&dest).unwrap();
    tampered.extend(b"\n# user edit kept managed marker\n");
    fs::write(&dest, &tampered).unwrap();
    blocked();
    assert_eq!(fs::read(&dest).unwrap(), tampered);
    assert_eq!(fs::read(&original).unwrap(), original_bytes);
}

#[test]
fn n3c_unsupported_shell_script_never_enters_discovery_approvals() {
    use agent_watch_runtime::{commands::SystemRunner, native, target_discovery::{DiscoveryHandle, DiscoveryInputs}};
    let (tmp, _) = make_temp_store("cw-n3c-combos");
    let root = fs::canonicalize(&tmp.0).unwrap();
    let versions = root.join(".local/share/claude/versions");
    fs::create_dir_all(&versions).unwrap();
    let script = versions.join("fixture-shell");
    fs::write(&script, b"#!/bin/sh\necho fixture\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(root.join(".local/bin")).unwrap();
    std::os::unix::fs::symlink(&script, root.join(".local/bin/claude")).unwrap();
    let discovery = DiscoveryHandle::new(DiscoveryInputs::for_home(&root));
    let runner = SystemRunner::new(native::built_observer_path().unwrap()).unwrap();
    let snap = discovery.refresh(&runner, native::now());
    assert!(snap.targets.iter().any(|r| r.script_entry.as_ref() == Some(&script) && !r.launcher_supported));
    let manifest = discovery.approved_manifest(&snap).unwrap();
    assert!(manifest.script_combos.is_empty());
    assert!(!manifest.targets.contains_key(script.to_str().unwrap()));
}

#[test]
fn container_sockets_and_cross_product_webcache_are_denied_and_controlled_browser_stays_out_of_ai_catalog() {
    use agent_watch_runtime::{
        commands::SystemRunner,
        native,
        target_discovery::{select_controlled_browser, DiscoveryHandle, DiscoveryInputs},
    };

    let (tmp, _) = make_temp_store("cw-controlled-browser-contracts");
    let home = fs::canonicalize(&tmp.0).unwrap();

    // 1. Docker / OrbStack / Colima / Podman sockets and cross-product webcache isolation.
    let claude_denies =
        DesktopManagedEntrySpec::target_deny_read_write_paths(LaunchTarget::ClaudeCli, false, &home);
    let openai_denies = DesktopManagedEntrySpec::target_deny_read_write_paths(
        LaunchTarget::ChatgptDesktop,
        true,
        &home,
    );
    for denies in [&claude_denies, &openai_denies] {
        assert!(denies.contains(&"/var/run/docker.sock".to_string()));
        assert!(denies.contains(&"/private/var/run/docker.sock".to_string()));
        assert!(denies.contains(&home.join(".docker/run").to_string_lossy().into_owned()));
        assert!(denies.contains(&home.join(".orbstack/run").to_string_lossy().into_owned()));
        assert!(denies.contains(&home.join(".colima").to_string_lossy().into_owned()));
        assert!(denies.contains(
            &home
                .join(".local/share/containers/podman")
                .to_string_lossy()
                .into_owned()
        ));
    }
    let openai_webcache = home
        .join(".cache/io.darwin.webcache/openai")
        .to_string_lossy()
        .into_owned();
    let claude_webcache = home
        .join(".cache/io.darwin.webcache/claude")
        .to_string_lossy()
        .into_owned();
    assert!(claude_denies.contains(&openai_webcache));
    assert!(!claude_denies.contains(&claude_webcache));
    assert!(openai_denies.contains(&claude_webcache));
    assert!(!openai_denies.contains(&openai_webcache));

    // 2. Empty isolated home reports `controlled_browser_unavailable`.
    assert_eq!(
        select_controlled_browser(&home).unwrap_err().code,
        "controlled_browser_unavailable"
    );

    // 3. Stage Brave and Google Chrome in isolated `~/Applications`; Chrome wins priority,
    //    both browser executables + Chromium versioned helpers enter `ApprovedDiscoveryManifest`,
    //    and personal Chrome NEVER enters `desktop_specs` or `Sampler`'s unmanaged AI catalog!
    let apps_dir = home.join("Applications");
    let stage_browser = |bundle_name: &str, bundle_id: &str, exe_name: &str| -> (PathBuf, PathBuf) {
        let bundle = apps_dir.join(bundle_name);
        let macos = bundle.join("Contents/MacOS");
        let helper_macos = bundle
            .join("Contents/Frameworks")
            .join(format!("{exe_name} Framework.framework/Versions/131.0.6778.205/Helpers"))
            .join(format!("{exe_name} Helper (Renderer).app/Contents/MacOS"));
        fs::create_dir_all(&macos).unwrap();
        fs::create_dir_all(&helper_macos).unwrap();
        fs::write(
            bundle.join("Contents/Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleExecutable</key><string>{exe_name}</string>
</dict></plist>"#
            ),
        )
        .unwrap();
        let main_exe = macos.join(exe_name);
        fs::write(&main_exe, format!("#!/bin/sh\necho {exe_name}\n")).unwrap();
        fs::set_permissions(&main_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let helper_exe = helper_macos.join(format!("{exe_name} Helper (Renderer)"));
        fs::write(&helper_exe, format!("#!/bin/sh\necho {exe_name}-renderer\n")).unwrap();
        fs::set_permissions(&helper_exe, fs::Permissions::from_mode(0o755)).unwrap();
        (
            fs::canonicalize(&main_exe).unwrap(),
            fs::canonicalize(&helper_exe).unwrap(),
        )
    };

    let (brave_exe, brave_helper) =
        stage_browser("Brave Browser.app", "com.brave.Browser", "Brave Browser");
    assert_eq!(select_controlled_browser(&home).unwrap().bundle_id, "com.brave.Browser");

    let (chrome_exe, chrome_helper) =
        stage_browser("Google Chrome.app", "com.google.Chrome", "Google Chrome");
    let selected = select_controlled_browser(&home).unwrap();
    assert_eq!(selected.app_name, "Google Chrome");
    assert_eq!(selected.bundle_id, "com.google.Chrome");
    assert_eq!(selected.executable, chrome_exe);

    let discovery = DiscoveryHandle::new(DiscoveryInputs::for_home(&home));
    let runner = SystemRunner::new(native::built_observer_path().unwrap()).unwrap();
    let snap = discovery.refresh(&runner, native::now());
    assert!(
        snap.targets.is_empty(),
        "personal host browsers must never become AI targets: {:?}",
        snap.targets
    );
    let trusted_ai_paths = snap.process_paths(false);
    assert!(
        trusted_ai_paths.desktop_catalog.unwrap_or_default().is_empty(),
        "personal host browsers must never enter Sampler desktop_catalog"
    );

    let manifest = discovery.approved_manifest(&snap).unwrap();
    assert!(
        manifest.desktop_specs.is_empty(),
        "browsers must not be added to AI desktop_specs"
    );
    assert!(manifest.targets.contains_key(chrome_exe.to_str().unwrap()));
    assert!(manifest.targets.contains_key(brave_exe.to_str().unwrap()));
    assert!(manifest.children.contains_key(chrome_helper.to_str().unwrap()));
    assert!(manifest.children.contains_key(brave_helper.to_str().unwrap()));
}

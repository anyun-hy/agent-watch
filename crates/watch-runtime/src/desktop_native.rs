//! Native desktop operations. The Rust controller owns when and why an operation is allowed.
use crate::{
    audit_store::{AuditStore, AuditSystem},
    commands::ReadRunner,
    config_store::ConfigStore,
    controlled::{CliProcess, DesktopSystem},
    macos::Authority,
    native::{self, Observer},
    network_client::{NetworkClient, Transport},
    region_catalog::load_system_catalog,
    services::ServiceSystem,
    storage::StateStore,
};
use agent_watch_core::{
    error::{CoreError, Result},
    policy::PolicyCatalog,
    processes::{Identity as ProcessIdentity, Kind, LaunchTarget, Provider, Target},
    session::{Desktop, Launcher},
};
use serde_json::Value;
use agent_watch_system::process_events::ProcessEvents;
use std::{
    fs,
    os::fd::AsFd,
    os::unix::net::UnixStream,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use subprocess::unix::JobExt;
use subprocess::{Exec, Job, Redirection};

fn channel_process_tokens(targets: &[Target], provider: Provider) -> Vec<agent_watch_core::channel::BoundProcessToken> {
    use agent_watch_core::{channel::BoundProcessToken, processes::ProcessRole};
    let family = PolicyCatalog::family_for(provider).map(|f| f.id);
    targets.iter().filter(|t| t.identity.valid() && t.identity.uid > 0
        && t.kind.role() != ProcessRole::Launcher
        && PolicyCatalog::family_for(t.kind.provider()).map(|f| f.id) == family)
        .map(|t| BoundProcessToken::with_system_identity(t.identity.pid, t.identity.uid,
            t.identity.start_seconds, t.identity.start_microseconds, t.kind.role())).collect()
}

type GuardInventory = (Vec<(Desktop, bool, String)>, Vec<agent_watch_core::channel::BoundProcessToken>);

/// Derive guard membership from the same classified native round as the
/// monitor. Audit-token verification is still performed on each selected PID.
pub fn supervision_inventory(round: &crate::sampler::ProcessRound, provider: Provider) -> Result<GuardInventory> {
    if !round.complete {
        return Err(CoreError::new("channel_inventory_incomplete", "通道进程归属尚未完整确认"));
    }
    let tokens = channel_process_tokens(&round.targets, provider);
    let mut verified = Vec::new();
    let mut desktops = Vec::new();
    for mut token in tokens {
        let target = round.targets.iter().find(|t| t.identity.pid == token.pid)
            .ok_or_else(|| CoreError::new("channel_identity_unavailable", "通道进程身份丢失"))?;
        token.audit_token = match agent_watch_system::process_audit_token(token.pid, token.uid,
            token.start_seconds, token.start_microseconds, &target.identity.executable) {
            Some(audit) => Some(audit),
            None if agent_watch_system::is_process_definitely_dead(token.pid) => continue,
            None => match agent_watch_system::unlinked_process_audit_token(
                token.pid,
                token.uid,
                token.start_seconds,
                token.start_microseconds,
                &target.identity.executable,
            ) {
                // Keep unlinked ShipIt/update orphans accounted as unmanaged members
                // (never granted gateway permits) so they do not wedge the family in
                // `channel_inventory_incomplete` and block cleanup.
                Some(audit) => Some(audit),
                None => return Err(CoreError::new("channel_identity_unavailable", "未取得当前进程的原始系统身份，通道保持阻断")),
            },
        };
        if target.kind.desktop() {
            desktops.push((Desktop { pid:token.pid, start_seconds:token.start_seconds, start_microseconds:token.start_microseconds },
                token.role == agent_watch_core::processes::ProcessRole::DesktopMain, target.identity.start_stamp.clone()));
        }
        verified.push(token);
    }
    Ok((desktops, verified))
}

/// Checks whether a single transient `!round.complete` process scan (caused by an
/// unrelated short-lived process exiting mid-enumeration) preserves verified family
/// state (including idle `0 -> 0` and clean child exits where every missing previous
/// PID is confirmed dead by the kernel) with live matching `audit_token`s and zero
/// newly-appeared unverified family processes.
pub fn preserve_verified_inventory_on_transient_round(
    round: &crate::sampler::ProcessRound,
    provider: Provider,
    previous: &GuardInventory,
) -> Option<GuardInventory> {
    if round.complete || round.diagnostic_reasons.is_empty() {
        return None;
    }
    if !round.diagnostic_reasons.keys().all(|code| {
        matches!(
            code.as_str(),
            "identity_unavailable" | "inventory_count_mismatch"
        )
    }) {
        return None;
    }
    let current_tokens = channel_process_tokens(&round.targets, provider);
    if previous.1.is_empty() {
        return current_tokens.is_empty().then(|| (Vec::new(), Vec::new()));
    }
    if current_tokens.len() > previous.1.len() {
        return None;
    }
    for cur in &current_tokens {
        let prev = previous.1.iter().find(|prev| {
            cur.pid == prev.pid
                && cur.uid == prev.uid
                && cur.start_seconds == prev.start_seconds
                && cur.start_microseconds == prev.start_microseconds
                && cur.role == prev.role
        })?;
        let expected_audit = prev.audit_token?;
        let target = round.targets.iter().find(|t| t.identity.pid == cur.pid)?;
        if agent_watch_system::process_audit_token(
            cur.pid,
            cur.uid,
            cur.start_seconds,
            cur.start_microseconds,
            &target.identity.executable,
        ) != Some(expected_audit)
        {
            return None;
        }
    }
    let still_present = |pid: u32| current_tokens.iter().any(|cur| cur.pid == pid);
    if !previous
        .1
        .iter()
        .all(|prev| still_present(prev.pid) || agent_watch_system::is_process_definitely_dead(prev.pid))
    {
        return None;
    }
    let desktops = previous
        .0
        .iter()
        .filter(|(d, _, _)| still_present(d.pid))
        .cloned()
        .collect();
    let tokens = previous
        .1
        .iter()
        .filter(|t| still_present(t.pid))
        .cloned()
        .collect();
    Some((desktops, tokens))
}

pub fn can_preserve_verified_inventory_on_transient_round(
    round: &crate::sampler::ProcessRound,
    provider: Provider,
    previous: &GuardInventory,
) -> bool {
    preserve_verified_inventory_on_transient_round(round, provider, previous).is_some()
}

/// Builds an unknown-egress placeholder for a failed guard probe.
/// `audit_context_changed` proves the environment, config, listener, or
/// identity changed during sampling, so it must never be marked transient.
fn unknown_guard_egress(family: &str, code: &str) -> Value {
    if code == "audit_context_changed" {
        return serde_json::json!({
            "state": "unknown",
            "family": family,
            "error": code,
            "code": code,
            "via_controlled_path": false,
            "observed_at": native::now(),
        });
    }
    agent_watch_core::channel::transient_probe_failure_egress(Some(family), code, native::now())
}

fn extract_loopback_proxy_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(http_ep) = agent_watch_core::vpn::normalize_loopback_http_endpoint(trimmed) {
        if let Some(port) = url::Url::parse(&http_ep).ok().and_then(|u| u.port()) {
            return Some(port);
        }
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = url::Url::parse(&candidate).ok()?;
    if !matches!(
        parsed.scheme(),
        "http" | "https" | "socks" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return None;
    }
    let host = parsed.host_str()?;
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return None;
    }
    parsed.port().filter(|p| *p != 0)
}

pub(crate) fn configured_local_proxy_deny_ports(
    storage: &StateStore,
    config: &agent_watch_core::config::Config,
    gateway_endpoint: &str,
) -> Vec<u16> {
    let gateway_port = gateway_endpoint
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|addr| addr.port());
    let managed_endpoint = crate::managed_vpn::read_runtime_state(storage).upstream_endpoint;
    let mut ports: Vec<u16> = [
        Some(config.proxy_url.as_str()),
        config.vpn_expectation.as_ref().map(|e| e.proxy_url.as_str()),
        managed_endpoint.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(extract_loopback_proxy_port)
    .filter(|port| *port != 0 && Some(*port) != gateway_port)
    .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn with_controlled_path_evidence(
    mut data: Value,
    evidence: agent_watch_core::channel::ControlledPathEvidence,
) -> Value {
    data["via_controlled_path"] = serde_json::json!(evidence.via_controlled_path);
    data["family"] = serde_json::json!(evidence.family);
    data["upstream_endpoint"] = serde_json::json!(evidence.upstream_endpoint);
    data["context_id"] = serde_json::json!(evidence.context_id);
    data["policy_version"] = serde_json::json!(evidence.policy_version);
    data["observed_at"] = serde_json::json!(evidence.observed_at);
    data["backend"] = serde_json::json!(evidence.backend);
    data["vpn_epoch"] = serde_json::json!(evidence.vpn_epoch);
    data["executor_boot_id"] = serde_json::json!(evidence.executor_boot_id);
    data
}

/// The launcher command is constructed only by the controlled-entry path.
/// Keep terminal I/O, exit status and explicit user signals shared with fixtures.
fn start_cli_process(
    command: Exec,
    state: &NativeCliState,
    isolated_agy_home: Option<&Path>,
) -> Result<Box<dyn CliProcess>> {
    let signal_input = state.signal_input.clone().ok_or_else(|| CoreError::new("cli_signal_unavailable", "CLI中断处理尚未就绪"))?;
    let events = ProcessEvents::new().and_then(|events| {
        events.watch_read(signal_input.as_fd())?;
        Ok(events)
    }).map_err(|_| CoreError::new("cli_signal_unavailable", "无法订阅 CLI 中断事件"))?;
    let job = command.start().map_err(|_| {
        CoreError::new("cli_spawn_failed", "受控沙箱启动器无法启动CLI子进程")
    })?;
    if let Some(iso_home) = isolated_agy_home {
        crate::accounts::antigravity::record_isolated_cli_pid(iso_home, job.pid());
    }
    let exit_subscribed = events.watch_exit(job.pid()).is_ok();
    Ok(Box::new(NativeCliProcess { job, flag: state.flag.clone(), events, exit_subscribed, _signal_input: signal_input }))
}

fn wait_for_script_approval(store: &StateStore, boot: &str, combo: &Value, deadline: Instant) -> Result<()> {
    let mut changes = agent_watch_system::network_events::NetworkEventWatcher::new(&[]);
    changes.watch_file(store.paths.watch().join("state/target-discovery.json"));
    loop {
        let state = crate::target_discovery::read_runtime_snapshot(store)?;
        if state["approval_executor_boot_id"] == boot
            && state["script_launch_approvals"].as_array().is_some_and(|rows| rows.contains(combo)) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(CoreError::new("script_approval_pending", "后台尚未确认本次脚本和解释器的同一来源修订"));
        }
        changes.wait(deadline.saturating_duration_since(Instant::now()));
    }
}

fn execute_output(program: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>> {
    let started = Instant::now();
    let mut job = Exec::cmd(program)
        .args(args)
        .stdin(Redirection::Null)
        .stdout(Redirection::Pipe)
        .stderr(Redirection::Pipe)
        .env("LC_ALL", "C")
        .start()
        .map_err(|_| CoreError::new("desktop_component_unavailable", "原生应用执行组件无法启动"))?;
    let result = job
        .communicate()
        .and_then(|c| c.limit_time(timeout).limit_size(65537).read());
    let mut reaped = false;
    let outcome = match result {
        Ok((out, error)) if out.len() + error.len() <= 65536 => {
            match job.wait_timeout(timeout.saturating_sub(started.elapsed())) {
                Ok(Some(s)) if s.success() => {
                    reaped = true;
                    Ok(out)
                }
                Ok(Some(_)) => {
                    reaped = true;
                    Err(CoreError::new(
                        "desktop_operation_failed",
                        "原生应用操作未完成",
                    ))
                }
                _ => Err(CoreError::new(
                    "desktop_operation_failed",
                    "原生应用操作未完成",
                )),
            }
        }
        Ok(_) => Err(CoreError::new(
            "desktop_output_oversize",
            "应用执行组件输出过大",
        )),
        Err(_) => Err(CoreError::new(
            "desktop_operation_timeout",
            "应用执行组件通信失败或超时",
        )),
    };
    if outcome.is_err() && !reaped {
        let _ = job.kill();
        if !matches!(job.wait_timeout(Duration::from_millis(500)), Ok(Some(_))) {
            job.detach();
        }
    }
    outcome
}
pub struct NativeDesktop<R: ReadRunner> {
    pub runner: R,
    helper: PathBuf,
    pub authority: Authority,
    target: LaunchTarget,
    selected: Option<SelectedApplication>,
    applications: PathBuf,
    cli: Option<SelectedCli>,
    launch_events: Option<ProcessEvents>,
    discovery: std::sync::Mutex<Option<crate::target_discovery::DiscoveryHandle>>,
    /// Explicit Claude slot for an in-flight account switch, whose `accounts.json`
    /// marker is only committed after the controlled launch succeeds.
    claude_slot_override: Option<String>,
}
#[derive(Clone, PartialEq, Eq)]
struct SelectedApplication {
    path: PathBuf,
    bundle: PathBuf,
    executable: PathBuf,
    bundle_id: String,
    kind: Kind,
    source_id: String,
}
struct SelectedCli {
    path: PathBuf,
    home: PathBuf,
    fingerprint: (u64, u64, u64, i64, i64),
    sha: String,
    source_id: String,
    script: Option<agent_watch_core::controlled_launch::ApprovedScriptCombo>,
}
fn cli_fingerprint(path: &Path) -> Result<(u64, u64, u64, i64, i64)> {
    let m = fs::symlink_metadata(path)
        .map_err(|_| CoreError::new("cli_unavailable", "CLI可执行文件无法读取"))?;
    if !m.is_file() || m.file_type().is_symlink() || m.permissions().mode() & 0o111 == 0 {
        return Err(CoreError::new("cli_unavailable", "CLI不是可执行的普通文件"));
    }
    Ok((m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}
pub struct NativeCliState {
    proxy: Option<String>,
    flag: Arc<AtomicUsize>,
    handlers: Vec<signal_hook::SigId>,
    signal_input: Option<Arc<UnixStream>>,
}
impl NativeCliState {
    fn new(proxy: Option<String>) -> Self {
        Self {
            proxy,
            flag: Arc::new(AtomicUsize::new(0)),
            handlers: Vec::new(),
            signal_input: None,
        }
    }
    fn prepare(&mut self) -> Result<()> {
        if self.signal_input.is_some() {
            return Ok(());
        }
        let (reader, writer) = UnixStream::pair().map_err(|_| CoreError::new("cli_signal_unavailable", "无法准备 CLI 中断通道"))?;
        for (signal, code) in [
            (signal_hook::consts::SIGINT, 130),
            (signal_hook::consts::SIGTERM, 143),
        ] {
            let registration = signal_hook::flag::register_usize(signal, self.flag.clone(), code).and_then(|id| {
                self.handlers.push(id);
                signal_hook::low_level::pipe::register(signal, writer.try_clone()?)
            });
            match registration {
                Ok(id) => self.handlers.push(id),
                Err(_) => {
                    for id in self.handlers.drain(..) {
                        signal_hook::low_level::unregister(id);
                    }
                    return Err(CoreError::new(
                        "cli_signal_unavailable",
                        "无法准备CLI中断处理，未启动",
                    ));
                }
            }
        }
        self.signal_input = Some(Arc::new(reader));
        Ok(())
    }
}
impl Drop for NativeCliState {
    fn drop(&mut self) {
        for id in self.handlers.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}
struct NativeCliProcess {
    job: Job,
    flag: Arc<AtomicUsize>,
    events: ProcessEvents,
    exit_subscribed: bool,
    _signal_input: Arc<UnixStream>,
}
impl CliProcess for NativeCliProcess {
    fn wait(&mut self) -> Result<i32> {
        loop {
            let code = self.flag.load(Ordering::SeqCst);
            if code != 0 {
                let signal = if code == 143 {
                    signal_hook::consts::SIGTERM
                } else {
                    signal_hook::consts::SIGINT
                };
                let _ = self.job.send_signal(signal);
                if !matches!(self.job.wait_timeout(Duration::from_secs(2)), Ok(Some(_))) {
                    let _ = self.job.kill();
                    if !matches!(
                        self.job.wait_timeout(Duration::from_millis(500)),
                        Ok(Some(_))
                    ) {
                        self.job.detach();
                    }
                }
                return Ok(code as i32);
            }
            match self.job.wait_timeout(Duration::ZERO) {
                Ok(Some(status)) => {
                    return status
                        .code()
                        .map(|c| c as i32)
                        .or_else(|| status.signal().map(|s| 128 + s))
                        .ok_or_else(|| {
                            CoreError::new(
                                "cli_exit_unavailable",
                                "CLI退出状态无法确认；已撤销观察关联",
                            )
                        })
                }
                Ok(None) if self.exit_subscribed && self.events.wait(None).is_ok() => {}
                _ => {
                    self.job.detach();
                    return Err(CoreError::new(
                        "cli_wait_failed",
                        "CLI等待失败；撤销观察关联，不自动结束应用",
                    ));
                }
            }
        }
    }
}
impl Drop for NativeCliProcess {
    fn drop(&mut self) {
        if self.job.poll().is_none() {
            self.job.detach();
        }
    }
}
impl<R: ReadRunner> NativeDesktop<R> {
    pub fn new(runner: R, helper: PathBuf, authority: Authority) -> Result<Self> {
        let m = fs::symlink_metadata(&helper)
            .map_err(|_| CoreError::new("process_component_missing", "缺少原生应用执行组件"))?;
        if !helper.is_absolute()
            || !m.is_file()
            || m.file_type().is_symlink()
            || helper.file_name().and_then(|s| s.to_str()) != Some("watch-process-control")
        {
            return Err(CoreError::new(
                "invalid_process_component",
                "应用执行组件路径无效",
            ));
        }
        let applications = std::env::var_os("CW_APPLICATIONS_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_dir())
            .unwrap_or_else(|| "/Applications".into());
        Ok(Self {
            runner,
            helper,
            authority,
            target: LaunchTarget::ClaudeDesktop,
            selected: None,
            applications,
            cli: None,
            launch_events: None,
            discovery: std::sync::Mutex::new(None),
            claude_slot_override: None,
        })
    }
    pub fn target(&self) -> LaunchTarget {
        self.target
    }
    /// Binds the next Claude Desktop launch to `slot` instead of the committed
    /// `accounts.json` marker (used only while a slot switch transaction is open).
    pub fn set_claude_slot_override(&mut self, slot: Option<&str>) {
        self.claude_slot_override = slot
            .filter(|s| agent_watch_core::account::is_valid_account_slot(s))
            .map(str::to_owned);
    }
    fn effective_claude_slot(&self, home: &Path) -> String {
        self.claude_slot_override
            .clone()
            .or_else(|| crate::accounts::active_claude_slot_for_home(home))
            .unwrap_or_else(|| "A".to_string())
    }
    pub fn set_applications_dir(&mut self, dir: PathBuf) {
        self.applications = dir.clone();
        let mut inputs = crate::target_discovery::DiscoveryInputs::for_home(&dir);
        inputs.application_roots = vec![dir]; inputs.query_registry = false; inputs.prefixes.clear();
        self.set_discovery(crate::target_discovery::DiscoveryHandle::new(inputs));
    }
    pub fn sandbox_launcher_binary(&self) -> Result<PathBuf> {
        if let Some(override_bin) = std::env::var_os("CW_SANDBOX_LAUNCHER_BIN") {
            let p = PathBuf::from(override_bin);
            if p.is_absolute() && p.is_file() {
                return Ok(p);
            }
        }
        let candidates = [
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support/AgentWatch/runtime/watch-sandbox-launcher")),
            self.helper.parent().map(|d| d.join("watch-sandbox-launcher")),
        ];
        for candidate in candidates.into_iter().flatten() {
            if let Ok(m) = fs::symlink_metadata(&candidate) {
                if candidate.is_absolute() && m.is_file() && !m.file_type().is_symlink() {
                    return Ok(candidate);
                }
            }
        }
        Err(CoreError::new(
            "sandbox_launcher_missing",
            "缺少 watch-sandbox-launcher 组件",
        ))
    }
    pub fn selected_cli_path(&self) -> Option<&Path> {
        self.cli.as_ref().map(|c| c.path.as_path())
    }
    pub fn set_discovery(&mut self, discovery: crate::target_discovery::DiscoveryHandle) {
        *self.discovery.lock().unwrap() = Some(discovery);
    }
    fn discovery_for(&self, home: Option<&Path>) -> crate::target_discovery::DiscoveryHandle {
        let mut current = self.discovery.lock().unwrap();
        if let Some(handle) = current.as_ref() { return handle.clone(); }
        let home = home.map(Path::to_path_buf).or_else(||std::env::var_os("HOME").map(PathBuf::from)).unwrap_or_else(||self.applications.clone());
        let handle = crate::target_discovery::DiscoveryHandle::for_home(&home);
        *current = Some(handle.clone()); handle
    }
    pub fn build_managed_entry_spec(&self) -> Result<crate::managed_entry::DesktopManagedEntrySpec> {
        let discovery = self.discovery_for(None);
        let snapshot = discovery.refresh(&self.runner, native::now());
        let record = snapshot.select(self.target, self.selected.as_ref().map(|s|s.source_id.as_str()))?;
        discovery.managed_spec(&snapshot, record, self.target)
    }
    pub fn refresh_approved_targets_in_registry(
        &mut self, home: &Path, registry: &crate::sandbox_launch::SandboxLaunchRegistry,
    ) -> Vec<crate::managed_entry::DesktopManagedEntrySpec> {
        let discovery = self.discovery_for(Some(home));
        let snapshot = discovery.refresh(&self.runner, native::now());
        let Ok(manifest) = discovery.approved_manifest(&snapshot) else { return Vec::new(); };
        let invalidated=registry.replace_discovery_approvals(manifest.targets, manifest.children, manifest.cli_sources, manifest.script_combos);
        registry.queue_inventory_invalidations(invalidated);
        manifest.desktop_specs
    }

    pub fn discover_bundle_child_paths(bundle_root: &Path) -> Result<Vec<PathBuf>> {
        let mut results = Vec::new();
        let frameworks_dir = bundle_root.join("Contents/Frameworks");
        if let Ok(entries) = fs::read_dir(&frameworks_dir) {
            for (index, entry) in entries.enumerate() {
                if index >= 256 { return Err(CoreError::new("discovery_budget_exhausted", "应用辅助程序目录超过发现预算")); }
                let Ok(entry) = entry else { continue };
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("app") {
                    let macos_dir = path.join("Contents/MacOS");
                    if let Ok(bins) = fs::read_dir(&macos_dir) {
                        for (index, bin_entry) in bins.enumerate() {
                            if index >= 256 { return Err(CoreError::new("discovery_budget_exhausted", "应用辅助程序目录超过发现预算")); }
                            let Ok(bin_entry) = bin_entry else { continue };
                            if let Ok(canon) = fs::canonicalize(bin_entry.path()) {
                                if canon.starts_with(bundle_root)
                                    && fs::metadata(&canon).is_ok_and(|m| {
                                        m.is_file() && (m.permissions().mode() & 0o111 != 0)
                                    })
                                {
                                    results.push(canon);
                                }
                            }
                        }
                    }
                }
            }
        }
        let native_helpers_dir = bundle_root.join("Contents/Resources/native");
        if let Ok(entries) = fs::read_dir(&native_helpers_dir) {
            for (index, entry) in entries.enumerate() {
                if index >= 256 {
                    return Err(CoreError::new(
                        "discovery_budget_exhausted",
                        "应用辅助程序目录超过发现预算",
                    ));
                }
                let Ok(entry) = entry else { continue };
                if let Ok(canon) = fs::canonicalize(entry.path()) {
                    if canon.starts_with(bundle_root)
                        && fs::metadata(&canon).is_ok_and(|m| {
                            m.is_file() && (m.permissions().mode() & 0o111 != 0)
                        })
                    {
                        results.push(canon);
                    }
                }
            }
        }
        for rel in [
            "Contents/Resources/codex",
            "Contents/Resources/codex-cli/bin/codex",
            "Contents/Resources/CodexCLI.app/Contents/MacOS/codex",
            "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
        ] {
            if let Ok(canon) = fs::canonicalize(bundle_root.join(rel)) {
                if canon.starts_with(bundle_root)
                    && fs::metadata(&canon)
                        .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
                {
                    results.push(canon);
                }
            }
        }
        results.sort(); results.dedup(); Ok(results)
    }
    pub fn discover_bundle_child_executables(bundle_root: &Path) -> Vec<(PathBuf, String)> {
        Self::discover_bundle_child_paths(bundle_root).unwrap_or_default().into_iter().filter_map(|path|
            agent_watch_system::sha256_file_hex(&path).map(|sha|(path,sha))).collect()
    }
    pub fn select_target(&mut self, target: LaunchTarget) -> Result<()> {
        self.selected = Some(self.resolve_target(target)?);
        self.target = target;
        Ok(())
    }
    pub fn select_chatgpt_account_client(&mut self) -> Result<()> {
        let snapshot = self.discovery_for(None).refresh(&self.runner, native::now());
        let (target, path) = snapshot.chatgpt_account_target()?;
        self.select_target_source(target, &path)?;
        if !self.supports_chatgpt_profiles() {
            return Err(CoreError::new("target_install_changed", "ChatGPT / Codex 桌面客户端在选择期间已变化"));
        }
        Ok(())
    }
    fn supports_chatgpt_profiles(&self) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|app| matches!(app.kind, Kind::OpenaiMain | Kind::CodexMain))
    }
    /// Explicit source selection is separate from discovery and must still pass
    /// current metadata/content, registry, sandbox and permit gates.
    pub fn select_target_source(&mut self, target: LaunchTarget, path: &Path) -> Result<()> {
        let discovery = self.discovery_for(None);
        discovery.refresh(&self.runner, native::now());
        discovery.desktop_source(target,path);
        let snapshot = discovery.refresh(&self.runner, native::now());
        let record = snapshot.targets.iter().find(|r|r.entry_path == path && r.valid() && r.kind().is_some_and(|kind|target.accepts(kind)))
            .ok_or_else(||CoreError::new("selected_source_unavailable", "指定应用来源尚未验证"))?;
        discovery.choose_source(target, &record.source_id);
        if self.authority==Authority::ExplicitPermit { discovery.publish_caller_hint(target)?; }
        self.selected = Some(SelectedApplication { path:record.entry_path.clone(),bundle:record.bundle.clone().unwrap(),
            executable:record.executable.clone().unwrap(),bundle_id:record.bundle_id.clone().unwrap(),kind:record.kind().unwrap(),source_id:record.source_id.clone() });
        self.target = target; Ok(())
    }
    /// Point the guard's supervised family at a target without resolving or
    /// binding an application. The guard's observation and exit paths derive
    /// their bundle scope from `target.provider()` alone; they never read the
    /// launch-time `selected` binding, so a family may be supervised before
    /// (or without) its app being installed. Launch-time binding still goes
    /// through `select_target`, which verifies the app exists.
    pub fn set_guard_target(&mut self, target: LaunchTarget) {
        self.target = target;
    }
    pub fn select_cli(&mut self, target: LaunchTarget, home: &Path) -> Result<()> {
        let mut env = std::collections::BTreeMap::new();
        for key in [
            "PATH",
            "CLAUDE_CODE_BIN",
            "CODEX_CLI_BIN",
            "ANTIGRAVITY_CLI_BIN",
            "CW_SHIM_EXECUTABLE",
        ] {
            match std::env::var(key) {
                Ok(value) => {
                    env.insert(key.into(), value);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(_) => {
                    return Err(CoreError::new(
                        "cli_environment_invalid",
                        "CLI定位环境不是有效UTF-8，未启动",
                    ))
                }
            }
        }
        self.select_cli_environment(target, home, &env)
    }
    fn select_cli_environment(
        &mut self,
        target: LaunchTarget,
        home: &Path,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        if !target.cli() {
            return Err(CoreError::new("invalid_target", "目标不是CLI"));
        }
        let discovery = self.discovery_for(Some(home));
        let (snapshot, record) = discovery.select_cli(&self.runner, target, env, native::now())?;
        let (sha, script) = discovery.selected_cli_proof(&snapshot, &record)?;
        if self.authority == Authority::ExplicitPermit { discovery.publish_caller_hint(target)?; }
        let path = record.executable.unwrap();
        let fingerprint = cli_fingerprint(&path)?;
        self.cli = Some(SelectedCli { path, home: home.to_owned(), fingerprint, sha, source_id: record.source_id, script });
        self.selected = None; self.target = target; Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn spawn_cli_via_sandbox_launcher(
        &self,
        args: &[String],
        state: &NativeCliState,
        launcher_bin: &Path,
        registration_socket: &Path,
        gateway_endpoint: &str,
        executor_boot_id: &str,
        policy_version: agent_watch_core::channel::PolicyVersion,
        vpn_epoch: Option<agent_watch_core::vpn::VpnEpoch>,
    ) -> Result<Box<dyn CliProcess>> {
        if self.authority != Authority::ExplicitPermit || !self.target.cli() {
            return Err(CoreError::new(
                "write_not_authorized",
                "只读或桌面入口不能执行CLI",
            ));
        }
        let selected = self
            .cli
            .as_ref()
            .ok_or_else(|| CoreError::new("cli_unavailable", "CLI目标尚未绑定"))?;
        if cli_fingerprint(&selected.path)? != selected.fingerprint {
            return Err(CoreError::new(
                "cli_install_changed",
                "预检期间CLI文件发生变化，未启动",
            ));
        }
        if state.signal_input.is_none() {
            return Err(CoreError::new(
                "cli_signal_unavailable",
                "CLI中断处理尚未就绪",
            ));
        }
        let cwd = std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let discovery = self.discovery_for(None);
        let snapshot = discovery.refresh(&self.runner, native::now());
        let record = snapshot.select(self.target, Some(&selected.source_id))?;
        let (sha, script) = discovery.selected_cli_proof(&snapshot, record)?;
        if record.executable.as_ref() != Some(&selected.path) || sha != selected.sha || script != selected.script {
            return Err(CoreError::new("cli_source_changed", "已选 CLI 或解释器版本已变化，未启动"));
        }
        let cli_store = StateStore::new(crate::storage::Paths {
            home: selected.home.clone(),
        });
        let claude_slot_cfg_dir = if self.target == LaunchTarget::ClaudeCli {
            crate::accounts::prepare_claude_cli_slot_environment(&cli_store, |k| {
                std::env::var(k).ok()
            })?
        } else {
            None
        };
        if let Some(combo) = &script {
            wait_for_script_approval(&cli_store, executor_boot_id, &serde_json::json!(combo), Instant::now() + Duration::from_secs(2))?;
        }
        let env_home = std::env::var_os("HOME").map(PathBuf::from);
        let iso_agy_slot = if self.target == LaunchTarget::AntigravityCli {
            crate::accounts::antigravity::resolve_isolated_cli_slot_from_env_home(
                &selected.home,
                env_home.as_deref(),
            )
        } else {
            None
        };
        let mut extra_deny_read_write_paths =
            crate::managed_entry::DesktopManagedEntrySpec::target_deny_read_write_paths_for_slot(
                self.target,
                false,
                &selected.home,
                iso_agy_slot.as_deref(),
            );
        if iso_agy_slot.is_some() {
            for rel in crate::accounts::antigravity::SHARED_CREDENTIAL_DENY_RELS {
                let candidate = selected.home.join(rel);
                if selected.path.starts_with(&candidate) {
                    continue;
                }
                if let Some(s) = candidate.to_str() {
                    if s.starts_with('/')
                        && !s.chars().any(char::is_control)
                        && !s.contains(['"', '\\'])
                        && !extra_deny_read_write_paths.iter().any(|e| e == s)
                    {
                        extra_deny_read_write_paths.push(s.to_owned());
                    }
                }
            }
        }
        let cli_config = (crate::config_store::ConfigStore {
            storage: cli_store.clone(),
        })
        .load()
        .ok();
        let block_external_bypasses = cli_config
            .as_ref()
            .map(|cfg| cfg.block_external_bypasses)
            .unwrap_or(true);
        let deny_ports = cli_config
            .as_ref()
            .map(|cfg| configured_local_proxy_deny_ports(&cli_store, cfg, gateway_endpoint))
            .unwrap_or_default();
        let req = agent_watch_core::controlled_launch::ControlledLaunchRequest {
            entry_id: crate::managed_entry::DesktopManagedEntrySpec::entry_bundle_id_for(
                self.target,
            )
            .to_string(),
            target: self.target,
            target_executable: selected.path.to_string_lossy().into_owned(),
            target_fingerprint: sha,
            args: args.to_vec(),
            cwd,
            proxy_adaptation: agent_watch_core::controlled_launch::ProxyAdaptationKind::EnvOnly,
            gateway_endpoint: gateway_endpoint.to_string(),
            policy_version,
            vpn_epoch,
            launch_nonce: format!("cli-nonce-{}", uuid::Uuid::new_v4()),
            executor_boot_id: executor_boot_id.to_string(),
            script_entry: script.as_ref().map(|s| s.script_path.clone()),
            script_fingerprint: script.as_ref().map(|s| s.script_fingerprint.clone()),
            interpreter: script.as_ref().map(|s| s.interpreter_path.clone()),
            interpreter_fingerprint: script.as_ref().map(|s| s.interpreter_fingerprint.clone()),
            script_source: script.as_ref().map(|s| s.source_proof()),
            desktop_sandbox_compat_no_sandbox: false,
            extra_deny_read_write_paths,
            block_external_bypasses,
            allow_loopback_oauth_callback: true,
            isolated_browser_profile_dir: None,
        };
        req.validate()?;
        let req_json = serde_json::to_string(&req).map_err(|_| {
            CoreError::new("serialize_launch_request_failed", "序列化CLI受控启动请求失败")
        })?;
        let shim_oauth_dir = crate::managed_entry::DesktopManagedEntrySpec::resolve_shim_oauth_profile_dir(
            self.target,
            &selected.home,
            iso_agy_slot.as_deref(),
        );
        let mut command = Exec::cmd(launcher_bin)
            .arg("--launch-json")
            .arg(&req_json)
            .arg("--registration-socket")
            .arg(registration_socket);
        if let Some(ref oauth_dir) = shim_oauth_dir {
            command = command.arg("--shim-oauth-dir").arg(oauth_dir);
        }
        for port in &deny_ports {
            command = command.arg("--deny-port").arg(port.to_string());
        }
        for (key, _) in std::env::vars_os() {
            use agent_watch_core::controlled_launch::{loader_startup_input, script_startup_input};
            if key.to_str().is_some_and(|k| loader_startup_input(k) || (script.is_some() && script_startup_input(k))) {
                command = command.env_remove(key);
            }
        }
        if let Some(slot_cfg_dir) = claude_slot_cfg_dir {
            command = command.env("CLAUDE_CONFIG_DIR", slot_cfg_dir);
        } else if self.target == LaunchTarget::ClaudeCli {
            command = command.env_remove("CLAUDE_CONFIG_DIR");
        }
        let iso_marker_home = if iso_agy_slot.is_some() {
            env_home.as_deref()
        } else {
            None
        };
        start_cli_process(command, state, iso_marker_home)
    }
    fn resolve_target(&self, target: LaunchTarget) -> Result<SelectedApplication> {
        if target.cli() { return Err(CoreError::new("invalid_target", "CLI 使用独立受控入口")); }
        let discovery = self.discovery_for(None);
        let snapshot = discovery.refresh(&self.runner, native::now());
        let source = if self.target == target { self.selected.as_ref().map(|s|s.source_id.as_str()) } else { None };
        let record = snapshot.select(target, source)?;
        discovery.choose_source(target, &record.source_id);
        Ok(SelectedApplication { path:record.entry_path.clone(),bundle:record.bundle.clone().unwrap(),executable:record.executable.clone().unwrap(),
            bundle_id:record.bundle_id.clone().unwrap(),kind:record.kind().unwrap(),source_id:record.source_id.clone() })
    }
    pub fn observation_owner(&self) -> Result<ProcessIdentity> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        inventory
            .processes
            .get(&std::process::id())
            .filter(|p| p.identity.uid == inventory.uid && p.identity.valid())
            .map(|p| p.identity.clone())
            .ok_or_else(|| {
                CoreError::new(
                    "launcher_identity_unavailable",
                    "当前启动器的原生身份未确认",
                )
            })
    }
    pub fn observation_roots(&self) -> Result<Vec<Target>> {
        let selected = self
            .selected
            .as_ref()
            .ok_or_else(|| CoreError::new("target_adapter_unavailable", "尚未绑定观察目标"))?;
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        if !inventory.complete {
            return Err(CoreError::new(
                "target_inventory_incomplete",
                &format!("进程清单不完整，未假定目标已关闭（{}）", inventory.incomplete_summary()),
            ));
        }
        let catalog = self.catalog_for_inventory(&inventory);
        let mut roots = Vec::new();
        for process in inventory.processes.values() {
            let installed=catalog.targets.iter().filter(|r|r.valid() && !r.target.cli() && r.bundle_id.as_deref()==Some(selected.bundle_id.as_str()))
                .find(|r|r.executable.as_ref().is_some_and(|exe|exe==Path::new(&process.identity.executable)));
            if let Some(installed)=installed {
                if installed.bundle.as_ref()!=Some(&selected.bundle) || installed.executable.as_ref()!=Some(&selected.executable) {
                    return Err(CoreError::new("target_running_elsewhere", "同类目标正在其他安装位置运行，未补登记"));
                }
                roots.push(Target { identity:process.identity.clone(), kind:selected.kind });
            } else if process.bundle_id.as_deref()==Some(selected.bundle_id.as_str()) && process.bundle_path.as_ref().is_some_and(|bundle|
                process.identity.executable.starts_with(&format!("{bundle}/Contents/MacOS/"))) {
                return Err(CoreError::new("target_identity_unavailable", "已有目标安装身份待确认，未重复启动"));
            }
        }
        Ok(roots)
    }
    pub fn development(runner: R, authority: Authority) -> Result<Self> {
        Self::new(
            runner,
            native::built_process_control_path()
                .ok_or_else(|| CoreError::new("unsupported_platform", "缺少arm64 macOS执行组件"))?
                .into(),
            authority,
        )
    }
    pub fn desktops(&self) -> Result<Vec<(Desktop, bool, String)>> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        // Which desktops belong to this target is decided by its policy
        // family, not by a hardcoded bundle: the supervised service is
        // whatever the configuration supervises.
        let (bundle_ids, _) =
            agent_watch_core::process_roots::family_desktop_scopes(self.target.provider());
        let catalog = self.catalog_for_inventory(&inventory);
        let mut result = Vec::new();
        for record in inventory.processes.values() {
            let installed=catalog.targets.iter().filter(|r|!r.target.cli() && r.valid() && r.bundle_id.as_deref().is_some_and(|id|bundle_ids.contains(&id)))
                .find(|r|r.bundle.as_ref().is_some_and(|bundle|Path::new(&record.identity.executable).starts_with(bundle.join("Contents"))));
            if let Some(installed)=installed {
                result.push((Desktop { pid:record.identity.pid,start_seconds:record.identity.start_seconds,start_microseconds:record.identity.start_microseconds },
                    installed.executable.as_ref().is_some_and(|exe|exe==Path::new(&record.identity.executable)),record.identity.start_stamp.clone()));
            } else if record.bundle_id.as_deref().is_some_and(|id|bundle_ids.contains(&id)) {
                return Err(CoreError::new("desktop_installation_pending", "已有应用的安装身份待确认，未假定其已退出"));
            }
        }
        if !inventory.complete {
            return Err(CoreError::new(
                "desktop_inventory_incomplete",
                "原生进程清单未完整确认，未假定Claude已退出",
            ));
        }
        Ok(result)
    }

    pub fn desktop_alive(&self, expected: &Desktop) -> Result<bool> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        if !inventory.complete {
            return Err(CoreError::new(
                "desktop_inventory_incomplete",
                "进程清单不完整，无法确认旧进程是否退出",
            ));
        }
        Ok(inventory
            .processes
            .get(&expected.pid)
            .is_some_and(|record| {
                record.identity.start_seconds == expected.start_seconds
                    && record.identity.start_microseconds == expected.start_microseconds
            }))
    }

    pub fn desktop_tree_running(&self) -> Result<bool> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        if !inventory.complete {
            return Err(CoreError::new(
                "desktop_inventory_incomplete",
                "进程清单不完整，无法确认目标是否完全退出",
            ));
        }
        let catalog=self.catalog_for_inventory(&inventory);
        let (bundle_ids, _) = agent_watch_core::process_roots::family_desktop_scopes(self.target.provider());
        Ok(inventory.processes.values().any(|record|record.bundle_id.as_deref().is_some_and(|id|bundle_ids.contains(&id))
            || catalog.targets.iter().any(|r|!r.target.cli() && r.valid() && r.bundle_id.as_deref().is_some_and(|id|bundle_ids.contains(&id))
                && r.bundle.as_ref().is_some_and(|bundle|Path::new(&record.identity.executable).starts_with(bundle.join("Contents"))))))
    }
    pub fn check_no_legacy_chatgpt_running(&self) -> Result<()> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        if !inventory.complete {
            return Err(CoreError::new(
                "desktop_inventory_incomplete",
                "进程清单不完整，无法确认旧版 ChatGPT.app 是否仍在运行",
            ));
        }
        let catalog = self.catalog_for_inventory(&inventory);
        let legacy_running = inventory.processes.values().any(|record| {
            record.bundle_id.as_deref() == Some("com.openai.chat")
                || catalog.targets.iter().any(|r| {
                    !r.target.cli()
                        && r.valid()
                        && r.bundle_id.as_deref() == Some("com.openai.chat")
                        && r.bundle.as_ref().is_some_and(|bundle| {
                            Path::new(&record.identity.executable)
                                .starts_with(bundle.join("Contents"))
                        })
                })
        });
        if legacy_running {
            return Err(CoreError::new(
                "legacy_chatgpt_running",
                "检测到不支持多槽换血的旧版原生 ChatGPT.app (com.openai.chat) 正在运行；为防止同一出口 IP 下双账号串号，请先退出旧版 ChatGPT.app，统一使用 Codex.app（或新版统一 ChatGPT）与 codex CLI",
            ));
        }
        Ok(())
    }
    pub fn selected_bundle_tree_running(&self) -> Result<bool> {
        let Some(selected) = self.selected.as_ref() else {
            return Ok(false);
        };
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        if !inventory.complete {
            return Err(CoreError::new(
                "desktop_inventory_incomplete",
                "进程清单不完整，无法确认目标子进程是否完全退出",
            ));
        }
        let contents = selected.bundle.join("Contents");
        Ok(inventory.processes.values().any(|record| {
            record.bundle_id.as_deref() == Some(selected.bundle_id.as_str())
                || Path::new(&record.identity.executable).starts_with(&contents)
        }))
    }
    fn catalog_for_inventory(&self,inventory:&crate::native::Inventory)->std::sync::Arc<crate::target_discovery::DiscoverySnapshot> {
        let discovery=self.discovery_for(None);
        discovery.observed_process_bundles(inventory.processes.values().filter_map(|process|
            process.bundle_path.as_ref().map(PathBuf::from).or_else(||process.identity.executable.split_once(".app/Contents/")
                .map(|(prefix,_)|PathBuf::from(format!("{prefix}.app")))).map(|path|(path,process.bundle_id.clone()))));
        discovery.observation_snapshot(&self.runner,native::now())
    }
    pub fn launcher(&self) -> Result<Launcher> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        let identity = inventory
            .processes
            .get(&std::process::id())
            .ok_or_else(|| CoreError::new("launcher_identity_unavailable", "启动器身份未能确认"))?;
        Ok(Launcher {
            pid: identity.identity.pid,
            start: identity.identity.start_stamp.clone(),
        })
    }
    pub fn launcher_matches(&self, launcher: &Launcher) -> Result<bool> {
        let inventory = Observer {
            runner: &self.runner,
        }
        .inventory()?;
        Ok(inventory
            .processes
            .get(&launcher.pid)
            .is_some_and(|p| p.identity.start_stamp == launcher.start))
    }
    pub fn open_via_sandbox_launcher(
        &self,
        launcher_bin: &Path,
        registration_socket: &Path,
        gateway_endpoint: &str,
        executor_boot_id: &str,
        policy_version: agent_watch_core::channel::PolicyVersion,
        vpn_epoch: Option<agent_watch_core::vpn::VpnEpoch>,
        profile: Option<&crate::accounts::chatgpt::Profile>,
    ) -> Result<u32> {
        if self.authority != Authority::ExplicitPermit {
            return Err(CoreError::new(
                "write_not_authorized",
                "只读运行入口不启动应用",
            ));
        }
        if let Some(selected) = self.selected.as_ref() {
            if &self.resolve_target(self.target)? != selected {
                return Err(CoreError::new("target_install_changed", "预检期间目标应用安装身份变化，未启动"));
            }
        }
        let spec = self.build_managed_entry_spec()?;
        spec.check_seatbelt_compatibility()?;
        let mut command = std::process::Command::new(launcher_bin);
        let mut args = Vec::new();
        if let Some(profile) = profile {
            if !self.supports_chatgpt_profiles() {
                return Err(CoreError::new("unsupported_chatgpt_profile", "已选应用不支持 ChatGPT 账号资料"));
            }
            profile.configure(&mut command, &mut args);
        }
        let compat_no_sandbox = spec.requires_no_sandbox_compat();
        let home = self
            .discovery
            .lock()
            .unwrap()
            .as_ref()
            .map(|d| d.home_dir())
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
        let extra_deny_read_write_paths = home
            .as_deref()
            .map(|h| {
                let explicit_slot = if spec.target == LaunchTarget::ClaudeDesktop {
                    Some(self.effective_claude_slot(h))
                } else {
                    profile.map(|p| p.logical_slot().label().to_owned())
                };
                crate::managed_entry::DesktopManagedEntrySpec::target_deny_read_write_paths_for_slot(
                    spec.target,
                    compat_no_sandbox,
                    h,
                    explicit_slot.as_deref(),
                )
            })
            .unwrap_or_default();
        let launch_store = home
            .as_deref()
            .and_then(|h| crate::storage::Paths::new(h).ok())
            .map(StateStore::new);
        let launch_config = launch_store.as_ref().and_then(|store| {
            (crate::config_store::ConfigStore {
                storage: store.clone(),
            })
            .load()
            .ok()
        });
        let block_external_bypasses = launch_config
            .as_ref()
            .map(|cfg| cfg.block_external_bypasses)
            .unwrap_or(true);
        let deny_ports = match (launch_store.as_ref(), launch_config.as_ref()) {
            (Some(store), Some(cfg)) => {
                configured_local_proxy_deny_ports(store, cfg, gateway_endpoint)
            }
            _ => Vec::new(),
        };
        let req = agent_watch_core::controlled_launch::ControlledLaunchRequest {
            entry_id: spec.entry_bundle_id.clone(),
            target: spec.target,
            target_executable: spec.target_executable.to_string_lossy().into_owned(),
            target_fingerprint: spec.target_fingerprint.clone(),
            args,
            cwd: None,
            proxy_adaptation: spec.proxy_adaptation,
            gateway_endpoint: gateway_endpoint.to_string(),
            policy_version,
            vpn_epoch,
            launch_nonce: format!("desktop-nonce-{}", uuid::Uuid::new_v4()),
            executor_boot_id: executor_boot_id.to_string(),
            script_entry: None,
            script_fingerprint: None,
            interpreter: None,
            interpreter_fingerprint: None,
            script_source: None,
            desktop_sandbox_compat_no_sandbox: compat_no_sandbox,
            extra_deny_read_write_paths,
            block_external_bypasses,
            allow_loopback_oauth_callback: true,
            isolated_browser_profile_dir: None,
        };
        req.validate()?;
        let req_json = serde_json::to_string(&req).map_err(|_| {
            CoreError::new("serialize_launch_request_failed", "序列化桌面受控启动请求失败")
        })?;
        for (key, _) in std::env::vars_os() {
            if key.to_str().is_some_and(agent_watch_core::controlled_launch::loader_startup_input) {
                command.env_remove(key);
            }
        }
        if spec.target == LaunchTarget::ClaudeDesktop {
            for auth_var in [
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "ANTHROPIC_PROFILE",
                "CLAUDE_CONFIG_DIR",
            ] {
                command.env_remove(auth_var);
            }
            if let (Some(h), Some(store)) = (home.as_deref(), launch_store.as_ref()) {
                let slot = self.effective_claude_slot(h);
                if let Ok(slot_cfg_dir) =
                    crate::accounts::ensure_claude_slot_cli_bucket_prepared(
                        store, &slot,
                    )
                {
                    command.env("CLAUDE_CONFIG_DIR", slot_cfg_dir);
                }
            }
        }
        // Use a short-lived stderr pipe ONLY for `watch-sandbox-launcher` pre-exec diagnostics:
        // right before `exec()`, `watch-sandbox-launcher` redirects FD 2 of desktop targets to
        // `/dev/null` (closing the `FD_CLOEXEC` pipe write-end upon `exec()`), so the Electron/Node
        // target never inherits an `AgentWatch/logs` FD blocked by Seatbelt `fstat(2)` (`EPERM`)
        // and never hits `EPIPE` on later stderr writes.
        let shim_oauth_dir = home.as_deref().and_then(|h| {
            let explicit_slot = if spec.target == LaunchTarget::ClaudeDesktop {
                Some(self.effective_claude_slot(h))
            } else {
                profile.map(|p| p.logical_slot().label().to_owned())
            };
            crate::managed_entry::DesktopManagedEntrySpec::resolve_shim_oauth_profile_dir(
                spec.target,
                h,
                explicit_slot.as_deref(),
            )
        });
        command
            .arg("--launch-json")
            .arg(&req_json)
            .arg("--registration-socket")
            .arg(registration_socket);
        if let Some(ref oauth_dir) = shim_oauth_dir {
            command.arg("--shim-oauth-dir").arg(oauth_dir);
        }
        for port in &deny_ports {
            command.arg("--deny-port").arg(port.to_string());
        }
        let mut child = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|_| {
                CoreError::new(
                    "sandbox_launcher_spawn_failed",
                    "无法启动 watch-sandbox-launcher",
                )
            })?;
        // 1. Read pre-exec launcher diagnostics until `exec()` closes the `FD_CLOEXEC` write-end (or process exits).
        let mut launcher_err = String::new();
        if let Some(err_pipe) = child.stderr.take() {
            use std::io::Read;
            let _ = err_pipe.take(4096).read_to_string(&mut launcher_err);
        }
        // 2. Verify the target survives initial dyld / AppKit / V8-Node bootstrap (~1.1s window),
        //    returning immediately if a short-lived fixture exits 0, or reporting any crash/signal/non-zero exit.
        let mut early_exit = None;
        crate::process_exit::wait_for_exits(vec![child.id()], Instant::now() + Duration::from_millis(1100), || {
            early_exit = child.try_wait().ok().flatten();
            early_exit.is_some()
        });
        if let Some(status) = early_exit {
            if !status.success() {
                use std::os::unix::process::ExitStatusExt;
                let err_detail = launcher_err.trim();
                let detail_suffix = if err_detail.is_empty() {
                    String::new()
                } else {
                    format!(": {err_detail}")
                };
                let reason_desc = if let Some(code) = status.code() {
                    format!("exit={code}")
                } else if let Some(sig) = status.signal() {
                    format!("signal={sig}")
                } else {
                    "terminated".to_string()
                };
                return Err(CoreError::new(
                    "sandbox_launch_rejected",
                    &format!(
                        "受控桌面应用启动异常中止 ({reason_desc}){detail_suffix}"
                    ),
                ));
            }
        }
        Ok(child.id())
    }
    /// The launch target this desktop adapter supervises; the policy family
    /// and every provider-specific decision derive from it.
    pub fn provider(&self) -> Provider {
        self.target.provider()
    }
    fn require_quit_authority(&self) -> Result<()> {
        // Which targets this entry may close is declared by the policy table:
        // a target outside every family is nobody's supervised service.
        if PolicyCatalog::family_for(self.target.provider()).is_none() {
            return Err(CoreError::new(
                "protected_scope_mismatch",
                "观察目标不属于受监督的服务，不能通过退出入口关闭",
            ));
        }
        if self.authority != Authority::ExplicitPermit {
            return Err(CoreError::new(
                "write_not_authorized",
                "只读运行入口不关闭应用",
            ));
        }
        Ok(())
    }
    pub fn quit(&self, paths: &crate::storage::Paths) -> Result<crate::process_exit::ExitReceipt> {
        self.require_quit_authority()?;
        let family = PolicyCatalog::family_for(self.target.provider()).ok_or_else(|| {
            CoreError::new("protected_scope_mismatch", "观察目标不属于受监督的服务，不能通过退出入口关闭")
        })?;
        // Account switching already owns operation. Normal exit never enters
        // the Supervisor force dispatcher or reacquires that transaction lock.
        let plan = crate::process_exit::prepare(&self.runner, paths, family.id, family.id == "claude", None)?;
        crate::process_exit::execute(&self.runner, paths, &plan,
            |process| request_appkit_quit(&self.helper, process))
    }

}
pub fn request_appkit_quit(helper: &Path, process: &agent_watch_system::ProcessKernelIdentity) -> Result<bool> {
    let input = serde_json::to_string(process).map_err(|_| CoreError::new("invalid_exit_identity", "退出身份无效"))?;
    let bytes = execute_output(helper, &["request-quit", &input], Duration::from_secs(2))?;
    let value = crate::storage::strict_json(&bytes)?;
    if value["schema"] != 1 || value["pid"] != process.pid || !value["accepted"].is_boolean() {
        return Err(CoreError::new("invalid_quit_acknowledgement", "原生退出请求回执无效"));
    }
    Ok(value["accepted"] == true)
}
pub struct DesktopRuntime<'a, R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> {
    pub desktop: &'a mut NativeDesktop<R>,
    pub system: &'a mut S,
    pub network: NetworkClient<T>,
    pub storage: StateStore,
    pub started: Instant,
    pub cli: Option<NativeCliState>,
}
impl<R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> DesktopRuntime<'_, R, T, S> {
    /// One local context per round for all family-bound egress probes. The
    /// second observation is the required post-I/O identity/policy check.
    pub fn sample_guard_environment(
        &mut self, enforcer: &crate::channel_enforcer::LocalTunnelEnforcer, families: &[&str],
        round: &crate::sampler::ProcessRound,
    ) -> (std::collections::BTreeMap<String, Value>, Value) {
        const MAX_IN_FLIGHT_PROBE_SPAN: f64 = 60.0;
        let configs = ConfigStore { storage: self.storage.clone() };
        let result = (|| -> Result<_> {
            let fresh_at_start = (0.0..=crate::process_disposition::INTENT_TTL).contains(&(native::now() - round.observed_at));
            if !fresh_at_start { return Err(CoreError::new("process_observation_stale", "本轮进程观察已过期")); }
            let config = configs.load()?;
            let before = self.system.local_from_process_round(&config, self.desktop.target(), round)?;
            let context = before["context_id"].as_str().filter(|s| !s.is_empty())
                .ok_or_else(|| CoreError::new("missing_context_id", "当前环境上下文无法确认"))?;
            let mut egress = std::collections::BTreeMap::new();
            if families.len() <= 1 {
                for &family in families {
                    let probe = enforcer.probe_via_controlled_diagnostic_channel(family, context, native::now(), |proxy| {
                        self.network.fast_egress_via(Some(proxy)).data
                            .ok_or_else(|| CoreError::new("controlled_probe_failed", "受控出口采样失败"))
                    }).map(|(data, evidence)| with_controlled_path_evidence(data, evidence))
                        .unwrap_or_else(|error| unknown_guard_egress(family, &error.code));
                    egress.insert(family.to_owned(), probe);
                }
            } else {
                let network = &self.network;
                let results: Vec<(String, Value)> = std::thread::scope(|scope| {
                    let handles: Vec<_> = families.iter().map(|&family| {
                        scope.spawn(move || {
                            let probe = enforcer.probe_via_controlled_diagnostic_channel(family, context, native::now(), |proxy| {
                                network.fast_egress_via(Some(proxy)).data
                                    .ok_or_else(|| CoreError::new("controlled_probe_failed", "受控出口采样失败"))
                            }).map(|(data, evidence)| with_controlled_path_evidence(data, evidence))
                                .unwrap_or_else(|error| unknown_guard_egress(family, &error.code));
                            (family.to_owned(), probe)
                        })
                    }).collect();
                    handles.into_iter().filter_map(|handle| handle.join().ok()).collect()
                });
                for (family, probe) in results {
                    egress.insert(family, probe);
                }
            }
            let latest = configs.load()?;
            let mut after = self.system.local_from_process_round_with_max_age(
                &latest,
                self.desktop.target(),
                round,
                MAX_IN_FLIGHT_PROBE_SPAN,
            )?;
            if !(0.0..=MAX_IN_FLIGHT_PROBE_SPAN).contains(&(native::now() - round.observed_at)) {
                return Err(CoreError::new("process_observation_stale", "出口采样跨度超时"));
            }
            if config.value()? != latest.value()? || after["context_id"].as_str() != Some(context)
                || before["network"] != after["network"]
                || before["guard_listener"] != after["guard_listener"]
                || before["guard_identity_evidence"] != after["guard_identity_evidence"] {
                return Err(CoreError::new("audit_context_changed", "出口采样期间环境变化"));
            }
            after["environment_observed_at"] = serde_json::json!(round.observed_at
                .min(before["environment_observed_at"].as_f64().unwrap_or(round.observed_at))
                .min(after["environment_observed_at"].as_f64().unwrap_or(round.observed_at)));
            Ok((egress, after))
        })();
        result.unwrap_or_else(|error| (
            families.iter().map(|&family| (family.to_owned(), unknown_guard_egress(family, &error.code))).collect(),
            serde_json::json!({"proxy":"unknown","tun":"unknown","code":error.code,"process_observed_at":round.observed_at}),
        ))
    }

    /// The first screen renders its environment rows from `last-audit.json`.
    /// A fresh install, or any policy change, leaves that file missing or
    /// bound to the previous digest, so `status` reports `audit: null` and
    /// every row reads "未取得" until someone presses the check button.
    /// The guard publishes execution evidence; nothing fills
    /// this baseline in the background. Collect it once after the daemon
    /// starts and let the UI pick it up on its next poll.
    ///
    /// `online` follows the stored policy so the rows match what an explicit
    /// check would produce. `launch` stays false: this is a baseline
    /// observation, never a launch grant.
    ///
    /// Returns `Ok(true)` when a baseline was collected, `Ok(false)` when the
    /// stored audit already matches the current policy (or the target cannot
    /// persist an observation).
    pub fn ensure_baseline_audit(&mut self) -> Result<bool> {
        let config = ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        let policy = crate::config_store::policy_digest(&config.value()?)?;
        let path = self.storage.paths.base().join("last-audit.json");
        let stored = self.storage.read_json(&path, Value::Null)?;
        if crate::audit_store::audit_matches_policy(&stored, &policy) {
            return Ok(false);
        }
        let audit = crate::audit_store::AuditStore::new(self.storage.clone()).collect_target(
            self.system,
            &load_system_catalog(),
            self.desktop.target(),
            crate::audit_store::AuditOptions {
                online: config.online_enabled,
                persist: true,
                launch: false,
            },
        )?;
        // `collect_target` silently skips persistence for a target it may not
        // observe; report that as "nothing to do" instead of looping.
        Ok(crate::audit_store::audit_matches_policy(&audit, &policy))
    }

    fn resolve_seatbelt_launch_context(
        &self,
        config: &agent_watch_core::config::Config,
    ) -> Result<(
        PathBuf,
        PathBuf,
        String,
        String,
        agent_watch_core::channel::PolicyVersion,
        Option<agent_watch_core::vpn::VpnEpoch>,
    )> {
        if config.requires_backend_migration_setup() || !config.effective_network_backend().is_sandbox() {
            return Err(CoreError::new(
                "legacy_config_migration_required",
                "旧网络配置须先迁移为 Seatbelt，不能绕过受控入口启动目标",
            ));
        }
        let launcher_bin = {
            let runtime_launcher = self.storage.paths.watch().join("runtime/watch-sandbox-launcher");
            if runtime_launcher.is_file() {
                runtime_launcher
            } else {
                self.desktop.sandbox_launcher_binary()?
            }
        };
        let rt = crate::sandbox_launch::read_runtime_state(&self.storage)?;
        if rt.is_null() {
            return Err(CoreError::new(
                "seatbelt_daemon_unavailable",
                "Seatbelt 监管后台尚未就绪，拒绝绕过沙箱直接启动目标",
            ));
        }
        if rt["sandbox_ready"] != Value::Bool(true) {
            return Err(CoreError::new(
                "seatbelt_identity_gate_blocked",
                "Seatbelt 生产身份门禁未通过（如 I03 服务端身份未就绪），拒绝启用沙箱启动",
            ));
        }
        let gw_endpoint = rt["gateway_endpoint"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CoreError::new("seatbelt_gateway_unavailable", "Seatbelt 受控网关地址未就绪")
            })?
            .to_string();
        let reg_sock = rt["registration_socket"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                CoreError::new(
                    "seatbelt_registration_socket_unavailable",
                    "Seatbelt 注册通道地址未就绪",
                )
            })?;
        let boot_id = rt["executor_boot_id"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CoreError::new(
                    "seatbelt_boot_id_unavailable",
                    "Seatbelt 执行器 boot_id 未就绪",
                )
            })?
            .to_string();
        let policy_version = agent_watch_core::channel::PolicyVersion {
            policy_digest: crate::config_store::policy_digest(&config.value()?)?,
            guard_policy_digest: crate::config_store::guard_policy_digest(config)?,
        };
        let obs_path = self.storage.paths.base().join("vpn-observation.json");
        let vpn_epoch = self
            .storage
            .read_json(&obs_path, Value::Null)
            .ok()
            .and_then(|v| {
                serde_json::from_value::<agent_watch_core::vpn::VpnObservation>(v).ok()
            })
            .filter(|obs| obs.is_fresh(native::now()) && obs.epoch.is_valid())
            .map(|obs| obs.epoch);
        Ok((
            launcher_bin,
            reg_sock,
            gw_endpoint,
            boot_id,
            policy_version,
            vpn_epoch,
        ))
    }
}
impl<R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> DesktopSystem
    for DesktopRuntime<'_, R, T, S>
{
    fn prepare_cli(&mut self) -> Result<()> {
        if self.cli.is_none() && self.desktop.target().cli() {
            let proxy = self
                .storage
                .read_json(
                    &self.storage.paths.base().join("last-environment-detection.json"),
                    Value::Null,
                )
                .ok()
                .and_then(|v| {
                    v.pointer("/display_facts/local/verified_proxy_url")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                })
                .or_else(|| {
                    ConfigStore {
                        storage: self.storage.clone(),
                    }
                    .load()
                    .ok()
                    .and_then(|c| {
                        if c.effective_vpn_source_mode()
                            == agent_watch_core::vpn_profile::VpnSourceMode::Managed
                        {
                            crate::managed_vpn::active_upstream_endpoint(&self.storage)
                        } else if !c.proxy_url.trim().is_empty() {
                            Some(c.proxy_url.trim().to_owned())
                        } else {
                            None
                        }
                    })
                });
            self.cli = Some(NativeCliState::new(proxy));
        }
        self.cli
            .as_mut()
            .ok_or_else(|| CoreError::new("cli_route_unconfirmed", "CLI路由尚未准备"))?
            .prepare()
    }
    fn cli_interrupted(&self) -> Option<i32> {
        self.cli
            .as_ref()
            .map(|s| s.flag.load(Ordering::SeqCst))
            .filter(|v| *v != 0)
            .map(|v| v as i32)
    }
    fn spawn_cli(&mut self, args: &[String]) -> Result<Box<dyn CliProcess>> {
        let config = ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        let cli_state = self
            .cli
            .as_ref()
            .ok_or_else(|| CoreError::new("cli_route_unconfirmed", "CLI路由尚未准备"))?;
        let (launcher_bin, reg_sock, gw_endpoint, boot_id, policy_version, vpn_epoch) =
            self.resolve_seatbelt_launch_context(&config)?;
        self.desktop.spawn_cli_via_sandbox_launcher(
            args, cli_state, &launcher_bin, &reg_sock, &gw_endpoint,
            &boot_id, policy_version, vpn_epoch,
        )
    }
    fn launch_target(&self) -> LaunchTarget {
        self.desktop.target()
    }
    fn set_claude_slot_override(&mut self, slot: Option<&str>) {
        self.desktop.set_claude_slot_override(slot);
    }
    fn check_desktop_compatibility(&mut self) -> Result<()> {
        if self.desktop.selected.as_ref().is_some_and(|app|
            crate::managed_entry::DesktopManagedEntrySpec::may_match_seatbelt_conflict(&app.bundle_id, &app.executable)
        ) {
            self.desktop.build_managed_entry_spec()?.check_seatbelt_compatibility()?;
        }
        Ok(())
    }

    fn observation_roots(&mut self) -> Result<Vec<Target>> {
        self.desktop.observation_roots()
    }
    fn observation_owner(&mut self) -> Result<ProcessIdentity> {
        self.desktop.observation_owner()
    }
    fn now(&self) -> f64 {
        native::now()
    }
    fn monotonic(&self) -> Duration {
        self.started.elapsed()
    }
    fn wait(&mut self, d: Duration) {
        // Bound each poll step to 80ms because sandbox-launcher executes the desktop
        // binary via raw UNIX `execve()`, which does not emit an NSWorkspace launch event.
        let step = d.min(Duration::from_millis(80));
        let deadline = Instant::now() + step;
        if self.desktop.launch_events.as_ref().is_none_or(|events| events.wait(Some(deadline)).is_err()) {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
    }


    fn live_local_facts(
        &mut self,
        config: &agent_watch_core::config::Config,
    ) -> Result<Option<Value>> {
        let (_, local) = self
            .system
            .network_and_local(config, self.desktop.target())?;
        Ok(Some(local))
    }
    fn record_verified_cli_proxy(&mut self, proxy_url: Option<String>) {
        if self.desktop.target().cli() {
            self.cli = Some(NativeCliState::new(proxy_url));
        }
    }
    fn full_audit(&mut self) -> Result<Value> {
        let audit = AuditStore::new(self.storage.clone()).collect_target(
            self.system,
            &load_system_catalog(),
            self.desktop.target(),
            crate::audit_store::AuditOptions {
                online: true,
                persist: true,
                launch: true,
            },
        )?;
        if self.desktop.target().cli() {
            self.cli = Some(NativeCliState::new(
                audit
                    .pointer("/display_facts/local/verified_proxy_url")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            ));
        }
        Ok(audit)
    }
    fn egress(&mut self) -> Value {
        let enforcer = crate::channel_enforcer::registered_production_enforcer(&self.storage.paths.watch());
        let now = native::now();
        let family_id = PolicyCatalog::family_for(self.desktop.target().provider())
            .map(|f| f.id)
            .unwrap_or("claude");

        if let Some(ref enforcer) = enforcer {
            let round = crate::sampler::Sampler::new(&self.desktop.runner, self.storage.paths.clone())
                .processes_with_system_metadata();
            let round = match round { Ok(round) => round,
                Err(error) => return unknown_guard_egress(family_id, &error.code) };
            let (mut egress, _) = self.sample_guard_environment(enforcer, &[family_id], &round);
            return egress.remove(family_id).unwrap_or(Value::Null);
        }

        // Direct proxy fallback for CLI or direct config without active enforcer.
        // This is an unverified fallback path and MUST NOT be marked as via_controlled_path!
        let mut is_managed_mode = false;
        let controlled_proxy = if self.desktop.target().cli() {
            self.cli.as_ref().and_then(|s| s.proxy.clone())
        } else {
            ConfigStore {
                storage: self.storage.clone(),
            }
            .load()
            .ok()
            .and_then(|c| {
                if c.effective_vpn_source_mode()
                    == agent_watch_core::vpn_profile::VpnSourceMode::Managed
                {
                    is_managed_mode = true;
                    return crate::managed_vpn::active_upstream_endpoint(&self.storage);
                }
                if !c.proxy_url.trim().is_empty() {
                    return Some(c.proxy_url.trim().to_string());
                }
                self.storage
                    .read_json(&self.storage.paths.base().join("last-audit.json"), Value::Null)
                    .ok()
                    .and_then(|a| {
                        a.pointer("/display_facts/local/verified_proxy_url")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                            .map(str::to_owned)
                    })
            })
        };

        if let Some(ref proxy) = controlled_proxy {
            let receipt = self.network.fast_egress_via(Some(proxy.as_str()));
            if let Some(mut data) = receipt.data {
                data["via_controlled_path"] = serde_json::json!(false);
                data["upstream_endpoint"] = serde_json::json!(proxy);
                return data;
            }
        }
        if is_managed_mode {
            return serde_json::json!({
                "state": "unknown",
                "error": "managed_vpn_inactive",
                "observed_at": now,
                "via_controlled_path": false,
                "source": "managed-vpn（未启动，已拒绝本机直连回退）"
            });
        }

        // Standard exit fallback: explicitly marks via_controlled_path as false
        let receipt = self.network.fast_egress();
        let mut data = receipt.data.unwrap_or_else(|| {
            serde_json::json!({
                "state": "unknown",
                "error": receipt.error,
                "observed_at": now,
                "source": "Cloudflare trace（直连未受控）"
            })
        });
        data["via_controlled_path"] = serde_json::json!(false);
        data
    }

    fn backend_healthy(&mut self) -> Result<bool> {
        Ok(ServiceSystem::backend_healthy(self.system))
    }


    fn open_desktop(&mut self) -> Result<()> {
        self.open_desktop_profile(None).map(|_| ())
    }

    fn supports_chatgpt_profiles(&self) -> bool {
        self.desktop.supports_chatgpt_profiles()
    }

    fn quit_chatgpt_for_switch(&mut self, target: &Target) -> Result<()> {
        self.desktop.require_quit_authority()?;
        if !self.desktop.supports_chatgpt_profiles()
            || !matches!(target.kind, Kind::OpenaiMain | Kind::CodexMain)
        {
            return Err(CoreError::new("target_identity_mismatch", "无法确认要切换账号的 ChatGPT / Codex 实例"));
        }
        crate::process_exit::quit_desktop_instance(&target.identity, |process|
            request_appkit_quit(&self.desktop.helper, process))
    }

    fn check_no_legacy_chatgpt_running(&mut self) -> Result<()> {
        self.desktop.check_no_legacy_chatgpt_running()
    }

    fn selected_desktop_tree_running(&mut self) -> Result<bool> {
        self.desktop.selected_bundle_tree_running()
    }

    fn open_chatgpt_profile(&mut self, profile: &crate::accounts::chatgpt::Profile) -> Result<u32> {
        self.open_desktop_profile(Some(profile))
    }

    fn active_standalone_cli_pids(&mut self) -> Result<Vec<u32>> {
        let fam = match self.desktop.target() {
            LaunchTarget::ClaudeDesktop | LaunchTarget::ClaudeCli => "claude",
            LaunchTarget::AntigravityDesktop
            | LaunchTarget::AntigravityIde
            | LaunchTarget::AntigravityCli => "antigravity",
            _ => "openai",
        };
        crate::process_exit::active_family_cli_pids(
            &self.desktop.runner,
            &self.storage.paths,
            fam,
            false,
        )
    }

    fn active_all_cli_and_server_pids(&mut self) -> Result<Vec<u32>> {
        let fam = match self.desktop.target() {
            LaunchTarget::ClaudeDesktop | LaunchTarget::ClaudeCli => "claude",
            LaunchTarget::AntigravityDesktop
            | LaunchTarget::AntigravityIde
            | LaunchTarget::AntigravityCli => "antigravity",
            _ => "openai",
        };
        crate::process_exit::active_family_cli_pids(
            &self.desktop.runner,
            &self.storage.paths,
            fam,
            true,
        )
    }
}

impl<R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> DesktopRuntime<'_, R, T, S> {
    fn open_desktop_profile(&mut self, profile: Option<&crate::accounts::chatgpt::Profile>) -> Result<u32> {
        let config = ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        let (launcher_bin, reg_sock, gw_endpoint, boot_id, policy_version, vpn_epoch) =
            self.resolve_seatbelt_launch_context(&config)?;
        let pid = self.desktop.open_via_sandbox_launcher(
            &launcher_bin, &reg_sock, &gw_endpoint, &boot_id, policy_version, vpn_epoch, profile,
        )?;
        let events = ProcessEvents::new().ok();
        if let Some(events) = &events { let _ = events.watch_exec_or_exit(pid); }
        self.desktop.launch_events = events;
        Ok(pid)
    }




}

#[cfg(test)]
mod deny_port_contracts {
    use super::*;

    #[test]
    fn configured_proxy_ports_become_launcher_deny_ports_without_the_gateway() {
        let home = std::env::temp_dir().join(format!("cw-deny-ports-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&home).unwrap();
        let store = StateStore::new(crate::storage::Paths::new(&home).unwrap());
        let mut config = agent_watch_core::config::Config::default_for_new_install();
        config.proxy_url = "http://127.0.0.1:7899".into();
        config.vpn_expectation = Some(agent_watch_core::vpn::VpnExpectation {
            configured: true,
            proxy_mode: "tag".into(),
            proxy_url: "http://127.0.0.1:10809".into(),
            proxy_group: String::new(),
            running_mode: None,
            require_tun: None,
            require_system_proxy: None,
            expected_node: None,
            expected_chain: vec![],
            expected_rules_digest: None,
        });
        assert_eq!(
            configured_local_proxy_deny_ports(&store, &config, "127.0.0.1:1023"),
            vec![7899, 10809]
        );
        config.proxy_url = "http://127.0.0.1:1023".into();
        assert_eq!(
            configured_local_proxy_deny_ports(&store, &config, "127.0.0.1:1023"),
            vec![10809],
            "the gateway port must never be denied"
        );
        config.proxy_url = "socks5://10.0.0.2:7890".into();
        config.vpn_expectation = None;
        assert!(configured_local_proxy_deny_ports(&store, &config, "127.0.0.1:1023").is_empty());
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[cfg(test)]
mod guard_egress_contracts {
    use super::*;

    #[test]
    fn audit_context_changed_is_never_marked_transient() {
        let changed = unknown_guard_egress("openai", "audit_context_changed");
        assert!(!agent_watch_core::channel::is_transient_probe_failure(&changed));
        assert_eq!(changed["state"], "unknown");
        assert_eq!(changed["family"], "openai");
        assert_eq!(changed["code"], "audit_context_changed");
        assert_eq!(changed["error"], "audit_context_changed");
        assert_eq!(changed["via_controlled_path"], false);

        let transient = unknown_guard_egress("openai", "controlled_probe_failed");
        assert!(agent_watch_core::channel::is_transient_probe_failure(&transient));
    }
}

#[cfg(test)]
mod target_contracts {
    use super::*;
    #[test]
    fn script_approval_wakes_on_publication_and_requires_matching_boot_and_row() {
        use std::sync::mpsc;
        let home = std::env::temp_dir().join(format!("cw-script-approval-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&home).unwrap();
        let store = StateStore::new(crate::storage::Paths::new(&home).unwrap());
        let path = store.paths.watch().join("state/target-discovery.json");
        let combo = serde_json::json!({"source_id":"selected","interpreter_fingerprint":"bound"});
        let publish = |boot: &str, row: &Value| store.atomic_json(&path,
            &serde_json::json!({"approval_executor_boot_id":boot, "script_launch_approvals":[row]})).unwrap();
        publish("old", &combo);
        std::thread::scope(|scope| {
            let (sent, done) = mpsc::channel();
            let store = &store;
            let combo = &combo;
            scope.spawn(move || sent.send(wait_for_script_approval(store, "current", combo, Instant::now() + Duration::from_secs(3))).unwrap());
            assert!(matches!(done.recv_timeout(Duration::from_millis(40)), Err(mpsc::RecvTimeoutError::Timeout)));
            publish("current", &serde_json::json!({"source_id":"selected","interpreter_fingerprint":"other"}));
            assert!(matches!(done.recv_timeout(Duration::from_millis(40)), Err(mpsc::RecvTimeoutError::Timeout)));
            publish("current", combo);
            done.recv_timeout(Duration::from_secs(1)).unwrap().unwrap();
        });
        std::fs::remove_dir_all(home).unwrap();
    }
    use crate::commands::{Output, ReadCommand};
    #[test]
    fn channel_inventory_includes_cli_and_children_without_cross_family_or_launcher() {
        use agent_watch_core::processes::ProcessRole;
        let target = |pid, kind| Target { kind, identity: ProcessIdentity {
            pid, parent: 1, uid: 501, executable: format!("/fixture/{pid}"),
            start_seconds: 100, start_microseconds: pid, start_stamp: String::new(),
        }};
        let targets = vec![target(10, Kind::ClaudeCode), target(11, Kind::ClaudeChild),
            target(12, Kind::ClaudeLauncher), target(13, Kind::CodexCli), target(14, Kind::ChatgptMain)];
        let claude = channel_process_tokens(&targets, Provider::Claude);
        assert_eq!(claude.iter().map(|p| p.pid).collect::<Vec<_>>(), [10, 11]);
        assert_eq!(claude[0].role, ProcessRole::Cli);
        assert_eq!(claude[1].role, ProcessRole::Child);
        assert_eq!(claude[0].start_microseconds, 10);
        assert_eq!(channel_process_tokens(&targets, Provider::Openai).iter().map(|p| p.pid).collect::<Vec<_>>(), [13, 14]);
    }
    #[test]
    fn supervision_inventory_skips_only_confirmed_exit_after_sampling() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let exited_pid = child.id();
        assert!(child.wait().unwrap().success());
        let target = |pid| Target { kind: Kind::CodexCli, identity: ProcessIdentity {
            pid, parent: 1, uid: agent_watch_system::effective_uid(), executable: "/fixture/exited".into(),
            start_seconds: 100, start_microseconds: 0, start_stamp: String::new(),
        }};
        let mut round = crate::sampler::ProcessRound {
            id: "exit-after-sampling".into(), uid: agent_watch_system::effective_uid(),
            targets: vec![target(exited_pid)], identities: Default::default(), roles: serde_json::json!({}),
            match_evidence: Default::default(), unavailable: vec![], diagnostic_reasons: Default::default(),
            confirmed_exited_count: 0, complete: true, observed_at: native::now(),
            discovery: None, system_processes: None,
        };
        let (desktops, tokens) = supervision_inventory(&round, Provider::Openai).unwrap();
        assert!(desktops.is_empty() && tokens.is_empty());
        // A live PID with a mismatched identity remains an error, not an exit.
        round.targets = vec![target(std::process::id())];
        assert_eq!(supervision_inventory(&round, Provider::Openai).unwrap_err().code, "channel_identity_unavailable");
        round.targets.clear();
        round.complete = false;
        assert_eq!(supervision_inventory(&round, Provider::Openai).unwrap_err().code, "channel_inventory_incomplete");
    }
    struct Reader;
    impl ReadRunner for Reader {
        fn run(&self, command: ReadCommand, _: &[u8], _: Duration, _: usize) -> Result<Output> {
            let ReadCommand::Plist(path) = command else {
                panic!("metadata-only target selection must not control processes")
            };
            Ok(Output {
                status: 0,
                stdout: fs::read(path).unwrap(),
                stderr: vec![],
            })
        }
    }
    fn app(root: &Path, name: &str, id: &str, exe: &str) {
        let bundle = root.join(name);
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        fs::write(
            bundle.join("Contents/Info.plist"),
            serde_json::to_vec(
                &serde_json::json!({"CFBundleIdentifier":id,"CFBundleExecutable":exe}),
            )
            .unwrap(),
        )
        .unwrap();
        if !exe.contains('/') {
            let file = bundle.join("Contents/MacOS").join(exe);
            fs::write(&file, b"fixture executable").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    #[test]
    fn known_openai_bundles_are_bound_to_real_executables_and_readonly_never_opens() {
        let root = std::env::temp_dir().join(format!("cw-app-targets-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let helper = root.join("watch-process-control");
        fs::write(&helper, b"fixture").unwrap();
        app(&root, "ChatGPT.app", "com.openai.codex", "ChatGPT");
        app(&root, "Codex.app", "com.openai.codex", "Codex");
        let mut desktop = NativeDesktop::new(Reader, helper, Authority::ReadOnly).unwrap();
        desktop.set_applications_dir(root.clone());
        assert_eq!(desktop.select_target(LaunchTarget::CodexDesktop).unwrap_err().code,"ambiguous_source");
        desktop.select_target_source(LaunchTarget::CodexDesktop,&root.join("Codex.app")).unwrap();
        assert_eq!(desktop.selected.as_ref().unwrap().kind, Kind::CodexMain);
        fs::remove_dir_all(root.join("Codex.app")).unwrap();
        assert_eq!(desktop.select_target(LaunchTarget::CodexDesktop).unwrap_err().code,"selected_source_unavailable");
        desktop.select_target_source(LaunchTarget::CodexDesktop,&root.join("ChatGPT.app")).unwrap();
        assert_eq!(desktop.selected.as_ref().unwrap().kind, Kind::OpenaiMain);
        desktop.select_target(LaunchTarget::ChatgptDesktop).unwrap();
        assert_eq!(desktop.selected.as_ref().unwrap().kind, Kind::OpenaiMain);
        assert_eq!(desktop.open_via_sandbox_launcher(
            Path::new("/unused/launcher"), Path::new("/unused/socket"), "127.0.0.1:1", "fixture",
            agent_watch_core::channel::PolicyVersion { policy_digest: "p".into(), guard_policy_digest: "g".into() }, None, None,
        ).unwrap_err().code, "write_not_authorized");
        // The target belongs to a supervised family, so the exit entry accepts
        // it in principle; only the read-only authority refuses the action.
        assert_eq!(desktop.quit(&crate::storage::Paths::new(&root).unwrap()).unwrap_err().code, "write_not_authorized");
        app(&root, "ChatGPT.app", "com.other.spoof", "ChatGPT");
        assert_eq!(
            desktop
                .select_target(LaunchTarget::ChatgptDesktop)
                .unwrap_err()
                .code,
            "selected_source_unavailable"
        );
        app(&root, "ChatGPT.app", "com.openai.chat", "../escape");
        assert_eq!(
            desktop
                .select_target(LaunchTarget::ChatgptDesktop)
                .unwrap_err()
                .code,
            "selected_source_unavailable"
        );
        use std::os::unix::fs::symlink;
        fs::remove_dir_all(root.join("ChatGPT.app")).unwrap();
        let outside = root.join("outside");
        app(&outside, "ChatGPT.app", "com.openai.chat", "ChatGPT");
        symlink(outside.join("ChatGPT.app"), root.join("ChatGPT.app")).unwrap();
        // A symlink to a custom installation is a candidate; its supported
        // actual ID and executable containment, rather than a prefix, decide.
        assert_eq!(desktop.select_target(LaunchTarget::ChatgptDesktop).unwrap_err().code,"selected_source_unavailable");
        desktop.select_target_source(LaunchTarget::ChatgptDesktop,&root.join("ChatGPT.app")).unwrap();
        assert_eq!(desktop.selected.as_ref().unwrap().bundle,fs::canonicalize(outside.join("ChatGPT.app")).unwrap());
        fs::remove_file(root.join("ChatGPT.app")).unwrap();
        let cask = root.join("Caskroom");
        let version = cask.join("chatgpt/1");
        app(&version, "ChatGPT.app", "com.openai.chat", "ChatGPT");
        symlink(version.join("ChatGPT.app"), root.join("ChatGPT.app")).unwrap();
        desktop.select_target(LaunchTarget::ChatgptDesktop).unwrap();
        assert_eq!(desktop.selected.as_ref().unwrap().kind, Kind::ChatgptMain);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn packaged_codex_cli_requires_a_verified_app_catalog_binding() {
        let root = std::env::temp_dir().join(format!("bundled-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let helper = root.join("watch-process-control");
        fs::write(&helper, b"fixture").unwrap();
        app(&root, "ChatGPT.app", "com.openai.codex", "ChatGPT");
        let mut desktop = NativeDesktop::new(Reader, helper, Authority::ReadOnly).unwrap();
        desktop.set_applications_dir(root.clone());
        for relative in [
            "Contents/Resources/codex-cli/bin/codex",
            "Contents/Resources/CodexCLI.app/Contents/MacOS/codex",
            "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
        ] {
            let program = root.join("ChatGPT.app").join(relative);
            fs::create_dir_all(program.parent().unwrap()).unwrap();
            fs::write(&program, b"fixture CLI").unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
            let env = std::collections::BTreeMap::from([(
                "CODEX_CLI_BIN".into(),
                program.to_str().unwrap().into(),
            )]);
            desktop
                .select_cli_environment(LaunchTarget::CodexCli, &root, &env)
                .unwrap();
            assert_eq!(
                desktop.cli.as_ref().unwrap().path,
                fs::canonicalize(&program).unwrap()
            );
            let state = NativeCliState::new(Some(crate::network_client::DEFAULT_PROXY.into()));
            assert_eq!(
                desktop.spawn_cli_via_sandbox_launcher(&[], &state,
                Path::new("/unused/launcher"), Path::new("/unused/socket"), "127.0.0.1:1", "fixture",
                agent_watch_core::channel::PolicyVersion { policy_digest: "p".into(), guard_policy_digest: "g".into() }, None,
            ).err().unwrap().code,
                "write_not_authorized"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod cli_process_contracts {
    use super::*;
    use crate::commands::{Output, ReadCommand};
    use std::{
        collections::BTreeMap,
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
        sync::mpsc,
    };
    struct Reader;
    impl ReadRunner for Reader {
        fn run(&self, _: ReadCommand, _: &[u8], _: Duration, _: usize) -> Result<Output> {
            panic!("fixture CLI does not need app metadata or network")
        }
    }
    fn desktop(root: &Path) -> (NativeDesktop<Reader>, PathBuf) {
        let helper = root.join("watch-process-control");
        fs::write(&helper, b"fixture").unwrap();
        let mut desktop = NativeDesktop::new(Reader, helper, Authority::ExplicitPermit).unwrap();
        desktop.applications = root.join("no-apps");
        let program = root.join(".local/share/claude/versions/fixture-cli");
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        (desktop, program)
    }
    #[test]
    fn cli_fixture_helper() {
        let Ok(root) = std::env::var("CW_NATIVE_CLI_FIXTURE_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let (mut desktop, program) = desktop(&root);
        let mode = std::env::var("CW_NATIVE_CLI_FIXTURE_MODE").unwrap();
        // The launcher intentionally rejects scripts. Keep these stdio/signal
        // contracts using an owned native image, without relaxing discovery.
        let source=root.join("native-cli.c");
        fs::write(&source,r#"#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static const char *env(const char *key) { const char *v=getenv(key);return v?v:"unset"; }
int main(int argc,char **argv) {
 if (FIXTURE_IO) {
  for(int i=1;i<argc;i++) printf("ARG:%s\n",argv[i]);
  char line[1024];if(!fgets(line,sizeof(line),stdin))return 99;printf("INPUT:%s",line);
  printf("PROXY:%s|%s|%s|%s\n",env("HTTP_PROXY"),env("HTTPS_PROXY"),env("ALL_PROXY"),env("NO_PROXY"));return 7;
 }
 printf("READY:%d\n",getpid());fflush(stdout);for(;;)pause();
}
"#).unwrap();
        let compiled=Command::new("xcrun").args(["clang","-Wall","-Werror"]).arg(if mode=="io"{"-DFIXTURE_IO=1"}else{"-DFIXTURE_IO=0"})
            .arg(&source).arg("-o").arg(&program).output().unwrap();
        assert!(compiled.status.success(),"{}",String::from_utf8_lossy(&compiled.stderr));
        let env = BTreeMap::from([("CLAUDE_CODE_BIN".into(), program.to_str().unwrap().into())]);
        desktop
            .select_cli_environment(LaunchTarget::ClaudeCli, &root, &env)
            .unwrap();
        let mut state = NativeCliState::new(Some(crate::network_client::DEFAULT_PROXY.into()));
        state.prepare().unwrap();
        let args: Vec<String> = if mode == "io" {
            vec!["--home".into(), "$(not-a-shell)\nsecond line".into()]
        } else {
            Vec::new()
        };
        let before = std::env::vars_os()
            .filter(|(k, _)| {
                ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
                    .iter()
                    .any(|v| k == *v)
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        // Exercise the shared terminal process wrapper with our owned native
        // fixture; network adaptation belongs to watch-sandbox-launcher tests.
        let mut child = start_cli_process(Exec::cmd(&program).args(&args), &state, None).unwrap();
        let code = child.wait().unwrap();
        let after = std::env::vars_os()
            .filter(|(k, _)| {
                ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
                    .iter()
                    .any(|v| k == *v)
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(before, after);
        let expected = match mode.as_str() {
            "io" => 7,
            "int" => 130,
            _ => 143,
        };
        assert_eq!(code, expected);
        eprintln!("WRAPPED={code}");
    }
    #[test]
    fn native_cli_keeps_stdio_arguments_exit_and_parent_environment() {
        let root = std::env::temp_dir().join(format!("cli-io-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let parent_proxy = std::env::var_os("HTTP_PROXY");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "desktop_native::cli_process_contracts::cli_fixture_helper",
                "--nocapture",
            ])
            .env("CW_NATIVE_CLI_FIXTURE_ROOT", &root)
            .env("CW_NATIVE_CLI_FIXTURE_MODE", "io")
            .env("ALL_PROXY", "http://bad.invalid:1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"fixture input\n")
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let stdout = String::from_utf8(result.stdout).unwrap();
        assert!(stdout.contains("ARG:--home\n"));
        assert!(stdout.contains("ARG:$(not-a-shell)\nsecond line\n"));
        assert!(stdout.contains("INPUT:fixture input"));
        assert!(stdout.contains("|http://bad.invalid:1|"), "terminal wrapper preserves inherited environment: {stdout}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("WRAPPED=7"));
        assert_eq!(std::env::var_os("HTTP_PROXY"), parent_proxy);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_cli_interrupts_forward_to_the_owned_fixture_child() {
        for (mode, signal, expected) in [("int", 2, 130), ("term", 15, 143)] {
            let root = std::env::temp_dir().join(format!("cli-signal-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            let mut helper = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "desktop_native::cli_process_contracts::cli_fixture_helper",
                    "--nocapture",
                ])
                .env("CW_NATIVE_CLI_FIXTURE_ROOT", &root)
                .env("CW_NATIVE_CLI_FIXTURE_MODE", mode)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let stdout = helper.stdout.take().unwrap();
            let (tx, rx) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                let mut captured = String::new();
                for line in BufReader::new(stdout).lines() {
                    let line = line.unwrap();
                    captured.push_str(&line);
                    captured.push('\n');
                    if line.contains("READY:") {
                        let _ = tx.send(());
                    }
                }
                captured
            });
            if rx.recv_timeout(Duration::from_secs(8)).is_err() {
                let _ = helper.kill();
                let _ = helper.wait();
                let _ = reader.join();
                panic!("fixture child did not become ready");
            }
            assert!(Command::new("/bin/kill")
                .args([format!("-{signal}"), helper.id().to_string()])
                .status()
                .unwrap()
                .success());
            let until = Instant::now() + Duration::from_secs(5);
            let status = loop {
                if let Some(status) = helper.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= until {
                    let _ = helper.kill();
                    let _ = helper.wait();
                    panic!("fixture signal forwarding timed out");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let mut stderr = String::new();
            use std::io::Read;
            helper
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            assert!(status.success(), "{stderr}");
            assert!(stderr.contains(&format!("WRAPPED={expected}")), "{stderr}");
            reader.join().unwrap();
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn changed_or_untrusted_cli_files_are_refused_without_execution() {
        let root = std::env::temp_dir().join(format!("cli-identity-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let (mut desktop, program) = desktop(&root);
        fs::write(&program, b"private native discovery image; never executed").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let mut env =
            BTreeMap::from([("CLAUDE_CODE_BIN".into(), program.to_str().unwrap().into())]);
        desktop
            .select_cli_environment(LaunchTarget::ClaudeCli, &root, &env)
            .unwrap();
        let mut state = NativeCliState::new(Some(crate::network_client::DEFAULT_PROXY.into()));
        state.prepare().unwrap();
        fs::write(&program, b"changed executable").unwrap();
        assert_eq!(
            desktop.spawn_cli_via_sandbox_launcher(&[], &state,
                Path::new("/unused/launcher"), Path::new("/unused/socket"), "127.0.0.1:1", "fixture",
                agent_watch_core::channel::PolicyVersion { policy_digest: "p".into(), guard_policy_digest: "g".into() }, None,
            ).err().unwrap().code,
            "cli_install_changed"
        );
        let other = root.join("untrusted");
        fs::write(&other, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        env.insert("CLAUDE_CODE_BIN".into(), other.to_str().unwrap().into());
        assert_eq!(
            desktop
                .select_cli_environment(LaunchTarget::ClaudeCli, &root, &env)
                .unwrap_err()
                .code,
            "cli_source_unverified"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod controlled_entry_backend_tests {
    use super::*;
    use crate::{commands::{Output, ReadCommand}, network_client::{Request, Response, TransportError}, storage::Paths};
    use agent_watch_core::config::Config;

    struct NoHostAccess;
    impl ReadRunner for NoHostAccess {
        fn run(&self, _: ReadCommand, _: &[u8], _: Duration, _: usize) -> Result<Output> { panic!("rejected entry must not inspect or start host applications") }
    }
    impl Transport for NoHostAccess {
        fn get(&self, _: &Request) -> std::result::Result<Response, TransportError> { panic!("rejected entry must not access VPN or network") }
    }
    impl AuditSystem for NoHostAccess {
        fn now(&self) -> f64 { 1.0 }
        fn network(&self) -> Result<Value> { panic!("unexpected audit") }
        fn local(&self, _: &Config) -> Result<Value> { panic!("unexpected audit") }
        fn online(&mut self, _: &Config, _: &Value) -> Result<Value> { panic!("unexpected audit") }
    }
    impl ServiceSystem for NoHostAccess {
        fn now(&self) -> f64 { 1.0 }
        fn backend_healthy(&self) -> bool { panic!("unexpected service access") }
        fn guard_status(&self, _: &Config) -> Result<bool> { panic!("unexpected service access") }
        fn service_job(&self, _: &str) -> Result<Value> { panic!("unexpected service access") }
        fn watchdog_state(&self) -> Result<Value> { panic!("unexpected service access") }
        fn admin_helper_status(&self) -> Result<Value> { panic!("unexpected service access") }
        fn runtime_present(&self) -> bool { panic!("unexpected service access") }
        fn apply_service(&mut self, _: &Value) -> Result<()> { panic!("must never install services") }
    }

    #[test]
    fn diagnostic_projection_preserves_actual_backend_epoch_and_executor_evidence() {
        use agent_watch_core::{channel::{ControlledPathEvidence, NetworkBackendKind, PolicyVersion}, vpn::VpnEpoch};
        let policy = PolicyVersion { policy_digest: "p".into(), guard_policy_digest: "g".into() };
        let epoch = VpnEpoch::new("observer", 3);
        let evidence = ControlledPathEvidence {
            family: "claude".into(), upstream_endpoint: "http://127.0.0.1:7890".into(),
            policy_version: policy.clone(), context_id: "ctx".into(), via_controlled_path: true,
            observed_at: 100.0, backend: NetworkBackendKind::Seatbelt, vpn_epoch: Some(epoch.clone()),
            executor_boot_id: Some("executor-current".into()),
        };
        let data = serde_json::json!({"ip":"192.0.2.1", "country":"JP", "backend":"network_extension", "executor_boot_id":"stale"});
        let projected = with_controlled_path_evidence(data, evidence.clone());
        assert_eq!(projected["ip"], "192.0.2.1");
        let parsed = ControlledPathEvidence::parse(&projected).unwrap();
        assert_eq!(parsed, evidence);
        assert!(parsed.matches_path_with_vpn("claude", "http://127.0.0.1:7890", &policy, Some("ctx"), Some(&epoch), 101.0, 10.0).is_ok());
        assert_eq!(parsed.matches_path_with_vpn("claude", "http://127.0.0.1:7890", &policy, Some("ctx"), Some(&VpnEpoch::new("observer", 4)), 101.0, 10.0), Err("evidence_vpn_epoch_mismatch"));
        let mut legacy = evidence;
        legacy.backend = NetworkBackendKind::NetworkExtension;
        let projected = with_controlled_path_evidence(serde_json::json!({}), legacy);
        assert_eq!(ControlledPathEvidence::parse(&projected).unwrap().matches_path("claude", "http://127.0.0.1:7890", &policy, Some("ctx"), 101.0, 10.0), Err("legacy_network_backend_removed"));
    }

    #[test]
    fn desktop_and_cli_reject_legacy_or_unready_context_without_native_launch_fallback() {
        let root = PathBuf::from("/private/tmp").join(format!("cw-entry-no-ne-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(&root).unwrap());
        let helper = root.join("watch-process-control");
        fs::write(&helper, b"fixture never executed").unwrap();
        // Deliberately nonexecutable: reaching the launcher would be a test failure.
        fs::write(root.join("watch-sandbox-launcher"), b"fixture never executed").unwrap();
        let mut desktop = NativeDesktop::new(NoHostAccess, helper, Authority::ExplicitPermit).unwrap();
        let mut system = NoHostAccess;
        let mut runtime = DesktopRuntime {
            desktop: &mut desktop,
            system: &mut system,
            network: NetworkClient::new(Arc::new(NoHostAccess), None).unwrap(),
            storage: storage.clone(), started: Instant::now(), cli: Some(NativeCliState::new(None)),
        };
        for (config, expected) in [
            (serde_json::json!({"schema":1}), "legacy_config_migration_required"),
            (serde_json::json!({"schema":2,"network_backend":"network_extension"}), "legacy_config_migration_required"),
            (Config::default_for_new_install().value().unwrap(), "seatbelt_daemon_unavailable"),
        ] {
            storage.atomic_json(&storage.paths.config(), &config).unwrap();
            assert_eq!(runtime.open_desktop().unwrap_err().code, expected);
            assert_eq!(runtime.spawn_cli(&["literal-argument".into()]).err().unwrap().code, expected);
        }
        fs::remove_dir_all(root).unwrap();
    }
}

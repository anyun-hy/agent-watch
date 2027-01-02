//! Production network channel enforcer, connection manager, upstream relay,
//! and active lease-expiry watchdog.
//!
//! Traces each supervised connection from permit verification -> upstream
//! forwarding -> revocation request (`Disconnecting` / `正在断开`) -> confirmed
//! socket termination (`Blocked` / `已阻断`), while keeping interception active
//! so traffic never falls back to direct routing.
use crate::gateway_budget::{GatewayBudget, Slot, MAX_HTTP_BODY_BYTES, MAX_CHUNK_METADATA_BYTES};
use agent_watch_core::{
    channel::{
        BoundProcessToken, ChannelEnforcementCommand, ChannelEnforcementReceipt,
        ChannelEnforcementState, ChannelPermitState, ControlledPathEvidence,
        FlowTransportProtocol, NetworkBackendKind, PolicyVersion, ProtocolDisposition,
    },
    controlled_launch::AcceptedConnectionContext,
    error::{CoreError, Result},
    processes::ProcessRole,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const MAX_TRACE_EVENTS: usize = 256;

#[derive(Debug)]
pub enum TunnelStream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl TunnelStream {
    pub fn try_clone(&self) -> std::io::Result<Self> {
        match self {
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
            Self::Unix(s) => s.try_clone().map(Self::Unix),
        }
    }

    pub fn shutdown(&self, how: Shutdown) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(how),
            Self::Unix(s) => s.shutdown(how),
        }
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(dur),
            Self::Unix(s) => s.set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_write_timeout(dur),
            Self::Unix(s) => s.set_write_timeout(dur),
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Tcp(s) => s.local_addr(),
            Self::Unix(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix stream has no TCP socket address",
            )),
        }
    }

    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr(),
            Self::Unix(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix stream has no TCP socket address",
            )),
        }
    }
}

impl Read for TunnelStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for TunnelStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Unix(s) => s.flush(),
        }
    }
}

pub const DEFAULT_DISCONNECT_TIMEOUT_SECONDS: f64 = 3.0;
const MAX_HTTP_HEADER_BYTES: usize = 16384;
const REQUEST_IDLE: Duration = Duration::from_secs(2);
const HEADER_DEADLINE: Duration = Duration::from_secs(5);
const BODY_DEADLINE: Duration = Duration::from_secs(15);
const RELAY_WRITE_IDLE: Duration = Duration::from_secs(30);

struct RequestReader<'a> {
    stream: &'a mut TunnelStream,
    deadline: Instant,
}
impl Read for RequestReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let timeout = || std::io::Error::new(std::io::ErrorKind::TimedOut, "gateway request deadline");
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Err(timeout()); }
        self.stream.set_read_timeout(Some(remaining.min(REQUEST_IDLE)))?;
        let n = self.stream.read(buffer)?;
        if Instant::now() >= self.deadline { return Err(timeout()); }
        Ok(n)
    }
}

pub trait ChannelEnforcer: Send + Sync {
    fn boot_id(&self) -> Result<String>;

    fn is_ready(&self) -> Result<bool>;

    fn apply_command(
        &self,
        command: &ChannelEnforcementCommand,
        now: f64,
    ) -> Result<ChannelEnforcementReceipt>;

    fn receipt_for(&self, family: &str, now: f64) -> Result<Option<ChannelEnforcementReceipt>>;

    fn enforce_active_deadlines(
        &self,
        now: f64,
        woke_from_sleep: bool,
    ) -> Result<Vec<ChannelEnforcementReceipt>>;

    fn local_proxy_port(&self) -> Option<u16> {
        None
    }

    /// Confirms that a document-level `PolicyVersion` bump had zero effect on `family`'s
    /// effective policy, refreshing the family's envelope metadata in-place without
    /// bumping `permit_generation`/`command_seq` or interrupting active PF flows (§2.3, §4.6).
    fn confirm_unaffected_policy_version(
        &self,
        _family: &str,
        _policy_version: &PolicyVersion,
    ) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionTracePhase {
    PermitVerified,
    ForwardingEstablished,
    BytesForwarded,
    BlockedOnArrival,
    RevocationRequested,
    TerminationConfirmed,
    TerminationFailed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionTraceEvent {
    pub seq: u64,
    pub flow_id: String,
    pub family: String,
    pub session_id: Option<String>,
    pub policy_version: PolicyVersion,
    pub permit_generation: u64,
    pub command_seq: u64,
    pub pid: u32,
    pub role: ProcessRole,
    pub phase: ConnectionTracePhase,
    pub enforcement_state: ChannelEnforcementState,
    pub detail: String,
    pub observed_at: f64,
}

#[allow(dead_code)]
struct ActiveSocketFlow {
    flow_id: String,
    family: String,
    session_id: Option<String>,
    permit_generation: u64,
    command_seq: u64,
    process: BoundProcessToken,
    client_stream: Option<TunnelStream>,
    upstream_stream: Option<TunnelStream>,
    target_destination: String,
    aborted: Arc<AtomicBool>,
    close_requested_at: Option<f64>,
    close_reason: Option<String>,
}

/// The upstream socket and its lifetime are shared by the two relay directions.
/// The last user confirms closure only after both directions have stopped. HTTP
/// requests can also use it directly without creating a local relay socket pair.
struct SupervisedUpstream {
    // Drop this handle before the final flow owner publishes its close receipt.
    stream: TunnelStream,
    flow: Arc<FlowCompletion>,
}

fn flow_role_label(role: ProcessRole) -> &'static str {
    match role {
        ProcessRole::DesktopMain => "desktop_main",
        ProcessRole::DesktopHelper => "desktop_helper",
        ProcessRole::Cli => "cli",
        ProcessRole::Child => "child",
        ProcessRole::Launcher => "launcher",
    }
}

struct FlowCompletion {
    inner: Arc<Mutex<EnforcerInner>>,
    publication: Arc<Mutex<ReceiptPublication>>,
    family: String,
    flow_id: String,
    process: BoundProcessToken,
    aborted: Arc<AtomicBool>,
    defer_confirm: bool,
    _slot: Arc<Slot>,
    protocol: &'static str,
    target: String,
    started_at: f64,
    started_instant: Instant,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl SupervisedUpstream {
    fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self { stream: self.stream.try_clone()?, flow: self.flow.clone() })
    }

    fn shutdown(&self, how: Shutdown) -> std::io::Result<()> {
        self.stream.shutdown(how)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_write_timeout(timeout)
    }

    fn check_active(&self) -> std::io::Result<()> {
        if self.flow.aborted.load(Ordering::Acquire) {
            Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "channel revoked"))
        } else {
            Ok(())
        }
    }
}

impl Read for SupervisedUpstream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.check_active()?;
        let count = self.stream.read(buffer)?;
        if count != 0 {
            self.flow.bytes_down.fetch_add(count as u64, Ordering::Relaxed);
        }
        self.check_active()?;
        Ok(count)
    }
}

impl Write for SupervisedUpstream {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.check_active()?;
        let count = self.stream.write(buffer)?;
        if count != 0 {
            self.flow.bytes_up.fetch_add(count as u64, Ordering::Relaxed);
            if let Ok(mut guard) = self.flow.inner.lock() {
                if let Some(state) = guard.families.get(&self.flow.family) {
                    if let Some(cmd) = state.command.clone() {
                        let now = state.last_updated_at;
                        LocalTunnelEnforcer::push_trace_locked(
                            &mut guard, self.flow.flow_id.clone(), self.flow.family.clone(),
                            cmd.session_id, cmd.policy_version, cmd.permit_generation,
                            cmd.command_seq, self.flow.process.pid, self.flow.process.role,
                            ConnectionTracePhase::BytesForwarded,
                            ChannelEnforcementState::Forwarding, format!("已转发 {count} 字节"), now,
                        );
                    }
                }
            }
        }
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.check_active()?;
        self.stream.flush()
    }
}

impl Drop for FlowCompletion {
    fn drop(&mut self) {
        let (receipt, flow_log, ended_at) = if let Ok(mut guard) = self.inner.lock() {
            // The tracked clone must also be shut down before reporting closure.
            // A normal HTTP response keeps its ingress alive for the next request;
            // revocation closes that ingress immediately in begin_revoke_locked.
            if let Some(flow) = guard.families.get(&self.family)
                .and_then(|state| state.active_flows.get(&self.flow_id))
            {
                if let Some(upstream) = &flow.upstream_stream {
                    let _ = upstream.shutdown(Shutdown::Both);
                }
            }
            let flow_log = guard.flow_log.clone();
            let ended_at = guard
                .clock
                .as_ref()
                .map(|clock| clock())
                .unwrap_or(self.started_at + self.started_instant.elapsed().as_secs_f64());
            let receipt = if self.defer_confirm {
                None
            } else {
                LocalTunnelEnforcer::confirm_closed_flow_locked(&mut guard, &self.family, &self.flow_id)
            };
            (receipt, flow_log, ended_at)
        } else {
            (None, None, self.started_at + self.started_instant.elapsed().as_secs_f64())
        };
        if let Some(logger) = flow_log {
            let duration_ms = self
                .started_instant
                .elapsed()
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            logger.record(crate::gateway_flow_log::GatewayFlowRecord {
                schema: 1,
                time: ended_at,
                flow_id: self.flow_id.clone(),
                family: self.family.clone(),
                pid: self.process.pid,
                role: flow_role_label(self.process.role).into(),
                protocol: self.protocol.into(),
                target: self.target.clone(),
                action: "allowed".into(),
                reason_code: None,
                bytes_up: self.bytes_up.load(Ordering::Relaxed),
                bytes_down: self.bytes_down.load(Ordering::Relaxed),
                duration_ms,
            });
        }
        if let Some(receipt) = receipt {
            let _ = LocalTunnelEnforcer::publish_current_receipt_shared(
                &self.inner, &self.publication, &receipt,
            );
        }
    }
}

struct BlockedWindowAccumulator {
    started_at: f64,
    last_diag_logged_at: f64,
    reason_code: String,
    total_blocked: u32,
    diag_logged_count: u32,
    targets: BTreeMap<String, u32>,
}

impl BlockedWindowAccumulator {
    fn new(reason_code: &str, now: f64) -> Self {
        Self {
            started_at: now,
            last_diag_logged_at: now,
            reason_code: reason_code.to_string(),
            total_blocked: 0,
            diag_logged_count: 0,
            targets: BTreeMap::new(),
        }
    }

    fn record_target(&mut self, target_destination: &str) {
        self.total_blocked = self.total_blocked.saturating_add(1);
        let key = crate::events::normalize_blocked_target_host_port(target_destination);
        if let Some(count) = self.targets.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if self.targets.len() < 15 {
            self.targets.insert(key, 1);
        } else {
            let overflow = self.targets.entry("other_target".into()).or_insert(0);
            *overflow = overflow.saturating_add(1);
        }
    }

    fn should_emit_diagnostic(&mut self, now: f64) -> bool {
        if self.diag_logged_count < 3 || now - self.last_diag_logged_at >= 60.0 {
            self.diag_logged_count = self.diag_logged_count.saturating_add(1);
            self.last_diag_logged_at = now;
            true
        } else {
            false
        }
    }

    fn into_summary(self, now: f64) -> crate::events::GatewayBlockSummary {
        crate::events::GatewayBlockSummary {
            window_seconds: (now - self.started_at).max(0.0),
            total_blocked: self.total_blocked.max(1),
            reason_code: self.reason_code,
            targets: self.targets,
        }
    }
}

struct FamilyEnforcerState {
    command: Option<ChannelEnforcementCommand>,
    local_revoke_reason: Option<String>,
    requires_supervisor_revocation: bool,
    last_permit_generation: u64,
    last_command_seq: u64,
    enforcement_state: ChannelEnforcementState,
    active_flows: BTreeMap<String, ActiveSocketFlow>,
    terminated_flows_count: u32,
    blocked_new_connections: u32,
    last_error_code: Option<String>,
    last_updated_at: f64,
    block_window: Option<BlockedWindowAccumulator>,
    last_suppressed_diag_flow_id: Option<String>,
    frozen_processes: BTreeMap<u32, agent_watch_system::ProcessKernelIdentity>,
    pf_suspended: bool,
    ai_cutoff_ips: Vec<String>,
    last_severed_revocation_key: Option<(Option<String>, u64, String)>,
}
impl FamilyEnforcerState {
    fn lease_to_check(&self) -> Option<&ChannelEnforcementCommand> {
        if self.local_revoke_reason.is_none() || self.enforcement_state == ChannelEnforcementState::Forwarding
            || self.active_flows.values().any(|flow| flow.close_requested_at.is_none())
        {
            self.command.as_ref()
        } else {
            None
        }
    }

    fn disconnect_deadline(&self, timeout: f64) -> Option<f64> {
        if self.enforcement_state != ChannelEnforcementState::Disconnecting { return None; }
        self.active_flows.values().filter_map(|flow| flow.close_requested_at)
            .min_by(f64::total_cmp).map(|at| at + timeout)
    }

    fn new(now: f64) -> Self {
        Self {
            command: None,
            local_revoke_reason: None,
            requires_supervisor_revocation: false,
            last_permit_generation: 0,
            last_command_seq: 0,
            enforcement_state: ChannelEnforcementState::PendingVerification,
            active_flows: BTreeMap::new(),
            terminated_flows_count: 0,
            blocked_new_connections: 0,
            last_error_code: None,
            last_updated_at: now,
            block_window: None,
            last_suppressed_diag_flow_id: None,
            frozen_processes: BTreeMap::new(),
            pf_suspended: false,
            ai_cutoff_ips: Vec::new(),
            last_severed_revocation_key: None,
        }
    }

    fn thaw_all_frozen(&mut self) {
        for (_, kern_id) in std::mem::take(&mut self.frozen_processes) {
            let _ = agent_watch_system::resume_bound_process(&kern_id);
        }
        self.pf_suspended = false;
        self.ai_cutoff_ips.clear();
    }
}

#[derive(Debug, Clone)]
pub struct PreDialCheckInput {
    pub family: String,
    pub session_id: Option<String>,
    pub upstream_endpoint: String,
    pub vpn_epoch: Option<agent_watch_core::vpn::VpnEpoch>,
    pub target_destination: String,
    pub checked_at: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreDialDecision {
    Allow,
    Hold { reason_code: String },
    Revoke { reason_code: String },
}

#[derive(Debug, Clone)]
struct TransitionHold {
    reason: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BypassBlockedNotice {
    pub family: String,
    pub pid: u32,
    pub role: ProcessRole,
    pub tool: String,
    pub observed_at: f64,
}

type UpstreamConnector = Arc<dyn Fn(&str) -> std::io::Result<TunnelStream> + Send + Sync>;
type OnDialHook = Arc<dyn Fn(&str) + Send + Sync>;
type PreDialVerifier = Arc<dyn Fn(&PreDialCheckInput) -> PreDialDecision + Send + Sync>;
type BypassBlockedSink = Arc<dyn Fn(BypassBlockedNotice) + Send + Sync>;
type ClockFn = Arc<dyn Fn() -> f64 + Send + Sync>;
type ReceiptEventSink = Arc<dyn Fn(ChannelEnforcementReceipt) + Send + Sync>;
#[derive(Default)]
struct ReceiptPublication {
    pending: VecDeque<(ChannelEnforcementReceipt, ReceiptEventSink)>,
    dispatching: bool,
}
type SocketAttributor =
    Arc<dyn Fn(SocketAddr) -> Option<(String, BoundProcessToken)> + Send + Sync>;
type ContextSocketAttributor = Arc<
    dyn Fn(&AcceptedConnectionContext) -> Option<(String, BoundProcessToken)> + Send + Sync,
>;
type DynamicSubtreeVerifier =
    Arc<dyn Fn(&str, &[BoundProcessToken], &BoundProcessToken) -> bool + Send + Sync>;

struct EnforcerInner {
    lease_watchdog: Option<thread::Thread>,
    boot_id: String,
    backend: NetworkBackendKind,
    sandbox_ready: bool,
    pf_kernel_ready: bool,
    pf_broker_managed: bool,
    pf_cutoff_mode: agent_watch_core::pf_policy::PfCutoffMode,
    pf_ai_cutoff_ips: Vec<String>,
    pf_vpn_utun: Option<String>,
    local_proxy_ready: bool,
    interception_active: bool,
    direct_fallback_blocked: bool,
    upstream_healthy: bool,
    require_upstream_connect_handshake: bool,
    defer_auto_flow_confirm: bool,
    disconnect_timeout_seconds: f64,
    activation_error_code: Option<String>,
    upstream_connector: Option<UpstreamConnector>,
    on_dial_hook: Option<OnDialHook>,
    pre_dial_verifier: Option<PreDialVerifier>,
    bypass_blocked_sink: Option<BypassBlockedSink>,
    flow_log: Option<crate::gateway_flow_log::GatewayFlowLogger>,
    transition_hold: Option<TransitionHold>,
    clock: Option<ClockFn>,
    receipt_sink: Option<ReceiptEventSink>,
    diagnostics: Option<crate::channel_diagnostics::ChannelDiagnostics>,
    event_store: Option<crate::storage::StateStore>,
    socket_attributor: Option<SocketAttributor>,
    context_socket_attributor: Option<ContextSocketAttributor>,
    dynamic_subtree_verifier: Option<DynamicSubtreeVerifier>,
    verified_peer_sockets: BTreeMap<SocketAddr, (String, BoundProcessToken)>,
    local_control_endpoints: BTreeSet<String>,
    local_listener_addr: Option<String>,
    gateway_endpoint_protection: Option<agent_watch_system::launchd_gateway::GatewayEndpointProtection>,
    last_wall_now: Option<f64>,
    current_policy: Option<PolicyVersion>,
    families: BTreeMap<String, FamilyEnforcerState>,
    traces: Vec<ConnectionTraceEvent>,
    next_trace_seq: u64,
    next_receipt_seq: AtomicU64,
    strict_peer_verification: bool,
    pending_admission_wait: Duration,
}

/// Upper bound on gateway connections concurrently parked by the pending-admission wait,
/// so a misbehaving client cannot exhaust gateway workers while its family is unverified.
const MAX_PENDING_ADMISSION_WAITERS: u64 = 8;
static PENDING_ADMISSION_WAITERS: AtomicU64 = AtomicU64::new(0);

impl EnforcerInner {
    fn wake_lease_watchdog(&self) {
        if let Some(worker) = &self.lease_watchdog { worker.unpark(); }
    }

    fn next_deadline(&self) -> Option<f64> {
        self.families.values().flat_map(|state| [
            state.lease_to_check().map(|command| command.permit.valid_until),
            state.disconnect_deadline(self.disconnect_timeout_seconds),
        ].into_iter().flatten()).min_by(f64::total_cmp)
    }

    // Call under the authority lock. A caller timestamp is only a fallback
    // for explicit, clockless fixture timelines, never the live executor time.
    fn execution_now(&self, fallback: impl FnOnce() -> f64) -> f64 {
        self.clock.as_ref().map_or_else(fallback, |clock| clock())
    }

    fn seed_wall_clock(&mut self, now: f64) {
        // Readiness updates may initialize the baseline, but must not erase
        // the last checked sample before the watchdog can detect rollback.
        self.last_wall_now.get_or_insert(now);
    }

    fn active_transition_hold_reason(&mut self) -> Option<String> {
        let Some(ref hold) = self.transition_hold else {
            return None;
        };
        if Instant::now() >= hold.expires_at {
            self.transition_hold = None;
            return None;
        }
        Some(hold.reason.clone())
    }
}

impl Drop for EnforcerInner {
    fn drop(&mut self) {
        for st in self.families.values_mut() {
            st.thaw_all_frozen();
        }
    }
}

pub struct LocalTunnelEnforcer {
    inner: Arc<Mutex<EnforcerInner>>,
    receipt_publication: Arc<Mutex<ReceiptPublication>>,
    last_protocol_coverage: Arc<Mutex<Option<(std::path::PathBuf, serde_json::Value)>>>,
    next_flow_id: Arc<AtomicU64>,
    gateway_budget: Arc<GatewayBudget>,
}

impl LocalTunnelEnforcer {
    pub fn set_diagnostics(&self, diagnostics: crate::channel_diagnostics::ChannelDiagnostics) -> Result<()> {
        self.lock()?.diagnostics = Some(diagnostics);
        Ok(())
    }

    pub fn set_event_store(&self, store: crate::storage::StateStore) -> Result<()> {
        self.lock()?.event_store = Some(store);
        Ok(())
    }

    /// Creates an enforcer instance.
    ///
    /// Critical invariant: `local_proxy_ready`, `sandbox_ready`, `interception_active`, and
    /// `direct_fallback_blocked` start as `false` and are NEVER defaulted to
    /// `true` at construction!
    pub fn new(boot_id: impl Into<String>) -> Self {
        let mut local_control_endpoints = BTreeSet::new();
        local_control_endpoints.insert("127.0.0.1:ipc".into());
        local_control_endpoints.insert("localhost:ipc".into());
        Self {
            inner: Arc::new(Mutex::new(EnforcerInner {
                lease_watchdog: None,
                boot_id: boot_id.into(),
                backend: NetworkBackendKind::PfKernel,
                sandbox_ready: false,
                pf_kernel_ready: false,
                pf_broker_managed: false,
                pf_cutoff_mode: agent_watch_core::pf_policy::PfCutoffMode::Permitted,
                pf_ai_cutoff_ips: Vec::new(),
                pf_vpn_utun: None,
                local_proxy_ready: false,
                interception_active: false,
                direct_fallback_blocked: false,
                upstream_healthy: true,
                require_upstream_connect_handshake: false,
                defer_auto_flow_confirm: false,
                disconnect_timeout_seconds: DEFAULT_DISCONNECT_TIMEOUT_SECONDS,
                activation_error_code: None,
                upstream_connector: None,
                on_dial_hook: None,
                pre_dial_verifier: None,
                bypass_blocked_sink: None,
                flow_log: None,
                transition_hold: None,
                clock: None,
                receipt_sink: None,
                diagnostics: None,
                event_store: None,
                socket_attributor: None,
                context_socket_attributor: None,
                dynamic_subtree_verifier: None,
                verified_peer_sockets: BTreeMap::new(),
                local_control_endpoints,
                local_listener_addr: None,
                gateway_endpoint_protection: None,
                last_wall_now: None,
                current_policy: None,
                families: BTreeMap::new(),
                traces: Vec::new(),
                next_trace_seq: 1,
                next_receipt_seq: AtomicU64::new(1),
                strict_peer_verification: false,
                pending_admission_wait: Duration::ZERO,
            })),
            next_flow_id: Arc::new(AtomicU64::new(1)),
            gateway_budget: Arc::new(GatewayBudget::default()),
            receipt_publication: Arc::new(Mutex::new(ReceiptPublication::default())),
            last_protocol_coverage: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_strict_peer_verification(&self, strict: bool) {
        if let Ok(mut guard) = self.lock() {
            guard.strict_peer_verification = strict;
        }
    }

    pub fn backend_kind(&self) -> Result<NetworkBackendKind> {
        Ok(self.lock()?.backend)
    }

    pub fn sandbox_ready(&self) -> Result<bool> {
        Ok(self.lock()?.sandbox_ready)
    }

    pub fn configure_seatbelt_backend(&self, ready: bool, now: f64) -> Result<String> {
        let mut guard = self.lock()?;
        let now = guard.execution_now(|| now);
        guard.backend = NetworkBackendKind::PfKernel;
        guard.pf_kernel_ready = ready;
        guard.sandbox_ready = false;
        guard.interception_active = ready;
        guard.direct_fallback_blocked = ready;
        guard.seed_wall_clock(now);
        if ready {
            guard.activation_error_code = None;
        } else if guard.activation_error_code.is_none() {
            guard.activation_error_code = Some("pf_kernel_backend_not_ready".into());
        }
        Ok(guard.boot_id.clone())
    }

    pub fn pf_kernel_ready(&self) -> Result<bool> {
        Ok(self.lock()?.pf_kernel_ready)
    }

    pub fn set_pf_broker_managed(&self, managed: bool) {
        if let Ok(mut guard) = self.lock() {
            guard.pf_broker_managed = managed;
        }
    }

    fn pf_broker_sync_lock() -> &'static std::sync::Mutex<()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        &LOCK
    }

    fn pf_sync_dirty_flag() -> &'static std::sync::atomic::AtomicBool {
        static DIRTY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        &DIRTY
    }

    /// Deterministically disarms XNU Kernel PF anchors, unfreezes all managed account
    /// slot directories, and transitions the executor out of armed interception when
    /// user protection (`enabled` or `guard_enabled`) is toggled off.
    pub fn disarm_pf_kernel_backend(
        &self,
        store: &crate::storage::StateStore,
        now: f64,
    ) -> Result<()> {
        let _pf_serial = Self::pf_broker_sync_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            guard.backend = NetworkBackendKind::PfKernel;
            guard.pf_broker_managed = false;
            guard.pf_kernel_ready = false;
            guard.sandbox_ready = false;
            guard.interception_active = false;
            guard.direct_fallback_blocked = false;
            guard.pf_cutoff_mode = agent_watch_core::pf_policy::PfCutoffMode::Permitted;
            guard.pf_ai_cutoff_ips.clear();
            guard.pf_vpn_utun = None;
            guard.activation_error_code = Some("guard_disabled".into());
            // Clear pending lease timers so disarming protection never causes
            // late `permit_lease_expired` receipts from the background watchdog.
            for st in guard.families.values_mut() {
                st.thaw_all_frozen();
                st.last_severed_revocation_key = None;
                st.command = None;
                st.local_revoke_reason = None;
                st.requires_supervisor_revocation = false;
                st.enforcement_state = ChannelEnforcementState::PendingVerification;
                st.last_error_code = None;
                st.block_window = None;
                st.last_updated_at = now;
            }
            guard.seed_wall_clock(now);
        }
        crate::pf_enforcer::unfreeze_all_slots_temporarily_for_switch(store);
        let _ = crate::pf_enforcer::release_pf_anchors_with_retry();
        Ok(())
    }

    /// Synchronizes XNU Kernel PF dual-anchor protection (`000.watchpanel.cutoff` + `005.watchpanel.nic`)
    /// through the authenticated root `watch-gateway-broker` and updates live executor state.
    pub fn configure_pf_kernel_backend(
        &self,
        store: &crate::storage::StateStore,
        config: &agent_watch_core::config::Config,
        claim_lease: bool,
        now: f64,
    ) -> Result<bool> {
        let _pf_serial = Self::pf_broker_sync_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (desired_cutoff, desired_targets) = {
            let mut guard = self.lock()?;
            let targets = Self::collect_pf_ai_cutoff_targets_locked(&guard);
            let mode = if targets.is_empty() {
                Self::desired_pf_cutoff_locked(&mut guard)
            } else {
                agent_watch_core::pf_policy::PfCutoffMode::HardCutoff
            };
            (mode, targets)
        };
        let sync_res = crate::pf_enforcer::inspect_or_heal_pf_anchors_with_targets(
            store,
            config,
            desired_cutoff,
            desired_targets.clone(),
            claim_lease,
            false,
            now,
        );
        let (outcome, refreshed_receipts) = {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            guard.backend = NetworkBackendKind::PfKernel;
            guard.pf_broker_managed = true;
            guard.sandbox_ready = false;
            guard.seed_wall_clock(now);
            match sync_res {
                Ok(receipt) => {
                    guard.pf_kernel_ready = receipt.armed;
                    guard.pf_cutoff_mode = receipt.cutoff_mode;
                    guard.pf_ai_cutoff_ips = desired_targets;
                    guard.pf_vpn_utun = receipt.vpn_utun;
                    guard.interception_active = receipt.armed;
                    guard.direct_fallback_blocked = receipt.armed;
                    guard.upstream_healthy = receipt.tunnel_ready;
                    guard.activation_error_code = receipt.prerequisite_error.clone();
                    if Self::pf_sync_dirty_flag().swap(false, std::sync::atomic::Ordering::AcqRel) {
                        let follow_targets = Self::collect_pf_ai_cutoff_targets_locked(&guard);
                        let follow_desired = if follow_targets.is_empty() {
                            Self::desired_pf_cutoff_locked(&mut guard)
                        } else {
                            agent_watch_core::pf_policy::PfCutoffMode::HardCutoff
                        };
                        if follow_desired != receipt.cutoff_mode || follow_targets != guard.pf_ai_cutoff_ips {
                            drop(guard);
                            let _ = crate::pf_enforcer::sync_pf_anchors_via_broker_with_targets(
                                store,
                                config,
                                follow_desired,
                                follow_targets.clone(),
                                false,
                                false,
                                now,
                            );
                            guard = self.lock()?;
                            if let Ok(follow_receipt) = crate::pf_enforcer::inspect_or_heal_pf_anchors_with_targets(
                                store,
                                config,
                                follow_desired,
                                follow_targets.clone(),
                                false,
                                false,
                                now,
                            ) {
                                guard.pf_kernel_ready = follow_receipt.armed;
                                guard.pf_cutoff_mode = follow_receipt.cutoff_mode;
                                guard.pf_ai_cutoff_ips = follow_targets;
                                guard.pf_vpn_utun = follow_receipt.vpn_utun;
                                guard.upstream_healthy = follow_receipt.tunnel_ready;
                            }
                        }
                    }
                    let mut receipts = Vec::new();
                    if receipt.armed {
                        let fam_keys: Vec<String> = guard.families.keys().cloned().collect();
                        for fam in fam_keys {
                            let should_republish =
                                if let Some(st) = guard.families.get_mut(&fam) {
                                    if st.enforcement_state == ChannelEnforcementState::Failed {
                                        st.last_error_code = receipt.prerequisite_error.clone();
                                        if let Some(ref cmd) = st.command {
                                            let (eff, _) = cmd.permit.effective_state_with_clock(
                                                now,
                                                None,
                                                false,
                                                &cmd.policy_version,
                                            );
                                            st.enforcement_state = match eff {
                                                ChannelPermitState::Permitted
                                                    if receipt.tunnel_ready
                                                        && st.local_revoke_reason.is_none() =>
                                                {
                                                    ChannelEnforcementState::Forwarding
                                                }
                                                ChannelPermitState::PendingVerification
                                                    if st.active_flows.is_empty() =>
                                                {
                                                    ChannelEnforcementState::PendingVerification
                                                }
                                                _ => ChannelEnforcementState::Blocked,
                                            };
                                        } else {
                                            st.enforcement_state =
                                                ChannelEnforcementState::PendingVerification;
                                        }
                                        st.last_updated_at = now;
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };
                            if should_republish {
                                if let Ok(r) = Self::build_receipt_locked(&guard, &fam, now) {
                                    receipts.push(r);
                                }
                            }
                        }
                    }
                    (Ok(receipt.armed && receipt.tunnel_ready), receipts)
                }
                Err(err) => {
                    guard.pf_kernel_ready = false;
                    guard.interception_active = false;
                    guard.direct_fallback_blocked = false;
                    guard.activation_error_code = Some(err.code);
                    (Ok(false), Vec::new())
                }
            }
        };
        for r in &refreshed_receipts {
            let _ = self.publish_current_receipt(r);
        }
        outcome
    }

    fn collect_pf_ai_cutoff_targets_locked(guard: &EnforcerInner) -> Vec<String> {
        let mut out = BTreeSet::new();
        for st in guard.families.values() {
            for ip in &st.ai_cutoff_ips {
                out.insert(ip.clone());
            }
        }
        out.into_iter().take(128).collect()
    }

    fn is_confirmed_pf_breach_reason(reason: &str) -> bool {
        agent_watch_core::policy::is_confirmed_pf_breach_reason(reason)
    }

    fn sever_family_tunnel_connections(
        store: &crate::storage::StateStore,
        config: &agent_watch_core::config::Config,
        family: &str,
        allowed_processes: &[BoundProcessToken],
        now: f64,
    ) -> (u32, Vec<String>) {
        if config.effective_vpn_source_mode() == agent_watch_core::vpn_profile::VpnSourceMode::Managed {
            return (0, Vec::new());
        }
        let Ok(creds) =
            crate::vpn_observer::resolve_vpn_controller_credentials(store, &config.proxy_mode)
        else {
            return (0, Vec::new());
        };
        let client = crate::local_http::Client::new(creds).with_timeout(Duration::from_millis(300));
        let Ok(payload) = client.get("/connections") else {
            return (0, Vec::new());
        };
        let Some(connections) = payload.get("connections").and_then(serde_json::Value::as_array) else {
            return (0, Vec::new());
        };
        let root_pids: Vec<u32> = allowed_processes
            .iter()
            .filter(|t| t.has_valid_identity())
            .map(|t| t.pid)
            .collect();
        let mut all_family_pids = root_pids.clone();
        let uid = agent_watch_system::effective_uid();
        if !root_pids.is_empty() && uid > 0 {
            all_family_pids.extend(agent_watch_system::list_descendant_pids(&root_pids, uid));
        }
        all_family_pids.sort_unstable();
        all_family_pids.dedup();
        let owned_ports = agent_watch_system::list_process_local_ports(&all_family_pids);

        let mut severed = 0u32;
        let mut dest_ips = BTreeSet::new();
        let mut severed_targets: BTreeMap<String, u32> = BTreeMap::new();
        for conn in connections {
            let Some(conn_id) = conn.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let meta = &conn["metadata"];
            let host = meta
                .get("host")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let sniff_host = meta
                .get("sniffHost")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let src_port = meta
                .get("sourcePort")
                .and_then(|v| {
                    v.as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u16>().ok()))
                })
                .unwrap_or(0);

            let host_matched = agent_watch_core::tag_config::family_matches_ai_host(family, host)
                || agent_watch_core::tag_config::family_matches_ai_host(family, sniff_host);
            let port_matched = src_port > 0 && owned_ports.contains(&src_port);
            let should_sever =
                host_matched || (host.is_empty() && sniff_host.is_empty() && port_matched);

            if should_sever {
                if let Some(dst_s) = meta.get("destinationIP").and_then(serde_json::Value::as_str) {
                    if let Ok(ip) = dst_s.trim().parse::<std::net::Ipv4Addr>() {
                        if agent_watch_core::pf_policy::is_safe_ai_cutoff_target_ipv4(ip) {
                            dest_ips.insert(ip.to_string());
                        }
                    }
                }
                if client.delete_connection(conn_id).is_ok() {
                    severed = severed.saturating_add(1);
                    let chosen_host = if !host.is_empty() { host } else { sniff_host };
                    let sanitized = if !chosen_host.is_empty() {
                        crate::events::normalize_blocked_target_host_port(&format!("{chosen_host}:443"))
                    } else {
                        "ip_literal:443".to_string()
                    };
                    if severed_targets.len() < 16 || severed_targets.contains_key(&sanitized) {
                        *severed_targets.entry(sanitized).or_insert(0) += 1;
                    }
                }
            }
        }
        if severed > 0 {
            let _ = crate::events::EventStore::new(store.clone()).append(
                "ai-connections-severed",
                crate::events::EventFields {
                    family: Some(family.to_string()),
                    operation: Some("controller-connection-cutoff".into()),
                    status: Some("ok".into()),
                    count: Some(severed),
                    gateway_block_summary: Some(crate::events::GatewayBlockSummary {
                        window_seconds: 0.0,
                        total_blocked: severed,
                        reason_code: "controller_ai_flow_severed".into(),
                        targets: severed_targets,
                    }),
                    ..Default::default()
                },
                now,
            );
        }
        (severed, dest_ips.into_iter().take(64).collect())
    }

    fn enforce_pf_family_containment(&self, family: &str, now: f64) {
        let work = {
            let Ok(mut guard) = self.lock() else {
                return;
            };
            if guard.backend != NetworkBackendKind::PfKernel || !guard.pf_broker_managed {
                return;
            }
            let Some(store) = guard.event_store.clone() else {
                return;
            };
            let Some(st) = guard.families.get_mut(family) else {
                return;
            };
            let Some(cmd) = st.command.clone() else {
                st.thaw_all_frozen();
                st.last_severed_revocation_key = None;
                return;
            };
            let (eff_state, eff_reason) = cmd.permit.effective_state_with_clock(
                now,
                None,
                false,
                &cmd.policy_version,
            );
            let revoked = cmd.permit.state == ChannelPermitState::Revoked
                || eff_state == ChannelPermitState::Revoked
                || st.local_revoke_reason.is_some();
            if !revoked || cmd.allowed_processes.is_empty() {
                st.thaw_all_frozen();
                if !revoked {
                    st.last_severed_revocation_key = None;
                }
                return;
            }
            let reason = st
                .local_revoke_reason
                .clone()
                .unwrap_or_else(|| {
                    if !cmd.permit.reason_code.is_empty() {
                        cmd.permit.reason_code.clone()
                    } else {
                        eff_reason.to_string()
                    }
                });
            if !Self::is_confirmed_pf_breach_reason(&reason) {
                let keep_existing_containment =
                    matches!(reason.trim(), "awaiting_recovery_verification" | "session_locked")
                        && (!st.frozen_processes.is_empty() || !st.ai_cutoff_ips.is_empty());
                if !keep_existing_containment {
                    // Transient observation gap while 005.watchpanel.nic holds all physical NICs
                    // & off-path interfaces locked: do not freeze apps or sever connections.
                    st.thaw_all_frozen();
                }
                return;
            }
            let rev_key = (cmd.session_id.clone(), cmd.permit_generation, reason.clone());
            let already_severed = st.last_severed_revocation_key.as_ref() == Some(&rev_key);
            st.last_severed_revocation_key = Some(rev_key.clone());
            let already_frozen = st.frozen_processes.clone();
            Some((store, cmd.allowed_processes, already_severed, rev_key, already_frozen))
        };
        let Some((store, allowed_processes, already_severed, rev_key, already_frozen)) = work else {
            return;
        };
        let Ok(cfg) = (crate::config_store::ConfigStore {
            storage: store.clone(),
        })
        .load() else {
            return;
        };
        let (severed, cutoff_ips) = if already_severed {
            (0, Vec::new())
        } else {
            Self::sever_family_tunnel_connections(&store, &cfg, family, &allowed_processes, now)
        };

        let keep_windows = cfg.effective_pf_keep_windows_on_cutoff();
        let mut retained_frozen = BTreeMap::new();
        let mut newly_frozen = BTreeMap::new();
        let mut all_live_suspended = keep_windows;
        if keep_windows {
            let uid = agent_watch_system::effective_uid();
            let root_pids: Vec<u32> = allowed_processes
                .iter()
                .filter(|t| t.has_valid_identity())
                .map(|t| t.pid)
                .collect();
            let mut target_identities = Vec::new();
            for tok in &allowed_processes {
                if let Some(live) = agent_watch_system::inspect_process_identity(tok.pid) {
                    if tok.matches_process(
                        live.pid,
                        live.uid,
                        live.start_seconds,
                        live.start_microseconds,
                        Some(&live.audit_token),
                    ) {
                        target_identities.push(live);
                    }
                }
            }
            if !root_pids.is_empty() && uid > 0 {
                for child_pid in agent_watch_system::list_descendant_pids(&root_pids, uid) {
                    if target_identities.iter().any(|k| k.pid == child_pid) {
                        continue;
                    }
                    if let Some(child_id) = agent_watch_system::inspect_process_identity(child_pid) {
                        if child_id.uid == uid {
                            target_identities.push(child_id);
                        }
                    }
                }
            }
            for kern_id in target_identities {
                if already_frozen.get(&kern_id.pid) == Some(&kern_id) {
                    retained_frozen.insert(kern_id.pid, kern_id);
                    continue;
                }
                match agent_watch_system::suspend_bound_process(&kern_id) {
                    agent_watch_system::BoundSignalResult::Sent => {
                        newly_frozen.insert(kern_id.pid, kern_id);
                    }
                    agent_watch_system::BoundSignalResult::AlreadyExited => {}
                    _ => {
                        all_live_suspended = false;
                    }
                }
            }
        }

        if let Ok(mut guard) = self.lock() {
            let backend_active = guard.backend == NetworkBackendKind::PfKernel && guard.pf_broker_managed;
            if let Some(st) = guard.families.get_mut(family) {
                if !backend_active || st.last_severed_revocation_key.as_ref() != Some(&rev_key) {
                    for (_, kern_id) in newly_frozen {
                        let _ = agent_watch_system::resume_bound_process(&kern_id);
                    }
                    st.thaw_all_frozen();
                    return;
                }
                if severed > 0 {
                    st.terminated_flows_count = st.terminated_flows_count.saturating_add(severed);
                }
                if !cutoff_ips.is_empty() {
                    for ip in cutoff_ips {
                        if !st.ai_cutoff_ips.contains(&ip) && st.ai_cutoff_ips.len() < 64 {
                            st.ai_cutoff_ips.push(ip);
                        }
                    }
                }
                if keep_windows {
                    for (pid, kern_id) in newly_frozen {
                        retained_frozen.insert(pid, kern_id);
                    }
                    for (old_pid, old_id) in std::mem::take(&mut st.frozen_processes) {
                        if !retained_frozen.contains_key(&old_pid)
                            && !agent_watch_system::is_process_definitely_dead(old_pid)
                        {
                            retained_frozen.insert(old_pid, old_id);
                        }
                    }
                    st.frozen_processes = retained_frozen;
                    st.pf_suspended = all_live_suspended && !st.frozen_processes.is_empty();
                } else {
                    st.thaw_all_frozen();
                }
            }
        }
    }

    fn desired_pf_cutoff_locked(_guard: &mut EnforcerInner) -> agent_watch_core::pf_policy::PfCutoffMode {
        agent_watch_core::pf_policy::PfCutoffMode::Permitted
    }

    fn sync_pf_cutoff_if_needed(&self, now: f64) {
        let Ok(_pf_serial) = Self::pf_broker_sync_lock().try_lock() else {
            Self::pf_sync_dirty_flag().store(true, std::sync::atomic::Ordering::Release);
            return;
        };
        let maybe_sync = {
            let Ok(mut guard) = self.lock() else {
                return;
            };
            if guard.backend != NetworkBackendKind::PfKernel || !guard.pf_broker_managed {
                return;
            };
            let Some(store) = guard.event_store.clone() else {
                return;
            };
            let targets = Self::collect_pf_ai_cutoff_targets_locked(&guard);
            let desired = if targets.is_empty() {
                Self::desired_pf_cutoff_locked(&mut guard)
            } else {
                agent_watch_core::pf_policy::PfCutoffMode::HardCutoff
            };
            if guard.pf_kernel_ready
                && guard.pf_cutoff_mode == desired
                && guard.pf_ai_cutoff_ips == targets
            {
                None
            } else {
                Some((store, desired, targets))
            }
        };
        let Some((store, desired, targets)) = maybe_sync else {
            return;
        };
        let sync_outcome = (crate::config_store::ConfigStore {
            storage: store.clone(),
        })
        .load()
        .and_then(|cfg| {
            crate::pf_enforcer::sync_pf_anchors_via_broker_with_targets(
                &store,
                &cfg,
                desired,
                targets.clone(),
                false,
                false,
                now,
            )
        });

        if let Ok(mut guard) = self.lock() {
            if guard.backend == NetworkBackendKind::PfKernel && guard.pf_broker_managed {
                match sync_outcome {
                    Ok(receipt) => {
                        guard.pf_kernel_ready = receipt.armed;
                        guard.pf_cutoff_mode = receipt.cutoff_mode;
                        guard.pf_ai_cutoff_ips = targets;
                        guard.pf_vpn_utun = receipt.vpn_utun;
                        guard.interception_active = receipt.armed;
                        guard.direct_fallback_blocked = receipt.armed;
                        guard.upstream_healthy = receipt.tunnel_ready;
                        guard.activation_error_code = receipt.prerequisite_error;
                    }
                    Err(err) => {
                        guard.pf_kernel_ready = false;
                        guard.interception_active = false;
                        guard.direct_fallback_blocked = false;
                        guard.activation_error_code = Some(err.code);
                    }
                }
            }
        }
    }

    pub fn activate_interception(&self, now: f64) -> Result<String> {
        let mut guard = self.lock()?;
        if guard.strict_peer_verification {
            return Err(CoreError::new("fixture_activation_forbidden", "生产执行器必须使用 PF 内核特权守护核验"));
        }
        let now = guard.execution_now(|| now);
        guard.backend = NetworkBackendKind::PfKernel;
        guard.pf_kernel_ready = true;
        guard.pf_broker_managed = false;
        guard.sandbox_ready = false;
        guard.local_proxy_ready = true;
        guard.interception_active = true;
        guard.direct_fallback_blocked = true;
        guard.activation_error_code = None;
        guard.seed_wall_clock(now);
        Ok(guard.boot_id.clone())
    }

    /// Records whether the local proxy listener is ready, separate from
    /// Seatbelt controlled-instance readiness.
    pub fn set_local_proxy_ready(&self, ready: bool, now: f64) -> Result<()> {
        let mut guard = self.lock()?;
        let now = guard.execution_now(|| now);
        guard.local_proxy_ready = ready;
        guard.seed_wall_clock(now);
        if !ready {
            guard.gateway_endpoint_protection = None;
            guard.sandbox_ready = false;
            guard.interception_active = false;
            guard.direct_fallback_blocked = false;
            guard.activation_error_code = Some("local_proxy_not_ready".into());
            for state in guard.families.values_mut() {
                state.enforcement_state = ChannelEnforcementState::Failed;
                state.last_error_code = Some("local_proxy_not_ready".into());
                state.last_updated_at = now;
            }
        } else if guard.pf_kernel_ready || guard.sandbox_ready {
            guard.interception_active = true;
            guard.direct_fallback_blocked = true;
            guard.activation_error_code = None;
        }
        Ok(())
    }

    /// Explicitly records an activation or listener binding failure and emits
    /// failure receipts so the supervisor and monitor immediately surface
    /// `执行失败` instead of ignoring the error.
    pub fn record_activation_failure(
        &self,
        error_code: &str,
        now: f64,
    ) -> Result<Vec<ChannelEnforcementReceipt>> {
        let mut emitted = Vec::new();
        {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            guard.interception_active = false;
            guard.direct_fallback_blocked = false;
            guard.activation_error_code = Some(error_code.into());
            guard.seed_wall_clock(now);
            if let Some(logger) = &guard.diagnostics {
                logger.record(crate::channel_diagnostics::ChannelDiagnostic {
                    component: "channel_enforcer".into(), stage: "activation_failed".into(),
                    executor_boot_id: Some(guard.boot_id.clone()),
                    failure: Some(crate::channel_diagnostics::DiagnosticFailure::from_error(&CoreError::new(error_code, ""))),
                    ..Default::default()
                }, now);
            }
            let families: Vec<String> = guard.families.keys().cloned().collect();
            for family in families {
                if let Some(state) = guard.families.get_mut(&family) {
                    state.enforcement_state = ChannelEnforcementState::Failed;
                    state.last_error_code = Some(error_code.into());
                    state.last_updated_at = now;
                }
                if let Ok(r) = Self::build_receipt_locked(&guard, &family, now) {
                    emitted.push(r);
                }
            }
        }
        emitted.iter().map(|r| self.publish_current_receipt(r)).collect()
    }

    pub fn activation_error_code(&self) -> Result<Option<String>> {
        Ok(self.lock()?.activation_error_code.clone())
    }

    pub fn local_proxy_ready(&self) -> Result<bool> {
        Ok(self.lock()?.local_proxy_ready)
    }

    pub fn local_listener_addr(&self) -> Result<Option<String>> {
        Ok(self.lock()?.local_listener_addr.clone())
    }

    pub fn set_upstream_connector<F>(&self, connector: F) -> Result<()>
    where
        F: Fn(&str) -> std::io::Result<TunnelStream> + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.upstream_connector = Some(Arc::new(connector));
        Ok(())
    }

    pub fn set_require_upstream_connect_handshake(&self, required: bool) -> Result<()> {
        let mut guard = self.lock()?;
        guard.require_upstream_connect_handshake = required;
        Ok(())
    }

    pub fn set_on_dial_hook<F>(&self, hook: F) -> Result<()>
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.on_dial_hook = Some(Arc::new(hook));
        Ok(())
    }

    pub fn set_pre_dial_verifier<F>(&self, verifier: F) -> Result<()>
    where
        F: Fn(&PreDialCheckInput) -> PreDialDecision + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.pre_dial_verifier = Some(Arc::new(verifier));
        Ok(())
    }

    pub fn clear_pre_dial_verifier(&self) -> Result<()> {
        let mut guard = self.lock()?;
        guard.pre_dial_verifier = None;
        Ok(())
    }

    pub fn set_bypass_blocked_sink<F>(&self, sink: F) -> Result<()>
    where
        F: Fn(BypassBlockedNotice) + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.bypass_blocked_sink = Some(Arc::new(sink));
        Ok(())
    }

    pub fn set_flow_logger(&self, logger: crate::gateway_flow_log::GatewayFlowLogger) -> Result<()> {
        let mut guard = self.lock()?;
        guard.flow_log = Some(logger);
        Ok(())
    }

    pub fn parse_bypass_blocked_tool(target_destination: &str) -> Option<String> {
        let trimmed = target_destination.trim();
        let (host, port_opt) = match trimmed.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() => (h, Some(p)),
            _ => (trimmed, None),
        };
        if port_opt.is_some_and(|p| p != "443" && p != "80") {
            return None;
        }
        let lowered = host.to_ascii_lowercase();
        let rest = lowered.strip_prefix("watch-bypass-blocked.")?;
        let tool = rest.strip_suffix(".internal")?;
        if tool.is_empty()
            || tool.len() > 32
            || !tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        Some(tool.to_string())
    }

    pub fn serve_gateway_stream(
        self: &Arc<Self>,
        incoming: TunnelStream,
        peer_addr: Option<SocketAddr>,
    ) -> Result<()> {
        let Some(slot) = self.gateway_budget.connection() else {
            let _ = incoming.shutdown(Shutdown::Both);
            self.ingress_diagnostic("gateway_admission_capacity");
            return Err(CoreError::new("gateway_admission_capacity", "网关连接容量已满"));
        };
        Self::serve_gateway_connection(Arc::clone(self), incoming, peer_addr, slot);
        Ok(())
    }

    /// Engages a 0ms transient gate hold BEFORE any route/file/wake debounce and
    /// immediately cuts all live socket relays (`shutdown(Shutdown::Both)`) so zero
    /// in-flight or newly arriving bytes leak across an unverified network transition.
    pub fn set_transition_hold(&self, reason: &str, hold_for: Duration, now: f64) -> Result<usize> {
        let mut guard = self.lock()?;
        let now = guard.execution_now(|| now);
        let bounded = hold_for.clamp(Duration::from_millis(50), Duration::from_secs(15));
        let clean_reason = if reason.trim().is_empty() {
            "network_transition_hold".to_string()
        } else {
            reason.trim().to_string()
        };
        guard.transition_hold = Some(TransitionHold {
            reason: clean_reason.clone(),
            expires_at: Instant::now() + bounded,
        });
        let mut cut = 0usize;
        let family_keys: Vec<String> = guard.families.keys().cloned().collect();
        for family in family_keys {
            let mut trace_items = Vec::new();
            let cmd_snapshot = guard.families.get(&family).and_then(|s| s.command.clone());
            let enf_state = guard
                .families
                .get(&family)
                .map(|s| s.enforcement_state)
                .unwrap_or(ChannelEnforcementState::PendingVerification);
            if let Some(state) = guard.families.get_mut(&family) {
                for (id, flow) in state.active_flows.iter_mut() {
                    flow.aborted.store(true, Ordering::Release);
                    if flow.close_requested_at.is_none() {
                        flow.close_requested_at = Some(now);
                        flow.close_reason = Some(clean_reason.clone());
                    }
                    if let Some(stream) = flow.client_stream.as_ref() {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    if let Some(stream) = flow.upstream_stream.as_ref() {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    cut = cut.saturating_add(1);
                    trace_items.push((id.clone(), flow.process.pid, flow.process.role));
                }
            }
            if let Some(cmd) = cmd_snapshot {
                for (flow_id, pid, role) in trace_items {
                    Self::push_trace_locked(
                        &mut guard,
                        flow_id,
                        family.clone(),
                        cmd.session_id.clone(),
                        cmd.policy_version.clone(),
                        cmd.permit_generation,
                        cmd.command_seq,
                        pid,
                        role,
                        ConnectionTracePhase::RevocationRequested,
                        enf_state,
                        format!("网络或配置切换瞬态挂起（{clean_reason}），已0ms掐断存量连接"),
                        now,
                    );
                }
            }
        }
        if guard.backend == NetworkBackendKind::PfKernel {
            drop(guard);
            self.sync_pf_cutoff_if_needed(now);
            return Ok(cut);
        }
        Ok(cut)
    }

    pub fn clear_transition_hold(&self) -> Result<()> {
        let is_pf = {
            let mut guard = self.lock()?;
            guard.transition_hold = None;
            guard.backend == NetworkBackendKind::PfKernel
        };
        if is_pf {
            self.sync_pf_cutoff_if_needed(crate::native::now());
        }
        Ok(())
    }

    pub fn is_transition_hold_active(&self) -> Result<bool> {
        let mut guard = self.lock()?;
        Ok(guard.active_transition_hold_reason().is_some())
    }

    /// Supplies live wall time for executor operations. Sample it only while
    /// holding the authority lock so watchdog and command samples are ordered.
    pub fn set_clock<F>(&self, clock: F) -> Result<()>
    where
        F: Fn() -> f64 + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.clock = Some(Arc::new(clock));
        guard.wake_lease_watchdog();
        Ok(())
    }

    /// Lets a connection arriving while its family permit is `PendingVerification`
    /// wait (zero bytes forwarded) up to `wait` for the supervisor to attribute the
    /// freshly launched managed process and issue a permit. Defaults to zero (reject
    /// immediately); revoked permits, local revokes, transition holds and inactive
    /// interception are never waited on.
    pub fn set_pending_admission_wait(&self, wait: Duration) -> Result<()> {
        let mut guard = self.lock()?;
        guard.pending_admission_wait = wait;
        Ok(())
    }

    fn await_pending_admission(&self, family: &str) {
        let wait = match self.lock() {
            Ok(guard) => guard.pending_admission_wait,
            Err(_) => return,
        };
        if wait.is_zero() {
            return;
        }
        if PENDING_ADMISSION_WAITERS.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_ADMISSION_WAITERS {
            PENDING_ADMISSION_WAITERS.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let deadline = Instant::now() + wait;
        loop {
            let still_pending = match self.lock() {
                Ok(mut guard) => {
                    let healthy = guard.interception_active
                        && guard.direct_fallback_blocked
                        && guard.upstream_healthy
                        && guard.active_transition_hold_reason().is_none();
                    healthy
                        && guard.families.get(family).is_some_and(|state| {
                            state.local_revoke_reason.is_none()
                                && state.command.as_ref().is_some_and(|cmd| {
                                    cmd.permit.state == ChannelPermitState::PendingVerification
                                })
                        })
                }
                Err(_) => false,
            };
            if !still_pending || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        PENDING_ADMISSION_WAITERS.fetch_sub(1, Ordering::AcqRel);
    }

    pub fn set_receipt_event_sink<F>(&self, sink: F) -> Result<()>
    where
        F: Fn(ChannelEnforcementReceipt) + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.receipt_sink = Some(Arc::new(sink));
        Ok(())
    }

    pub fn set_socket_attributor<F>(&self, attributor: F) -> Result<()>
    where
        F: Fn(SocketAddr) -> Option<(String, BoundProcessToken)> + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.socket_attributor = Some(Arc::new(attributor));
        Ok(())
    }

    pub fn set_accepted_connection_attributor<F>(&self, attributor: F) -> Result<()>
    where
        F: Fn(&AcceptedConnectionContext) -> Option<(String, BoundProcessToken)>
            + Send
            + Sync
            + 'static,
    {
        let mut guard = self.lock()?;
        guard.context_socket_attributor = Some(Arc::new(attributor));
        Ok(())
    }

    pub fn set_dynamic_subtree_verifier<F>(&self, verifier: F) -> Result<()>
    where
        F: Fn(&str, &[BoundProcessToken], &BoundProcessToken) -> bool + Send + Sync + 'static,
    {
        let mut guard = self.lock()?;
        guard.dynamic_subtree_verifier = Some(Arc::new(verifier));
        Ok(())
    }

    /// Registers a system-verified local peer socket mapping `(peer_addr -> (family, process))`
    /// so `start_local_proxy_listener` attributes connections by verified OS socket
    /// ownership rather than trusting spoofable HTTP headers.
    pub fn register_verified_peer_socket(
        &self,
        peer_addr: SocketAddr,
        family: impl Into<String>,
        process: BoundProcessToken,
    ) -> Result<()> {
        if !process.has_valid_identity() {
            return Err(CoreError::new(
                "invalid_process_identity",
                "拒绝注册缺少完整系统身份（uid/audit_token）的套接字归属",
            ));
        }
        let mut guard = self.lock()?;
        guard
            .verified_peer_sockets
            .insert(peer_addr, (family.into(), process));
        Ok(())
    }

    pub fn unregister_verified_peer_socket(&self, peer_addr: &SocketAddr) -> Result<()> {
        let mut guard = self.lock()?;
        guard.verified_peer_sockets.remove(peer_addr);
        Ok(())
    }

    pub fn register_local_control_endpoint(&self, endpoint: impl Into<String>) -> Result<()> {
        let mut guard = self.lock()?;
        guard.local_control_endpoints.insert(endpoint.into());
        Ok(())
    }

    /// Verifies that local control-plane and monitor IPC remains accessible
    /// even when the supervised application's external network channel is cut off.
    pub fn check_local_control_plane_access(
        &self,
        process: &BoundProcessToken,
        control_endpoint: &str,
    ) -> Result<bool> {
        if !process.has_valid_identity() {
            return Err(CoreError::new(
                "invalid_process_identity",
                "本地控制通道访问要求完整系统进程身份",
            ));
        }
        let guard = self.lock()?;
        Ok(guard.local_control_endpoints.contains(control_endpoint)
            || control_endpoint.starts_with("127.0.0.1:")
            || control_endpoint.starts_with("unix://"))
    }

    /// Control whether revoking a target waits for an explicit
    /// `confirm_flow_terminated` call before removing the flow from
    /// `active_flows`. When `false` (default for live TCP sockets), the
    /// last supervised stream confirms termination only after the socket has
    /// been shut down and all readers and writers have exited.
    pub fn set_defer_auto_flow_confirm(&self, defer: bool) -> Result<()> {
        let mut guard = self.lock()?;
        guard.defer_auto_flow_confirm = defer;
        Ok(())
    }

    pub fn set_interception_active(&self, active: bool, now: f64) -> Result<()> {
        let mut guard = self.lock()?;
        guard.interception_active = active;
        guard.direct_fallback_blocked = active;
        if !active {
            for state in guard.families.values_mut() {
                state.enforcement_state = ChannelEnforcementState::Failed;
                state.last_error_code = Some("interception_inactive_direct_leak_risk".into());
                state.last_updated_at = now;
            }
        }
        Ok(())
    }

    /// Simulates or handles an executor restart: assigns a new `boot_id`,
    /// clears in-memory leases while keeping interception active, and initiates
    /// shutdown of any active flows so no traffic bypasses verification.
    pub fn restart_executor(&self, new_boot_id: impl Into<String>, now: f64) -> Result<()> {
        let mut guard = self.lock()?;
        let now = guard.execution_now(|| now);
        guard.boot_id = new_boot_id.into();
        guard.interception_active = true;
        guard.direct_fallback_blocked = true;
        guard.local_proxy_ready = true;
        guard.last_wall_now = Some(now);
        let families: Vec<String> = guard.families.keys().cloned().collect();
        for family in families {
            Self::begin_autonomous_revoke_locked(
                &mut guard,
                &family,
                "executor_restarted_unverified",
                now,
            );
            if let Some(state) = guard.families.get_mut(&family) {
                state.command = None;
                state.last_permit_generation = 0;
                state.last_command_seq = 0;
            }
        }
        Ok(())
    }

    /// Marks the TAG / proxy upstream unhealthy: blocks new connections and
    /// issues close requests for all active flows (transitioning to
    /// `Disconnecting` while flows are closing, never jumping straight to
    /// `Blocked` before termination is confirmed).
    pub fn mark_upstream_unhealthy(&self, now: f64) -> Result<Vec<String>> {
        let (closing_flows, families, is_pf, exec_now) = {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            guard.upstream_healthy = false;
            let is_pf = guard.backend == NetworkBackendKind::PfKernel;
            let families: Vec<String> = guard.families.keys().cloned().collect();
            let mut closing_flows = Vec::new();
            for family in &families {
                let ids =
                    Self::begin_autonomous_revoke_locked(&mut guard, family, "tag_upstream_unhealthy", now);
                closing_flows.extend(ids);
            }
            (closing_flows, families, is_pf, now)
        };
        if is_pf {
            self.sync_pf_cutoff_if_needed(exec_now);
        }
        let receipts: Vec<ChannelEnforcementReceipt> = {
            let guard = self.lock()?;
            families
                .iter()
                .filter_map(|family| Self::build_receipt_locked(&guard, family, exec_now).ok())
                .collect()
        };
        for r in &receipts {
            self.publish_current_receipt(r)?;
        }
        Ok(closing_flows)
    }

    pub fn mark_upstream_healthy(&self) -> Result<()> {
        let is_pf = {
            let mut guard = self.lock()?;
            guard.upstream_healthy = true;
            guard.backend == NetworkBackendKind::PfKernel
        };
        if is_pf {
            self.sync_pf_cutoff_if_needed(crate::native::now());
        }
        Ok(())
    }

    /// Autonomous family cutoff (e.g., on daemon shutdown or emergency VPN/gateway cutoff):
    /// immediately blocks new connections and closes all active flows for `family` while
    /// keeping the supervised processes alive.
    pub fn revoke_family(&self, family: &str, reason: &str, now: f64) -> Result<Option<ChannelEnforcementReceipt>> {
        let (already_same, is_pf, exec_now) = {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            let Some(state) = guard.families.get(family) else {
                return Ok(None);
            };
            if state.local_revoke_reason.as_deref() == Some(reason) {
                (true, guard.backend == NetworkBackendKind::PfKernel, now)
            } else {
                Self::begin_autonomous_revoke_locked(&mut guard, family, reason, now);
                (false, guard.backend == NetworkBackendKind::PfKernel, now)
            }
        };
        if !already_same && is_pf {
            self.sync_pf_cutoff_if_needed(exec_now);
        }
        let receipt = {
            let guard = self.lock()?;
            Self::build_receipt_locked(&guard, family, exec_now)?
        };
        if already_same {
            return Ok(Some(receipt));
        }
        let receipt = self.publish_current_receipt(&receipt)?;
        Ok(Some(receipt))
    }

    /// Confirms that a flow's underlying socket/stream has actually closed.
    /// Only after all active flows for a revoked family are confirmed closed
    /// does the family transition from `Disconnecting` (`正在断开`) to
    /// `Blocked` (`已阻断`).
    pub fn confirm_flow_terminated(
        &self,
        family: &str,
        flow_id: &str,
        now: f64,
    ) -> Result<Option<ChannelEnforcementReceipt>> {
        let receipt = {
            let mut guard = self.lock()?;
            let Some(state) = guard.families.get_mut(family) else {
                return Ok(None);
            };
            let Some(removed) = state.active_flows.remove(flow_id) else {
                return Ok(Some(Self::build_receipt_locked(&guard, family, now)?));
            };
            state.terminated_flows_count = state.terminated_flows_count.saturating_add(1);
            state.last_updated_at = now;
            if state.active_flows.is_empty()
                && state.enforcement_state == ChannelEnforcementState::Disconnecting
            {
                state.enforcement_state = ChannelEnforcementState::Blocked;
            }
            let current_state = state.enforcement_state;
            if let Some(cmd) = state.command.clone() {
                Self::push_trace_locked(
                    &mut guard,
                    flow_id.into(),
                    family.into(),
                    cmd.session_id,
                    cmd.policy_version,
                    cmd.permit_generation,
                    cmd.command_seq,
                    removed.process.pid,
                    removed.process.role,
                    ConnectionTracePhase::TerminationConfirmed,
                    current_state,
                    "连接已确认关闭".into(),
                    now,
                );
            }
            guard.wake_lease_watchdog();
            Self::build_receipt_locked(&guard, family, now)?
        };
        let receipt = self.publish_current_receipt(&receipt)?;
        Ok(Some(receipt))
    }

    /// Records that closing an active flow failed, keeping the family in
    /// `ChannelEnforcementState::Failed` (`执行失败`) rather than claiming
    /// `Blocked` (`已阻断`).
    pub fn fail_flow_termination(
        &self,
        family: &str,
        flow_id: &str,
        error_code: &str,
        now: f64,
    ) -> Result<Option<ChannelEnforcementReceipt>> {
        let receipt = {
            let mut guard = self.lock()?;
            let Some(state) = guard.families.get_mut(family) else {
                return Ok(None);
            };
            let Some(flow) = state.active_flows.get(flow_id) else {
                return Ok(None);
            };
            let pid = flow.process.pid;
            let role = flow.process.role;
            state.enforcement_state = ChannelEnforcementState::Failed;
            state.last_error_code = Some(error_code.into());
            state.last_updated_at = now;
            if let Some(cmd) = state.command.clone() {
                Self::push_trace_locked(
                    &mut guard,
                    flow_id.into(),
                    family.into(),
                    cmd.session_id,
                    cmd.policy_version,
                    cmd.permit_generation,
                    cmd.command_seq,
                    pid,
                    role,
                    ConnectionTracePhase::TerminationFailed,
                    ChannelEnforcementState::Failed,
                    format!("连接关闭失败：{error_code}"),
                    now,
                );
            }
            guard.wake_lease_watchdog();
            Self::build_receipt_locked(&guard, family, now)?
        };
        let receipt = self.publish_current_receipt(&receipt)?;
        Ok(Some(receipt))
    }

    /// Checks whether any flow in `Disconnecting` state has exceeded the
    /// disconnect timeout without confirmation, transitioning the family to
    /// `Failed` (`flow_termination_timeout`).
    pub fn check_disconnect_timeouts(&self, now: f64) -> Result<Vec<ChannelEnforcementReceipt>> {
        let mut guard = self.lock()?;
        let now = guard.execution_now(|| now);
        Self::check_disconnect_timeouts_locked(&mut guard, now)
    }

    fn check_disconnect_timeouts_locked(guard: &mut EnforcerInner, now: f64) -> Result<Vec<ChannelEnforcementReceipt>> {
        let mut timed_out_receipts = Vec::new();
        let mut expired = Vec::new();
        for (family, state) in &mut guard.families {
            if state.disconnect_deadline(guard.disconnect_timeout_seconds).is_some_and(|at| now >= at) {
                state.enforcement_state = ChannelEnforcementState::Failed;
                state.last_error_code = Some("flow_termination_timeout".into());
                state.last_updated_at = now;
                if state.command.is_some() { expired.push(family.clone()); }
            }
        }
        for family in expired {
            timed_out_receipts.push(Self::build_receipt_locked(guard, &family, now)?);
        }
        Ok(timed_out_receipts)
    }

    /// Strict process attribution check (Requirement 5):
    /// Only matches full `BoundProcessToken::matches_process` (`pid`, `uid > 0`,
    /// `start_seconds`, `start_microseconds`, and `audit_token`). Never falls
    /// back to matching `(pid, start_seconds, start_microseconds)` alone.
    fn is_process_attributed(cmd: &ChannelEnforcementCommand, process: &BoundProcessToken, strict: bool) -> bool {
        process.has_valid_identity()
            && (!strict || process.has_verified_audit_token())
            && cmd.allowed_processes.iter().any(|allowed| {
                (!strict || allowed.has_verified_audit_token()) && allowed.matches_process(
                    process.pid,
                    process.uid,
                    process.start_seconds,
                    process.start_microseconds,
                    process.audit_token.as_ref(),
                )
            })
    }

    fn resolve_peer_socket_identity(&self, peer_addr: SocketAddr) -> Result<(String, BoundProcessToken)> {
        let conn_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (from_map, attributor, ctx_attributor, boot_id, now, local_addr_opt, allowed_snapshot) = {
            let guard = self.lock()?;
            let from_map = guard.verified_peer_sockets.get(&peer_addr).cloned();
            let attributor = guard.socket_attributor.clone();
            let ctx_attributor = guard.context_socket_attributor.clone();
            let boot_id = guard.boot_id.clone();
            let now = guard
                .clock
                .as_ref()
                .map(|c| c())
                .unwrap_or_else(crate::native::now);
            let local_addr_opt = guard
                .local_listener_addr
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok());
            let mut allowed_snapshot = Vec::new();
            if ctx_attributor.is_none() {
                for (fam, st) in &guard.families {
                    if let Some(cmd) = &st.command {
                        if allowed_snapshot.len().saturating_add(cmd.allowed_processes.len())
                            > agent_watch_system::MAX_TCP_PEER_CANDIDATES {
                            return Err(CoreError::new("gateway_lookup_capacity", "网关核验候选已达上限"));
                        }
                        for tok in &cmd.allowed_processes {
                            allowed_snapshot.push((fam.clone(), tok.clone()));
                        }
                    }
                }
            }
            (
                from_map,
                attributor,
                ctx_attributor,
                boot_id,
                now,
                local_addr_opt,
                allowed_snapshot,
            )
        };
        if let Some((fam, tok)) = from_map {
            if tok.has_valid_identity() {
                return Ok((fam, tok));
            }
        }
        if let (Some(ctx_attr), Some(local_addr)) = (ctx_attributor, local_addr_opt) {
            let ctx = AcceptedConnectionContext {
                connection_id: conn_id,
                protocol: FlowTransportProtocol::TcpIpv4,
                peer_addr,
                local_addr,
                listener_boot_id: boot_id,
                accepted_at: now,
                socket_fd: None,
            };
            if let Some((fam, tok)) = ctx_attr(&ctx) {
                if tok.has_valid_identity() {
                    return Ok((fam, tok));
                }
            }
            let mut guard = self.lock()?;
            for state in guard.families.values_mut() {
                state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
            }
            return Err(CoreError::new(
                "unverified_peer_socket_identity",
                "拒绝未通过 AcceptedConnectionContext 实时内核套接字归属核验的本地代理连接",
            ));
        }
        if let Some(attr) = attributor {
            if let Some((fam, tok)) = attr(peer_addr) {
                if tok.has_valid_identity() {
                    return Ok((fam, tok));
                }
            }
        }
        // Kernel socket attribution via `proc_pidinfo(PROC_PIDLISTFDS)` + `PROC_PIDFDSOCKETINFO`
        // matched against authorized `BoundProcessToken`s with full kernel identity.
        if let Some(local_addr) = local_addr_opt {
            let candidate_pids: Vec<u32> = allowed_snapshot.iter().map(|(_, t)| t.pid).collect();
            if let Some(kernel_id) =
                agent_watch_system::attribute_loopback_tcp_peer(peer_addr, local_addr, &candidate_pids)
            {
                for (fam, tok) in &allowed_snapshot {
                    if tok.matches_process(
                        kernel_id.pid,
                        kernel_id.uid,
                        kernel_id.start_seconds,
                        kernel_id.start_microseconds,
                        Some(&kernel_id.audit_token),
                    ) {
                        let matched_tok = if tok.audit_token.is_some() {
                            tok.clone()
                        } else {
                            tok.clone().with_audit_token(kernel_id.audit_token)
                        };
                        if matched_tok.has_valid_identity() {
                            return Ok((fam.clone(), matched_tok));
                        }
                    }
                }
            }
        }
        // Query OS socket ownership for `peer_addr` via `lsof` and match against
        // authorized `BoundProcessToken`s with full system identity.
        if let Ok(output) = std::process::Command::new("/usr/sbin/lsof")
            .args([
                "-nP",
                "-F",
                "pu",
                "-i",
                &format!("TCP@{}:{}", peer_addr.ip(), peer_addr.port()),
            ])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let mut pid = 0u32;
                let mut uid = 0u32;
                for line in text.lines() {
                    if let Some(p) = line.strip_prefix('p') {
                        pid = p.trim().parse().unwrap_or(0);
                    } else if let Some(u) = line.strip_prefix('u') {
                        uid = u.trim().parse().unwrap_or(0);
                    }
                }
                if pid > 1 && uid > 0 {
                    for (fam, tok) in allowed_snapshot {
                        if tok.pid == pid && tok.uid == uid && tok.has_valid_identity() {
                            return Ok((fam, tok));
                        }
                    }
                }
            }
        }
        let mut guard = self.lock()?;
        for state in guard.families.values_mut() {
            state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
        }
        Err(CoreError::new(
            "unverified_peer_socket_identity",
            "拒绝未通过系统级进程套接字归属核验的本地代理连接",
        ))
    }

    pub fn perform_upstream_connect_handshake(
        upstream_stream: &mut TunnelStream,
        target_destination: &str,
    ) -> Result<()> {
        let _ = upstream_stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = upstream_stream.set_write_timeout(Some(Duration::from_secs(2)));
        let request = format!(
            "CONNECT {target_destination} HTTP/1.1\r\nHost: {target_destination}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        if upstream_stream
            .write_all(request.as_bytes())
            .and_then(|_| upstream_stream.flush())
            .is_err()
        {
            let _ = upstream_stream.shutdown(Shutdown::Both);
            return Err(CoreError::new(
                "upstream_connect_handshake_failed",
                "向 TAG 上游发送 CONNECT 握手请求失败",
            ));
        }
        let mut response = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        while response.len() < 4096 {
            match upstream_stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    response.push(byte[0]);
                    if response.ends_with(b"\r\n\r\n") || response.ends_with(b"\n\n") {
                        break;
                    }
                }
                Err(_) => {
                    let _ = upstream_stream.shutdown(Shutdown::Both);
                    return Err(CoreError::new(
                        "upstream_connect_handshake_timeout",
                        "等待 TAG 上游 CONNECT 握手响应超时或读取失败",
                    ));
                }
            }
        }
        let header_text = String::from_utf8_lossy(&response);
        let status_line = header_text.lines().next().unwrap_or("").trim();
        let status_ok = status_line.starts_with("HTTP/1.1 200")
            || status_line.starts_with("HTTP/1.0 200");
        if !status_ok {
            let _ = upstream_stream.shutdown(Shutdown::Both);
            return Err(CoreError::new(
                "upstream_connect_rejected",
                &format!("TAG 上游拒绝 CONNECT 隧道握手：{status_line}"),
            ));
        }
        // Crucial: clear handshake timeouts so they never act as idle timeouts on
        // long-lived connections!
        let _ = upstream_stream.set_read_timeout(None);
        let _ = upstream_stream.set_write_timeout(None);
        Ok(())
    }

    /// Starts a real local TCP proxy listener for supervised application channels.
    ///
    /// - Attributes incoming sockets strictly via `resolve_peer_socket_identity`
    ///   (ignoring any spoofed `X-Watch-*` HTTP headers).
    /// - Sends `CONNECT <target> HTTP/1.1` to the TAG upstream and verifies
    ///   `HTTP/1.x 200` before returning `200 Connection Established` to the client.
    /// - Clears handshake read/write timeouts after tunnel establishment so
    ///   long-lived idle connections are never prematurely dropped.
    pub fn start_local_proxy_listener(
        self: &Arc<Self>,
        bind_addr: &str,
        stop: Arc<AtomicBool>,
        now: f64,
    ) -> Result<(SocketAddr, agent_watch_system::ListenerWorker)> {
        let listener = match TcpListener::bind(bind_addr) {
            Ok(l) => l,
            Err(_) => {
                let _ = self.record_activation_failure("enforcer_listener_bind_failed", now);
                return Err(CoreError::new(
                    "enforcer_listener_bind_failed",
                    "受控通道监听绑定失败",
                ));
            }
        };
        self.start_proxy_on_listener(listener, None, stop, now)
    }

    /// The engine hands off an authenticated listener; the enforcer owns only
    /// relay execution and retains the endpoint's protection for its lifetime.
    pub fn start_verified_proxy_listener(
        self: &Arc<Self>,
        verified: agent_watch_system::launchd_gateway::VerifiedGatewayListener,
        stop: Arc<AtomicBool>, now: f64,
    ) -> Result<(SocketAddr, agent_watch_system::ListenerWorker)> {
        let (listener, protection) = verified.into_parts();
        self.start_proxy_on_listener(listener, Some(protection), stop, now)
    }

    pub fn gateway_endpoint_protection(&self) -> Result<Option<agent_watch_system::launchd_gateway::GatewayEndpointProtection>> {
        let guard = self.lock()?;
        Ok(if guard.local_proxy_ready { guard.gateway_endpoint_protection.clone() } else { None })
    }

    fn start_proxy_on_listener(
        self: &Arc<Self>, listener: TcpListener,
        protection: Option<agent_watch_system::launchd_gateway::GatewayEndpointProtection>,
        stop: Arc<AtomicBool>, now: f64,
    ) -> Result<(SocketAddr, agent_watch_system::ListenerWorker)> {
        listener.set_nonblocking(true).map_err(|error| CoreError::new("enforcer_listener_mode_failed", &error.to_string()))?;
        let bound_addr = match listener.local_addr() {
            Ok(a) => a,
            Err(_) => {
                let _ = self.record_activation_failure("enforcer_listener_addr_failed", now);
                return Err(CoreError::new(
                    "enforcer_listener_addr_failed",
                    "受控通道监听地址不可读",
                ));
            }
        };
        // System reservations cover all local addresses, because Seatbelt's
        // localhost filter is broader than the literal 127.0.0.1. Advertise
        // only the intended loopback endpoint; never expose a wildcard proxy
        // address in launch requests or diagnostic path evidence.
        let addr = protection.as_ref().map(|proof| proof.endpoint()).unwrap_or(bound_addr);
        {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            guard.local_proxy_ready = true;
            guard.gateway_endpoint_protection = protection;
            // A listener alone cannot prove that clients entered the controlled backend.
            let backend_ready = guard.pf_kernel_ready || guard.sandbox_ready;
            guard.interception_active = backend_ready;
            guard.direct_fallback_blocked = backend_ready;
            guard.activation_error_code = if backend_ready {
                None
            } else if guard.backend == NetworkBackendKind::PfKernel {
                Some("pf_kernel_backend_not_ready".into())
            } else {
                Some("sandbox_backend_not_ready".into())
            };
            guard.require_upstream_connect_handshake = true;
            guard.local_listener_addr = Some(addr.to_string());
            guard.seed_wall_clock(now);
        }
        let enforcer = Arc::clone(self);
        let handle = agent_watch_system::ListenerWorker::spawn("channel-local-proxy-listener", move |cancel| {
                while agent_watch_system::listener_readable(&listener, &cancel, &stop) {
                    match listener.accept() {
                        Ok((incoming, peer_addr)) => {
                            if !peer_addr.ip().is_loopback() {
                                let _ = incoming.shutdown(Shutdown::Both);
                                continue;
                            }
                            let Some(slot) = enforcer.gateway_budget.connection() else {
                                let _ = incoming.shutdown(Shutdown::Both);
                                enforcer.ingress_diagnostic("gateway_admission_capacity");
                                continue;
                            };
                            if incoming.set_nonblocking(false).is_err() {
                                let _ = incoming.shutdown(Shutdown::Both);
                                enforcer.ingress_diagnostic("gateway_socket_mode_failed");
                                continue;
                            }
                            let enf = Arc::clone(&enforcer);
                            if thread::Builder::new().name("channel-gateway-client".into()).spawn(move || {
                                Self::serve_gateway_connection(enf, TunnelStream::Tcp(incoming), Some(peer_addr), slot);
                            }).is_err() {
                                // Dropping the unscheduled closure closes the socket and returns the slot.
                                enforcer.ingress_diagnostic("gateway_client_worker_failed");
                            }
                        }
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) => continue,
                        Err(_) => break,
                    }
                }
                // A failed accept loop must not leave existing relays alive.
                let families = enforcer.lock().map(|g| g.families.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
                for family in families { let _ = enforcer.revoke_family(&family, "gateway_listener_stopped", crate::native::now()); }
                let _ = enforcer.set_local_proxy_ready(false, crate::native::now());
                let _ = enforcer.record_activation_failure("gateway_listener_stopped", crate::native::now());
            })
            .map_err(|_| {
                let _ = self.set_local_proxy_ready(false, now);
                let _ = self.record_activation_failure("enforcer_listener_thread_failed", now);
                CoreError::new("enforcer_listener_thread_failed", "受控通道监听线程启动失败")
            })?;
        Ok((addr, handle))
    }

    fn read_chunked_http_body<R: Read>(
        reader: &mut R,
        max_bytes: usize,
        mut reservation: Option<&mut Slot>,
    ) -> std::result::Result<Vec<u8>, &'static str> {
        // Bound payload and framing separately: many tiny chunks with long extensions must
        // not turn the payload limit into an unbounded allocation of raw wire bytes.
        let mut total_bytes = 0usize;
        let mut metadata_bytes = 0usize;
        let limit = max_bytes.checked_add(MAX_CHUNK_METADATA_BYTES).ok_or("too_large")?;
        let mut raw_chunked_payload = Vec::new();
        let mut reserve = |buf: &mut Vec<u8>, extra: usize| {
            let needed = buf.len().checked_add(extra).ok_or("too_large")?;
            if needed > limit { return Err("too_large"); }
            if needed <= buf.capacity() { return Ok(()); }
            let suggested = needed.max(buf.capacity().max(128).saturating_mul(2)).min(limit);
            let capacity = if let Some(slot) = reservation.as_deref_mut() {
                if slot.grow_body_to(suggested) { suggested }
                else if slot.grow_body_to(needed) { needed }
                else { return Err("gateway_body_capacity"); }
            } else { suggested };
            buf.try_reserve_exact(capacity - buf.len()).map_err(|_| "gateway_body_capacity")?;
            if let Some(slot) = reservation.as_deref_mut() {
                if !slot.grow_body_to(buf.capacity()) { return Err("gateway_body_capacity"); }
            }
            Ok(())
        };
        loop {
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while line.len() < 1024 {
                match reader.read(&mut b) {
                    Ok(1) => {
                        line.push(b[0]);
                        if line.ends_with(b"\r\n") {
                            break;
                        }
                    }
                    _ => return Err("incomplete_chunk_header"),
                }
            }
            if !line.ends_with(b"\r\n") {
                return Err("chunk_header_too_long");
            }
            metadata_bytes = metadata_bytes.checked_add(line.len()).ok_or("too_large")?;
            if metadata_bytes > MAX_CHUNK_METADATA_BYTES {
                return Err("too_large");
            }
            reserve(&mut raw_chunked_payload, line.len())?;
            raw_chunked_payload.extend_from_slice(&line);
            let line_str = std::str::from_utf8(&line[..line.len() - 2])
                .map_err(|_| "invalid_chunk_header_encoding")?;
            let size_str = line_str.split(';').next().unwrap_or("");
            if size_str.is_empty()
                || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
                || line_str.bytes().any(|b| b.is_ascii_control() && b != b'\t')
            {
                return Err("invalid_chunk_size_hex");
            }
            let chunk_size =
                usize::from_str_radix(size_str, 16).map_err(|_| "invalid_chunk_size_hex")?;
            if chunk_size == 0 {
                let mut trailer = Vec::new();
                let mut trailer_complete = false;
                while trailer.len() < 4096 {
                    match reader.read(&mut b) {
                        Ok(1) => {
                            trailer.push(b[0]);
                            if trailer.ends_with(b"\r\n\r\n") || trailer == b"\r\n" {
                                trailer_complete = true;
                                break;
                            }
                        }
                        _ => return Err("incomplete_chunk_trailer"),
                    }
                }
                if !trailer_complete {
                    return Err("trailer_too_long_or_unterminated");
                }
                let trailer_text =
                    std::str::from_utf8(&trailer).map_err(|_| "invalid_chunk_trailer")?;
                for field in trailer_text.split("\r\n").filter(|line| !line.is_empty()) {
                    let (name, value) = field.split_once(':').ok_or("invalid_chunk_trailer")?;
                    if name.is_empty()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                        || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
                        || [
                            "content-length",
                            "transfer-encoding",
                            "host",
                            "connection",
                            "upgrade",
                            "trailer",
                        ]
                        .iter()
                        .any(|blocked| name.eq_ignore_ascii_case(blocked))
                    {
                        return Err("invalid_chunk_trailer");
                    }
                }
                metadata_bytes = metadata_bytes
                    .checked_add(trailer.len())
                    .ok_or("too_large")?;
                if metadata_bytes > MAX_CHUNK_METADATA_BYTES {
                    return Err("too_large");
                }
                reserve(&mut raw_chunked_payload, trailer.len())?;
                raw_chunked_payload.extend_from_slice(&trailer);
                break;
            }
            total_bytes = total_bytes.checked_add(chunk_size).ok_or("too_large")?;
            if total_bytes > max_bytes {
                return Err("too_large");
            }
            metadata_bytes = metadata_bytes.checked_add(2).ok_or("too_large")?;
            if metadata_bytes > MAX_CHUNK_METADATA_BYTES {
                return Err("too_large");
            }
            let offset = raw_chunked_payload.len();
            reserve(&mut raw_chunked_payload, chunk_size.checked_add(2).ok_or("too_large")?)?;
            raw_chunked_payload.resize(offset + chunk_size, 0);
            reader
                .read_exact(&mut raw_chunked_payload[offset..])
                .map_err(|_| "incomplete_chunk_data")?;
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .map_err(|_| "missing_chunk_crlf")?;
            if &crlf != b"\r\n" {
                return Err("invalid_chunk_crlf");
            }
            raw_chunked_payload.extend_from_slice(&crlf);
        }
        Ok(raw_chunked_payload)
    }

    fn ingress_diagnostic(&self, reason: &str) {
        if !self.gateway_budget.diagnostic_allowed() { return; }
        if let Ok(g) = self.lock() {
            if let Some(logger) = &g.diagnostics {
                logger.record(crate::channel_diagnostics::ChannelDiagnostic {
                    component: "channel_enforcer".into(), stage: "gateway_ingress_denied".into(),
                    executor_boot_id: Some(g.boot_id.clone()), reason_code: Some(reason.into()),
                    ..Default::default()
                }, g.execution_now(crate::native::now));
            }
        }
    }

    fn gateway_attribution(&self, peer: Option<SocketAddr>) -> Result<(String, BoundProcessToken)> {
        let peer = peer.ok_or_else(|| CoreError::new("unverified_peer_socket_identity", "未核验来源进程身份"))?;
        let _lookup = self.gateway_budget.lookup().ok_or_else(||
            CoreError::new("gateway_lookup_capacity", "网关来源核验已达并发上限"))?;
        self.resolve_peer_socket_identity(peer)
    }

    fn deny_gateway_request(&self, incoming: &mut TunnelStream, reason: &str, capacity: bool) {
        self.ingress_diagnostic(reason);
        let _ = incoming.write_all(if capacity {
            b"HTTP/1.1 503 Service Unavailable (Gateway Capacity)\r\n\r\n"
        } else {
            b"HTTP/1.1 403 Forbidden (Unverified Process Identity)\r\n\r\n"
        });
        let _ = incoming.shutdown(Shutdown::Both);
    }

    fn serve_gateway_connection(enf: Arc<Self>, mut incoming: TunnelStream, peer_addr: Option<SocketAddr>, mut slot: Slot) {
        // Only the kernel-attributed controlled instance can authorize this loopback flow.
        // Client headers never supply process identity or command authority.
        // Release the unattributed slot before any client-controlled read. An
        // incomplete request cannot indefinitely occupy the attribution pool.
        if peer_addr.is_some() {
            let _ = incoming.set_write_timeout(Some(REQUEST_IDLE));
            match enf.gateway_attribution(peer_addr) {
                Ok((_, token)) if slot.bind(&token) => {}
                Ok(_) => {
                    enf.deny_gateway_request(&mut incoming, "gateway_source_capacity_or_changed", true);
                    return;
                }
                Err(error) => {
                    enf.deny_gateway_request(&mut incoming, &error.code, error.code == "gateway_lookup_capacity");
                    return;
                }
            }
        }
        let mut bound_keepalive_authority: Option<String> = None;
        loop {
            let _ = incoming.set_write_timeout(Some(REQUEST_IDLE));
            let mut req_buf = Vec::with_capacity(512);
            let mut byte = [0u8; 1];
            let mut header_complete = false;
            let mut reader = RequestReader { stream: &mut incoming, deadline: Instant::now() + HEADER_DEADLINE };
            while req_buf.len() < MAX_HTTP_HEADER_BYTES {
                match reader.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {
                        req_buf.push(byte[0]);
                        if req_buf.ends_with(b"\r\n\r\n") || req_buf.ends_with(b"\n\n") {
                            header_complete = true;
                            break;
                        }
                    }
                    Err(_) => {
                        enf.ingress_diagnostic("gateway_header_read_failed");
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    }
                }
            }
            if req_buf.is_empty() {
                let _ = incoming.shutdown(Shutdown::Both);
                return;
            }
            if !header_complete {
                let _ = incoming.write_all(
                    b"HTTP/1.1 400 Bad Request (Incomplete Or Oversized HTTP Headers)\r\n\r\n",
                );
                let _ = incoming.shutdown(Shutdown::Both);
                return;
            }
            let Ok(header) = std::str::from_utf8(&req_buf) else {
                let _ = incoming.write_all(
                    b"HTTP/1.1 400 Bad Request (Invalid UTF-8 In HTTP Headers)\r\n\r\n",
                );
                let _ = incoming.shutdown(Shutdown::Both);
                return;
            };
            let first_line = header.lines().next().unwrap_or("").trim_end_matches('\r');
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            let is_connect = parts.len() == 3
                && parts[0].eq_ignore_ascii_case("CONNECT")
                && matches!(parts[2], "HTTP/1.1" | "HTTP/1.0");
            let is_http_forward = parts.len() == 3
                && matches!(
                    parts[0].to_ascii_uppercase().as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH"
                )
                && matches!(parts[2], "HTTP/1.1" | "HTTP/1.0");
            if !is_connect && !is_http_forward {
                let _ = incoming.write_all(
                    b"HTTP/1.1 400 Bad Request (CONNECT Or HTTP Proxy Request Required)\r\n\r\n",
                );
                let _ = incoming.shutdown(Shutdown::Both);
                return;
            }

            let mut host_values = Vec::new();
            let mut content_length_values = Vec::new();
            let mut transfer_encoding_values = Vec::new();
            let mut has_transfer_encoding = false;
            let mut upgrade_websocket = false;
            let mut connection_upgrade = false;
            let mut client_wants_close = parts[2] == "HTTP/1.0";

            for raw_line in header.lines().skip(1) {
                let line = raw_line.trim_end_matches('\r');
                if line.is_empty() {
                    break;
                }
                let Some((name, val)) = line.split_once(':') else {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Malformed HTTP Header Line)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                };
                if name.chars().any(char::is_whitespace) || name.is_empty() {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Invalid HTTP Header Name)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                let val = val.trim();
                if name.eq_ignore_ascii_case("host") {
                    host_values.push(val);
                } else if name.eq_ignore_ascii_case("content-length") {
                    content_length_values.push(val);
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    has_transfer_encoding = true;
                    transfer_encoding_values.push(val);
                } else if name.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
                    upgrade_websocket = true;
                } else if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection") {
                    if val.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")) {
                        connection_upgrade = true;
                    }
                    if val.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                        client_wants_close = true;
                    } else if val.split(',').any(|t| t.trim().eq_ignore_ascii_case("keep-alive")) {
                        client_wants_close = false;
                    }
                }
            }

            if host_values.len() > 1 {
                let _ = incoming.write_all(
                    b"HTTP/1.1 400 Bad Request (Duplicate Host Header)\r\n\r\n",
                );
                let _ = incoming.shutdown(Shutdown::Both);
                return;
            }

            let is_chunked = if has_transfer_encoding {
                if !content_length_values.is_empty() {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Conflicting Content-Length And Transfer-Encoding)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                if transfer_encoding_values.len() > 1 {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Multiple Transfer-Encoding Headers)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                let te_val = transfer_encoding_values[0].trim();
                if te_val.contains(',') || !te_val.eq_ignore_ascii_case("chunked") {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 501 Not Implemented (Unsupported Transfer-Encoding)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                true
            } else {
                false
            };

            if content_length_values.len() > 1 {
                let _ = incoming.write_all(
                    b"HTTP/1.1 400 Bad Request (Duplicate Content-Length)\r\n\r\n",
                );
                let _ = incoming.shutdown(Shutdown::Both);
                return;
            }
            let content_length = if let Some(cl_raw) = content_length_values.first() {
                let Ok(cl) = cl_raw.parse::<usize>() else {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Invalid Content-Length)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                };
                if cl > MAX_HTTP_BODY_BYTES {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 413 Payload Too Large\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                cl
            } else {
                0
            };

            let host_hdr = host_values.first().copied().unwrap_or("");
            let target_dest = if is_connect {
                let raw = parts[1].trim();
                if raw.is_empty()
                    || raw.contains('/')
                    || raw.chars().any(char::is_whitespace)
                    || raw.chars().any(char::is_control)
                {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Invalid CONNECT Authority)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                let authority = if raw.contains(':') {
                    raw.to_string()
                } else {
                    format!("{raw}:443")
                };
                if !host_hdr.is_empty() {
                    let norm_host = if host_hdr.contains(':') {
                        host_hdr.to_string()
                    } else {
                        format!("{host_hdr}:443")
                    };
                    if !norm_host.eq_ignore_ascii_case(&authority)
                        && !host_hdr.eq_ignore_ascii_case(raw)
                    {
                        let _ = incoming.write_all(
                            b"HTTP/1.1 400 Bad Request (CONNECT Authority And Host Mismatch)\r\n\r\n",
                        );
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    }
                }
                authority
            } else {
                let uri = parts[1].trim();
                if uri.starts_with("http://") || uri.starts_with("ws://") {
                    let Ok(parsed) = url::Url::parse(uri) else {
                        let _ = incoming.write_all(
                            b"HTTP/1.1 400 Bad Request (Invalid Proxy URI)\r\n\r\n",
                        );
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    };
                    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
                        let _ = incoming.write_all(
                            b"HTTP/1.1 400 Bad Request (Missing URI Host)\r\n\r\n",
                        );
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    };
                    let port = parsed.port_or_known_default().unwrap_or(80);
                    let uri_authority = format!("{host}:{port}");
                    if !host_hdr.is_empty() {
                        let norm_hdr = if host_hdr.contains(':') {
                            host_hdr.to_string()
                        } else {
                            format!("{host_hdr}:{port}")
                        };
                        if !norm_hdr.eq_ignore_ascii_case(&uri_authority) {
                            let _ = incoming.write_all(
                                b"HTTP/1.1 400 Bad Request (URI And Host Header Mismatch)\r\n\r\n",
                            );
                            let _ = incoming.shutdown(Shutdown::Both);
                            return;
                        }
                    }
                    uri_authority
                } else if uri.starts_with('/') {
                    if host_hdr.is_empty()
                        || host_hdr.contains('/')
                        || host_hdr.chars().any(char::is_whitespace)
                    {
                        let _ = incoming.write_all(b"HTTP/1.1 400 Bad Request (Missing Host)\r\n\r\n");
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    }
                    if host_hdr.contains(':') {
                        host_hdr.to_string()
                    } else {
                        format!("{host_hdr}:80")
                    }
                } else {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Unsupported Proxy Target Scheme)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
            };

            if let Some(ref prev_auth) = bound_keepalive_authority {
                if !prev_auth.eq_ignore_ascii_case(&target_dest) {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Host Switch Not Allowed On Keep-Alive Connection)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
            } else {
                bound_keepalive_authority = Some(target_dest.clone());
            }

            let (family, proc_token) = match enf.gateway_attribution(peer_addr) {
                Ok(identity) => identity,
                Err(error) => {
                    enf.deny_gateway_request(&mut incoming, &error.code, error.code == "gateway_lookup_capacity");
                    return;
                }
            };
            if !slot.bind(&proc_token) {
                enf.deny_gateway_request(&mut incoming, "gateway_source_capacity_or_changed", true);
                return;
            }
            if let Some(tool) = Self::parse_bypass_blocked_tool(&target_dest) {
                let (sink, flow_log, observed_at) = match enf.lock() {
                    Ok(g) => (
                        g.bypass_blocked_sink.clone(),
                        g.flow_log.clone(),
                        g.execution_now(crate::native::now),
                    ),
                    Err(_) => (None, None, crate::native::now()),
                };
                let _ = incoming
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    .and_then(|_| incoming.flush());
                let _ = incoming.shutdown(Shutdown::Both);
                if let Some(logger) = flow_log {
                    let seq = enf.next_flow_id.fetch_add(1, Ordering::Relaxed);
                    logger.record(crate::gateway_flow_log::GatewayFlowRecord {
                        schema: 1,
                        time: observed_at,
                        flow_id: format!("bypass-{family}-{seq}"),
                        family: family.clone(),
                        pid: proc_token.pid,
                        role: flow_role_label(proc_token.role).into(),
                        protocol: "connect".into(),
                        target: format!("watch-bypass-blocked.{tool}.internal:443"),
                        action: "denied".into(),
                        reason_code: Some("external_bypass_blocked".into()),
                        bytes_up: 0,
                        bytes_down: 0,
                        duration_ms: 0,
                    });
                }
                if let Some(sink) = sink {
                    sink(BypassBlockedNotice {
                        family,
                        pid: proc_token.pid,
                        role: proc_token.role,
                        tool,
                        observed_at,
                    });
                }
                return;
            }
            // For chunked requests the size is learned as each chunk arrives.
            // Charge capacity before allocating it, without reserving 16 MiB per small upload.
            let Some(mut body_slot) = slot.body(content_length) else {
                enf.deny_gateway_request(&mut incoming, "gateway_body_capacity", true);
                return;
            };
            let mut reader = RequestReader { stream: &mut incoming, deadline: Instant::now() + BODY_DEADLINE };
            let req_body = if is_chunked {
                match Self::read_chunked_http_body(&mut reader, MAX_HTTP_BODY_BYTES, Some(&mut body_slot)) {
                    Ok(b) => b,
                    Err("gateway_body_capacity") => {
                        enf.deny_gateway_request(&mut incoming, "gateway_body_capacity", true);
                        return;
                    }
                    Err("too_large") => {
                        let _ = incoming.write_all(
                            b"HTTP/1.1 413 Payload Too Large\r\n\r\n",
                        );
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    }
                    Err(_) => {
                        let _ = incoming.write_all(
                            b"HTTP/1.1 400 Bad Request (Malformed Chunked Body)\r\n\r\n",
                        );
                        let _ = incoming.shutdown(Shutdown::Both);
                        return;
                    }
                }
            } else {
                let mut b = vec![0u8; content_length];
                if content_length > 0 && reader.read_exact(&mut b).is_err() {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 400 Bad Request (Incomplete Request Body)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
                b
            };

            // Retain the post-body live tuple check; a long read cannot make
            // an early attribution authoritative after the peer changes.
            if is_chunked || content_length != 0 {
                match enf.gateway_attribution(peer_addr) {
                    Ok((f, p)) if f == family && p == proc_token => {}
                    Err(e) if e.code == "gateway_lookup_capacity" => {
                        enf.deny_gateway_request(&mut incoming, &e.code, true);
                        return;
                    }
                    _ => {
                        enf.deny_gateway_request(&mut incoming, "gateway_peer_changed_during_request", false);
                        return;
                    }
                }
            }
            match enf.connect_supervised_tcp_with_clock(
                &family,
                &proc_token,
                &target_dest,
                Some(is_connect),
                &incoming,
                crate::native::now,
            ) {
                Ok(mut tunnel_stream) => {
                    // No total request-read deadline applies to an established
                    // relay. Bound stalled response writes independently of
                    // revocation, which shuts down the actual ingress socket.
                    if incoming.set_read_timeout(None).is_err()
                        || incoming.set_write_timeout(Some(RELAY_WRITE_IDLE)).is_err()
                    {
                        enf.ingress_diagnostic("gateway_relay_socket_mode_failed");
                        let _ = incoming.shutdown(Shutdown::Both);
                        let _ = tunnel_stream.shutdown(Shutdown::Both);
                        return;
                    }
                    let _ = tunnel_stream.set_read_timeout(None);
                    let _ = tunnel_stream.set_write_timeout(None);
                    if is_connect {
                        drop(req_body);
                        drop(body_slot);
                        if incoming
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .and_then(|_| incoming.flush())
                            .is_err()
                        {
                            let _ = incoming.shutdown(Shutdown::Both);
                            let _ = tunnel_stream.shutdown(Shutdown::Both);
                            return;
                        }
                        if Self::relay_streams(incoming, tunnel_stream).is_err() {
                            enf.ingress_diagnostic("gateway_copy_worker_failed");
                        }
                        return;
                    } else if upgrade_websocket && connection_upgrade {
                        // This is an HTTP proxy, not a WebSocket endpoint: validate the HTTP
                        // upgrade boundary here; the client validates Sec-WebSocket-Accept
                        // against its key. WSS remains opaque TLS inside CONNECT.
                        if tunnel_stream
                            .write_all(&req_buf)
                            .and_then(|_| tunnel_stream.write_all(&req_body))
                            .and_then(|_| tunnel_stream.flush())
                            .is_err()
                        {
                            let _ = incoming.shutdown(Shutdown::Both);
                            let _ = tunnel_stream.shutdown(Shutdown::Both);
                            return;
                        }
                        drop(req_body);
                        drop(body_slot);
                        let _ = tunnel_stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut resp_hdr = Vec::with_capacity(256);
                        let mut b = [0u8; 1];
                        while resp_hdr.len() < MAX_HTTP_HEADER_BYTES {
                            match tunnel_stream.read(&mut b) {
                                Ok(0) => break,
                                Ok(_) => {
                                    resp_hdr.push(b[0]);
                                    if resp_hdr.ends_with(b"\r\n\r\n") || resp_hdr.ends_with(b"\n\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let _ = tunnel_stream.set_read_timeout(None);
                        let is_terminated = resp_hdr.ends_with(b"\r\n\r\n") || resp_hdr.ends_with(b"\n\n");
                        if !is_terminated {
                            let _ = incoming.shutdown(Shutdown::Both);
                            let _ = tunnel_stream.shutdown(Shutdown::Both);
                            return;
                        }
                        let resp_line = String::from_utf8_lossy(&resp_hdr);
                        let mut lines = resp_line.lines();
                        let mut proto_ok = false;
                        let mut code_ok = false;
                        if let Some(status_line) = lines.next() {
                            let mut status_parts = status_line.trim().split_whitespace();
                            proto_ok = status_parts.next().is_some_and(|p| p == "HTTP/1.1");
                            code_ok = status_parts.next().is_some_and(|c| c == "101");
                        }
                        let mut has_exact_upgrade_ws = false;
                        let mut has_connection_upgrade = false;
                        for l in lines {
                            let l = l.trim();
                            if l.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = l.split_once(':') {
                                let k = k.trim();
                                let v = v.trim();
                                if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
                                    has_exact_upgrade_ws = true;
                                } else if k.eq_ignore_ascii_case("connection") {
                                    if v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")) {
                                        has_connection_upgrade = true;
                                    }
                                }
                            }
                        }
                        if !proto_ok || !code_ok || !has_exact_upgrade_ws || !has_connection_upgrade {
                            let _ = incoming.write_all(&resp_hdr);
                            let _ = incoming.shutdown(Shutdown::Both);
                            let _ = tunnel_stream.shutdown(Shutdown::Both);
                            return;
                        }
                        if incoming.write_all(&resp_hdr).and_then(|_| incoming.flush()).is_err() {
                            let _ = incoming.shutdown(Shutdown::Both);
                            let _ = tunnel_stream.shutdown(Shutdown::Both);
                            return;
                        }
                        if Self::relay_streams(incoming, tunnel_stream).is_err() {
                            enf.ingress_diagnostic("gateway_copy_worker_failed");
                        }
                        return;
                    } else {
                        // Ordinary HTTP request (`GET`, `POST`, etc.): rewrite Connection: close
                        // on the upstream hop so the upstream proxy closes after the single HTTP
                        // response, preventing raw stream smuggling while allowing the next request
                        // on `incoming` to be parsed and validated per-request (`R4.2`).
                        let mut rewritten_req = String::new();
                        rewritten_req.push_str(first_line);
                        rewritten_req.push_str("\r\n");
                        for raw_line in header.lines().skip(1) {
                            let line = raw_line.trim_end_matches('\r');
                            if line.is_empty() {
                                break;
                            }
                            if let Some((name, _)) = line.split_once(':') {
                                if name.eq_ignore_ascii_case("connection")
                                    || name.eq_ignore_ascii_case("proxy-connection")
                                {
                                    continue;
                                }
                            }
                            rewritten_req.push_str(line);
                            rewritten_req.push_str("\r\n");
                        }
                        rewritten_req.push_str("Connection: close\r\nProxy-Connection: close\r\n\r\n");
                        if tunnel_stream
                            .write_all(rewritten_req.as_bytes())
                            .and_then(|_| tunnel_stream.write_all(&req_body))
                            .and_then(|_| tunnel_stream.flush())
                            .is_err()
                        {
                            let _ = incoming.shutdown(Shutdown::Both);
                            let _ = tunnel_stream.shutdown(Shutdown::Both);
                            return;
                        }
                        drop(req_body);
                        drop(body_slot);
                        let copied = std::io::copy(&mut tunnel_stream, &mut incoming)
                            .and_then(|_| incoming.flush());
                        let _ = tunnel_stream.shutdown(Shutdown::Both);
                        if copied.is_err() || client_wants_close {
                            let _ = incoming.shutdown(Shutdown::Both);
                            return;
                        }
                    }
                }
                Err(error) if error.code == "gateway_flow_capacity" => {
                    enf.deny_gateway_request(&mut incoming, &error.code, true);
                    return;
                }
                Err(_) => {
                    let _ = incoming.write_all(
                        b"HTTP/1.1 502 Bad Gateway (Channel Or Upstream Blocked)\r\n\r\n",
                    );
                    let _ = incoming.shutdown(Shutdown::Both);
                    return;
                }
            }
        }
    }

    /// Unified multi-protocol flow gate covering TCP (IPv4/IPv6), UDP/QUIC,
    /// DNS (53/853), and unsupported protocols.
    /// Every protocol is explicitly forwarded through the controlled tunnel or
    /// claimed and blocked (never bypassing direct).
    pub fn connect_supervised_flow(
        &self,
        family: &str,
        process: &BoundProcessToken,
        protocol: FlowTransportProtocol,
        target_destination: &str,
        now: f64,
    ) -> Result<(ProtocolDisposition, Option<(String, TunnelStream)>)> {
        let is_dns_port = target_destination.ends_with(":53")
            || target_destination.ends_with(":853");
        match protocol {
            FlowTransportProtocol::TcpIpv4 | FlowTransportProtocol::TcpIpv6 if !is_dns_port => {
                let (flow_id, stream) =
                    self.connect_supervised_tcp_to(family, process, target_destination, now)?;
                Ok((
                    ProtocolDisposition::ForwardViaControlledTunnel,
                    Some((flow_id, stream)),
                ))
            }
            FlowTransportProtocol::Dns | FlowTransportProtocol::TcpIpv4 | FlowTransportProtocol::TcpIpv6 => {
                self.record_blocked_protocol_attempt(
                    family,
                    process,
                    "direct_dns_blocked",
                    format!("已拦截并阻断直连 DNS 流量（{target_destination}）"),
                    now,
                )?;
                Err(CoreError::new(
                    "direct_dns_blocked",
                    "受控通道禁止直连 DNS (53/853)，已拦截并阻断",
                ))
            }
            FlowTransportProtocol::UdpQuic => {
                self.record_blocked_protocol_attempt(
                    family,
                    process,
                    "udp_quic_blocked_in_channel_mode",
                    format!("已拦截并阻断 UDP/QUIC 流量（{target_destination}）"),
                    now,
                )?;
                Err(CoreError::new(
                    "udp_quic_blocked_in_channel_mode",
                    "受控通道拦截并阻断 UDP/QUIC 流量，禁止绕过隧道直连",
                ))
            }
            FlowTransportProtocol::Unsupported => {
                self.record_blocked_protocol_attempt(
                    family,
                    process,
                    "unsupported_protocol_blocked",
                    format!("已接管并阻断未支持协议流量（{target_destination}）"),
                    now,
                )?;
                Err(CoreError::new(
                    "unsupported_protocol_blocked",
                    "未支持协议已被受控通道接管并阻断，禁止直连回退",
                ))
            }
        }
    }

    fn record_blocked_protocol_attempt(
        &self,
        family: &str,
        process: &BoundProcessToken,
        _code: &str,
        detail: String,
        now: f64,
    ) -> Result<()> {
        let flow_id = format!(
            "flow-{}-{}",
            family,
            self.next_flow_id.fetch_add(1, Ordering::Relaxed)
        );
        let mut guard = self.lock()?;
        if let Some(state) = guard.families.get_mut(family) {
            state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
            let current_enf_state = state.enforcement_state;
            if let Some(cmd) = state.command.clone() {
                Self::push_trace_locked(
                    &mut guard,
                    flow_id,
                    family.into(),
                    cmd.session_id,
                    cmd.policy_version,
                    cmd.permit_generation,
                    cmd.command_seq,
                    process.pid,
                    process.role,
                    ConnectionTracePhase::BlockedOnArrival,
                    current_enf_state,
                    detail,
                    now,
                );
            }
        }
        Ok(())
    }

    /// Executes a recovery/environment diagnostic probe along the family's exact
    /// controlled upstream path while keeping the real application's channel
    /// blocked/held (`Revoked` or `PendingVerification`).
    pub fn probe_via_controlled_diagnostic_channel<F, T>(
        &self,
        family: &str,
        context_id: &str,
        now: f64,
        probe_fn: F,
    ) -> Result<(T, ControlledPathEvidence)>
    where
        F: FnOnce(&str) -> Result<T>,
    {
        let (upstream_endpoint, policy_version, started_upstream_healthy) = {
            let guard = self.lock()?;
            if !guard.interception_active || !guard.direct_fallback_blocked {
                return Err(CoreError::new(
                    "diagnostic_channel_interception_inactive",
                    "网络接管未激活，不能通过受控诊断通道采集恢复证据",
                ));
            }
            let broker_diag_allowed = guard.backend == NetworkBackendKind::PfKernel
                && guard.pf_broker_managed
                && guard.activation_error_code.is_some();
            if !guard.upstream_healthy && !broker_diag_allowed {
                return Err(CoreError::new(
                    "diagnostic_channel_upstream_unhealthy",
                    "受控 TAG 上游不可用，诊断通道探测失败",
                ));
            }
            let state = guard
                .families
                .get(family)
                .ok_or_else(|| CoreError::new("channel_family_unknown", "未找到对应通道状态"))?;
            let cmd = state
                .command
                .as_ref()
                .ok_or_else(|| CoreError::new("channel_command_missing", "通道尚未接收控制命令"))?;
            if cmd.upstream_endpoint.trim().is_empty() {
                return Err(CoreError::new(
                    "diagnostic_channel_upstream_missing",
                    "缺少受控上游端点，不能执行同路径诊断探测",
                ));
            }
            (
                cmd.upstream_endpoint.clone(),
                cmd.policy_version.clone(),
                guard.upstream_healthy,
            )
        };
        let started = std::time::Instant::now();
        let output = probe_fn(&upstream_endpoint)?;
        let observed_at = now + started.elapsed().as_secs_f64();
        let (evidence_family, backend, vpn_epoch, executor_boot_id) = {
            let guard = self.lock()?;
            let broker_diag_allowed = guard.backend == NetworkBackendKind::PfKernel
                && guard.pf_broker_managed
                && guard.activation_error_code.is_some();
            let post_upstream_ok = guard.upstream_healthy
                || (!started_upstream_healthy && broker_diag_allowed);
            let unchanged = guard.interception_active && guard.direct_fallback_blocked && post_upstream_ok
                && guard.families.get(family).and_then(|s| s.command.as_ref()).is_some_and(|c|
                    c.policy_version == policy_version && c.upstream_endpoint == upstream_endpoint);
            if !unchanged { return Err(CoreError::new("diagnostic_path_changed", "探针期间策略或受控通道变化，结果作废")); }
            let cmd = guard
                .families
                .get(family)
                .and_then(|s| s.command.as_ref())
                .ok_or_else(|| CoreError::new("channel_command_missing", "通道尚未接收控制命令"))?;
            let fam = if guard.families.values().filter_map(|s| s.command.as_ref()).all(|c|
                c.policy_version == policy_version && c.upstream_endpoint == upstream_endpoint) { "*" } else { family };
            (
                fam,
                cmd.permit.backend,
                cmd.permit.vpn_epoch.clone(),
                Some(guard.boot_id.clone()),
            )
        };
        let evidence = ControlledPathEvidence {
            family: evidence_family.into(),
            upstream_endpoint,
            policy_version,
            context_id: context_id.into(),
            via_controlled_path: true,
            observed_at,
            backend,
            vpn_epoch,
            executor_boot_id,
        };
        Ok((output, evidence))
    }

    pub fn connect_supervised_tcp(
        &self,
        family: &str,
        process: &BoundProcessToken,
        now: f64,
    ) -> Result<(String, TunnelStream)> {
        self.connect_supervised_tcp_to(family, process, "api.anthropic.com:443", now)
    }

    /// Establishes a real supervised connection for `process` to `target_destination`
    /// via the family's configured upstream endpoint.
    ///
    /// Performs two-stage verification:
    /// 1. Pre-dial check under lock: verifies interception readiness, strict
    ///    `BoundProcessToken` attribution, policy version, and active lease.
    /// 2. Upstream dial + optional HTTP `CONNECT` handshake & timeout clearance.
    /// 3. Post-dial re-verification under lock using freshly re-read clock time
    ///    (`post_dial_now`) to verify that `session_id`, `permit_generation`,
    ///    `policy_version`, `upstream_endpoint`, process attribution,
    ///    interception readiness, and lease validity did NOT change or expire
    ///    while dialing!
    pub fn connect_supervised_tcp_to(
        &self,
        family: &str,
        process: &BoundProcessToken,
        target_destination: &str,
        now: f64,
    ) -> Result<(String, TunnelStream)> {
        self.connect_supervised_tcp_to_with_handshake(
            family,
            process,
            target_destination,
            None,
            now,
        )
    }

    pub fn connect_supervised_tcp_to_with_handshake(
        &self,
        family: &str,
        process: &BoundProcessToken,
        target_destination: &str,
        handshake_override: Option<bool>,
        now: f64,
    ) -> Result<(String, TunnelStream)> {
        // The stream-returning API needs an adapter for its caller. Production
        // gateway sockets use the same authorization/dial path directly below.
        let (client, relay) = UnixStream::pair().map_err(|_|
            CoreError::new("tunnel_bridge_pair_failed", "本地隧道套接字对创建失败"))?;
        let relay = TunnelStream::Unix(relay);
        let upstream = self.connect_supervised_tcp_with_clock(
            family, process, target_destination, handshake_override, &relay, || now,
        )?;
        let flow_id = upstream.flow.flow_id.clone();
        thread::Builder::new().name("channel-relay-download".into())
            .spawn(move || { let _ = Self::relay_streams(relay, upstream); })
            .map_err(|_| CoreError::new("gateway_relay_worker_failed", "网关接收线程无法启动"))?;
        Ok((flow_id, TunnelStream::Unix(client)))
    }

    fn emit_gateway_block_summary(
        store: Option<&crate::storage::StateStore>,
        pending: Option<(String, crate::events::GatewayBlockSummary, f64)>,
    ) {
        let (Some(store), Some((family, summary, at))) = (store, pending) else {
            return;
        };
        let status = if summary.reason_code == "channel_recovered" {
            "ok"
        } else {
            "blocked"
        };
        let fields = crate::events::EventFields {
            operation: Some("channel_enforcer".into()),
            family: Some(family),
            action: Some("block_window_summary".into()),
            status: Some(status.into()),
            code: Some(summary.reason_code.clone()),
            gateway_block_summary: Some(summary),
            ..Default::default()
        };
        let _ = crate::events::EventStore::new(store.clone())
            .append("gateway-block-summary", fields, at);
    }

    fn connect_supervised_tcp_with_clock(
        &self, family: &str, process: &BoundProcessToken, target_destination: &str,
        handshake_override: Option<bool>, ingress: &TunnelStream, fallback: impl Fn() -> f64,
    ) -> Result<SupervisedUpstream> {
        let flow_id = format!("flow-{}-{}", family, self.next_flow_id.fetch_add(1, Ordering::Relaxed));
        let started_instant = Instant::now();
        let protocol = match handshake_override {
            Some(true) => "connect",
            Some(false) => "http",
            None => "tcp",
        };
        let result = self.connect_supervised_tcp_to_inner(family, process, target_destination, handshake_override, ingress, &fallback, flow_id.clone());
        if let Err(error) = &result {
            let mut denied_flow_log = None;
            let mut denied_at = 0.0;
            if let Ok(guard) = self.lock() {
                denied_flow_log = guard.flow_log.clone();
                denied_at = guard.execution_now(&fallback);
                let suppressed = guard
                    .families
                    .get(family)
                    .and_then(|s| s.last_suppressed_diag_flow_id.as_deref())
                    == Some(flow_id.as_str());
                if !suppressed {
                    if let Some(logger) = &guard.diagnostics {
                        use crate::channel_diagnostics::{ChannelDiagnostic, DiagnosticFailure};
                        let trace = guard.traces.iter().rev().find(|t| t.flow_id == flow_id);
                        logger.record(ChannelDiagnostic {
                            component: "channel_enforcer".into(), stage: "connection_failed".into(),
                            executor_boot_id: Some(guard.boot_id.clone()), family: Some(family.into()),
                            session_id: trace.and_then(|t| t.session_id.clone()), flow_id: Some(flow_id.clone()),
                            policy_version: trace.map(|t| t.policy_version.clone()),
                            permit_generation: trace.map(|t| t.permit_generation), command_seq: trace.map(|t| t.command_seq),
                            pid: Some(process.pid), failure: Some(DiagnosticFailure::from_error(error)),
                            ..Default::default()
                        }, denied_at);
                    }
                }
            }
            if let Some(logger) = denied_flow_log {
                let duration_ms = started_instant
                    .elapsed()
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64;
                logger.record(crate::gateway_flow_log::GatewayFlowRecord {
                    schema: 1,
                    time: denied_at,
                    flow_id,
                    family: family.into(),
                    pid: process.pid,
                    role: flow_role_label(process.role).into(),
                    protocol: protocol.into(),
                    target: target_destination.to_owned(),
                    action: "denied".into(),
                    reason_code: Some(error.code.clone()),
                    bytes_up: 0,
                    bytes_down: 0,
                    duration_ms,
                });
            }
        }
        result
    }

    fn connect_supervised_tcp_to_inner(
        &self, family: &str, process: &BoundProcessToken, target_destination: &str,
        handshake_override: Option<bool>, ingress: &TunnelStream, fallback: impl FnOnce() -> f64, flow_id: String,
    ) -> Result<SupervisedUpstream> {
        if target_destination.ends_with(":53") || target_destination.ends_with(":853") {
            let _ = self.record_blocked_protocol_attempt(
                family,
                process,
                "direct_dns_blocked",
                format!("已拦截并阻断直连 DNS 端口访问（{target_destination}）"),
                fallback(),
            );
            return Err(CoreError::new(
                "direct_dns_blocked",
                "受控通道禁止直连 DNS (53/853)，已拦截并阻断",
            ));
        }

        self.await_pending_admission(family);

        let (
            dial_checked_at,
            dial_session_id,
            dial_policy_version,
            dial_permit_generation,
            dial_vpn_epoch,
            upstream_endpoint,
            upstream_connector,
            require_connect_handshake,
            on_dial_hook,
            pre_dial_verifier,
            defer_confirm,
        ) = {
            let mut guard = self.lock()?;
            let now = guard.execution_now(fallback);
            let hold_reason = guard.active_transition_hold_reason();
            let defer_confirm = guard.defer_auto_flow_confirm;
            let upstream_connector = guard.upstream_connector.clone();
            let require_connect_handshake =
                handshake_override.unwrap_or(guard.require_upstream_connect_handshake);
            let on_dial_hook = guard.on_dial_hook.clone();
            let pre_dial_verifier = guard.pre_dial_verifier.clone();
            let interception_active = guard.interception_active;
            let direct_fallback_blocked = guard.direct_fallback_blocked;
            let upstream_healthy = guard.upstream_healthy;
            let last_wall = guard.last_wall_now;
            let strict = guard.strict_peer_verification;
            let subtree_verifier = guard.dynamic_subtree_verifier.clone();
            let Some(state) = guard.families.get_mut(family) else {
                return Err(CoreError::new(
                    "channel_unconfigured_blocked",
                    "目标通道尚未建立许可，已拦截并阻断连接",
                ));
            };
            let Some(mut cmd) = state.command.clone() else {
                state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
                return Err(CoreError::new(
                    "missing_channel_lease_blocked",
                    "缺少有效通道租约，已拦截并阻断连接",
                ));
            };
            if !Self::is_process_attributed(&cmd, process, strict) {
                let verified_child = subtree_verifier
                    .as_ref()
                    .is_some_and(|verify| verify(family, &cmd.allowed_processes, process));
                if verified_child {
                    if let Some(ref mut live_cmd) = state.command {
                        if let Some(existing) = live_cmd.allowed_processes.iter_mut().find(|tok| {
                            tok.pid == process.pid
                                && tok.uid == process.uid
                                && tok.start_seconds == process.start_seconds
                                && tok.start_microseconds == process.start_microseconds
                        }) {
                            *existing = process.clone();
                        } else if live_cmd.allowed_processes.len() < 2048 {
                            live_cmd.allowed_processes.push(process.clone());
                        }
                        cmd = live_cmd.clone();
                    }
                } else {
                    state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
                    let current_enf_state = state.enforcement_state;
                    Self::push_trace_locked(
                        &mut guard,
                        flow_id,
                        family.into(),
                        cmd.session_id,
                        cmd.policy_version,
                        cmd.permit_generation,
                        cmd.command_seq,
                        process.pid,
                        process.role,
                        ConnectionTracePhase::BlockedOnArrival,
                        current_enf_state,
                        "进程身份或家族归属未通过核验，已拦截并阻断".into(),
                        now,
                    );
                    return Err(CoreError::new(
                        "process_attribution_rejected",
                        "连接所属进程未通过受控家族身份核验，已阻断",
                    ));
                }
            }
            let current_policy = cmd.policy_version.clone();
            let (effective_state, reason) =
                cmd.permit
                    .effective_state_with_clock(now, last_wall, false, &current_policy);
            if !interception_active
                || !direct_fallback_blocked
                || !upstream_healthy
                || hold_reason.is_some()
                || state.local_revoke_reason.is_some()
                || state.enforcement_state != ChannelEnforcementState::Forwarding
                || effective_state != ChannelPermitState::Permitted
            {
                state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
                let block_reason_owned;
                let block_reason = if !interception_active || !direct_fallback_blocked {
                    "interception_inactive"
                } else if !upstream_healthy {
                    "tag_upstream_unhealthy"
                } else if let Some(hr) = hold_reason {
                    block_reason_owned = format!("transition_hold:{hr}");
                    block_reason_owned.as_str()
                } else {
                    reason
                };
                let mut flushed_summary = None;
                let rotate_window = state.block_window.as_ref().is_some_and(|w| {
                    w.reason_code != block_reason || (now - w.started_at) >= 300.0
                });
                if rotate_window {
                    flushed_summary = state
                        .block_window
                        .take()
                        .map(|w| (family.to_string(), w.into_summary(now), now));
                }
                let window = state
                    .block_window
                    .get_or_insert_with(|| BlockedWindowAccumulator::new(block_reason, now));
                window.record_target(target_destination);
                let emit_diag = window.should_emit_diagnostic(now);
                state.last_suppressed_diag_flow_id = (!emit_diag).then(|| flow_id.clone());
                let current_enf_state = state.enforcement_state;
                let event_store = guard.event_store.clone();
                Self::push_trace_locked_with_diag(
                    &mut guard,
                    flow_id,
                    family.into(),
                    cmd.session_id,
                    cmd.policy_version,
                    cmd.permit_generation,
                    cmd.command_seq,
                    process.pid,
                    process.role,
                    ConnectionTracePhase::BlockedOnArrival,
                    current_enf_state,
                    format!("通道未放行（{block_reason}），保持拦截并拒绝连接目标 {target_destination}"),
                    now,
                    emit_diag,
                );
                drop(guard);
                Self::emit_gateway_block_summary(event_store.as_ref(), flushed_summary);
                return Err(CoreError::new(
                    "channel_connection_blocked",
                    &format!("受控通道已拦截并拒绝新连接：{block_reason}"),
                ));
            }
            Self::push_trace_locked(
                &mut guard,
                flow_id.clone(),
                family.into(),
                cmd.session_id.clone(),
                cmd.policy_version.clone(),
                cmd.permit_generation,
                cmd.command_seq,
                process.pid,
                process.role,
                ConnectionTracePhase::PermitVerified,
                ChannelEnforcementState::Forwarding,
                format!("进程归属与通道租约核验通过（目标 {target_destination}）"),
                now,
            );
            (
                now,
                cmd.session_id.clone(),
                cmd.policy_version.clone(),
                cmd.permit_generation,
                cmd.permit.vpn_epoch.clone(),
                cmd.upstream_endpoint.clone(),
                upstream_connector,
                require_connect_handshake,
                on_dial_hook,
                pre_dial_verifier,
                defer_confirm,
            )
        };

        let flow_slot = Arc::new(self.gateway_budget.flow(process).ok_or_else(||
            CoreError::new("gateway_flow_capacity", "网关转发已达并发上限"))?);
        let dial_started_at = Instant::now();
        if let Some(hook) = on_dial_hook {
            hook(family);
        }
        if let Some(verifier) = pre_dial_verifier {
            let decision = verifier(&PreDialCheckInput {
                family: family.into(),
                session_id: dial_session_id.clone(),
                upstream_endpoint: upstream_endpoint.clone(),
                vpn_epoch: dial_vpn_epoch.clone(),
                target_destination: target_destination.into(),
                checked_at: dial_checked_at,
            });
            match decision {
                PreDialDecision::Allow => {}
                PreDialDecision::Hold { reason_code } => {
                    if let Ok(mut guard) = self.lock() {
                        let now = guard.execution_now(|| dial_checked_at + dial_started_at.elapsed().as_secs_f64());
                        if let Some(state) = guard.families.get_mut(family) {
                            state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
                            let current_enf_state = state.enforcement_state;
                            if let Some(cmd) = state.command.clone() {
                                Self::push_trace_locked(
                                    &mut guard,
                                    flow_id,
                                    family.into(),
                                    cmd.session_id,
                                    cmd.policy_version,
                                    cmd.permit_generation,
                                    cmd.command_seq,
                                    process.pid,
                                    process.role,
                                    ConnectionTracePhase::BlockedOnArrival,
                                    current_enf_state,
                                    format!("拨号前门禁挂起（{reason_code}），0字节拒绝连接 {target_destination}"),
                                    now,
                                );
                            }
                        }
                    }
                    return Err(CoreError::new(
                        "channel_connection_blocked",
                        &format!("受控通道拨号前门禁未放行：{reason_code}"),
                    ));
                }
                PreDialDecision::Revoke { reason_code } => {
                    let mut emitted = Vec::new();
                    if let Ok(mut guard) = self.lock() {
                        let now = guard.execution_now(|| dial_checked_at + dial_started_at.elapsed().as_secs_f64());
                        let affected_families: Vec<String> = guard
                            .families
                            .iter()
                            .filter_map(|(fam, st)| {
                                (fam == family
                                    || st
                                        .command
                                        .as_ref()
                                        .is_some_and(|c| c.upstream_endpoint == upstream_endpoint))
                                .then(|| fam.clone())
                            })
                            .collect();
                        for fam in &affected_families {
                            Self::begin_autonomous_revoke_locked(&mut guard, fam, &reason_code, now);
                            if fam == family {
                                if let Some(state) = guard.families.get_mut(fam) {
                                    state.blocked_new_connections =
                                        state.blocked_new_connections.saturating_add(1);
                                }
                            }
                            if let Ok(r) = Self::build_receipt_locked(&guard, fam, now) {
                                emitted.push(r);
                            }
                        }
                        if let Some(state) = guard.families.get(family) {
                            let current_enf_state = state.enforcement_state;
                            if let Some(cmd) = state.command.clone() {
                                Self::push_trace_locked(
                                    &mut guard,
                                    flow_id,
                                    family.into(),
                                    cmd.session_id,
                                    cmd.policy_version,
                                    cmd.permit_generation,
                                    cmd.command_seq,
                                    process.pid,
                                    process.role,
                                    ConnectionTracePhase::BlockedOnArrival,
                                    current_enf_state,
                                    format!("拨号前检出出口或控制器偏移（{reason_code}），0字节拦截并断流 {target_destination}"),
                                    now,
                                );
                            }
                        }
                    }
                    for r in &emitted {
                        let _ = self.publish_current_receipt(r);
                    }
                    return Err(CoreError::new(
                        "channel_connection_blocked",
                        &format!("受控通道拨号前检出偏移并已0字节拦截：{reason_code}"),
                    ));
                }
            }
        }

        // Dial the designated upstream endpoint and perform HTTP CONNECT
        // handshake when connecting to an HTTP proxy upstream or when
        // `require_upstream_connect_handshake` is enabled.
        let (mut upstream_stream, perform_handshake) = if let Some(connector) = upstream_connector {
            let s = connector(&upstream_endpoint)
                .map_err(|_| CoreError::new("upstream_connect_failed", "受控上游连接失败"))?;
            (s, require_connect_handshake)
        } else if let Some(unix_path) = upstream_endpoint.strip_prefix("unix://") {
            let s = UnixStream::connect(unix_path)
                .map_err(|_| CoreError::new("upstream_connect_failed", "受控上游连接失败"))?;
            (TunnelStream::Unix(s), require_connect_handshake)
        } else {
            let upstream_addr: SocketAddr = upstream_endpoint
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .parse()
                .map_err(|_| CoreError::new("invalid_upstream_endpoint", "受控上游地址无效"))?;
            let s = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(2))
                .map_err(|_| CoreError::new("upstream_connect_failed", "受控上游连接失败"))?;
            let _ = s.set_nodelay(true);
            (TunnelStream::Tcp(s), require_connect_handshake)
        };

        // Clients already configured for TAG speak CONNECT themselves. Their
        // intercepted connection still belongs to this managed relay; avoid
        // asking TAG to tunnel back to its own proxy port.
        let is_explicit_proxy_connection = {
            let url = if upstream_endpoint.contains("://") { upstream_endpoint.clone() } else { format!("http://{upstream_endpoint}") };
            url::Url::parse(&url).ok().is_some_and(|u| {
                u.host_str().zip(u.port_or_known_default()).is_some_and(|(host, port)|
                    target_destination == format!("{host}:{port}"))
            })
        };
        if perform_handshake && !is_explicit_proxy_connection {
            if let Err(err) =
                Self::perform_upstream_connect_handshake(&mut upstream_stream, target_destination)
            {
                if let Ok(mut guard) = self.lock() {
                    if let Some(state) = guard.families.get_mut(family) {
                        state.blocked_new_connections =
                            state.blocked_new_connections.saturating_add(1);
                    }
                }
                return Err(err);
            }
        }

        let aborted = Arc::new(AtomicBool::new(false));
        let client_for_state = ingress.try_clone()
            .map_err(|_| CoreError::new("socket_clone_failed", "入口套接字句柄复制失败"))?;
        let upstream_for_state = upstream_stream.try_clone()
            .map_err(|_| CoreError::new("socket_clone_failed", "上游句柄复制失败"))?;

        {
            let mut guard = self.lock()?;
            // Use the actual post-dial wall time. A backwards sample is
            // evidence to reject, not something to clamp to a prior time.
            let post_dial_now = guard.execution_now(|| dial_checked_at + dial_started_at.elapsed().as_secs_f64());
            let post_hold_reason = guard.active_transition_hold_reason();
            let interception_ok = guard.interception_active && guard.direct_fallback_blocked
                && (guard.pf_kernel_ready || guard.sandbox_ready);
            let upstream_ok = guard.upstream_healthy;
            let last_wall = guard.last_wall_now;
            let strict = guard.strict_peer_verification;

            let Some(state) = guard.families.get_mut(family) else {
                let _ = upstream_stream.shutdown(Shutdown::Both);
                return Err(CoreError::new(
                    "channel_changed_during_dial",
                    "拨号期间通道已移除",
                ));
            };
            let Some(cmd) = state.command.clone() else {
                state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
                let _ = upstream_stream.shutdown(Shutdown::Both);
                return Err(CoreError::new(
                    "channel_changed_during_dial",
                    "拨号期间通道命令已清除",
                ));
            };
            let active_policy = cmd.policy_version.clone();
            let (post_eff_state, post_reason) = if post_dial_now
                + agent_watch_core::channel::CLOCK_ROLLBACK_TOLERANCE_SECONDS < dial_checked_at
            {
                (ChannelPermitState::Revoked, "clock_rollback_detected")
            } else if post_hold_reason.is_some() {
                (ChannelPermitState::Revoked, "transition_hold_active")
            } else {
                cmd.permit.effective_state_with_vpn_epoch(
                    post_dial_now, last_wall, false, &active_policy, dial_vpn_epoch.as_ref(),
                )
            };
            let dial_invariant_ok = interception_ok
                && upstream_ok
                && post_hold_reason.is_none()
                && state.local_revoke_reason.is_none()
                && state.enforcement_state == ChannelEnforcementState::Forwarding
                && post_eff_state == ChannelPermitState::Permitted
                && cmd.session_id == dial_session_id
                && cmd.permit_generation == dial_permit_generation
                && cmd.policy_version == dial_policy_version
                && active_policy == dial_policy_version
                && cmd.permit.vpn_epoch == dial_vpn_epoch
                && cmd.upstream_endpoint == upstream_endpoint
                && Self::is_process_attributed(&cmd, process, strict);

            if !dial_invariant_ok {
                state.blocked_new_connections = state.blocked_new_connections.saturating_add(1);
                let current_enf_state = state.enforcement_state;
                let _ = upstream_stream.shutdown(Shutdown::Both);
                Self::push_trace_locked(
                    &mut guard,
                    flow_id,
                    family.into(),
                    cmd.session_id,
                    cmd.policy_version,
                    cmd.permit_generation,
                    cmd.command_seq,
                    process.pid,
                    process.role,
                    ConnectionTracePhase::BlockedOnArrival,
                    current_enf_state,
                    format!(
                        "拨号期间通道状态、会话、代次、上游或有效期已变化（{post_reason}），已阻断旧连接"
                    ),
                    post_dial_now,
                );
                return Err(CoreError::new(
                    "channel_changed_during_dial",
                    "拨号期间会话、策略、代次、归属、上游或有效期已变化，已阻断连接",
                ));
            }
            state.active_flows.insert(
                flow_id.clone(),
                ActiveSocketFlow {
                    flow_id: flow_id.clone(),
                    family: family.into(),
                    session_id: cmd.session_id.clone(),
                    permit_generation: cmd.permit_generation,
                    command_seq: cmd.command_seq,
                    process: process.clone(),
                    client_stream: Some(client_for_state),
                    upstream_stream: Some(upstream_for_state),
                    target_destination: target_destination.to_owned(),
                    aborted: aborted.clone(),
                    close_requested_at: None,
                    close_reason: None,
                },
            );
            Self::push_trace_locked(
                &mut guard,
                flow_id.clone(),
                family.into(),
                cmd.session_id,
                cmd.policy_version,
                cmd.permit_generation,
                cmd.command_seq,
                process.pid,
                process.role,
                ConnectionTracePhase::ForwardingEstablished,
                ChannelEnforcementState::Forwarding,
                format!("已建立经受控上游 {upstream_endpoint} 到 {target_destination} 的转发流"),
                post_dial_now,
            );
        }

        let flow_protocol = match handshake_override {
            Some(true) => "connect",
            Some(false) => "http",
            None => "tcp",
        };
        Ok(SupervisedUpstream {
            stream: upstream_stream,
            flow: Arc::new(FlowCompletion {
                inner: self.inner.clone(),
                publication: self.receipt_publication.clone(),
                family: family.into(), flow_id, process: process.clone(),
                aborted, defer_confirm, _slot: flow_slot,
                protocol: flow_protocol,
                target: target_destination.to_owned(),
                started_at: dial_checked_at,
                started_instant: dial_started_at,
                bytes_up: AtomicU64::new(0),
                bytes_down: AtomicU64::new(0),
            }),
        })
    }

    pub fn traces(&self) -> Result<Vec<ConnectionTraceEvent>> {
        Ok(self.lock()?.traces.clone())
    }

    /// Enforce the earliest lease or socket-close deadline independently of the
    /// supervisor. State writers unpark the worker under the authority lock, so
    /// a change during receipt delivery or immediately before parking is retained.
    pub fn spawn_lease_watchdog<F>(
        self: &Arc<Self>,
        stop: Arc<AtomicBool>,
        mut clock: F,
    ) -> Result<thread::JoinHandle<()>>
    where
        F: FnMut() -> f64 + Send + 'static,
    {
        let enforcer = Arc::clone(self);
        thread::Builder::new()
            .name("channel-lease-watchdog".into())
            .spawn(move || {
                let Ok(mut guard) = enforcer.lock() else { return; };
                guard.lease_watchdog = Some(thread::current());
                drop(guard);
                while !stop.load(Ordering::Acquire) {
                    let Ok(mut guard) = enforcer.lock() else { return; };
                    let mut emitted = Vec::new();
                    let mut wait = None;
                    let mut pf_sync_now = None;
                    let started = Instant::now();
                    if guard.next_deadline().is_some() {
                        let now = guard.execution_now(&mut clock);
                        emitted = Self::enforce_active_deadlines_locked(&mut guard, now, false).unwrap_or_default();
                        if let Ok(mut timeouts) = Self::check_disconnect_timeouts_locked(&mut guard, now) {
                            emitted.append(&mut timeouts);
                        }
                        if !emitted.is_empty() && guard.backend == NetworkBackendKind::PfKernel {
                            pf_sync_now = Some(now);
                        }
                        wait = guard.next_deadline().and_then(|at| Duration::try_from_secs_f64((at - now).max(0.)).ok());
                    }
                    drop(guard);
                    if let Some(sync_at) = pf_sync_now {
                        enforcer.sync_pf_cutoff_if_needed(sync_at);
                    }
                    for receipt in emitted {
                        let _ = enforcer.publish_current_receipt(&receipt);
                    }
                    if let Some(wait) = wait { thread::park_timeout(wait.saturating_sub(started.elapsed())); }
                    else { thread::park(); }
                }
            })
            .map_err(|_| CoreError::new("lease_watchdog_start_failed", "通道租约到期巡检线程无法启动"))
    }

    /// One bidirectional relay, used for actual gateway sockets and the public
    /// stream adapter. Revocation shuts down these very sockets; no intermediate
    /// TCP listener or second copy loop can outlive the tracked flow.
    fn relay_streams(mut client: TunnelStream, mut upstream: SupervisedUpstream) -> Result<()> {
        let handles = client.try_clone().and_then(|client_read|
            upstream.try_clone().map(|upstream_write| (client_read, upstream_write)));
        let (mut client_read, mut upstream_write) = match handles {
            Ok(handles) => handles,
            Err(_) => {
                let _ = client.shutdown(Shutdown::Both);
                let _ = upstream.shutdown(Shutdown::Both);
                return Err(CoreError::new("socket_clone_failed", "转发套接字句柄复制失败"));
            }
        };
        let upload = thread::Builder::new().name("channel-relay-upload".into()).spawn(move || {
            let _ = std::io::copy(&mut client_read, &mut upstream_write);
            let _ = upstream_write.shutdown(Shutdown::Both);
        });
        let upload = match upload {
            Ok(worker) => worker,
            Err(_) => {
                let _ = client.shutdown(Shutdown::Both);
                let _ = upstream.shutdown(Shutdown::Both);
                return Err(CoreError::new("gateway_relay_worker_failed", "网关发送线程无法启动"));
            }
        };
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = upload.join();
        Ok(())
    }

    fn confirm_closed_flow_locked(
        guard: &mut EnforcerInner, family: &str, flow_id: &str,
    ) -> Option<ChannelEnforcementReceipt> {
        let clock_now = guard.clock.as_ref().map(|clock| clock());
        let state = guard.families.get_mut(family)?;
        let now = clock_now.unwrap_or(state.last_updated_at);
        state.last_updated_at = now;
        let removed = state.active_flows.remove(flow_id)?;
        state.terminated_flows_count = state.terminated_flows_count.saturating_add(1);
        if state.active_flows.is_empty()
            && state.enforcement_state == ChannelEnforcementState::Disconnecting
        {
            state.enforcement_state = ChannelEnforcementState::Blocked;
        }
        let current_state = state.enforcement_state;
        if let Some(cmd) = state.command.clone() {
            Self::push_trace_locked(
                guard, flow_id.into(), family.into(), cmd.session_id, cmd.policy_version,
                cmd.permit_generation, cmd.command_seq, removed.process.pid, removed.process.role,
                ConnectionTracePhase::TerminationConfirmed, current_state,
                "底层套接字已关闭并确认断开".into(), now,
            );
        }
        if removed.close_requested_at.is_some() { guard.wake_lease_watchdog(); }
        Self::build_receipt_locked(guard, family, now).ok()
    }

    fn begin_autonomous_revoke_locked(guard: &mut EnforcerInner, family: &str, reason: &str, now: f64) -> Vec<String> {
        if let Some(state) = guard.families.get_mut(family) {
            state.requires_supervisor_revocation = true;
        }
        Self::begin_revoke_locked(guard, family, reason, now)
    }

    fn begin_revoke_locked(
        guard: &mut EnforcerInner,
        family: &str,
        reason: &str,
        now: f64,
    ) -> Vec<String> {
        let Some(state) = guard.families.get_mut(family) else {
            return Vec::new();
        };
        // The executor may tighten enforcement but cannot rewrite the
        // supervisor's versioned command under an unchanged sequence.
        state.local_revoke_reason = Some(reason.into());
        state.last_updated_at = now;
        let mut closing_ids = Vec::new();
        let mut trace_items = Vec::new();
        let cmd_snapshot = state.command.clone();
        for (id, flow) in state.active_flows.iter_mut() {
            closing_ids.push(id.clone());
            flow.aborted.store(true, Ordering::Release);
            if flow.close_requested_at.is_none() {
                flow.close_requested_at = Some(now);
                flow.close_reason = Some(reason.into());
            }
            if let Some(stream) = flow.client_stream.as_ref() {
                let _ = stream.shutdown(Shutdown::Both);
            }
            if let Some(stream) = flow.upstream_stream.as_ref() {
                let _ = stream.shutdown(Shutdown::Both);
            }
            trace_items.push((id.clone(), flow.process.pid, flow.process.role));
        }
        // Critical invariant (Requirement 3): Revoking only issues close
        // requests. If active flows exist, state becomes `Disconnecting`
        // (`正在断开`) and NEVER transitions to `Blocked` until each flow's
        // termination is confirmed!
        if state.active_flows.is_empty() {
            state.enforcement_state = ChannelEnforcementState::Blocked;
        } else {
            state.enforcement_state = ChannelEnforcementState::Disconnecting;
        }
        let current_enf_state = state.enforcement_state;
        if let Some(cmd) = cmd_snapshot {
            for (flow_id, pid, role) in trace_items {
                Self::push_trace_locked(
                    guard,
                    flow_id,
                    family.into(),
                    cmd.session_id.clone(),
                    cmd.policy_version.clone(),
                    cmd.permit_generation,
                    cmd.command_seq,
                    pid,
                    role,
                    ConnectionTracePhase::RevocationRequested,
                    current_enf_state,
                    format!("已发出断开请求（{reason}），等待底层流关闭确认"),
                    now,
                );
            }
        }
        guard.wake_lease_watchdog();
        closing_ids
    }

    fn build_receipt_locked(
        guard: &EnforcerInner,
        family: &str,
        now: f64,
    ) -> Result<ChannelEnforcementReceipt> {
        let state = guard
            .families
            .get(family)
            .ok_or_else(|| CoreError::new("channel_family_unknown", "未找到对应通道状态"))?;
        let Some(cmd) = state.command.as_ref() else {
            return Err(CoreError::new(
                "channel_command_missing",
                "通道尚未接收控制命令",
            ));
        };
        let active_count = state.active_flows.len() as u32;
        let pf_live_containment_verified = !guard.pf_broker_managed
            || guard.backend != NetworkBackendKind::PfKernel
            || cmd.allowed_processes.is_empty()
            || state.pf_suspended;
        let new_connections_blocked = guard.interception_active
            && guard.direct_fallback_blocked
            && pf_live_containment_verified
            && (cmd.permit.state != ChannelPermitState::Permitted
                || state.enforcement_state != ChannelEnforcementState::Forwarding);
        let mut receipt = ChannelEnforcementReceipt {
            family: family.into(),
            session_id: cmd.session_id.clone(),
            policy_version: cmd.policy_version.clone(),
            permit_generation: state.last_permit_generation,
            command_seq: state.last_command_seq,
            executor_boot_id: guard.boot_id.clone(),
            receipt_seq: guard.next_receipt_seq.fetch_add(1, Ordering::Relaxed),
            permit_state: if state.local_revoke_reason.is_some() { ChannelPermitState::Revoked } else { cmd.permit.state },
            enforcement_state: state.enforcement_state,
            interception_active: guard.interception_active,
            local_proxy_ready: guard.local_proxy_ready,
            system_extension_active: false,
            new_connections_blocked,
            active_flows_closed: active_count == 0,
            direct_fallback_blocked: guard.direct_fallback_blocked,
            active_flows_count: active_count,
            terminated_flows_count: state.terminated_flows_count,
            blocked_new_connections: state.blocked_new_connections,
            observed_at: now,
            error_code: state
                .last_error_code
                .clone()
                .or_else(|| state.local_revoke_reason.clone())
                .or_else(|| {
                    if cmd.permit.state == ChannelPermitState::Revoked
                        && !cmd.permit.reason_code.is_empty()
                    {
                        Some(cmd.permit.reason_code.clone())
                    } else {
                        guard.activation_error_code.clone()
                    }
                }),
            backend: cmd.permit.backend,
            vpn_epoch: cmd.permit.vpn_epoch.clone(),
            coverage_scope: cmd.permit.coverage_scope.clone(),
            sandbox_ready: guard.sandbox_ready,
        };
        receipt.backend = NetworkBackendKind::PfKernel;
        receipt.system_extension_active = false;
        receipt.sandbox_ready = false;
        receipt.local_proxy_ready = false;
        receipt.interception_active = guard.interception_active && guard.pf_kernel_ready;
        receipt.direct_fallback_blocked = guard.direct_fallback_blocked && guard.pf_kernel_ready;
        if !receipt.interception_active || !receipt.direct_fallback_blocked {
            receipt.enforcement_state = ChannelEnforcementState::Failed;
            receipt.new_connections_blocked = false;
            if receipt.error_code.is_none() {
                receipt.error_code = Some(
                    guard
                        .activation_error_code
                        .clone()
                        .unwrap_or_else(|| "pf_kernel_backend_not_ready".into()),
                );
            }
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn push_trace_locked(
        guard: &mut EnforcerInner,
        flow_id: String,
        family: String,
        session_id: Option<String>,
        policy_version: PolicyVersion,
        permit_generation: u64,
        command_seq: u64,
        pid: u32,
        role: ProcessRole,
        phase: ConnectionTracePhase,
        enforcement_state: ChannelEnforcementState,
        detail: String,
        observed_at: f64,
    ) {
        Self::push_trace_locked_with_diag(
            guard,
            flow_id,
            family,
            session_id,
            policy_version,
            permit_generation,
            command_seq,
            pid,
            role,
            phase,
            enforcement_state,
            detail,
            observed_at,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_trace_locked_with_diag(
        guard: &mut EnforcerInner,
        flow_id: String,
        family: String,
        session_id: Option<String>,
        policy_version: PolicyVersion,
        permit_generation: u64,
        command_seq: u64,
        pid: u32,
        role: ProcessRole,
        phase: ConnectionTracePhase,
        enforcement_state: ChannelEnforcementState,
        detail: String,
        observed_at: f64,
        emit_diagnostic: bool,
    ) {
        let seq = guard.next_trace_seq;
        guard.next_trace_seq = guard.next_trace_seq.saturating_add(1);
        if guard.traces.len() >= MAX_TRACE_EVENTS {
            let overflow = guard.traces.len() + 1 - MAX_TRACE_EVENTS;
            guard.traces.drain(0..overflow);
        }
        if emit_diagnostic && phase != ConnectionTracePhase::BytesForwarded {
            if let Some(logger) = &guard.diagnostics {
                use crate::channel_diagnostics::{ChannelDiagnostic, DiagnosticFailure};
                // The in-memory detail can contain upstream addresses. Durable
                // history retains structured context, never that free text.
                let failure = guard.families.get(&family).and_then(|f| f.last_error_code.as_ref())
                    .filter(|_| matches!(phase, ConnectionTracePhase::BlockedOnArrival | ConnectionTracePhase::TerminationFailed))
                    .map(|code| DiagnosticFailure::from_error(&CoreError::new(code, "")));
                let stage = serde_json::to_value(&phase).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_else(|| "unknown".into());
                let state = serde_json::to_value(&enforcement_state).ok().and_then(|v| v.as_str().map(str::to_owned));
                logger.record(ChannelDiagnostic {
                    component: "channel_enforcer".into(), stage, executor_boot_id: Some(guard.boot_id.clone()),
                    family: Some(family.clone()), session_id: session_id.clone(), flow_id: Some(flow_id.clone()),
                    policy_version: Some(policy_version.clone()), permit_generation: Some(permit_generation),
                    command_seq: Some(command_seq), event_seq: Some(seq), pid: Some(pid), state, failure,
                    reason_code: guard.families.get(&family).and_then(|f| f.local_revoke_reason.clone()),
                    ..Default::default()
                }, observed_at);
            }
        }
        guard.traces.push(ConnectionTraceEvent {
            seq,
            flow_id,
            family,
            session_id,
            policy_version,
            permit_generation,
            command_seq,
            pid,
            role,
            phase,
            enforcement_state,
            detail,
            observed_at,
        });
    }

    fn publish_current_receipt(&self, prior: &ChannelEnforcementReceipt) -> Result<ChannelEnforcementReceipt> {
        Self::publish_current_receipt_shared(&self.inner, &self.receipt_publication, prior)
    }

    fn publish_current_receipt_shared(
        inner: &Arc<Mutex<EnforcerInner>>,
        publication: &Arc<Mutex<ReceiptPublication>>,
        prior: &ChannelEnforcementReceipt,
    ) -> Result<ChannelEnforcementReceipt> {
        // Asynchronous producers emit through this queue only. Refresh the
        // actual state under the publication order before dispatching.
        let (receipt, dispatch) = {
            let mut publisher = publication.lock().map_err(|_| CoreError::new(
                "receipt_publication_poisoned", "通道回执发布锁不可用"))?;
            let (receipt, sink) = {
                let guard = inner.lock().map_err(|_| CoreError::new(
                    "enforcer_poisoned", "通道执行器状态锁不可用"))?;
                let now = guard.clock.as_ref().map(|clock| clock()).unwrap_or_else(||
                    prior.observed_at.max(guard.families.get(&prior.family)
                        .map(|s| s.last_updated_at).unwrap_or(prior.observed_at)));
                (Self::build_receipt_locked(&guard, &prior.family, now)?, guard.receipt_sink.clone())
            };
            if let Some(sink) = sink { publisher.pending.push_back((receipt.clone(), sink)); }
            let dispatch = !publisher.dispatching && !publisher.pending.is_empty();
            if dispatch { publisher.dispatching = true; }
            (receipt, dispatch)
        };
        if dispatch {
            loop {
                let next = {
                    let mut publisher = publication.lock().map_err(|_| CoreError::new(
                        "receipt_publication_poisoned", "通道回执发布锁不可用"))?;
                    match publisher.pending.pop_front() {
                        Some(item) => Some(item),
                        None => { publisher.dispatching = false; None }
                    }
                };
                let Some((event, sink)) = next else { break };
                // Dispatch in order outside both locks. Reentrant callbacks
                // may read or mutate the enforcer and enqueue the next event.
                sink(event);
            }
        }
        Ok(receipt)
    }

    fn command_content_matches(
        a: &ChannelEnforcementCommand,
        b: &ChannelEnforcementCommand,
    ) -> bool {
        a == b
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, EnforcerInner>> {
        self.inner
            .lock()
            .map_err(|_| CoreError::new("channel_enforcer_lock_poisoned", "通道执行器锁不可用"))
    }
}

impl ChannelEnforcer for LocalTunnelEnforcer {
    fn boot_id(&self) -> Result<String> {
        Ok(self.lock()?.boot_id.clone())
    }

    fn is_ready(&self) -> Result<bool> {
        let guard = self.lock()?;
        if guard.backend == NetworkBackendKind::PfKernel {
            return Ok(guard.interception_active
                && guard.direct_fallback_blocked
                && guard.pf_kernel_ready
                && guard.upstream_healthy);
        }
        let backend_ready = guard.sandbox_ready;
        Ok(guard.interception_active
            && guard.direct_fallback_blocked
            && backend_ready
            && guard.local_proxy_ready
            && guard.upstream_healthy)
    }

    fn apply_command(
        &self,
        command: &ChannelEnforcementCommand,
        now: f64,
    ) -> Result<ChannelEnforcementReceipt> {
        if !command.permit.backend.is_supported() {
            return Err(CoreError::new("legacy_network_backend_removed", "旧网络扩展命令不能在当前受控通道执行"));
        }
        if !command.policy_version.valid() || !command.permit.policy_version.valid() {
            return Err(CoreError::new(
                "invalid_policy_version",
                "拒绝策略版本摘要无效的通道命令",
            ));
        }
        if command.policy_version != command.permit.policy_version {
            return Err(CoreError::new(
                "policy_version_envelope_mismatch",
                "命令策略版本与许可策略版本不一致，已拒绝",
            ));
        }
        let (exec_now, event_store, flushed_summary, is_pf_cmd) = {
            let mut guard = self.lock()?;
            let mut flushed_summary = None;

            // Validate target executor boot_id (`I04`) at the command receiving boundary!
            if let Some(ref target_boot) = command.target_executor_boot_id {
                if target_boot.trim().is_empty() || target_boot != &guard.boot_id {
                    return Err(CoreError::new(
                        "executor_boot_id_mismatch",
                        "拒绝目标执行器 boot_id 不匹配的旧实例或重放命令",
                    ));
                }
            } else if guard.strict_peer_verification {
                return Err(CoreError::new(
                    "executor_boot_id_missing",
                    "生产模式通道命令必须绑定目标执行器 boot_id",
                ));
            }

            // Validate generation, sequence, session, and per-family policy
            // BEFORE modifying `last_wall_now`, `current_policy`, or family state!
            if let Some(existing) = guard.families.get(&command.family) {
                if command.permit_generation < existing.last_permit_generation
                    || command.command_seq < existing.last_command_seq
                    || (command.permit_generation > existing.last_permit_generation
                        && command.command_seq == existing.last_command_seq)
                {
                    return Err(CoreError::new(
                        "stale_or_out_of_order_command",
                        "拒绝旧代次或乱序的通道控制命令",
                    ));
                }
                if command.permit_generation == existing.last_permit_generation
                    && command.command_seq == existing.last_command_seq
                {
                    if let Some(prev_cmd) = existing.command.as_ref() {
                        if Self::command_content_matches(prev_cmd, command) {
                            let existing_receipt = Self::build_receipt_locked(
                                &guard,
                                &command.family,
                                existing.last_updated_at,
                            )?;
                            return Ok(existing_receipt);
                        }
                    }
                    return Err(CoreError::new(
                        "conflicting_command_seq",
                        "拒绝同序号但内容冲突的通道控制命令",
                    ));
                }
                if existing
                    .command
                    .as_ref()
                    .is_some_and(|prev| prev.session_id != command.session_id)
                    && command.permit_generation <= existing.last_permit_generation
                {
                    return Err(CoreError::new(
                        "stale_session_command",
                        "会话切换必须递增许可代次",
                    ));
                }
                // Requirement 6 (逐家族比较旧命令策略版本): Compare against THIS
                // family's own previous command policy version, not just global
                // `guard.current_policy`!
                if existing
                    .command
                    .as_ref()
                    .is_some_and(|prev| prev.policy_version != command.policy_version)
                    && command.permit_generation <= existing.last_permit_generation
                {
                    return Err(CoreError::new(
                        "stale_policy_generation_command",
                        "策略版本变更必须递增许可代次",
                    ));
                }
            }

            // The command's issued_at and valid_until remain immutable. Only
            // this execution sample can be compared with the watchdog's.
            let now = guard.execution_now(|| now);
            let clock_rolled_back = guard.last_wall_now.is_some_and(|prev_wall|
                now + agent_watch_core::channel::CLOCK_ROLLBACK_TOLERANCE_SECONDS < prev_wall);
            if clock_rolled_back {
                let others: Vec<String> = guard.families.keys()
                    .filter(|family| *family != &command.family).cloned().collect();
                for family in others {
                    Self::begin_autonomous_revoke_locked(&mut guard, &family, "clock_rollback_detected", now);
                }
            }
            guard.last_wall_now = Some(now);
            guard.current_policy = Some(command.policy_version.clone());

            let interception_active = guard.interception_active && guard.direct_fallback_blocked;
            let upstream_healthy = guard.upstream_healthy;
            // Compare `policy_version` per-family against `state.command` so
            // updating family #1 ("claude") never masks `policy_changed` for
            // family #2 ("openai")!
            let (policy_changed, session_changed, has_active_flows) = {
                let state = guard
                    .families
                    .entry(command.family.clone())
                    .or_insert_with(|| FamilyEnforcerState::new(now));
                let policy_changed = state
                    .command
                    .as_ref()
                    .is_some_and(|prev| prev.policy_version != command.policy_version);
                let session_changed = state
                    .command
                    .as_ref()
                    .is_some_and(|prev| prev.session_id != command.session_id);
                state.last_permit_generation = command.permit_generation;
                state.last_command_seq = command.command_seq;
                state.command = Some(command.clone());
                if command.permit.state == ChannelPermitState::Revoked {
                    state.requires_supervisor_revocation = false;
                }
                if !state.requires_supervisor_revocation { state.local_revoke_reason = None; }
                state.last_updated_at = now;
                (
                    policy_changed,
                    session_changed,
                    !state.active_flows.is_empty(),
                )
            };

            let (effective_state, effective_reason) = command
                .permit
                .effective_state_with_clock(now, None, false, &command.policy_version);
            let revocation_reason = if command.permit.state == ChannelPermitState::Revoked {
                command.permit.reason_code.as_str()
            } else {
                effective_reason
            };

            let activation_error = guard
                .activation_error_code
                .clone()
                .unwrap_or_else(|| "interception_inactive_direct_leak_risk".into());

            if clock_rolled_back {
                if command.permit.state == ChannelPermitState::Revoked {
                    Self::begin_revoke_locked(&mut guard, &command.family, "clock_rollback_detected", now);
                } else {
                    Self::begin_autonomous_revoke_locked(&mut guard, &command.family, "clock_rollback_detected", now);
                }
            } else if !interception_active {
                if let Some(state) = guard.families.get_mut(&command.family) {
                    if activation_error == "guard_disabled" {
                        state.enforcement_state = ChannelEnforcementState::PendingVerification;
                        state.last_error_code = None;
                    } else {
                        state.enforcement_state = ChannelEnforcementState::Failed;
                        state.last_error_code = Some(activation_error);
                    }
                }
            } else if guard.families.get(&command.family).is_some_and(|s| s.requires_supervisor_revocation) {
                let reason = guard.families[&command.family].local_revoke_reason.clone()
                    .unwrap_or_else(|| "executor_autonomous_cutoff".into());
                Self::begin_revoke_locked(&mut guard, &command.family, &reason, now);
            } else if !upstream_healthy {
                Self::begin_autonomous_revoke_locked(
                    &mut guard,
                    &command.family,
                    "tag_upstream_unhealthy",
                    now,
                );
            } else if command.permit.state == ChannelPermitState::Permitted
                && effective_state == ChannelPermitState::Revoked
            {
                Self::begin_autonomous_revoke_locked(&mut guard, &command.family, effective_reason, now);
            } else if policy_changed || session_changed {
                // Any active flows from a previous policy or previous session must
                // be closed before the new state can be considered clean.
                if effective_state == ChannelPermitState::Permitted {
                    if has_active_flows {
                        Self::begin_revoke_locked(
                            &mut guard,
                            &command.family,
                            "policy_or_session_transition",
                            now,
                        );
                    } else if let Some(state) = guard.families.get_mut(&command.family) {
                        state.enforcement_state = ChannelEnforcementState::Forwarding;
                        state.last_error_code = None;
                        flushed_summary = state
                            .block_window
                            .take()
                            .map(|w| (command.family.clone(), w.into_summary(now), now));
                    }
                } else if effective_state == ChannelPermitState::PendingVerification
                    && !has_active_flows
                {
                    if let Some(state) = guard.families.get_mut(&command.family) {
                        state.enforcement_state = ChannelEnforcementState::PendingVerification;
                        state.last_error_code = None;
                    }
                } else {
                    Self::begin_revoke_locked(&mut guard, &command.family, revocation_reason, now);
                }
            } else {
                match effective_state {
                    ChannelPermitState::Permitted => {
                        if let Some(state) = guard.families.get_mut(&command.family) {
                            state.enforcement_state = ChannelEnforcementState::Forwarding;
                            state.last_error_code = None;
                            flushed_summary = state
                                .block_window
                                .take()
                                .map(|w| (command.family.clone(), w.into_summary(now), now));
                        }
                    }
                    ChannelPermitState::PendingVerification => {
                        if !has_active_flows {
                            if let Some(state) = guard.families.get_mut(&command.family) {
                                state.enforcement_state =
                                    ChannelEnforcementState::PendingVerification;
                            }
                        } else {
                            Self::begin_revoke_locked(
                                &mut guard,
                                &command.family,
                                "pending_verification_hold",
                                now,
                            );
                        }
                    }
                    ChannelPermitState::Revoked => {
                        Self::begin_revoke_locked(
                            &mut guard,
                            &command.family,
                            revocation_reason,
                            now,
                        );
                    }
                }
            }
            guard.wake_lease_watchdog();
            let event_store = guard.event_store.clone();
            let is_pf_cmd =
                command.permit.backend == NetworkBackendKind::PfKernel || guard.backend == NetworkBackendKind::PfKernel;
            (now, event_store, flushed_summary, is_pf_cmd)
        };
        Self::emit_gateway_block_summary(event_store.as_ref(), flushed_summary);
        if is_pf_cmd {
            self.enforce_pf_family_containment(&command.family, exec_now);
            self.sync_pf_cutoff_if_needed(exec_now);
        }
        let receipt = {
            let guard = self.lock()?;
            Self::build_receipt_locked(&guard, &command.family, exec_now)?
        };
        // The caller ingests this result inline. Only autonomous executor
        // transitions go through the event sink.
        Ok(receipt)
    }

    fn receipt_for(&self, family: &str, now: f64) -> Result<Option<ChannelEnforcementReceipt>> {
        let guard = self.lock()?;
        if !guard.families.contains_key(family)
            || guard
                .families
                .get(family)
                .is_none_or(|s| s.command.is_none())
        {
            return Ok(None);
        }
        let now = guard.execution_now(|| now);
        Ok(Some(Self::build_receipt_locked(&guard, family, now)?))
    }

    fn confirm_unaffected_policy_version(
        &self,
        family: &str,
        policy_version: &PolicyVersion,
    ) -> Result<()> {
        if !policy_version.valid() {
            return Ok(());
        }
        let mut guard = self.lock()?;
        guard.current_policy = Some(policy_version.clone());
        if let Some(fam_state) = guard.families.get_mut(family) {
            if let Some(ref mut cmd) = fam_state.command {
                cmd.policy_version = policy_version.clone();
                cmd.permit.policy_version = policy_version.clone();
            }
        }
        Ok(())
    }

    fn enforce_active_deadlines(
        &self,
        now: f64,
        woke_from_sleep: bool,
    ) -> Result<Vec<ChannelEnforcementReceipt>> {
        let (mut receipts, is_pf, exec_now) = {
            let mut guard = self.lock()?;
            let now = guard.execution_now(|| now);
            let is_pf = guard.backend == NetworkBackendKind::PfKernel;
            let initial = Self::enforce_active_deadlines_locked(&mut guard, now, woke_from_sleep)?;
            (initial, is_pf, now)
        };
        if is_pf && !receipts.is_empty() {
            self.sync_pf_cutoff_if_needed(exec_now);
            let guard = self.lock()?;
            receipts = receipts
                .into_iter()
                .filter_map(|r| Self::build_receipt_locked(&guard, &r.family, exec_now).ok())
                .collect();
        }
        Ok(receipts)
    }

    fn local_proxy_port(&self) -> Option<u16> {
        let guard = self.lock().ok()?;
        guard.local_listener_addr.as_ref().and_then(|addr| {
            addr.split(':').last()?.parse::<u16>().ok()
        })
    }
}

impl LocalTunnelEnforcer {
    fn enforce_active_deadlines_locked(
        guard: &mut EnforcerInner,
        now: f64,
        woke_from_sleep: bool,
    ) -> Result<Vec<ChannelEnforcementReceipt>> {
        let last_wall = guard.last_wall_now.replace(now);
        let expired: Vec<_> = guard.families.iter().filter_map(|(family, state)| {
            let cmd = state.lease_to_check()?;
            let (effective, reason) = cmd.permit.effective_state_with_clock(now, last_wall, woke_from_sleep, &cmd.policy_version);
            (effective == ChannelPermitState::Revoked).then(|| (family.clone(), reason))
        }).collect();
        let mut updated = Vec::new();
        for (family, reason) in expired {
            Self::begin_autonomous_revoke_locked(guard, &family, reason, now);
            updated.push(Self::build_receipt_locked(guard, &family, now)?);
        }
        Ok(updated)
    }
}

static PRODUCTION_ENFORCERS: std::sync::OnceLock<
    Mutex<BTreeMap<std::path::PathBuf, Arc<LocalTunnelEnforcer>>>,
> = std::sync::OnceLock::new();

fn enforcer_registry() -> &'static Mutex<BTreeMap<std::path::PathBuf, Arc<LocalTunnelEnforcer>>> {
    PRODUCTION_ENFORCERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn register_production_enforcer(
    watch_dir: &std::path::Path,
    enforcer: Arc<LocalTunnelEnforcer>,
) {
    if let Ok(mut guard) = enforcer_registry().lock() {
        guard.insert(watch_dir.to_path_buf(), enforcer);
    }
}

pub fn registered_production_enforcer(
    watch_dir: &std::path::Path,
) -> Option<Arc<LocalTunnelEnforcer>> {
    enforcer_registry()
        .lock()
        .ok()
        .and_then(|guard| guard.get(watch_dir).cloned())
}

pub fn unregister_production_enforcer(watch_dir: &std::path::Path) {
    if let Ok(mut guard) = enforcer_registry().lock() {
        guard.remove(watch_dir);
    }
}

impl LocalTunnelEnforcer {
    /// Snapshot active two-hop TCP mappings (client -> gateway -> upstream proxy)
    /// without blocking forwarding or performing network I/O.
    pub fn active_gateway_hops(
        &self,
        gateway_pid: u32,
        gateway_start: Option<f64>,
    ) -> Vec<agent_watch_core::tag_flow::ControlledGatewayHop> {
        let format_addr = |addr: SocketAddr| -> (String, u16) {
            let ip = match addr.ip() {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.to_string())
                    .unwrap_or_else(|| v6.to_string()),
                ip => ip.to_string(),
            };
            (ip, addr.port())
        };
        let Ok(guard) = self.lock() else {
            return Vec::new();
        };
        let mut hops = Vec::new();
        for family in guard.families.values() {
            for active in family.active_flows.values() {
                if active.aborted.load(Ordering::Acquire) {
                    continue;
                }
                let (Some(client), Some(upstream)) =
                    (active.client_stream.as_ref(), active.upstream_stream.as_ref())
                else {
                    continue;
                };
                let (Ok(client_local), Ok(gateway_listen), Ok(upstream_local), Ok(upstream_peer)) = (
                    client.peer_addr(),
                    client.local_addr(),
                    upstream.local_addr(),
                    upstream.peer_addr(),
                ) else {
                    continue;
                };
                hops.push(agent_watch_core::tag_flow::ControlledGatewayHop {
                    client_pid: active.process.pid,
                    client_local: format_addr(client_local),
                    gateway_listen: format_addr(gateway_listen),
                    gateway_pid,
                    gateway_start,
                    upstream_local: format_addr(upstream_local),
                    upstream_peer: format_addr(upstream_peer),
                    target_destination: (!active.target_destination.is_empty())
                        .then(|| active.target_destination.clone()),
                });
            }
        }
        hops
    }

    pub fn publish_protocol_coverage(&self, store: &crate::storage::StateStore) -> Result<()> {
        let path = store.paths.watch().join("state/channel-protocol-coverage.json");
        let boundaries = self.protocol_coverage_boundaries();
        {
            let cached = self
                .last_protocol_coverage
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cached
                .as_ref()
                .is_some_and(|(prev_path, prev_val)| prev_path == &path && prev_val == &boundaries)
                && path.is_file()
            {
                return Ok(());
            }
        }
        let _lock = store.lock("channel-protocol-coverage", None)?;
        store.atomic_ephemeral_json(&path, &boundaries)?;
        *self
            .last_protocol_coverage
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((path, boundaries));
        Ok(())
    }
    pub fn protocol_coverage_boundaries(&self) -> serde_json::Value {
        let ready = self.is_ready().unwrap_or(false);
        let (backend, pf_ready, pf_utun, proxy_addr) = self
            .lock()
            .map(|g| {
                (
                    g.backend,
                    g.pf_kernel_ready,
                    g.pf_vpn_utun.clone(),
                    g.local_listener_addr.clone(),
                )
            })
            .unwrap_or((NetworkBackendKind::PfKernel, false, None, None));
        let _ = (backend, proxy_addr);
        json!({
            "backend": "pf_kernel",
            "coverage_scope": "kernel_uid_all_processes",
            "enforcer_ready": ready,
            "pf_kernel_ready": pf_ready,
            "vpn_utun": pf_utun,
            "local_proxy_ready": false,
            "sandbox_ready": false,
            "local_proxy_addr": serde_json::Value::Null,
            "tcp_ipv4": {"disposition": "verified_utun_only_or_kernel_drop"},
            "tcp_ipv6": {"disposition": "verified_utun_only_or_kernel_drop"},
            "udp_quic": {"disposition": "verified_utun_native_forwarding"},
            "dns": {"disposition": "non_root_physical_nic_dns_mdns_blocked_above_lan"},
            "unmanaged_processes": {"disposition": "covered_by_kernel_uid_anchor"}
        })
    }
}

#[cfg(test)]
mod control_rpc_contracts {
    use super::*;

    fn publication_command() -> ChannelEnforcementCommand {
        use agent_watch_core::channel::ChannelPermit;
        let policy = PolicyVersion { policy_digest: "publication".into(), guard_policy_digest: "publication-guard".into() };
        ChannelEnforcementCommand {
            family: "claude".into(), session_id: Some("publication-session".into()),
            policy_version: policy.clone(), permit_generation: 1, command_seq: 1,
            target_executor_boot_id: Some("publication-boot".into()),
            upstream_endpoint: "127.0.0.1:17890".into(), issued_at: 100.,
            allowed_processes: vec![BoundProcessToken::with_system_identity(1234, 501, 50, 1, ProcessRole::Cli)
                .with_audit_token([501, 501, 20, 501, 20, 1234, 0, 9])],
            permit: ChannelPermit {
                family: "claude".into(), session_id: Some("publication-session".into()),
                policy_version: policy, permit_generation: 1, command_seq: 1,
                state: ChannelPermitState::Permitted, reason_code: "fixture".into(),
                issued_at: 100., valid_until: 200., context_id: Some("fixture".into()),
                baseline_ip: Some("1.1.1.1".into()), members: vec![],
                backend: NetworkBackendKind::PfKernel, vpn_epoch: None, coverage_scope: None,
            },
        }
    }

    fn clock_fixture() -> (Arc<LocalTunnelEnforcer>, Arc<AtomicU64>) {
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        let millis = Arc::new(AtomicU64::new(100_000));
        let read_clock = millis.clone();
        enforcer
            .set_clock(move || read_clock.load(Ordering::Acquire) as f64 / 1000.)
            .unwrap();
        (enforcer, millis)
    }

    fn open_clock_fixture_flow(
        enforcer: &LocalTunnelEnforcer,
        command: &ChannelEnforcementCommand,
    ) -> (TunnelStream, UnixStream) {
        let (upstream, peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let upstream = Mutex::new(Some(upstream));
        enforcer
            .set_upstream_connector(move |_| Ok(TunnelStream::Unix(upstream.lock().unwrap().take().unwrap())))
            .unwrap();
        let (_, client) = enforcer
            .connect_supervised_tcp(&command.family, &command.allowed_processes[0], 100.)
            .unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (client, peer)
    }

    fn check_same_socket(client: &mut TunnelStream, peer: &mut UnixStream, data: u8) {
        let mut byte = [0];
        client.write_all(&[data]).unwrap();
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [data]);
        peer.write_all(&byte).unwrap();
        client.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [data]);
    }

    #[test]
    fn watchdog_parks_without_a_lease_and_rearms_on_renewal() {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        let (sampled, samples) = channel();
        let handle = enforcer.spawn_lease_watchdog(stop.clone(), move || {
            sampled.send(()).unwrap();
            100. + start.elapsed().as_secs_f64()
        }).unwrap();
        assert_eq!(samples.recv_timeout(Duration::from_millis(320)), Err(RecvTimeoutError::Timeout));

        let (sent, receipts) = channel();
        enforcer.set_receipt_event_sink(move |r| { let _ = sent.send(r); }).unwrap();
        let mut cmd = publication_command();
        let now = 100. + start.elapsed().as_secs_f64();
        cmd.permit.valid_until = now + 0.5;
        enforcer.apply_command(&cmd, now).unwrap();
        samples.recv_timeout(Duration::from_secs(1)).expect("a new command wakes the idle executor");
        cmd.command_seq += 1;
        cmd.permit.command_seq = cmd.command_seq;
        cmd.permit.valid_until += 0.5;
        enforcer.apply_command(&cmd, now).unwrap();
        samples.recv_timeout(Duration::from_secs(1)).expect("renewal wakes the old deadline");
        assert!(matches!(receipts.recv_timeout(Duration::from_millis(550)), Err(RecvTimeoutError::Timeout)));
        let receipt = receipts.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(receipt.command_seq, cmd.command_seq);
        assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Blocked);
        assert!(receipt.observed_at >= cmd.permit.valid_until);
        stop.store(true, Ordering::Release);
        handle.thread().unpark();
        handle.join().unwrap();
    }

    #[test]
    fn watchdog_waits_for_the_original_disconnect_confirmation_deadline() {
        use std::sync::mpsc::channel;
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        enforcer.set_defer_auto_flow_confirm(true).unwrap();
        enforcer.lock().unwrap().disconnect_timeout_seconds = 0.15;
        let cmd = publication_command();
        enforcer.apply_command(&cmd, 100.).unwrap();
        let (_client, _peer) = open_clock_fixture_flow(&enforcer, &cmd);
        let stop = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        let handle = enforcer.spawn_lease_watchdog(stop.clone(), move || 100. + start.elapsed().as_secs_f64()).unwrap();
        let (sent, receipts) = channel();
        enforcer.set_receipt_event_sink(move |r| { let _ = sent.send(r); }).unwrap();
        let closing = enforcer.revoke_family("claude", "test_revoke", 100.).unwrap().unwrap();
        assert_eq!(closing.enforcement_state, ChannelEnforcementState::Disconnecting);
        let failed = loop {
            let receipt = receipts.recv_timeout(Duration::from_secs(2)).unwrap();
            if receipt.enforcement_state == ChannelEnforcementState::Failed { break receipt; }
        };
        assert_eq!(failed.error_code.as_deref(), Some("flow_termination_timeout"));
        assert!(failed.observed_at >= 100.15);
        assert!(!failed.active_flows_closed);
        assert_eq!(failed.active_flows_count, 1);
        stop.store(true, Ordering::Release);
        handle.thread().unpark();
        handle.join().unwrap();
    }

    #[test]
    fn delayed_command_after_watchdog_preserves_other_live_channel() {
        use std::sync::mpsc;

        let (enforcer, clock) = clock_fixture();
        let claude = publication_command();
        let mut openai = publication_command();
        openai.family = "openai".into();
        openai.permit.family = openai.family.clone();
        enforcer.apply_command(&claude, 100.).unwrap();
        enforcer.apply_command(&openai, 100.).unwrap();
        let (mut client, mut peer) = open_clock_fixture_flow(&enforcer, &openai);
        check_same_socket(&mut client, &mut peer, b'a');

        clock.store(101_000, Ordering::Release);
        let mut delayed = claude;
        delayed.issued_at = 101.;
        delayed.command_seq += 1;
        delayed.permit.issued_at = delayed.issued_at;
        delayed.permit.command_seq = delayed.command_seq;
        delayed.permit.state = ChannelPermitState::Revoked;
        delayed.permit.reason_code = "channel_inventory_incomplete".into();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker_enforcer = enforcer.clone();
        let original_command = delayed.clone();
        let worker = thread::spawn(move || {
            ready_tx.send(delayed.issued_at).unwrap();
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            worker_enforcer.apply_command(&delayed, 101.).unwrap()
        });
        assert_eq!(ready_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 101.);
        clock.store(101_125, Ordering::Release);
        assert!(enforcer.enforce_active_deadlines(101.125, false).unwrap().is_empty());
        assert_eq!(enforcer.lock().unwrap().last_wall_now, Some(101.125));
        release_tx.send(()).unwrap();
        let revoked = worker.join().unwrap();
        let other = enforcer.receipt_for("openai", 101.125).unwrap().unwrap();
        println!("{}", json!({
            "issued_at": original_command.issued_at, "watchdog_at": 101.125,
            "claude": revoked, "openai": other
        }));
        assert_eq!(other.enforcement_state, ChannelEnforcementState::Forwarding);
        assert_eq!(other.command_seq, openai.command_seq);
        assert_eq!(other.active_flows_count, 1);
        assert!(other.error_code.is_none());
        assert_eq!(revoked.enforcement_state, ChannelEnforcementState::Blocked);
        assert_eq!(revoked.observed_at, 101.125);
        assert_eq!(enforcer.lock().unwrap().last_wall_now, Some(101.125));
        check_same_socket(&mut client, &mut peer, b'b');
        let guard = enforcer.lock().unwrap();
        assert_eq!(guard.families["claude"].command.as_ref(), Some(&original_command));
        assert_eq!(guard.families["openai"].command.as_ref(), Some(&openai));
        println!("OpenAI original socket exchanged data after Claude revocation; command deadlines unchanged");
    }

    #[test]
    fn executor_clock_detects_rollback_and_expiry_at_application() {
        for (last_sample, actual, reason) in [
            (101_000, 101_125, "permit_lease_expired"),
            (101_375, 101_125, "clock_rollback_detected"),
        ] {
            let (enforcer, clock) = clock_fixture();
            let initial = publication_command();
            enforcer.apply_command(&initial, 100.).unwrap();
            let (mut client, mut peer) = open_clock_fixture_flow(&enforcer, &initial);
            check_same_socket(&mut client, &mut peer, b'x');
            clock.store(last_sample, Ordering::Release);
            enforcer.enforce_active_deadlines(last_sample as f64 / 1000., false).unwrap();

            // Both queued renewals looked timely when issued. Only the actual
            // execution sample can distinguish expiry from a wall clock drop.
            let mut pending = initial.clone();
            pending.issued_at = 101.;
            pending.permit.issued_at = 101.;
            pending.permit.valid_until = if reason == "permit_lease_expired" { 101.125 } else { 200. };
            pending.command_seq += 1;
            pending.permit.command_seq = pending.command_seq;
            clock.store(actual, Ordering::Release);
            let receipt = enforcer.apply_command(&pending, last_sample as f64 / 1000.).unwrap();
            println!("{}", json!({
                "watchdog_millis": last_sample, "execution_millis": actual,
                "valid_until": pending.permit.valid_until, "expected": reason, "receipt": receipt,
            }));
            assert_eq!(receipt.permit_state, ChannelPermitState::Revoked);
            assert_eq!(receipt.error_code.as_deref(), Some(reason));
            assert_eq!(receipt.observed_at, actual as f64 / 1000.);
            assert!(receipt.new_connections_blocked);
            assert_eq!(client.read(&mut [0]).unwrap(), 0);
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            assert!(enforcer.connect_supervised_tcp("claude", &initial.allowed_processes[0], 101.).is_err());
            assert_eq!(enforcer.lock().unwrap().families["claude"].command.as_ref(), Some(&pending));
            println!("{reason}: actual EOF at both ends, reconnect refused, original deadline retained");
        }
    }

    #[test]
    fn delayed_disconnect_publication_cannot_overwrite_confirmed_socket_closure() {
        use std::sync::mpsc;
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        enforcer.set_defer_auto_flow_confirm(true).unwrap();
        enforcer.set_clock(|| 101.).unwrap();
        let (event_tx, event_rx) = mpsc::channel();
        enforcer.set_receipt_event_sink(move |r| { event_tx.send(r).unwrap(); }).unwrap();
        let (upstream, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let upstream = Mutex::new(Some(upstream));
        enforcer.set_upstream_connector(move |_| Ok(TunnelStream::Unix(upstream.lock().unwrap().take().unwrap()))).unwrap();
        let command = publication_command();
        enforcer.apply_command(&command, 100.).unwrap();
        let (flow, mut client) = enforcer.connect_supervised_tcp("claude", &command.allowed_processes[0], 101.).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(b"p").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'p']);
        let old = enforcer.revoke_family("claude", "fixture_cutoff", 101.).unwrap().unwrap();
        assert_eq!(old.enforcement_state, ChannelEnforcementState::Disconnecting);
        assert_eq!(old.active_flows_count, 1);
        assert!(!old.active_flows_closed);
        assert_eq!(client.read(&mut byte).unwrap(), 0, "real client must reach EOF before closure confirmation");
        assert_eq!(peer.read(&mut byte).unwrap(), 0, "real upstream must reach EOF too");

        let (release_tx, release_rx) = mpsc::channel();
        let late_enforcer = enforcer.clone();
        let delayed = thread::spawn(move || {
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            late_enforcer.publish_current_receipt(&old).unwrap()
        });
        let confirmed = enforcer.confirm_flow_terminated("claude", &flow, 101.).unwrap().unwrap();
        assert!(confirmed.active_flows_closed);
        release_tx.send(()).unwrap();
        let late = delayed.join().unwrap();
        assert_eq!(late.enforcement_state, ChannelEnforcementState::Blocked);
        assert!(late.active_flows_closed);
        let events: Vec<_> = event_rx.try_iter().collect();
        let terminal = events.iter().position(|r| r.enforcement_state == ChannelEnforcementState::Blocked).unwrap();
        assert!(events[terminal..].iter().all(|r| r.active_flows_closed && r.active_flows_count == 0));
    }

    #[test]
    fn receipt_callback_can_reenter_without_deadlock_or_notification_reordering() {
        use std::sync::mpsc;
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        let weak = Arc::downgrade(&enforcer);
        let first = AtomicBool::new(true);
        let (event_tx, event_rx) = mpsc::channel();
        enforcer.set_receipt_event_sink(move |receipt| {
            event_tx.send(receipt).unwrap();
            let enforcer = weak.upgrade().unwrap();
            assert!(enforcer.receipt_for("claude", 101.).unwrap().is_some());
            if first.swap(false, Ordering::AcqRel) {
                enforcer.revoke_family("claude", "reentrant_fixture", 101.).unwrap();
            }
        }).unwrap();
        let applied = enforcer.apply_command(&publication_command(), 100.).unwrap();
        assert!(event_rx.try_recv().is_err(), "command result must not also enter the event queue");
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || { done_tx.send(enforcer.publish_current_receipt(&applied)).unwrap(); });
        done_rx.recv_timeout(Duration::from_secs(2)).expect("sink mutation must not deadlock publication").unwrap();
        worker.join().unwrap();
        let events: Vec<_> = event_rx.try_iter().collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].enforcement_state, ChannelEnforcementState::Forwarding);
        assert_eq!(events[1].enforcement_state, ChannelEnforcementState::Blocked);
    }

    #[test]
    fn receipt_publication_reports_the_real_clock_even_when_it_moves_backwards() {
        let enforcer = LocalTunnelEnforcer::new("publication-boot");
        enforcer.activate_interception(100.).unwrap();
        let old = enforcer.apply_command(&publication_command(), 100.).unwrap();
        enforcer.set_clock(|| 90.).unwrap();
        let published = enforcer.publish_current_receipt(&old).unwrap();
        assert_eq!(published.observed_at, 90., "a queued receipt cannot conceal clock rollback with max(old_time)");
        let refreshed = enforcer.receipt_for("claude", 110.).unwrap().unwrap();
        assert_eq!(refreshed.observed_at, 90., "refresh must sample the executor clock, not the caller's later time");
    }

    #[test]
    fn gateway_request_deadline_is_not_renewed_by_partial_reads() {
        let (writer, reader) = UnixStream::pair().unwrap();
        let mut stream = TunnelStream::Unix(reader);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(100);
        let sending = thread::spawn(move || {
            let mut writer = writer;
            for _ in 0..16 {
                if writer.write_all(b".").is_err() { break; }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let mut reader = RequestReader { stream: &mut stream, deadline };
        let mut bytes = [0; 16];
        let error = reader.read_exact(&mut bytes).unwrap_err();
        assert!(matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock), "{error}");
        assert!(bytes.iter().filter(|&&byte| byte == b'.').count() < bytes.len());
        let _ = stream.shutdown(Shutdown::Both);
        sending.join().unwrap();
        println!("partial bytes did not extend the 100 ms absolute request deadline");
    }

    #[test]
    fn gateway_denies_unattributed_body_and_preserves_owned_flow_at_capacity() {
        use crate::gateway_budget::Limits;
        let mut enforcer = LocalTunnelEnforcer::new("publication-boot");
        enforcer.gateway_budget = Arc::new(GatewayBudget::with_limits(Limits {
            connections: 1, unattributed: 1, bytes: 8, bytes_per_source: 8, ..Limits::default()
        }));
        let enforcer = Arc::new(enforcer);
        enforcer.activate_interception(100.).unwrap();
        enforcer.set_clock(|| 100.).unwrap();
        let command = publication_command();
        enforcer.apply_command(&command, 100.).unwrap();
        let token = command.allowed_processes[0].clone();
        let allowed = Arc::new(AtomicBool::new(false));
        let fixture_peer = allowed.clone();
        enforcer.set_accepted_connection_attributor(move |_ctx|
            fixture_peer.load(Ordering::Acquire).then(|| ("claude".into(), token.clone()))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, listener) = enforcer.start_local_proxy_listener("127.0.0.1:0", stop.clone(), 100.).unwrap();
        struct Listener(Arc<AtomicBool>, Option<agent_watch_system::ListenerWorker>);
        impl Drop for Listener {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
                let _ = self.1.take().unwrap().join();
            }
        }
        let _listener = Listener(stop, Some(listener));
        let socket = || {
            let stream = TcpStream::connect(addr).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            stream
        };
        let wait_for_release = || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while enforcer.gateway_budget.connections_in_use() != 0 {
                assert!(Instant::now() < deadline, "connection admission slot did not return");
                thread::sleep(Duration::from_millis(5));
            }
        };
        let response = |stream: &mut TcpStream| {
            let mut header = Vec::new();
            while header.len() < 16384 && !header.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                stream.read_exact(&mut b).unwrap();
                header.extend_from_slice(&b);
            }
            header
        };
        let mut unverified = socket();
        assert!(response(&mut unverified).starts_with(b"HTTP/1.1 403"), "reject before waiting for any request bytes");
        wait_for_release();
        allowed.store(true, Ordering::Release);
        let mut oversized = socket();
        write!(oversized, "POST http://127.0.0.1:17890/ HTTP/1.1\r\nHost: 127.0.0.1:17890\r\nContent-Length: {MAX_HTTP_BODY_BYTES}\r\n\r\n").unwrap();
        assert!(response(&mut oversized).starts_with(b"HTTP/1.1 503"), "reject over-budget body before waiting for bytes");
        wait_for_release();
        let mut chunked = socket();
        chunked.write_all(b"POST http://127.0.0.1:17890/ HTTP/1.1\r\nHost: 127.0.0.1:17890\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n").unwrap();
        assert!(response(&mut chunked).starts_with(b"HTTP/1.1 503"), "reject over-budget chunk before waiting for data");
        wait_for_release();

        let (upstream, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let upstream = Mutex::new(Some(upstream));
        enforcer.set_upstream_connector(move |_| Ok(TunnelStream::Unix(upstream.lock().unwrap().take().unwrap()))).unwrap();
        let connect = b"CONNECT 127.0.0.1:17890 HTTP/1.1\r\nHost: 127.0.0.1:17890\r\n\r\n";
        let mut owned = socket();
        owned.write_all(connect).unwrap();
        assert!(response(&mut owned).starts_with(b"HTTP/1.1 200"));
        let mut excess = socket();
        assert_eq!(excess.read(&mut [0]).unwrap(), 0, "admission closes excess sockets without a worker");
        assert_eq!(enforcer.gateway_budget.connections_in_use(), 1);
        let mut byte = [0];
        owned.write_all(b"a").unwrap();
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");
        peer.write_all(b"b").unwrap();
        owned.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"b");

        enforcer.revoke_family("claude", "fixture_cutoff", 100.).unwrap();
        assert_eq!(owned.read(&mut byte).unwrap(), 0);
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
        wait_for_release();
        let mut reconnect = socket();
        reconnect.write_all(connect).unwrap();
        assert!(response(&mut reconnect).starts_with(b"HTTP/1.1 502"));
        wait_for_release();
        println!("403 before headers, 503 before over-budget fixed or chunked body, live socket worked until true EOF, reconnect 502");
    }

    #[test]
    fn revoke_closes_the_actual_ingress_without_waiting_for_the_gateway_writer() {
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        enforcer.set_clock(|| 100.).unwrap();
        let command = publication_command();
        enforcer.apply_command(&command, 100.).unwrap();
        let (upstream, mut peer) = UnixStream::pair().unwrap();
        let upstream = Mutex::new(Some(upstream));
        enforcer.set_upstream_connector(move |_| Ok(TunnelStream::Unix(upstream.lock().unwrap().take().unwrap()))).unwrap();
        let (ingress, mut client) = UnixStream::pair().unwrap();
        let ingress = TunnelStream::Unix(ingress);
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let upstream = enforcer.connect_supervised_tcp_with_clock(
            "claude", &command.allowed_processes[0], "127.0.0.1:17890", Some(false), &ingress, || 100.
        ).unwrap();
        // No gateway copy worker is attached to this ingress, so only explicit
        // socket shutdown can produce EOF while its original handle is open.
        enforcer.revoke_family("claude", "fixture_cutoff", 100.).unwrap();
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        let closing = enforcer.receipt_for("claude", 100.).unwrap().unwrap();
        assert_eq!(closing.enforcement_state, ChannelEnforcementState::Disconnecting);
        assert_eq!(closing.active_flows_count, 1, "a live flow owner must not report completion early");
        drop(upstream);
        let closed = enforcer.receipt_for("claude", 100.).unwrap().unwrap();
        assert_eq!(closed.enforcement_state, ChannelEnforcementState::Blocked);
        assert_eq!(closed.active_flows_count, 0);
        println!("revocation shut down ingress and upstream without an ingress copy worker");
    }

    fn gateway_test_header(stream: &mut TcpStream) -> Vec<u8> {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < MAX_HTTP_HEADER_BYTES);
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        header
    }

    #[test]
    fn gateway_http_keepalive_releases_flow_capacity_and_rechecks_permission() {
        use crate::gateway_budget::Limits;
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let responder = thread::spawn(move || {
            for expected_path in ["/first", "/second"] {
                let (mut socket, _) = upstream.accept().unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let request = gateway_test_header(&mut socket);
                assert!(String::from_utf8_lossy(&request).contains(expected_path));
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx").unwrap();
                socket.shutdown(Shutdown::Both).unwrap();
            }
        });
        let mut enforcer = LocalTunnelEnforcer::new("publication-boot");
        enforcer.gateway_budget = Arc::new(GatewayBudget::with_limits(Limits {
            flows: 1, ..Limits::default()
        }));
        let enforcer = Arc::new(enforcer);
        enforcer.activate_interception(100.).unwrap();
        enforcer.set_clock(|| 100.).unwrap();
        let mut command = publication_command();
        command.upstream_endpoint = upstream_addr.to_string();
        enforcer.apply_command(&command, 100.).unwrap();
        let token = command.allowed_processes[0].clone();
        enforcer.set_accepted_connection_attributor(move |_| Some(("claude".into(), token.clone()))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (address, listener) = enforcer.start_local_proxy_listener("127.0.0.1:0", stop.clone(), 100.).unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        for path in ["/first", "/second"] {
            write!(client, "GET http://{upstream_addr}{path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: keep-alive\r\n\r\n").unwrap();
            assert!(gateway_test_header(&mut client).starts_with(b"HTTP/1.1 200"));
            let mut body = [0];
            client.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"x");
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let receipt = enforcer.receipt_for("claude", 100.).unwrap().unwrap();
            if receipt.active_flows_closed {
                assert_eq!(receipt.terminated_flows_count, 2);
                break;
            }
            assert!(Instant::now() < deadline, "completed HTTP flow stayed active");
            thread::sleep(Duration::from_millis(5));
        }
        enforcer.revoke_family("claude", "fixture_cutoff", 100.).unwrap();
        write!(client, "GET http://{upstream_addr}/after-revoke HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n").unwrap();
        assert!(gateway_test_header(&mut client).starts_with(b"HTTP/1.1 502"));
        assert_eq!(client.read(&mut [0]).unwrap(), 0, "rejected reuse must close the ingress");
        stop.store(true, Ordering::Release);
        listener.join().unwrap();
        responder.join().unwrap();
    }

    #[test]
    fn gateway_rejects_generation_change_during_dial_before_forwarding_payload() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let responder = thread::spawn(move || {
            let (mut socket, _) = upstream.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            assert!(gateway_test_header(&mut socket).starts_with(b"CONNECT example.test:443 "));
            socket.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0, "changed generation must close upstream without payload");
        });
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.activate_interception(100.).unwrap();
        enforcer.set_clock(|| 100.).unwrap();
        let mut command = publication_command();
        command.upstream_endpoint = upstream_addr.to_string();
        enforcer.apply_command(&command, 100.).unwrap();
        let token = command.allowed_processes[0].clone();
        enforcer.set_accepted_connection_attributor(move |_| Some(("claude".into(), token.clone()))).unwrap();
        command.command_seq += 1;
        command.permit.command_seq += 1;
        command.permit_generation += 1;
        command.permit.permit_generation += 1;
        let weak = Arc::downgrade(&enforcer);
        enforcer.set_on_dial_hook(move |_| {
            weak.upgrade().unwrap().apply_command(&command, 100.).unwrap();
        }).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (address, listener) = enforcer.start_local_proxy_listener("127.0.0.1:0", stop.clone(), 100.).unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\nblocked-payload").unwrap();
        assert!(gateway_test_header(&mut client).starts_with(b"HTTP/1.1 502"));
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        assert!(enforcer.receipt_for("claude", 100.).unwrap().unwrap().active_flows_closed);
        stop.store(true, Ordering::Release);
        listener.join().unwrap();
        responder.join().unwrap();
    }

    #[test]
    fn chunked_body_bounds_framing_checks_overflow_and_leaves_the_next_request_unread() {
        use std::io::Cursor;
        use crate::gateway_budget::Limits;
        let body = b"4;note=ok\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Fixture: yes\r\n\r\n";
        let mut wire = body.to_vec();
        wire.extend_from_slice(b"GET /next HTTP/1.1\r\n\r\n");
        let mut source = Cursor::new(wire);
        let budget = Arc::new(GatewayBudget::with_limits(Limits {
            bytes: 512, bytes_per_source: 512, ..Limits::default()
        }));
        let peer = &publication_command().allowed_processes[0];
        let mut a = budget.connection().unwrap();
        let mut b = budget.connection().unwrap();
        assert!(a.bind(peer) && b.bind(peer));
        let mut first_upload = a.body(0).unwrap();
        let mut second_upload = b.body(0).unwrap();
        assert_eq!(LocalTunnelEnforcer::read_chunked_http_body(&mut source, 9, Some(&mut first_upload)).unwrap(), body);
        assert_eq!(LocalTunnelEnforcer::read_chunked_http_body(&mut Cursor::new(body), 9, Some(&mut second_upload)).unwrap(), body);
        assert!(a.body(1).is_none(), "both concurrent small requests retain their charged capacity");
        assert_eq!(source.position() as usize, body.len());
        let overflow = format!("1\r\nx\r\n{:x}\r\n", usize::MAX);
        assert_eq!(
            LocalTunnelEnforcer::read_chunked_http_body(&mut Cursor::new(overflow), 16 * 1024 * 1024, None),
            Err("too_large")
        );
        let mut metadata = Vec::new();
        for _ in 0..70 {
            metadata.extend_from_slice(format!("1;note={}\r\nx\r\n", "a".repeat(1000)).as_bytes());
        }
        metadata.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(
            LocalTunnelEnforcer::read_chunked_http_body(&mut Cursor::new(metadata), 16 * 1024 * 1024, None),
            Err("too_large")
        );
        let unterminated = format!("0\r\n{}", "a".repeat(4096));
        assert_eq!(
            LocalTunnelEnforcer::read_chunked_http_body(&mut Cursor::new(unterminated), 100, None),
            Err("trailer_too_long_or_unterminated")
        );
        for invalid in [
            b"+1\r\nx\r\n0\r\n\r\n".as_slice(),
            b"0\r\nContent-Length: 7\r\n\r\n",
            b"0\r\nnot-a-field\r\n\r\n",
        ] {
            assert!(
                LocalTunnelEnforcer::read_chunked_http_body(&mut Cursor::new(invalid), 100, None).is_err()
            );
        }
    }

    #[test]
    fn retired_control_protocol_cannot_fetch_authority() {
        let enforcer = Arc::new(LocalTunnelEnforcer::new("live-boot"));
        enforcer.set_strict_peer_verification(true);
        let (mut client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let slot = enforcer.gateway_budget.connection().unwrap();
        let worker = thread::spawn(move || LocalTunnelEnforcer::serve_gateway_connection(
            enforcer, TunnelStream::Unix(server), None, slot));
        client.write_all(b"WATCH-CONTROL 00000000-0000-0000-0000-000000000000 HTTP/1.1\r\n\r\n").unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        worker.join().unwrap();
        assert!(response.starts_with(b"HTTP/1.1 400"));
        assert!(!String::from_utf8_lossy(&response).contains("executor_boot_id"));
    }

    #[test]
    fn blocked_window_throttles_diagnostics_and_summarizes_targets() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let root = std::env::temp_dir().join(format!("cw-block-win-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = crate::storage::StateStore::new(crate::storage::Paths::new(&root).unwrap());
        let diagnostics = crate::channel_diagnostics::ChannelDiagnostics::new(store.clone());

        let clock_ms = Arc::new(AtomicU64::new(100_000));
        let clock_read = Arc::clone(&clock_ms);
        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.set_diagnostics(diagnostics.clone()).unwrap();
        enforcer.set_event_store(store.clone()).unwrap();
        enforcer.set_clock(move || clock_read.load(Ordering::Acquire) as f64 / 1000.0).unwrap();
        enforcer.activate_interception(100.0).unwrap();

        let mut cmd = publication_command();
        cmd.permit.state = ChannelPermitState::Revoked;
        cmd.permit.reason_code = "vpn_expectation_mismatched".into();
        enforcer.apply_command(&cmd, 100.0).unwrap();

        let proc_token = cmd.allowed_processes[0].clone();
        // Send 6 rapid retries inside < 60s across two destinations.
        for i in 0..6 {
            clock_ms.store(101_000 + i * 2000, Ordering::Release);
            let target = if i % 2 == 0 { "chatgpt.com:443" } else { "ab.chatgpt.com:443" };
            let res = enforcer.connect_supervised_tcp_to("claude", &proc_token, target, 101.0);
            assert!(res.is_err());
        }
        // Now recover to Permitted at +15s; block window summary must be emitted.
        clock_ms.store(115_000, Ordering::Release);
        cmd.command_seq += 1;
        cmd.permit.command_seq = cmd.command_seq;
        cmd.issued_at = 115.0;
        cmd.permit.issued_at = 115.0;
        cmd.permit.state = ChannelPermitState::Permitted;
        cmd.permit.reason_code = "active".into();
        cmd.permit.valid_until = 200.0;
        enforcer.apply_command(&cmd, 115.0).unwrap();

        drop(enforcer);
        let deadline = Instant::now() + Duration::from_secs(3);
        let diag_blocks = loop {
            let count = crate::events::EventStore::new(store.clone())
                .history()
                .map(|h| {
                    h.events
                        .iter()
                        .filter(|e| {
                            e.category == "channel-diagnostic"
                                && e.fields.stage.as_deref() == Some("blocked_on_arrival")
                        })
                        .count()
                })
                .unwrap_or(0);
            if count == 3 || Instant::now() >= deadline {
                break count;
            }
            thread::sleep(Duration::from_millis(20));
        };
        drop(diagnostics);
        assert_eq!(diag_blocks, 3, "only first 3 rapid blocks emit individual diagnostic events");

        let history = crate::events::EventStore::new(store.clone()).history().unwrap();

        let summaries: Vec<_> = history
            .events
            .iter()
            .filter(|e| e.category == "gateway-block-summary")
            .collect();
        assert_eq!(summaries.len(), 1);
        let summary = summaries[0].fields.gateway_block_summary.as_ref().unwrap();
        assert_eq!(summary.total_blocked, 6);
        assert_eq!(summary.targets.get("chatgpt.com:443").copied(), Some(3));
        assert_eq!(summary.targets.get("ab.chatgpt.com:443").copied(), Some(3));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn pf_kernel_revocation_arms_hard_cutoff_for_live_members_and_stays_permitted_when_idle() {
        let root = std::env::temp_dir().join(format!("cw-pf-enforcer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = crate::storage::StateStore::new(crate::storage::Paths::new(&root).unwrap());
        let mut cfg = agent_watch_core::config::Config::default_for_new_install();
        cfg.network_backend = Some(NetworkBackendKind::PfKernel);
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();

        let enforcer = Arc::new(LocalTunnelEnforcer::new("publication-boot"));
        enforcer.set_event_store(store).unwrap();
        {
            let mut g = enforcer.lock().unwrap();
            g.backend = NetworkBackendKind::PfKernel;
            g.pf_kernel_ready = true;
            g.pf_broker_managed = true;
            g.pf_cutoff_mode = agent_watch_core::pf_policy::PfCutoffMode::Permitted;
            g.interception_active = true;
            g.direct_fallback_blocked = true;
            g.upstream_healthy = true;
        }

        let mut idle_cmd = publication_command();
        idle_cmd.allowed_processes.clear();
        idle_cmd.permit.members.clear();
        idle_cmd.permit.backend = NetworkBackendKind::PfKernel;
        idle_cmd.permit.state = ChannelPermitState::Revoked;
        idle_cmd.permit.reason_code = "vpn_observation_stale".into();

        {
            let mut g = enforcer.lock().unwrap();
            g.families.insert("claude".into(), FamilyEnforcerState::new(100.0));
            g.families.get_mut("claude").unwrap().command = Some(idle_cmd);
            assert_eq!(
                LocalTunnelEnforcer::desired_pf_cutoff_locked(&mut g),
                agent_watch_core::pf_policy::PfCutoffMode::Permitted
            );
            g.families.clear();
        }

        let mut pending_cmd = publication_command();
        pending_cmd.permit.backend = NetworkBackendKind::PfKernel;
        pending_cmd.permit.state = ChannelPermitState::PendingVerification;
        pending_cmd.permit.reason_code = "initial_audit_pending".into();

        {
            let mut g = enforcer.lock().unwrap();
            let mut st = FamilyEnforcerState::new(100.0);
            st.enforcement_state = ChannelEnforcementState::PendingVerification;
            st.command = Some(pending_cmd);
            g.families.insert("antigravity".into(), st);
            assert_eq!(
                LocalTunnelEnforcer::desired_pf_cutoff_locked(&mut g),
                agent_watch_core::pf_policy::PfCutoffMode::Permitted,
                "healthy upstream + PendingVerification must not freeze all UID traffic"
            );
            g.upstream_healthy = false;
            assert_eq!(
                LocalTunnelEnforcer::desired_pf_cutoff_locked(&mut g),
                agent_watch_core::pf_policy::PfCutoffMode::Permitted,
                "physical-NIC PF lock must keep 000.watchpanel.cutoff Permitted so user UID apps and daemon probes never self-deadlock"
            );
            g.upstream_healthy = true;
            g.families.clear();
        }

        let mut cmd = publication_command();
        cmd.permit.backend = NetworkBackendKind::PfKernel;
        cmd.permit.state = ChannelPermitState::Revoked;
        cmd.permit.reason_code = "egress_country_cn".into();

        {
            let mut g = enforcer.lock().unwrap();
            g.families.insert("claude".into(), FamilyEnforcerState::new(100.0));
            g.families.get_mut("claude").unwrap().command = Some(cmd.clone());
            assert_eq!(
                LocalTunnelEnforcer::desired_pf_cutoff_locked(&mut g),
                agent_watch_core::pf_policy::PfCutoffMode::Permitted
            );
            g.families.clear();
        }

        let receipt = enforcer.apply_command(&cmd, 100.0).unwrap();
        assert_eq!(receipt.backend, NetworkBackendKind::PfKernel);
        assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Failed);
        assert!(!receipt.interception_active);
        assert!(!receipt.direct_fallback_blocked);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn disarm_pf_kernel_backend_clears_pending_family_commands() {
        let root = std::env::temp_dir().join(format!(
            "aw-disarm-clear-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = crate::storage::Paths::new(&root).unwrap();
        let store = crate::storage::StateStore::new(paths);
        let enforcer = LocalTunnelEnforcer::new("boot-disarm-clear");

        let mut cmd = publication_command();
        cmd.permit.backend = NetworkBackendKind::PfKernel;
        {
            let mut g = enforcer.lock().unwrap();
            let mut st = FamilyEnforcerState::new(100.0);
            st.command = Some(cmd);
            st.last_error_code = Some("permit_lease_expired".into());
            st.enforcement_state = ChannelEnforcementState::Failed;
            g.families.insert("claude".into(), st);
        }

        enforcer.disarm_pf_kernel_backend(&store, 101.0).unwrap();

        let g = enforcer.lock().unwrap();
        let st = &g.families["claude"];
        assert!(st.command.is_none());
        assert!(st.lease_to_check().is_none());
        assert!(st.last_error_code.is_none());
        assert_eq!(st.enforcement_state, ChannelEnforcementState::PendingVerification);
        drop(g);
        let _ = std::fs::remove_dir_all(root);
    }
}

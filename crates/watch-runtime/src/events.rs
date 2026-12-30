//! Private event history, bounded diagnostic export, and local alert cooldown.
#![forbid(unsafe_code)]

use crate::storage::{sha256, StateStore};
use agent_watch_core::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const EVENT_MAX_BYTES: usize = 1_048_576;
const EXPORT_MAX_BYTES: usize = 2_000_000;
const EVENT_TAIL_WINDOW_BYTES: u64 = 131_072;
const DEFAULT_COOLDOWN: f64 = 300.0;
const CRITICAL_COOLDOWN: f64 = 600.0;
const FAILURE_RETRY_BASE: f64 = 30.0;
const FAILURE_RETRY_MAX: f64 = 300.0;
#[cfg(target_os = "macos")]
const NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "linux")]
const NOFOLLOW: i32 = 0x20000;

fn invalid(message: &str) -> CoreError {
    CoreError::new("invalid_event", message)
}
fn valid_label(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SamplingDiagnostics {
    pub process_complete: Option<bool>,
    pub process_reasons: BTreeMap<String, u32>,
    pub process_confirmed_exited_count: u32,
    pub process_sampled_at: Option<f64>,
    pub network_quality: Option<bool>,
    pub network_round_id: Option<String>,
    pub network_sampled_at: Option<f64>,
    pub network_reused: Option<bool>,
    pub activity_state: String,
    pub bytes_state: String,
    pub activity_reasons: BTreeMap<String, u32>,
    pub activity_sampled_at: Option<f64>,
    pub publisher_error_code: Option<String>,
}
impl SamplingDiagnostics {
    pub fn valid(&self) -> bool {
        let process = ["inventory_partial","inventory_truncated","inventory_count_mismatch","identity_unavailable","inventory_deadline","bundle_identity_unavailable","root_arguments_unavailable","other"];
        let activity = ["identity_before_unavailable","identity_after_unavailable","identity_unverified","file_sample_unavailable","byte_sample_unavailable","service_sample_unavailable","other"];
        self.process_reasons.len() <= process.len() && self.process_reasons.keys().all(|k| process.contains(&k.as_str()))
            && self.activity_reasons.len() <= activity.len() && self.activity_reasons.keys().all(|k| activity.contains(&k.as_str()))
            && self.network_round_id.as_ref().is_none_or(|v| uuid::Uuid::parse_str(v).is_ok())
            && self.publisher_error_code.as_ref().is_none_or(|v| ["invalid_native_observation","native_observation_unavailable","network_sample_missing","command_timeout","command_io_failed","command_unavailable","command_output_oversize","command_wait_failed","native_observer_missing","invalid_command_encoding","lease_read_failed","invalid_lease","invalid_tracked","state_io_failed","unsafe_path","home_owner_mismatch","busy","sampling_failed","other"].contains(&v.as_str()))
            && [self.process_sampled_at, self.network_sampled_at, self.activity_sampled_at].into_iter().flatten().all(|v| v.is_finite() && v > 0.0 && v <= 1.0e12)
            && ["ok","partial","unavailable","no_targets","unknown"].contains(&self.activity_state.as_str())
            && ["ok","empty","unavailable","no_targets","unknown"].contains(&self.bytes_state.as_str())
    }
    pub fn same_condition(&self, other: &Self) -> bool {
        let keys = |values: &BTreeMap<String, u32>| values.iter().filter(|(_, count)| **count > 0).map(|(key, _)| key.clone()).collect::<Vec<_>>();
        self.process_complete == other.process_complete && keys(&self.process_reasons) == keys(&other.process_reasons)
            && self.network_quality == other.network_quality && self.activity_state == other.activity_state
            && self.bytes_state == other.bytes_state && keys(&self.activity_reasons) == keys(&other.activity_reasons) && self.publisher_error_code == other.publisher_error_code
    }
}

/// The log schema intentionally has no arbitrary message, argv, URL, account,
/// credential, cookie, token, controller secret, or process-command field.
/// Bounded local VPN switch audit fields (`0600` on-disk only; excluded from external exports).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VpnAuditRecord {
    pub transition: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatch_fields: Vec<String>,
}

fn valid_display_node_name(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && value.chars().count() <= 128
        && !value.chars().any(char::is_control)
        && !value.contains("://")
        && !value.contains('=')
        && !value.contains('@')
        && !value.contains('?')
        && !value.contains('&')
}

fn valid_country_code(value: &str) -> bool {
    value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase())
}

fn valid_mismatch_field_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && !value.contains("://")
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'=' | b'>' | b'(' | b')')
        })
}

impl VpnAuditRecord {
    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.transition.as_str(),
            "mode_switched"
                | "node_changed"
                | "mismatch_blocked"
                | "matched_recovered"
                | "egress_changed"
                | "vpn_unavailable"
        ) {
            return Err(invalid("VPN 审计切换类型无效"));
        }
        if self
            .vpn_mode
            .as_deref()
            .is_some_and(|m| !matches!(m, "external" | "managed"))
        {
            return Err(invalid("VPN 模式字段无效"));
        }
        for node in [&self.previous_node, &self.current_node, &self.expected_node]
            .into_iter()
            .flatten()
        {
            if !valid_display_node_name(node) {
                return Err(invalid("VPN 节点显示名称格式无效或包含敏感片段"));
            }
        }
        for ip in [&self.previous_ip, &self.current_ip].into_iter().flatten() {
            if ip.parse::<std::net::IpAddr>().is_err() {
                return Err(invalid("VPN 出口 IP 格式无效"));
            }
        }
        for cc in [&self.previous_country, &self.current_country]
            .into_iter()
            .flatten()
        {
            if !valid_country_code(cc) {
                return Err(invalid("VPN 出口国家代码格式无效"));
            }
        }
        if self.gate_action.as_deref().is_some_and(|a| {
            !matches!(
                a,
                "revoked_preserve_process" | "permitted" | "held_blocked"
            )
        }) {
            return Err(invalid("VPN 门禁动作字段无效"));
        }
        if self.mismatch_fields.len() > 12
            || self
                .mismatch_fields
                .iter()
                .any(|f| !valid_mismatch_field_label(f))
        {
            return Err(invalid("VPN 差异字段摘要格式无效"));
        }
        Ok(())
    }
}

/// Sanitize a raw destination `host:port` for bounded local block-window accounting.
/// Literal IPs are collapsed to `"ip_literal:<port>"` or `"ip_literal"` so raw
/// target IPs are not stored per connection.
pub fn normalize_blocked_target_host_port(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('@')
        || trimmed.contains('=')
        || trimmed.chars().any(char::is_control)
    {
        return "other_target".into();
    }
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return format!("ip_literal:{}", addr.port());
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return "ip_literal".into();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            if host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>().is_ok() {
                return format!("ip_literal:{port}");
            }
            let cleaned = format!("{}:{port}", host.to_ascii_lowercase());
            if valid_target_host_port(&cleaned) {
                return cleaned;
            }
            return "other_target".into();
        }
    }
    let lowered = trimmed.to_ascii_lowercase();
    if valid_target_host_port(&lowered) {
        lowered
    } else {
        "other_target".into()
    }
}

pub fn valid_target_host_port(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        && !value.contains("://")
}

/// Aggregated blocked connection summary emitted per block window or recovery (`0600` local only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GatewayBlockSummary {
    pub window_seconds: f64,
    pub total_blocked: u32,
    pub reason_code: String,
    pub targets: BTreeMap<String, u32>,
}

impl GatewayBlockSummary {
    pub fn validate(&self) -> Result<()> {
        if !self.window_seconds.is_finite()
            || self.window_seconds < 0.0
            || self.total_blocked == 0
            || !valid_label(&self.reason_code, 160)
            || self.targets.len() > 16
            || self
                .targets
                .iter()
                .any(|(host, count)| !valid_target_host_port(host) || *count == 0)
        {
            return Err(invalid("受控网关阻断汇总字段无效"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct EventFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_diagnostics: Option<crate::guard_diagnostics::GuardRound>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub round_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_exited_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_counts: Option<BTreeMap<String, u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_reason_counts: Option<BTreeMap<String, u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampling_diagnostics: Option<SamplingDiagnostics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_diagnostic: Option<crate::channel_diagnostics::ChannelDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_sampled_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_sampled_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webrtc_sampled_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_audit: Option<VpnAuditRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_block_summary: Option<GatewayBlockSummary>,
}
impl EventFields {
    fn validate(&self) -> Result<()> {
        if self.family.as_deref().is_some_and(|v| agent_watch_core::policy::PolicyCatalog::family(v).is_none()) {
            return Err(invalid("策略家族无效"));
        }
        for value in [
            &self.operation,
            &self.account,
            &self.status,
            &self.code,
            &self.version,
            &self.action,
            &self.stage,
            &self.archive_method,
        ]
        .into_iter()
        .flatten()
        {
            if !valid_label(value, 160) {
                return Err(invalid("事件字段格式无效或疑似包含敏感内容"));
            }
        }
        if self
            .service_label
            .as_ref()
            .is_some_and(|v| !valid_label(v, 256))
        {
            return Err(invalid("后台任务名称无效"));
        }
        if [self.egress_sampled_at, self.dns_sampled_at, self.webrtc_sampled_at].into_iter().flatten().any(|v| !v.is_finite() || v <= 0.0 || v > 1.0e12) { return Err(invalid("采样时间无效")); }
        if self
            .elapsed_seconds
            .is_some_and(|v| !v.is_finite() || v < 0.0)
        {
            return Err(invalid("事件耗时无效"));
        }
        if self.pid.is_some_and(|v| v <= 1 || v > i32::MAX as u32) {
            return Err(invalid("事件进程身份无效"));
        }
        if [&self.run_id, &self.session_id, &self.correlation_id, &self.round_id].into_iter().flatten().any(|v| uuid::Uuid::parse_str(v).is_err()) { return Err(invalid("运行标识无效")); }
        if self.previous_state.as_ref().is_some_and(|v| !agent_watch_core::guard_event::valid_state(v) && !matches!(v.as_str(), "running" | "degraded" | "ok" | "partial" | "empty" | "no_targets" | "failed")) { return Err(invalid("前一状态无效")); }
        if self.process_reason_counts.as_ref().is_some_and(|m| m.len() > 8 || m.keys().any(|k| !["inventory_partial","inventory_truncated","inventory_count_mismatch","identity_unavailable","inventory_deadline","bundle_identity_unavailable","root_arguments_unavailable","other"].contains(&k.as_str()))) { return Err(invalid("进程采样原因无效")); }
        if self.sampling_diagnostics.as_ref().is_some_and(|v| !v.valid()) { return Err(invalid("采样诊断无效")); }
        if self.reason_counts.as_ref().is_some_and(|m| m.len() > 12 || m.keys().any(|k| !matches!(k.as_str(), "process_exited" | "identity_changed" | "identity_unavailable" | "missing_target_sample" | "fd_inventory_unavailable" | "socket_deadline" | "socket_info_unavailable" | "fd_closed_during_sample" | "fd_list_truncated" | "foreign_socket_pid" | "socket_sample_partial" | "other"))) { return Err(invalid("采样原因无效")); }
        if let Some(value) = &self.guard_diagnostics { value.validate()?; }
        if let Some(value) = &self.channel_diagnostic { value.validate()?; }
        if let Some(value) = &self.vpn_audit { value.validate()?; }
        if let Some(value) = &self.gateway_block_summary { value.validate()?; }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Event {
    #[serde(default)]
    pub id: String,
    pub time: f64,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_identity: Option<crate::build_identity::BuildIdentity>,
    #[serde(flatten)]
    pub fields: EventFields,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Mode {
    Armed { session: String },
    Paused,
    Snoozed { until: i64 },
}
impl Default for Mode {
    fn default() -> Self {
        Self::Armed {
            session: "default".into(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}
#[derive(Debug, Clone)]
pub struct Alert {
    pub title: String,
    pub message: String,
    pub severity: Severity,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyError {
    pub code: String,
    pub detail: String,
}
fn alert_purpose(title: &str) -> &'static str {
    match title {
        "Agent Watch：已触发保护" | "Agent Watch：保护状态变化" => "guard_stop",
        "Agent Watch：保护采样异常" => "guard_sampling",
        "Agent Watch：监控采样异常" => "monitor_sampling",
        "Agent Watch：敏感目录文件描述符" => "sensitive_file",
        _ => "other",
    }
}
pub trait Notifier: Send + Sync {
    fn notify(&self, alert: &Alert) -> std::result::Result<(), NotifyError>;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertOutcome {
    Sent,
    Muted,
    Cooldown,
    ClockRollback,
    InfoOnly,
    Failed(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Cooldowns {
    entries: BTreeMap<String, f64>,
    failures: BTreeMap<String, FailureCooldown>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureCooldown {
    attempted_at: f64,
    consecutive_failures: u32,
}
impl FailureCooldown {
    fn retry_seconds(&self) -> f64 {
        (FAILURE_RETRY_BASE * 2.0_f64.powi(self.consecutive_failures.saturating_sub(1).min(4) as i32))
            .min(FAILURE_RETRY_MAX)
    }
}

pub struct EventStore {
    pub storage: StateStore,
}
pub struct EventHistory {
    pub events: Vec<Event>,
    pub invalid_records: usize,
}
/// Only fixed labels enter this stream. Probe payloads and free-form errors do not.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticEventInput {
    pub kind: String,
    pub source: String,
    pub outcome: String,
    pub reason: String,
    pub stage: Option<String>,
    pub elapsed_seconds: Option<f64>,
    pub run_id: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptDiagnosticInput { pub kind: String, pub outcome: String, pub code: String, pub run_id: String }
impl EventStore {
    pub fn new(storage: StateStore) -> Self {
        Self { storage }
    }
    fn events(&self) -> PathBuf {
        self.storage.paths.base().join("events.jsonl")
    }
    fn previous(&self) -> PathBuf {
        self.storage.paths.base().join("events.previous.jsonl")
    }
    fn stream_paths(&self, stream: &str) -> (PathBuf, PathBuf) {
        let base = self.storage.paths.base();
        match stream {
            "traffic" => (
                base.join("traffic-events.jsonl"),
                base.join("traffic-events.previous.jsonl"),
            ),
            "diagnostics" => (
                base.join("diagnostic-events.jsonl"),
                base.join("diagnostic-events.previous.jsonl"),
            ),
            _ => (self.events(), self.previous()),
        }
    }
    fn mode_path(&self) -> PathBuf {
        self.storage.paths.base().join("alert-mode.json")
    }
    fn cooldowns_path(&self) -> PathBuf {
        self.storage.paths.base().join("alert-cooldowns.json")
    }
    pub fn append(&self, category: &str, fields: EventFields, at: f64) -> Result<Event> {
        let stream = if category == "traffic-counter" {
            "traffic"
        } else if category == "channel-diagnostic" {
            "diagnostics"
        } else {
            "events"
        };
        self.append_stream(stream, category, fields, at, false)?
            .ok_or_else(|| invalid("事件未写入"))
    }
    /// Appends multiple validated events of the same category in a single lock,
    /// rotation check, file open, and buffered write syscall.
    pub fn append_batch(&self, category: &str, batch: Vec<EventFields>, at: f64) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        if matches!(category, "sampling-state" | "guard-decision" | "guard-stop") {
            for fields in batch {
                self.append(category, fields, at)?;
            }
            return Ok(());
        }
        if !valid_label(category, 80) || !at.is_finite() || at < 0.0 {
            return Err(invalid("事件类别或时间无效"));
        }
        for fields in &batch {
            fields.validate()?;
        }
        let stream = if category == "traffic-counter" {
            "traffic"
        } else if category == "channel-diagnostic" {
            "diagnostics"
        } else {
            "events"
        };
        let lock_name = match stream {
            "traffic" => "traffic-events",
            "diagnostics" => "diagnostic-events",
            _ => "events",
        };
        let _lock = self.storage.lock(lock_name, None)?;
        let (path, previous) = self.stream_paths(stream);
        self.storage.guarded(&path)?;
        self.storage
            .private_dir(path.parent().ok_or_else(|| invalid("事件路径无效"))?)?;
        if fs::metadata(&path)
            .map(|m| m.len() as usize > EVENT_MAX_BYTES)
            .unwrap_or(false)
        {
            self.storage.guarded(&previous)?;
            fs::rename(&path, &previous)
                .map_err(|_| CoreError::new("event_rotation_failed", "事件日志轮转失败"))?;
        }
        let build_identity = crate::build_identity::current();
        let mut raw = Vec::with_capacity(batch.len() * 160);
        for fields in batch {
            let event = Event {
                id: uuid::Uuid::new_v4().simple().to_string(),
                time: at,
                category: category.into(),
                build_identity: build_identity.clone(),
                fields,
            };
            serde_json::to_writer(&mut raw, &event).map_err(|_| invalid("事件无法序列化"))?;
            raw.push(b'\n');
        }
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(NOFOLLOW)
            .open(&path)
            .map_err(|_| CoreError::new("event_write_failed", "私有事件日志不可写"))?;
        file.write_all(&raw)
            .and_then(|_| {
                if stream == "events" {
                    file.sync_data()
                } else {
                    Ok(())
                }
            })
            .map_err(|_| CoreError::new("event_write_failed", "私有事件日志不可写"))?;
        Ok(())
    }
    /// A validated, bounded worker trace. No WebView payload or address is accepted.
    pub fn record_worker_trace(&self, kind: &str, run: &str, event: &str, attached: bool, elapsed: f64, at: f64) -> Result<()> {
        let allowed = ["host_attached", "host_detached", "navigation_finished", "navigation_failed",
            "webcontent_terminated", "script_started", "script_failed", "message_rejected", "payload_invalid",
            "payload_received", "watchdog_timeout", "dns_retry", "http_retry", "view_reused", "phase_http", "phase_dns", "phase_dns_images",
            "phase_dns_records", "phase_geoip", "phase_ice", "phase_collector",
            "dns_request_timeout", "dns_request_network", "dns_request_http_status", "dns_request_invalid_response",
            "http_request_timeout", "http_request_network", "http_request_http_status", "http_request_invalid_response",
            "geoip_request_timeout", "geoip_request_network", "geoip_request_http_status", "geoip_request_invalid_response"];
        if !matches!(kind, "dns" | "webrtc") || uuid::Uuid::parse_str(run).is_err()
            || !allowed.contains(&event) || !elapsed.is_finite() || !(0.0..=120.0).contains(&elapsed) {
            return Err(invalid("后台检测诊断字段无效"));
        }
        self.append_stream("diagnostics", "background-leak-trace", EventFields {
            operation: Some(kind.into()), action: Some(run.into()), code: Some(event.into()),
            status: Some(if attached { "attached" } else { "detached" }.into()),
            elapsed_seconds: Some(elapsed), ..Default::default()
        }, at, false)?;
        Ok(())
    }
    pub fn record_diagnostic(&self, input: &DiagnosticEventInput, at: f64) -> Result<bool> {
        let valid_source = matches!(
            (input.kind.as_str(), input.source.as_str()),
            ("dns", "netcoffee" | "ipleak") | ("webrtc", "netcoffee" | "local")
        );
        let valid_reason = match input.outcome.as_str() {
            "matched" => input.reason == "matched",
            "difference" => input.reason == "difference",
            "incomplete" => matches!(
                input.reason.as_str(),
                "timeout"
                    | "context_changed"
                    | "component_missing"
                    | "invalid_result"
                    | "page_failed"
                    | "script_failed"
                    | "network_error"
                    | "incomplete"
            ),
            _ => false,
        };
        if input.run_id.as_ref().is_some_and(|v| uuid::Uuid::parse_str(v).is_err())
            || !valid_source
            || !valid_reason
            || input
                .stage
                .as_deref()
                .is_some_and(|s| !matches!(s, "dns" | "dns_images" | "dns_records" | "http" | "geoip" | "ice" | "collector"))
            || input
                .elapsed_seconds
                .is_some_and(|v| !v.is_finite() || !(0.0..=120.0).contains(&v))
        {
            return Err(invalid("诊断日志只接受固定的来源和状态"));
        }
        let category = if input.kind == "dns" {
            "dns-diagnostic"
        } else {
            "webrtc-diagnostic"
        };
        Ok(self
            .append_stream(
                "diagnostics",
                category,
                EventFields {
                    operation: Some(input.kind.clone()),
                    action: Some(input.source.clone()),
                    status: Some(input.outcome.clone()),
                    code: Some(input.reason.clone()),
                    stage: input.stage.clone(),
                    elapsed_seconds: input.elapsed_seconds,
                    run_id: input.run_id.clone(),
                    ..Default::default()
                },
                at,
                true,
            )?
            .is_some())
    }
    pub fn record_receipt_diagnostic(&self, input: &ReceiptDiagnosticInput, at: f64) -> Result<bool> {
        let valid_codes = ["none","dns_context_changed","dns_context_unknown","dns_stale","invalid_dns_receipt","oversize_dns_receipt","webrtc_context_changed","webrtc_context_unavailable","webrtc_stale","invalid_webrtc_receipt","oversize_webrtc_receipt","context_changed","context_unavailable","context_missing","receipt_invalid","receipt_superseded","receipt_transport_error","busy","superseded_receipt","receipt_conflict","state_io_failed","unsafe_path","invalid_config","recovery_required","other"];
        if !["dns","webrtc"].contains(&input.kind.as_str()) || !["accepted","rejected"].contains(&input.outcome.as_str()) || !valid_codes.contains(&input.code.as_str()) || uuid::Uuid::parse_str(&input.run_id).is_err() || (input.outcome == "accepted" && input.code != "none") || (input.outcome == "rejected" && input.code == "none") { return Err(invalid("回执诊断无效")); }
        Ok(self.append_stream("diagnostics", "receipt-diagnostic", EventFields { operation: Some(input.kind.clone()), action: Some("receipt".into()), status: Some(input.outcome.clone()), code: Some(input.code.clone()), run_id: Some(input.run_id.clone()), ..Default::default() }, at, true)?.is_some())
    }
    pub fn record_guard_diagnostic(
        &self,
        round: &crate::guard_diagnostics::GuardRound,
        at: f64,
    ) -> Result<bool> {
        round.validate()?;
        let status = if round.before.decision == "ok" && round.after.decision == "ok" {
            "ok"
        } else if round.before.decision == "disabled" || round.after.decision == "disabled" {
            "disabled"
        } else {
            "unknown"
        };
        Ok(self
            .append_stream(
                "diagnostics",
                "guard-diagnostic",
                EventFields {
                    operation: Some("environment".into()),
                    action: Some("environment".into()),
                    status: Some(status.into()),
                    guard_diagnostics: Some(round.clone()),
                    ..Default::default()
                },
                at,
                true,
            )?
            .is_some())
    }
    fn append_stream(
        &self,
        stream: &str,
        category: &str,
        fields: EventFields,
        at: f64,
        deduplicate: bool,
    ) -> Result<Option<Event>> {
        if !valid_label(category, 80) || !at.is_finite() || at < 0.0 {
            return Err(invalid("事件类别或时间无效"));
        }
        fields.validate()?;
        if matches!(category, "sampling-state" | "guard-decision" | "guard-stop") {
            let value = serde_json::to_value(&fields).map_err(|_| invalid("事件无法编码"))?;
            let allowed: &[&str] = match category {
                "sampling-state" => &["operation", "status", "action", "previous_state", "elapsed_seconds", "round_id", "confirmed_exited_count", "reason_counts", "process_reason_counts", "sampling_diagnostics"],
                "guard-decision" => &["family", "session_id", "status", "previous_state", "code", "action", "egress_sampled_at", "dns_sampled_at", "webrtc_sampled_at"],
                _ => &["family", "session_id", "correlation_id", "action", "status", "code", "count", "elapsed_seconds"],
            };
            if value.as_object().is_none_or(|m| m.keys().any(|k| !allowed.contains(&k.as_str()))) { return Err(invalid("诊断事件包含不允许的字段")); }
            let valid = match category {
                "sampling-state" => matches!(fields.operation.as_deref(), Some("health" | "connection")) && matches!(fields.action.as_deref(), Some("transition" | "summary")) && matches!(fields.status.as_deref(), Some("running" | "degraded" | "ok" | "partial" | "empty" | "no_targets" | "failed" | "unknown")),
                "guard-decision" => fields.action.as_deref() == Some("post_action")
                    && fields.status.as_deref().is_some_and(agent_watch_core::guard_event::valid_state)
                    && fields.code.as_deref().is_some_and(agent_watch_core::guard_event::valid_reason),
                _ => fields.correlation_id.is_some() && match fields.action.as_deref() { Some("request_post_action" | "retry_post_action") => fields.status.is_none() && fields.count.is_none(), Some("result_post_action") => matches!(fields.status.as_deref(), Some("confirmed" | "failed" | "session_changed")) && fields.code.as_deref().is_none_or(|c| matches!(c, "claude_still_running" | "target_still_running" | "permission_denied" | "component_unavailable" | "identity_unconfirmed" | "force_requested" | "force_report_unavailable" | "other")), _ => false },
            };
            if !valid { return Err(invalid("诊断事件状态无效")); }
            if category == "guard-stop" {
                match fields.code.as_deref() {
                    Some("force_requested") if fields.status.as_deref() != Some("confirmed") || fields.count.is_none_or(|n| n == 0) => return Err(invalid("强制退出诊断不一致")),
                    Some("force_report_unavailable") if fields.status.as_deref() != Some("confirmed") || fields.count.is_some() => return Err(invalid("退出诊断不一致")),
                    _ => {}
                }
            }
        }
        let lock_name = match stream {
            "traffic" => "traffic-events",
            "diagnostics" => "diagnostic-events",
            _ => "events",
        };
        let _lock = self.storage.lock(lock_name, None)?;
        let (path, previous) = self.stream_paths(stream);
        self.storage.guarded(&path)?;
        self.storage
            .private_dir(path.parent().ok_or_else(|| invalid("事件路径无效"))?)?;
        if deduplicate {
            let events = self.read_tail_events(&path, 200, |_| true)?;
            if events
                .iter()
                .rev()
                .find(|event| event.category == category && event.fields.action == fields.action)
                .is_some_and(|event| {
                    event.fields.status == fields.status
                        && event.fields.run_id == fields.run_id
                        && event.fields.code == fields.code
                        && event.fields.stage == fields.stage
                        && match (&event.fields.guard_diagnostics, &fields.guard_diagnostics) {
                            (Some(a), Some(b)) => a.same_condition(b),
                            (None, None) => true,
                            _ => false,
                        }
                        && (0.0..300.0).contains(&(at - event.time))
                })
            {
                return Ok(None);
            }
        }
        if fs::metadata(&path)
            .map(|m| m.len() as usize > EVENT_MAX_BYTES)
            .unwrap_or(false)
        {
            self.storage.guarded(&previous)?;
            fs::rename(&path, &previous)
                .map_err(|_| CoreError::new("event_rotation_failed", "事件日志轮转失败"))?;
        }
        let event = Event {
            id: uuid::Uuid::new_v4().simple().to_string(),
            time: at,
            category: category.into(),
            build_identity: crate::build_identity::current(),
            fields,
        };
        let mut raw = serde_json::to_vec(&event).map_err(|_| invalid("事件无法序列化"))?;
        raw.push(b'\n');
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(NOFOLLOW)
            .open(&path)
            .map_err(|_| CoreError::new("event_write_failed", "私有事件日志不可写"))?;
        file.write_all(&raw)
            .and_then(|_| {
                if stream == "events" {
                    file.sync_data()
                } else {
                    Ok(())
                }
            })
            .map_err(|_| CoreError::new("event_write_failed", "私有事件日志不可写"))?;
        Ok(Some(event))
    }
    fn parse(bytes: &[u8]) -> Vec<Event> {
        bytes
            .split(|b| *b == b'\n')
            .filter_map(|line| serde_json::from_slice::<Event>(line).ok())
            .filter(|v| {
                v.time.is_finite()
                    && v.time >= 0.0
                    && valid_label(&v.category, 80)
                    && v.build_identity.as_ref().is_none_or(|identity| identity.valid())
                    && v.fields.validate().is_ok()
            })
            .collect()
    }
    /// Reads only the bounded current and previous files for each stream.
    /// A partial trailing write is ignored; invalid complete lines are reported.
    pub fn history(&self) -> Result<EventHistory> {
        let mut events = Vec::new();
        let mut invalid_records = 0;
        for (stream_index, stream) in ["events", "traffic", "diagnostics"].into_iter().enumerate() {
            let (current, previous) = self.stream_paths(stream);
            for (file_index, path) in [previous, current].into_iter().enumerate() {
                let bytes = self
                    .storage
                    .read_bytes(&path, EXPORT_MAX_BYTES)?
                    .unwrap_or_default();
                for (line_index, chunk) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
                    let complete = chunk.ends_with(b"\n");
                    let line = chunk.strip_suffix(b"\n").unwrap_or(chunk);
                    if line.is_empty() {
                        continue;
                    }
                    match serde_json::from_slice::<Event>(line) {
                        Ok(mut event)
                            if event.time.is_finite()
                                && event.time >= 0.0
                                && valid_label(&event.category, 80)
                                && event.build_identity.as_ref().is_none_or(|identity| identity.valid())
                                && event.fields.validate().is_ok() =>
                        {
                            if event.id.is_empty() {
                                event.id =
                                    format!("legacy-{stream_index}-{file_index}-{line_index}");
                            }
                            events.push(event);
                        }
                        _ if !complete => {}
                        _ => invalid_records += 1,
                    }
                }
            }
        }
        events.sort_by(|a, b| b.time.total_cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
        Ok(EventHistory {
            events,
            invalid_records,
        })
    }
    fn read_tail_events<F>(&self, path: &Path, maximum: usize, mut keep: F) -> Result<Vec<Event>>
    where
        F: FnMut(&Event) -> bool,
    {
        self.storage.guarded(path)?;
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(CoreError::new("state_io_failed", "受管理状态文件操作失败")),
        };
        let meta = file
            .metadata()
            .map_err(|_| CoreError::new("state_io_failed", "受管理状态文件操作失败"))?;
        if !meta.is_file() {
            return Err(CoreError::new("unsafe_path", "状态文件不是普通文件"));
        }
        let file_len = meta.len();
        if file_len > EXPORT_MAX_BYTES as u64 {
            return Err(CoreError::new("oversize_state", "状态文件过大"));
        }
        if file_len == 0 {
            return Ok(Vec::new());
        }

        let mut window = EVENT_TAIL_WINDOW_BYTES;
        loop {
            let full_read = file_len <= window;
            let seek_pos = if full_read {
                SeekFrom::Start(0)
            } else {
                SeekFrom::End(-(window as i64))
            };
            file.seek(seek_pos)
                .map_err(|_| CoreError::new("state_io_failed", "受管理状态文件操作失败"))?;
            let cap = if full_read {
                file_len as usize
            } else {
                window as usize
            };
            let mut buf = Vec::with_capacity(cap);
            (&mut file)
                .take(EXPORT_MAX_BYTES as u64 + 1)
                .read_to_end(&mut buf)
                .map_err(|_| CoreError::new("state_io_failed", "受管理状态文件操作失败"))?;
            if buf.len() > EXPORT_MAX_BYTES {
                return Err(CoreError::new("oversize_state", "状态文件过大"));
            }
            let slice = if full_read {
                buf.as_slice()
            } else if let Some(first_nl) = buf.iter().position(|&b| b == b'\n') {
                &buf[first_nl + 1..]
            } else {
                &[][..]
            };
            let mut values: Vec<Event> = Self::parse(slice)
                .into_iter()
                .filter(|event| keep(event))
                .collect();
            if full_read || values.len() >= maximum {
                if values.len() > maximum {
                    values.drain(..values.len() - maximum);
                }
                return Ok(values);
            }
            window = window
                .saturating_mul(4)
                .min(file_len.max(EVENT_TAIL_WINDOW_BYTES));
        }
    }
    pub fn recent(&self, maximum: usize) -> Result<Vec<Event>> {
        let maximum = maximum.clamp(1, 200);
        self.read_tail_events(&self.events(), maximum, |_| true)
    }
    pub fn recent_non_traffic(&self, maximum: usize) -> Result<Vec<Event>> {
        let maximum = maximum.clamp(1, 200);
        self.read_tail_events(&self.events(), maximum, |event| {
            event.category != "traffic-counter"
        })
    }
    /// Export only structured, redacted event history; it never exports raw
    /// process, account, network, configuration, or notification data.
    pub fn export(&self, maximum: usize) -> Result<Value> {
        let maximum = maximum.clamp(1, 400);
        let history = self.history()?;
        let mut values: Vec<_> = history
            .events
            .into_iter()
            .take(maximum)
            .map(|mut event| {
                // Local-only node names, egress IPs, and blocked target domains must
                // never leave this machine in redacted diagnostic exports.
                event.fields.vpn_audit = None;
                event.fields.gateway_block_summary = None;
                event
            })
            .collect();
        values.reverse();
        Ok(json!({"schema":1,"events":values,"bounded":true,"sensitive_fields":"excluded"}))
    }
    pub fn arm(&self, session: &str, at: f64) -> Result<Mode> {
        if !valid_label(session, 128) || !at.is_finite() {
            return Err(invalid("警戒会话无效"));
        }
        let mode = Mode::Armed {
            session: session.into(),
        };
        self.save_mode(&mode)?;
        self.append(
            "arm",
            EventFields {
                action: Some("arm".into()),
                ..Default::default()
            },
            at,
        )?;
        Ok(mode)
    }
    pub fn pause(&self, at: f64) -> Result<Mode> {
        let mode = Mode::Paused;
        self.save_mode(&mode)?;
        self.append(
            "pause",
            EventFields {
                action: Some("pause".into()),
                ..Default::default()
            },
            at,
        )?;
        Ok(mode)
    }
    pub fn snooze(&self, minutes: u16, at: f64) -> Result<Mode> {
        if !(1..=1440).contains(&minutes) || !at.is_finite() {
            return Err(invalid("暂停时间须为 1–1440 分钟"));
        }
        let mode = Mode::Snoozed {
            until: (at + f64::from(minutes) * 60.0) as i64,
        };
        self.save_mode(&mode)?;
        self.append(
            "snooze",
            EventFields {
                action: Some("snooze".into()),
                count: Some(u32::from(minutes)),
                ..Default::default()
            },
            at,
        )?;
        Ok(mode)
    }
    fn save_mode(&self, mode: &Mode) -> Result<()> {
        let _lock = self.storage.lock("alert-mode", None)?;
        self.storage.atomic_json(
            &self.mode_path(),
            &serde_json::to_value(mode).map_err(|_| invalid("通知模式无效"))?,
        )
    }
    pub fn mode(&self) -> Mode {
        if !self.mode_path().exists() {
            if let Ok(Some(bytes)) = self
                .storage
                .read_bytes(&self.storage.paths.watch().join("state/mode"), 4096)
            {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    let text = text.trim();
                    if text == "paused" {
                        return Mode::Paused;
                    }
                    if let Some(until) = text
                        .strip_prefix("until:")
                        .and_then(|v| v.parse::<i64>().ok())
                        .filter(|v| *v >= 0)
                    {
                        return Mode::Snoozed { until };
                    }
                    if let Some(session) =
                        text.strip_prefix("armed:").filter(|v| valid_label(v, 128))
                    {
                        return Mode::Armed {
                            session: session.into(),
                        };
                    }
                }
            }
        }
        self.storage
            .read_json(&self.mode_path(), Value::Null)
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default()
    }
    pub fn notifications_enabled(&self, at: f64) -> bool {
        match self.mode() {
            Mode::Paused => false,
            Mode::Snoozed { until } => at >= until as f64,
            Mode::Armed { .. } => true,
        }
    }
    fn cooldown_seconds(alert: &Alert) -> f64 {
        if alert.severity == Severity::Critical {
            CRITICAL_COOLDOWN
        } else {
            DEFAULT_COOLDOWN
        }
    }
    fn key(alert: &Alert) -> String {
        sha256(alert.title.as_bytes())
    }
    pub fn emit<N: Notifier + ?Sized>(
        &self,
        notifier: &N,
        alert: &Alert,
        at: f64,
    ) -> Result<AlertOutcome> {
        if alert.title.trim().is_empty()
            || alert.title.len() > 240
            || alert.title.chars().any(char::is_control)
            || alert.message.len() > 2_000
            || !at.is_finite()
        {
            return Err(invalid("通知内容无效"));
        }
        if !self.notifications_enabled(at) {
            return Ok(AlertOutcome::Muted);
        }
        if alert.severity == Severity::Info {
            return Ok(AlertOutcome::InfoOnly);
        }
        let _lock = self.storage.lock("alert-cooldowns", None)?;
        let mut cooldowns: Cooldowns = self
            .storage
            .read_json(&self.cooldowns_path(), json!({}))
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let key = Self::key(alert);
        // A failed warning must be throttled without recording delivery or
        // suppressing a subsequent critical alert with the same title.
        let failure_key = format!("{}:{}", key, if alert.severity == Severity::Critical { "critical" } else { "warning" });
        if let Some(failure) = cooldowns.failures.get(&failure_key) {
            if at < failure.attempted_at {
                return Ok(AlertOutcome::ClockRollback);
            }
            if at - failure.attempted_at < failure.retry_seconds() {
                return Ok(AlertOutcome::Cooldown);
            }
        }
        if let Some(last) = cooldowns.entries.get(&key).copied() {
            if at < last {
                return Ok(AlertOutcome::ClockRollback);
            }
            if at - last < Self::cooldown_seconds(alert) {
                return Ok(AlertOutcome::Cooldown);
            }
        }
        if alert.severity == Severity::Critical {
            // Reserve before dispatch so repeated critical observations cannot
            // enqueue duplicate notifications while the request is in flight.
            cooldowns.entries.insert(key.clone(), at);
            self.storage.atomic_json(
                &self.cooldowns_path(),
                &serde_json::to_value(&cooldowns).map_err(|_| invalid("冷却状态无效"))?,
            )?;
        }
        match notifier.notify(alert) {
            Ok(()) => {
                cooldowns.entries.insert(key, at);
                cooldowns.failures.remove(&failure_key);
                self.storage.atomic_json(
                    &self.cooldowns_path(),
                    &serde_json::to_value(cooldowns).map_err(|_| invalid("冷却状态无效"))?,
                )?;
                self.append(
                    "alert-dispatched",
                    EventFields {
                        status: Some("sent".into()),
                        operation: Some(alert_purpose(&alert.title).into()),
                        action: Some(
                            match alert.severity {
                                Severity::Critical => "critical",
                                Severity::Warning => "warning",
                                Severity::Info => "info",
                            }
                            .into(),
                        ),
                        ..Default::default()
                    },
                    at,
                )?;
                Ok(AlertOutcome::Sent)
            }
            Err(error) => {
                let consecutive_failures = cooldowns.failures.get(&failure_key)
                    .map_or(1, |v| v.consecutive_failures.saturating_add(1));
                cooldowns.failures.insert(failure_key, FailureCooldown { attempted_at: at, consecutive_failures });
                self.storage.atomic_json(
                    &self.cooldowns_path(),
                    &serde_json::to_value(&cooldowns).map_err(|_| invalid("冷却状态无效"))?,
                )?;
                let suppress_repeat_unauth = error.code == "notification_not_authorized"
                    && consecutive_failures > 1
                    && alert.title != "Agent-Watch-Test";
                if !suppress_repeat_unauth {
                    self.append(
                        "alert-failed",
                        EventFields {
                            status: Some("failed".into()),
                            operation: Some(alert_purpose(&alert.title).into()),
                            code: Some(if valid_label(&error.code, 80) {
                                error.code
                            } else {
                                "notify_failed".into()
                            }),
                            ..Default::default()
                        },
                        at,
                    )?;
                }
                Ok(AlertOutcome::Failed("notification_failed".into()))
            }
        }
    }
    /// `test-alert` maps here. The dispatcher supplies a platform notifier; this
    /// module delegates platform delivery and records a failure when it fails.
    pub fn test_alert<N: Notifier + ?Sized>(&self, notifier: &N, at: f64) -> Result<AlertOutcome> {
        let alert = Alert {
            title: "Agent-Watch-Test".into(),
            message: "Agent Watch notification test".into(),
            severity: Severity::Warning,
        };
        self.emit(notifier, &alert, at)
    }
}

#[cfg(test)]
mod vpn_audit_tests {
    use super::*;
    use crate::{monitor_snapshot::present_event, storage::Paths};

    #[test]
    fn vpn_transition_and_block_summary_render_locally_but_strip_on_export() {
        let root = std::env::temp_dir().join(format!("cw-vpn-audit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let events = EventStore::new(store);

        let mut targets = BTreeMap::new();
        targets.insert(normalize_blocked_target_host_port("ChatGPT.COM:443"), 10);
        targets.insert(normalize_blocked_target_host_port("1.2.3.4:443"), 2);
        assert!(targets.contains_key("chatgpt.com:443"));
        assert!(targets.contains_key("ip_literal:443"));

        let vpn_ev = events
            .append(
                "vpn-transition",
                EventFields {
                    operation: Some("channel_supervisor".into()),
                    action: Some("node_changed".into()),
                    status: Some("blocked".into()),
                    code: Some("vpn_expectation_mismatched".into()),
                    vpn_audit: Some(VpnAuditRecord {
                        transition: "node_changed".into(),
                        vpn_mode: Some("external".into()),
                        previous_node: Some("🇯🇵 日本家宽 11丨3x JP".into()),
                        current_node: Some("🇺🇸 美国星链 | 10x US".into()),
                        expected_node: Some("🇯🇵 日本家宽 11丨3x JP".into()),
                        previous_ip: Some("106.178.135.114".into()),
                        current_ip: Some("98.97.25.82".into()),
                        previous_country: Some("JP".into()),
                        current_country: Some("US".into()),
                        gate_action: Some("revoked_preserve_process".into()),
                        mismatch_fields: vec!["expected_node".into()],
                    }),
                    ..Default::default()
                },
                100.0,
            )
            .unwrap();
        let sum_ev = events
            .append(
                "gateway-block-summary",
                EventFields {
                    operation: Some("channel_enforcer".into()),
                    family: Some("openai".into()),
                    action: Some("block_window_summary".into()),
                    status: Some("blocked".into()),
                    code: Some("vpn_expectation_mismatched".into()),
                    gateway_block_summary: Some(GatewayBlockSummary {
                        window_seconds: 120.0,
                        total_blocked: 12,
                        reason_code: "vpn_expectation_mismatched".into(),
                        targets,
                    }),
                    ..Default::default()
                },
                101.0,
            )
            .unwrap();

        let rendered_vpn = present_event(vpn_ev);
        assert!(rendered_vpn["detail"].as_str().unwrap().contains("🇺🇸 美国星链 | 10x US"));
        assert!(rendered_vpn["detail"].as_str().unwrap().contains("98.97.25.82[US]"));
        let rendered_sum = present_event(sum_ev);
        assert!(rendered_sum["detail"].as_str().unwrap().contains("chatgpt.com:443 (10次)"));

        let exported = serde_json::to_string(&events.export(100).unwrap()).unwrap();
        assert!(!exported.contains("美国星链"));
        assert!(!exported.contains("98.97.25.82"));
        assert!(!exported.contains("chatgpt.com"));

        std::fs::remove_dir_all(root).unwrap();
    }
}

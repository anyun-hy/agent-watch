//! Asynchronous, bounded, privacy-redacted per-flow gateway log (`gateway-flows.jsonl`).
//!
//! Records one sanitized JSON line per attributed gateway connection on completion
//! or denial inside `~/Library/Application Support/AgentWatch/` (`0600` mode,
//! `10 MiB × 2` rotation). Never logs URL paths/queries, headers, cookies, tokens,
//! bodies, account emails, or raw destination IPs, and never blocks relay threads.
use crate::{events::normalize_blocked_target_host_port, storage::StateStore};
use agent_watch_core::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        Arc,
    },
    thread,
};

pub const GATEWAY_FLOW_LOG_FILE: &str = "gateway-flows.jsonl";
pub const GATEWAY_FLOW_LOG_PREVIOUS_FILE: &str = "gateway-flows.previous.jsonl";
pub const GATEWAY_FLOW_MAX_BYTES: u64 = 10 * 1024 * 1024;
const GATEWAY_FLOW_QUEUE_CAPACITY: usize = 2048;

/// One sanitized, export-safe gateway connection record. Every key matches
/// `diagnostic_bundle::allowed` so exports retain full analytical context
/// without ever carrying headers, URL queries, tokens, emails, or bare IPs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayFlowRecord {
    pub schema: u8,
    pub time: f64,
    pub flow_id: String,
    pub family: String,
    pub pid: u32,
    pub role: String,
    pub protocol: String,
    pub target: String,
    pub action: String,
    pub reason_code: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

impl GatewayFlowRecord {
    pub fn sanitized(mut self) -> Self {
        self.schema = 1;
        if !self.time.is_finite() || self.time < 0.0 {
            self.time = 0.0;
        }
        self.flow_id = sanitize_identifier(&self.flow_id, 96, "flow-unknown");
        self.family = sanitize_identifier(&self.family, 32, "unknown");
        self.role = match self.role.as_str() {
            "desktop_main" | "desktop_helper" | "cli" | "child" | "browser" | "mcp" | "launcher" => {
                self.role
            }
            _ => "other".into(),
        };
        self.protocol = match self.protocol.as_str() {
            "connect" | "http" | "tcp" | "dns" | "udp_quic" | "unsupported" => self.protocol,
            _ => "other".into(),
        };
        self.target = normalize_blocked_target_host_port(&self.target);
        self.action = if self.action == "allowed" {
            "allowed".into()
        } else {
            "denied".into()
        };
        self.reason_code = self
            .reason_code
            .take()
            .and_then(|raw| sanitize_optional_code(&raw));
        self
    }
}

fn sanitize_identifier(raw: &str, max_len: usize, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return fallback.into();
    }
    trimmed.to_ascii_lowercase()
}

fn sanitize_optional_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Some("other".into());
    }
    Some(trimmed.to_ascii_lowercase())
}

#[derive(Clone)]
pub struct GatewayFlowLogger {
    tx: SyncSender<GatewayFlowRecord>,
    dropped: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    #[cfg(test)]
    worker: Arc<std::sync::Mutex<Option<thread::JoinHandle<()>>>>,
}

impl GatewayFlowLogger {
    pub fn start(storage: StateStore) -> Result<Self> {
        Self::start_with_max_bytes(storage, GATEWAY_FLOW_MAX_BYTES)
    }

    pub fn start_with_max_bytes(storage: StateStore, max_bytes: u64) -> Result<Self> {
        let base = storage.paths.base();
        storage.private_dir(&base)?;
        let active_path = base.join(GATEWAY_FLOW_LOG_FILE);
        let previous_path = base.join(GATEWAY_FLOW_LOG_PREVIOUS_FILE);
        storage.guarded(&active_path)?;
        storage.guarded(&previous_path)?;

        let (tx, rx) = mpsc::sync_channel::<GatewayFlowRecord>(GATEWAY_FLOW_QUEUE_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let failed_worker = failed.clone();
        let max_bytes = max_bytes.max(1024);

        let _handle = thread::Builder::new()
            .name("gateway-flow-log".into())
            .spawn(move || {
                let mut writer = RotatingFlowWriter::new(storage, active_path, previous_path, max_bytes);
                while let Ok(first) = rx.recv() {
                    if !writer.write_record(&first) {
                        failed_worker.fetch_add(1, Ordering::Relaxed);
                    }
                    // Drain bursts before flushing so steady-state throughput stays high.
                    while let Ok(next) = rx.try_recv() {
                        if !writer.write_record(&next) {
                            failed_worker.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if !writer.flush() {
                        failed_worker.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = writer.flush();
            })
            .map_err(|_| CoreError::new("gateway_flow_log_start_failed", "无法启动网关连接流水日志线程"))?;

        Ok(Self {
            tx,
            dropped,
            failed,
            #[cfg(test)]
            worker: Arc::new(std::sync::Mutex::new(Some(_handle))),
        })
    }

    pub fn record(&self, entry: GatewayFlowRecord) {
        let clean = entry.sanitized();
        match self.tx.try_send(clean) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn failed_count(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }
}

struct RotatingFlowWriter {
    storage: StateStore,
    active_path: PathBuf,
    previous_path: PathBuf,
    max_bytes: u64,
    writer: Option<BufWriter<File>>,
    current_bytes: u64,
}

impl RotatingFlowWriter {
    fn new(
        storage: StateStore,
        active_path: PathBuf,
        previous_path: PathBuf,
        max_bytes: u64,
    ) -> Self {
        Self {
            storage,
            active_path,
            previous_path,
            max_bytes,
            writer: None,
            current_bytes: 0,
        }
    }

    fn ensure_open(&mut self) -> bool {
        if self.writer.is_some() {
            return true;
        }
        let Some(parent) = self.active_path.parent() else {
            return false;
        };
        if self.storage.private_dir(parent).is_err()
            || self.storage.guarded(&self.active_path).is_err()
        {
            return false;
        }
        let file = match OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.active_path)
        {
            Ok(f) => f,
            Err(_) => return false,
        };
        self.current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.writer = Some(BufWriter::new(file));
        true
    }

    fn rotate(&mut self) -> bool {
        let _ = self.flush();
        self.writer = None;
        if self.storage.guarded(&self.active_path).is_err()
            || self.storage.guarded(&self.previous_path).is_err()
        {
            return false;
        }
        if Path::new(&self.active_path).exists()
            && fs::rename(&self.active_path, &self.previous_path).is_err()
        {
            return false;
        }
        self.current_bytes = 0;
        self.ensure_open()
    }

    fn write_record(&mut self, record: &GatewayFlowRecord) -> bool {
        let Ok(mut line) = serde_json::to_vec(record) else {
            return false;
        };
        line.push(b'\n');
        let line_len = line.len() as u64;
        if !self.ensure_open() {
            return false;
        }
        if self.current_bytes > 0 && self.current_bytes.saturating_add(line_len) > self.max_bytes {
            if !self.rotate() {
                return false;
            }
        }
        let Some(ref mut writer) = self.writer else {
            return false;
        };
        if writer.write_all(&line).is_err() {
            self.writer = None;
            return false;
        }
        self.current_bytes = self.current_bytes.saturating_add(line_len);
        true
    }

    fn flush(&mut self) -> bool {
        let Some(ref mut writer) = self.writer else {
            return true;
        };
        if writer.flush().is_err() {
            self.writer = None;
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sanitizes_targets_and_codes_without_leaking_ips_or_queries() {
        let rec = GatewayFlowRecord {
            schema: 9,
            time: f64::NAN,
            flow_id: "Flow-Antigravity-7".into(),
            family: "Antigravity".into(),
            pid: 42,
            role: "child".into(),
            protocol: "connect".into(),
            target: "142.250.196.10:443".into(),
            action: "allowed".into(),
            reason_code: None,
            bytes_up: 100,
            bytes_down: 200,
            duration_ms: 55,
        }
        .sanitized();
        assert_eq!(rec.schema, 1);
        assert_eq!(rec.time, 0.0);
        assert_eq!(rec.flow_id, "flow-antigravity-7");
        assert_eq!(rec.family, "antigravity");
        assert_eq!(rec.target, "ip_literal:443");

        let bad = GatewayFlowRecord {
            schema: 1,
            time: 10.0,
            flow_id: "bad id!".into(),
            family: "openai".into(),
            pid: 9,
            role: "weird".into(),
            protocol: "ws".into(),
            target: "https://user:secret@example.com/path?token=abc".into(),
            action: "denied".into(),
            reason_code: Some("bad reason with spaces".into()),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 1,
        }
        .sanitized();
        assert_eq!(bad.flow_id, "flow-unknown");
        assert_eq!(bad.role, "other");
        assert_eq!(bad.protocol, "other");
        assert_eq!(bad.target, "other_target");
        assert_eq!(bad.reason_code.as_deref(), Some("other"));
    }

    #[test]
    fn writes_0600_jsonl_and_rotates_to_previous_file() {
        let root = std::env::temp_dir().join(format!(
            "aw-flow-log-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let paths = Paths::new(&root).unwrap();
        let store = StateStore::new(paths.clone());
        let logger = GatewayFlowLogger::start_with_max_bytes(store, 1024).unwrap();
        for i in 0..20 {
            logger.record(GatewayFlowRecord {
                schema: 1,
                time: 1_700_000_000.0 + f64::from(i),
                flow_id: format!("flow-antigravity-{i}"),
                family: "antigravity".into(),
                pid: 1000 + i,
                role: "child".into(),
                protocol: "connect".into(),
                target: "cloudaicompanion.googleapis.com:443".into(),
                action: if i % 2 == 0 { "allowed" } else { "denied" }.into(),
                reason_code: (i % 2 != 0).then(|| "external_bypass_blocked".into()),
                bytes_up: 128,
                bytes_down: 512,
                duration_ms: 25,
            });
        }
        let handle = logger.worker.lock().unwrap().take().unwrap();
        drop(logger);
        handle.join().unwrap();

        let active = paths.base().join(GATEWAY_FLOW_LOG_FILE);
        let prev = paths.base().join(GATEWAY_FLOW_LOG_PREVIOUS_FILE);
        assert!(active.is_file());
        assert!(prev.is_file(), "expected rotated previous log file");
        let mode = fs::symlink_metadata(&active).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let content = fs::read_to_string(&active).unwrap();
        let first: GatewayFlowRecord =
            serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(first.target, "cloudaicompanion.googleapis.com:443");
        let _ = fs::remove_dir_all(&root);
    }
}

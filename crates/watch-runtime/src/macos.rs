//! Production macOS facts and explicitly authorized OS adapters.
#![forbid(unsafe_code)]

use crate::{
    audit_store::AuditSystem,
    commands::{ReadCommand, ReadRunner, ServiceLabel},
    native::{self, Observer},
    network_client::{NetworkClient, Transport},
    onboarding::OnboardingSystem,
    repair::RepairSystem,
    sampler::{pinned_node, ProcessRound, Sampler, SocketRound},
    services::ServiceSystem,
    storage::{sha256, StateStore},
};
use agent_watch_core::{
    config::Config,
    error::{CoreError, Result},
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}, time::Duration};

/// Match complete executable prefixes, never a display name or command argument.
pub(crate) fn proxy_mode(executable: &str) -> Option<&'static str> {
    let basename = executable.rsplit('/').next().unwrap_or("");
    for (mode, prefixes) in [
        ("tag", &["/Applications/TAG.app/Contents/", "/Applications/TAGv2.app/Contents/"][..]),
        (
            "flclash",
            &[
                "/Applications/FlClash.app/Contents/",
                "/Library/PrivilegedHelperTools/com.follow.clash",
            ][..],
        ),
        (
            "clash-verge",
            &[
                "/Applications/Clash Verge.app/Contents/",
                "/Applications/Mihomo Party.app/Contents/",
                "/Library/PrivilegedHelperTools/io.github.clash-verge",
                "/Library/PrivilegedHelperTools/org.mihomo.party",
            ][..],
        ),
        ("shadowrocket", &["/Applications/Shadowrocket.app/"][..]),
        (
            "sing-box",
            &[
                "/opt/homebrew/Cellar/sing-box/",
                "/usr/local/Cellar/sing-box/",
                "/usr/local/bin/sing-box",
            ][..],
        ),
        (
            "clashx",
            &[
                "/Applications/ClashX.app/",
                "/Applications/ClashX Meta.app/",
                "/Library/PrivilegedHelperTools/com.west2online.ClashX",
            ][..],
        ),
        (
            "surge",
            &[
                "/Applications/Surge.app/",
                "/Library/PrivilegedHelperTools/com.nssurge.",
            ][..],
        ),
    ] {
        if !prefixes.iter().any(|prefix| executable.starts_with(prefix)) {
            continue;
        }
        let core_match = match mode {
            "tag" => basename.contains("mihomo"),
            "clash-verge" => {
                basename.contains("mihomo")
                    || basename.contains("clash-meta")
                    || executable.starts_with("/Library/PrivilegedHelperTools/io.github.clash-verge")
                    || executable.starts_with("/Library/PrivilegedHelperTools/org.mihomo.party")
            }
            "flclash" => {
                basename.eq_ignore_ascii_case("FlClashCore")
                    || basename.contains("mihomo")
                    || executable.starts_with("/Library/PrivilegedHelperTools/com.follow.clash")
            }
            _ => true,
        };
        if core_match {
            return Some(mode);
        }
    }
    None
}

fn active_tunnel_interface(interfaces: &str, wanted: &str) -> bool {
    let is_tun_name = (wanted.starts_with("utun")
        || wanted.starts_with("ipsec")
        || wanted.starts_with("ppp"))
        && wanted
            .chars()
            .skip_while(|c| c.is_ascii_alphabetic())
            .all(|c| c.is_ascii_digit());
    if !is_tun_name {
        return false;
    }
    let mut current = "";
    for line in interfaces.lines() {
        if !line.starts_with(char::is_whitespace) {
            current = line.split(':').next().unwrap_or("");
            if current == wanted && line.contains("<UP") {
                return true;
            }
        } else if current == wanted && line.trim_start().starts_with("inet ") {
            return true;
        }
    }
    false
}

fn route_interface(route: &str) -> Option<&str> {
    route
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
        .filter(|v| !v.is_empty())
}

fn fake_ip_interface(interfaces: &str, wanted: &str) -> bool {
    let mut current = "";
    for line in interfaces.lines() {
        if !line.starts_with(char::is_whitespace) {
            current = line.split(':').next().unwrap_or("");
        } else if current == wanted {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("inet")
                && fields.next().is_some_and(|ip| {
                    ip.parse::<std::net::Ipv4Addr>()
                        .is_ok_and(|ip| ip.octets()[0] == 198 && matches!(ip.octets()[1], 18 | 19))
                })
            {
                return true;
            }
        }
    }
    false
}

pub use crate::macos_mutations::FixedMacosMutator;

/// Writes are impossible unless the host explicitly hands this adapter a
/// permit. The desktop's normal read-only construction uses `ReadOnly`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    ReadOnly,
    ExplicitPermit,
}
pub trait Mutator: Send {
    fn apply(&mut self, action: &Value) -> Result<()>;
    fn restore(&mut self, action: &Value) -> Result<bool>;
}
pub struct Macos<R: ReadRunner, T: Transport, M: Mutator> {
    /// False only for audits running inside the resident evidence worker.
    pub request_evidence: bool,
    pub runner: R,
    pub network: NetworkClient<T>,
    pub storage: StateStore,
    pub authority: Authority,
    pub mutator: M,
    pub probes: std::sync::Arc<dyn crate::online_probes::OnlineProbes>,
}

fn observed_identity(identity: &agent_watch_system::ProcessKernelIdentity) -> Value {
    json!({"pid":identity.pid,"uid":identity.uid,"executable":identity.executable_path,
        "start_seconds":identity.start_seconds,"start_microseconds":identity.start_microseconds,"audit_token":identity.audit_token})
}

fn guard_process_candidate(
    pid: u32,
    row: &Value,
    uid: u32,
    backend: &std::path::Path,
    backend_owner_pid: Option<u32>,
) -> bool {
    let executable = row["executable"].as_str().unwrap_or("");
    ((row["uid"] == 0 || row["uid"] == uid) && proxy_mode(executable).is_some())
        || (Some(executable) == backend.to_str() && backend_owner_pid.is_none_or(|owner| pid == owner))
}

/// Compare only the proxy/backend set from an in-flight round with a newer
/// primary observation. Missing or stale input is never an unchanged context.
pub fn guard_round_matches(current: &ProcessRound, newer: &ProcessRound, backend: &std::path::Path) -> bool {
    guard_round_matches_for_owner(current, newer, backend, None)
}

/// Same comparison as `guard_round_matches`, scoped to the single active daemon
/// owner PID when matching `backend` so transient same-binary subprocesses
/// (`--channel-audit-worker`, CLI queries) never look like daemon turnover.
pub fn guard_round_matches_for_owner(
    current: &ProcessRound,
    newer: &ProcessRound,
    backend: &std::path::Path,
    backend_owner_pid: Option<u32>,
) -> bool {
    const MAX_IN_FLIGHT_PROBE_SPAN: f64 = 60.0;
    let context = |round: &ProcessRound, max_age: f64| -> Option<Value> {
        let observation = round.system_processes.as_ref()?;
        let now = native::now();
        if ![round.observed_at, observation.observed_at].iter()
            .all(|at| (0.0..=max_age).contains(&(now - at))) { return None; }
        let processes = observation.processes.as_ref().ok()?.iter()
            .filter(|(pid, row)| guard_process_candidate(**pid, row, round.uid, backend, backend_owner_pid))
            .map(|(pid, row)| json!({"pid":pid,"uid":row["uid"],"executable":row["executable"],"stamp":row["stamp"],
                "birth":if row["uid"] == 0 { observation.root_starts.get(pid).map(|start| json!(start)) }
                    else { round.identities.get(pid).map(|identity| json!((identity.start_seconds,identity.start_microseconds))) }}))
            .collect::<Vec<_>>();
        Some(json!({"uid":round.uid,"processes":processes}))
    };
    let same_round = current.observed_at == newer.observed_at;
    let newer_ttl = if same_round {
        MAX_IN_FLIGHT_PROBE_SPAN
    } else {
        crate::process_disposition::INTENT_TTL
    };
    context(current, MAX_IN_FLIGHT_PROBE_SPAN)
        .zip(context(newer, newer_ttl))
        .is_some_and(|(current, newer)| current == newer)
}

struct BackendFacts {
    sampling_healthy: bool,
    guard_healthy: bool,
    sampling_native: bool,
    guard_native: bool,
    sampling_detail: &'static str,
    guard_detail: &'static str,
    diagnostics: Value,
}

/// A fresh observation and independently verified backend are both required;
/// a matching policy alone never makes an unhealthy guard ready.
pub fn guard_heartbeat_confirmed(
    config: &Config,
    backend: bool,
    now: f64,
    heartbeat: &Value,
) -> bool {
    let age = heartbeat["time"].as_f64().map(|time| now - time);
    config.enabled
        && config.guard_enabled
        && backend
        && age.is_some_and(|age| (0.0..=35.0).contains(&age))
        && heartbeat["status"] == "ok"
        && crate::config_store::guard_heartbeat_policy_matches(heartbeat, config) == Some(true)
}

pub const GUARD_SERVICE_PULSE_MAX_AGE: Duration = Duration::from_secs(15);

/// The service pulse is independent of collector completion. A present but
/// invalid pulse cannot fall back to an older sampling heartbeat.
fn guard_service_pulse(pulse: &Value, pid: u32, stamp: &str, sample_fresh: bool, now: f64) -> bool {
    if pulse.is_null() { return sample_fresh; }
    pulse["schema"] == 1 && pulse["pid"] == pid
        && pulse["start_stamp"].as_str().is_some_and(|s| s.split_whitespace().eq(stamp.split_whitespace()))
        && pulse["time"].as_f64().is_some_and(|at| at.is_finite() && (0.0..=GUARD_SERVICE_PULSE_MAX_AGE.as_secs_f64()).contains(&(now - at)))
}

#[cfg(test)]
mod service_liveness_tests {
    use super::*;
    #[test]
    fn authority_pulse_survives_slow_sampling_without_refreshing_protection_evidence() {
        let pulse = json!({"schema":1,"pid":42,"start_stamp":"same-start","time":999.0});
        assert!(guard_service_pulse(&pulse,42,"same-start",false,1000.0));
        let config = Config { enabled:true, guard_enabled:true, ..Config::default_for_new_install() };
        let evidence = json!({"status":"ok","time":900.0,"completed_at":1000.0,
            "guard_policy_v1":crate::config_store::guard_policy_digest(&config).unwrap()});
        assert!(!guard_heartbeat_confirmed(&config,true,1000.0,&evidence));
        assert!(!guard_service_pulse(&pulse,42,"same-start",true,1015.0));
        assert!(!guard_service_pulse(&pulse,43,"same-start",true,1000.0));
        assert!(!guard_service_pulse(&pulse,42,"reused-pid",true,1000.0));
        assert!(!guard_service_pulse(&pulse,42,"same-start",true,998.0));
        assert!(!guard_service_pulse(&json!({"invalid":true}),42,"same-start",true,1000.0));
        assert!(guard_service_pulse(&Value::Null,42,"same-start",true,1000.0));
        assert!(!guard_service_pulse(&Value::Null,42,"same-start",false,1000.0));
    }
}

/// Observe the original tool's existing receipt only. This never installs,
/// starts, configures, or writes to that independent service.
pub fn read_original_guard_receipt(path: &std::path::Path, expected_uid: u32) -> Option<Value> {
    // The independent writer replaces this file atomically every second. One
    // bounded retry handles a rename during the metadata sandwich without
    // relaxing ownership, no-follow, size, or content validation.
    (0..2).find_map(|_| read_original_guard_receipt_once(path, expected_uid))
}

fn read_original_guard_receipt_once(path: &std::path::Path, expected_uid: u32) -> Option<Value> {
    #[cfg(target_os = "macos")]
    const NOFOLLOW: i32 = 0x100;
    #[cfg(not(target_os = "macos"))]
    const NOFOLLOW: i32 = 0x20000;
    let before = fs::symlink_metadata(path).ok()?;
    let trusted = |m: &fs::Metadata| m.is_file() && !m.file_type().is_symlink()
        && m.uid() == expected_uid && m.mode() & 0o022 == 0 && m.len() > 0 && m.len() <= 4096;
    if !trusted(&before) { return None; }
    let file = fs::OpenOptions::new().read(true).custom_flags(NOFOLLOW).open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !trusted(&opened) || before.dev() != opened.dev() || before.ino() != opened.ino() { return None; }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
    let after = fs::symlink_metadata(path).ok()?;
    if bytes.len() > 4096 || !trusted(&after) || before.dev() != after.dev()
        || before.ino() != after.ino() || before.mode() != after.mode()
        || before.mtime() != after.mtime() || before.mtime_nsec() != after.mtime_nsec()
        || before.len() != after.len() { return None; }
    let mut fields = BTreeMap::new();
    for line in std::str::from_utf8(&bytes).ok()?.lines() {
        let (key, value) = line.split_once('=')?;
        if fields.insert(key, value).is_some() { return None; }
    }
    if fields.get("schema") != Some(&"1") { return None; }
    let at = fields.get("time")?.parse::<f64>().ok()?;
    if !at.is_finite() || at <= 0.0 { return None; }
    let mode = *fields.get("mode")?;
    let result = *fields.get("result")?;
    if mode.is_empty() || mode.len() > 32 || !mode.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-')
        || result.is_empty() || result.len() > 64 || !result.bytes().all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_')) { return None; }
    Some(json!({"schema":1,"time":at,"mode":mode,"result":result}))
}
impl<R: ReadRunner, T: Transport, M: Mutator> Macos<R, T, M> {
    pub fn environment(&self) -> Result<Value> {
        Observer {
            runner: &self.runner,
        }
        .environment()
    }
    fn read(&self, command: ReadCommand) -> Option<String> {
        let output = self
            .runner
            .run(command, &[], Duration::from_secs(3), 256 * 1024)
            .ok()?;
        (output.status == 0)
            .then(|| output.text().ok().map(str::to_owned))
            .flatten()
    }
    fn helper(&self) -> Value {
        let path =
            std::path::Path::new("/Library/Application Support/AgentWatch/watch-admin.sh");
        let meta = fs::symlink_metadata(path).ok();
        let parent = path.parent().and_then(|p| fs::symlink_metadata(p).ok());
        let root = meta.as_ref().is_some_and(|m| {
            m.is_file()
                && !m.file_type().is_symlink()
                && m.uid() == 0
                && (m.mode() & 0o022) == 0
                && m.len() <= 1024 * 1024
        }) && parent.is_some_and(|m| {
            m.is_dir() && !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0
        });
        let hash = if root {
            fs::read(path).ok().map(|b| sha256(&b))
        } else {
            None
        };
        let expected = sha256(include_bytes!("../../../monitor/Resources/watch-admin.sh"));
        // This pinned source implements ABI 1. Reading its exact hash needs no
        // administrator prompt; executing its root-only `status` as a normal
        // user would falsely label every installed helper unavailable.
        let trusted = root && hash.as_deref() == Some(expected.as_str());
        json!({"trusted":trusted,"abi":if trusted{Some(1)}else{None},"root_owned":root,"sha256":hash,"expected_sha256":expected,"source":"root-owned helper / exact bundled ABI 1 hash"})
    }
    fn job(&self, label: ServiceLabel) -> Value {
        self.job_observation(ReadCommand::LaunchctlSystem { label })
    }
    fn job_observation(&self, command: ReadCommand) -> Value {
        match self
            .runner
            .run(command, &[], Duration::from_secs(3), 256 * 1024)
        {
            Ok(out) if out.status == 0 => {
                let text = out.text().unwrap_or("");
                let field = |name: &str| {
                    text.lines()
                        .find_map(|line| line.trim().strip_prefix(name).map(str::trim))
                };
                json!({"registered":true,"trusted":false,"state":field("state =").unwrap_or("unknown"),"last_exit":field("last exit code =").and_then(|v|v.parse::<i32>().ok()),"pid":field("pid =").and_then(|v|v.parse::<u32>().ok()),"definition":null,"detail":"已读取任务；定义文件仍需独立验证"})
            }
            Ok(out)
                if out
                    .error_text()
                    .ok()
                    .is_some_and(|v| v.contains("Could not find service")) =>
            {
                json!({"registered":false,"trusted":false,"state":"absent","definition":null})
            }
            _ => {
                json!({"registered":null,"trusted":false,"state":"unknown","definition":null,"detail":"系统任务状态读取失败，不能判定为已停止"})
            }
        }
    }
    fn gui_updater(&self) -> Value {
        let uid = self
            .environment()
            .ok()
            .and_then(|v| v["uid"].as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0);
        uid.map(|uid| self.job_observation(ReadCommand::LaunchctlGuiUpdater { uid }))
            .unwrap_or_else(
                || json!({"registered":null,"trusted":false,"state":"unknown","definition":null}),
            )
    }
    fn backend_facts(&self) -> BackendFacts { self.backend_facts_using(None) }

    fn backend_facts_using(&self, table: Option<&Result<BTreeMap<u32, Value>>>) -> BackendFacts {
        let mut diagnostics = json!({"reason":"unavailable","observed_at":native::now()});
        let unavailable = |reason, detail, mut diagnostics: Value| {
            diagnostics["reason"] = json!(reason);
            diagnostics["detail"] = json!(detail);
            if diagnostics["sampling_state"] != "stale" {
                diagnostics["sampling_state"] = json!("incomplete");
            }
            diagnostics["backend_alive"] = json!(false);
            BackendFacts {
                sampling_healthy: false,
                guard_healthy: false,
                sampling_native: false,
                guard_native: false,
                sampling_detail: detail,
                guard_detail: detail,
                diagnostics,
            }
        };
        let sample = self.storage.read_bytes(&self.storage.paths.watch().join("state/heartbeat"), 4096);
        let bytes = sample.as_ref().ok().and_then(Option::as_deref);
        diagnostics["heartbeat_present"] = json!(bytes.is_some());
        let monitor = bytes.and_then(|raw| std::str::from_utf8(raw).ok()).and_then(|text| {
            let fields: Vec<_> = text.trim().split('|').collect();
            if fields.len() != 5 || !matches!(fields[3], "ok" | "error") { return None; }
            Some((fields[0].parse::<u32>().ok()?, fields[1], fields[2].parse::<f64>().ok()?, fields[3]))
        });
        let now = native::now();
        let pulse = crate::services::read_guard_heartbeat(&self.storage).unwrap_or_else(|_| json!({"invalid":true}));
        let service_identity = pulse["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok())
            .zip(pulse["start_stamp"].as_str().filter(|stamp| !stamp.is_empty()))
            .filter(|(pid, stamp)| guard_service_pulse(&pulse, *pid, stamp, false, now));
        let Some((pid, stamp)) = service_identity.or(monitor.map(|(pid, stamp, _, _)| (pid,stamp))) else {
            let reason = match &sample {
                Err(error) => {
                    diagnostics["source_error_code"] = json!(error.code);
                    "heartbeat_unreadable"
                }
                Ok(Some(_)) => "heartbeat_format",
                Ok(None) => "heartbeat_missing",
            };
            return unavailable(reason, "采样和保护监督均未取得可核对的心跳身份", diagnostics);
        };
        let matching_sample = monitor.filter(|(sample_pid, sample_stamp, _, _)|
            *sample_pid == pid && sample_stamp.split_whitespace().eq(stamp.split_whitespace()));
        let age = matching_sample.map(|(_,_,at,_)| now - at).filter(|age| age.is_finite());
        let sampling_fresh = age.is_some_and(|age| (0.0..=30.0).contains(&age));
        let sampling_complete = matching_sample.is_some_and(|(_,_,_,status)| status == "ok");
        let sampling_healthy = sampling_fresh && sampling_complete;
        diagnostics["heartbeat_pid"] = json!(pid);
        diagnostics["heartbeat_status"] = json!(matching_sample.map(|(_,_,_,status)| status));
        diagnostics["heartbeat_age_seconds"] = json!(age);
        diagnostics["sampling_state"] = json!(if age.is_some() && !sampling_fresh { "stale" }
            else if sampling_healthy { "complete" } else { "incomplete" });
        let service_fresh = guard_service_pulse(&pulse, pid, stamp, sampling_fresh, now);
        diagnostics["service_heartbeat_present"] = json!(!pulse.is_null());
        diagnostics["service_heartbeat_age_seconds"] = pulse["time"].as_f64()
            .and_then(|at| (now - at).is_finite().then_some(json!(now - at))).unwrap_or(Value::Null);
        let sampled_table;
        let table = match match table {
            Some(table) => table,
            None => {
                sampled_table = Sampler::new(&self.runner, self.storage.paths.clone()).process_table();
                &sampled_table
            }
        } {
            Ok(table) => table,
            Err(e) => {
                diagnostics["source_error_code"] = json!(e.code);
                return unavailable("process_sample_failed", "系统进程采样失败", diagnostics);
            }
        };
        diagnostics["process_found"] = json!(table.contains_key(&pid));
        let Some(process) = table.get(&pid) else {
            return unavailable("pid_unconfirmed", "心跳 PID 已退出或无法确认", diagnostics);
        };
        let Some(uid) = process["uid"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0)
        else {
            return unavailable("uid_invalid", "采集后台用户身份无效", diagnostics);
        };
        let same_stamp = process["stamp"]
            .as_str()
            .is_some_and(|v| v.split_whitespace().eq(stamp.split_whitespace()));
        let job = self.job_observation(ReadCommand::LaunchctlGuiAgent { uid });
        diagnostics["start_identity_matches"] = json!(same_stamp);
        diagnostics["launchd_registered"] = job["registered"].clone();
        diagnostics["launchd_state"] = job["state"].clone();
        diagnostics["launchd_pid"] = job["pid"].clone();
        let direct_job = job["registered"] == true && job["state"] == "running" && job["pid"] == pid;
        let worker = if same_stamp && !direct_job {
            let result = crate::native_listener::registered_worker_result(&self.storage, &self.runner, pid);
            diagnostics["worker_verified"] = json!(result.is_ok());
            if let Err(ref e) = result {
                diagnostics["worker_error_code"] = json!(e.code);
            }
            result.is_ok()
        } else {
            false
        };
        let identity_healthy = same_stamp && (direct_job || worker);
        diagnostics["sampling_state"] = json!(if age.is_some() && !sampling_fresh { "stale" }
            else if sampling_complete && identity_healthy { "complete" } else { "incomplete" });
        let guard_native = identity_healthy && service_fresh
            && process["executable"].as_str()
                == self
                    .storage
                    .paths
                    .watch()
                    .join("runtime/watch-engine")
                    .to_str();
        let guard_detail = if !same_stamp {
            "心跳 PID 的启动身份不匹配"
        } else if !identity_healthy {
            "launchd 任务、PID 或运行状态未通过核对"
        } else if !service_fresh {
            "保护监督循环心跳已过期或身份不匹配"
        } else if !guard_native {
            "当前采集后台为旧组件，不支持原生观察租约"
        } else if !sampling_healthy {
            "原生采集后台身份已核对；本轮监控采样未完整"
        } else {
            "原生采集后台身份与心跳已核对"
        };
        diagnostics["native_path_matches"] = json!(process["executable"].as_str() == self.storage.paths.watch().join("runtime/watch-engine").to_str());
        diagnostics["backend_alive"] = json!(guard_native);
        diagnostics["reason"] = json!(if !same_stamp { "identity_mismatch" } else if !identity_healthy { "job_unconfirmed" } else if !service_fresh { "guard_service_heartbeat_stale" } else if !guard_native { "native_path_mismatch" } else { "confirmed" });
        diagnostics["detail"] = json!(guard_detail);
        BackendFacts {
            // Preserve the strict historical monitor verdict: sampling health
            // binds heartbeat quality and daemon identity, but does not make a
            // path mismatch look like a complete monitoring round.
            sampling_healthy: sampling_healthy && identity_healthy,
            guard_healthy: guard_native,
            sampling_native: sampling_healthy && guard_native,
            guard_native,
            sampling_detail: if sampling_healthy {
                guard_detail
            } else {
                "心跳未报告完整监控采样"
            },
            guard_detail,
            diagnostics,
        }
    }
    fn guard_heartbeat(&self, config: &Config, backend: bool) -> bool {
        let at = native::now();
        let frame = crate::channel_policy_status::read_frame(&self.storage);
        let evidence = crate::channel_policy_status::guard_summary(&frame, config, at);
        guard_heartbeat_confirmed(config, backend, at, &evidence)
    }
    pub fn backend_health_from_frame(&self, frame: &crate::channel_policy_status::StatusFrame<'_>, evidence: &Value) -> crate::services::BackendHealthSnapshot {
        let mut facts = self.backend_facts();
        let guard_healthy = guard_heartbeat_confirmed(frame.config, facts.guard_healthy, frame.now, evidence);
        facts.diagnostics["guard"] = crate::guard_readiness::read(
            frame, facts.guard_healthy, guard_healthy, evidence,
        );
        crate::services::BackendHealthSnapshot {
            sampling_healthy: facts.sampling_healthy,
            guard_backend_healthy: facts.guard_healthy,
            guard_healthy,
            diagnostics: facts.diagnostics,
        }
    }
    fn local_facts(&self, c: &Config) -> Result<Value> {
        self.local_facts_from_round(c, None, crate::process_disposition::INTENT_TTL)
    }
    fn local_facts_from_round(&self, c: &Config, round: Option<&ProcessRound>, max_round_age: f64) -> Result<Value> {
        let env = self.environment()?;
        let uid = env["uid"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| CoreError::new("invalid_native_observation", "未取得当前用户身份"))?;
        let sampler = Sampler::new(&self.runner, self.storage.paths.clone());
        let table_at = round.and_then(|round| round.system_processes.as_ref()).map_or_else(native::now, |observation| observation.observed_at);
        let mut guard_identities = Vec::new();
        let table = if let Some(round) = round {
            let observation = round.system_processes.as_ref().ok_or_else(||
                CoreError::new("process_observation_missing", "本轮系统进程观察缺失"))?;
            let now = native::now();
            if round.uid != uid || ![round.observed_at, observation.observed_at].iter()
                .all(|at| (0.0..=max_round_age).contains(&(now - at))) {
                return Err(CoreError::new("process_observation_stale", "本轮进程观察已过期或用户身份不符"));
            }
            let table = observation.processes.as_ref().map_err(Clone::clone)?;
            guard_identities = self.guard_process_identities(round, table, &sampler)?;
            Ok(table.clone())
        } else { sampler.process_table() };
        let native_identities = if let Some(round) = round {
            Ok((round.uid, round.identities.clone()))
        } else {
            Observer { runner: &self.runner }.inventory().map(|inventory|
                (inventory.uid, inventory.processes.into_iter().map(|(pid, record)| (pid, record.identity)).collect()))
        };
        let mut identity_unavailable = !native_identities.as_ref().is_ok_and(|(owner, _)| *owner == uid);
        let mut candidates = BTreeMap::<&str, Vec<Value>>::new();
        if let Ok(table) = &table {
            for (pid, process) in table {
                if process["uid"] != 0 && process["uid"] != uid {
                    continue;
                }
                if let Some(mode) = proxy_mode(process["executable"].as_str().unwrap_or("")) {
                    if c.proxy_mode == "auto" || c.proxy_mode == mode {
                        let mut identity = process.clone();
                        identity["pid"] = json!(pid);
                        identity["start_stamp"] = identity["stamp"].clone();
                        if process["uid"] == uid {
                            if let Some(identity_record) = native_identities
                                .as_ref()
                                .ok()
                                .and_then(|(_, identities)| identities.get(pid))
                                .filter(|record| {
                                    record.uid == uid
                                        && record.executable
                                            == process["executable"].as_str().unwrap_or("")
                                        && agent_watch_core::processes::normalized_stamp(
                                            &record.start_stamp,
                                        ) == agent_watch_core::processes::normalized_stamp(
                                            process["stamp"].as_str().unwrap_or(""),
                                        )
                                })
                            {
                                identity["start_seconds"] = json!(identity_record.start_seconds);
                                identity["start_microseconds"] =
                                    json!(identity_record.start_microseconds);
                                identity["native_identity"] = json!(true);
                            } else {
                                identity_unavailable = true;
                            }
                        }
                        candidates.entry(mode).or_default().push(identity);
                    }
                }
            }
        }
        let mut selected = if candidates.len() == 1 {
            candidates.keys().next().copied().unwrap_or("")
        } else {
            ""
        };
        let mut unavailable: Vec<&str> = Vec::new();
        let mut proxy = if table.is_err() || candidates.len() > 1 || identity_unavailable {
            "unknown"
        } else if selected.is_empty() {
            "fail"
        } else {
            "ok"
        };
        let mut detail = if proxy == "ok" {
            format!("已识别 {selected}")
        } else {
            "代理未运行、身份不完整或存在多个候选".into()
        };
        let route = self.read(ReadCommand::Route(std::net::IpAddr::from([198, 18, 0, 1])));
        let interfaces = self.read(ReadCommand::Interfaces);
        let interface = route.as_deref().and_then(route_interface).unwrap_or("");
        let mut tun = match (&route, &interfaces) {
            (Some(_), Some(interfaces))
                if (!selected.is_empty() && fake_ip_interface(interfaces, interface))
                    || active_tunnel_interface(interfaces, interface) =>
            {
                "ok"
            }
            (Some(_), Some(_)) => "fail",
            _ => "unknown",
        };
        let mut managed_endpoint: Option<String> = None;
        let mut managed_runtime_state: Option<crate::managed_vpn::ManagedVpnRuntimeState> = None;
        let mut managed_host_relay: Option<String> = None;
        if c.effective_vpn_source_mode() == agent_watch_core::vpn_profile::VpnSourceMode::Managed {
            selected = crate::managed_vpn::MANAGED_VPN_SOURCE;
            let relay_via_host = c.managed_relays_via_host_vpn();
            let st = crate::managed_vpn::read_runtime_state(&self.storage);
            let live_ep = crate::managed_vpn::active_upstream_endpoint(&self.storage);
            let live_host_relay = if relay_via_host {
                crate::managed_vpn::detect_active_host_relay_summary(&self.storage)
                    .or_else(|| st.host_relay_target.clone())
            } else {
                None
            };
            managed_host_relay = live_host_relay.clone();
            let tun_active = st
                .utun_interface
                .as_deref()
                .is_some_and(|u| agent_watch_core::pf_policy::valid_pf_utun_name(u));
            if relay_via_host {
                if let (Some(ep), Some(relay_label), true) = (live_ep, live_host_relay, tun_active) {
                    proxy = "ok";
                    tun = "ok";
                    let node_name = st
                        .node_name
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("独立内置节点");
                    let utun_label = st.utun_interface.as_deref().unwrap_or("utun");
                    detail = format!(
                        "独立内置 VPN Root TUN（{utun_label}）运行中（前置 {relay_label} → {node_name}）"
                    );
                    managed_endpoint = Some(ep);
                } else {
                    proxy = "fail";
                    tun = "fail";
                    detail = st.error_message.clone().unwrap_or_else(|| {
                        "已开启「借道本机前置隧道」，但外部前置端口未就绪或内置 Root TUN 尚未建立".into()
                    });
                }
            } else if let (Some(ep), true) = (live_ep, tun_active) {
                proxy = "ok";
                tun = "ok";
                let node_name = st
                    .node_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("独立内置节点");
                let utun_label = st.utun_interface.as_deref().unwrap_or("utun");
                detail = format!("独立内置 VPN Root TUN（{utun_label} · {node_name}）运行中");
                managed_endpoint = Some(ep);
            } else {
                proxy = "fail";
                tun = "fail";
                detail = st
                    .error_message
                    .clone()
                    .unwrap_or_else(|| "独立内置 VPN Root TUN 尚未启动或节点未选定".into());
            }
            managed_runtime_state = Some(st);
        } else if tun == "unknown" {
            unavailable.push("tun_sampling");
        }
        let mut tag = json!({});
        let mut tag_entry_loopback_blocked = false;
        if selected == "tag" {
            // Environment checks need the controller identity, not all AI app sockets.
            let round = ProcessRound {
                id: uuid::Uuid::new_v4().to_string(),
                uid,
                targets: vec![],
                identities: BTreeMap::new(),
                roles: json!({}), match_evidence: BTreeMap::new(),
                unavailable: vec![],
                diagnostic_reasons: BTreeMap::new(),
                confirmed_exited_count: 0,
                complete: true,
                observed_at: native::now(),
                discovery: None,
                system_processes: Some(crate::sampler::ProcessTableObservation { observed_at: table_at, processes: table.clone(), root_starts: BTreeMap::new() }),
            };
            let sockets = SocketRound {
                flows: vec![],
                receipt: json!({}),
            };
            let pin = pinned_node(&sampler.paths, &c.proxy_group);
            tag = sampler.tag_report(&round, &sockets, &c.proxy_group, &pin);
            let covers = tag["api"]["covers_7890"] == true
                || tag["api"]["covers_7897"] == true
                || tag["api"]["covers_verified_entry"] == true;
            if tag["entry"]["state"] != "verified"
                || tag["api"]["state"] != "available"
                || !covers
            {
                let tag_has_process = table.as_ref().ok().is_some_and(|tbl| {
                    tbl.values()
                        .any(|row| agent_watch_core::tag_flow::is_tag_process(row, uid))
                });
                let entry_reason = tag["entry"]["reason"].as_str().unwrap_or("");
                tag_entry_loopback_blocked = c.enabled
                    && c.guard_enabled
                    && c.effective_network_backend().is_pf_kernel()
                    && tag["entry"]["state"] == "unavailable"
                    && entry_reason.ends_with("不可连接")
                    && tag["api"]["state"] == "available"
                    && covers
                    && tag_has_process;
                proxy = "unknown";
                detail = if tag_entry_loopback_blocked {
                    "TAG 控制接口与进程已确认，但本地回环入口探测受内核 PF 断流阻断（仅限恢复通道走特权网关探针）".into()
                } else {
                    "TAG 代理监听者、控制接口或该入口覆盖范围未确认".into()
                };
                unavailable.push("tag_snapshot");
            }
            // 节点漂移仅提醒：selectionChanged 经 monitor_snapshot 进入公开快照，
            // 控制面板可见；断开只由 egress_ip_changed（出口 IP 确认变化）触发。
        } else if selected == crate::managed_vpn::MANAGED_VPN_SOURCE {
            if let Some(ref st) = managed_runtime_state {
                let (_, _, projected_tag) = crate::managed_vpn::managed_tag_projection(
                    c,
                    st,
                    managed_endpoint.as_deref(),
                );
                tag = projected_tag;
            }
        } else if !selected.is_empty() && proxy == "ok" {
            let round = ProcessRound {
                id: uuid::Uuid::new_v4().to_string(),
                uid,
                targets: vec![],
                identities: BTreeMap::new(),
                roles: json!({}),
                match_evidence: BTreeMap::new(),
                unavailable: vec![],
                diagnostic_reasons: BTreeMap::new(),
                confirmed_exited_count: 0,
                complete: true,
                observed_at: native::now(),
                discovery: None,
                system_processes: Some(crate::sampler::ProcessTableObservation {
                    observed_at: table_at,
                    processes: table.clone(),
                    root_starts: BTreeMap::new(),
                }),
            };
            let sockets = SocketRound {
                flows: vec![],
                receipt: json!({}),
            };
            let ext_report = sampler.tag_report(&round, &sockets, &c.proxy_group, "");
            if ext_report["rules"]["reason"] == "direct 模式" {
                proxy = "fail";
                detail = "外置代理当前处于 direct 直连模式".into();
            } else if ext_report["entry"]["state"] == "verified" {
                tag = ext_report;
            }
        }
        if proxy == "unknown" && unavailable.is_empty() {
            unavailable.push("proxy_sampling");
        }
        let processes: Vec<_> = candidates.values().flatten().cloned().collect();
        // Preserve the mature digest contract. Parent PID, collection source
        // and network-service metadata are not proxy identity. The old native
        // inventory supplied microseconds but no display start_stamp; its root
        // ps supplement supplied only start_stamp, never invented precision.
        let mut context_processes=processes.iter().map(|p|json!({"pid":p["pid"],"uid":p["uid"],"executable":p["executable"],"start_stamp":if p["native_identity"]==true{Value::Null}else{p["start_stamp"].clone()},"start_seconds":p["start_seconds"],"start_microseconds":p["start_microseconds"]})).collect::<Vec<_>>();
        context_processes
            .sort_by_key(|p| (p["pid"].as_u64().unwrap_or(0), p["start_stamp"].to_string()));
        let mut controller_proxy_chain: Option<Vec<String>> = None;
        let mut selectors_digest: Option<String> = None;
        let mut load_balance_active = false;
        let can_query_controller = (selected == "tag" && tag["api"]["state"] == "available")
            || (matches!(selected, "flclash" | "clash-verge" | "sing-box" | "clashx")
                && proxy == "ok"
                && (selected == "flclash"
                    || crate::vpn_observer::vpn_controller_config_paths(
                        &self.storage.paths.home,
                        selected,
                    )
                    .iter()
                    .any(|p| p.is_file())));
        if can_query_controller {
            if let Ok(creds) =
                crate::vpn_observer::resolve_vpn_controller_credentials(&self.storage, selected)
            {
                let reachable = creds.unix_socket().is_some_and(|p| p.exists())
                    || self
                        .runner
                        .loopback_tcp_reachable(creds.endpoint().port(), Duration::from_millis(80));
                if reachable {
                    if let Ok((fast_snap, _)) = crate::local_http::Client::new(creds)
                        .with_timeout(Duration::from_millis(250))
                        .observe_fast_vpn_state(&c.proxy_group, "127.0.0.1", None, false)
                    {
                        controller_proxy_chain = fast_snap.proxy_chain.known().cloned();
                        selectors_digest = Some(fast_snap.selectors_digest);
                        load_balance_active = fast_snap.load_balance_active;
                    }
                }
            }
        }
        let mut identity =
            json!({"mode":selected,"tun":tun,"interface":interface,"processes":context_processes});
        if selected == "tag" {
            let mut selection_obj = json!({
                "mode": tag["api"]["mode"],
                "selected_node": tag["api"]["selected_node"],
                "global_node": tag["api"]["global_node"],
            });
            if !tag["api"]["route_chains"].is_null() {
                selection_obj["route_chains"] = tag["api"]["route_chains"].clone();
            }
            if let Some(ref chain) = controller_proxy_chain {
                selection_obj["proxy_chain"] = json!(chain);
            }
            if let Some(ref digest) = selectors_digest {
                selection_obj["selectors_digest"] = json!(digest);
            }
            identity["selection"] = selection_obj;
            identity["group"] = tag["expected_group"].clone();
            identity["network_config"] = tag["api"]["network_config"].clone();
            identity["runtime_config_revision"] = tag["runtime_config_revision"].clone();
            if identity["network_config"].is_null() { unavailable.push("network_config_sampling"); }
        } else if selected == crate::managed_vpn::MANAGED_VPN_SOURCE {
            if let Some(ref st) = managed_runtime_state {
                let node_revision = st.node_id.as_deref().and_then(|id| {
                    crate::vpn_vault::VpnVaultStore::new(self.storage.clone())
                        .load()
                        .ok()
                        .and_then(|vault| vault.nodes.into_iter().find(|n| n.id == id))
                        .and_then(|node| serde_json::to_vec(&node).ok())
                        .map(|bytes| crate::storage::sha256(&bytes))
                });
                identity["managed_node_id"] = json!(st.node_id);
                identity["managed_node_name"] = json!(st.node_name);
                identity["managed_pid"] = json!(st.pid);
                identity["managed_utun"] = json!(st.utun_interface);
                identity["managed_revision"] = json!(node_revision);
                identity["managed_interface"] = json!(st.outbound_interface);
                identity["relay_via_host_vpn"] = json!(c.managed_relays_via_host_vpn());
                identity["host_relay_target"] = json!(managed_host_relay);
            }
        } else if !selected.is_empty() {
            if let Some(ref chain) = controller_proxy_chain {
                identity["proxy_chain"] = json!(chain);
            }
            if let Some(ref digest) = selectors_digest {
                identity["selectors_digest"] = json!(digest);
            }
        }
        let context = crate::config_store::policy_digest(&identity)?;
        let backend = self.backend_facts_using(Some(&table));
        let guard = self.guard_heartbeat(c, backend.guard_healthy);
        let mut out = json!({"proxy":proxy,"proxy_detail":detail,"tun":tun,"mode":selected,"candidates":candidates.keys().collect::<Vec<_>>(),"context":context,"context_id":context,"timezone":env.get("timezone"),"locale":env.get("locale"),"language":env.get("language"),"app_language":env.get("app_language"),"date_format":env.get("date_format"),"ipv6":env.get("ipv6"),"ipv6_method":env.get("ipv6_method"),"network":env.get("network"),"network_identity":identity,"service":env.pointer("/network/service"),"interface":interface,"processes":processes,"tag":tag,"observation_unavailable":unavailable,"backend_healthy":backend.sampling_healthy,"backend_native":backend.sampling_native,"backend_detail":backend.sampling_detail,"guard_backend_healthy":backend.guard_healthy,"guard_backend_native":backend.guard_native,"guard_backend_detail":backend.guard_detail,"guard":guard,"guard_state":if guard{"ok"}else if !c.guard_enabled{"disabled"}else{"unknown"},"guard_detail":if guard{"保护心跳已确认"}else if !c.guard_enabled{"保护策略已禁用"}else{"保护心跳或后台身份未能确认"}});
        if tag_entry_loopback_blocked {
            out["tag_entry_loopback_blocked"] = json!(true);
        }
        if let Some(loc) = env.get("location").filter(|v| !v.is_null()) {
            out["location"] = loc.clone();
            out["browser_location"] =
                crate::browser_geolocation::inspect_controlled_browser_geolocation(
                    &self.storage.paths.home,
                    env.get("browser_geolocation_policies"),
                );
        }
        if load_balance_active {
            out["load_balance_active"] = json!(true);
        }
        if let Some(ref digest) = selectors_digest {
            out["selectors_digest"] = json!(digest);
        }
        out["evidence_network_bound"] = json!(
            (selected == "tag" && proxy == "ok" && !tag["api"]["network_config"].is_null())
                || (selected == crate::managed_vpn::MANAGED_VPN_SOURCE
                    && proxy == "ok"
                    && managed_endpoint.is_some())
                || (!selected.is_empty()
                    && selected != "tag"
                    && selected != crate::managed_vpn::MANAGED_VPN_SOURCE
                    && proxy == "ok"
                    && tun == "ok"
                    && out["observation_unavailable"]
                        .as_array()
                        .is_some_and(Vec::is_empty))
        );
        out["verified_proxy_url"] = if let Some(ref ep) = managed_endpoint {
            json!(ep)
        } else if !selected.is_empty()
            && selected != crate::managed_vpn::MANAGED_VPN_SOURCE
            && proxy == "ok"
            && tag["entry"]["state"] == "verified"
            && (tag["api"]["covers_7890"] == true
                || tag["api"]["covers_7897"] == true
                || tag["api"]["covers_verified_entry"] == true)
        {
            let endpoint = tag["entry"]["endpoint"]
                .as_str()
                .unwrap_or_else(|| crate::network_client::default_proxy_url());
            json!(endpoint)
        } else {
            Value::Null
        };
        let entries = tag
            .pointer("/rules/entries")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            });
        out["rules"] = if selected == crate::managed_vpn::MANAGED_VPN_SOURCE {
            if proxy == "ok" {
                json!({"state":"ok","detail":"独立内置 VPN 单节点强制代理出站（客户端流量零直连分流）"})
            } else {
                json!({"state":"unknown","detail":"独立内置 VPN 尚未运行，未能确认出站通道"})
            }
        } else if !selected.is_empty() && tag["api"]["state"] == "available" {
            crate::rules::inspect_tag_rules(entries.as_deref(), &[], &tag["api"])
        } else {
            json!({"state":"unknown","detail":"未取得当前代理的实际规则证据"})
        };
        if let Some(round) = round {
            // TAG/controller and launchd reads also perform I/O. Recheck the
            // same identities at the end, including exec generation, rather
            // than treating the pre-I/O identity as a new observation.
            let mut environment_at = round.observed_at.min(table_at);
            if selected == "tag" {
                out["guard_listener"] = tag["entry"]["owners"].clone();
                let listener_at = tag["listener_observed_at"].as_f64()
                    .filter(|at| (0.0..=crate::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS).contains(&(native::now() - at)))
                    .ok_or_else(|| CoreError::new("proxy_listener_unavailable", "TAG监听观察不可读或已经过期"))?;
                out["guard_listener_observed_at"] = json!(listener_at);
                environment_at = environment_at.min(listener_at);
            }
            if selected == crate::managed_vpn::MANAGED_VPN_SOURCE && proxy == "ok" {
                if let (Some(ref ep), Some(ref st)) = (&managed_endpoint, &managed_runtime_state) {
                    let listener_at = native::now();
                    out["guard_listener"] = json!({"endpoint": ep, "owner": st.pid});
                    out["guard_listener_observed_at"] = json!(listener_at);
                    environment_at = environment_at.min(listener_at);
                }
            } else if selected != "tag" && proxy == "ok" {
                let endpoint_owned = out["verified_proxy_url"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        if c.proxy_url.trim().is_empty() {
                            crate::network_client::default_proxy_url()
                        } else {
                            &c.proxy_url
                        }
                    })
                    .to_owned();
                let endpoint = endpoint_owned.as_str();
                let url = url::Url::parse(endpoint).ok()
                    .filter(|_| agent_watch_core::config::valid_loopback_proxy(endpoint))
                    .ok_or_else(|| CoreError::new("proxy_listener_unavailable", "未取得受控代理监听端点"))?;
                let port = url.port_or_known_default().ok_or_else(|| CoreError::new("proxy_listener_unavailable", "代理端口无效"))?;
                let address = match url.host() {
                    Some(url::Host::Ipv4(address)) => std::net::IpAddr::V4(address),
                    Some(url::Host::Ipv6(address)) => std::net::IpAddr::V6(address),
                    _ => return Err(CoreError::new("proxy_listener_unavailable", "代理必须使用明确的回环地址")),
                };
                let listener_at = native::now();
                let listener = sampler.command_evidence(ReadCommand::LsofTcpListener { port }, Duration::from_secs(3), "lsof");
                let (owner, listener_at) = match listener.as_ref().ok().and_then(|listener| crate::vpn_observer::listener_owner_at(listener, port, Some(address))) {
                    Some(owner) => (Some(owner), listener_at),
                    None => {
                        // Reuse the VPN observer's authenticated kernel-frame
                        // fallback for root listeners that lsof cannot expose.
                        let kernel = crate::vpn_observer::read_vpn_kernel_snapshot(&self.runner, Duration::from_secs(3))
                            .filter(|kernel| (0.0..=crate::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS)
                                .contains(&(native::now() - kernel.captured_at)))
                            .ok_or_else(|| CoreError::new("proxy_listener_unavailable", "代理监听快照不可读或已经过期"))?;
                        (crate::vpn_observer::kernel_listener_owner_at(&kernel.evidence, port, address), kernel.captured_at)
                    }
                };
                let owner = owner
                    .filter(|owner| processes.iter().any(|process| process["pid"] == *owner))
                    .ok_or_else(|| CoreError::new("proxy_listener_changed", "代理监听者不属于本轮已核验候选"))?;
                out["guard_listener"] = json!({"endpoint":endpoint,"owner":owner});
                out["guard_listener_observed_at"] = json!(listener_at);
                if out["verified_proxy_url"].is_null() {
                    out["verified_proxy_url"] = json!(endpoint);
                }
                environment_at = environment_at.min(listener_at);
            }
            let current = self.guard_process_identities(round, table.as_ref().map_err(Clone::clone)?, &sampler)?;
            if current != guard_identities {
                return Err(CoreError::new("process_identity_changed", "环境采样期间代理或后台身份已经变化"));
            }
            out["process_observed_at"] = json!(round.observed_at.min(table_at));
            out["environment_observed_at"] = json!(environment_at);
            out["process_round_id"] = json!(round.id);
            out["guard_identity_evidence"] = json!(guard_identities);
        }
        Ok(out)
    }
    fn guard_daemon_owner_pid(&self) -> Option<u32> {
        let now = native::now();
        if let Ok(pulse) = crate::services::read_guard_heartbeat(&self.storage) {
            if let Some((pid, stamp)) = pulse["pid"]
                .as_u64()
                .and_then(|pid| u32::try_from(pid).ok())
                .zip(pulse["start_stamp"].as_str().filter(|stamp| !stamp.is_empty()))
            {
                if guard_service_pulse(&pulse, pid, stamp, false, now) {
                    return Some(pid);
                }
            }
        }
        self.storage
            .read_bytes(&self.storage.paths.watch().join("state/heartbeat"), 4096)
            .ok()
            .flatten()
            .and_then(|raw| std::str::from_utf8(&raw).ok().map(str::to_owned))
            .and_then(|text| {
                let fields: Vec<_> = text.trim().split('|').collect();
                (fields.len() == 5 && matches!(fields[3], "ok" | "error"))
                    .then(|| fields[0].parse::<u32>().ok())
                    .flatten()
            })
    }
    fn guard_process_identities(
        &self, round: &ProcessRound, table: &BTreeMap<u32, Value>, sampler: &Sampler<&R>,
    ) -> Result<Vec<Value>> {
        let changed = || CoreError::new("process_identity_changed", "本轮代理或后台进程身份已经变化或无法复核");
        let backend = self.storage.paths.watch().join("runtime/watch-engine");
        let owner_pid = self.guard_daemon_owner_pid();
        let candidates = table
            .iter()
            .filter(|(pid, row)| guard_process_candidate(**pid, row, round.uid, &backend, owner_pid))
            .collect::<Vec<_>>();
        let root_pids = candidates.iter().filter_map(|(pid, row)| (row["uid"] == 0).then_some(**pid)).collect::<Vec<_>>();
        // A root helper normally cannot expose a Mach task token to this UID.
        // Keep its existing ps path/UID proof, bound on both sides to the
        // already available any-user microsecond birth-time observation.
        let root_before = root_pids.iter().map(|pid| self.runner.process_start_time_any_user(*pid)
            .map(|start| (*pid, start)).ok_or_else(changed)).collect::<Result<BTreeMap<_, _>>>()?;
        let root_table = sampler.process_table_pids(&root_pids)?;
        let mut identities = Vec::new();
        for (pid, row) in candidates {
            if row["uid"] == 0 {
                let start = root_before.get(pid).copied().ok_or_else(changed)?;
                let current = root_table.get(pid).ok_or_else(changed)?;
                if round.system_processes.as_ref().and_then(|observation| observation.root_starts.get(pid)).copied() != Some(start)
                    || self.runner.process_start_time_any_user(*pid) != Some(start)
                    || ["uid", "executable", "stamp"].iter().any(|key| current[*key] != row[*key])
                    || agent_watch_system::process_start_stamp(start.0).as_deref().map(agent_watch_core::processes::normalized_stamp)
                        != row["stamp"].as_str().map(agent_watch_core::processes::normalized_stamp) {
                    return Err(changed());
                }
                identities.push(json!({"pid":pid,"uid":0,"executable":row["executable"],
                    "start_seconds":start.0,"start_microseconds":start.1,"audit_token":Value::Null}));
                continue;
            }
            let current = self.runner.observed_process_identity(*pid).ok_or_else(changed)?;
            let stamp = agent_watch_system::process_start_stamp(current.start_seconds);
            if row["uid"] != current.uid || row["executable"] != current.executable_path
                || stamp.as_deref().map(agent_watch_core::processes::normalized_stamp)
                    != row["stamp"].as_str().map(agent_watch_core::processes::normalized_stamp)
                || !round.identities.get(pid).is_some_and(|expected|
                    expected.uid == current.uid && expected.executable == current.executable_path
                        && expected.start_seconds == current.start_seconds && expected.start_microseconds == current.start_microseconds) {
                return Err(changed());
            }
            identities.push(observed_identity(&current));
        }
        Ok(identities)
    }
    fn local_for_target_using(
        &self, c: &Config, target: agent_watch_core::processes::LaunchTarget,
        round: Option<&ProcessRound>, max_round_age: f64,
    ) -> Result<Value> {
        let mut local = self.local_facts_from_round(c, round, max_round_age)?;
        if Config::is_openai_target(target)
            && !local["mode"].as_str().unwrap_or("").is_empty()
            && local["mode"] != crate::managed_vpn::MANAGED_VPN_SOURCE
            && local["tag"]["api"]["state"] == "available"
        {
            let entries = local
                .pointer("/tag/rules/entries")
                .and_then(Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                });
            local["rules"] = crate::rules::inspect_tag_rules_for_target(
                entries.as_deref(),
                &[],
                &local["tag"]["api"],
                target,
            );
        }
        if target.cli() {
            let overrides = if target == agent_watch_core::processes::LaunchTarget::ClaudeCli {
                crate::config_store::cli_proxy_overrides(&self.runner, &self.storage.paths.home)
            } else { Ok(Vec::new()) };
            let cli_proxy_endpoint = local["verified_proxy_url"].as_str().or_else(|| {
                (local["tag_entry_loopback_blocked"] == true)
                    .then(|| local.pointer("/tag/entry/endpoint").and_then(Value::as_str))
                    .flatten()
            });
            local["cli_proxy"] = match overrides {
                Ok(values) => agent_watch_core::audit::cli_proxy_state(cli_proxy_endpoint, &values),
                Err(error) => json!({"state":"unknown","detail":error.message}),
            };
        }
        Ok(local)
    }
    fn online_facts(
        &self,
        config: &Config,
        local: &Value,
        include_claude: bool,
        include_chatgpt: bool,
        refresh_stun: bool,
        verify_ai_trace: bool,
        force_refresh: bool,
    ) -> Result<Value> {
        let context = local
            .get("context_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let managed_mode = config.effective_vpn_source_mode()
            == agent_watch_core::vpn_profile::VpnSourceMode::Managed
            || local.get("mode").and_then(Value::as_str)
                == Some(crate::managed_vpn::MANAGED_VPN_SOURCE);
        let managed_proxy = if managed_mode {
            local
                .get("verified_proxy_url")
                .and_then(Value::as_str)
                .filter(|s| agent_watch_core::config::valid_loopback_proxy(s))
                .map(str::to_owned)
        } else {
            None
        };
        if managed_mode && managed_proxy.is_none() {
            // Fail closed: never probe via host direct routing when Managed VPN is selected
            // but `watch-vpn-core` is not yet running!
            return Ok(json!({
                "trace": {"ip": Value::Null, "loc": Value::Null, "observed_at": 0.0},
                "geo": {"ip": "", "country": Value::Null, "timezone": Value::Null},
                "lookup": Value::Null,
                "asn": {},
                "services": {},
                "openai_services": {},
                "dns": {"state": "unknown", "detail": "独立内置 VPN 尚未就绪"},
                "stun": {"complete": false, "observations": []},
                "query_errors": {"egress": {"source": "managed-vpn", "message": "独立内置 VPN 尚未启动，拒绝直连探测"}},
            }));
        }
        let explicit_port_only = config.vpn_expectation.as_ref().is_some_and(|e| {
            e.configured && e.require_tun == Some(false) && e.require_system_proxy == Some(false)
        });
        let local_tun_ok = local.get("tun").and_then(Value::as_str) == Some("ok");
        let local_proxy_fail = local.get("proxy").and_then(Value::as_str) == Some("fail");
        let scutil_raw = if !managed_mode && !local_tun_ok {
            self.read(ReadCommand::ScutilProxy)
        } else {
            None
        };
        let scutil_loopback_proxy = scutil_raw
            .as_deref()
            .and_then(|raw| crate::vpn_observer::parse_scutil_enabled_http_loopback_port(raw, None))
            .map(|port| format!("http://127.0.0.1:{port}"));
        let scutil_confirmed_disabled = scutil_raw.as_deref().is_some_and(|raw| {
            crate::vpn_observer::parse_scutil_proxy_output(raw, "127.0.0.1", None)
                == agent_watch_core::vpn::ObservedField::Known(false)
        });
        let external_vpn_definitely_off = !managed_mode
            && !local_tun_ok
            && !explicit_port_only
            && ((local_proxy_fail && scutil_loopback_proxy.is_none()) || scutil_confirmed_disabled);

        let external_proxy = if !managed_mode && !external_vpn_definitely_off {
            local
                .get("verified_proxy_url")
                .and_then(Value::as_str)
                .filter(|s| agent_watch_core::config::valid_loopback_proxy(s))
                .map(str::to_owned)
                .or_else(|| {
                    (local.get("tag_entry_loopback_blocked") == Some(&Value::Bool(true)))
                        .then(|| {
                            local
                                .pointer("/tag/entry/endpoint")
                                .and_then(Value::as_str)
                                .filter(|s| agent_watch_core::config::valid_loopback_proxy(s))
                                .map(str::to_owned)
                        })
                        .flatten()
                })
                .or(scutil_loopback_proxy)
                .or_else(|| {
                    let configured = config.proxy_url.trim();
                    (!configured.is_empty()
                        && agent_watch_core::config::valid_loopback_proxy(configured))
                    .then(|| configured.to_owned())
                })
                .or_else(|| {
                    (local.get("proxy").and_then(Value::as_str) == Some("ok"))
                        .then(|| crate::network_client::default_proxy_url().to_owned())
                })
                .or_else(|| self.network.proxy_url().map(str::to_owned))
        } else {
            None
        };
        let active_proxy = managed_proxy.clone().or(external_proxy);
        let verified_utun = local_tun_ok
            .then(|| crate::managed_vpn::resolved_local_tun_interface(local))
            .flatten();
        let controlled_utun = active_proxy.is_none().then(|| verified_utun.clone()).flatten();
        let controlled_proxy_port = active_proxy.as_deref().and_then(|ep| {
            let without = ep
                .trim()
                .strip_prefix("http://")
                .or_else(|| ep.trim().strip_prefix("https://"))
                .unwrap_or(ep.trim());
            let (host, port_s) = without.split('/').next()?.rsplit_once(':')?;
            matches!(host.trim_matches(['[', ']']), "127.0.0.1" | "localhost" | "::1")
                .then(|| port_s.parse::<u16>().ok())
                .flatten()
        });
        let bound_client = self
            .network
            .with_proxy(active_proxy.clone())
            .with_controlled_interface(controlled_utun.clone())
            .with_force_refresh(force_refresh);
        let network = &bound_client;
        let active_ep_ref = active_proxy.as_deref();
        let is_external_rule_mode = !managed_mode
            && active_proxy.is_some()
            && (local.pointer("/tag/api/mode").and_then(Value::as_str) == Some("rule")
                || local.pointer("/rules/actual_mode").and_then(Value::as_str) == Some("rule"));
        let storage = &self.storage;
        let (egress, services, openai_services, fresh_stun, trace, geo, geo_sampled_at, lookup, lookup_receipt, lookup_bound, asn, organization, mut query_errors, asn_value) =
            std::thread::scope(|scope| {
                let claude_task = include_claude.then(|| {
                    (
                        scope.spawn(move || network.claude_homepage()),
                        scope.spawn(move || network.service_metadata("api")),
                    )
                });
                let openai_task = include_chatgpt.then(|| {
                    (
                        scope.spawn(move || network.chatgpt_homepage()),
                        scope.spawn(move || network.service_metadata("openai_api")),
                    )
                });
                let ai_trace_task = (verify_ai_trace && is_external_rule_mode).then(|| {
                    let target_svc = if include_chatgpt && !include_claude {
                        "chatgpt"
                    } else {
                        "claude"
                    };
                    scope.spawn(move || network.service_metadata(target_svc))
                });
                let stun_task = refresh_stun.then(|| {
                    scope.spawn(move || {
                        let probe = crate::online_probes::default_stun_value();
                        (probe, native::now())
                    })
                });
                let self_pf_loopback_blocked =
                    local.get("tag_entry_loopback_blocked") == Some(&Value::Bool(true));
                let egress = if let Some(ep) = active_ep_ref {
                    if self_pf_loopback_blocked {
                        match crate::network_client::parse_loopback_proxy_port(ep) {
                            Some(port) => {
                                match crate::network_client::broker_privileged_egress_receipt(
                                    Some(port),
                                    None,
                                ) {
                                    Ok(via_broker) => via_broker,
                                    Err(broker_err) => crate::network_client::Receipt::error(
                                        "trace",
                                        "",
                                        crate::network_client::FAST_EGRESS_URL,
                                        native::now(),
                                        "broker_egress_failed",
                                        &format!("broker:{broker_err}"),
                                    ),
                                }
                            }
                            None => network.fast_egress_for_controlled_upstream(ep),
                        }
                    } else {
                        network.fast_egress_for_controlled_upstream(ep)
                    }
                } else if local_tun_ok {
                    if let Some(ref utun) = verified_utun {
                        network.fast_egress_for_controlled_upstream(&format!("tun://{utun}"))
                    } else {
                        network.fast_egress_overseas_direct()
                    }
                } else {
                    network.fast_egress_direct_race()
                };
                let egress_via_broker = egress.transport == "Privileged Broker Egress Probe";
                let raw_trace = egress.data.clone().unwrap_or(Value::Null);
                let trace = json!({"ip":raw_trace["ip"],"loc":raw_trace["country"],"observed_at":raw_trace["observed_at"]});
                let ip = trace.get("ip").and_then(Value::as_str).unwrap_or("");
                let measured_at = trace
                    .get("observed_at")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.);
                let raw_lookup_receipt = (!ip.is_empty() && !egress_via_broker).then(|| {
                    network.metadata_for_context("lookup", context, ip, measured_at)
                });
                // Stale-While-Revalidate (SWR) on background non-forced reads: when `trace`
                // confirms the exit IP is unchanged and a background refresh hits transient
                // cooldown/timeout, allow consuming verified same-IP `last_good` enrichment.
                let swr_lookup_good = (!force_refresh)
                    .then(|| {
                        raw_lookup_receipt
                            .as_ref()
                            .filter(|r| r.status != "complete")
                            .and_then(|r| r.last_good.as_deref())
                            .filter(|good| {
                                good.status == "complete"
                                    && good.http_status == Some(200)
                                    && good.query == ip
                                    && good
                                        .data
                                        .as_ref()
                                        .and_then(|d| d.get("ip"))
                                        .and_then(Value::as_str)
                                        .and_then(agent_watch_core::network::public_unicast)
                                        .as_deref()
                                        == Some(ip)
                            })
                            .cloned()
                    })
                    .flatten();
                let lookup_receipt = swr_lookup_good.or(raw_lookup_receipt);
                let lookup = lookup_receipt
                    .as_ref()
                    .map(crate::network_client::Receipt::display_value)
                    .unwrap_or(Value::Null);
                let mut query_errors = if egress.status == "complete" {
                    json!({})
                } else {
                    json!({"egress":{"source":egress.source_url,"message":egress.error}})
                };
                let mut geo = json!({"ip":ip,"country":Value::Null,"timezone":Value::Null});
                let mut geo_sampled_at = None;
                let lookup_data = lookup_receipt.as_ref().and_then(|receipt| {
                    (receipt.status == "complete" && receipt.http_status == Some(200))
                        .then_some(receipt.data.as_ref())
                        .flatten()
                        .filter(|data| data.is_object())
                });
                let lookup_bound = lookup_data.is_some_and(|data| {
                    lookup_receipt
                        .as_ref()
                        .is_some_and(|receipt| receipt.query == ip)
                        && data
                            .get("ip")
                            .and_then(Value::as_str)
                            .and_then(agent_watch_core::network::public_unicast)
                            .as_deref()
                            == Some(ip)
                });
                let mut conflict = false;
                if let Some(data) = lookup_data.filter(|_| lookup_bound) {
                    let country = data
                        .get("countryCode")
                        .or_else(|| data.get("country_code"))
                        .and_then(Value::as_str)
                        .map(|country| country.to_ascii_uppercase())
                        .filter(|country| {
                            country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_uppercase())
                        });
                    let timezone = data
                        .get("timezone")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            let zones = data
                                .get("geo_sources")?
                                .as_array()?
                                .iter()
                                .filter_map(|row| row.get("timezone").and_then(Value::as_str))
                                .collect::<std::collections::BTreeSet<_>>();
                            (zones.len() == 1).then(|| zones.into_iter().next().unwrap().to_owned())
                        });
                    if country
                        .as_deref()
                        .is_some_and(|country| country != trace["loc"].as_str().unwrap_or(""))
                    {
                        conflict = true;
                        query_errors["egress_consistency"] = json!({"source":"Cloudflare trace / ipapi.is","message":"Cloudflare 与 ipapi.is 出口国家不一致"});
                    }
                    geo = json!({"ip":ip,"country":country,"timezone":timezone,
                        "country_source":"ipapi.is lookup","timezone_source":"ipapi.is lookup"});
                    let raw_region = data
                        .get("region")
                        .or_else(|| data.pointer("/location/state"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(reg) = raw_region {
                        geo["region"] = json!(reg);
                    }
                    let raw_city = data
                        .get("city")
                        .or_else(|| data.pointer("/location/city"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(norm_city) = agent_watch_core::slot_passport::canonical_city(
                        country.as_deref(),
                        raw_region,
                        raw_city,
                    ) {
                        if let Some(rc) = raw_city.filter(|rc| !rc.eq_ignore_ascii_case(&norm_city))
                        {
                            geo["ward"] = json!(rc);
                        }
                        geo["city"] = json!(norm_city);
                    }
                    let is_dc = data.get("is_datacenter").and_then(Value::as_bool) == Some(true)
                        || data.get("hosting").and_then(Value::as_bool) == Some(true)
                        || data
                            .pointer("/company/type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.trim().eq_ignore_ascii_case("hosting"))
                        || data
                            .pointer("/asn/type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.trim().eq_ignore_ascii_case("hosting"));
                    if is_dc {
                        geo["hosting"] = json!(true);
                        geo["is_datacenter"] = json!(true);
                    }
                    if data.get("is_proxy").and_then(Value::as_bool) == Some(true)
                        || data.get("proxy").and_then(Value::as_bool) == Some(true)
                        || data.get("is_vpn").and_then(Value::as_bool) == Some(true)
                    {
                        geo["proxy"] = json!(true);
                    }
                    if data.get("is_tor").and_then(Value::as_bool) == Some(true)
                        || data.get("tor").and_then(Value::as_bool) == Some(true)
                    {
                        geo["tor"] = json!(true);
                    }
                    geo_sampled_at = lookup_receipt.as_ref().map(|value| value.finished_at);
                } else if lookup_receipt.is_some() {
                    let returned = lookup_receipt
                        .as_ref()
                        .filter(|r| r.http_status == Some(200))
                        .and_then(|r| crate::storage::strict_json(r.raw.as_bytes()).ok());
                    let other_ip = lookup_data
                        .or(returned.as_ref())
                        .and_then(|data| data["ip"].as_str())
                        .and_then(agent_watch_core::network::public_unicast);
                    let actual_conflict = other_ip.as_deref().is_some_and(|other| other != ip);
                    let (source, message) = if actual_conflict {
                        (
                            "Cloudflare trace / ipapi.is",
                            "Cloudflare 与 ipapi.is 出口 IP 不一致",
                        )
                    } else {
                        ("ipapi.is lookup", "ipapi.is 情报查询未完成")
                    };
                    query_errors[if actual_conflict {
                        "egress_consistency"
                    } else {
                        "ip_intel"
                    }] = json!({"source":source,"message":message});
                    conflict = actual_conflict;
                }
                let mut single_zone_country = geo["country"].as_str().is_some_and(|country| {
                    crate::region_catalog::system_catalog()
                        .get(country)
                        .is_some_and(|zones| zones.len() == 1)
                });
                let mut fallback_geo_receipt: Option<crate::network_client::Receipt> = None;
                let mut fallback_ip_explicitly_bound = false;
                let mut fallback_geo_succeeded = false;
                let mut broker_geo_missing = false;
                if !ip.is_empty()
                    && !conflict
                    && (!lookup_bound
                        || geo["country"].is_null()
                        || (geo["timezone"].is_null() && !single_zone_country))
                {
                    let maybe_raw_fallback = if egress_via_broker {
                        match crate::network_client::broker_geoip_receipt_from_egress(&egress, ip) {
                            Some(receipt) => Some(receipt),
                            None => {
                                // Do not stall UID 501 on a PF-dropped direct probe when
                                // egress itself had to use the privileged root broker.
                                broker_geo_missing = true;
                                None
                            }
                        }
                    } else {
                        let direct_fb =
                            network.metadata_for_context("geoip", context, ip, measured_at);
                        if direct_fb.status == "complete" {
                            Some(direct_fb)
                        } else {
                            Some(
                                crate::network_client::broker_geoip_receipt_from_egress(&egress, ip)
                                    .unwrap_or(direct_fb),
                            )
                        }
                    };
                    if let Some(raw_fallback) = maybe_raw_fallback {
                    let swr_fallback = (!force_refresh)
                        .then(|| {
                            (raw_fallback.status != "complete")
                                .then_some(raw_fallback.last_good.as_deref())
                                .flatten()
                                .filter(|good| {
                                    good.status == "complete"
                                        && good.http_status == Some(200)
                                        && good.query == ip
                                })
                                .cloned()
                        })
                        .flatten();
                    let fallback = swr_fallback.unwrap_or(raw_fallback);
                    let need_geo = geo["country"].is_null()
                        || (geo["timezone"].is_null() && !single_zone_country);
                    if let Some(data) = fallback.data.as_ref().filter(|data| data.is_object()) {
                        let returned_ip = data
                            .get("ip")
                            .and_then(Value::as_str)
                            .and_then(agent_watch_core::network::public_unicast);
                        let ip_bound = match returned_ip.as_deref() {
                            Some(value) => value == ip,
                            None => fallback.query == ip,
                        };
                        let bound =
                            fallback.status == "complete" && fallback.http_status == Some(200) && ip_bound;
                        fallback_ip_explicitly_bound = bound && returned_ip.as_deref() == Some(ip);
                        if need_geo {
                            let country = ["countryCode", "country_code", "country"]
                                .iter()
                                .filter_map(|key| data.get(*key).and_then(Value::as_str))
                                .map(|country| country.trim().to_ascii_uppercase())
                                .find(|country| {
                                    country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_uppercase())
                                });
                            if bound && country.as_deref() == trace["loc"].as_str() {
                                fallback_geo_succeeded = true;
                                geo = json!({"ip":ip,"country":country,"timezone":data.get("timezone").cloned().unwrap_or(Value::Null),
                                    "country_source":"ipinfo.io geoip fallback","timezone_source":"ipinfo.io geoip fallback"});
                                let fb_region = data
                                    .get("region")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                if let Some(reg) = fb_region {
                                    geo["region"] = json!(reg);
                                }
                                let fb_city = data
                                    .get("city")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                if let Some(norm_city) =
                                    agent_watch_core::slot_passport::canonical_city(
                                        country.as_deref(),
                                        fb_region,
                                        fb_city,
                                    )
                                {
                                    geo["city"] = json!(norm_city);
                                }
                                geo_sampled_at = Some(fallback.finished_at);
                                single_zone_country = geo["country"].as_str().is_some_and(|cc| {
                                    crate::region_catalog::system_catalog()
                                        .get(cc)
                                        .is_some_and(|zones| zones.len() == 1)
                                });
                            } else if country.is_some() && returned_ip.is_some() {
                                conflict = true;
                                query_errors["egress_consistency"] = json!({"source":"Cloudflare trace / ipinfo.io","message":"Cloudflare 与 ipinfo.io 备用出口资料不一致"});
                            } else {
                                query_errors["geo"] = json!({"source":"ipinfo.io geoip","message":"备用地理响应缺少有效 IP 或国家字段"});
                            }
                        }
                    } else if need_geo {
                        query_errors["geo"] =
                            json!({"source":"ipinfo.io geoip","message":"备用地理查询未完成"});
                    }
                    fallback_geo_receipt = Some(fallback);
                    } else if geo["country"].is_null() {
                        query_errors["geo"] = json!({"source":"privileged broker geoip","message":"特权网关地理响应未取得"});
                    }
                }

                // Third-tier fallback (`ipquery.io` + `RIPEstat`) whenever primary geo (`ipapi.is` / `ipinfo.io`)
                // failed, cooled down, or returned a partial payload lacking 2-letter `country` or `timezone`.
                let mut ipquery_receipt: Option<crate::network_client::Receipt> = None;
                let mut ipquery_bound = false;
                if !ip.is_empty()
                    && !conflict
                    && !fallback_geo_succeeded
                    && !egress_via_broker
                    && !broker_geo_missing
                    && (geo["country"].is_null()
                        || (geo["timezone"].is_null() && !single_zone_country))
                {
                    let raw_ipq = network.ipquery(ip);
                    let swr_ipq = (!force_refresh)
                        .then(|| {
                            (raw_ipq.status != "complete")
                                .then_some(raw_ipq.last_good.as_deref())
                                .flatten()
                                .filter(|good| {
                                    good.status == "complete"
                                        && good.http_status == Some(200)
                                        && good.query == ip
                                })
                                .cloned()
                        })
                        .flatten();
                    let ipq = swr_ipq.unwrap_or(raw_ipq);
                    if let Some(data) = ipq
                        .data
                        .as_ref()
                        .filter(|d| ipq.status == "complete" && ipq.http_status == Some(200) && d.is_object())
                    {
                        let returned_ip = data
                            .get("ip")
                            .and_then(Value::as_str)
                            .and_then(agent_watch_core::network::public_unicast);
                        let country = data
                            .pointer("/location/country_code")
                            .and_then(Value::as_str)
                            .map(|c| c.trim().to_ascii_uppercase())
                            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
                        if returned_ip.as_deref() == Some(ip) {
                            if country.as_deref() == trace["loc"].as_str() {
                                ipquery_bound = true;
                                let tz = data
                                    .pointer("/location/timezone")
                                    .filter(|v| !v.is_null())
                                    .cloned()
                                    .or_else(|| (!geo["timezone"].is_null()).then(|| geo["timezone"].clone()))
                                    .unwrap_or(Value::Null);
                                geo = json!({
                                    "ip": ip,
                                    "country": country,
                                    "timezone": tz,
                                    "country_source": "ipquery.io fallback",
                                    "timezone_source": "ipquery.io fallback",
                                });
                                let ipq_region = data
                                    .pointer("/location/state")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                if let Some(reg) = ipq_region {
                                    geo["region"] = json!(reg);
                                }
                                let ipq_city = data
                                    .pointer("/location/city")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                if let Some(norm_city) =
                                    agent_watch_core::slot_passport::canonical_city(
                                        country.as_deref(),
                                        ipq_region,
                                        ipq_city,
                                    )
                                {
                                    geo["city"] = json!(norm_city);
                                }
                                if data.pointer("/risk/is_datacenter") == Some(&Value::Bool(true)) {
                                    geo["hosting"] = json!(true);
                                    geo["is_datacenter"] = json!(true);
                                }
                                if data.pointer("/risk/is_proxy") == Some(&Value::Bool(true))
                                    || data.pointer("/risk/is_vpn") == Some(&Value::Bool(true))
                                {
                                    geo["proxy"] = json!(true);
                                }
                                if data.pointer("/risk/is_tor") == Some(&Value::Bool(true)) {
                                    geo["tor"] = json!(true);
                                }
                                geo_sampled_at = Some(ipq.finished_at);
                                single_zone_country = geo["country"].as_str().is_some_and(|cc| {
                                    crate::region_catalog::system_catalog()
                                        .get(cc)
                                        .is_some_and(|zones| zones.len() == 1)
                                });
                                if let Some(obj) = query_errors.as_object_mut() {
                                    obj.remove("geo");
                                }
                            } else if country.is_some() {
                                conflict = true;
                                query_errors["egress_consistency"] = json!({
                                    "source": "Cloudflare trace / ipquery.io",
                                    "message": "Cloudflare 与 ipquery.io 备用出口资料不一致"
                                });
                            }
                        }
                    }
                    ipquery_receipt = Some(ipq);
                }

                // Fourth-tier fallback (`GeoJS`, plus verified direct-race metadata ONLY on DirectHost)
                // when `ipapi.is`, `ipinfo.io`, and `ipquery.io` still have not completed `country`/`timezone`.
                if !ip.is_empty()
                    && !conflict
                    && !fallback_geo_succeeded
                    && !ipquery_bound
                    && !egress_via_broker
                    && !broker_geo_missing
                    && (geo["country"].is_null()
                        || (geo["timezone"].is_null() && !single_zone_country))
                {
                    let geojs = network.geojs_ip(ip);
                    if let Some(data) = geojs
                        .data
                        .as_ref()
                        .filter(|d| geojs.status == "complete" && geojs.http_status == Some(200) && d.is_object())
                    {
                        let country = data
                            .get("country_code")
                            .and_then(Value::as_str)
                            .map(|c| c.trim().to_ascii_uppercase())
                            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
                        if country.as_deref() == trace["loc"].as_str() {
                            let tz = data
                                .get("timezone")
                                .filter(|v| !v.is_null())
                                .cloned()
                                .or_else(|| (!geo["timezone"].is_null()).then(|| geo["timezone"].clone()))
                                .unwrap_or(Value::Null);
                            geo = json!({
                                "ip": ip,
                                "country": country,
                                "timezone": tz,
                                "country_source": "geojs.io fallback",
                                "timezone_source": "geojs.io fallback",
                            });
                            if let Some(reg) = data.get("region").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                                geo["region"] = json!(reg);
                            }
                            if let Some(ct) = data.get("city").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                                geo["city"] = json!(ct);
                            }
                            geo_sampled_at = Some(geojs.finished_at);
                            single_zone_country = geo["country"].as_str().is_some_and(|cc| {
                                crate::region_catalog::system_catalog()
                                    .get(cc)
                                    .is_some_and(|zones| zones.len() == 1)
                            });
                            if let Some(obj) = query_errors.as_object_mut() {
                                obj.remove("geo");
                                obj.remove("ip_intel");
                            }
                        }
                    }
                    // Single-source direct-egress metadata fallback is permitted ONLY when no proxy
                    // and no TUN tunnel are active (`DirectHost` domestic/overseas direct network);
                    // proxy/TUN routes always require independent 2-source cross-verification.
                    if geo["country"].is_null() && active_ep_ref.is_none() && !local_tun_ok {
                        if let Some(cc) = raw_trace
                            .get("country")
                            .and_then(Value::as_str)
                            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
                        {
                            let tz = raw_trace
                                .get("timezone")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .or_else(|| match cc {
                                    "CN" => Some("Asia/Shanghai".into()),
                                    "HK" => Some("Asia/Hong_Kong".into()),
                                    "MO" => Some("Asia/Macau".into()),
                                    "TW" => Some("Asia/Taipei".into()),
                                    "JP" => Some("Asia/Tokyo".into()),
                                    _ => None,
                                });
                            geo = json!({
                                "ip": ip,
                                "country": cc,
                                "timezone": tz,
                                "country_source": "direct-egress fallback",
                                "timezone_source": "direct-egress fallback",
                            });
                            if let Some(reg) = raw_trace.get("region").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                geo["region"] = json!(reg);
                            }
                            if let Some(ct) = raw_trace.get("city").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                geo["city"] = json!(ct);
                            }
                            geo_sampled_at = Some(egress.finished_at);
                            if let Some(obj) = query_errors.as_object_mut() {
                                obj.remove("geo");
                                obj.remove("ip_intel");
                            }
                        }
                    }
                }

                let ripe_netinfo_receipt: Option<crate::network_client::Receipt>;
                let (asn, organization, asn_receipt, asn_source) = if let Some(primary_asn) = lookup_receipt
                    .as_ref()
                    .filter(|_| lookup_bound)
                    .and_then(crate::network_client::lookup_asn)
                {
                    let org = lookup_receipt
                        .as_ref()
                        .map(crate::network_client::lookup_organization)
                        .unwrap_or_default();
                    (Some(primary_asn), org, lookup_receipt.as_ref(), "ipapi.is lookup")
                } else if let Some(fallback_receipt) = fallback_geo_receipt.as_ref().filter(|_| fallback_ip_explicitly_bound) {
                    if let Some(fallback_asn) = crate::network_client::lookup_asn(fallback_receipt) {
                        let org = crate::network_client::lookup_organization(fallback_receipt);
                        (Some(fallback_asn), org, Some(fallback_receipt), "ipinfo.io + RIPEstat")
                    } else {
                        (None, String::new(), None, "ipapi.is lookup")
                    }
                } else if let Some(ipq_ref) = ipquery_receipt.as_ref().filter(|_| ipquery_bound) {
                    if let Some(ipq_asn) = crate::network_client::lookup_asn(ipq_ref) {
                        let org = crate::network_client::lookup_organization(ipq_ref);
                        (Some(ipq_asn), org, Some(ipq_ref), "ipquery.io + RIPEstat")
                    } else {
                        let netinfo = network.ripe_network_info(ip);
                        let (ripe_asn, _) = crate::network_client::extract_ripe_network_info(&netinfo);
                        ripe_netinfo_receipt = Some(netinfo);
                        if let Some(n) = ripe_asn {
                            (Some(n), String::new(), ripe_netinfo_receipt.as_ref(), "RIPEstat network-info")
                        } else {
                            (None, String::new(), None, "ipapi.is lookup")
                        }
                    }
                } else if !ip.is_empty() && !conflict && !egress_via_broker {
                    let netinfo = network.ripe_network_info(ip);
                    let (ripe_asn, _) = crate::network_client::extract_ripe_network_info(&netinfo);
                    ripe_netinfo_receipt = Some(netinfo);
                    if let Some(n) = ripe_asn {
                        (Some(n), String::new(), ripe_netinfo_receipt.as_ref(), "RIPEstat network-info")
                    } else {
                        (None, String::new(), None, "ipapi.is lookup")
                    }
                } else {
                    (None, String::new(), None, "ipapi.is lookup")
                };
                let mut asn_value =
                    json!({"number":asn,"organization":organization,"source":asn_source});
                if let Some(receipt) = asn_receipt {
                    asn_value["queried_at"] = json!(receipt.finished_at);
                    if let Some(number) = asn {
                        if !egress_via_broker {
                            let registration = network.ripe_asn(number);
                            if let Some(country) =
                                crate::network_client::ripe_registered_country(&registration, number)
                            {
                                asn_value["registered_country"] = json!(country);
                                asn_value["registered_queried_at"] = json!(registration.finished_at);
                                asn_value["result_time"] = json!(registration
                                    .data
                                    .as_ref()
                                    .and_then(|v| v.pointer("/data/result_time"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .chars()
                                    .take(80)
                                    .collect::<String>());
                            } else {
                                query_errors["asn"] = json!({"source":"RIPEstat ASN","message":registration.error.unwrap_or_else(||"ASN 注册国家没有返回完整结果".into())});
                            }
                        }
                    }
                }
                let verified_geo_and_asn = !conflict
                    && !geo["country"].is_null()
                    && (!geo["timezone"].is_null() || single_zone_country)
                    && asn.is_some();
                if verified_geo_and_asn {
                    if let Some(obj) = query_errors.as_object_mut() {
                        obj.remove("ip_intel");
                        obj.remove("geo");
                    }
                }
                if let Some(ai_trace_handle) = ai_trace_task {
                    if let Ok(ai_receipt) = ai_trace_handle.join() {
                        if ai_receipt.status == "complete" && !ip.is_empty() {
                            if let Some(parsed) =
                                agent_watch_core::ip_intel::parse_cloudflare_trace(&ai_receipt.raw)
                            {
                                if let Some(ai_ip) =
                                    agent_watch_core::network::public_unicast(&parsed.ip)
                                {
                                    if ai_ip != ip {
                                        query_errors["egress_consistency"] = json!({
                                            "source": ai_receipt.source_url,
                                            "message": format!("规则模式下目标 AI 域名实测出口 ({ai_ip}) 与主探测出口 ({ip}) 不一致")
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                let services = claude_task.and_then(|(h, a)| Some((h.join().ok()?, a.join().ok()?)));
                let openai_services = openai_task.and_then(|(h, a)| Some((h.join().ok()?, a.join().ok()?)));
                let fresh_stun = stun_task.and_then(|s| s.join().ok());
                (
                    egress,
                    services,
                    openai_services,
                    fresh_stun,
                    trace,
                    geo,
                    geo_sampled_at,
                    lookup,
                    lookup_receipt,
                    lookup_bound,
                    asn,
                    organization,
                    query_errors,
                    asn_value,
                )
            });
        let _ = (&lookup_receipt, lookup_bound, asn, &organization, &mut query_errors, storage);
        let measured_ip = trace
            .get("ip")
            .and_then(Value::as_str)
            .and_then(agent_watch_core::network::public_unicast);
        let stun = match fresh_stun {
            Some((probe, recorded_at)) => {
                let store = crate::receipt_store::ReceiptStore {
                    storage: self.storage.clone(),
                };
                let _ = store.record_stun_for_network(
                    &probe,
                    context,
                    measured_ip.as_deref(),
                    recorded_at,
                );
                probe
            }
            None => self.stun_fact_for_network(context, measured_ip.as_deref()),
        };
        let mut result = json!({"stun":stun,"trace":trace,"geo":geo,"asn":asn_value,"ip_intel":lookup,"netcoffee_lookup":lookup,"query_errors":query_errors,
            "egress_via_privileged_broker": egress.transport == "Privileged Broker Egress Probe",
            "controlled_proxy_port": controlled_proxy_port,
            "controlled_utun": verified_utun,
            "source_times":{"trace":egress.finished_at,"geo":geo_sampled_at,"asn":asn_value.get("registered_queried_at").or_else(||asn_value.get("queried_at"))}});
        if let Some((claude, api)) = services {
            result["source_times"]["claude"] = json!(claude.queried_at);
            result["source_times"]["api"] = json!(api.queried_at);
            result["service_responses"] = json!({"claude":crate::network_client::service_observation("claude",&claude),"api":crate::network_client::service_observation("api",&api)});
        }
        if let Some((chatgpt, openai_api)) = openai_services {
            result["source_times"]["chatgpt"] = json!(chatgpt.queried_at);
            result["source_times"]["openai_api"] = json!(openai_api.queried_at);
            if !result["service_responses"].is_object() {
                result["service_responses"] = json!({});
            }
            result["service_responses"]["chatgpt"] =
                crate::network_client::service_observation("chatgpt", &chatgpt);
            result["service_responses"]["openai_api"] =
                crate::network_client::service_observation("openai_api", &openai_api);
        }
        Ok(result)
    }

    /// The UDP/STUN probe is the one online fact that used to be re-run every
    /// round, so a single server's packet loss flipped the whole row.  It now
    /// reuses a context-bound receipt for `STUN_RECEIPT_TTL` — the same shape
    /// as the DNS/WebRTC receipts — and probes only when no fresh receipt
    /// exists.  `refresh_stun` (launch only) writes a fresh receipt first, so
    /// the launch gate never judges a cached round.
    fn stun_fact_for_network(&self, context: &str, current_ip: Option<&str>) -> Value {
        let store = crate::receipt_store::ReceiptStore {
            storage: self.storage.clone(),
        };
        let now = native::now();
        if let Some(fact) = store.stun_fact_for_network(context, current_ip, now) {
            return fact;
        }
        let probe = self.probes.stun();
        // Persisting keeps the periodic view stable and network-reusable on
        // unchanged `(context_id, egress_ip)`; a failed write must not lose
        // the observation we already paid for.
        let _ = store.record_stun_for_network(&probe, context, current_ip, now);
        probe
    }
    fn write(&mut self, a: &Value) -> Result<()> {
        if self.authority != Authority::ExplicitPermit {
            return Err(CoreError::new(
                "write_not_authorized",
                "macOS 适配器处于只读模式",
            ));
        }
        if matches!(
            a.get("id").and_then(Value::as_str),
            Some("start_proxy" | "reload_proxy" | "enable_tun" | "rules")
        ) {
            return Err(CoreError::new(
                "vpn_managed_externally",
                "VPN 与代理配置由外部客户端管理，Watch 仅执行只读观测与通道断流",
            ));
        }
        self.mutator.apply(a)
    }
}
fn network_identity(environment: &Value) -> Value {
    json!({"service":environment.pointer("/network/service"),"interface":environment.pointer("/network/interface"),
        "service_id":environment.pointer("/network/service_id")})
}
impl<R: ReadRunner, T: Transport, M: Mutator> AuditSystem for Macos<R, T, M> {
    fn check_preview_compatibility(&self, target: agent_watch_core::processes::LaunchTarget) -> Result<()> {
        use agent_watch_core::processes::LaunchTarget;
        if !matches!(target, LaunchTarget::ChatgptDesktop | LaunchTarget::CodexDesktop) { return Ok(()); }
        let discovery = crate::target_discovery::DiscoveryHandle::for_home(&self.storage.paths.home);
        let snapshot = discovery.refresh(&self.runner, native::now());
        let (effective_target, record) = if target == LaunchTarget::ChatgptDesktop {
            if let Ok((acct_target, acct_path)) = snapshot.chatgpt_account_target() {
                match snapshot
                    .targets
                    .iter()
                    .find(|r| r.target == acct_target && r.entry_path == acct_path && r.valid())
                {
                    Some(rec) => (acct_target, rec),
                    None => (target, snapshot.select(target, None)?),
                }
            } else {
                (target, snapshot.select(target, None)?)
            }
        } else {
            (target, snapshot.select(target, None)?)
        };
        let _ = (effective_target, record);
        Ok(())
    }
    fn now(&self) -> f64 {
        native::now()
    }
    fn network(&self) -> Result<Value> {
        let e = self.environment()?;
        Ok(network_identity(&e))
    }
    fn local(&self, c: &Config) -> Result<Value> {
        self.local_facts(c)
    }
    fn local_for_target(
        &self,
        c: &Config,
        target: agent_watch_core::processes::LaunchTarget,
    ) -> Result<Value> {
        self.local_for_target_using(c, target, None, crate::process_disposition::INTENT_TTL)
    }
    fn local_from_process_round_with_max_age(
        &self, c: &Config, target: agent_watch_core::processes::LaunchTarget,
        round: &ProcessRound, max_round_age: f64,
    ) -> Result<Value> {
        self.local_for_target_using(c, target, Some(round), max_round_age)
    }
    fn network_and_local(&self, c: &Config, target: agent_watch_core::processes::LaunchTarget) -> Result<(Value, Value)> {
        let local = self.local_for_target(c, target)?;
        Ok((network_identity(&local), local))
    }
    fn online(&mut self, c: &Config, l: &Value) -> Result<Value> {
        // The environment view is not tied to one family: it reports both
        // services so the grid can show a ChatGPT card beside the Claude one.
        self.online_facts(c, l, true, true, false, false, false)
    }
    fn online_display(&mut self, c: &Config, l: &Value, force_refresh: bool) -> Result<Value> {
        self.online_facts(c, l, true, true, false, false, force_refresh)
    }
    fn online_for_target(
        &mut self,
        c: &Config,
        l: &Value,
        target: agent_watch_core::processes::LaunchTarget,
    ) -> Result<Value> {
        // A launch audit only measures the service this target supervises: the
        // other family's endpoint must never decide whether this one launches.
        // The environment view opts into both explicitly through `online`.
        let openai = matches!(
            target.provider(),
            agent_watch_core::processes::Provider::Codex
                | agent_watch_core::processes::Provider::Chatgpt
                | agent_watch_core::processes::Provider::Openai
        );
        self.online_facts(c, l, !openai, openai, false, false, false)
    }
    fn online_with_fresh_stun(
        &mut self,
        c: &Config,
        l: &Value,
        target: agent_watch_core::processes::LaunchTarget,
        refresh_stun: bool,
    ) -> Result<Value> {
        let openai = matches!(
            target.provider(),
            agent_watch_core::processes::Provider::Codex
                | agent_watch_core::processes::Provider::Chatgpt
                | agent_watch_core::processes::Provider::Openai
        );
        self.online_facts(c, l, !openai, openai, refresh_stun, false, refresh_stun)
    }
    fn online_for_audit(
        &mut self,
        c: &Config,
        l: &Value,
        target: agent_watch_core::processes::LaunchTarget,
        refresh_stun: bool,
        launch: bool,
        force_refresh: bool,
    ) -> Result<Value> {
        let openai = matches!(
            target.provider(),
            agent_watch_core::processes::Provider::Codex
                | agent_watch_core::processes::Provider::Chatgpt
                | agent_watch_core::processes::Provider::Openai
        );
        self.online_facts(
            c,
            l,
            !openai,
            openai,
            refresh_stun,
            launch,
            force_refresh || launch,
        )
    }
    fn refresh_leaks(&mut self, local: &Value, include_webrtc: bool) -> Result<(Option<Value>, Option<Value>)> {
        use agent_watch_core::evidence::{EvidenceAction, EvidencePurpose, EvidenceRequest, ProbeKind};
        // The evidence thread already collected these receipts before its
        // revalidation audit. It must never wait on its own IPC listener.
        if !self.request_evidence { return Ok((None, None)); }
        let context = local.get("context_id").or_else(|| local.get("context"))
            .and_then(Value::as_str).filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new("evidence_context_unconfirmed", "启动检测缺少当前网络上下文"))?;
        let request = EvidenceRequest { schema: 1, id: uuid::Uuid::new_v4().to_string(),
            action: EvidenceAction::Refresh,
            purpose: if include_webrtc { EvidencePurpose::Launch } else { EvidencePurpose::Display },
            kinds: if include_webrtc { vec![ProbeKind::Dns, ProbeKind::WebRtc] } else { vec![ProbeKind::Dns] },
            expected_context: Some(context.into()), expected_ip: None, force: include_webrtc };
        crate::evidence_client::request_daemon_evidence(&self.storage.paths, &request,
            Duration::from_secs(agent_watch_core::evidence::REQUEST_TIMEOUT_SECONDS))?;
        Ok((None, None))
    }
    fn refresh_stun(&mut self, context: &str) -> Result<Option<Value>> {
        // A launch gate must judge a fresh round, so probe now and persist the
        // receipt; `online_facts` then reads this just-written observation.
        let probe = crate::online_probes::default_stun_value();
        let store = crate::receipt_store::ReceiptStore {
            storage: self.storage.clone(),
        };
        store.record_stun(&probe, context, native::now())?;
        Ok(Some(probe))
    }
}
impl<R: ReadRunner, T: Transport, M: Mutator> RepairSystem for Macos<R, T, M> {
    fn local(&self, c: &Config) -> Result<Value> {
        let mut facts = self.local_facts(c)?;
        let saved = crate::config_store::ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        facts["accepted_locale"] = json!(saved.locale);
        facts["saved_config_hash"] = json!(crate::config_store::policy_digest(&saved.value()?)?);
        facts["watchdog"] = self.watchdog_state()?;
        facts["updater"] = self.service_job("updater")?;
        if facts["mode"] == "clash-verge" || c.proxy_mode == "clash-verge" {
            let proxy = crate::proxy_mutations::read_clash_verge_config_facts(&self.storage)?;
            // Repair-only inputs. AuditSystem::local deliberately excludes
            // these credential-bearing configuration strings from UI receipts.
            facts["clash_verge_config"] = json!(proxy.clash_verge_config);
            facts["merge_text"] = json!(proxy.merge_text);
        }
        Ok(facts)
    }
    fn apply(&mut self, a: &Value) -> Result<()> {
        self.write(a)
    }
    fn egress_reference(&self, c: &Config) -> Result<Value> {
        let local = self.local_facts(c)?;
        self.egress_for_local(c, &local)
    }
    fn restore(&mut self, a: &Value) -> Result<bool> {
        if self.authority != Authority::ExplicitPermit {
            return Ok(false);
        }
        if matches!(
            a.get("id").and_then(Value::as_str),
            Some("start_proxy" | "reload_proxy" | "enable_tun" | "rules")
        ) {
            return Err(CoreError::new(
                "vpn_managed_externally",
                "VPN 与代理配置由外部客户端管理，Watch 仅执行只读观测与通道断流",
            ));
        }
        self.mutator.restore(a)
    }
}
impl<R: ReadRunner, T: Transport, M: Mutator> OnboardingSystem for Macos<R, T, M> {
    fn egress_for_local(&self, config: &Config, local: &Value) -> Result<Value> {
        // The caller already checked this local sample. Exit confirmation
        // needs the exit and its metadata, not another Claude service probe.
        let online = self.online_facts(config, local, false, false, false, false, false)?;
        let trace = &online["trace"];
        Ok(json!({"trace":{"ip":trace["ip"],"loc":trace["loc"]},"geo":online["geo"]}))
    }
    fn setup_watchdog_state(&self, _: &Config) -> Result<Value> {
        ServiceSystem::watchdog_state(self)
    }
    fn setup_updater_state(&self, _: &Config) -> Result<Value> {
        ServiceSystem::service_job(self, "updater")
    }
    fn packaged_backend(&self) -> Option<agent_watch_core::channel::NetworkBackendKind> {
        let mut directories = vec![self.storage.paths.watch().join("runtime"), self.storage.paths.base().join("bin")];
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() { directories.push(parent.to_path_buf()); }
        }
        // Same precedence as daemon assembly: do not skip an installed but
        // unrecognized runtime and silently select another backend.
        directories.into_iter().find(|path| path.join("BuildInfo.plist").is_file()
            || path.join("components.json").is_file())
            .and_then(|path| crate::pf_enforcer::lookup_packaged_network_backend(&path))
    }
    fn vpn_observation(&self, expectation: &agent_watch_core::vpn::VpnExpectation) -> Result<agent_watch_core::vpn::VpnObservation> {
        use crate::vpn_observer::{
            resolve_vpn_controller_credentials, HttpControllerVpnReader, SystemNetworkVpnReader,
        };
        use agent_watch_core::vpn::{
            ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnObservation,
        };
        let mode = expectation.proxy_mode.as_str();
        if mode == crate::managed_vpn::MANAGED_VPN_SOURCE {
            let st = crate::managed_vpn::read_runtime_state(&self.storage);
            if st.mode != "managed" || st.state != "running" {
                return Err(CoreError::new(
                    "vpn_observation_unavailable",
                    "独立内置 VPN Root TUN 尚未就绪或未处于运行态",
                ));
            }
            let endpoint = st
                .upstream_endpoint
                .as_deref()
                .filter(|s| agent_watch_core::config::valid_loopback_proxy(s))
                .ok_or_else(|| {
                    CoreError::new(
                        "vpn_observation_unavailable",
                        "独立内置 VPN 缺少已核验本地回环入口",
                    )
                })?
                .to_owned();
            let node_id = st
                .node_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    CoreError::new("vpn_observation_unavailable", "独立内置 VPN 缺少当前节点标识")
                })?
                .to_owned();
            let node_name = st
                .node_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    CoreError::new("vpn_observation_unavailable", "独立内置 VPN 缺少当前节点名称")
                })?
                .to_owned();
            let mut verified_pid = st.pid.unwrap_or(0);
            if crate::pf_enforcer::is_real_process_user_home(&self.storage.paths.home) {
                let resp = agent_watch_system::launchd_gateway::send_gateway_tun_request(
                    &agent_watch_system::pf_broker::GatewayTunRequest::InspectTun,
                )
                .map_err(|_| {
                    CoreError::new(
                        "vpn_observation_unavailable",
                        "无法连接特权守护核验内置 Root TUN 运行状态",
                    )
                })?;
                let utun_ok = resp
                    .utun_interface
                    .as_deref()
                    .is_some_and(agent_watch_core::pf_policy::valid_pf_utun_name);
                let ep_ok = resp
                    .listen_port
                    .map(|p| format!("http://127.0.0.1:{p}"))
                    .as_deref()
                    == Some(endpoint.as_str());
                if !resp.ok || !resp.running || !utun_ok || !ep_ok {
                    return Err(CoreError::new(
                        "vpn_observation_unavailable",
                        "特权守护核验内置 Root TUN 未通过或虚拟网卡已变化",
                    ));
                }
                if let Some(pid) = resp.pid {
                    verified_pid = pid;
                }
            } else if !st
                .utun_interface
                .as_deref()
                .is_some_and(agent_watch_core::pf_policy::valid_pf_utun_name)
            {
                return Err(CoreError::new(
                    "vpn_observation_unavailable",
                    "独立内置 VPN 缺少有效虚拟网卡记录",
                ));
            }
            let now = native::now();
            let group_label = st
                .protocol_label
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "managed".into());
            return Ok(VpnObservation {
                source: crate::managed_vpn::MANAGED_VPN_SOURCE.into(),
                source_instance: Some(format!("managed-vpn:pid:{verified_pid}:node:{node_id}")),
                source_revision: Some(format!("{node_id}|{endpoint}")),
                upstream_endpoint: Some(endpoint),
                upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
                running_mode: ObservedField::Known("global".into()),
                tun_enabled: ObservedField::Known(true),
                system_proxy_enabled: ObservedField::Known(false),
                selected_group: ObservedField::Known(group_label),
                selected_node: ObservedField::Known(node_name.clone()),
                proxy_chain: ObservedField::Known(vec![node_name]),
                rules_digest: ObservedField::Unknown("managed_tunnel_single_outbound".into()),
                sample_started_at: now,
                observed_at: now,
                valid_until: now + crate::managed_vpn::MANAGED_VPN_OBSERVATION_TTL_SECONDS,
                consistency: ObservationConsistency::RevisionVerified,
                source_error: None,
                sample_seq: 1,
                epoch: VpnEpoch {
                    observer_boot_id: format!("onboarding-managed-{verified_pid}"),
                    change_generation: 1,
                },
            });
        }
        if !matches!(
            mode,
            "tag" | "flclash" | "clash-verge" | "shadowrocket" | "sing-box" | "clashx" | "surge" | "auto"
        ) {
            return Err(CoreError::new("vpn_observation_unavailable", "当前代理类型不支持自动生成 VPN 监督预期"));
        }
        let epoch = agent_watch_core::vpn::VpnEpoch {
            observer_boot_id: uuid::Uuid::new_v4().to_string(),
            change_generation: 1,
        };
        match resolve_vpn_controller_credentials(&self.storage, mode) {
            Ok(credentials) => {
                // TAG / Clash may run Mihomo as root; supply the kernel listener table so the
                // reader can anchor the controller owner's lifetime across users.
                let reader = HttpControllerVpnReader::new_live(mode, credentials)
                    .with_live_kernel_tun_probe();
                let snapshot_probe =
                    |timeout| crate::vpn_observer::read_vpn_kernel_snapshot(&self.runner, timeout);
                Ok(reader.read_observation_with_snapshot_probe(
                    expectation,
                    true,
                    1,
                    epoch,
                    native::now(),
                    &snapshot_probe,
                ))
            }
            Err(_) if mode != "tag" => {
                let sys_reader = SystemNetworkVpnReader::new(self.storage.clone());
                let snapshot_probe =
                    |timeout| crate::vpn_observer::read_vpn_kernel_snapshot(&self.runner, timeout);
                Ok(sys_reader.read_observation_with_snapshot_probe(
                    expectation,
                    1,
                    epoch,
                    native::now(),
                    &snapshot_probe,
                ))
            }
            Err(err) => Err(err),
        }
    }
    fn network(&self) -> Result<Value> {
        AuditSystem::network(self)
    }
    fn network_and_local(&self, config: &Config) -> Result<(Value, Value)> {
        let local = RepairSystem::local(self, config)?;
        Ok((network_identity(&local), local))
    }
    fn now(&self) -> f64 {
        native::now()
    }
    fn baseline_data(&self) -> Result<String> {
        let input = crate::environment_capture::EnvironmentInput {
            home: self.storage.paths.home.clone(),
            environment: std::env::vars().collect(),
        };
        Ok(crate::environment_capture::capture(&self.runner, &input)?.data)
    }
}
impl<R: ReadRunner, T: Transport, M: Mutator> ServiceSystem for Macos<R, T, M> {
    fn now(&self) -> f64 {
        native::now()
    }
    fn backend_healthy(&self) -> bool {
        self.backend_facts().sampling_healthy
    }
    fn guard_backend_healthy(&self) -> bool {
        self.backend_facts().guard_healthy
    }
    fn guard_status(&self, config: &Config) -> Result<bool> {
        Ok(self.guard_heartbeat(config, self.guard_backend_healthy()))
    }
    fn backend_health_snapshot(
        &self,
        config: &Config,
    ) -> Result<crate::services::BackendHealthSnapshot> {
        let at = native::now();
        let frame = crate::channel_policy_status::read_frame(&self.storage);
        let frame = crate::channel_policy_status::StatusFrame::new(&frame, config, at);
        Ok(self.backend_health_from_frame(&frame, &frame.guard_summary()))
    }
    fn service_job(&self, name: &str) -> Result<Value> {
        let mut observation = match name {
            "watchdog" => self.job(ServiceLabel::Timezone),
            "original" => self.job(ServiceLabel::LegacyBodyguard),
            "legacy_watchdog" => self.job(ServiceLabel::LegacyTimezone),
            "updater" => self.gui_updater(),
            _ => json!({"registered":null,"trusted":false}),
        };
        match crate::service_native::read_job_definition(&self.storage, name, &self.runner) {
            Ok(value) => {
                for key in [
                    "trusted",
                    "definition",
                    "definition_present",
                    "label",
                    "interval",
                ] {
                    observation[key] = value[key].clone();
                }
            }
            Err(error) => {
                observation["trusted"] = json!(false);
                observation["definition_error"] = json!(error.message);
            }
        }
        if name == "original" {
            observation["execution_receipt"] = read_original_guard_receipt(
                std::path::Path::new("/Library/Application Support/claude-switcher/claude-bodyguard-health"), 0,
            ).unwrap_or(Value::Null);
        }
        Ok(observation)
    }
    fn watchdog_state(&self) -> Result<Value> {
        let job = self.service_job("watchdog")?;
        let target =
            std::path::Path::new("/Library/Application Support/AgentWatch/timezone.target");
        let value = fs::symlink_metadata(target)
            .ok()
            .filter(|m| {
                m.is_file()
                    && !m.file_type().is_symlink()
                    && m.uid() == 0
                    && m.mode() & 0o022 == 0
                    && m.len() < 1024
            })
            .and_then(|_| fs::read_to_string(target).ok())
            .map(|v| v.trim().to_owned());
        let last_success =
            std::path::Path::new("/Library/Application Support/AgentWatch/timezone.last-success");
        let last_success_at = crate::service_native::read_receipt_timestamp(last_success, 0);
        Ok(
            json!({"registered":job["registered"],"target":value,"last_success_at":last_success_at,"trusted":job["trusted"],"source":"root timezone target and fixed launchd definition"}),
        )
    }
    fn admin_helper_status(&self) -> Result<Value> {
        Ok(self.helper())
    }
    fn runtime_present(&self) -> bool {
        self.storage
            .paths
            .home
            .join("Library/Application Support/AgentWatch/runtime/watch-engine")
            .is_file()
    }
    fn apply_service(&mut self, a: &Value) -> Result<()> {
        self.write(a)
    }
    fn restore_service(&mut self, a: &Value) -> Result<bool> {
        if self.authority != Authority::ExplicitPermit {
            return Ok(false);
        }
        self.mutator.restore(a)
    }
}

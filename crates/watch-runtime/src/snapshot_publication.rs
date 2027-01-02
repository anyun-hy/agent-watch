//! Bounded, read-only publication of one native observation round.
//!
//! This module deliberately owns no launchd or process-control capability.  A
//! future daemon supplies its already native-verified identity, samples using a
//! persistent [`Sampler`], and atomically publishes a presentation snapshot.
use crate::{
    commands::{ReadCommand, ReadRunner},
    monitor_snapshot,
    native::{self, Observer},
    sampler::Sampler,
    storage::{strict_json, StateStore},
};
use agent_watch_core::{
    error::{CoreError, Result},
    processes::{Identity, Target},
};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::MetadataExt, time::Duration};

const AGENT_LABEL: &str = "io.local.watchpanel.agent";

fn registration_unknown() -> Value {
    json!({"installed":false,"autoStart":false,"keepAlive":false,"loadedState":"unknown","detail":"后台注册信息不可读取"})
}

type RegFileStamp = (u64, u64, i64, i64, u64, u32, u32);

struct CachedRegistration {
    plist: std::path::PathBuf,
    uid: u32,
    stamps: [Option<RegFileStamp>; 4],
    checked_at: std::time::Instant,
    value: Value,
}

static CACHED_REGISTRATION: std::sync::Mutex<Option<CachedRegistration>> =
    std::sync::Mutex::new(None);

fn reg_file_stamp(path: &std::path::Path) -> Option<RegFileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.len(),
        meta.mode(),
        meta.uid(),
    ))
}

/// Reads the one fixed user LaunchAgent definition and its loaded state.  This
/// is registration evidence only; it must never upgrade sampling health.
pub fn registration<R: ReadRunner>(store: &StateStore, runner: &R, uid: u32) -> Result<Value> {
    if uid == 0 {
        return Err(CoreError::new("invalid_uid", "后台读取 UID 无效"));
    }
    let plist = store
        .paths
        .home
        .join(format!("Library/LaunchAgents/{AGENT_LABEL}.plist"));
    let script = store.paths.watch().join("claude-watch.sh");
    let engine = store.paths.watch().join("runtime/watch-engine");
    let collector = store
        .paths
        .watch()
        .join("runtime")
        .join(crate::native_listener::SCRIPT);
    store.guarded(&plist)?;
    store.guarded(&script)?;
    store.guarded(&engine)?;
    store.guarded(&collector)?;
    let live_runner = runner.is_live_system_runner();
    let stamps = if live_runner {
        let s = [
            reg_file_stamp(&plist),
            reg_file_stamp(&engine),
            reg_file_stamp(&collector),
            reg_file_stamp(&script),
        ];
        let guard = CACHED_REGISTRATION
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref cached) = *guard {
            if cached.plist == plist
                && cached.uid == uid
                && cached.stamps == s
                && cached.checked_at.elapsed() < Duration::from_secs(30)
            {
                return Ok(cached.value.clone());
            }
        }
        Some(s)
    } else {
        None
    };
    let regular_owned = |path: &std::path::Path| match fs::symlink_metadata(path) {
        Ok(meta) => {
            meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.uid() == uid
                && meta.mode() & 0o022 == 0
        }
        Err(_) => false,
    };
    if !regular_owned(&plist) {
        let absent = json!({"installed":false,"autoStart":false,"keepAlive":false,"loadedState":"absent","detail":"固定 LaunchAgent 定义或监控脚本未通过核对"});
        if let Some(s) = stamps {
            *CACHED_REGISTRATION
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(CachedRegistration {
                plist,
                uid,
                stamps: s,
                checked_at: std::time::Instant::now(),
                value: absent.clone(),
            });
        }
        return Ok(absent);
    }
    if fs::metadata(&plist)
        .map_err(|_| CoreError::new("service_read_failed", "后台定义不可读取"))?
        .len()
        > 256 * 1024
    {
        return Ok(registration_unknown());
    }
    let output = runner.run(
        ReadCommand::Plist(plist.clone()),
        &[],
        Duration::from_secs(3),
        256 * 1024,
    )?;
    let value = if output.status == 0 {
        strict_json(&output.stdout).ok()
    } else {
        None
    };
    let expected = json!([engine, "daemon", "--apply"]);
    let supervised = json!(["/bin/zsh", "-f", collector, "daemon", "--apply"]);
    let legacy = json!(["/bin/bash", script, "daemon"]);
    let trusted = value.as_ref().is_some_and(|v| {
        v["Label"] == AGENT_LABEL
            && v["Program"].is_null()
            && ((v["ProgramArguments"] == expected && regular_owned(&engine))
                || (v["ProgramArguments"] == supervised
                    && regular_owned(&engine)
                    && regular_owned(&collector))
                || (v["ProgramArguments"] == legacy && regular_owned(&script)))
    });
    let auto_start = trusted && value.as_ref().is_some_and(|v| v["RunAtLoad"] == true);
    let keep_alive = trusted && value.as_ref().is_some_and(|v| v["KeepAlive"] == true);
    let status = runner.run(
        ReadCommand::LaunchctlGuiAgent { uid },
        &[],
        Duration::from_secs(3),
        256 * 1024,
    );
    let loaded = match status {
        Ok(output) if output.status == 0 => output
            .text()
            .ok()
            .and_then(|text| {
                text.lines()
                    .filter_map(|line| line.trim().split_once(" = "))
                    .find_map(|(key, value)| (key == "state").then(|| value.trim().to_owned()))
            })
            .unwrap_or_else(|| "unknown".into()),
        Ok(_) => "not_loaded".into(),
        Err(_) => "unknown".into(),
    };
    let result = json!({"installed":trusted,"autoStart":auto_start,"keepAlive":keep_alive,"loadedState":loaded,"detail":if trusted{"固定 LaunchAgent 定义已核对"}else{"固定 LaunchAgent 定义无效"}});
    if let Some(s) = stamps {
        *CACHED_REGISTRATION
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(CachedRegistration {
            plist,
            uid,
            stamps: s,
            checked_at: std::time::Instant::now(),
            value: result.clone(),
        });
    }
    Ok(result)
}

/// Reusable publisher for repeated daemon rounds.  It has only read-observer
/// commands and StateStore atomic publication; it cannot launch or stop apps.
pub struct SnapshotPublisher<R: ReadRunner> {
    store: StateStore,
    sampler: Sampler<R>,
    producer: Identity,
    last_network: Option<(std::time::Instant, Vec<Target>, Value, bool)>,
    proxy_pending_write: bool,
    last_proxy_write: Option<([u8; 32], std::time::Instant)>,
    last_network_retry: Option<std::time::Instant>,
    last_activity: Value,
    last_traffic_event: Option<std::time::Instant>,
    last_tracked_targets: Option<(Vec<Target>, bool)>,
    seen_sensitive_descriptors: std::collections::BTreeSet<(u32, u64, u32, String)>,
}

/// Retry one incomplete network round early, but rate-limit repeated failures
/// to avoid turning a persistent collector problem into continuous probing.
fn network_refresh_due(
    age: Duration,
    targets_changed: bool,
    previous_complete: bool,
    last_retry_age: Option<Duration>,
) -> (bool, bool) {
    let due = network_review_wait(age, previous_complete, last_retry_age).is_zero();
    (targets_changed || due, !targets_changed && due && age < crate::daemon::NETWORK_INTERVAL)
}

fn network_review_wait(age: Duration, complete: bool, last_retry_age: Option<Duration>) -> Duration {
    let regular = crate::daemon::NETWORK_INTERVAL.saturating_sub(age);
    if complete { return regular; }
    let retry = crate::daemon::PROCESS_INTERVAL.saturating_sub(age);
    let cooldown = last_retry_age.map_or(Duration::ZERO, |age| crate::daemon::NETWORK_INTERVAL.saturating_sub(age));
    regular.min(retry.max(cooldown))
}

impl<R: ReadRunner> SnapshotPublisher<R> {
    pub fn next_network_review(&self) -> Option<std::time::Instant> {
        let (started, _, _, complete) = self.last_network.as_ref()?;
        let now = std::time::Instant::now();
        Some(now + network_review_wait(now - *started, *complete, self.last_network_retry.map(|at| now - at)))
    }
    pub fn new(store: StateStore, sampler: Sampler<R>, producer: Identity) -> Result<Self> {
        if !producer.valid() {
            return Err(CoreError::new(
                "invalid_snapshot_producer",
                "快照生产者身份无效",
            ));
        }
        Ok(Self {
            store,
            sampler,
            producer,
            last_network: None,
            proxy_pending_write: false,
            last_proxy_write: None,
            last_network_retry: None,
            last_activity: json!({}),
            last_traffic_event: None,
            last_tracked_targets: None,
            seen_sensitive_descriptors: std::collections::BTreeSet::new(),
        })
    }

    /// Collect and publish one internally consistent process/socket/TAG round.
    pub fn sample_once(&mut self, group: &str, pin: &str) -> Result<Value> {
        self.poll(group, pin, true)
    }
    pub fn poll(&mut self, group: &str, pin: &str, force_network: bool) -> Result<Value> {
        self.poll_with_inventory(group, pin, force_network, false, |_| {})
    }
    pub fn poll_with_inventory(
        &mut self, group: &str, pin: &str, force_network: bool, guard_context: bool,
        observe: impl FnOnce(std::result::Result<&crate::sampler::ProcessRound, &CoreError>),
    ) -> Result<Value> {
        let snapshot = self.collect_with_inventory(group, pin, force_network, guard_context, observe)?;
        monitor_snapshot::publish(&self.store, &snapshot, &self.producer)?;
        Ok(snapshot)
    }
    /// DaemonOwner adds log health and publishes the final snapshot once.
    pub fn collect_with_inventory(
        &mut self, group: &str, pin: &str, force_network: bool, guard_context: bool,
        observe: impl FnOnce(std::result::Result<&crate::sampler::ProcessRound, &CoreError>),
    ) -> Result<Value> {
        let self_verified = self.producer.pid == std::process::id()
            && agent_watch_system::inspect_process_identity(self.producer.pid).is_some_and(|id| {
                id.uid == self.producer.uid
                    && id.start_seconds == self.producer.start_seconds
                    && id.start_microseconds == self.producer.start_microseconds
            });
        if !self_verified {
            let current = Observer {
                runner: &self.sampler.runner,
            }
            .identities(std::slice::from_ref(&self.producer), "snapshot-publisher")?;
            if !current
                .get(&self.producer.pid)
                .is_some_and(|v| v.same_process(&self.producer))
            {
                return Err(CoreError::new(
                    "snapshot_producer_changed",
                    "快照生产者启动身份未通过核对",
                ));
            }
        }
        let processes = if guard_context { self.sampler.processes_with_system_metadata() }
            else { self.sampler.processes() };
        observe(processes.as_ref());
        let processes = processes?;
        let (due, early_retry) =
            self.last_network
                .as_ref()
                .map_or((true, false), |(time, targets, _, complete)| {
                    network_refresh_due(
                        time.elapsed(),
                        targets != &processes.targets,
                        *complete,
                        self.last_network_retry.map(|at| at.elapsed()),
                    )
                });
        let refresh = force_network || due;
        if refresh {
            let started = std::time::Instant::now();
            if early_retry {
                self.last_network_retry = Some(started);
            }
            let sockets = self.sampler.sockets(&processes)?;
            let tag = self.sampler.tag_report(&processes, &sockets, group, pin);
            let quality = processes.complete
                && matches!(
                    sockets.receipt["collector_state"].as_str(),
                    Some("ok" | "empty" | "no_targets")
                );
            self.last_network = Some((
                started,
                processes.targets.clone(),
                tag,
                quality,
            ));
            self.proxy_pending_write = true;
        }
        let (_, _, tag, network_quality) = self
            .last_network
            .as_ref()
            .ok_or_else(|| CoreError::new("network_sample_missing", "缺少本轮连接采样"))?;
        let mut quality = processes.complete && *network_quality;
        let leases = crate::lease_store::LeaseStore {
            storage: self.store.clone(),
        };
        let current = leases.load(&processes.identities, processes.uid, processes.complete)?;
        let authorization = agent_watch_core::processes::authorization(
            &processes.targets,
            &current,
            &processes.identities,
            processes.uid,
        );
        let active: Vec<u32> = authorization["active_pids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
            .collect();
        if processes.complete
            && self
                .last_tracked_targets
                .as_ref()
                .is_none_or(|(prev, prev_complete)| !*prev_complete || prev != &processes.targets)
        {
            leases.save_tracked(&processes.targets, processes.complete)?;
            self.last_tracked_targets = Some((processes.targets.clone(), processes.complete));
        }
        if processes.complete {
            self.seen_sensitive_descriptors.retain(|(pid, sec, usec, _)| {
                processes.identities.get(pid).is_some_and(|live| {
                    live.start_seconds == *sec && live.start_microseconds == *usec
                })
            });
        }
        if refresh {
            let identities = processes
                .targets
                .iter()
                .map(|p| p.identity.clone())
                .collect::<Vec<_>>();
            let mut activity = crate::monitor_activity::collect(
                &self.sampler.runner,
                &self.store.paths.home,
                &identities,
                &active,
            );
            activity["observed_at"] = json!(native::now());
            let record_traffic = self
                .last_traffic_event
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(300));
            let mut supervised_target_pids = std::collections::BTreeSet::new();
            if guard_context {
                for t in &processes.targets {
                    if agent_watch_core::policy::PolicyCatalog::family_for(t.kind.provider())
                        .is_some()
                    {
                        supervised_target_pids.insert(t.identity.pid);
                    }
                }
            }
            record_activity_inner(
                &self.store,
                &self.last_activity,
                &activity,
                native::now(),
                record_traffic,
                Some((
                    &processes.identities,
                    &supervised_target_pids,
                    &mut self.seen_sensitive_descriptors,
                )),
            )?;
            if record_traffic
                && activity["bytes"]["rows"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
            {
                self.last_traffic_event = Some(std::time::Instant::now());
            }
            self.last_activity = activity;
        }
        quality = quality
            && matches!(
                self.last_activity["state"].as_str(),
                Some("ok" | "no_targets")
            );
        let registration = registration(&self.store, &self.sampler.runner, self.producer.uid)
            .unwrap_or_else(|_| registration_unknown());
        let mut snapshot = monitor_snapshot::with_registration(
            monitor_snapshot::assemble_with_active(
                &self.store,
                &processes,
                tag,
                &self.producer,
                if quality {
                    authorization["mode"].as_str().unwrap_or("GUARD")
                } else {
                    "UNKNOWN"
                },
                quality,
                native::now(),
                &active,
            ),
            &registration,
        );
        snapshot["activity"] = self.last_activity.clone();
        let mut activity_reasons = std::collections::BTreeMap::<String, u32>::new();
        for value in self.last_activity["unavailable"].as_array().into_iter().flatten() {
            let key = match value.as_str() {
                Some(code @ ("identity_before_unavailable" | "identity_after_unavailable" | "identity_unverified" | "file_sample_unavailable" | "byte_sample_unavailable" | "service_sample_unavailable")) => code,
                _ => "other",
            };
            let count = activity_reasons.entry(key.to_owned()).or_default(); *count = count.saturating_add(1);
        }
        let activity_state = self.last_activity["state"].as_str().filter(|s| ["ok","partial","unavailable","no_targets"].contains(s)).unwrap_or("unknown");
        let bytes_state = self.last_activity["bytes"]["state"].as_str().filter(|s| ["ok","empty","unavailable","no_targets"].contains(s)).unwrap_or("unknown");
        let network_observation = &tag["connection_observation"];
        let diagnostics = crate::events::SamplingDiagnostics {
            process_complete: Some(processes.complete), process_reasons: processes.diagnostic_reasons.clone(), process_confirmed_exited_count: processes.confirmed_exited_count, process_sampled_at: Some(processes.observed_at),
            network_quality: Some(*network_quality), network_round_id: network_observation["round_id"].as_str().filter(|s| uuid::Uuid::parse_str(s).is_ok()).map(str::to_owned),
            network_sampled_at: network_observation["observed_at"].as_f64(), network_reused: Some(!refresh),
            activity_state: activity_state.into(), bytes_state: bytes_state.into(), activity_reasons,
            activity_sampled_at: self.last_activity["observed_at"].as_f64(), publisher_error_code: None,
        };
        if diagnostics.valid() { snapshot["samplingDiagnostics"] = serde_json::to_value(diagnostics).unwrap_or(Value::Null); }

        snapshot["health"]["alerts"] = json!(if crate::events::EventStore::new(self.store.clone())
            .notifications_enabled(native::now())
        {
            "开启"
        } else {
            "静默"
        });
        if self.proxy_pending_write {
            let proxy_path = self.store.paths.watch().join("state/proxy-snapshot.json");
            let mut raw_tag = tag.clone();
            raw_tag["producer"] = json!({"pid":self.producer.pid,"started":self.producer.start_stamp});
            let proxy_digest = hash_proxy_snapshot_semantic(&raw_tag);
            let skip_proxy_write = self
                .last_proxy_write
                .as_ref()
                .is_some_and(|(prev_digest, written_at)| {
                    *prev_digest == proxy_digest
                        && written_at.elapsed() < Duration::from_secs(20)
                        && proxy_path.is_file()
                });
            if !skip_proxy_write {
                self.store.atomic_ephemeral_json(&proxy_path, &raw_tag)?;
                self.last_proxy_write = Some((proxy_digest, std::time::Instant::now()));
            }
            self.proxy_pending_write = false;
        }
        Ok(snapshot)
    }

    pub fn store(&self) -> &StateStore {
        &self.store
    }
    pub fn producer(&self) -> &Identity {
        &self.producer
    }
}

fn hash_proxy_snapshot_semantic(value: &Value) -> [u8; 32] {
    use sha2::Digest;
    fn walk(hasher: &mut sha2::Sha256, val: &Value, parent: Option<&str>) {
        match val {
            Value::Null => hasher.update([0u8]),
            Value::Bool(b) => hasher.update([1u8, u8::from(*b)]),
            Value::Number(n) => {
                hasher.update([2u8]);
                hasher.update(n.to_string().as_bytes());
                hasher.update([0u8]);
            }
            Value::String(s) => {
                hasher.update([3u8]);
                hasher.update((s.len() as u64).to_le_bytes());
                hasher.update(s.as_bytes());
            }
            Value::Array(arr) => {
                hasher.update([4u8]);
                hasher.update((arr.len() as u64).to_le_bytes());
                for item in arr {
                    walk(hasher, item, None);
                }
            }
            Value::Object(map) => {
                hasher.update([5u8]);
                for (k, v) in map {
                    let skip = matches!(
                        (parent, k.as_str()),
                        (None, "observed_epoch" | "listener_observed_at")
                            | (Some("connection_observation"), "observed_at" | "round_id")
                    );
                    if skip {
                        continue;
                    }
                    hasher.update((k.len() as u64).to_le_bytes());
                    hasher.update(k.as_bytes());
                    let next_parent = match (parent, k.as_str()) {
                        (None, "connection_observation") => Some("connection_observation"),
                        _ => None,
                    };
                    walk(hasher, v, next_parent);
                }
                hasher.update([6u8]);
            }
        }
    }
    let mut hasher = sha2::Sha256::new();
    walk(&mut hasher, value, None);
    hasher.finalize().into()
}

#[cfg(test)]
fn record_activity(
    store: &StateStore,
    previous: &Value,
    current: &Value,
    now: f64,
    record_traffic: bool,
) -> Result<()> {
    record_activity_inner(store, previous, current, now, record_traffic, None)
}

type SensitiveLifetimeState<'a> = (
    &'a std::collections::BTreeMap<u32, Identity>,
    &'a std::collections::BTreeSet<u32>,
    &'a mut std::collections::BTreeSet<(u32, u64, u32, String)>,
);

fn record_activity_inner(
    store: &StateStore,
    previous: &Value,
    current: &Value,
    now: f64,
    record_traffic: bool,
    mut lifetime_state: Option<SensitiveLifetimeState<'_>>,
) -> Result<()> {
    use crate::events::{EventFields, EventStore};
    let log = EventStore::new(store.clone());
    if record_traffic {
        let traffic_batch: Vec<EventFields> = current["bytes"]["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| EventFields {
                pid: row["pid"].as_u64().and_then(|v| u32::try_from(v).ok()),
                bytes_in: row["bytesIn"].as_u64(),
                bytes_out: row["bytesOut"].as_u64(),
                ..Default::default()
            })
            .collect();
        if !traffic_batch.is_empty() {
            log.append_batch("traffic-counter", traffic_batch, now)?;
        }
    }
    // Deduplicate sensitive open descriptors by `(pid, category)` across the entire
    // process lifetime (surviving empty/partial intermediate activity rounds) and skip
    // recognized supervised AI family targets.
    {
        let prev_pairs: std::collections::BTreeSet<(u32, String)> = previous["files"]["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| {
                let pid = row["pid"].as_u64().and_then(|v| u32::try_from(v).ok())?;
                let cat = row["category"].as_str()?.to_owned();
                Some((pid, cat))
            })
            .collect();
        let mut curr_counts: std::collections::BTreeMap<(u32, String), u32> =
            std::collections::BTreeMap::new();
        for row in current["files"]["rows"].as_array().into_iter().flatten() {
            let Some(pid) = row["pid"].as_u64().and_then(|v| u32::try_from(v).ok()) else {
                continue;
            };
            if lifetime_state
                .as_ref()
                .is_some_and(|(_, supervised, _)| supervised.contains(&pid))
            {
                continue;
            }
            if current["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|v| v["pid"] == row["pid"] && v["authorized"] == true)
            {
                continue;
            }
            let Some(cat) = row["category"].as_str() else {
                continue;
            };
            let entry = curr_counts.entry((pid, cat.to_owned())).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        for ((pid, cat), fd_count) in curr_counts {
            if prev_pairs.contains(&(pid, cat.clone())) {
                continue;
            }
            if let Some((identities, _, ref mut seen)) = lifetime_state {
                let birth = identities
                    .get(&pid)
                    .map(|id| (id.start_seconds, id.start_microseconds))
                    .unwrap_or((0, 0));
                if !seen.insert((pid, birth.0, birth.1, cat.clone())) {
                    continue;
                }
                if seen.len() > 2048 {
                    seen.clear();
                }
            }
            log.append(
                "sensitive-open-descriptor",
                EventFields {
                    pid: Some(pid),
                    count: Some(fd_count),
                    code: Some(cat),
                    ..Default::default()
                },
                now,
            )?;
        }
    }
    {
        static SEEN_LAUNCHD_CANDIDATES: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashSet<(u32, u64, u32, String)>>,
        > = std::sync::OnceLock::new();

        let before = previous["services"]["candidates"].as_array();
        for row in current["services"]["candidates"].as_array().into_iter().flatten() {
            if before.is_some_and(|values| values.contains(row)) {
                continue;
            }
            let label = row["label"].as_str().unwrap_or("");
            let label_lower = label.to_ascii_lowercase();
            if label_lower.contains("claude-switcher")
                || label_lower.contains("agent-watch")
                || label_lower.contains("watchpanel")
            {
                continue;
            }
            let pid = row["pid"].as_u64().and_then(|v| u32::try_from(v).ok());
            if let Some((identities, _, _)) = lifetime_state.as_ref() {
                let p = pid.unwrap_or(0);
                let birth = identities
                    .get(&p)
                    .map(|id| (id.start_seconds, id.start_microseconds))
                    .unwrap_or((0, 0));
                let seen_mutex = SEEN_LAUNCHD_CANDIDATES
                    .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
                if let Ok(mut seen) = seen_mutex.lock() {
                    if !seen.insert((p, birth.0, birth.1, label.to_owned())) {
                        continue;
                    }
                    if seen.len() > 2048 {
                        seen.clear();
                    }
                }
            }
            log.append(
                "launchd-label-candidate",
                EventFields {
                    pid,
                    count: row["fd"].as_u64().and_then(|v| u32::try_from(v).ok()),
                    code: row["category"].as_str().map(str::to_owned),
                    service_label: row["label"].as_str().map(str::to_owned),
                    ..Default::default()
                },
                now,
            )?;
        }
    }
    if previous["state"] != current["state"] {
        let prev_state = previous["state"].as_str();
        let curr_state = current["state"].as_str();
        if matches!(curr_state, Some("unavailable" | "partial")) {
            log.append(
                "activity-unavailable",
                EventFields {
                    status: curr_state.map(str::to_owned),
                    ..Default::default()
                },
                now,
            )?;
        } else if matches!(prev_state, Some("unavailable" | "partial"))
            && matches!(curr_state, Some("ok" | "no_targets"))
        {
            log.append(
                "activity-recovered",
                EventFields {
                    status: curr_state.map(str::to_owned),
                    ..Default::default()
                },
                now,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_network_round_gets_one_bounded_early_retry() {
        let seconds = Duration::from_secs;
        assert_eq!(
            network_refresh_due(seconds(1), false, false, None),
            (false, false)
        );
        assert_eq!(
            network_refresh_due(seconds(2), false, false, None),
            (true, true)
        );
        assert_eq!(
            network_refresh_due(seconds(2), false, false, Some(seconds(2))),
            (false, false)
        );
        assert_eq!(
            network_refresh_due(seconds(10), false, false, Some(seconds(10))),
            (true, false)
        );
        assert_eq!(
            network_refresh_due(seconds(2), false, true, None),
            (false, false)
        );
        assert_eq!(
            network_refresh_due(seconds(1), true, true, None),
            (true, false)
        );
    }
    use crate::{
        commands::{ObserverAction, Output},
        monitor_snapshot::{connection_observation, read},
        storage::Paths,
    };
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicBool, Ordering},
    };

    fn identity() -> Identity {
        Identity {
            pid: 77,
            parent: 1,
            uid: 501,
            executable: "/usr/local/bin/watch-engine".into(),
            start_seconds: 1000,
            start_microseconds: 1,
            start_stamp: "stamp".into(),
        }
    }
    fn temp() -> (PathBuf, StateStore) {
        let path =
            std::env::temp_dir().join(format!("snapshot-publication-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        let store = StateStore::new(Paths::new(&path).unwrap());
        (path, store)
    }
    #[test]
    fn throttled_traffic_keeps_samples_separate_without_suppressing_activity_warnings() {
        let (path, store) = temp();
        let activity = json!({"state":"ok","bytes":{"rows":[{"pid":77,"bytesIn":4,"bytesOut":5}]},"files":{"rows":[]},"services":{"candidates":[]}});
        record_activity(&store, &activity, &activity, 10.0, true).unwrap();
        record_activity(&store, &activity, &activity, 11.0, false).unwrap();
        let mut partial = activity.clone();
        partial["state"] = json!("partial");
        record_activity(&store, &activity, &partial, 12.0, false).unwrap();
        let history = crate::events::EventStore::new(store.clone())
            .history()
            .unwrap()
            .events;
        assert_eq!(
            history
                .iter()
                .filter(|e| e.category == "traffic-counter")
                .count(),
            1
        );
        assert!(history.iter().any(|e| e.category == "activity-unavailable"));
        assert_eq!(activity["bytes"]["rows"][0]["bytesIn"], 4);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn connection_rounds_keep_zero_target_distinct_from_empty_and_recover() {
        let at = native::now();
        let base = |state: &str, targets: u64, parsed: u64, accepted: u64| json!({"round_id":"r","observed_at":at,"collector_state":state,"target_count":targets,"parsed_count":parsed,"accepted_count":accepted,"correlated_count":0,"unconfirmed_count":0,"dropped":{},"detail":""});
        assert_eq!(
            connection_observation(&base("no_targets", 0, 0, 0), at)["collectorState"],
            "no_targets"
        );
        assert_eq!(
            connection_observation(&base("empty", 0, 0, 0), at)["collectorState"],
            "unknown"
        );
        assert_eq!(
            connection_observation(&base("failed", 1, 0, 0), at)["collectorState"],
            "failed"
        );
        assert_eq!(
            connection_observation(&base("empty", 1, 0, 0), at)["collectorState"],
            "empty"
        );
        assert_eq!(
            connection_observation(&base("ok", 1, 1, 1), at)["collectorState"],
            "ok"
        );
    }

    struct Fake {
        wrong: AtomicBool,
    }
    impl ReadRunner for Fake {
        fn run(&self, command: ReadCommand, _: &[u8], _: Duration, _: usize) -> Result<Output> {
            let now = native::now();
            let id = identity();
            let value = match command {
                ReadCommand::Observer(ObserverAction::Environment) => {
                    json!({"schema":1,"status":"ok","uid":501,"started_at":now,"finished_at":now})
                }
                ReadCommand::Observer(ObserverAction::Identities) => {
                    let mut current = id.clone();
                    if self.wrong.load(Ordering::Relaxed) {
                        current.start_microseconds = 2;
                    }
                    json!({"schema":1,"status":"ok","uid":501,"started_at":now,"finished_at":now,"round_id":"snapshot-producer","identities":[{"pid":77,"state":"ok","identity":current}]})
                }
                ReadCommand::LaunchctlGuiAgent { .. } => {
                    return Ok(Output {
                        status: 0,
                        stdout: b"state = running\npid = 77\n".to_vec(),
                        stderr: vec![],
                    });
                }
                _ => return Err(CoreError::new("unexpected", "unexpected fake command")),
            };
            Ok(Output {
                status: 0,
                stdout: serde_json::to_vec(&value).unwrap(),
                stderr: vec![],
            })
        }
    }
    #[test]
    fn monitor_view_omits_only_incremental_channel_history() {
        let (path, store) = temp();
        let fake = Fake { wrong: AtomicBool::new(false) };
        let published = json!({"capturedAt":native::now(), "channelEvents":[{"event_seq":3}],
            "events":[{"category":"diagnostic"}], "channelSupervision":{"snapshot_seq":3},
            "health":{"state":"running"}});
        monitor_snapshot::publish(&store, &published, &identity()).unwrap();
        let current = read(&store, &fake, false).unwrap();
        let mut full = read(&store, &fake, true).unwrap();
        assert_eq!(full.as_object_mut().unwrap().remove("channelEvents"), Some(published["channelEvents"].clone()));
        full["health"]["heartbeatAge"] = current["health"]["heartbeatAge"].clone();
        assert_eq!(current, full);
        assert_eq!(current["channelSupervision"], published["channelSupervision"]);
        assert_eq!(current["events"], published["events"]);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn full_snapshot_keeps_its_pinned_history_across_supervisor_restart() {
        use crate::channel_supervisor::{ChannelSupervisor, SupervisionEvent};
        use std::os::unix::fs::MetadataExt;
        let (path, store) = temp();
        let mut cfg = agent_watch_core::config::Config::default_for_new_install();
        cfg.guard_enabled = true;
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();
        let fake = Fake { wrong: AtomicBool::new(false) };
        let mut first = ChannelSupervisor::new(store.clone(), None, None).unwrap();
        let at = native::now();
        first.handle_event(SupervisionEvent::ProcessInventoryUnavailable { family:"claude".into(), observed_at:at }).unwrap();
        let frame = crate::channel_history::runtime_frame(&store);
        let window = crate::channel_history::events(&store, &frame, false).unwrap();
        assert!(window.as_array().unwrap().len() > 0);
        let dir = store.paths.watch().join("state/runtime-channel-events");
        let pinned = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        let ino = fs::metadata(&pinned).unwrap().ino();
        let live = store.paths.watch().join("state/channel-events").join(pinned.file_name().unwrap());
        assert_eq!(fs::metadata(&live).unwrap().ino(), ino);
        monitor_snapshot::publish(&store, &json!({"capturedAt":at,"channelSupervision":frame,"health":{"state":"running"}}), &identity()).unwrap();
        let mut second = ChannelSupervisor::new(store.clone(), None, None).unwrap();
        second.handle_event(SupervisionEvent::ProcessInventoryUnavailable { family:"openai".into(), observed_at:at }).unwrap();
        let next = crate::channel_history::runtime_frame(&store);
        assert_ne!(next["producer_boot_id"],frame["producer_boot_id"]);
        assert_eq!(next["snapshot_seq"],frame["snapshot_seq"]);
        let mut third = ChannelSupervisor::new(store.clone(), None, None).unwrap();
        third.handle_event(SupervisionEvent::ProcessInventoryUnavailable { family:"claude".into(), observed_at:at }).unwrap();
        for pid in 4100..4170 {
            third.set_family_unmanaged_pids("claude", vec![pid], at);
        }
        third.handle_event(SupervisionEvent::ProcessInventoryUnavailable { family:"claude".into(), observed_at:at }).unwrap();
        let latest = crate::channel_history::runtime_frame(&store);
        let rows = crate::channel_history::events(&store, &latest, true).unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), crate::channel_supervisor::MAX_PERSISTED_EVENTS);
        assert_eq!(rows.last().unwrap()["event_seq"], latest["snapshot_seq"]);
        assert!(rows[0]["event_seq"].as_u64().unwrap() > 1);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        let authority_path = store.paths.watch().join(crate::channel_policy_status::FRAME_PATH);
        println!("private fixture: {} history events, {} history bytes, {} current authority bytes",
            rows.len(), serde_json::to_vec(rows).unwrap().len() + 1, fs::metadata(authority_path).unwrap().len());
        assert_eq!(read(&store,&fake,true).unwrap()["channelEvents"],window);
        assert!(!live.exists());
        fs::remove_file(pinned).unwrap();
        let light = read(&store,&fake,false).unwrap();
        assert!(light.get("channelEvents").is_none() && light.get("channelEventsError").is_none());
        let gap = read(&store,&fake,true).unwrap();
        assert_eq!(gap["channelEvents"],json!([]));
        assert_eq!(gap["channelEventsError"],"channel_history_unavailable");
        assert_eq!(gap["health"]["state"],"running");
        assert_eq!(gap["channelSupervision"]["producer_boot_id"],frame["producer_boot_id"]);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn readback_rejects_stale_and_reused_producer_identity() {
        let (path, store) = temp();
        let id = identity();
        let fake = Fake {
            wrong: AtomicBool::new(false),
        };
        monitor_snapshot::publish(&store, &json!({"capturedAt":native::now()-31.0}), &id).unwrap();
        assert_eq!(
            read(&store, &fake, true).unwrap()["health"]["state"],
            "unavailable"
        );
        monitor_snapshot::publish(&store, &json!({"capturedAt":native::now()}), &id).unwrap();
        fake.wrong.store(true, Ordering::Relaxed);
        assert_eq!(
            read(&store, &fake, true).unwrap()["health"]["state"],
            "unavailable"
        );
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn cold_start_publishes_native_inventory_without_claiming_network_or_protection_ready() {
        let (path, store) = temp();
        let id = identity();
        let inventory = std::collections::BTreeMap::from([(id.pid, id.clone())]);
        let owner = crate::daemon::DaemonLease::acquire(store.clone(), id.clone(), &inventory).unwrap();
        let mut wrong_inventory = inventory.clone();
        wrong_inventory.get_mut(&id.pid).unwrap().start_microseconds += 1;
        assert_eq!(owner.publish_initial_inventory(&wrong_inventory, native::now()).unwrap_err().code, "daemon_identity_invalid");
        assert!(!monitor_snapshot::published_path(&store).exists());
        owner.publish_initial_inventory(&inventory, native::now()).unwrap();
        let fake = Fake { wrong: AtomicBool::new(false) };
        let snapshot = read(&store, &fake, true).unwrap();
        assert_eq!(snapshot["health"]["state"], "degraded");
        assert_eq!(snapshot["health"]["pid"], id.pid);
        assert_eq!(snapshot["health"]["started"], id.start_stamp);
        assert_eq!(snapshot["backendVersion"], monitor_snapshot::VERSION);
        assert_eq!(snapshot["initialObservation"]["native_inventory_count"], 1);
        assert_eq!(snapshot["initialObservation"]["application_discovery"], "pending");
        assert_eq!(snapshot["samplingDiagnostics"]["process_complete"], false);
        assert!(snapshot["samplingDiagnostics"]["network_quality"].is_null());
        assert!(snapshot["proxy"].is_null() && snapshot["processes"].as_array().unwrap().is_empty());
        assert_eq!(snapshot["grants_launch_permission"], false);
        assert!(!snapshot["channelSupervision"].is_object());
        let heartbeat = String::from_utf8(store.read_bytes(&store.paths.watch().join("state/heartbeat"), 4096).unwrap().unwrap()).unwrap();
        assert!(heartbeat.contains("|error|UNKNOWN"), "initial inventory is not a healthy network heartbeat");
        fake.wrong.store(true, Ordering::Relaxed);
        assert_eq!(read(&store, &fake, true).unwrap()["health"]["state"], "unavailable", "startup must use the existing producer verifier");
        fake.wrong.store(false, Ordering::Relaxed);
        let mut stale = snapshot;
        stale["capturedAt"] = json!(native::now() - 31.0);
        monitor_snapshot::publish(&store, &stale, &id).unwrap();
        assert_eq!(read(&store, &fake, true).unwrap()["health"]["state"], "unavailable", "startup evidence cannot remain current indefinitely");
        drop(owner);
        fs::remove_dir_all(path).unwrap();
    }
    struct PipelineFake { incomplete: AtomicBool, bundle:std::path::PathBuf }
    impl ReadRunner for PipelineFake {
        fn run(&self, command: ReadCommand, input: &[u8], timeout: Duration, limit: usize) -> Result<Output> {
            let now = native::now();
            let producer = identity();
            let mut target = identity(); target.pid = 88; target.start_stamp = "target".into(); target.executable = self.bundle.join("Contents/MacOS/PrivateMain").to_string_lossy().into_owned();
            let mut body = json!({"schema":1,"status":"ok","uid":501,"started_at":now,"finished_at":now});
            match command {
                ReadCommand::Observer(ObserverAction::Inventory) => {
                    let mut app = serde_json::to_value(&target).unwrap(); app["bundle_path"] = json!(self.bundle); app["bundle_id"] = json!("com.anthropic.claudefordesktop");
                    body["state"] = json!("ok"); body["truncated"] = json!(false); body["processes"] = json!([producer,app]); body["exited"] = json!([]);
                    let bad = self.incomplete.load(Ordering::Relaxed);
                    body["unavailable"] = if bad { json!([{"pid":90,"code":"identity_unavailable"}]) } else { json!([]) };
                    body["requested_count"] = json!(if bad {3} else {2});
                }
                ReadCommand::Observer(ObserverAction::Arguments) | ReadCommand::Observer(ObserverAction::Identities) | ReadCommand::Observer(ObserverAction::Sockets) => {
                    let request: Value = serde_json::from_slice(input).unwrap(); body["round_id"] = request["round_id"].clone();
                    let targets = request["targets"].as_array().unwrap();
                    match command {
                        ReadCommand::Observer(ObserverAction::Arguments) => body["argument_prefixes"] = json!(targets.iter().map(|p| json!({"pid":p["pid"],"state":"ok","identity":p,"arguments":["Claude"],"cwd":"/tmp","truncated":false})).collect::<Vec<_>>()),
                        ReadCommand::Observer(ObserverAction::Identities) => body["identities"] = json!(targets.iter().map(|p| json!({"pid":p["pid"],"state":"ok","identity":p})).collect::<Vec<_>>()),
                        _ => body["socket_samples"] = json!(targets.iter().map(|p| json!({"pid":p["pid"],"state":"ok","identity":p,"sockets":[],"dropped":{}})).collect::<Vec<_>>()),
                    }
                }
                ReadCommand::LsofFiles {..} => return Ok(Output {status:0,stdout:vec![],stderr:vec![]}),
                ReadCommand::NettopBytes {..} => return Ok(Output {status:0,stdout:b"name,bytes_in,bytes_out\n".to_vec(),stderr:vec![]}),
                ReadCommand::LaunchctlList => return Ok(Output {status:0,stdout:vec![],stderr:vec![]}),
                ReadCommand::Plist(path)=> {
                    assert_eq!(path,self.bundle.join("Contents/Info.plist"));
                    return crate::commands::SystemRunner::development()?.run(ReadCommand::Plist(path),input,timeout,limit);
                }
                _ => return Err(CoreError::new("fixture_unavailable", "fixture")),
            }
            Ok(Output {status:0,stdout:serde_json::to_vec(&body).unwrap(),stderr:vec![]})
        }
    }
    #[test]
    fn actual_publisher_preserves_process_activity_and_reused_network_evidence() {
        let (path, store) = temp();
        use std::os::unix::fs::PermissionsExt;
        let bundle=fs::canonicalize(&path).unwrap().join("Applications/Private Client.app");fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        let exe=bundle.join("Contents/MacOS/PrivateMain");fs::write(&exe,b"private fixture; never executed").unwrap();fs::set_permissions(exe,fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(bundle.join("Contents/Info.plist"),r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string><key>CFBundleExecutable</key><string>PrivateMain</string></dict></plist>"#).unwrap();
        let runner = std::sync::Arc::new(PipelineFake { incomplete: AtomicBool::new(true),bundle });
        let mut sampler = Sampler::new(runner.clone(), store.paths.clone()); sampler.use_fixture_tag();
        let mut inputs = crate::target_discovery::DiscoveryInputs::for_home(&store.paths.home);
        inputs.application_roots = vec![fs::canonicalize(&path).unwrap().join("Applications")];
        inputs.prefixes.clear();
        inputs.query_registry = false;
        sampler.set_discovery(crate::target_discovery::DiscoveryHandle::new(inputs));
        let mut publisher = SnapshotPublisher::new(store.clone(), sampler, identity()).unwrap();
        let first = publisher.poll("", "", true).unwrap();
        assert_eq!(first["proxy"]["connectionObservation"]["collectorState"], "partial");
        assert_eq!(first["proxy"]["connectionObservation"]["dropped"], json!({}));
        assert_eq!(first["proxy"]["connectionObservation"]["processReasonCounts"]["identity_unavailable"], 1);
        assert_eq!(first["samplingDiagnostics"]["process_complete"], false);
        runner.incomplete.store(false, Ordering::Relaxed);
        let next = publisher.poll("", "", true).unwrap();
        assert_eq!(next["proxy"]["connectionObservation"]["collectorState"], "empty");
        assert_eq!(next["samplingDiagnostics"]["bytes_state"], "empty");
        assert_eq!(next["health"]["state"], "running");
        let network_deadline = publisher.next_network_review().unwrap();
        std::thread::sleep(Duration::from_millis(10));
        let proxy_file = store.paths.watch().join("state/proxy-snapshot.json");
        let proxy_before = fs::File::open(&proxy_file).unwrap();
        let runtime_file = monitor_snapshot::published_path(&store);
        let runtime_before = fs::File::open(&runtime_file).unwrap();
        let cached = publisher.collect_with_inventory("", "", false, false, |_| {}).unwrap();
        assert_eq!(publisher.next_network_review(), Some(network_deadline), "an inventory-only round cannot extend network evidence");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(proxy_file).unwrap().ino(), proxy_before.metadata().unwrap().ino());
        assert_eq!(fs::metadata(runtime_file).unwrap().ino(), runtime_before.metadata().unwrap().ino());
        assert_eq!(cached["samplingDiagnostics"]["network_reused"], true);
        assert_eq!(cached["samplingDiagnostics"]["network_round_id"], next["samplingDiagnostics"]["network_round_id"]);
        assert_eq!(cached["samplingDiagnostics"]["network_sampled_at"], next["samplingDiagnostics"]["network_sampled_at"]);
        assert!(cached["samplingDiagnostics"]["process_sampled_at"].as_f64().unwrap() > next["samplingDiagnostics"]["process_sampled_at"].as_f64().unwrap());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn publisher_keeps_real_rounds_fresh_while_discovery_is_busy_without_renewing_cached_proxy() {
        use std::{os::unix::fs::PermissionsExt, sync::{Arc, mpsc}, thread};
        let (path, store) = temp();
        let bundle = fs::canonicalize(&path).unwrap().join("Applications/Private Client.app");
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        let exe = bundle.join("Contents/MacOS/PrivateMain");
        fs::write(&exe, b"metadata fixture, never executed").unwrap();
        fs::set_permissions(exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(bundle.join("Contents/Info.plist"), r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string><key>CFBundleExecutable</key><string>PrivateMain</string></dict></plist>"#).unwrap();
        let runner = Arc::new(PipelineFake { incomplete: AtomicBool::new(false), bundle });
        let mut sampler = Sampler::new(runner.clone(), store.paths.clone());
        sampler.use_fixture_tag();
        let discovery = sampler.discovery();
        discovery.enable_background_observation();
        // Deterministic stalled scan/approval hash: hold precisely the slow
        // cache lock, and release even if the publisher violates the deadline.
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let slow = thread::spawn(move || {
            let _cache = discovery.0.lock().unwrap();
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        ready_rx.recv().unwrap();
        let (result_tx, result_rx) = mpsc::channel();
        let publisher_store = store.clone();
        let publishing = thread::spawn(move || {
            let mut publisher = SnapshotPublisher::new(publisher_store, sampler, identity()).unwrap();
            let first = publisher.poll("", "", true).unwrap();
            thread::sleep(Duration::from_millis(10));
            let reused = publisher.poll("", "", false).unwrap();
            thread::sleep(Duration::from_millis(10));
            let next = publisher.poll("", "", true).unwrap();
            result_tx.send((first, reused, next)).unwrap();
        });
        let result = result_rx.recv_timeout(Duration::from_secs(2));
        release_tx.send(()).unwrap();
        slow.join().unwrap();
        publishing.join().unwrap();
        let (first, reused, next) = result.expect("discovery must not stall actual publisher rounds");
        assert!(reused["capturedAt"].as_f64().unwrap() > first["capturedAt"].as_f64().unwrap());
        assert_eq!(reused["proxy"]["observedAt"], first["proxy"]["observedAt"]);
        assert_eq!(reused["samplingDiagnostics"]["network_reused"], true);
        assert!(next["proxy"]["observedAt"].as_f64().unwrap() > first["proxy"]["observedAt"].as_f64().unwrap());
        assert_ne!(next["samplingDiagnostics"]["network_round_id"], first["samplingDiagnostics"]["network_round_id"]);
        assert_eq!(next["targetDiscovery"]["complete"], false);
        assert!(next["targetDiscovery"]["issues"].as_array().is_some_and(|v| !v.is_empty()));
        assert_ne!(next["grants_launch_permission"], true);
        assert!(next["samplingDiagnostics"]["process_sampled_at"].as_f64().unwrap() <= next["capturedAt"].as_f64().unwrap());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn publisher_failure_keeps_only_bounded_error_code_in_sampling_diagnostics() {
        let (path, store) = temp(); let producer = identity();
        let owner = crate::daemon::DaemonLease::acquire(store.clone(), producer.clone(), &std::collections::BTreeMap::from([(producer.pid,producer)])).unwrap();
        let snapshot = owner.publish(Err(CoreError::new("state_io_failed", "private-token 203.0.113.9")), native::now()).unwrap();
        assert_eq!(snapshot["samplingDiagnostics"]["publisher_error_code"], "state_io_failed");
        assert!(snapshot["samplingDiagnostics"]["process_complete"].is_null());
        assert!(!snapshot["samplingDiagnostics"].to_string().contains("private-token"));
        drop(owner); fs::remove_dir_all(path).unwrap();
    }

}

//! Current-user process ownership, native socket sampling and TAG correlation in one round.
use crate::fakeip_probe::Source as _;
use crate::{
    commands::{ReadCommand, ReadRunner},
    fakeip_probe::{self, SampledFlow},
    local_http::Client,
    native::{self, Arguments, Observer},
    storage::{Paths, StateStore},
};
use agent_watch_core::{
    error::{CoreError, Result},
    process_roots::{self, Classification, RootEvidence, TrustedCliPaths},
    processes::{self, Identity, MatchEvidence, McpSpec, Target},
    tag_config,
    tag_flow::{self, CommandEvidence, CorrelationInput},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;

fn canonical(path: &Path) -> Option<PathBuf> {
    fs::canonicalize(path).ok()
}
fn command_path(command: &str, cwd: Option<&str>) -> Option<String> {
    let path = Path::new(command);
    let path = if path.is_absolute() || command.contains('/') {
        process_roots::lexical_path(command, cwd)?
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|p| p.join(command))
            .find(|p| p.is_file())?
    };
    canonical(&path).map(|p| p.to_string_lossy().into_owned())
}
#[cfg(test)]
fn cli_paths(paths: &Paths) -> TrustedCliPaths {
    cli_alias_snapshot(paths, cli_alias_signature).map(|snapshot| snapshot.trusted).unwrap_or_default()
}

type CliAliasSignature = Vec<(PathBuf, u8, Vec<i128>, Option<PathBuf>)>;

struct CliAliasSnapshot {
    signature: CliAliasSignature,
    trusted: TrustedCliPaths,
}

fn trusted_cli_paths(signature: &CliAliasSignature) -> TrustedCliPaths {
    let mut known = TrustedCliPaths::default();
    for (_, kind_tag, _, resolved) in signature {
        if let Some(path) = resolved {
            let path = path.to_string_lossy().into_owned();
            match *kind_tag {
                1 => {
                    known.claude.insert(path);
                }
                2 => {
                    known.antigravity.insert(path);
                }
                _ => {
                    known.codex.insert(path);
                }
            }
        }
    }
    known
}

fn cli_alias_snapshot(paths: &Paths, mut read: impl FnMut(&Paths) -> CliAliasSignature) -> Option<CliAliasSnapshot> {
    // Equal consecutive observations bind link/target metadata and canonical
    // resolution to the SAME trusted set. Bound retries under active upgrades;
    // an unstable result is pending and must not retain cached alias success.
    let mut signature = read(paths);
    for _ in 0..3 {
        let next = read(paths);
        if signature == next {
            let trusted = trusted_cli_paths(&next);
            return Some(CliAliasSnapshot { signature: next, trusted });
        }
        signature = next;
    }
    None
}

// Watch only the supported aliases, including both link and target identity.
// No directory-tree scan or process arguments are needed to invalidate this cache.
fn cli_alias_signature(paths: &Paths) -> CliAliasSignature {
    let all_aliases = process_roots::cli_aliases(&paths.home)
        .into_iter()
        .map(|(p, claude)| (p, if claude { 1u8 } else { 0u8 }))
        .chain(
            process_roots::antigravity_cli_aliases(&paths.home)
                .into_iter()
                .map(|p| (p, 2u8)),
        );
    all_aliases.map(|(path, kind_tag)| {
        let mut facts = Vec::new();
        for metadata in [fs::symlink_metadata(&path), fs::metadata(&path)] {
            if let Ok(m) = metadata {
                facts.extend([m.dev() as i128, m.ino() as i128, m.len() as i128,
                    m.mtime() as i128, m.mtime_nsec() as i128, m.ctime() as i128,
                    m.ctime_nsec() as i128, m.mode() as i128]);
            } else { facts.push(-1); }
        }
        let resolved = canonical(&path);
        (path, kind_tag, facts, resolved)
    }).collect()
}
type McpFileStamp = (u64, u64, i64, i64, i64, i64, u64);

fn mcp_file_stamp(store: &StateStore, path: &Path) -> Option<McpFileStamp> {
    if store.guarded(path).is_err() {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    Some((
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.len(),
    ))
}

static MCP_SPECS_CACHE: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::BTreeMap<
            PathBuf,
            (std::ffi::OsString, [Option<McpFileStamp>; 3], Vec<McpSpec>),
        >,
    >,
> = std::sync::OnceLock::new();

fn load_mcp_specs(paths: &Paths) -> Vec<McpSpec> {
    let store = StateStore::new(paths.clone());
    let sources = [
        (paths.home.join(".codex/config.toml"), true),
        (
            paths
                .home
                .join("Library/Application Support/Claude/claude_desktop_config.json"),
            false,
        ),
        (paths.home.join(".claude.json"), false),
    ];
    let stamps = [
        mcp_file_stamp(&store, &sources[0].0),
        mcp_file_stamp(&store, &sources[1].0),
        mcp_file_stamp(&store, &sources[2].0),
    ];
    let env_path = std::env::var_os("PATH").unwrap_or_default();
    let cache = MCP_SPECS_CACHE
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));
    if let Some((prev_env, prev_stamps, prev_specs)) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&paths.home)
    {
        if *prev_env == env_path && *prev_stamps == stamps {
            return prev_specs.clone();
        }
    }
    let mut result = Vec::new();
    for (idx, (path, toml)) in sources.iter().enumerate() {
        if stamps[idx].is_none() {
            continue;
        }
        let Ok(Some(bytes)) = store.read_bytes(path, 2 * 1024 * 1024) else {
            continue;
        };
        let data = if *toml {
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| toml::from_str::<toml::Value>(s).ok())
                .and_then(|v| serde_json::to_value(v).ok())
        } else {
            crate::storage::strict_json(&bytes).ok()
        };
        let Some(data) = data else { continue };
        let key = if *toml { "mcp_servers" } else { "mcpServers" };
        for (name, entry) in data[key].as_object().into_iter().flatten() {
            let Some(command) = entry["command"].as_str() else {
                continue;
            };
            let args = entry.get("args").cloned().unwrap_or(json!([]));
            let Ok(args) = serde_json::from_value::<Vec<String>>(args) else {
                continue;
            };
            if let Some(spec) = McpSpec::from_config(command, &args, name, |s| {
                command_path(s, Some(paths.home.to_string_lossy().as_ref()))
            }) {
                result.push(spec)
            }
        }
    }
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 16 && !guard.contains_key(&paths.home) {
        guard.clear();
    }
    guard.insert(paths.home.clone(), (env_path, stamps, result.clone()));
    result
}
#[derive(Clone)]
pub struct ProcessTableObservation {
    pub observed_at: f64,
    pub processes: Result<BTreeMap<u32, Value>>,
    pub root_starts: BTreeMap<u32, (u64, u32)>,
}

#[derive(Clone)]
pub struct ProcessRound {
    pub id: String,
    pub uid: u32,
    pub targets: Vec<Target>,
    pub identities: BTreeMap<u32, Identity>,
    pub roles: Value,
    pub match_evidence: BTreeMap<u32, MatchEvidence>,
    pub unavailable: Vec<Value>,
    pub diagnostic_reasons: BTreeMap<String, u32>,
    pub confirmed_exited_count: u32,
    pub complete: bool,
    pub observed_at: f64,
    pub discovery: Option<Value>,
    /// Optional system-wide supplement, including root-owned proxy processes.
    /// A handoff keeps this collection time; consumers must recheck known PIDs.
    pub system_processes: Option<ProcessTableObservation>,
}
impl ProcessRound {
    pub fn public_value(&self) -> Value {
        json!({"schema":1,"round_id":self.id,"uid":self.uid,"state":if self.complete{"ok"}else{"partial"},"observed_at":self.observed_at,
        "targets":self.targets,"roles":self.roles,"unavailable":self.unavailable,"discovery":self.discovery})
    }
}
pub struct SocketRound {
    pub flows: Vec<SampledFlow>,
    pub receipt: Value,
}
pub struct Sampler<R: ReadRunner> {
    pub runner: R,
    pub paths: Paths,
    tracked: Vec<Target>,
    aliases: Option<CliAliasSnapshot>,
    discovery: crate::target_discovery::DiscoveryHandle,
    #[cfg(test)]
    fixture_tag: bool,
}
/// The expected session node pin comes exclusively from `config.json`'s
/// `vpn_expectation.expected_node` (when `configured == true` and non-empty).
/// The retired day-one `watch/state/baseline.conf` file is never consulted, so
/// choosing "不锁定具体节点" (`expected_node: None`) never triggers false drift.
pub fn pinned_node(paths: &Paths, group: &str) -> String {
    let Ok(cfg) = crate::config_store::ConfigStore {
        storage: StateStore::new(paths.clone()),
    }
    .load() else {
        return String::new();
    };
    let Some(exp) = cfg.vpn_expectation.as_ref().filter(|e| e.configured) else {
        return String::new();
    };
    let Some(node) = exp
        .expected_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return String::new();
    };
    let exp_group = if !exp.proxy_group.is_empty() {
        exp.proxy_group.as_str()
    } else {
        cfg.proxy_group.as_str()
    };
    let group_ok =
        exp_group.is_empty() || group == exp_group || (group.is_empty() && exp_group == "GLOBAL");
    if group_ok {
        node.to_string()
    } else {
        String::new()
    }
}

/// Drift is only confirmable when the pinned expectation and the observed
/// selection both name a real node. A `null` selection has several causes
/// (missing group, DIRECT, REJECT, COMPATIBLE) and none of them is evidence
/// that the node changed — an unresolved observation must never become a
/// confirmed drift (and must never trigger the proxy-fail protection path).
pub fn selection_drift(pin: &str, observed: &str) -> bool {
    !pin.is_empty() && !observed.is_empty() && observed != pin
}

impl<R: ReadRunner> Sampler<R> {
    pub fn new(runner: R, paths: Paths) -> Self {
        Self::new_with_alias_reader(runner, paths, cli_alias_signature)
    }
    fn new_with_alias_reader(runner: R, paths: Paths, read: impl FnMut(&Paths) -> CliAliasSignature) -> Self {
        let aliases = cli_alias_snapshot(&paths, read);
        let discovery = crate::target_discovery::DiscoveryHandle::for_home(&paths.home);
        Self {
            runner,
            paths,
            tracked: Vec::new(),
            aliases,
            discovery,
            #[cfg(test)]
            fixture_tag: false,
        }
    }
    #[cfg(test)]
    pub(crate) fn use_fixture_tag(&mut self) { self.fixture_tag = true; }
    pub fn set_discovery(&mut self,discovery:crate::target_discovery::DiscoveryHandle) { self.discovery=discovery; }
    pub fn discovery(&self)->crate::target_discovery::DiscoveryHandle { self.discovery.clone() }
    pub fn processes(&mut self) -> Result<ProcessRound> {
        self.processes_with_alias_reader(cli_alias_signature)
    }
    pub fn processes_with_system_metadata(&mut self) -> Result<ProcessRound> {
        let mut round = self.processes()?;
        let observed_at = native::now();
        let processes = self.process_table();
        let root_starts = processes.as_ref().ok().into_iter().flat_map(|table| table.iter())
            .filter(|(_, row)| row["uid"] == 0 && crate::macos::proxy_mode(row["executable"].as_str().unwrap_or("")).is_some())
            .filter_map(|(pid, _)| self.runner.process_start_time_any_user(*pid).map(|start| (*pid, start))).collect();
        round.system_processes = Some(ProcessTableObservation { observed_at, processes, root_starts });
        Ok(round)
    }
    fn processes_with_alias_reader(&mut self, read: impl FnMut(&Paths) -> CliAliasSignature) -> Result<ProcessRound> {
        let snapshot = cli_alias_snapshot(&self.paths, read);
        if snapshot.as_ref().map(|s| &s.signature) != self.aliases.as_ref().map(|s| &s.signature) {
            self.aliases = snapshot;
        }
        let observer = Observer {
            runner: &self.runner,
        };
        let inventory = observer.inventory()?;
        self.discovery.observed_process_bundles(inventory.processes.values().filter_map(|p|p.bundle_path.as_ref().map(PathBuf::from)
            .or_else(||p.identity.executable.split_once(".app/Contents/").map(|(prefix,_)|PathBuf::from(format!("{prefix}.app")))).map(|path|(path,p.bundle_id.clone()))));
        let mut discovery_snapshot=self.discovery.observation_snapshot(&self.runner,native::now());
        let merge_aliases=|snapshot:&crate::target_discovery::DiscoverySnapshot| {
            let accepted=snapshot.cli_paths();let mut trusted=snapshot.process_paths(true);
            if let Some(aliases)=&self.aliases {
                // The P2 stability guard cannot add a path absent from the
                // shared accepted revision used by staging and selection.
                trusted.claude.extend(aliases.trusted.claude.intersection(&accepted.claude).cloned());
                trusted.codex.extend(aliases.trusted.codex.intersection(&accepted.codex).cloned());
                trusted.antigravity.extend(aliases.trusted.antigravity.intersection(&accepted.antigravity).cloned());
            }
            trusted
        };
        let mut trusted=merge_aliases(&discovery_snapshot);
        let id = Uuid::new_v4().to_string();
        let identities: BTreeMap<_, _> = inventory
            .processes
            .iter()
            .map(|(pid, p)| (*pid, p.identity.clone()))
            .collect();
        let leases = crate::lease_store::LeaseStore {
            storage: StateStore::new(self.paths.clone()),
        };
        let mut seeds = crate::lease_store::LeaseStore::launcher_targets(&leases.load(
            &identities,
            inventory.uid,
            false,
        )?);
        if self.tracked.is_empty() {
            self.tracked = leases.tracked()?;
        }
        let mut match_evidence = BTreeMap::new();
        let mut need_args = BTreeSet::new();
        let mut unavailable = inventory.unavailable.clone();
        if self.aliases.is_none() {
            unavailable.push(json!({"code":"cli_alias_snapshot_unstable"}));
        }
        let evidence = |pid: u32, args: Option<&Arguments>, trusted:&TrustedCliPaths| {
            let record = &inventory.processes[&pid];
            process_roots::classify_with_evidence(
                RootEvidence {
                    identity: &record.identity,
                    bundle_path: record.bundle_path.as_deref(),
                    bundle_id: record.bundle_id.as_deref(),
                    arguments: args.map(|a| a.tokens.as_slice()),
                    cwd: args.map(|a| a.cwd.as_str()),
                },
                &self.paths.home,
                trusted,
                canonical,
            )
        };
        for (pid, record) in &inventory.processes {
            let classified = evidence(*pid, None, &trusted);
            match classified.classification {
                Classification::Root(kind) => {
                    match_evidence.insert(*pid, MatchEvidence::direct(&record.identity, classified.reason.unwrap()));
                    seeds.push(Target { identity: record.identity.clone(), kind });
                },
                Classification::NeedArguments => {
                    need_args.insert(*pid);
                }
                Classification::NotTarget => {
                    if [
                        "/Claude.app/Contents/",
                        "/Codex.app/Contents/",
                        "/ChatGPT.app/Contents/",
                    ]
                    .iter()
                    .any(|s| record.identity.executable.contains(s))
                        && record.bundle_id.as_deref().is_none_or(str::is_empty)
                    {
                        unavailable.push(json!({"pid":pid,"code":"bundle_identity_unavailable"}));
                    }
                }
            }
        }
        let protected = BTreeSet::from([std::process::id()]);
        let preliminary = processes::targets(
            &identities,
            &seeds,
            &self.tracked,
            inventory.uid,
            &protected,
        );
        let requested: BTreeSet<_> = need_args
            .iter()
            .copied()
            .chain(preliminary.iter().map(|p| p.identity.pid))
            .collect();
        let requested: Vec<_> = requested
            .into_iter()
            .filter_map(|pid| identities.get(&pid).cloned())
            .take(2048)
            .collect();
        let arguments_result = observer.arguments_result(&requested, &id)?;
        let arguments = arguments_result.arguments;
        let entries=arguments.values().filter(|args|Path::new(&args.identity.executable).file_name().is_some_and(|n|n=="node" || n=="nodejs" || n=="bun"))
            .filter_map(|args|process_roots::node_script_entry(&args.tokens,Some(&args.cwd)))
            .filter_map(|path| {
                let text=path.to_string_lossy();
                if text.ends_with("/node_modules/@anthropic-ai/claude-code/cli.js") { Some((processes::LaunchTarget::ClaudeCli,path)) }
                else if text.ends_with("/node_modules/@openai/codex/bin/codex.js") { Some((processes::LaunchTarget::CodexCli,path)) }
                else { None }
            }).collect::<Vec<_>>();
        if !entries.is_empty() {
            self.discovery.observe_interpreters(arguments.values().filter(|args|Path::new(&args.identity.executable).file_name().is_some_and(|n|n=="node" || n=="nodejs" || n=="bun"))
                .filter_map(|args|process_roots::node_script_entry(&args.tokens,Some(&args.cwd)).map(|script|(script,PathBuf::from(&args.identity.executable)))));
            self.discovery.observe_cli_entries(entries);
            discovery_snapshot=self.discovery.observation_snapshot(&self.runner,native::now());
            trusted=merge_aliases(&discovery_snapshot);
        }
        for pid in need_args {
            let Some(args) = arguments.get(&pid) else {
                if !arguments_result.confirmed_exited.contains(&pid) {
                    unavailable.push(json!({"pid":pid,"code":"root_arguments_unavailable"}));
                }
                continue;
            };
            let classified = evidence(pid, Some(args), &trusted);
            if let Classification::Root(kind) = classified.classification {
                match_evidence.insert(pid, MatchEvidence::direct(&identities[&pid], classified.reason.unwrap()));
                seeds.push(Target {
                    identity: identities[&pid].clone(),
                    kind,
                });
            }
        }
        let (targets, match_evidence) = processes::targets_with_evidence(
            &identities,
            &seeds,
            &self.tracked,
            inventory.uid,
            &protected,
            &match_evidence,
        );
        let specs = load_mcp_specs(&self.paths);
        let mut roles = serde_json::Map::new();
        let target_ids: BTreeSet<_> = targets.iter().map(|p| p.identity.pid).collect();
        for (pid, args) in &arguments {
            if !target_ids.contains(pid) {
                continue;
            }
            // Presentation hint only: keep the existing process/lease kind and
            // connection sampling unchanged. Never infer a client from the daemon.
            if process_roots::managed_codex_app_server(&args.identity.executable, &self.paths.home)
                && matches!(evidence(*pid, Some(args), &trusted).classification, Classification::Root(processes::Kind::CodexCli))
            {
                roles.insert(pid.to_string(), json!({"runtimeRole":"codex_managed", "serviceName":"Codex 托管后台", "roleEvidence":"managed_app_server", "started":args.identity.start_stamp}));
                continue;
            }
            if let Some(role) =
                processes::classify_role(&args.tokens, &args.identity.executable, &specs, |s| {
                    command_path(s, Some(&args.cwd))
                })
            {
                let mut value = serde_json::to_value(role)
                    .map_err(|_| CoreError::new("role_encoding_failed", "组件角色无法编码"))?;
                value["started"] = json!(args.identity.start_stamp);
                roles.insert(pid.to_string(), value);
            }
        }
        // A retained target whose managed-path arguments could not be read is
        // not evidence of an independent CLI, even during an incomplete round.
        for target in &targets {
            let pid = target.identity.pid;
            if !arguments.contains_key(&pid)
                && process_roots::managed_codex_app_server(&target.identity.executable, &self.paths.home)
            {
                roles.insert(pid.to_string(), json!({"runtimeRole":"codex_managed_unconfirmed", "serviceName":"Codex 后台（身份待确认）", "roleEvidence":"managed_path_only", "started":target.identity.start_stamp}));
            }
        }
        for target in &targets {
            let mut current = target.identity.pid;
            let mut seen = BTreeSet::new();
            for _ in 0..32 {
                if !seen.insert(current) {
                    break;
                }
                let Some(parent) = identities.get(&current) else {
                    break;
                };
                if let Some(role) = roles
                    .get(&current.to_string())
                    .filter(|v| v["runtimeRole"] == "mcp")
                {
                    if current != target.identity.pid {
                        let mut role = role.clone();
                        role["roleEvidence"] = json!("configured_mcp_descendant");
                        roles.insert(target.identity.pid.to_string(), role);
                    }
                    break;
                }
                current = parent.parent;
            }
        }
        let mut diagnostic_reasons = inventory.diagnostic_reasons.clone();
        for row in unavailable.iter().skip(inventory.unavailable.len()) {
            let key = match row["code"].as_str() { Some("bundle_identity_unavailable") => "bundle_identity_unavailable", Some("root_arguments_unavailable") => "root_arguments_unavailable", Some("cli_alias_snapshot_unstable") => "cli_alias_snapshot_unstable", _ => "other" };
            let count = diagnostic_reasons.entry(key.into()).or_default(); *count = count.saturating_add(1);
        }
        let complete = inventory.complete && unavailable.is_empty();
        if complete {
            self.tracked = targets.clone();
        }
        Ok(ProcessRound {
            id,
            uid: inventory.uid,
            targets,
            identities,
            roles: Value::Object(roles),
            match_evidence,
            unavailable,
            diagnostic_reasons,
            confirmed_exited_count: inventory.confirmed_exited_count.saturating_add(
                u32::try_from(arguments_result.confirmed_exited.len()).unwrap_or(u32::MAX),
            ),
            complete,
            observed_at: inventory.finished_at,
            discovery: Some(json!({"revision":discovery_snapshot.revision,"complete":discovery_snapshot.complete,"issues":discovery_snapshot.issues})),
            system_processes: None,
        })
    }
    pub fn sockets(&self, round: &ProcessRound) -> Result<SocketRound> {
        if round.targets.is_empty() {
            return Ok(SocketRound {
                flows: Vec::new(),
                receipt: json!({"schema":1,"round_id":round.id,"observed_at":native::now(),"collector_state":if round.complete{"no_targets"}else{"unknown"},"target_count":0,"confirmed_exited_count":0,"process_reason_counts":round.diagnostic_reasons,"process_confirmed_exited_count":round.confirmed_exited_count,"parsed_count":0,"accepted_count":0,"correlated_count":0,"unconfirmed_count":0,"dropped":{},"detail":"没有已确认的受监控目标；未读取套接字"}),
            });
        }
        let ids: Vec<_> = round.targets.iter().map(|p| p.identity.clone()).collect();
        let result = Observer {
            runner: &self.runner,
        }
        .sockets(&ids, &round.id)?;
        let complete = round.complete && result.complete;
        let flows: Vec<_> = result
            .flows
            .into_iter()
            .map(|flow| {
                let identity = &round.identities[&flow.pid];
                SampledFlow {
                    flow,
                    stamp: identity.start_stamp.clone(),
                    process_start: Some(
                        identity.start_seconds as f64
                            + f64::from(identity.start_microseconds) / 1_000_000.0,
                    ),
                    valid: true,
                }
            })
            .collect();
        let state = if !complete {
            "partial"
        } else if flows.is_empty() {
            "empty"
        } else {
            "ok"
        };
        let receipt = json!({"schema":1,"round_id":round.id,"observed_at":result.observed_at,"collector_state":state,"target_count":ids.len(),"parsed_count":result.parsed_count,"accepted_count":result.accepted_count,
            "correlated_count":0,"unconfirmed_count":0,"confirmed_exited_count":result.confirmed_exited_count,"process_reason_counts":round.diagnostic_reasons,"process_confirmed_exited_count":round.confirmed_exited_count,"dropped":result.dropped,"detail":if complete{"已按进程启动身份读取本轮可见套接字；空样本不证明没有网络活动"}else{"本轮部分原生采样未完成；未判定为网络变化"}});
        Ok(SocketRound { flows, receipt })
    }
    pub fn tag_report(
        &self,
        processes: &ProcessRound,
        sockets: &SocketRound,
        group: &str,
        pin: &str,
    ) -> Value {
        #[cfg(test)]
        if self.fixture_tag {
            return json!({"schema":1,"observed_epoch":sockets.receipt["observed_at"],"entry":{},"api":{},"flows":[],"connection_observation":sockets.receipt});
        }
        let captured = native::now();
        let mut report = json!({"schema":1,"observed_epoch":captured.floor(),"round_id":processes.id,"expected_group":group,"expected_node":pin,"pinned":!pin.is_empty(),"flows":[],"cli":{"state":"unconfirmed","detail":"连接证据来自原生套接字，不读取或修改shell代理变量"}});
        let before = match &processes.system_processes {
            Some(observation) if (0.0..=crate::process_disposition::INTENT_TTL).contains(&(captured - observation.observed_at)) => observation.processes.clone(),
            Some(_) => Err(CoreError::new("process_observation_stale", "本轮系统进程观察已过期")),
            None => self.process_table(),
        };
        let store = StateStore::new(self.paths.clone());
        let saved_config = crate::config_store::ConfigStore {
            storage: store.clone(),
        }
        .load()
        .ok();
        let running_modes: std::collections::BTreeSet<&'static str> = before
            .as_ref()
            .ok()
            .into_iter()
            .flat_map(|table| table.values())
            .filter(|row| {
                row["uid"]
                    .as_u64()
                    .is_some_and(|u| u == 0 || u == u64::from(processes.uid))
            })
            .filter_map(|row| row["executable"].as_str().and_then(crate::macos::proxy_mode))
            .collect();
        let pre_entry_mode = (running_modes.len() == 1)
            .then(|| running_modes.iter().next().copied())
            .flatten()
            .unwrap_or("auto");
        let candidate_paths: Vec<std::path::PathBuf> =
            crate::vpn_observer::vpn_controller_config_paths(&self.paths.home, pre_entry_mode)
                .into_iter()
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
                })
                .collect();
        let mut yaml_ports = Vec::new();
        for path in &candidate_paths {
            if let Ok(Some(bytes)) = store.read_bytes(path, tag_config::CONFIG_LIMIT) {
                if let Ok(text) = String::from_utf8(bytes) {
                    for p in tag_config::parse_yaml_proxy_ports(&text) {
                        if !yaml_ports.contains(&p) {
                            yaml_ports.push(p);
                        }
                    }
                }
            }
        }
        let configured_port = saved_config
            .as_ref()
            .and_then(|cfg| {
                cfg.vpn_expectation
                    .as_ref()
                    .filter(|e| e.configured && !e.proxy_url.trim().is_empty())
                    .map(|e| e.proxy_url.as_str())
                    .or_else(|| (!cfg.proxy_url.trim().is_empty()).then_some(cfg.proxy_url.as_str()))
            })
            .and_then(agent_watch_core::vpn::normalize_loopback_http_endpoint)
            .and_then(|u| url::Url::parse(&u).ok())
            .and_then(|u| u.port())
            .filter(|&p| p > 0);
        let mut preferred_ports = Vec::new();
        for p in yaml_ports.iter().copied().chain(configured_port) {
            if !preferred_ports.contains(&p) {
                preferred_ports.push(p);
            }
        }
        let kernel_snapshot = crate::vpn_observer::read_vpn_kernel_snapshot(&self.runner, Duration::from_secs(3));
        let kernel_at = kernel_snapshot.as_ref().map(|snapshot| snapshot.captured_at);
        let kernel = kernel_snapshot.map(|snapshot| snapshot.evidence)
            .ok_or_else(|| CoreError::new("listener_snapshot_unavailable", "系统监听快照不可读取"));
        let detected_port = kernel
            .as_ref()
            .ok()
            .and_then(|k| {
                tag_flow::detect_tag_listener_port(
                    k,
                    before.as_ref().ok(),
                    processes.uid,
                    &preferred_ports,
                )
            })
            .or_else(|| yaml_ports.first().copied());
        let listener_at = native::now();
        let lsof_cmd = match detected_port {
            Some(port) if port != 7890 && port != 7897 => ReadCommand::LsofTcpListener { port },
            _ => ReadCommand::LsofListener,
        };
        let listener = self.command_evidence(lsof_cmd, Duration::from_secs(3), "lsof");
        let listener = listener.map(|v| match detected_port {
            Some(port) => tag_flow::listener_fallback_for_port(v, kernel.as_ref().ok(), port),
            None => tag_flow::listener_fallback(v, kernel.as_ref().ok()),
        });
        report["listener_observed_at"] = listener.as_ref().ok().and_then(|listener|
            if listener.source == "netstat" { kernel_at } else { Some(listener_at) }).map_or(Value::Null, |at| json!(at));
        let test_port = detected_port.unwrap_or(7897);
        let reachable = self.runner.loopback_tcp_reachable(test_port, Duration::from_millis(500))
            || (test_port != 7897 && self.runner.loopback_tcp_reachable(7897, Duration::from_millis(500)))
            || (test_port != 7890 && self.runner.loopback_tcp_reachable(7890, Duration::from_millis(500)));
        let after = before.as_ref().map_err(Clone::clone).and_then(|table| {
            let pids = table.iter().filter_map(|(pid, row)|
                (tag_flow::is_tag_process(row, processes.uid) || processes.targets.iter().any(|p| p.identity.pid == *pid))
                    .then_some(*pid)).collect::<Vec<_>>();
            self.process_table_pids(&pids)
        });
        let mut entry = match (&before, &after, &listener) {
            (Ok(before), Ok(after), Ok(listener)) => {
                tag_flow::inspect_entry(before, after, listener, reachable, processes.uid)
            }
            _ => {
                let failure = before
                    .as_ref()
                    .err()
                    .or(after.as_ref().err())
                    .or(listener.as_ref().err());
                json!({"state":"unconfirmed","reason":failure.map(|e|e.message.as_str()).unwrap_or("无法验证7890监听者"),"code":failure.map(|e|e.code.as_str()),"owners":[]})
            }
        };
        if entry["state"] != "verified" {
            let summary = |value: &Result<CommandEvidence>| match value {
                Ok(v) => {
                    json!({"status":v.status,"stdout_bytes":v.stdout.len(),"stderr_bytes":v.stderr.len(),"source":v.source})
                }
                Err(e) => json!({"code":e.code,"message":e.message}),
            };
            entry["collection"] = json!({"kernel":summary(&kernel),"listener":summary(&listener)});
        }
        report["entry"] = entry.clone();
        // Bind configuration and controller discovery strictly to the verified listener owner's
        // own proxy family so an exited client's leftover config on disk (e.g. dead TAG YAML
        // when FlClash is running) can never hijack controller probing.
        let owner_mode = (entry["state"] == "verified")
            .then(|| {
                entry["owners"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|o| o["executable"].as_str())
                    .and_then(crate::macos::proxy_mode)
            })
            .flatten()
            .or_else(|| (pre_entry_mode != "auto").then_some(pre_entry_mode));
        let owner_paths: Vec<std::path::PathBuf> = match owner_mode {
            Some(mode) => crate::vpn_observer::vpn_controller_config_paths(&self.paths.home, mode)
                .into_iter()
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
                })
                .collect(),
            None => candidate_paths.clone(),
        };
        let mut config = None;
        let mut config_path = owner_paths
            .first()
            .cloned()
            .unwrap_or_else(|| self.paths.home.join("Library/Application Support/com.tag.lab.v2/config.yaml"));
        if entry["state"] == "verified" {
            for path in &owner_paths {
                if let Ok(Some(bytes)) = store.read_bytes(path, tag_config::CONFIG_LIMIT) {
                    if let Ok(mut text) = String::from_utf8(bytes) {
                        merge_sibling_dns_config(&store, path, &mut text);
                        config = Some(text);
                        config_path = path.clone();
                        break;
                    }
                }
            }
        }
        let uid = agent_watch_system::effective_uid();
        let socket_candidates: Vec<std::path::PathBuf> = match owner_mode {
            Some("tag") => vec![
                std::path::PathBuf::from(format!("/var/run/tag-service/users/{uid}/tag-mihomo.sock")),
                self.paths.home.join("Library/Application Support/com.tag.lab.v2/clash.sock"),
            ],
            Some("flclash") => vec![
                self.paths.home.join("Library/Application Support/com.follow.clash/clash.sock"),
            ],
            Some("clash-verge" | "clashx") => vec![
                self.paths.home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash.sock"),
                self.paths.home.join("Library/Application Support/mihomo-party/clash.sock"),
                std::path::PathBuf::from("/var/run/clash.sock"),
                std::path::PathBuf::from("/var/run/mihomo.sock"),
            ],
            Some(_) => Vec::new(),
            None => vec![
                std::path::PathBuf::from(format!("/var/run/tag-service/users/{uid}/tag-mihomo.sock")),
                self.paths.home.join("Library/Application Support/com.tag.lab.v2/clash.sock"),
                self.paths.home.join("Library/Application Support/com.follow.clash/clash.sock"),
                self.paths.home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash.sock"),
                self.paths.home.join("Library/Application Support/mihomo-party/clash.sock"),
                std::path::PathBuf::from("/var/run/clash.sock"),
                std::path::PathBuf::from("/var/run/mihomo.sock"),
            ],
        };
        let live_socket = socket_candidates
            .into_iter()
            .find(|p| p.exists() && std::os::unix::net::UnixStream::connect(p).is_ok());

        let keep_alive = self.runner.is_live_system_runner();
        let client = config
            .as_deref()
            .and_then(|s| tag_config::controller_credentials(s).ok())
            .map(|mut creds| {
                if let Some(sock) = &live_socket {
                    let configured_dead = creds.unix_socket().map_or(true, |p| {
                        !p.exists() || std::os::unix::net::UnixStream::connect(p).is_err()
                    });
                    if configured_dead {
                        creds = creds.with_unix_socket(sock.clone());
                    }
                }
                Client::new(creds).with_keep_alive(keep_alive)
            })
            .or_else(|| {
                if let Some(sock) = live_socket {
                    if let Ok(creds) = tag_config::Credentials::from_parts("127.0.0.1:9097", String::new()) {
                        return Some(Client::new(creds.with_unix_socket(sock)).with_keep_alive(keep_alive));
                    }
                }
                if entry["state"] == "verified" {
                    if let Some(mode) = owner_mode.filter(|m| *m != "tag") {
                        if let Ok(creds) = crate::vpn_observer::resolve_vpn_controller_credentials(&store, mode) {
                            return Some(Client::new(creds).with_keep_alive(keep_alive));
                        }
                    }
                }
                None
            });
        // /configs does not expose every DNS/profile setting. Bind the existing
        // runtime configuration too, without publishing its credential-bearing text.
        report["runtime_config_revision"] = config.as_ref().map(|s| crate::storage::sha256(s.as_bytes())).into();
        let entry_port = entry["endpoint"]
            .as_str()
            .and_then(|ep| url::Url::parse(ep).ok())
            .and_then(|u| u.port())
            .unwrap_or(7890);
        let (mut api, records) = match client.as_ref() {
            Some(c) => c.snapshot(group),
            None if entry["state"] == "verified" && owner_mode.is_some_and(|m| m != "tag") => {
                let yaml_mode = config
                    .as_deref()
                    .and_then(tag_config::parse_yaml_running_mode);
                if yaml_mode == Some("direct") {
                    (
                        json!({
                            "state": "unavailable",
                            "reason": "外置代理当前处于 direct 直连模式，受控保护拒绝放行",
                            "rules": {"state": "unavailable", "reason": "direct 模式", "entries": []}
                        }),
                        Vec::new(),
                    )
                } else {
                    let effective_mode = yaml_mode.unwrap_or("rule");
                    let parsed_rules = config
                        .as_deref()
                        .and_then(tag_config::parse_yaml_rules_snapshot)
                        .unwrap_or_else(|| {
                            json!({
                                "state": if effective_mode == "global" { "available" } else { "unavailable" },
                                "reason": if effective_mode == "global" { "" } else { "客户端未暴露本地控制器规则表" },
                                "entries": []
                            })
                        });
                    (
                        json!({
                            "state": "available",
                            "controller": if config.is_some() { "kernel-listener+config" } else { "kernel-listener" },
                            "mode": effective_mode,
                            "covers_7890": entry_port == 7890,
                            "covers_7897": entry_port == 7897,
                            "covers_verified_entry": true,
                            "active_ports": [entry_port],
                            "selected_node": Value::Null,
                            "global_node": Value::Null,
                            "route_chains": {},
                            "direct_groups": [],
                            "reason": "",
                            "rules": parsed_rules,
                        }),
                        Vec::new(),
                    )
                }
            }
            None => (
                json!({
                    "state": "unavailable",
                    "reason": "入口或控制接口配置未验证，未取得控制器证据",
                    "rules": {"state": "unavailable", "reason": "控制接口未验证", "entries": []}
                }),
                Vec::new(),
            ),
        };
        report["rules"] = api
            .as_object_mut()
            .and_then(|v| v.remove("rules"))
            .unwrap_or(json!({"state":"unavailable","entries":[]}));
        report["api"] = api.clone();
        let has_http_controller = client.is_some();
        let effective_group = if group.is_empty() && api["mode"] == "global" && has_http_controller {
            "GLOBAL"
        } else {
            group
        };
        report["expected_group"] = json!(effective_group);
        let observed = api["selected_node"].as_str().unwrap_or("");
        let saved_vpn_exp = saved_config.and_then(|c| c.vpn_expectation);
        let configured_exp = saved_vpn_exp.as_ref().filter(|e| e.configured);
        let configured_node = configured_exp
            .and_then(|e| e.expected_node.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("");
        let effective_pin = if configured_exp.is_some() {
            configured_node
        } else {
            pin
        };
        let node = if !effective_pin.is_empty() {
            effective_pin
        } else if configured_exp.is_some() {
            ""
        } else {
            observed
        };
        report["expected_node"] = json!(node);
        report["selection_observed"] = json!(!observed.is_empty());
        report["selection_changed"] = json!(selection_drift(effective_pin, observed));
        let mut native_processes = after.unwrap_or_default();
        for (pid, identity) in &processes.identities {
            native_processes.entry(*pid).and_modify(|p| {
                if p["stamp"] == identity.start_stamp
                    && p["uid"] == identity.uid
                    && p["executable"] == identity.executable
                {
                    p["start_seconds"] = json!(identity.start_seconds);
                    p["start_microseconds"] = json!(identity.start_microseconds);
                }
            });
        }
        let mut source = TagSource {
            sampler: self,
            client: client.as_ref(),
            config_path,
            started: Instant::now(),
            routes: BTreeMap::new(),
            expected: processes
                .targets
                .iter()
                .map(|p| p.identity.clone())
                .collect(),
            round_id: processes.id.clone(),
        };
        let mapping = fakeip_probe::collect(
            &mut source,
            fakeip_probe::Input {
                entry: &entry,
                api: &api,
                records: &records,
                flows: &sockets.flows,
                processes: &native_processes,
                listener_snapshot: kernel.as_ref().ok().map(|k| (k, captured)),
                uid: processes.uid,
            },
        );
        let mut observation = sockets.receipt.clone();
        let mut correlated = 0u64;
        let mut unknown = 0u64;
        let mut flows = Vec::new();
        let (gateway_port, gateway_hops) =
            if let Some(enforcer) = crate::channel_enforcer::registered_production_enforcer(&self.paths.watch()) {
                use crate::channel_enforcer::ChannelEnforcer;
                let port = enforcer.local_proxy_port();
                let self_pid = std::process::id();
                let self_start = native_processes
                    .get(&self_pid)
                    .and_then(|row| {
                        let secs = row["start_seconds"].as_u64()?;
                        let micros = row["start_microseconds"].as_u64().unwrap_or(0);
                        Some(secs as f64 + (micros as f64) / 1_000_000.0)
                    })
                    .or_else(|| {
                        self.runner.process_identity(self_pid).map(|id| {
                            id.start_seconds as f64 + (id.start_microseconds as f64) / 1_000_000.0
                        })
                    });
                let map: BTreeMap<(u32, (String, u16), (String, u16)), tag_flow::ControlledGatewayHop> =
                    enforcer
                        .active_gateway_hops(self_pid, self_start)
                        .into_iter()
                        .map(|hop| {
                            (
                                (hop.client_pid, hop.client_local.clone(), hop.gateway_listen.clone()),
                                hop,
                            )
                        })
                        .collect();
                (port, map)
            } else {
                (None, BTreeMap::new())
            };
        for sample in &sockets.flows {
            let interface = source.route_interface(&sample.flow.peer.0).ok();
            let hop_key = (
                sample.flow.pid,
                sample.flow.local.clone(),
                sample.flow.peer.clone(),
            );
            let gateway_hop = gateway_hops.get(&hop_key);
            let flow = tag_flow::correlate(CorrelationInput {
                flow: &sample.flow,
                stamp: &sample.stamp,
                process_start: sample.process_start,
                api: &api,
                records: &records,
                group: effective_group,
                expected_node: node,
                now: native::now(),
                fakeip_evidence: &mapping.proofs,
                interface: interface.as_deref(),
                gateway_port,
                gateway_hop,
            });
            if flow["association"] == "correlated" {
                correlated += 1
            } else {
                unknown += 1
            }
            flows.push(flow);
        }
        observation["correlated_count"] = json!(correlated);
        observation["unconfirmed_count"] = json!(unknown);
        report["flows"] = json!(flows);
        report["connection_observation"] = observation;
        report["fakeip_probe"] = json!({"detail":mapping.reason,"attempts":mapping.attempts});
        report
    }
    pub fn command_evidence(
        &self,
        command: ReadCommand,
        timeout: Duration,
        source: &str,
    ) -> Result<CommandEvidence> {
        let out = self.runner.run(command, &[], timeout, 4 * 1024 * 1024)?;
        Ok(CommandEvidence {
            status: out.status,
            stdout: out.text()?.into(),
            stderr: out.error_text()?.into(),
            source: source.into(),
        })
    }
    pub fn process_table(&self) -> Result<BTreeMap<u32, Value>> {
        self.read_process_table(ReadCommand::ProcessTable)
    }
    pub fn process_table_pids(&self, pids: &[u32]) -> Result<BTreeMap<u32, Value>> {
        if pids.is_empty() { return Ok(BTreeMap::new()); }
        self.read_process_table(ReadCommand::ProcessTablePids { pids: pids.to_vec() })
    }
    fn read_process_table(&self, command: ReadCommand) -> Result<BTreeMap<u32, Value>> {
        let out = self.runner.run(
            command,
            &[],
            Duration::from_secs(3),
            4 * 1024 * 1024,
        )?;
        if out.status != 0 || !out.stderr.is_empty() {
            return Err(CoreError::new(
                "process_metadata_unavailable",
                "系统进程补充采样不可读取",
            ));
        }
        parse_process_table(out.text()?)
    }
}

#[cfg(test)]
mod alias_snapshot_tests {
    use super::*;
    use crate::commands::{ObserverAction, Output};
    use agent_watch_core::processes::MatchReason;
    use std::os::unix::fs::symlink;

    struct FixtureInventory { records: Vec<Identity> }
    impl ReadRunner for FixtureInventory {
        fn run(&self, command: ReadCommand, input: &[u8], _: Duration, _: usize) -> Result<Output> {
            let at = native::now();
            let mut value = json!({"schema":1,"status":"ok","uid":501,"started_at":at,"finished_at":at});
            match command {
                ReadCommand::Plist(_) => return Ok(Output { status:1, stdout:vec![], stderr:vec![] }),
                ReadCommand::Observer(ObserverAction::Inventory) => {
                    value["state"] = json!("ok"); value["truncated"] = json!(false);
                    value["requested_count"] = json!(self.records.len()); value["processes"] = json!(self.records);
                    value["unavailable"] = json!([]); value["exited"] = json!([]);
                }
                ReadCommand::Observer(ObserverAction::Arguments) => {
                    let request: Value = serde_json::from_slice(input).unwrap();
                    value["round_id"] = request["round_id"].clone();
                    value["argument_prefixes"] = json!(self.records.iter().filter(|r|
                        request["targets"].as_array().unwrap().iter().any(|p| p["pid"] == r.pid)).map(|r|
                        json!({"pid":r.pid,"state":"ok","identity":r,"arguments":[r.executable,"/ordinary/script.js","/node_modules/@openai/codex/bin/codex.js"],"cwd":"/fixture","truncated":false})).collect::<Vec<_>>());
                }
                _ => panic!("unexpected alias fixture command"),
            }
            Ok(Output { status:0, stdout:serde_json::to_vec(&value).unwrap(), stderr:vec![] })
        }
    }

    struct AliasFixture { paths: Paths, alias: PathBuf, a: PathBuf, b: PathBuf }
    impl AliasFixture {
        fn new() -> Self {
            let home = PathBuf::from("/private/tmp").join(format!("cw-alias-snapshot-{}", Uuid::new_v4()));
            fs::create_dir_all(home.join(".local/bin")).unwrap();
            fs::create_dir_all(home.join("ordinary")).unwrap();
            let a = home.join("opaque-image-a"); let b = home.join("opaque-image-b");
            for p in [&a, &b, &home.join("ordinary/codex")] {
                fs::write(p, b"private discovery fixture, never executed").unwrap();
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(p,fs::Permissions::from_mode(0o755)).unwrap();
            }
            let alias = home.join(".local/bin/codex"); symlink(&a, &alias).unwrap();
            Self { paths: Paths::new(&home).unwrap(), alias, a, b }
        }
        fn retarget(&self, path: &Path) { fs::remove_file(&self.alias).unwrap(); symlink(path, &self.alias).unwrap(); }
        fn runner(&self) -> FixtureInventory {
            let records = [self.a.clone(), self.b.clone(), "/usr/local/bin/node".into(), "/usr/bin/python3".into(),
                "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into(), self.paths.home.join("ordinary/codex")]
                .into_iter().enumerate().map(|(index, path)| Identity { pid:7000+index as u32, parent:1, uid:501,
                    executable:path.to_string_lossy().into_owned(), start_seconds:100, start_microseconds:1, start_stamp:"owned-fixture".into() }).collect();
            FixtureInventory { records }
        }
    }
    impl Drop for AliasFixture { fn drop(&mut self) { fs::remove_dir_all(&self.paths.home).unwrap(); } }

    #[test]
    fn sampler_initial_alias_retarget_uses_one_stable_snapshot() {
        let fixture = AliasFixture::new();
        let mut reads = 0;
        let mut sampler = Sampler::new_with_alias_reader(fixture.runner(), fixture.paths.clone(), |paths| {
            let observed = cli_alias_signature(paths);
            // Exact seam: A has been read, but validation/signature acquisition
            // has not. B has no known installation layout or AI file name.
            if reads == 0 { fixture.retarget(&fixture.b); }
            reads += 1;
            observed
        });
        let round = sampler.processes().unwrap();
        assert_eq!(round.targets.iter().map(|t| t.identity.pid).collect::<Vec<_>>(), [7001], "B must be discovered; ordinary programs and independent A must not");
        assert_eq!(round.match_evidence[&7001].reason, MatchReason::SupportedCliAlias);
        assert_eq!(reads, 3, "A, B, B is a bounded deterministic reread, not a timing race");
        assert!(cli_paths(&fixture.paths).codex.contains(fixture.b.to_str().unwrap()));
        println!("initial alias snapshot: A -> B -> B; opaque B discovered; A, Node, Python, Terminal and unrelated codex excluded");
    }

    #[test]
    fn sampler_unstable_alias_snapshot_is_pending_and_retries_next_round() {
        let fixture = AliasFixture::new();
        let mut reads = 0;
        let mut unstable = |paths: &Paths| {
            let observed = cli_alias_signature(paths);
            fixture.retarget(if reads % 2 == 0 { &fixture.b } else { &fixture.a });
            reads += 1; observed
        };
        let mut sampler = Sampler::new_with_alias_reader(fixture.runner(), fixture.paths.clone(), &mut unstable);
        assert!(sampler.aliases.is_none(), "unstable initialization must not cache success");
        let pending = sampler.processes_with_alias_reader(&mut unstable).unwrap();
        assert!(!pending.complete && pending.targets.is_empty());
        assert_eq!(pending.diagnostic_reasons.get("cli_alias_snapshot_unstable"), Some(&1));
        let receipt = sampler.sockets(&pending).unwrap().receipt;
        assert_eq!(receipt["collector_state"], "unknown");
        assert_eq!(crate::monitor_snapshot::connection_observation(&receipt, receipt["observed_at"].as_f64().unwrap())["processReasonCounts"]["cli_alias_snapshot_unstable"], 1);
        drop(unstable);
        assert_eq!(reads, 8, "initialization and refresh must each stop after four observations");
        let recovered = sampler.processes().unwrap();
        assert!(recovered.complete); assert_eq!(recovered.targets.len(), 1);
        assert_eq!(recovered.match_evidence[&7000].reason, MatchReason::SupportedCliAlias);
        // A later unstable refresh also drops the old alias success. New
        // process lifetimes cannot inherit its cached discovery or tracking.
        for record in &mut sampler.runner.records { record.start_seconds += 1; }
        let mut refresh_reads = 0;
        let pending = sampler.processes_with_alias_reader(|paths| {
            let observed = cli_alias_signature(paths);
            fixture.retarget(if refresh_reads % 2 == 0 { &fixture.b } else { &fixture.a });
            refresh_reads += 1; observed
        }).unwrap();
        assert_eq!(refresh_reads, 4); assert!(sampler.aliases.is_none());
        assert!(pending.targets.is_empty() && !pending.complete);
        let recovered = sampler.processes().unwrap();
        assert!(recovered.complete && recovered.targets.len() == 1);
        println!("unstable snapshots: four reads per attempt, pending/unknown without cached success, recovered on stable next round");
    }
}
pub fn parse_process_table(text: &str) -> Result<BTreeMap<u32, Value>> {
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let mut remaining = line.trim_start();
        let mut fields = Vec::new();
        for _ in 0..8 {
            let Some(index) = remaining.find(char::is_whitespace) else {
                break;
            };
            fields.push(&remaining[..index]);
            remaining = remaining[index..].trim_start();
        }
        if fields.len() != 8 || remaining.is_empty() {
            continue;
        }
        let (Ok(pid), Ok(parent), Ok(uid)) = (
            fields[0].parse::<u32>(),
            fields[1].parse::<u32>(),
            fields[2].parse::<u32>(),
        ) else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        let executable = fs::canonicalize(remaining)
            .unwrap_or_else(|_| PathBuf::from(remaining))
            .to_string_lossy()
            .into_owned();
        let stamp = fields[3..8].join(" ");
        if result
            .insert(
                pid,
                json!({"uid":uid,"parent":parent,"stamp":stamp,"executable":executable}),
            )
            .is_some()
        {
            return Err(CoreError::new(
                "duplicate_process_identity",
                "系统进程采样包含重复身份",
            ));
        }
    }
    if result.is_empty() {
        return Err(CoreError::new(
            "process_metadata_unavailable",
            "没有可核对的系统进程元数据",
        ));
    }
    Ok(result)
}

fn merge_sibling_dns_config(store: &StateStore, config_path: &Path, text: &mut String) {
    if !text.contains("dns:") {
        if let Some(parent) = config_path.parent() {
            for candidate in ["dns_config.yaml", "dns.yaml"] {
                let dns_path = parent.join(candidate);
                if let Ok(Some(bytes)) = store.read_bytes(&dns_path, tag_config::CONFIG_LIMIT) {
                    if let Ok(dns_text) = String::from_utf8(bytes) {
                        if dns_text.contains("dns:") {
                            text.push('\n');
                            text.push_str(&dns_text);
                            break;
                        } else if dns_text.contains("fake-ip-range") || dns_text.contains("enhanced-mode") {
                            text.push_str("\ndns:\n");
                            for line in dns_text.lines() {
                                text.push_str("  ");
                                text.push_str(line.trim_start());
                                text.push('\n');
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
}

struct TagSource<'a, R: ReadRunner> {
    sampler: &'a Sampler<R>,
    client: Option<&'a Client>,
    config_path: PathBuf,
    started: Instant,
    routes: BTreeMap<String, String>,
    expected: Vec<Identity>,
    round_id: String,
}
impl<R: ReadRunner> fakeip_probe::Source for TagSource<'_, R> {
    fn now(&self) -> f64 {
        native::now()
    }
    fn monotonic(&mut self) -> Duration {
        self.started.elapsed()
    }
    fn config(&mut self) -> Result<String> {
        let store = StateStore::new(self.sampler.paths.clone());
        let bytes = store
            .read_bytes(&self.config_path, tag_config::CONFIG_LIMIT)?
            .ok_or_else(|| CoreError::new("tag_config_unavailable", "TAG运行配置不存在"))?;
        let mut text = String::from_utf8(bytes)
            .map_err(|_| CoreError::new("tag_config_encoding", "TAG运行配置编码无效"))?;
        merge_sibling_dns_config(&store, &self.config_path, &mut text);
        Ok(text)
    }
    fn listeners(&mut self) -> Result<CommandEvidence> {
        self.sampler
            .command_evidence(ReadCommand::Listeners, Duration::from_secs(3), "netstat")
    }
    fn route_interface(&mut self, address: &str) -> Result<String> {
        if let Some(value) = self.routes.get(address) {
            return Ok(value.clone());
        }
        let ip = address
            .parse()
            .map_err(|_| CoreError::new("invalid_route_address", "路由目标必须是明确IP"))?;
        let out = self.sampler.runner.run(
            ReadCommand::Route(ip),
            &[],
            Duration::from_secs(2),
            32 * 1024,
        )?;
        let value = if out.status == 0 {
            out.text()?
                .lines()
                .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
                .unwrap_or("unavailable")
                .to_owned()
        } else {
            "unavailable".into()
        };
        self.routes.insert(address.into(), value.clone());
        Ok(value)
    }
    fn query_dns(&mut self, host: &str, port: u16, timeout: Duration) -> Result<(String, u32)> {
        let out = self.sampler.runner.run(
            ReadCommand::DnsA {
                host: host.into(),
                port,
            },
            &[],
            timeout,
            64 * 1024,
        )?;
        tag_flow::parse_dns_answer(out.text()?, out.error_text()?, out.status, host)
    }
    fn connections(&mut self) -> Result<Vec<Value>> {
        let response = self
            .client
            .ok_or_else(|| CoreError::new("controller_unavailable", "控制接口不可用"))?
            .get("/connections")
            .map_err(|_| CoreError::new("controller_query_failed", "控制器连接复核失败"))?;
        response["connections"]
            .as_array()
            .cloned()
            .ok_or_else(|| CoreError::new("controller_schema_invalid", "控制器连接表无效"))
    }
    fn processes(&mut self) -> Result<BTreeMap<u32, Value>> {
        let mut table = self.sampler.process_table()?;
        let current = Observer {
            runner: &self.sampler.runner,
        }
        .identities(&self.expected, &self.round_id)?;
        for expected in &self.expected {
            if let Some(identity) = current.get(&expected.pid) {
                if let Some(row) = table.get_mut(&expected.pid) {
                    if row["stamp"] == identity.start_stamp
                        && row["uid"] == identity.uid
                        && row["executable"] == identity.executable
                    {
                        row["start_seconds"] = json!(identity.start_seconds);
                        row["start_microseconds"] = json!(identity.start_microseconds);
                    } else {
                        table.remove(&expected.pid);
                    }
                }
            } else {
                table.remove(&expected.pid);
            }
        }
        Ok(table)
    }
}

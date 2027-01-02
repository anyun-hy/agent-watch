//! Explicit process exit service shared by manual UI requests and account switching.
//! Normal exit never escalates; force requires an explicit plan and CLI confirmation.
use crate::{commands::ReadRunner, native, sampler::{ProcessRound, Sampler}, storage::Paths};
use agent_watch_core::{error::{CoreError, Result}, policy::PolicyCatalog,
    processes::{MatchReason, ProcessIdentityRef, ProcessRole, Target}};
use agent_watch_system::{ProcessKernelIdentity, BoundSignalResult, bound_lifetime_exited, inspect_process_identity};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::{Duration, Instant}};

/// Explicit intent and scope for process exit planning (R73).
/// Separates exiting an unmanaged target instance, exiting one specific client edition,
/// exiting a shared data-domain group, and an explicit user "quit entire family" request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitScope {
    /// Explicit user request to exit every root and descendant in the product family.
    #[default]
    EntireFamily,
    /// Only unmanaged (not currently bound in active supervised `SessionStore` or isolated CLI lease)
    /// roots — optionally narrowed to one `client_id` (e.g. `"ide"`, `"desktop"`, `"cli"`).
    UnmanagedOnly {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
    },
    /// Only roots belonging to one canonical `client_id` (`"desktop"`, `"ide"`, `"cli"`, `"chatgpt_desktop"`, `"codex_desktop"`).
    ClientOnly { client_id: String },
    /// Only one specific root PID (plus its verified descendants).
    SingleRootPid { root_pid: u32 },
}

impl ExitScope {
    pub fn parse_cli(
        raw_scope: Option<&str>,
        raw_client: Option<&str>,
        raw_pid: Option<&str>,
    ) -> Result<Self> {
        let client_opt = raw_client
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        match raw_scope.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("entire_family" | "all") => {
                if let Some(pid_str) = raw_pid.map(str::trim).filter(|s| !s.is_empty()) {
                    let root_pid = pid_str
                        .parse::<u32>()
                        .map_err(|_| CoreError::new("invalid_arguments", "目标 PID 无效"))?;
                    Ok(Self::SingleRootPid { root_pid })
                } else if let Some(client_id) = client_opt {
                    Ok(Self::ClientOnly { client_id })
                } else {
                    Ok(Self::EntireFamily)
                }
            }
            Some("unmanaged" | "unmanaged_only") => Ok(Self::UnmanagedOnly {
                client_id: client_opt,
            }),
            Some("client" | "client_only") => {
                let client_id = client_opt.ok_or_else(|| {
                    CoreError::new("invalid_arguments", "client 退出范围必须提供 --client")
                })?;
                Ok(Self::ClientOnly { client_id })
            }
            Some("single_instance" | "pid") => {
                let root_pid = raw_pid
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CoreError::new("invalid_arguments", "单实例退出范围必须提供 --pid")
                    })?
                    .parse::<u32>()
                    .map_err(|_| CoreError::new("invalid_arguments", "目标 PID 无效"))?;
                Ok(Self::SingleRootPid { root_pid })
            }
            Some(other) => Err(CoreError::new(
                "invalid_arguments",
                &format!("未知的退出范围: '{other}'"),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitTarget {
    pub process: ProcessKernelIdentity,
    pub desktop_main: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitPlan {
    pub schema: u32,
    #[serde(default)]
    pub force: bool,
    pub request_id: String,
    pub family: String,
    pub desktop_only: bool,
    #[serde(default)]
    pub scope: ExitScope,
    pub uid: u32,
    pub created_at: f64,
    pub protected: BTreeSet<u32>,
    pub targets: Vec<ExitTarget>,
}
#[derive(Debug, Serialize)]
pub struct ExitResult {
    pub pid: u32,
    pub process_state: String,
    pub request_sent_at: Option<f64>,
}
#[derive(Debug, Serialize)]
pub struct ExitReceipt {
    pub schema: u32,
    pub request_id: String,
    pub family: String,
    pub complete: bool,
    pub results: Vec<ExitResult>,
    pub remaining: Vec<u32>,
    pub code: String,
    pub message: String,
}
impl ExitReceipt {
    pub fn confirm(&self) -> Result<()> {
        if self.complete { Ok(()) } else { Err(CoreError::new(&self.code, &self.message)) }
    }
}

/// The same direct classification roots also feed the read-only CLI projection.
pub fn classified_roots(round: &ProcessRound) -> impl Iterator<Item = &Target> {
    round.targets.iter().filter(|target| {
        matches!(target.kind.role(), ProcessRole::DesktopMain | ProcessRole::DesktopHelper | ProcessRole::Cli)
            && round.match_evidence.get(&target.identity.pid).is_some_and(|e|
                e.identity.same_process(&target.identity) && e.parent.is_none()
                && e.root.as_ref() == Some(&ProcessIdentityRef::from(&target.identity))
                && matches!(e.reason, MatchReason::SupportedCliAlias | MatchReason::KnownCliLayout
                    | MatchReason::VerifiedBundle | MatchReason::VerifiedBundleComponent
                    | MatchReason::ScriptEntry | MatchReason::ManagedAppServer))
    })
}

/// Returns currently running verified CLI / `app-server` root PIDs for `family` (`"claude"` or `"openai"`).
/// Used by account switching to refuse mutating credentials on disk while a terminal CLI or
/// background `codex app-server` is still actively sending requests.
pub fn active_family_cli_pids<R: ReadRunner + ?Sized>(
    runner: &R,
    paths: &Paths,
    family: &str,
    include_managed_app_server: bool,
) -> Result<Vec<u32>> {
    let round = Sampler::new(runner, paths.clone()).processes()?;
    if !round.complete {
        return Err(CoreError::new(
            "process_inventory_incomplete",
            "进程归属不完整，未切换账号槽位",
        ));
    }
    let mut protected = BTreeSet::from([1, std::process::id()]);
    let mut pid = std::process::id();
    for _ in 0..64 {
        let Some(identity) = inspect_process_identity(pid) else {
            break;
        };
        if identity.ppid <= 1 || !protected.insert(identity.ppid) {
            break;
        }
        pid = identity.ppid;
    }
    let family_of = |target: &Target| PolicyCatalog::family_for(target.kind.provider()).map(|f| f.id);
    let mut out = Vec::new();
    for target in classified_roots(&round) {
        let role_matches = target.kind.role() == ProcessRole::Cli
            || (include_managed_app_server
                && matches!(
                    target.kind.role(),
                    ProcessRole::DesktopHelper | ProcessRole::Child
                ));
        if family_of(target) != Some(family) || !role_matches {
            continue;
        }
        if protected.contains(&target.identity.pid) {
            continue;
        }
        if !include_managed_app_server
            && (round
                .match_evidence
                .get(&target.identity.pid)
                .is_some_and(|e| e.reason == MatchReason::ManagedAppServer)
                || target
                    .identity
                    .executable
                    .contains("/Application Support/Claude/claude-code/"))
        {
            continue;
        }
        if let Some(live) = inspect_process_identity(target.identity.pid) {
            if live.uid == round.uid
                && live.start_seconds == target.identity.start_seconds
                && live.start_microseconds == target.identity.start_microseconds
            {
                out.push(target.identity.pid);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn prepare<R: ReadRunner>(runner: &R, paths: &Paths, family: &str, desktop_only: bool,
    protect_pid: Option<u32>) -> Result<ExitPlan> {
    prepare_scoped(runner, paths, family, desktop_only, ExitScope::EntireFamily, protect_pid)
}

pub fn prepare_scoped<R: ReadRunner>(
    runner: &R,
    paths: &Paths,
    family: &str,
    desktop_only: bool,
    scope: ExitScope,
    protect_pid: Option<u32>,
) -> Result<ExitPlan> {
    prepare_scoped_with_inspector(
        runner,
        paths,
        family,
        desktop_only,
        scope,
        protect_pid,
        inspect_process_identity,
    )
}

pub fn prepare_scoped_with_inspector<R: ReadRunner>(
    runner: &R,
    paths: &Paths,
    family: &str,
    desktop_only: bool,
    scope: ExitScope,
    protect_pid: Option<u32>,
    inspect: impl FnMut(u32) -> Option<ProcessKernelIdentity>,
) -> Result<ExitPlan> {
    prepare_scoped_in_with_inspector(
        runner,
        paths,
        crate::phase_executor::VerifiedRuntimeAssembly::production().catalog(),
        &crate::phase_executor::VerifiedRuntimeAssembly::production().account_adapters,
        family,
        desktop_only,
        scope,
        protect_pid,
        inspect,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_scoped_in_with_inspector<R: ReadRunner>(
    runner: &R,
    paths: &Paths,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    account_adapters: &crate::account_engine::AccountAdapterRegistry,
    raw_agent_or_family: &str,
    desktop_only: bool,
    scope: ExitScope,
    protect_pid: Option<u32>,
    inspect: impl FnMut(u32) -> Option<ProcessKernelIdentity>,
) -> Result<ExitPlan> {
    let manifest = resolve_exit_agent_manifest(catalog, raw_agent_or_family)?;
    let _ = validate_scope_client_in_manifest(manifest, &scope)?;
    let round = Sampler::new(runner, paths.clone()).processes()?;
    let mut protected = BTreeSet::from([1, std::process::id()]);
    if let Some(pid) = protect_pid {
        protected.insert(pid);
    }
    let mut pid = std::process::id();
    for _ in 0..64 {
        let Some(identity) = inspect_process_identity(pid) else {
            break;
        };
        if identity.ppid <= 1 || !protected.insert(identity.ppid) {
            break;
        }
        pid = identity.ppid;
    }
    let strict_managed_evidence = matches!(scope, ExitScope::UnmanagedOnly { .. });
    let managed_pids = match collect_managed_pids_for_agent_in(paths, catalog, account_adapters, manifest) {
        Ok(pids) => pids,
        Err(err) if strict_managed_evidence => return Err(err),
        Err(_) => BTreeSet::new(),
    };
    prepare_round_scoped_in(
        &round,
        catalog,
        manifest,
        desktop_only,
        scope,
        &managed_pids,
        protected,
        inspect,
    )
}

fn resolve_exit_agent_manifest<'a>(
    catalog: &'a agent_watch_core::microkernel_catalog::CatalogRegistry,
    raw_agent_or_family: &str,
) -> Result<&'a agent_watch_core::agent_registry::AgentManifest> {
    let token = raw_agent_or_family.trim();
    if token.is_empty() {
        return Err(CoreError::new("missing_target", "退出请求缺少目标产品标识"));
    }
    if let Some(m) = catalog.agent(token) {
        return Ok(m);
    }
    if let Some(m) = catalog
        .agents()
        .iter()
        .find(|m| m.policy_family_id().eq_ignore_ascii_case(token))
    {
        return Ok(m);
    }
    Err(CoreError::new(
        "unknown_agent",
        &format!("未注册的产品标识: '{token}'"),
    ))
}

fn validate_scope_client_in_manifest<'a>(
    manifest: &'a agent_watch_core::agent_registry::AgentManifest,
    scope: &ExitScope,
) -> Result<Option<&'a agent_watch_core::agent_registry::AgentClientManifest>> {
    match scope {
        ExitScope::EntireFamily | ExitScope::SingleRootPid { .. } => Ok(None),
        ExitScope::UnmanagedOnly { client_id: None } => Ok(None),
        ExitScope::UnmanagedOnly {
            client_id: Some(cid),
        }
        | ExitScope::ClientOnly { client_id: cid } => manifest.resolve_client(cid).map(Some),
    }
}

pub fn collect_managed_pids_for_agent_in(
    paths: &Paths,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    account_adapters: &crate::account_engine::AccountAdapterRegistry,
    manifest: &agent_watch_core::agent_registry::AgentManifest,
) -> Result<BTreeSet<u32>> {
    let mut managed = BTreeSet::new();
    let store = crate::storage::StateStore::new(paths.clone());
    let now = native::now();
    let family_key = manifest.policy_family_id();
    match crate::session_store::SessionStore::load_for_family_key(&store, family_key, now) {
        Ok(Some(sess)) => {
            if sess.extra.contains_key(crate::session_store::SESSION_CLIENT_INSTANCES_KEY)
                && serde_json::from_value::<
                    Vec<agent_watch_core::scheduler::ConcurrentClientSession>,
                >(sess.extra[crate::session_store::SESSION_CLIENT_INSTANCES_KEY].clone())
                .is_err()
            {
                return Err(CoreError::new(
                    "managed_session_evidence_unreadable",
                    "受控会话中的并发实例归属记录损坏，已拒绝按未受管范围生成退出计划",
                ));
            }
            if matches!(
                sess.state,
                agent_watch_core::session::Phase::Active
                    | agent_watch_core::session::Phase::Rechecking
            ) {
                if let Some(procs) = crate::session_store::SessionStore::channel_processes(&sess)
                    .map_err(|_| {
                        CoreError::new(
                            "managed_session_evidence_unreadable",
                            "受控会话进程集合损坏，已拒绝按未受管范围生成退出计划",
                        )
                    })?
                {
                    for p in procs {
                        managed.insert(p.pid);
                    }
                }
                if let Some(d) = sess.desktop.as_ref() {
                    managed.insert(d.pid);
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            return Err(CoreError::new(
                "managed_session_evidence_unreadable",
                &format!(
                    "受管会话状态不可读 ({})，已拒绝按未受管范围退出进程",
                    err.code
                ),
            ));
        }
    }
    if manifest.supports_accounts() {
        crate::account_engine::UnifiedSlotEngine::load_index_v2_in(&store, catalog, manifest.id)
            .map_err(|err| {
                CoreError::new(
                    "managed_session_evidence_unreadable",
                    &format!(
                        "账号归档索引不可读 ({})，无法核验并发受管实例，已拒绝按未受管范围退出进程",
                        err.code
                    ),
                )
            })?;
    }
    for sess in crate::account_engine::UnifiedSlotEngine::collect_active_concurrent_sessions_in(
        &store,
        catalog,
        account_adapters,
        manifest.id,
    ) {
        for pid in sess.pids {
            managed.insert(pid);
        }
    }
    Ok(managed)
}

fn target_belongs_to_manifest(
    target: &Target,
    manifest: &agent_watch_core::agent_registry::AgentManifest,
) -> bool {
    let prov = target.kind.provider();
    if manifest.providers.contains(&prov) {
        return true;
    }
    if prov == agent_watch_core::processes::Provider::Openai
        && manifest.providers.iter().any(|p| {
            matches!(
                p,
                agent_watch_core::processes::Provider::Chatgpt
                    | agent_watch_core::processes::Provider::Codex
            )
        })
    {
        return true;
    }
    manifest.clients.iter().any(|c| {
        c.provider == Some(prov)
            || c.cli_name.is_some_and(|cli| {
                std::path::Path::new(&target.identity.executable)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|exe| exe == cli)
            })
    })
}

fn target_matches_client_manifest(
    target: &Target,
    manifest: &agent_watch_core::agent_registry::AgentManifest,
    client: &agent_watch_core::agent_registry::AgentClientManifest,
) -> bool {
    use agent_watch_core::agent_registry::ClientRole;
    if !target_belongs_to_manifest(target, manifest) {
        return false;
    }
    let role_ok = match client.role {
        ClientRole::Desktop | ClientRole::Ide => matches!(
            target.kind.role(),
            ProcessRole::DesktopMain | ProcessRole::DesktopHelper
        ),
        ClientRole::Cli => target.kind.role() == ProcessRole::Cli,
        ClientRole::Web => false,
    };
    if !role_ok {
        return false;
    }
    if let Some(lt) = client.launch_target {
        if lt.accepts(target.kind) {
            return true;
        }
    }
    if let Some(expected_prov) = client.provider {
        let actual_prov = target.kind.provider();
        if actual_prov == expected_prov {
            return true;
        }
        // Generic `OpenaiMain` / `OpenaiHelper` roots belong to the non-Codex ChatGPT desktop client
        // when `CodexMain` / `CodexHelper` are already classified separately.
        if actual_prov == agent_watch_core::processes::Provider::Openai
            && expected_prov == agent_watch_core::processes::Provider::Chatgpt
            && client.role == ClientRole::Desktop
        {
            return true;
        }
    }
    if let Some(cli_name) = client.cli_name {
        if std::path::Path::new(&target.identity.executable)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|exe| exe == cli_name)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
fn prepare_round(round: &ProcessRound, family: &str, desktop_only: bool, protected: BTreeSet<u32>,
    inspect: impl FnMut(u32) -> Option<ProcessKernelIdentity>) -> Result<ExitPlan> {
    let catalog = agent_watch_core::microkernel_catalog::CatalogRegistry::production();
    let manifest = resolve_exit_agent_manifest(catalog, family)?;
    prepare_round_scoped_in(
        round,
        catalog,
        manifest,
        desktop_only,
        ExitScope::EntireFamily,
        &BTreeSet::new(),
        protected,
        inspect,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_round_scoped_in(
    round: &ProcessRound,
    _catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    manifest: &agent_watch_core::agent_registry::AgentManifest,
    desktop_only: bool,
    scope: ExitScope,
    managed_pids: &BTreeSet<u32>,
    protected: BTreeSet<u32>,
    mut inspect: impl FnMut(u32) -> Option<ProcessKernelIdentity>,
) -> Result<ExitPlan> {
    let resolved_client = validate_scope_client_in_manifest(manifest, &scope)?;
    if round.uid != agent_watch_system::effective_uid()
        || !round.complete || round.match_evidence.values().any(|e| e.reason == MatchReason::InstallationPending) {
        return Err(CoreError::new("process_inventory_incomplete", "进程归属不完整，未生成退出计划"));
    }
    let family = manifest.policy_family_id();
    let roots: Vec<_> = classified_roots(round).collect();
    let scope_matches = |t: &&Target| -> bool {
        match &scope {
            ExitScope::EntireFamily => true,
            ExitScope::UnmanagedOnly { .. } => {
                !managed_pids.contains(&t.identity.pid)
                    && resolved_client
                        .is_none_or(|client| target_matches_client_manifest(t, manifest, client))
            }
            ExitScope::ClientOnly { .. } => resolved_client
                .is_some_and(|client| target_matches_client_manifest(t, manifest, client)),
            ExitScope::SingleRootPid { root_pid } => t.identity.pid == *root_pid,
        }
    };
    let mut selected: BTreeSet<_> = roots.iter().filter(|t| target_belongs_to_manifest(t, manifest)
        && scope_matches(t)
        && (!desktop_only
            || t.identity.executable.contains(".app/Contents/")
            || t.identity.executable.contains("/Application Support/Claude/claude-code/")))
        .map(|t| t.identity.pid).filter(|pid| !protected.contains(pid)).collect();
    loop {
        let before = selected.len();
        for p in round.identities.values() {
            if p.uid == round.uid && p.pid > 1 && !protected.contains(&p.pid)
                && selected.contains(&p.parent)
                && !managed_pids.contains(&p.pid)
                && !roots.iter().any(|t| t.identity.pid == p.pid && (!target_belongs_to_manifest(t, manifest) || !scope_matches(&t))) {
                selected.insert(p.pid);
            }
        }
        if before == selected.len() { break; }
    }
    if selected.len() > 128 { return Err(CoreError::new("process_exit_limit", "退出目标数量超过单次限制")); }
    let mut targets = Vec::new();
    for pid in selected {
        let expected = round.identities.get(&pid).ok_or_else(|| CoreError::new("process_identity_unavailable", "进程身份缺失"))?;
        let Some(process) = inspect(pid).or_else(|| {
            agent_watch_system::inspect_unlinked_process_identity(
                pid,
                expected.uid,
                expected.start_seconds,
                expected.start_microseconds,
                &expected.executable,
            )
        }) else {
            if agent_watch_system::is_process_definitely_dead(pid) { continue; }
            return Err(CoreError::new("process_identity_unavailable", "无法绑定当前进程身份"));
        };
        if process.uid != round.uid || process.start_seconds != expected.start_seconds
            || process.start_microseconds != expected.start_microseconds
            || process.executable_path != expected.executable {
            return Err(CoreError::new("process_identity_changed", "生成计划期间进程身份变化"));
        }
        targets.push(ExitTarget { process, desktop_main: roots.iter().any(|t|
            t.identity.pid == pid && t.kind.role() == ProcessRole::DesktopMain) });
    }
    targets.sort_by_key(|target| (!target.desktop_main, target.process.pid));
    Ok(ExitPlan { schema: 1, force: false, request_id: uuid::Uuid::new_v4().to_string(), family: family.into(),
        desktop_only, scope, uid: round.uid, created_at: native::now(), protected, targets })
}

pub fn execute<R: ReadRunner>(runner: &R, paths: &Paths, plan: &ExitPlan,
    request_appkit: impl FnMut(&ProcessKernelIdentity) -> Result<bool>) -> Result<ExitReceipt> {
    execute_with_inventory(plan, Duration::from_secs(15),
        || prepare_scoped(runner, paths, &plan.family, plan.desktop_only, plan.scope.clone(), None), request_appkit)
}

fn execute_with_inventory(plan: &ExitPlan, timeout: Duration,
    mut inventory: impl FnMut() -> Result<ExitPlan>,
    mut request_appkit: impl FnMut(&ProcessKernelIdentity) -> Result<bool>) -> Result<ExitReceipt> {
    let now = native::now();
    if plan.schema != 1 || uuid::Uuid::parse_str(&plan.request_id).is_err()
        || plan.uid != agent_watch_system::effective_uid() || plan.targets.len() > 128
        || !(0.0..=120.0).contains(&(now - plan.created_at))
        || plan.targets.iter().map(|t| t.process.pid).collect::<BTreeSet<_>>().len() != plan.targets.len()
        || plan.targets.iter().any(|t| t.process.uid != plan.uid || t.process.pid <= 1 || plan.protected.contains(&t.process.pid)) {
        return Err(CoreError::new("invalid_exit_plan", "退出计划无效或已过期，请重新核对"));
    }
    let fresh = inventory()?;
    let has_desktop_main = !plan.force && plan.targets.iter().any(|t| t.desktop_main);
    let results = if !has_desktop_main {
        execute_targets(&plan.targets, timeout, |target| {
            if !fresh.targets.iter().any(|t| same_process(&t.process, &target.process) && t.desktop_main == target.desktop_main) {
                return Ok(BoundSignalResult::IdentityChanged);
            }
            if plan.force {
                Ok(agent_watch_system::signal_bound_process(&target.process))
            } else if target.desktop_main {
                request_appkit(&target.process).map(|accepted|
                    if accepted { BoundSignalResult::Sent } else { BoundSignalResult::Failed })
            } else {
                Ok(agent_watch_system::terminate_bound_process(&target.process))
            }
        }, bound_lifetime_exited)
    } else {
        let overall_deadline = Instant::now() + timeout;
        let main_indices: Vec<usize> = plan.targets.iter().enumerate()
            .filter_map(|(i, t)| t.desktop_main.then_some(i))
            .collect();
        let non_main_indices: Vec<usize> = plan.targets.iter().enumerate()
            .filter_map(|(i, t)| (!t.desktop_main).then_some(i))
            .collect();
        let main_targets: Vec<ExitTarget> = main_indices.iter().map(|&i| plan.targets[i].clone()).collect();
        let main_budget = if non_main_indices.is_empty() {
            timeout
        } else {
            timeout.mul_f64(0.75).max(Duration::from_millis(20))
        };
        let main_results = execute_targets(&main_targets, main_budget, |target| {
            if !fresh.targets.iter().any(|t| same_process(&t.process, &target.process) && t.desktop_main == target.desktop_main) {
                return Ok(BoundSignalResult::IdentityChanged);
            }
            request_appkit(&target.process).map(|accepted|
                if accepted { BoundSignalResult::Sent } else { BoundSignalResult::Failed })
        }, bound_lifetime_exited);

        let all_mains_exited = main_results.iter().all(|r|
            matches!(r.process_state.as_str(), "already_exited" | "confirmed_exit_after_request"));

        let non_main_results = if non_main_indices.is_empty() {
            Vec::new()
        } else if !all_mains_exited {
            non_main_indices.iter().map(|&i| {
                let target = &plan.targets[i];
                let state = if bound_lifetime_exited(&target.process) {
                    "already_exited"
                } else {
                    "timeout"
                };
                ExitResult {
                    pid: target.process.pid,
                    process_state: state.into(),
                    request_sent_at: None,
                }
            }).collect()
        } else {
            let bundle_helper_pids: Vec<u32> = non_main_indices.iter()
                .map(|&i| &plan.targets[i])
                .filter(|t| t.process.executable_path.contains(".app/Contents/") && !bound_lifetime_exited(&t.process))
                .map(|t| t.process.pid)
                .collect();
            if !bundle_helper_pids.is_empty() {
                let drain_deadline = (Instant::now() + Duration::from_secs(2)).min(overall_deadline);
                wait_for_exits(bundle_helper_pids, drain_deadline, || {
                    non_main_indices.iter()
                        .map(|&i| &plan.targets[i])
                        .filter(|t| t.process.executable_path.contains(".app/Contents/"))
                        .all(|t| bound_lifetime_exited(&t.process))
                });
            }
            let non_main_targets: Vec<ExitTarget> = non_main_indices.iter().map(|&i| plan.targets[i].clone()).collect();
            let remaining_budget = overall_deadline.saturating_duration_since(Instant::now());
            execute_targets(&non_main_targets, remaining_budget, |target| {
                if !fresh.targets.iter().any(|t| same_process(&t.process, &target.process) && t.desktop_main == target.desktop_main) {
                    return Ok(BoundSignalResult::IdentityChanged);
                }
                Ok(agent_watch_system::terminate_bound_process(&target.process))
            }, bound_lifetime_exited)
        };

        let mut merged: Vec<Option<ExitResult>> = (0..plan.targets.len()).map(|_| None).collect();
        for (idx, res) in main_indices.into_iter().zip(main_results) {
            merged[idx] = Some(res);
        }
        for (idx, res) in non_main_indices.into_iter().zip(non_main_results) {
            merged[idx] = Some(res);
        }
        merged.into_iter().map(|r| r.expect("every target index populated")).collect()
    };
    // Never expand the authorized target set during execution; new roots are
    // reported here and keep account switching from copying an active profile.
    let after = inventory();
    let remaining = after.as_ref().map(|p| p.targets.iter()
        .filter(|t| !plan.protected.contains(&t.process.pid) && !bound_lifetime_exited(&t.process))
        .map(|t| t.process.pid).collect()).unwrap_or_default();
    Ok(receipt(plan, results, remaining, after.is_err()))
}

fn same_process(a: &ProcessKernelIdentity, b: &ProcessKernelIdentity) -> bool {
    a.pid == b.pid && a.uid == b.uid && a.start_seconds == b.start_seconds
        && a.start_microseconds == b.start_microseconds && a.audit_token == b.audit_token
        && a.executable_path == b.executable_path
}

/// A profile switch addresses one verified Desktop window. Its AppKit quit can
/// be cancelled by the user. Standalone CLIs and other editions are outside it.
pub(crate) fn quit_desktop_instance(expected: &agent_watch_core::processes::Identity,
    mut request_appkit: impl FnMut(&ProcessKernelIdentity) -> Result<bool>) -> Result<()> {
    let changed = || CoreError::new("target_identity_changed", "ChatGPT 实例已变化，未请求退出");
    let live = inspect_process_identity(expected.pid).ok_or_else(changed)?;
    if !expected.valid() || live.uid != agent_watch_system::effective_uid()
        || live.uid != expected.uid || live.start_seconds != expected.start_seconds
        || live.start_microseconds != expected.start_microseconds || live.executable_path != expected.executable {
        return Err(changed());
    }
    let descendants: Vec<ProcessKernelIdentity> =
        agent_watch_system::list_descendant_pids(&[live.pid], live.uid)
            .into_iter()
            .filter_map(inspect_process_identity)
            .filter(|child| child.uid == live.uid)
            .collect();
    let results = execute_targets(&[ExitTarget { process: live, desktop_main: true }], Duration::from_secs(15),
        |target| Ok(if request_appkit(&target.process)? { BoundSignalResult::Sent } else { BoundSignalResult::Failed }),
        bound_lifetime_exited);
    if matches!(results[0].process_state.as_str(), "already_exited" | "confirmed_exit_after_request") {
        let pending_pids: Vec<u32> = descendants
            .iter()
            .filter(|child| !bound_lifetime_exited(child))
            .map(|child| child.pid)
            .collect();
        if !pending_pids.is_empty() {
            wait_for_exits(pending_pids, Instant::now() + Duration::from_secs(3), || {
                descendants.iter().all(bound_lifetime_exited)
            });
        }
        let stragglers: Vec<ExitTarget> = descendants
            .into_iter()
            .filter(|child| !bound_lifetime_exited(child))
            .map(|process| ExitTarget { process, desktop_main: false })
            .collect();
        if !stragglers.is_empty() {
            let straggler_results = execute_targets(
                &stragglers,
                Duration::from_secs(3),
                |target| Ok(agent_watch_system::terminate_bound_process(&target.process)),
                bound_lifetime_exited,
            );
            if !straggler_results.iter().all(|r| {
                matches!(
                    r.process_state.as_str(),
                    "already_exited" | "confirmed_exit_after_request"
                )
            }) {
                return Err(CoreError::new(
                    "chatgpt_helper_exit_unconfirmed",
                    "ChatGPT / Codex 后台子进程尚未完全退出，为防止凭据数据库损坏已中止切换。",
                ));
            }
        }
        Ok(())
    } else {
        Err(CoreError::new("chatgpt_quit_unconfirmed", "ChatGPT 尚未退出。请处理桌面端的未保存提示后重试。"))
    }
}

fn execute_targets(targets: &[ExitTarget], timeout: Duration,
    mut request: impl FnMut(&ExitTarget) -> Result<BoundSignalResult>,
    exited: impl Fn(&ProcessKernelIdentity) -> bool) -> Vec<ExitResult> {
    let deadline = Instant::now() + timeout;
    let mut results: Vec<_> = targets.iter().map(|target| {
        let mut row = ExitResult { pid: target.process.pid, process_state: "already_exited".into(), request_sent_at: None };
        if !exited(&target.process) {
            row.process_state = match if Instant::now() < deadline { request(target) }
                else { Err(CoreError::new("exit_deadline", "退出请求已超时")) } {
                Ok(BoundSignalResult::Sent) => { row.request_sent_at = Some(native::now()); "timeout" },
                Ok(BoundSignalResult::AlreadyExited) => "already_exited",
                Ok(BoundSignalResult::IdentityChanged) => "identity_mismatch",
                Ok(BoundSignalResult::Failed) => "request_rejected",
                Err(_) => "request_unconfirmed",
            }.into();
        }
        row
    }).collect();
    let requested = targets.iter().zip(&results).filter_map(|(target, row)|
        row.request_sent_at.map(|_| target.process.pid)).collect();
    wait_for_exits(requested, deadline, || {
        let mut waiting = false;
        for (target, row) in targets.iter().zip(&mut results) {
            if row.request_sent_at.is_some() && row.process_state == "timeout" {
                if exited(&target.process) { row.process_state = "confirmed_exit_after_request".into(); }
                else { waiting = true; }
            }
        }
        !waiting
    });
    results
}

/// Register before inspecting completion so an exit in between cannot be lost.
/// A kernel notification only prompts the caller to verify the original lifetime.
pub(crate) fn wait_for_exits(pids: Vec<u32>, deadline: Instant, mut complete: impl FnMut() -> bool) {
    if pids.is_empty() { return; }
    let queue = agent_watch_system::process_events::ProcessEvents::new().ok();
    if let Some(events) = &queue {
        for pid in pids { let _ = events.watch_exit(pid); }
    }
    while !complete() && Instant::now() < deadline {
        if queue.as_ref().is_none_or(|events| events.wait(Some(deadline)).is_err()) {
            // If event registration is unavailable, do one final identity check
            // at the original deadline. It must never manufacture a receipt.
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

fn receipt(plan: &ExitPlan, results: Vec<ExitResult>, remaining: Vec<u32>, unavailable: bool) -> ExitReceipt {
    let complete = !unavailable && remaining.is_empty() && results.iter().all(|r|
        matches!(r.process_state.as_str(), "already_exited" | "confirmed_exit_after_request"));
    let code = if complete { "" } else if unavailable { "process_identity_unavailable" } else { "target_exit_unconfirmed" };
    let already = results.iter().filter(|r| r.process_state == "already_exited").count();
    let confirmed = results.iter().filter(|r| r.process_state == "confirmed_exit_after_request").count();
    let message = format!("请求前已退出 {already} 项，本次请求后确认退出 {confirmed} 项。{}",
        if complete { "目标已全部退出。" } else { "仍有进程运行或身份无法确认，未确认全部退出。" });
    ExitReceipt { schema: 1, request_id: plan.request_id.clone(), family: plan.family.clone(),
        complete, results, remaining, code: code.into(), message }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{accounts::{AccountOs, AccountStore}, storage::StateStore};
    use std::{fs, io::Read, path::PathBuf, process::{Child, Command, Stdio}};

    struct Owned(Child);
    impl Drop for Owned { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
    fn child(ignore_term: bool) -> (Owned, ExitTarget) {
        let command = if ignore_term { "trap '' TERM; printf 1; read value" } else { "printf 1; read value" };
        let mut child = Owned(Command::new("/bin/sh").args(["-c", command])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
        child.0.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        let process = inspect_process_identity(child.0.id()).unwrap();
        (child, ExitTarget { process, desktop_main: false })
    }
    fn make_plan(target: ExitTarget) -> ExitPlan {
        ExitPlan { schema: 1, force: false, request_id: uuid::Uuid::new_v4().to_string(), family: "claude".into(),
            desktop_only: false, scope: ExitScope::EntireFamily, uid: target.process.uid, created_at: native::now(),
            protected: BTreeSet::new(), targets: vec![target] }
    }
    fn normal(target: &ExitTarget) -> Result<BoundSignalResult> {
        Ok(agent_watch_system::terminate_bound_process(&target.process))
    }
    fn export(name: &str, plan: &ExitPlan, receipt: &ExitReceipt) {
        if let Some(dir) = std::env::var_os("CW_PHASE3_EVIDENCE_DIR") {
            fs::write(PathBuf::from(dir).join(name), serde_json::to_vec_pretty(
                &serde_json::json!({"plan":plan,"receipt":receipt})).unwrap()).unwrap();
        }
    }

    #[test]
    fn explicit_force_plan_terminates_a_term_ignoring_process_without_appkit() {
        use std::os::unix::process::ExitStatusExt;
        let (mut owned, target) = child(true);
        let mut plan = make_plan(target.clone());
        plan.force = true;
        let result = execute_with_inventory(&plan, Duration::from_secs(1), || Ok(plan.clone()),
            |_| panic!("explicit force cannot use normal AppKit termination")).unwrap();
        assert_eq!(result.results[0].process_state, "confirmed_exit_after_request");
        assert!(result.complete);
        assert_eq!(owned.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn normal_exit_distinguishes_prior_exit_confirmed_request_and_unconfirmed_timeout() {
        let (mut owned, target) = child(false);
        let plan = make_plan(target.clone());
        let result = execute_targets(&plan.targets, Duration::from_secs(1), normal, bound_lifetime_exited);
        assert_eq!(result[0].process_state, "confirmed_exit_after_request");
        assert!(result[0].request_sent_at.is_some());
        // Do not reap: the kernel's zombie/identity observation must suffice.
        assert!(bound_lifetime_exited(&target.process));
        let success = receipt(&plan, result, vec![], false);
        success.confirm().unwrap(); export("normal-exit.json", &plan, &success);
        let prior = execute_targets(&plan.targets, Duration::ZERO, |_| panic!("already exited: no request"), bound_lifetime_exited);
        assert_eq!(prior[0].process_state, "already_exited");
        assert!(prior[0].request_sent_at.is_none());
        export("prior-exit.json", &plan, &receipt(&plan, prior, vec![], false));
        owned.0.wait().unwrap();

        let (mut alive, target) = child(true);
        let plan = make_plan(target.clone());
        let timeout = execute_targets(&plan.targets, Duration::from_millis(40), normal, bound_lifetime_exited);
        assert_eq!(timeout[0].process_state, "timeout");
        assert!(timeout[0].request_sent_at.is_some());
        assert!(alive.0.try_wait().unwrap().is_none(), "normal exit cannot escalate to force");
        let failed = receipt(&plan, timeout, vec![target.process.pid], false);
        assert!(failed.confirm().is_err()); export("timeout-exit.json", &plan, &failed);

        let unknown = execute_targets(&plan.targets, Duration::ZERO, |_| panic!("expired budget"), |_| false);
        assert_eq!(unknown[0].process_state, "request_unconfirmed");
        assert!(!receipt(&plan, unknown, vec![], true).complete);
        let mut reused = target.clone(); reused.process.start_seconds -= 1;
        let prior = execute_targets(&[reused], Duration::ZERO, |_| panic!("reused PID cannot be signalled"), bound_lifetime_exited);
        assert_eq!(prior[0].process_state, "already_exited");
        let mut changed = target; changed.process.audit_token[7] ^= 1;
        let mismatch = execute_targets(&[changed], Duration::from_millis(40), normal, bound_lifetime_exited);
        assert_eq!(mismatch[0].process_state, "identity_mismatch");
        assert!(alive.0.try_wait().unwrap().is_none());
    }

    #[test]
    fn normal_exit_appkit_ack_is_not_exit_and_new_or_unknown_targets_block_completion() {
        let (_owned, mut target) = child(true);
        target.desktop_main = true;
        let plan = make_plan(target);
        let accepted = execute_with_inventory(&plan, Duration::from_millis(40), || Ok(plan.clone()), |_| Ok(true)).unwrap();
        assert!(!accepted.complete);
        assert_eq!(accepted.results[0].process_state, "timeout", "AppKit acknowledgement is not exit evidence");
        let mut empty = plan.clone(); empty.targets.clear();
        let appeared = execute_with_inventory(&empty, Duration::ZERO, || Ok(plan.clone()), |_| panic!("new target not authorized")).unwrap();
        assert!(!appeared.complete);
        assert_eq!(appeared.remaining, vec![plan.targets[0].process.pid]);
        let mut reads = 0;
        let unknown = execute_with_inventory(&empty, Duration::ZERO, || {
            reads += 1;
            if reads == 1 { Ok(empty.clone()) } else { Err(CoreError::new("unavailable", "fixture")) }
        }, |_| panic!("empty plan")).unwrap();
        assert!(!unknown.complete);
        assert_eq!(unknown.code, "process_identity_unavailable");
    }

    #[test]
    fn normal_exit_selection_preserves_manual_cli_and_account_desktop_scope() {
        use agent_watch_core::processes::{Identity, Kind, MatchEvidence};
        let uid = agent_watch_system::effective_uid();
        let row = |pid, parent, executable: &str| Identity { pid, parent, uid,
            executable: executable.into(), start_seconds: 100, start_microseconds: 1, start_stamp: String::new() };
        let identities = [row(10,1,"/fixture/Claude.app/Contents/MacOS/Claude"), row(11,10,"/fixture/helper"),
            row(20,1,"/fixture/claude-cli"), row(30,10,"/fixture/codex"), row(31,30,"/fixture/helper"),
            row(40,10,"/fixture/monitor"), Identity {uid:uid+1,..row(50,10,"/fixture/foreign")}];
        let targets = vec![Target {identity:identities[0].clone(),kind:Kind::ClaudeMain},
            Target {identity:identities[2].clone(),kind:Kind::ClaudeCode},
            Target {identity:identities[3].clone(),kind:Kind::CodexCli}];
        let mut round = ProcessRound { id:"fixture".into(),uid,
            match_evidence:targets.iter().map(|t|(t.identity.pid,MatchEvidence::direct(&t.identity,
                if t.kind == Kind::ClaudeMain { MatchReason::VerifiedBundle } else { MatchReason::KnownCliLayout }))).collect(),
            targets, identities:identities.into_iter().map(|p|(p.pid,p)).collect(), roles:serde_json::json!({}),
            unavailable:vec![],diagnostic_reasons:Default::default(),confirmed_exited_count:0,
            complete:true,observed_at:native::now(),discovery:None,system_processes:None };
        let inspect = |pid| { let p = &round.identities[&pid]; Some(ProcessKernelIdentity {pid,ppid:p.parent,
            uid:p.uid,start_seconds:p.start_seconds,start_microseconds:p.start_microseconds,
            executable_path:p.executable.clone(),audit_token:[0;8]}) };
        let manual = prepare_round(&round,"claude",false,BTreeSet::from([40]),inspect).unwrap();
        assert_eq!(manual.targets.iter().map(|t|t.process.pid).collect::<Vec<_>>(),vec![10,11,20]);
        let account = prepare_round(&round,"claude",true,BTreeSet::from([40]),inspect).unwrap();
        assert_eq!(account.targets.iter().map(|t|t.process.pid).collect::<Vec<_>>(),vec![10,11]);
        assert!(account.targets[0].desktop_main && !account.targets[1].desktop_main);
        round.complete = false;
        assert!(prepare_round(&round,"claude",false,BTreeSet::new(), |_| panic!("incomplete inventory")).is_err());
    }

    struct Root(PathBuf);
    impl Drop for Root { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    struct SwitchingOs { storage: StateStore, plan: ExitPlan }
    impl AccountOs for SwitchingOs {
        fn claude_version(&mut self) -> Result<Option<String>> { Ok(Some("fixture".into())) }
        fn preflight(&mut self) -> Result<()> { Ok(()) }
        fn quit_claude(&mut self) -> Result<()> {
            assert!(self.storage.lock("operation", None).is_err(), "AccountStore must already hold operation");
            execute_with_inventory(&self.plan, Duration::from_millis(80), || Ok(self.plan.clone()),
                |_| panic!("owned CLI does not use AppKit"))?.confirm()
        }
        fn claude_running(&mut self) -> Result<bool> { Ok(!bound_lifetime_exited(&self.plan.targets[0].process)) }
        fn launch_claude(&mut self) -> Result<()> { Ok(()) } // no actual AI launch
    }
    #[test]
    fn account_switch_holds_operation_once_and_copies_only_after_confirmed_exit() {
        for refuses in [false, true] {
            let root = Root(std::env::temp_dir().join(format!("cw-phase3-{}", uuid::Uuid::new_v4())));
            fs::create_dir(&root.0).unwrap();
            let storage = StateStore::new(Paths::new(&root.0).unwrap());
            fs::create_dir_all(storage.paths.active()).unwrap();
            fs::write(storage.paths.active().join("fixture.txt"), "original").unwrap();
            let (_owned, target) = child(refuses);
            let os = SwitchingOs { storage: storage.clone(), plan: make_plan(target) };
            let mut accounts = AccountStore::new(storage.clone(), os);
            let config = agent_watch_core::config::Config { verified_claude_versions: vec!["fixture".into()], ..Default::default() };
            let switched = accounts.switch("B", &config, false);
            if refuses {
                assert_eq!(switched.unwrap_err().code, "target_exit_unconfirmed");
                assert_eq!(fs::read_to_string(storage.paths.active().join("fixture.txt")).unwrap(), "original");
                assert!(!storage.paths.journal().exists(), "no transaction or copy before exit confirmation");
            } else { assert_eq!(switched.unwrap().current, "B"); }
            assert!(storage.lock("operation", None).is_ok(), "transaction releases its lock");
        }
    }
}

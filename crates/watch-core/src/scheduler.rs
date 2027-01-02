#![forbid(unsafe_code)]

//! Microkernel 11-Phase Feature Scheduler, Same-Purpose Fact Deduplication, and
//! Multi-Session Concurrency / Shared-Data-Domain Rules (§1.3, §2.3, §5.1–§5.3).
//!
//! Pure scheduling and session concurrency rules: zero I/O, zero clocks, zero product-name branches.

use crate::agent_registry::{AgentClientManifest, AgentManifest, ClientRole, NativeCapability};
use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::microkernel_catalog::{
    CatalogRegistry, FeatureApplicability, FeatureDeclaration, LifecyclePhase, PolicyValue,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical fact kinds requested by vertical features during preflight, launch, runtime, or switch (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactKind {
    ProcessInventory,
    ClientVersion,
    ClientLanguage,
    SystemLocation,
    BrowserLocation,
    Ipv6State,
    ProxyRoutingTable,
    ControlledEgress,
    DnsExit,
    WebRtcStun,
    AccountLiveIdentity,
    ArchiveEnvironmentPassport,
}

impl FactKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessInventory => "process_inventory",
            Self::ClientVersion => "client_version",
            Self::ClientLanguage => "client_language",
            Self::SystemLocation => "system_location",
            Self::BrowserLocation => "browser_location",
            Self::Ipv6State => "ipv6_state",
            Self::ProxyRoutingTable => "proxy_routing_table",
            Self::ControlledEgress => "controlled_egress",
            Self::DnsExit => "dns_exit",
            Self::WebRtcStun => "webrtc_stun",
            Self::AccountLiveIdentity => "account_live_identity",
            Self::ArchiveEnvironmentPassport => "archive_environment_passport",
        }
    }

    /// Environment audit rows (`audit::CHECKS`) that carry the verdict for this fact.
    /// Facts without audit rows are observed by their owning service instead.
    pub const fn audit_row_ids(self) -> &'static [&'static str] {
        match self {
            Self::SystemLocation => &["location"],
            Self::BrowserLocation => &["browser_location"],
            Self::Ipv6State => &["ipv6"],
            Self::ClientLanguage => &["language"],
            Self::ProxyRoutingTable => &["proxy", "tun", "routing"],
            Self::ControlledEgress => &["egress", "ip_history", "asn"],
            Self::DnsExit => &["dns"],
            Self::WebRtcStun => &["stun"],
            Self::ProcessInventory
            | Self::ClientVersion
            | Self::AccountLiveIdentity
            | Self::ArchiveEnvironmentPassport => &[],
        }
    }

    /// Facts whose validity is bound to one archive; evidence without an archive scope cannot satisfy them.
    pub const fn archive_scoped(self) -> bool {
        matches!(self, Self::AccountLiveIdentity | Self::ArchiveEnvironmentPassport)
    }

    /// Facts whose validity in runtime/anomaly phases requires a concrete running client instance identity
    /// and generation, rather than substituting a requested launch target (R52).
    pub const fn instance_scoped(self) -> bool {
        matches!(self, Self::ProcessInventory | Self::AccountLiveIdentity)
    }
}

/// The service purpose fixes which observations may grant authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhasePurpose {
    LaunchRequirementsPreview,
    LaunchAdmission,
    RuntimeSupervision,
    SwitchAdmission,
    AnomalyResponse,
    Recovery,
    Retirement,
}

impl PhasePurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LaunchRequirementsPreview => "launch_requirements_preview",
            Self::LaunchAdmission => "launch_admission",
            Self::RuntimeSupervision => "runtime_supervision",
            Self::SwitchAdmission => "switch_admission",
            Self::AnomalyResponse => "anomaly_response",
            Self::Recovery => "recovery",
            Self::Retirement => "retirement",
        }
    }

    pub const fn requires_authority(self) -> bool {
        !matches!(self, Self::LaunchRequirementsPreview)
    }

    fn permits_phase(self, phase: LifecyclePhase) -> bool {
        matches!((self, phase),
            (Self::LaunchRequirementsPreview, LifecyclePhase::Preflight)
            | (Self::LaunchAdmission, LifecyclePhase::Preflight | LifecyclePhase::Launch)
            | (Self::RuntimeSupervision, LifecyclePhase::Runtime)
            | (Self::SwitchAdmission, LifecyclePhase::Switch)
            | (Self::AnomalyResponse, LifecyclePhase::Anomaly)
            | (Self::Recovery, LifecyclePhase::Recover)
            | (Self::Retirement, LifecyclePhase::Retire))
    }
}

impl std::str::FromStr for PhasePurpose {
    type Err = CoreError;

    fn from_str(purpose: &str) -> Result<Self> {
        match purpose {
            "launch_requirements_preview" => Ok(Self::LaunchRequirementsPreview),
            "launch_admission" => Ok(Self::LaunchAdmission),
            "runtime_supervision" => Ok(Self::RuntimeSupervision),
            "switch_admission" => Ok(Self::SwitchAdmission),
            "anomaly_response" => Ok(Self::AnomalyResponse),
            "recovery" => Ok(Self::Recovery),
            "retirement" => Ok(Self::Retirement),
            _ => Err(CoreError::new("invalid_phase_purpose", "未注册的阶段执行用途")),
        }
    }
}

/// Canonical lifecycle of one scheduled feature task and its receipt (R42).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseTaskStatus {
    Planned,
    Scheduled,
    FactAcquired,
    Adjudicated,
    Authorized,
    Executed,
    Verified,
    PartialSuccess,
    Failed,
    RecoveryRequired,
    NotApplicable,
    Delegated,
    PendingEvidence,
    DiagnosticDegraded,
}

impl PhaseTaskStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Scheduled => "scheduled",
            Self::FactAcquired => "fact_acquired",
            Self::Adjudicated => "adjudicated",
            Self::Authorized => "authorized",
            Self::Executed => "executed",
            Self::Verified => "verified",
            Self::PartialSuccess => "partial_success",
            Self::Failed => "failed",
            Self::RecoveryRequired => "recovery_required",
            Self::NotApplicable => "not_applicable",
            Self::Delegated => "delegated",
            Self::PendingEvidence => "pending_evidence",
            Self::DiagnosticDegraded => "diagnostic_degraded",
        }
    }

    /// Whether downstream dependents may proceed after this receipt.
    pub const fn permits_dependents(self) -> bool {
        matches!(
            self,
            Self::Authorized
                | Self::Executed
                | Self::Verified
                | Self::PartialSuccess
                | Self::NotApplicable
        )
    }
}

impl PartialEq<&str> for PhaseTaskStatus {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Identity of one observation: the same fact kind for another archive, client instance,
/// resource or purpose is a different fact and is never reused (R42).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopedFactKey {
    pub fact_kind: FactKind,
    pub agent_id: String,
    pub archive_id: Option<String>,
    pub client_instance_id: Option<String>,
    pub resource_scope: String,
    pub purpose: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ScopedFactResult {
    Observed { payload: serde_json::Value },
    Missing { reason: String },
    Unreadable { reason: String },
}

/// One scoped observation with its real sampling time; executors must not re-stamp it (R42).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopedFactEnvelope {
    pub fact_kind: FactKind,
    pub agent_id: String,
    pub archive_id: Option<String>,
    pub client_instance_id: Option<String>,
    pub resource_scope: String,
    pub purpose: String,
    pub observed_at_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
    pub generation: u64,
    pub source: String,
    pub grants_authority: bool,
    pub result: ScopedFactResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactUsability {
    Fresh,
    Missing,
    Unreadable,
    Stale,
    CrossScope,
    DisplayOnly,
}

impl FactUsability {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Fresh => "fact_fresh",
            Self::Missing => "pending_evidence",
            Self::Unreadable => "evidence_unreadable",
            Self::Stale => "stale_evidence",
            Self::CrossScope => "cross_scope_evidence",
            Self::DisplayOnly => "display_receipt_not_authority",
        }
    }
}

/// Clock skew tolerated between the sampler and the executor before a sample counts as future-dated.
const FACT_FUTURE_SKEW_MS: i64 = 5_000;

impl ScopedFactEnvelope {
    pub fn key(&self) -> ScopedFactKey {
        ScopedFactKey {
            fact_kind: self.fact_kind,
            agent_id: self.agent_id.clone(),
            archive_id: self.archive_id.clone(),
            client_instance_id: self.client_instance_id.clone(),
            resource_scope: self.resource_scope.clone(),
            purpose: self.purpose.clone(),
        }
    }

    /// Decides whether this observation may serve `requested` at `now_ms`.
    pub fn usability_for(&self, requested: &ScopedFactKey, now_ms: i64) -> FactUsability {
        let requested_purpose = requested.purpose.parse::<PhasePurpose>();
        if requested_purpose.is_err() || self.purpose.parse::<PhasePurpose>().is_err() {
            return FactUsability::CrossScope;
        }
        let permits_purpose = self.purpose == requested.purpose
            || (self.purpose == "launch_admission" && requested.purpose == "launch_requirements_preview");
        if self.fact_kind != requested.fact_kind
            || self.agent_id != requested.agent_id
            || !permits_purpose
            || self.resource_scope != requested.resource_scope
            || self.archive_id != requested.archive_id
            || self.client_instance_id != requested.client_instance_id
        {
            return FactUsability::CrossScope;
        }
        match self.result {
            ScopedFactResult::Missing { .. } => return FactUsability::Missing,
            ScopedFactResult::Unreadable { .. } => return FactUsability::Unreadable,
            ScopedFactResult::Observed { .. } => {}
        }
        if requested_purpose.map_or(true, PhasePurpose::requires_authority) && !self.grants_authority {
            return FactUsability::DisplayOnly;
        }
        match (self.observed_at_ms, self.valid_until_ms) {
            (Some(observed), Some(valid_until))
                if observed > 0 && valid_until >= observed
                    && observed <= now_ms.saturating_add(FACT_FUTURE_SKEW_MS)
                    && now_ms <= valid_until =>
            {
                FactUsability::Fresh
            }
            _ => FactUsability::Stale,
        }
    }
}

/// Verdict of one fact against its audit rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum FactAdjudication {
    Pass { rows: Vec<String> },
    Warn { rows: Vec<String> },
    Fail { row: String, detail: String },
    Pending { code: String, detail: String },
    NotEvaluated,
}

/// Pure rule: adjudicates the audit rows owned by `envelope.fact_kind`. A hard requirement turns
/// unknown or absent rows into `Pending`; a required failing row is `Fail`.
pub fn adjudicate_fact_rows(
    envelope: &ScopedFactEnvelope,
    usability: FactUsability,
    hard_blocking: bool,
) -> FactAdjudication {
    if usability != FactUsability::Fresh {
        return FactAdjudication::Pending {
            code: usability.code().to_owned(),
            detail: format!("{} 证据不可用于本次用途", envelope.fact_kind.as_str()),
        };
    }
    let ScopedFactResult::Observed { payload } = &envelope.result else {
        return FactAdjudication::Pending {
            code: FactUsability::Missing.code().to_owned(),
            detail: format!("{} 缺少观测值", envelope.fact_kind.as_str()),
        };
    };
    let wanted = envelope.fact_kind.audit_row_ids();
    let rows: Vec<&serde_json::Value> = payload
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|r| {
                    r.get("id")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|id| wanted.contains(&id))
                })
                .collect()
        })
        .unwrap_or_default();
    if rows.is_empty() {
        return if hard_blocking && !wanted.is_empty() {
            FactAdjudication::Pending {
                code: "fact_row_missing".into(),
                detail: format!("环境核验缺少 {} 对应的检查行", envelope.fact_kind.as_str()),
            }
        } else {
            FactAdjudication::NotEvaluated
        };
    }
    let mut passed = Vec::new();
    let mut warned = Vec::new();
    for row in rows {
        let id = row["id"].as_str().unwrap_or_default().to_owned();
        let required = hard_blocking || row["required"].as_bool().unwrap_or(false);
        let detail = row["detail"].as_str().unwrap_or_default().to_owned();
        match (row["state"].as_str().unwrap_or("unknown"), required) {
            ("ok", _) => passed.push(id),
            ("fail", true) => return FactAdjudication::Fail { row: id, detail },
            ("unknown", true) => {
                return FactAdjudication::Pending {
                    code: "fact_state_unknown".into(),
                    detail: format!("检查行 {id} 结果未知：{detail}"),
                }
            }
            _ => warned.push(id),
        }
    }
    if warned.is_empty() {
        FactAdjudication::Pass { rows: passed }
    } else {
        FactAdjudication::Warn { rows: warned }
    }
}

/// Deduplicated fact requirement key within `(target, phase, purpose)` (§5.1 step 2, §5.2).
/// Display observations (`grants_launch_permission == false`) never satisfy `launch_admission`
/// or `runtime_supervision` purposes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeduplicatedFactRequest {
    pub fact_kind: FactKind,
    pub purpose: PhasePurpose,
    pub max_age_secs: u64,
    pub required_by_features: Vec<String>,
    pub hard_required_by_features: Vec<String>,
    pub hard_blocking: bool,
}

/// One deterministically ordered feature task in a `PhaseExecutionPlan` (§5.1 step 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledFeatureTask {
    pub operation_id: String,
    pub stage_layer: usize,
    pub feature_id: String,
    pub owner_service: String,
    pub phase: LifecyclePhase,
    pub agent_id: String,
    pub client_id: Option<String>,
    pub purpose: PhasePurpose,
    pub dependencies: Vec<String>,
    pub rule_ids: Vec<String>,
    pub policy_values: BTreeMap<String, PolicyValue>,
    pub required_receipts: Vec<String>,
}

impl ScheduledFeatureTask {
    pub fn verify_service_receipts(&self, verified: &[String]) -> Result<()> {
        if let Some(missing) = self.required_receipts.iter().find(|receipt| !verified.contains(receipt)) {
            return Err(CoreError::new(
                "missing_required_service_receipt",
                &format!("公共功能 {} 缺少完成回执 {missing}", self.feature_id),
            ));
        }
        Ok(())
    }
}

pub fn verify_phase_service_receipts(
    plan: &PhaseExecutionPlan, owner_service: &str, verified: &[String],
) -> Result<()> {
    for task in plan.tasks.iter().filter(|task| task.owner_service == owner_service) {
        task.verify_service_receipts(verified)?;
    }
    Ok(())
}

/// Verifies every required service receipt across ALL scheduled tasks in `plan` (regardless of
/// `owner_service`), returning `missing_required_service_receipt` if any feature's receipt is
/// absent (R69).
pub fn verify_all_plan_service_receipts(
    plan: &PhaseExecutionPlan,
    verified: &[String],
) -> Result<()> {
    for task in &plan.tasks {
        task.verify_service_receipts(verified)?;
    }
    Ok(())
}

/// Complete phase execution plan produced by `build_phase_execution_plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseExecutionPlan {
    pub catalog_revision: String,
    pub operation_id: String,
    pub agent_id: String,
    pub client_id: Option<String>,
    pub phase: LifecyclePhase,
    pub purpose: PhasePurpose,
    pub tasks: Vec<ScheduledFeatureTask>,
    pub deduplicated_facts: Vec<DeduplicatedFactRequest>,
}

/// Builds a deterministic, topologically layered, registration-order-independent execution plan
/// for `(agent_id, client_id, phase, purpose)` (§5.1, T16, T39).
pub fn build_phase_execution_plan(
    catalog: &CatalogRegistry,
    config: &Config,
    raw_agent: &str,
    raw_client: Option<&str>,
    phase: LifecyclePhase,
    operation_id: &str,
    purpose: &str,
) -> Result<PhaseExecutionPlan> {
    let purpose = purpose.parse::<PhasePurpose>()?;
    if !purpose.permits_phase(phase) {
        return Err(CoreError::new("phase_purpose_mismatch", "阶段与执行用途不一致"));
    }
    let (agent, client_opt) = catalog.resolve_target(Some(raw_agent), raw_client, false)?;

    // 1. Filter features that participate in `phase` and apply to `(agent, client_opt)`
    let mut applicable: BTreeMap<&str, &FeatureDeclaration> = BTreeMap::new();
    for feat in catalog.features() {
        if !feat.phases.contains(&phase) {
            continue;
        }
        let app = catalog.evaluate_feature_applicability(agent, feat);
        let client_covered = match &app {
            FeatureApplicability::Supported { affected_clients }
            | FeatureApplicability::Required { affected_clients }
            | FeatureApplicability::PerAccountVerified { affected_clients }
            | FeatureApplicability::WarnOnly {
                affected_clients, ..
            } => match client_opt {
                Some(cl) => affected_clients.iter().any(|c| c == cl.client_id),
                None => !affected_clients.is_empty(),
            },
            FeatureApplicability::Unsupported { .. }
            | FeatureApplicability::NotApplicable { .. } => false,
        };
        if client_covered {
            applicable.insert(feat.feature_id, feat);
        }
    }

    // 2. Compute deterministic topological depth (`stage_layer`) sorted by `feature_id` within each layer
    let mut depth_memo: BTreeMap<&str, usize> = BTreeMap::new();
    fn depth_of<'a>(
        fid: &'a str,
        applicable: &BTreeMap<&'a str, &'a FeatureDeclaration>,
        memo: &mut BTreeMap<&'a str, usize>,
    ) -> usize {
        if let Some(&d) = memo.get(fid) {
            return d;
        }
        let d = applicable
            .get(fid)
            .map(|f| {
                f.depends_on_features
                    .iter()
                    .filter(|&&dep| applicable.contains_key(dep))
                    .map(|&dep| depth_of(dep, applicable, memo) + 1)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        memo.insert(fid, d);
        d
    }

    let mut ordered_fids: Vec<&str> = applicable.keys().copied().collect();
    for &fid in &ordered_fids {
        let _ = depth_of(fid, &applicable, &mut depth_memo);
    }
    ordered_fids.sort_by(|a, b| {
        depth_memo
            .get(a)
            .cmp(&depth_memo.get(b))
            .then_with(|| a.cmp(b))
    });

    // 3. Build tasks and deduplicate fact requests for `(phase, purpose)`
    let mut tasks = Vec::with_capacity(ordered_fids.len());
    struct FactRequirements {
        max_age_secs: u64,
        features: BTreeSet<String>,
        hard_features: BTreeSet<String>,
    }
    let mut fact_map: BTreeMap<FactKind, FactRequirements> = BTreeMap::new();

    for fid in ordered_fids {
        let feat = applicable[fid];
        let layer = depth_memo.get(fid).copied().unwrap_or(0);
        let mut policy_values = BTreeMap::new();
        for &pid in feat.policy_ids {
            if let Some(val) = config.effective_cell_value_in(catalog, agent.id, pid) {
                policy_values.insert(pid.to_owned(), val);
            }
        }
        let deps: Vec<String> = feat
            .depends_on_features
            .iter()
            .filter(|&&d| applicable.contains_key(d))
            .map(|&d| d.to_owned())
            .collect();

        for need in feat.facts.iter().filter(|need| need.phases.contains(&phase)) {
            let hard = match need.policy {
                Some(id) => {
                    let policy = catalog.policy(id).ok_or_else(|| {
                        CoreError::new("missing_feature_fact_policy", &format!("{} 缺少事实要求所用策略 {id}", feat.feature_id))
                    })?;
                    if !matches!(
                        &policy.domain,
                        crate::microkernel_catalog::PolicyValueDomain::Boolean
                    ) {
                        return Err(CoreError::new("invalid_feature_fact_policy", "事实门禁必须引用布尔策略"));
                    }
                    if !catalog.evaluate_cell_applicability(agent, policy).is_editable() {
                        false
                    } else {
                        policy_values.get(id).unwrap_or(&policy.unset_effective_fallback).as_bool()
                            .ok_or_else(|| CoreError::new("invalid_feature_fact_policy", "事实门禁缺少有效布尔值"))?
                    }
                },
                None => true,
            };
            if !hard && need.optional_without_policy_in != Some(phase) {
                continue;
            }
            let fk = need.kind;
            let ttl = need.max_age_secs;
            let entry = fact_map
                .entry(fk)
                .or_insert_with(|| FactRequirements {
                    max_age_secs: ttl, features: BTreeSet::new(), hard_features: BTreeSet::new(),
                });
            entry.max_age_secs = entry.max_age_secs.min(ttl);
            entry.features.insert(feat.feature_id.to_owned());
            if hard { entry.hard_features.insert(feat.feature_id.to_owned()); }
        }

        tasks.push(ScheduledFeatureTask {
            operation_id: operation_id.to_owned(),
            stage_layer: layer,
            feature_id: feat.feature_id.to_owned(),
            owner_service: feat.owner_service.to_owned(),
            phase,
            agent_id: agent.id.to_owned(),
            client_id: client_opt.map(|c| c.client_id.to_owned()),
            purpose,
            dependencies: deps,
            rule_ids: feat.rule_ids.iter().map(|s| (*s).to_owned()).collect(),
            policy_values,
            required_receipts: feat.service_receipts.iter()
                .filter(|requirement| requirement.phase == phase)
                .flat_map(|requirement| requirement.receipts.iter().map(|id| (*id).to_owned()))
                .collect(),
        });
    }

    let deduplicated_facts = fact_map
        .into_iter()
        .map(|(fact_kind, requirements)| DeduplicatedFactRequest {
            fact_kind,
            purpose,
            max_age_secs: requirements.max_age_secs,
            required_by_features: requirements.features.into_iter().collect(),
            hard_blocking: !requirements.hard_features.is_empty(),
            hard_required_by_features: requirements.hard_features.into_iter().collect(),
        })
        .collect();

    Ok(PhaseExecutionPlan {
        catalog_revision: catalog.catalog_revision().to_owned(),
        operation_id: operation_id.to_owned(),
        agent_id: agent.id.to_owned(),
        client_id: client_opt.map(|c| c.client_id.to_owned()),
        phase,
        purpose,
        tasks,
        deduplicated_facts,
    })
}

/// Represents one active concurrent client session (`Desktop A + CLI B + CLI C + Web D`) (§1.3, §5.3, §7.1, §8.4, R23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrentClientSession {
    pub session_id: String,
    pub agent_id: String,
    pub client_id: String,
    pub role: ClientRole,
    pub slot_id: Option<String>,
    pub archive_id: Option<String>,
    pub environment_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_domain: Option<String>,
    pub tunnel_id: String,
    pub pids: Vec<u32>,
}

/// Validates whether a new `(client, archive_id)` session can run concurrently alongside
/// `existing_sessions` of the same `AgentManifest` under `config` (§1.3, §3.3, §5.3, T17).
pub fn validate_concurrent_session_admission(
    catalog: &CatalogRegistry,
    config: &Config,
    agent: &AgentManifest,
    target_client: &AgentClientManifest,
    target_archive_id: Option<&str>,
    existing_sessions: &[ConcurrentClientSession],
) -> Result<()> {
    let same_agent_sessions: Vec<&ConcurrentClientSession> = existing_sessions
        .iter()
        .filter(|s| s.agent_id == agent.id)
        .collect();
    if same_agent_sessions.is_empty() {
        return Ok(());
    }

    // 1. Check `require_same_account` policy when both GUI and CLI are active
    let require_same = config.effective_bool_policy_in(catalog, agent.id, "require_same_account");
    if require_same {
        if let Some(req_arc) = target_archive_id {
            for active in &same_agent_sessions {
                if matches!(
                    (target_client.role, active.role),
                    (ClientRole::Desktop | ClientRole::Ide, ClientRole::Cli)
                        | (ClientRole::Cli, ClientRole::Desktop | ClientRole::Ide)
                ) {
                    if let Some(ref act_arc) = active.archive_id {
                        if act_arc != req_arc {
                            return Err(CoreError::new(
                                "same_account_policy_violation",
                                &format!(
                                    "产品 {} 当前已勾选“桌面与 CLI 同号”，拒绝同时运行不同归档账号 ({act_arc} vs {req_arc})",
                                    agent.id
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. Check physical `shared_data_domain` isolation boundary EVEN WHEN `require_same_account == false` (§3.3)!
    // Two clients sharing live disk credentials (without `IsolatedConcurrentCli` or `ControlledWebContainer`)
    // cannot safely run distinct archives concurrently.
    let target_is_isolated = target_client.role == ClientRole::Web
        && target_client
            .capabilities
            .contains(&NativeCapability::ControlledWebContainer)
        || (target_client.role == ClientRole::Cli
            && target_client
                .capabilities
                .contains(&NativeCapability::IsolatedConcurrentCli));

    if !target_is_isolated {
        if let (Some(target_domain), Some(req_arc)) =
            (target_client.shared_data_domain, target_archive_id)
        {
            for active in &same_agent_sessions {
                let Some(active_client) = agent
                    .clients
                    .iter()
                    .find(|c| c.client_id == active.client_id)
                else {
                    continue;
                };
                let active_is_isolated = active_client.role == ClientRole::Web
                    && active_client
                        .capabilities
                        .contains(&NativeCapability::ControlledWebContainer)
                    || (active_client.role == ClientRole::Cli
                        && active_client
                            .capabilities
                            .contains(&NativeCapability::IsolatedConcurrentCli));
                if !active_is_isolated
                    && active_client.shared_data_domain == Some(target_domain)
                    && active.archive_id.as_deref().is_some_and(|a| a != req_arc)
                {
                    return Err(CoreError::new(
                        "shared_data_domain_conflict",
                        &format!(
                            "客户端 {} 与活动会话 {} 共享本地资料域 '{}'，物理上不支持不同账号并发运行",
                            target_client.client_id, active.session_id, target_domain
                        ),
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Computes which concurrent sessions are invalidated when a specific archive's dedicated
/// environment fails vs when a shared tunnel fails, and rejects deleting an archive still
/// occupied by a live session (§1.3, §2.3, T17, T22).
pub fn sessions_impacted_by_archive_environment_drift(
    sessions: &[ConcurrentClientSession],
    drifted_archive_id: &str,
) -> Vec<String> {
    sessions
        .iter()
        .filter(|s| s.archive_id.as_deref() == Some(drifted_archive_id))
        .map(|s| s.session_id.clone())
        .collect()
}

pub fn sessions_impacted_by_shared_tunnel_failure(
    sessions: &[ConcurrentClientSession],
    failed_tunnel_id: &str,
) -> Vec<String> {
    sessions
        .iter()
        .filter(|s| s.tunnel_id == failed_tunnel_id)
        .map(|s| s.session_id.clone())
        .collect()
}

pub fn ensure_archive_not_occupied_before_delete(
    sessions: &[ConcurrentClientSession],
    archive_id: &str,
) -> Result<()> {
    let holders: Vec<&str> = sessions
        .iter()
        .filter(|s| s.archive_id.as_deref() == Some(archive_id))
        .map(|s| s.session_id.as_str())
        .collect();
    if !holders.is_empty() {
        return Err(CoreError::new(
            "archive_in_use_by_active_session",
            &format!(
                "归档 {archive_id} 仍被活动会话 [{}] 占用，请先结束相关终端或窗口后再删除",
                holders.join(", ")
            ),
        ));
    }
    Ok(())
}

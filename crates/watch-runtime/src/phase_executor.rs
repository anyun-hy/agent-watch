#![forbid(unsafe_code)]

//! Microkernel phase executor (`watch-runtime::phase_executor`, R41–R43).
//!
//! Runs a pure `watch-core::scheduler::PhaseExecutionPlan` against the vertical feature handlers.
//! Facts are carried as `ScopedFactEnvelope`s keyed by `(kind, agent, archive, client instance,
//! resource, purpose)` with their real sampling time; an envelope for another scope, an expired
//! one or a display-only receipt never satisfies an authoritative purpose. Every handler reads
//! real evidence or calls the owning service, and answers with a canonical `PhaseTaskStatus`.
//! Automatic protection stays with `ChannelSupervisor`: runtime anomaly work is delegated to it.

use crate::{
    account_engine::{AccountAdapterRegistry, UnifiedSlotEngine},
    slot_passport_store,
    storage::StateStore,
};
use agent_watch_core::{
    agent_registry::ClientRole,
    config::Config,
    error::{CoreError, Result},
    microkernel_catalog::{CatalogRegistry, FeatureSupportMode, LifecyclePhase},
    processes::LaunchTarget,
    scheduler::{
        adjudicate_fact_rows, build_phase_execution_plan,
        validate_concurrent_session_admission, FactAdjudication, FactKind, FactUsability,
        PhaseExecutionPlan, PhasePurpose, PhaseTaskStatus, ScheduledFeatureTask, ScopedFactEnvelope,
        ScopedFactKey, ScopedFactResult,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Runtime context supplied to `execute_scheduled_phase_plan`.
pub struct PhaseExecutionContext<'a> {
    pub store: &'a StateStore,
    pub catalog: &'a CatalogRegistry,
    pub account_adapters: &'a AccountAdapterRegistry,
    pub config: &'a Config,
    pub launch_target: Option<LaunchTarget>,
    pub target_slot: Option<&'a str>,
    pub target_archive_id: Option<&'a str>,
    pub client_instance_id: Option<&'a str>,
    pub expected_fact_generation: Option<u64>,
    pub sampled_facts: &'a [ScopedFactEnvelope],
    pub switching_in_place: bool,
    pub check_active_slot_consistency: bool,
    pub audit_evidence: Option<&'a Value>,
    pub egress_evidence: Option<&'a Value>,
    pub now_secs: f64,
}

/// Scoped facts acquired once for one plan; lookups are always made with the plan's own scope.
#[derive(Debug, Clone, Default)]
pub struct PhaseFactSet {
    agent_id: String,
    archive_id: Option<String>,
    client_instance_id: Option<String>,
    purpose: String,
    now_ms: i64,
    expected_generation: Option<u64>,
    max_ages: BTreeMap<FactKind, u64>,
    envelopes: BTreeMap<ScopedFactKey, ScopedFactEnvelope>,
    required_by: BTreeMap<FactKind, (Vec<String>, Vec<String>)>,
}

impl PhaseFactSet {
    pub fn new(
        agent_id: &str,
        archive_id: Option<&str>,
        client_instance_id: Option<&str>,
        purpose: &str,
        now_ms: i64,
    ) -> Self {
        Self {
            agent_id: agent_id.to_owned(),
            archive_id: archive_id.map(str::to_owned),
            client_instance_id: client_instance_id.map(str::to_owned),
            purpose: purpose.to_owned(),
            now_ms,
            ..Self::default()
        }
    }

    pub fn key_for(&self, kind: FactKind) -> ScopedFactKey {
        ScopedFactKey {
            fact_kind: kind,
            agent_id: self.agent_id.clone(),
            archive_id: kind.archive_scoped().then(|| self.archive_id.clone()).flatten(),
            client_instance_id: if instance_scoped(kind) { self.client_instance_id.clone() } else { None },
            resource_scope: resource_scope_for(kind).to_owned(),
            purpose: self.purpose.clone(),
        }
    }

    pub fn insert(&mut self, envelope: ScopedFactEnvelope) {
        self.envelopes.insert(envelope.key(), envelope);
    }

    pub fn require(&mut self, kind: FactKind, features: &[String], hard_features: &[String]) {
        let entry = self.required_by.entry(kind).or_default();
        entry.0.extend(features.iter().cloned());
        entry.1.extend(hard_features.iter().cloned());
    }

    /// Envelope for `kind` in this plan's scope, with its usability. A stored envelope from
    /// another scope is reported as `CrossScope`, never silently reused.
    pub fn get(&self, kind: FactKind) -> Option<(&ScopedFactEnvelope, FactUsability)> {
        let key = self.key_for(kind);
        let usable = |env: &ScopedFactEnvelope| {
            let usability = env.usability_for(&key, self.now_ms);
            if usability != FactUsability::Fresh {
                return usability;
            }
            if matches!(self.purpose.parse(), Ok(PhasePurpose::RuntimeSupervision | PhasePurpose::AnomalyResponse))
                && instance_scoped(kind) && (key.client_instance_id.is_none() || self.expected_generation.is_none())
            {
                return FactUsability::CrossScope;
            }
            if self.expected_generation.is_some_and(|expected| expected != env.generation) {
                return FactUsability::Stale;
            }
            if self.max_ages.get(&kind).is_some_and(|seconds| {
                let max_age_ms = i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
                env.observed_at_ms.is_none_or(|observed| self.now_ms.saturating_sub(observed) > max_age_ms)
            }) {
                return FactUsability::Stale;
            }
            FactUsability::Fresh
        };
        self.envelopes.values().filter(|env| env.fact_kind == kind)
            .max_by_key(|env| (usable(env) == FactUsability::Fresh, env.key() == key, env.observed_at_ms))
            .map(|env| (env, usable(env)))
    }

    pub fn is_hard_for(&self, kind: FactKind, feature_id: &str) -> bool {
        self.required_by.get(&kind).is_some_and(|(_, hard)| hard.iter().any(|id| id == feature_id))
    }

    pub fn kinds_for_feature(&self, feature_id: &str) -> Vec<FactKind> {
        self.required_by
            .iter()
            .filter(|(_, (feats, _))| feats.iter().any(|f| f == feature_id))
            .map(|(kind, _)| *kind)
            .collect()
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn envelopes(&self) -> impl Iterator<Item = &ScopedFactEnvelope> {
        self.envelopes.values()
    }
}

fn instance_scoped(kind: FactKind) -> bool {
    kind.instance_scoped()
}

fn resource_scope_for(kind: FactKind) -> &'static str {
    match kind {
        FactKind::ProcessInventory | FactKind::ClientVersion => "process_table",
        FactKind::ClientLanguage
        | FactKind::SystemLocation
        | FactKind::BrowserLocation
        | FactKind::Ipv6State => "host",
        FactKind::ProxyRoutingTable
        | FactKind::ControlledEgress
        | FactKind::DnsExit
        | FactKind::WebRtcStun => "network_egress",
        FactKind::AccountLiveIdentity | FactKind::ArchiveEnvironmentPassport => "account_archive",
    }
}

/// Verifiable execution receipt returned by one `FeaturePhaseHandler`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeatureTaskReceipt {
    pub feature_id: String,
    pub owner_service: String,
    pub phase: LifecyclePhase,
    pub stage_layer: usize,
    pub status: PhaseTaskStatus,
    pub optional_diagnostic: bool,
    pub reused_facts: Vec<FactKind>,
    pub constraints_verified: Vec<String>,
    #[serde(default)]
    pub service_receipts: Vec<String>,
    pub detail: Value,
}

impl FeatureTaskReceipt {
    pub fn for_task(task: &ScheduledFeatureTask, status: PhaseTaskStatus) -> Self {
        Self {
            feature_id: task.feature_id.clone(),
            owner_service: task.owner_service.clone(),
            phase: task.phase,
            stage_layer: task.stage_layer,
            status,
            optional_diagnostic: false,
            reused_facts: Vec::new(),
            constraints_verified: Vec::new(),
            service_receipts: Vec::new(),
            detail: Value::Null,
        }
    }
}

/// Aggregated report of a full `PhaseExecutionPlan` run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhaseExecutionReport {
    pub catalog_revision: String,
    pub operation_id: String,
    pub agent_id: String,
    pub client_id: Option<String>,
    pub phase: LifecyclePhase,
    pub purpose: String,
    pub task_receipts: Vec<FeatureTaskReceipt>,
    pub fact_envelopes: Vec<ScopedFactEnvelope>,
    pub deduplicated_fact_hits: usize,
    pub skipped_dependents: Vec<String>,
}

impl PhaseExecutionReport {
    pub fn executed_task_count(&self) -> usize {
        self.task_receipts.iter().filter(|receipt| {
            matches!(receipt.status, PhaseTaskStatus::Executed | PhaseTaskStatus::Verified)
        }).count()
    }
}

/// Implemented by vertical feature services to take part in lifecycle phases.
pub trait FeaturePhaseHandler: Send + Sync {
    fn feature_id(&self) -> &'static str;

    /// Failures of optional diagnostics are recorded without blocking unrelated protection.
    fn is_optional_diagnostic(&self, _phase: LifecyclePhase) -> bool {
        false
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        facts: &PhaseFactSet,
        upstream_receipts: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt>;
}

/// Registry of vertical `FeaturePhaseHandler` implementations.
pub struct PhaseHandlerRegistry {
    handlers: BTreeMap<String, Box<dyn FeaturePhaseHandler>>,
}

impl PhaseHandlerRegistry {
    pub fn empty() -> Self {
        Self {
            handlers: BTreeMap::new(),
        }
    }

    /// Production registry containing handlers for all built-in vertical features (R67).
    pub fn production() -> Self {
        let mut reg = Self::empty();
        for handler in [
            Box::new(ProcessDiscoveryHandler) as Box<dyn FeaturePhaseHandler>,
            Box::new(VaultAndRecoveryHandler),
            Box::new(AccountSwitchingHandler),
            Box::new(AccountEnvironmentHandler),
            Box::new(ControlledBrowserHandler),
            Box::new(AuditRowFeatureHandler {
                feature_id: "host_environment_hygiene",
                optional_in_runtime: false,
            }),
            Box::new(AuditRowFeatureHandler {
                feature_id: "routing_verification",
                optional_in_runtime: false,
            }),
            Box::new(AuditRowFeatureHandler {
                feature_id: "egress_residence",
                optional_in_runtime: false,
            }),
            Box::new(AuditRowFeatureHandler {
                feature_id: "dns_verification",
                optional_in_runtime: true,
            }),
            Box::new(AuditRowFeatureHandler {
                feature_id: "webrtc_verification",
                optional_in_runtime: true,
            }),
            Box::new(AnomalyResponseHandler),
            Box::new(ConversationSyncPhaseHandler),
        ] {
            reg.register_checked(handler)
                .expect("built-in feature phase handler must be unique");
        }
        reg
    }

    /// Strict registration rejecting duplicate `FeaturePhaseHandler` bindings (R50, R67).
    pub fn register_checked(&mut self, handler: Box<dyn FeaturePhaseHandler>) -> Result<()> {
        let fid = handler.feature_id();
        if self.handlers.contains_key(fid) {
            return Err(CoreError::new(
                "duplicate_feature_handler",
                &format!("公共功能 '{fid}' 存在重复注册的阶段执行处理器"),
            ));
        }
        self.handlers.insert(fid.to_owned(), handler);
        Ok(())
    }

    pub fn get(&self, feature_id: &str) -> Option<&dyn FeaturePhaseHandler> {
        self.handlers.get(feature_id).map(|b| b.as_ref())
    }

    /// Registration-time integrity check: every catalog feature has a bound handler.
    pub fn verify_catalog_handlers_registered(&self, catalog: &CatalogRegistry) -> Result<()> {
        for feat in catalog.features() {
            if !self.handlers.contains_key(feat.feature_id) {
                return Err(CoreError::new(
                    "missing_feature_handler",
                    &format!(
                        "公共功能 '{}' (owner={}) 未注册生产阶段执行处理器",
                        feat.feature_id, feat.owner_service
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Builds and executes the plan for `(raw_agent, raw_client, phase, purpose)` with the production registry.
pub fn build_and_execute_production_phase(
    ctx: &PhaseExecutionContext<'_>,
    raw_agent: &str,
    raw_client: Option<&str>,
    phase: LifecyclePhase,
    operation_id: &str,
    purpose: &str,
) -> Result<(PhaseExecutionPlan, PhaseExecutionReport)> {
    let plan = build_phase_execution_plan(
        ctx.catalog,
        ctx.config,
        raw_agent,
        raw_client,
        phase,
        operation_id,
        purpose,
    )?;
    let report = execute_scheduled_phase_plan(
        ctx,
        &VerifiedRuntimeAssembly::production().phase_handlers,
        &plan,
    )?;
    Ok((plan, report))
}

/// Executes a pre-built plan against `registry`:
/// - acquires each deduplicated fact once, as a scoped envelope with its real sampling time;
/// - rejects missing handlers of required features (`missing_feature_handler`);
/// - blocks dependents of a failed task;
/// - isolates optional diagnostic failures while failing closed on required constraints.
pub fn execute_scheduled_phase_plan(
    ctx: &PhaseExecutionContext<'_>,
    registry: &PhaseHandlerRegistry,
    plan: &PhaseExecutionPlan,
) -> Result<PhaseExecutionReport> {
    let now_ms = (ctx.now_secs * 1000.0) as i64;
    let mut facts = PhaseFactSet::new(
        &plan.agent_id,
        ctx.target_archive_id,
        ctx.client_instance_id,
        plan.purpose.as_str(),
        now_ms,
    );
    facts.expected_generation = ctx.expected_fact_generation;
    let mut deduplicated_fact_hits = 0usize;
    for req in &plan.deduplicated_facts {
        if req.required_by_features.len() > 1 {
            deduplicated_fact_hits += req.required_by_features.len() - 1;
        }
        facts.require(req.fact_kind, &req.required_by_features, &req.hard_required_by_features);
        facts.max_ages.insert(req.fact_kind, req.max_age_secs);
        if let Some(sample) = sample_from_audit(ctx, req.fact_kind) {
            facts.insert(sample);
        }
    }

    for sample in ctx.sampled_facts {
        facts.insert(sample.clone());
    }

    let mut completed_receipts: BTreeMap<String, FeatureTaskReceipt> = BTreeMap::new();
    let mut failed_features: BTreeSet<String> = BTreeSet::new();
    let mut ordered_receipts: Vec<FeatureTaskReceipt> = Vec::with_capacity(plan.tasks.len());
    let mut skipped_dependents: Vec<String> = Vec::new();

    for task in &plan.tasks {
        if let Some(failed_dep) = task
            .dependencies
            .iter()
            .find(|dep| failed_features.contains(dep.as_str()))
        {
            skipped_dependents.push(task.feature_id.clone());
            return Err(CoreError::new(
                "upstream_phase_task_failed",
                &format!(
                    "前置公共功能 '{}' 未通过核验，已阻止依赖任务 '{}' 在阶段 {} 继续执行",
                    failed_dep,
                    task.feature_id,
                    plan.phase.as_str()
                ),
            ));
        }

        let is_mandatory_mode = ctx.catalog.feature(&task.feature_id).is_some_and(|f| {
            matches!(
                f.support_mode,
                FeatureSupportMode::MandatoryWhenApplicable
                    | FeatureSupportMode::Standard
                    | FeatureSupportMode::PerAccountVerified
                    | FeatureSupportMode::RiskResponseGrading
            )
        });

        let Some(handler) = registry.get(&task.feature_id) else {
            if is_mandatory_mode {
                return Err(CoreError::new(
                    "missing_feature_handler",
                    &format!(
                        "必需公共功能 '{}' 在阶段 {} 缺少执行实现，已拒绝相关动作",
                        task.feature_id,
                        plan.phase.as_str()
                    ),
                ));
            }
            continue;
        };

        let is_opt_diag = handler.is_optional_diagnostic(plan.phase);
        match handler.execute_task(ctx, task, &facts, &completed_receipts) {
            Ok(mut receipt) => {
                receipt.optional_diagnostic = is_opt_diag;
                if matches!(receipt.status, PhaseTaskStatus::Executed | PhaseTaskStatus::Verified)
                    && !task.required_receipts.is_empty()
                {
                    task.verify_service_receipts(&receipt.service_receipts)?;
                }
                // Display purposes report every feature; authoritative ones stop dependents.
                if plan.purpose.requires_authority()
                    && matches!(
                        receipt.status,
                        PhaseTaskStatus::Failed | PhaseTaskStatus::RecoveryRequired
                    )
                {
                    if is_mandatory_mode && !is_opt_diag {
                        let code = receipt.detail["code"].as_str().unwrap_or("required_phase_task_failed");
                        let message = receipt.detail["message"].as_str().unwrap_or("必需的阶段检查未通过");
                        return Err(CoreError::new(code, message));
                    }
                    failed_features.insert(task.feature_id.clone());
                }
                completed_receipts.insert(task.feature_id.clone(), receipt.clone());
                ordered_receipts.push(receipt);
            }
            Err(err) if is_opt_diag => {
                let mut diag = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::DiagnosticDegraded);
                diag.optional_diagnostic = true;
                diag.detail = json!({"code": err.code, "message": err.message});
                ordered_receipts.push(diag);
            }
            Err(err) => {
                return Err(err);
            }
        }
    }

    Ok(PhaseExecutionReport {
        catalog_revision: plan.catalog_revision.clone(),
        operation_id: plan.operation_id.clone(),
        agent_id: plan.agent_id.clone(),
        client_id: plan.client_id.clone(),
        phase: plan.phase,
        purpose: plan.purpose.as_str().to_owned(),
        task_receipts: ordered_receipts,
        fact_envelopes: facts.envelopes().cloned().collect(),
        deduplicated_fact_hits,
        skipped_dependents,
    })
}

fn secs_to_ms(v: &Value) -> Option<i64> {
    v.as_f64().map(|s| (s * 1000.0) as i64)
}

/// Converts the audit owner's captured scope and timestamp into the fact protocol.
fn sample_from_audit(ctx: &PhaseExecutionContext<'_>, kind: FactKind) -> Option<ScopedFactEnvelope> {
    if kind.audit_row_ids().is_empty() {
        return None;
    }
    let audit = ctx.audit_evidence?;
    let target: LaunchTarget = serde_json::from_value(audit.get("launch_target")?.clone()).ok()?;
    let (agent, _) = agent_watch_core::agent_registry::try_manifest_for_target(target)?;
    let purpose = audit["purpose"].as_str()?;
    let context = audit["context_id"].as_str().filter(|value| !value.is_empty())?;
    let grants_authority = audit["grants_launch_permission"] == true
        && purpose == "launch_admission"
        && ctx.launch_target.is_none_or(|expected| expected == target)
        && audit.pointer("/context_transition/state").and_then(Value::as_str) == Some("stable")
        && audit.pointer("/egress_reference/context").and_then(Value::as_str) == Some(context);
    let audit_observed = secs_to_ms(&audit["observed_at"]);
    let observed_at_ms = match kind {
        FactKind::DnsExit => {
            // The last valid display sample is intentionally not part of the launch evidence.
            let receipt = audit.pointer("/display_facts/online/dns/receipt")?;
            if receipt["context"].as_str() != Some(context) { return None; }
            let sampled = receipt.get("finished_at").or_else(|| receipt.get("sampled_at")).and_then(secs_to_ms);
            audit_observed.zip(sampled).map(|(audit, sampled)| audit.min(sampled))
        }
        FactKind::ControlledEgress => {
            let sample = ctx.egress_evidence.and_then(|egress| egress.get("checked_at"))
                .or_else(|| audit.pointer("/egress_reference/checked_at")).and_then(secs_to_ms);
            audit_observed.zip(sample).map(|(audit, sampled)| audit.min(sampled))
        }
        _ => audit_observed,
    };
    let result = if audit["rows"].is_array() {
        ScopedFactResult::Observed { payload: json!({"rows": audit["rows"]}) }
    } else {
        ScopedFactResult::Unreadable { reason: "environment_audit_without_rows".into() }
    };
    Some(ScopedFactEnvelope {
        fact_kind: kind,
        agent_id: agent.id.to_owned(),
        archive_id: None,
        client_instance_id: None,
        resource_scope: resource_scope_for(kind).to_owned(),
        purpose: purpose.to_owned(),
        observed_at_ms,
        valid_until_ms: secs_to_ms(&audit["expires_at"]),
        generation: audit["generation"].as_u64().unwrap_or(0),
        source: "environment_audit".into(),
        grants_authority,
        result,
    })
}

fn authority(task: &ScheduledFeatureTask) -> bool {
    task.purpose.requires_authority()
}

// MARK: - Built-in vertical feature handlers (no product-name branches)

struct ProcessDiscoveryHandler;
impl FeaturePhaseHandler for ProcessDiscoveryHandler {
    fn feature_id(&self) -> &'static str {
        "process_discovery"
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        let Some(cid) = task.client_id.as_deref() else {
            let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::NotApplicable);
            r.detail = json!({"reason": "no_client_target"});
            return Ok(r);
        };
        let eff = ctx
            .config
            .resolve_effective_client_policy(ctx.catalog, &task.agent_id, cid)?;
        if let Some((gap_pid, gap_reason)) = eff.capability_gaps.first() {
            let message = format!(
                "客户端 {cid} 当前缺少已启用策略 '{gap_pid}' 所需的原生支持 ({gap_reason})"
            );
            if authority(task) {
                return Err(CoreError::new("client_capability_gap", &message));
            }
            let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Failed);
            r.detail = json!({"code": "client_capability_gap", "message": message});
            return Ok(r);
        }
        // Process binding and PF enforcement receipts are verified by target discovery and
        // ChannelSupervisor/ChannelEnforcer; here we report capability adjudication honestly.
        let status = if matches!(task.phase, LifecyclePhase::Launch | LifecyclePhase::Runtime) {
            PhaseTaskStatus::Adjudicated
        } else {
            PhaseTaskStatus::Verified
        };
        let mut r = FeatureTaskReceipt::for_task(task, status);
        r.constraints_verified = vec!["client_capability_matrix".into()];
        r.detail = json!({
            "client_id": cid,
            "process_binding": facts
                .get(FactKind::ProcessInventory)
                .map(|(env, _)| env.source.clone()),
        });
        Ok(r)
    }
}

struct VaultAndRecoveryHandler;
impl FeaturePhaseHandler for VaultAndRecoveryHandler {
    fn feature_id(&self) -> &'static str {
        "vault_and_recovery"
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        // Decrypting the index proves AEAD integrity; a failure propagates as a hard error.
        let idx = UnifiedSlotEngine::load_index_v2_in(ctx.store, ctx.catalog, &task.agent_id)?;
        let journal_key = crate::account_engine::tx_journal_v2_logical_key(&task.agent_id);
        let has_journal = crate::encrypted_vault::read_blob_json::<
            crate::account_engine::AccountTxJournalV2,
        >(ctx.store, &journal_key)?
        .is_some();
        // R75: `account_recovery_readback` is emitted ONLY when persisted `index-v2` AND `tx-journal-v2`
        // readback both confirm no unresolved recovery state remains (distinguishing `no_pending_journal`
        // vs `recovery_required`).
        let unresolved = idx.recovery_required || has_journal;
        let status = if unresolved && task.phase != LifecyclePhase::Switch {
            PhaseTaskStatus::RecoveryRequired
        } else {
            PhaseTaskStatus::Verified
        };
        let mut r = FeatureTaskReceipt::for_task(task, status);
        r.constraints_verified = vec!["vault_aead_integrity".into()];
        if task.phase == LifecyclePhase::Recover && !unresolved {
            r.service_receipts.push("account_recovery_readback".into());
        }
        r.detail = if unresolved {
            json!({
                "code": "account_recovery_incomplete",
                "message": "账号事务日志尚未完成恢复并落盘读回确认",
                "index_revision": idx.revision,
                "recovery_required": idx.recovery_required,
                "has_pending_journal": has_journal,
                "recovery_state": "recovery_required",
            })
        } else {
            json!({
                "index_revision": idx.revision,
                "recovery_required": idx.recovery_required,
                "has_pending_journal": has_journal,
                "recovery_state": "verified_clean_readback",
            })
        };
        Ok(r)
    }
}

struct AccountSwitchingHandler;
impl FeaturePhaseHandler for AccountSwitchingHandler {
    fn feature_id(&self) -> &'static str {
        "account_switching"
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        let (agent, client_opt) =
            ctx.catalog
                .resolve_target(Some(&task.agent_id), task.client_id.as_deref(), false)?;
        let mut verified = Vec::new();
        let admission_phase = matches!(task.phase, LifecyclePhase::Launch | LifecyclePhase::Preflight);

        if admission_phase && !ctx.switching_in_place {
            if let Some(client) = client_opt {
                let existing = UnifiedSlotEngine::collect_active_concurrent_sessions_in(
                    ctx.store,
                    ctx.catalog,
                    ctx.account_adapters,
                    agent.id,
                );
                validate_concurrent_session_admission(
                    ctx.catalog,
                    ctx.config,
                    agent,
                    client,
                    ctx.target_archive_id,
                    &existing,
                )?;
                verified.push("concurrent_session_admission".to_string());
            }
        }

        let require_same = task
            .policy_values
            .get("require_same_account")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| {
                ctx.config
                    .effective_bool_policy_in(ctx.catalog, agent.id, "require_same_account")
            });
        if admission_phase && ctx.check_active_slot_consistency && require_same {
            let adapter = ctx.account_adapters.require(ctx.catalog, agent.id)?;
            adapter.verify_desktop_cli_same_account(ctx.store, ctx.target_slot)?;
            verified.push("same_account_consistency".into());
        }

        // Live identity is read back by the account transaction engine at each stage.
        let status = if verified.is_empty() {
            PhaseTaskStatus::Delegated
        } else {
            PhaseTaskStatus::Verified
        };
        let mut r = FeatureTaskReceipt::for_task(task, status);
        r.constraints_verified = verified;
        r.detail = json!({
            "require_same_account": require_same,
            "live_identity_owner": "account_engine",
        });
        Ok(r)
    }
}

struct AccountEnvironmentHandler;
impl FeaturePhaseHandler for AccountEnvironmentHandler {
    fn feature_id(&self) -> &'static str {
        "account_environment"
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        let constraint = match task.phase {
            LifecyclePhase::Launch => {
                let (Some(lt), Some(audit), Some(egress)) =
                    (ctx.launch_target, ctx.audit_evidence, ctx.egress_evidence)
                else {
                    if authority(task) {
                        return Err(CoreError::new(
                            "pending_evidence",
                            "账号独立环境核验缺少启动目标或出口证据，已拒绝启动准入",
                        ));
                    }
                    let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::PendingEvidence);
                    r.detail = json!({"reason": "launch_evidence_not_supplied"});
                    return Ok(r);
                };
                slot_passport_store::verify_launch_slot_passport_gate(
                    ctx.store,
                    lt,
                    ctx.target_slot,
                    audit,
                    egress,
                )?;
                "archive_passport_launch_gate"
            }
            LifecyclePhase::Switch => {
                let Some(sl) = ctx.target_slot else {
                    return Err(CoreError::new(
                        "missing_target",
                        "账号切换缺少目标槽位，无法核验独立环境",
                    ));
                };
                slot_passport_store::verify_quiet_switch_slot_passport_gate_in(
                    ctx.store,
                    ctx.catalog,
                    ctx.account_adapters,
                    &task.agent_id,
                    sl,
                )?;
                "archive_passport_switch_gate"
            }
            _ => {
                let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Delegated);
                r.detail = json!({"owner": "channel_supervisor", "check": "environment_revision_drift"});
                return Ok(r);
            }
        };
        let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
        r.constraints_verified = vec![constraint.into()];
        r.detail = json!({"slot": ctx.target_slot, "archive_id": ctx.target_archive_id});
        Ok(r)
    }
}

struct ControlledBrowserHandler;
impl FeaturePhaseHandler for ControlledBrowserHandler {
    fn feature_id(&self) -> &'static str {
        "controlled_browser"
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        let (_, client_opt) =
            ctx.catalog
                .resolve_target(Some(&task.agent_id), task.client_id.as_deref(), false)?;
        if client_opt.map(|c| c.role) != Some(ClientRole::Web) {
            return Ok(FeatureTaskReceipt::for_task(task, PhaseTaskStatus::NotApplicable));
        }
        if task.phase != LifecyclePhase::Launch {
            let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Delegated);
            r.detail = json!({"owner": "controlled_browser"});
            return Ok(r);
        }
        // A controlled web profile must belong to one archive so cookies never cross accounts.
        if ctx.target_slot.is_none() || ctx.target_archive_id.is_none() {
            return Err(CoreError::new(
                "controlled_browser_archive_unbound",
                "受控浏览器必须绑定明确的账号归档后才能启动",
            ));
        }
        let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
        r.constraints_verified = vec!["browser_profile_archive_binding".into()];
        r.detail = json!({"slot": ctx.target_slot, "archive_id": ctx.target_archive_id});
        Ok(r)
    }
}

/// Adjudicates the environment-audit rows owned by each fact this feature requested.
struct AuditRowFeatureHandler {
    feature_id: &'static str,
    optional_in_runtime: bool,
}

impl FeaturePhaseHandler for AuditRowFeatureHandler {
    fn feature_id(&self) -> &'static str {
        self.feature_id
    }

    fn is_optional_diagnostic(&self, phase: LifecyclePhase) -> bool {
        self.optional_in_runtime && phase == LifecyclePhase::Runtime
    }

    fn execute_task(
        &self,
        _ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        let kinds = facts.kinds_for_feature(&task.feature_id);
        if kinds.is_empty() {
            let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::NotApplicable);
            r.detail = json!({"reason": "no_enabled_requirement"});
            return Ok(r);
        }
        let mut status = PhaseTaskStatus::Verified;
        let mut verdicts = serde_json::Map::new();
        let mut reused = Vec::new();
        let mut verified = Vec::new();
        for kind in kinds {
            let hard = facts.is_hard_for(kind, &task.feature_id);
            let verdict = match facts.get(kind) {
                Some((env, usability)) => adjudicate_fact_rows(env, usability, hard),
                None => FactAdjudication::Pending {
                    code: FactUsability::Missing.code().into(),
                    detail: format!("{} 未采集", kind.as_str()),
                },
            };
            match &verdict {
                FactAdjudication::Fail { row, detail } => {
                    if authority(task) {
                        return Err(CoreError::new(
                            "feature_rule_failed",
                            &format!("公共功能 {} 的检查项 {row} 未通过：{detail}", task.feature_id),
                        ));
                    }
                    status = PhaseTaskStatus::Failed;
                }
                FactAdjudication::Pending { code, detail } => {
                    if authority(task) && hard {
                        return Err(CoreError::new(code, detail));
                    }
                    if status != PhaseTaskStatus::Failed {
                        status = PhaseTaskStatus::PendingEvidence;
                    }
                }
                FactAdjudication::Warn { .. } => {
                    reused.push(kind);
                    if status == PhaseTaskStatus::Verified {
                        status = PhaseTaskStatus::PartialSuccess;
                    }
                }
                FactAdjudication::Pass { .. } => {
                    reused.push(kind);
                    verified.push(kind.as_str().to_owned());
                }
                FactAdjudication::NotEvaluated => {}
            }
            verdicts.insert(
                kind.as_str().into(),
                serde_json::to_value(&verdict).unwrap_or(Value::Null),
            );
        }
        let mut r = FeatureTaskReceipt::for_task(task, status);
        r.reused_facts = reused;
        r.constraints_verified = verified;
        r.detail = Value::Object(verdicts);
        Ok(r)
    }
}

struct AnomalyResponseHandler;
impl FeaturePhaseHandler for AnomalyResponseHandler {
    fn feature_id(&self) -> &'static str {
        "anomaly_response"
    }

    fn execute_task(
        &self,
        _ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        if !matches!(
            task.phase,
            LifecyclePhase::Runtime | LifecyclePhase::Anomaly | LifecyclePhase::Recover
        ) {
            return Ok(FeatureTaskReceipt::for_task(task, PhaseTaskStatus::NotApplicable));
        }
        // ChannelSupervisor is the only automatic-protection adjudicator; this task hands it the
        // resolved per-agent response grading.
        let actions: BTreeMap<&String, Value> = task
            .policy_values
            .iter()
            .filter(|(pid, _)| pid.starts_with("risk_action"))
            .map(|(pid, v)| (pid, serde_json::to_value(v).unwrap_or(Value::Null)))
            .collect();
        let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Delegated);
        r.detail = json!({"owner": "channel_supervisor", "risk_actions": actions});
        Ok(r)
    }
}

struct ConversationSyncPhaseHandler;
impl FeaturePhaseHandler for ConversationSyncPhaseHandler {
    fn feature_id(&self) -> &'static str {
        "conversation_sync"
    }

    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        if !ctx
            .config
            .conversation_sync_enabled_for_agent_in(ctx.catalog, &task.agent_id)
        {
            let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::NotApplicable);
            r.detail = json!({"reason": "conversation_sync_policy_off"});
            return Ok(r);
        }
        // Authorized post-switch sync runs in conversation_sync after the switch commits,
        // under its own four-layer authorization and per-item locks.
        let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Delegated);
        r.detail = json!({
            "owner": "conversation_sync",
            "policy_epoch": ctx.config.conversation_sync_policy_epoch(&task.agent_id),
        });
        Ok(r)
    }
}

/// UI/CLI preflight view of the same handlers launch uses. The preview receipt is display-only,
/// so failing requirements are reported in the receipts instead of aborting the preview.
    pub fn execute_preflight_via_microkernel_scheduler(
    store: &StateStore,
    config: &Config,
    target: LaunchTarget,
    preview_audit: &Value,
    now_secs: f64,
) -> Result<PhaseExecutionReport> {
    let assembly = VerifiedRuntimeAssembly::production();
    let catalog = assembly.catalog();
    let (manifest, client) = agent_watch_core::agent_registry::require_manifest_for_target(target)?;
    let (slot, archive, _) =
        slot_passport_store::resolve_launch_slot_and_archive_strict(store, target, None)?;
    let ctx = PhaseExecutionContext {
        store,
        catalog,
        account_adapters: &assembly.account_adapters,
        config,
        launch_target: Some(target),
        target_slot: slot.as_deref(),
        target_archive_id: archive.as_deref(),
        client_instance_id: None,
        expected_fact_generation: None,
        sampled_facts: &[],
        switching_in_place: false,
        check_active_slot_consistency: false,
        audit_evidence: Some(preview_audit),
        egress_evidence: None,
        now_secs,
    };
    let op_id = format!("preflight-{}-{}", manifest.id, uuid::Uuid::new_v4().simple());
    let (_, report) = build_and_execute_production_phase(
        &ctx,
        manifest.id,
        Some(client.client_id),
        LifecyclePhase::Preflight,
        &op_id,
        "launch_requirements_preview",
    )?;
    Ok(report)
}

/// Per-axis binding health summary computed without panicking (R85):
/// missing bindings block ONLY operations that actually depend on the missing feature or agent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssemblyBindingHealth {
    pub missing_feature_handlers: BTreeSet<String>,
    pub missing_account_adapters: BTreeSet<String>,
    pub missing_conversation_adapters: BTreeSet<String>,
    pub missing_switch_adapters: BTreeSet<String>,
}

impl AssemblyBindingHealth {
    pub fn is_complete(&self) -> bool {
        self.missing_feature_handlers.is_empty()
            && self.missing_account_adapters.is_empty()
            && self.missing_conversation_adapters.is_empty()
            && self.missing_switch_adapters.is_empty()
    }
}

/// Shared, non-panicking two-axis runtime assembly ensuring CLI, daemon, and tests share
/// one exact binding set while isolating missing single-feature/single-agent bindings (R67, R85).
pub struct VerifiedRuntimeAssembly {
    pub catalog: std::sync::Arc<CatalogRegistry>,
    pub account_adapters: AccountAdapterRegistry,
    pub conversation_adapters: crate::conversation_sync::ConversationAdapterRegistry,
    pub phase_handlers: PhaseHandlerRegistry,
    pub binding_health: AssemblyBindingHealth,
}

impl VerifiedRuntimeAssembly {
    pub fn catalog(&self) -> &CatalogRegistry {
        &self.catalog
    }

    pub fn assemble_isolated(
        catalog: std::sync::Arc<CatalogRegistry>,
        account_adapters: AccountAdapterRegistry,
        conversation_adapters: crate::conversation_sync::ConversationAdapterRegistry,
        phase_handlers: PhaseHandlerRegistry,
        registered_switch_agents: Option<&BTreeSet<String>>,
    ) -> Self {
        let binding_health = compute_assembly_binding_health(
            &catalog,
            &account_adapters,
            &conversation_adapters,
            &phase_handlers,
            registered_switch_agents,
        );
        Self {
            catalog,
            account_adapters,
            conversation_adapters,
            phase_handlers,
            binding_health,
        }
    }

    pub fn build_production() -> Result<Self> {
        let catalog = std::sync::Arc::new(CatalogRegistry::production().clone());
        let account_adapters = AccountAdapterRegistry::production();
        let conversation_adapters =
            crate::conversation_sync::ConversationAdapterRegistry::production();
        let phase_handlers = PhaseHandlerRegistry::production();
        verify_two_axis_runtime_assembly(
            &catalog,
            &account_adapters,
            &conversation_adapters,
            &phase_handlers,
        )?;
        Ok(Self::assemble_isolated(
            catalog,
            account_adapters,
            conversation_adapters,
            phase_handlers,
            None,
        ))
    }

    pub fn production_arc() -> std::sync::Arc<Self> {
        static PRODUCTION_ASSEMBLY: std::sync::OnceLock<std::sync::Arc<VerifiedRuntimeAssembly>> =
            std::sync::OnceLock::new();
        PRODUCTION_ASSEMBLY
            .get_or_init(|| {
                let catalog = std::sync::Arc::new(CatalogRegistry::production().clone());
                std::sync::Arc::new(Self::assemble_isolated(
                    catalog,
                    AccountAdapterRegistry::production(),
                    crate::conversation_sync::ConversationAdapterRegistry::production(),
                    PhaseHandlerRegistry::production(),
                    None,
                ))
            })
            .clone()
    }

    pub fn production() -> &'static Self {
        static PRODUCTION_REF: std::sync::OnceLock<&'static VerifiedRuntimeAssembly> =
            std::sync::OnceLock::new();
        PRODUCTION_REF.get_or_init(|| {
            let arc = Self::production_arc();
            Box::leak(Box::new(Self {
                catalog: arc.catalog.clone(),
                account_adapters: AccountAdapterRegistry::production(),
                conversation_adapters:
                    crate::conversation_sync::ConversationAdapterRegistry::production(),
                phase_handlers: PhaseHandlerRegistry::production(),
                binding_health: arc.binding_health.clone(),
            }))
        })
    }
}

pub fn compute_assembly_binding_health(
    catalog: &CatalogRegistry,
    account_adapters: &AccountAdapterRegistry,
    conversation_adapters: &crate::conversation_sync::ConversationAdapterRegistry,
    phase_handlers: &PhaseHandlerRegistry,
    registered_switch_agents: Option<&BTreeSet<String>>,
) -> AssemblyBindingHealth {
    let mut health = AssemblyBindingHealth::default();
    let executable_phases = [
        LifecyclePhase::Preflight,
        LifecyclePhase::Launch,
        LifecyclePhase::Runtime,
        LifecyclePhase::Switch,
        LifecyclePhase::Anomaly,
        LifecyclePhase::Recover,
        LifecyclePhase::Retire,
    ];
    for feat in catalog.features() {
        if feat.phases.iter().any(|p| executable_phases.contains(p))
            && phase_handlers.get(feat.feature_id).is_none()
        {
            health
                .missing_feature_handlers
                .insert(feat.feature_id.to_owned());
        }
    }
    for agent in catalog.agents() {
        if agent.supports_accounts()
            && agent.has_capability(
                agent_watch_core::agent_registry::NativeCapability::AccountArchiveReadWrite,
            )
        {
            if account_adapters.require(catalog, agent.id).is_err() {
                health.missing_account_adapters.insert(agent.id.to_owned());
            }
            if let Some(switches) = registered_switch_agents {
                if !switches.contains(agent.id) {
                    health.missing_switch_adapters.insert(agent.id.to_owned());
                }
            }
        }
        if agent.supports_accounts()
            && (agent.has_capability(
                agent_watch_core::agent_registry::NativeCapability::ConversationListExport,
            ) || agent.has_capability(
                agent_watch_core::agent_registry::NativeCapability::ConversationImportView,
            ) || agent.has_capability(
                agent_watch_core::agent_registry::NativeCapability::ConversationImportContinue,
            ))
            && conversation_adapters.require(agent.id).is_err()
        {
            health
                .missing_conversation_adapters
                .insert(agent.id.to_owned());
        }
    }
    health
}

/// Assembly-time two-axis completeness check across `CatalogRegistry`, `AccountAdapterRegistry`,
/// `ConversationAdapterRegistry`, and `PhaseHandlerRegistry` (R49, R50, R67, W1).
/// Rejects missing vertical feature handlers, missing horizontal account adapters, and missing
/// conversation workspace adapters for declared agent capabilities.
pub fn verify_two_axis_runtime_assembly(
    catalog: &CatalogRegistry,
    account_adapters: &AccountAdapterRegistry,
    conversation_adapters: &crate::conversation_sync::ConversationAdapterRegistry,
    phase_handlers: &PhaseHandlerRegistry,
) -> Result<()> {
    verify_two_axis_runtime_assembly_with_switches(
        catalog,
        account_adapters,
        conversation_adapters,
        phase_handlers,
        None,
    )
}

pub fn verify_two_axis_runtime_assembly_with_switches(
    catalog: &CatalogRegistry,
    account_adapters: &AccountAdapterRegistry,
    conversation_adapters: &crate::conversation_sync::ConversationAdapterRegistry,
    phase_handlers: &PhaseHandlerRegistry,
    registered_switch_agents: Option<&BTreeSet<String>>,
) -> Result<()> {
    phase_handlers.verify_catalog_handlers_registered(catalog)?;
    for agent in catalog.agents() {
        if agent.supports_accounts()
            && agent.has_capability(agent_watch_core::agent_registry::NativeCapability::AccountArchiveReadWrite)
        {
            let _ = account_adapters.require(catalog, agent.id)?;
            if let Some(switches) = registered_switch_agents {
                if !switches.contains(agent.id) {
                    return Err(CoreError::new(
                        "switch_adapter_not_registered",
                        &format!(
                            "产品 '{}' 声明了多账号归档能力但尚未注册原生切换适配器",
                            agent.id
                        ),
                    ));
                }
            }
        }
        if agent.supports_accounts()
            && (agent.has_capability(agent_watch_core::agent_registry::NativeCapability::ConversationListExport)
                || agent.has_capability(agent_watch_core::agent_registry::NativeCapability::ConversationImportView)
                || agent.has_capability(agent_watch_core::agent_registry::NativeCapability::ConversationImportContinue))
        {
            let _ = conversation_adapters.require(agent.id)?;
        }
    }
    Ok(())
}

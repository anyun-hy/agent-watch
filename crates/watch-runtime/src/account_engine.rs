#![forbid(unsafe_code)]

//! Unified Multi-Agent Account Engine (`UnifiedSlotEngine`), Non-Reusable `ArchiveId` v2
//! Vault Index (`agent:<agent_id>:index-v2`), 10-Stage Synchronized Idempotent Transaction State
//! Machine (`agent:<agent_id>:tx-journal-v2`), Mandatory Destructive Confirmation Binding,
//! Real-State Recovery, and Pluggable `AccountAdapterRegistry` (§3.1, §7, R13–R19, R36–R39, R44–R45).

use crate::{
    accounts::{self, AccountOs, AccountStore},
    commands::ReadRunner,
    config_store::ConfigStore,
    encrypted_vault, native, process_exit,
    storage::StateStore,
};
use agent_watch_core::{
    account::{
        canonical_account_slot, is_distinct_account_identity, next_free_slot_optional_with_limit,
        MAX_DYNAMIC_ACCOUNT_SLOTS,
    },
    agent_registry::{
        try_manifest_for_target, AgentManifest, ClientRole, NativeCapability, ANTIGRAVITY_MANIFEST,
        CHATGPT_MANIFEST, CLAUDE_MANIFEST,
    },
    config::Config,
    error::{CoreError, Result},
    microkernel_catalog::{CatalogRegistry, LifecyclePhase},
    processes::{LaunchTarget, ProcessRole},
    scheduler::{
        build_phase_execution_plan, ensure_archive_not_occupied_before_delete,
        ConcurrentClientSession, PhaseExecutionPlan,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Canonical 10-stage (+ `Paused`) account transaction state machine (§7.2, R38).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountTxStage {
    Planned,
    Reserved,
    Prechecked,
    Quiesced,
    Staged,
    Applied,
    Committed,
    Bound,
    #[serde(alias = "bound_completed")]
    Completed,
    RecoveryRequired,
    Paused,
}

impl AccountTxStage {
    #[allow(non_upper_case_globals)]
    pub const BoundCompleted: Self = Self::Completed;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Reserved => "reserved",
            Self::Prechecked => "prechecked",
            Self::Quiesced => "quiesced",
            Self::Staged => "staged",
            Self::Applied => "applied",
            Self::Committed => "committed",
            Self::Bound => "bound",
            Self::Completed => "completed",
            Self::RecoveryRequired => "recovery_required",
            Self::Paused => "paused",
        }
    }

    pub const fn is_in_progress(self) -> bool {
        matches!(
            self,
            Self::Planned
                | Self::Reserved
                | Self::Prechecked
                | Self::Quiesced
                | Self::Staged
                | Self::Applied
                | Self::Committed
                | Self::Bound
        )
    }
}

/// Real live login identity observed directly from on-disk native credentials (R36, R38, R39).
/// Never derived from slot letters or historical `selected_slot` markers alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LiveAccountObservation {
    SignedIn {
        identity: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_slot: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_archive_id: Option<String>,
    },
    SignedOut,
    Unreadable {
        reason: String,
    },
}

impl LiveAccountObservation {
    pub fn matches_archive(&self, slot: &str, archive_id: &str) -> bool {
        matches!(self, Self::SignedIn {
            matched_slot: Some(observed_slot),
            matched_archive_id: Some(observed_archive),
            ..
        } if observed_slot == slot && observed_archive == archive_id)
    }

    pub fn identity_token(&self) -> Option<&str> {
        match self {
            Self::SignedIn { identity, .. } => Some(identity.as_str()),
            Self::SignedOut => Some("signed_out"),
            Self::Unreadable { .. } => None,
        }
    }
}

/// Mandatory pre-confirmation snapshot bound to destructive account operations (§4.2, R14, R36).
/// Captures `(OperationId, AgentId, ArchiveId, SlotId, ArchiveRevision, IndexRevision, LiveIdentity, Action, CleanupScope)`.
/// Any missing field, target change, archive replacement, revision bump, live login change, or scope alteration
/// after the confirmation dialog opened invalidates the confirmation under lock!
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestructiveAccountConfirmation {
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub expected_slot_id: Option<String>,
    #[serde(default)]
    pub expected_archive_id: Option<String>,
    #[serde(default)]
    pub expected_archive_revision: Option<u64>,
    #[serde(default)]
    pub expected_index_revision: Option<u64>,
    #[serde(default)]
    pub expected_live_identity: Option<String>,
    #[serde(default)]
    pub expected_environment_revision: Option<u64>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub cleanup_scope: Option<String>,
}

/// Canonical 4-mode delete / unbind disposition (§7.3, T22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnbindMode {
    UnusedArchive,
    UnbindKeepLive,
    UnbindPurgeLive,
    ResetCliOnly,
}

impl UnbindMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnusedArchive => "unused_archive",
            Self::UnbindKeepLive => "unbind_keep_live",
            Self::UnbindPurgeLive => "unbind_purge_live",
            Self::ResetCliOnly => "reset_cli_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSlotEntryV2 {
    pub slot_id: String,
    pub archive_id: String,
    pub revision: u64,
    pub stored: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id_short: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleanup_pending: Vec<String>,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedSlotEntryV2 {
    pub slot_id: String,
    pub archive_id: String,
    pub operation_id: String,
    pub action: String,
    pub stage: AccountTxStage,
    pub reserved_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountOperationRecordV2 {
    pub operation_id: String,
    pub action: String,
    pub target_slot: Option<String>,
    pub target_archive_id: Option<String>,
    pub payload_fingerprint: String,
    pub stage: AccountTxStage,
    pub completed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_summary: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentArchiveIndexV2 {
    pub schema: u32,
    pub agent_id: String,
    pub revision: u64,
    pub stored_slots: BTreeMap<String, ArchiveSlotEntryV2>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reserved_slots: BTreeMap<String, ReservedSlotEntryV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleanup_pending_slots: Vec<String>,
    pub selected_slot: Option<String>,
    pub recovery_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<AccountOperationRecordV2>,
}

impl AgentArchiveIndexV2 {
    pub fn empty(agent_id: &str) -> Self {
        Self {
            schema: 2,
            agent_id: agent_id.to_owned(),
            revision: 1,
            stored_slots: BTreeMap::new(),
            reserved_slots: BTreeMap::new(),
            cleanup_pending_slots: Vec::new(),
            selected_slot: None,
            recovery_required: false,
            operations: Vec::new(),
        }
    }

    pub fn next_free_slot_with_limit(&self, capacity_limit: usize) -> Option<&'static str> {
        let mut occupied: Vec<&str> = self
            .stored_slots
            .iter()
            .filter(|(_, e)| e.stored || !e.cleanup_pending.is_empty())
            .map(|(k, _)| k.as_str())
            .collect();
        for k in self.reserved_slots.keys() {
            occupied.push(k.as_str());
        }
        for k in &self.cleanup_pending_slots {
            occupied.push(k.as_str());
        }
        next_free_slot_optional_with_limit(occupied, capacity_limit)
    }
}

/// Persisted v2 transaction journal at `agent:<agent_id>:tx-journal-v2` (§7.2, R37–R39).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountTxJournalV2 {
    pub schema: u32,
    pub operation_id: String,
    pub agent_id: String,
    pub action: String,
    pub stage: AccountTxStage,
    pub source_slot: Option<String>,
    pub source_archive_id: Option<String>,
    #[serde(default)]
    pub source_archive_revision: Option<u64>,
    pub target_slot: String,
    pub target_archive_id: String,
    #[serde(default)]
    pub target_archive_revision: Option<u64>,
    #[serde(default)]
    pub data_domain: String,
    pub expected_index_revision: u64,
    pub payload_fingerprint: String,
    pub require_exit: bool,
    pub launch_after: bool,
    #[serde(default)]
    pub purge_live_login: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_unbind_live: Option<LiveAccountObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_archive_candidate: Option<ArchiveSlotEntryV2>,
    #[serde(default)]
    pub post_switch_sync_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_intent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    pub started_at_ms: i64,
    pub updated_at_ms: i64,
    pub verified_steps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMetaV2 {
    pub schema: u32,
    pub agent_id: String,
    pub archive_id: String,
    pub slot_id: String,
    pub revision: u64,
    pub account_uid: Option<String>,
    pub email: Option<String>,
    pub plan_type: Option<String>,
    pub device_id_short: Option<String>,
    pub legacy_source_key: Option<String>,
    pub committed_at_ms: i64,
}

/// Synchronized stage driver passed into native adapters so every irreversible step records
/// intent BEFORE execution and records verified stage completion AFTER readback (R38).
pub struct AccountTxStageDriver<'a> {
    store: &'a StateStore,
    journal: &'a mut AccountTxJournalV2,
    commit_before_launch: Option<&'a dyn Fn(&mut AccountTxJournalV2) -> Result<()>>,
}

impl<'a> AccountTxStageDriver<'a> {
    pub fn new(store: &'a StateStore, journal: &'a mut AccountTxJournalV2) -> Self {
        Self { store, journal, commit_before_launch: None }
    }

    pub fn current_stage(&self) -> AccountTxStage {
        self.journal.stage
    }

    pub fn operation_id(&self) -> &str {
        &self.journal.operation_id
    }

    pub fn record_launch_intent(&mut self, intent: &str) -> Result<()> {
        if let Some(commit) = self.commit_before_launch { commit(self.journal)?; }
        self.record_intent(intent)
    }

    /// Persists `pending_intent` BEFORE executing an irreversible native action (R38).
    pub fn record_intent(&mut self, intent: &str) -> Result<()> {
        UnifiedSlotEngine::verify_journal_ownership_on_disk(self.store, self.journal)?;
        self.journal.pending_intent = Some(intent.to_owned());
        self.journal.updated_at_ms = now_ms();
        self.journal
            .verified_steps
            .push(format!("intent:{intent}"));
        encrypted_vault::write_blob_json(
            self.store,
            &tx_journal_v2_logical_key(&self.journal.agent_id),
            self.journal,
        )
    }

    /// Clears `pending_intent` and advances `journal.stage` AFTER obtaining positive verification evidence (R38).
    pub fn complete_stage(&mut self, next_stage: AccountTxStage, verified_note: &str) -> Result<()> {
        UnifiedSlotEngine::verify_journal_ownership_on_disk(self.store, self.journal)?;
        self.journal.pending_intent = None;
        UnifiedSlotEngine::advance_journal_stage(self.store, self.journal, next_stage, verified_note)
    }
}

/// Outcome of atomic transaction reservation under `account-tx-<agent_id>` lock (R37).
#[derive(Debug, Clone)]
pub enum ReservationOutcome {
    Reserved {
        index: AgentArchiveIndexV2,
        journal: AccountTxJournalV2,
    },
    /// Operation was already completed (`idempotent_replay`), currently `in_progress`, or `paused`.
    ImmediateReceipt(Value),
    /// Same `operation_id` hit an unrecovered `RecoveryRequired` journal and must run recovery adjudication.
    RouteToRecovery(AccountTxJournalV2),
}

pub fn index_v2_logical_key(agent_id: &str) -> String {
    format!("agent:{agent_id}:index-v2")
}

pub fn tx_journal_v2_logical_key(agent_id: &str) -> String {
    format!("agent:{agent_id}:tx-journal-v2")
}

pub fn archive_meta_v2_logical_key(agent_id: &str, archive_id: &str, revision: u64) -> String {
    format!("agent:{agent_id}:archive:{archive_id}:rev:{revision}:meta-v2")
}

pub fn archive_capsule_v2_logical_key(agent_id: &str, archive_id: &str, revision: u64) -> String {
    format!("agent:{agent_id}:archive:{archive_id}:rev:{revision}:capsule-v2")
}

pub fn account_tx_lock_name(agent_id: &str) -> String {
    let norm = agent_id.trim().to_ascii_lowercase();
    format!("acct-tx-{}", &crate::storage::sha256(norm.as_bytes())[..32])
}

fn account_worker_lock_name(agent_id: &str) -> String {
    let norm = agent_id.trim().to_ascii_lowercase();
    format!("acct-wk-{}", &crate::storage::sha256(norm.as_bytes())[..32])
}

pub fn mint_fresh_archive_id() -> String {
    format!("arc-{}", Uuid::new_v4().simple())
}

fn now_ms() -> i64 {
    (native::now() * 1000.0) as i64
}

// MARK: - Pluggable Horizontal Agent Account Adapter Trait & Registry (R44, R45)

pub trait AgentAccountAdapter: Send + Sync {
    fn descriptor(&self) -> &'static AgentManifest;

    fn resolve_slot_key(&self, _store: &StateStore, raw_slot_or_id: &str) -> Result<String> {
        canonical_account_slot(raw_slot_or_id)
            .map(str::to_owned)
            .ok_or_else(|| {
                CoreError::new(
                    "invalid_account",
                    "目标槽位必须是合法大写字母标识（A…Z, AA…ZZ, AAA…）",
                )
            })
    }

    fn valid_slot_reference(&self, slot: &str) -> bool {
        canonical_account_slot(slot).is_some()
    }

    fn active_slot_hint(&self, _store: &StateStore) -> Option<String> {
        None
    }

    fn has_legacy_slot(&self, _store: &StateStore, _slot: &str) -> bool {
        false
    }

    fn data_domain_for_slot(&self, slot: &str) -> String {
        format!("{}:slot:{}", self.descriptor().id, slot.to_ascii_uppercase())
    }

    fn status(&self, store: &StateStore, runner: &dyn ReadRunner, online: bool) -> Result<Value>;

    fn check_health(&self, store: &StateStore, runner: &dyn ReadRunner) -> Result<Value>;

    fn observe_live_identity(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
    ) -> LiveAccountObservation;

    fn read_identity(&self, _store: &StateStore, _runner: &dyn ReadRunner) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持独立 identity 命令", self.descriptor().id),
        ))
    }

    fn read_current_source(&self, _store: &StateStore) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持独立 current 命令", self.descriptor().id),
        ))
    }

    fn save_slot_native(
        &self,
        _store: &StateStore,
        _runner: &dyn ReadRunner,
        _target_slot: Option<&str>,
        _input: Option<&Value>,
    ) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 未实现 save_slot_native 适配接口", self.descriptor().id),
        ))
    }

    fn import_accounts_native(&self, _store: &StateStore, _apply: bool) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持外部账号库导入", self.descriptor().id),
        ))
    }

    fn reconcile_slot_native(
        &self,
        _store: &StateStore,
        _runner: &dyn ReadRunner,
        _target_slot: &str,
        _allow_overwrite: bool,
        _sync_legacy: bool,
    ) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持活动账号对账归槽", self.descriptor().id),
        ))
    }

    fn sync_legacy_slots_native(&self, _store: &StateStore) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持外部切换器同步", self.descriptor().id),
        ))
    }

    fn reset_slot_cli_native(
        &self,
        _store: &StateStore,
        _runner: &dyn ReadRunner,
        _target_slot: &str,
    ) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持独立 CLI 登录重置", self.descriptor().id),
        ))
    }

    fn verify_desktop_cli_same_account(
        &self,
        _store: &StateStore,
        _target_slot: Option<&str>,
    ) -> Result<()> {
        Ok(())
    }

    fn has_pending_native_switch_journal(&self, _store: &StateStore) -> bool {
        false
    }

    fn recover_native_journal(&self, _store: &StateStore, _runner: &dyn ReadRunner) -> Result<()> {
        Ok(())
    }

    fn collect_isolated_cli_sessions(&self, _store: &StateStore) -> Vec<(String, u32)> {
        Vec::new()
    }

    fn slot_cli_credentials_present(&self, _store: &StateStore, _slot: &str) -> bool {
        false
    }

    fn verify_unbind_preconditions(
        &self, _store: &StateStore, _runner: &dyn ReadRunner, _slot: &str, _purge_live: bool,
    ) -> Result<()> {
        Ok(())
    }

    fn native_archive_present(&self, store: &StateStore, slot: &str) -> Result<bool> {
        Ok(self.has_legacy_slot(store, slot))
    }

    fn unbind_slot_with_runner(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        slot: &str,
        purge_live_login: bool,
    ) -> Result<Value>;

    fn clear_unassigned_live_login(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
    ) -> Result<Value>;
}

/// Pluggable registry of `AgentAccountAdapter` implementations (R44, R45).
/// Supports dynamic registration of isolated 4th `TestAgent` adapters without modifying existing agents!
pub struct AccountAdapterRegistry {
    adapters: BTreeMap<String, Box<dyn AgentAccountAdapter>>,
}

impl AccountAdapterRegistry {
    pub fn empty() -> Self {
        Self {
            adapters: BTreeMap::new(),
        }
    }

    pub fn production() -> Self {
        let mut reg = Self::empty();
        reg.register_checked(Box::new(ClaudeAccountAdapter))
            .expect("built-in claude account adapter must be unique");
        reg.register_checked(Box::new(ChatGptAccountAdapter))
            .expect("built-in chatgpt account adapter must be unique");
        reg.register_checked(Box::new(AntigravityAccountAdapter))
            .expect("built-in antigravity account adapter must be unique");
        reg
    }

    /// Strict registration rejecting duplicate horizontal `AgentAccountAdapter` bindings (R49, R50, R67).
    pub fn register_checked(&mut self, adapter: Box<dyn AgentAccountAdapter>) -> Result<()> {
        let aid = adapter.descriptor().id;
        if self.adapters.contains_key(aid) {
            return Err(CoreError::new(
                "duplicate_account_adapter",
                &format!("产品 '{aid}' 存在重复注册的账号适配器"),
            ));
        }
        self.adapters.insert(aid.to_owned(), adapter);
        Ok(())
    }

    pub fn get(&self, agent_id: &str) -> Option<&dyn AgentAccountAdapter> {
        self.adapters.get(agent_id).map(|b| b.as_ref())
    }

    pub fn require<'a>(
        &'a self,
        catalog: &CatalogRegistry,
        raw_product: &str,
    ) -> Result<&'a dyn AgentAccountAdapter> {
        let manifest = catalog.require_agent(Some(raw_product))?;
        if !manifest.supports_accounts() || !manifest.has_capability(NativeCapability::AccountArchiveReadWrite) {
            return Err(CoreError::new(
                "account_feature_not_applicable",
                &format!("产品 {} 未声明多账号槽位能力", manifest.id),
            ));
        }
        self.get(manifest.id).filter(|adapter| adapter.descriptor() == manifest).ok_or_else(|| {
            CoreError::new(
                "adapter_not_registered",
                &format!("产品 {} 尚未挂载账号适配器实现", manifest.id),
            )
        })
    }
}

struct LiveClaudeProcessOs<'a> {
    store: StateStore,
    runner: &'a dyn ReadRunner,
}

impl AccountOs for LiveClaudeProcessOs<'_> {
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(None)
    }

    fn quit_claude(&mut self) -> Result<()> {
        Err(CoreError::new(
            "unsupported_in_unbind",
            "解绑操作不自动强退桌面端",
        ))
    }

    fn claude_running(&mut self) -> Result<bool> {
        let mut sampler = crate::sampler::Sampler::new(self.runner, self.store.paths.clone());
        let round = sampler.processes()?;
        Ok(round
            .targets
            .iter()
            .any(|t| matches!(t.kind, agent_watch_core::processes::Kind::ClaudeMain)))
    }

    fn active_cli_pids(&mut self) -> Result<Vec<u32>> {
        process_exit::active_family_cli_pids(self.runner, &self.store.paths, "claude", false)
    }

    fn active_standalone_cli_pids(&mut self) -> Result<Vec<u32>> {
        process_exit::active_family_cli_pids(self.runner, &self.store.paths, "claude", true)
    }

    fn launch_claude(&mut self) -> Result<()> {
        Err(CoreError::new(
            "unsupported_in_unbind",
            "解绑操作不拉起客户端",
        ))
    }

    fn preflight(&mut self) -> Result<()> {
        Ok(())
    }
}

struct ReadOnlyStatusOs;
impl AccountOs for ReadOnlyStatusOs {
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(None)
    }
    fn quit_claude(&mut self) -> Result<()> {
        Err(CoreError::new("read_only", "只读状态查询"))
    }
    fn claude_running(&mut self) -> Result<bool> {
        Err(CoreError::new("read_only", "只读状态查询"))
    }
    fn launch_claude(&mut self) -> Result<()> {
        Err(CoreError::new("read_only", "只读状态查询"))
    }
    fn preflight(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct ClaudeAccountAdapter;

impl AgentAccountAdapter for ClaudeAccountAdapter {
    fn descriptor(&self) -> &'static AgentManifest {
        &CLAUDE_MANIFEST
    }

    fn active_slot_hint(&self, store: &StateStore) -> Option<String> {
        accounts::active_claude_slot_for_home(&store.paths.home)
    }

    fn has_legacy_slot(&self, store: &StateStore, slot: &str) -> bool {
        let dir = store.paths.accounts().join(slot);
        dir.join("c0.dat").is_file() || dir.join("profile").is_dir()
    }

    fn native_archive_present(&self, store: &StateStore, slot: &str) -> Result<bool> {
        let dir = store.paths.accounts().join(slot);
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_dir() => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            _ => Err(CoreError::new("native_archive_unverified", "无法核验 Claude 原生归档目录")),
        }
    }

    fn data_domain_for_slot(&self, slot: &str) -> String {
        format!("claude_profile_domain:{}", slot.to_ascii_uppercase())
    }

    fn status(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
        _online: bool,
    ) -> Result<Value> {
        Ok(AccountStore::new(store.clone(), ReadOnlyStatusOs)
            .status()?
            .value())
    }

    fn check_health(&self, store: &StateStore, runner: &dyn ReadRunner) -> Result<Value> {
        accounts::chatgpt_bundle::check_product_health(store, &RunnerRef(runner), "claude")
    }

    fn observe_live_identity(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
    ) -> LiveAccountObservation {
        accounts::observe_live_claude_identity_for_engine(store)
    }

    fn read_identity(&self, store: &StateStore, _runner: &dyn ReadRunner) -> Result<Value> {
        AccountStore::new(store.clone(), ReadOnlyStatusOs).read_identity()
    }

    fn read_current_source(&self, store: &StateStore) -> Result<Value> {
        AccountStore::new(store.clone(), ReadOnlyStatusOs).current_source()
    }

    fn save_slot_native(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
        target_slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        let raw_in = input.cloned().unwrap_or_else(|| json!({}));
        let parsed_src = serde_json::from_value(raw_in)
            .map_err(|_| CoreError::new("invalid_account_source", "请重新读取当前 Claude 账号"))?;
        AccountStore::new(store.clone(), ReadOnlyStatusOs)
            .save_current(target_slot.unwrap_or(""), &parsed_src)
    }

    fn import_accounts_native(&self, store: &StateStore, apply: bool) -> Result<Value> {
        let legacy = store.paths.home.join(".claude-switcher");
        Ok(AccountStore::new(store.clone(), ReadOnlyStatusOs)
            .import_legacy(&legacy, apply)?
            .value())
    }

    fn reconcile_slot_native(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        target_slot: &str,
        allow_overwrite: bool,
        sync_legacy: bool,
    ) -> Result<Value> {
        let host = LiveClaudeProcessOs {
            store: store.clone(),
            runner,
        };
        AccountStore::new(store.clone(), host).reconcile_active_account(
            target_slot,
            allow_overwrite,
            sync_legacy,
        )
    }

    fn sync_legacy_slots_native(&self, store: &StateStore) -> Result<Value> {
        AccountStore::new(store.clone(), ReadOnlyStatusOs).sync_legacy_slots()
    }

    fn reset_slot_cli_native(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        target_slot: &str,
    ) -> Result<Value> {
        let host = LiveClaudeProcessOs {
            store: store.clone(),
            runner,
        };
        AccountStore::new(store.clone(), host).reset_slot_cli_login(target_slot)
    }

    fn verify_desktop_cli_same_account(
        &self,
        store: &StateStore,
        target_slot: Option<&str>,
    ) -> Result<()> {
        accounts::verify_claude_slot_desktop_cli_consistency(store, target_slot)
    }

    fn has_pending_native_switch_journal(&self, store: &StateStore) -> bool {
        store.paths.journal().exists()
    }

    fn recover_native_journal(&self, store: &StateStore, runner: &dyn ReadRunner) -> Result<()> {
        AccountStore::new(store.clone(), LiveClaudeProcessOs { store: store.clone(), runner }).recover()
    }

    fn slot_cli_credentials_present(&self, store: &StateStore, slot: &str) -> bool {
        accounts::claude_slot_config_dir(&store.paths.home, slot)
            .is_some_and(|d| d.join(".credentials.json").is_file())
    }

    fn unbind_slot_with_runner(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        slot: &str,
        purge_live_login: bool,
    ) -> Result<Value> {
        let host = LiveClaudeProcessOs {
            store: store.clone(),
            runner,
        };
        AccountStore::new(store.clone(), host).unbind_slot_with_options(slot, purge_live_login)
    }

    fn clear_unassigned_live_login(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
    ) -> Result<Value> {
        let host = LiveClaudeProcessOs {
            store: store.clone(),
            runner,
        };
        AccountStore::new(store.clone(), host).clear_unassigned_live_login()
    }
}

pub struct ChatGptAccountAdapter;

impl ChatGptAccountAdapter {
    fn ensure_openai_stopped(store: &StateStore, runner: &dyn ReadRunner) -> Result<()> {
        let mut sampler = crate::sampler::Sampler::new(runner, store.paths.clone());
        let round = sampler.processes()?;
        if round.targets.iter().any(|t| {
            matches!(
                t.kind,
                agent_watch_core::processes::Kind::OpenaiMain
                    | agent_watch_core::processes::Kind::CodexMain
                    | agent_watch_core::processes::Kind::ChatgptMain
            )
        }) {
            return Err(CoreError::new(
                "chatgpt_running",
                "请先退出正在运行的 ChatGPT / Codex 桌面端，再彻底清空当前生效登录凭证",
            ));
        }
        let cli_pids =
            process_exit::active_family_cli_pids(runner, &store.paths, "openai", true)?;
        if !cli_pids.is_empty() {
            let pids_str = cli_pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(CoreError::new(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Codex CLI 或辅助进程 (PID {pids_str})，请先退出后再彻底清空登录凭证"
                ),
            ));
        }
        Ok(())
    }
}

impl AgentAccountAdapter for ChatGptAccountAdapter {
    fn descriptor(&self) -> &'static AgentManifest {
        &CHATGPT_MANIFEST
    }

    fn active_slot_hint(&self, store: &StateStore) -> Option<String> {
        accounts::chatgpt_bundle::read_bundle_state(store).active_slot.or_else(|| {
            accounts::chatgpt::selection(store).ok().flatten().map(|selection| selection.slot.label().to_owned())
        })
    }

    fn has_legacy_slot(&self, store: &StateStore, slot: &str) -> bool {
        accounts::chatgpt::Slot::parse(Some(slot)).is_ok_and(|parsed| {
            accounts::chatgpt_bundle::has_saved_bundle(store, parsed)
                || accounts::chatgpt::slot_has_legacy_binding(store, parsed)
        })
    }

    fn native_archive_present(&self, store: &StateStore, slot: &str) -> Result<bool> {
        let slot = accounts::chatgpt::Slot::parse(Some(slot))?;
        Ok(accounts::chatgpt_bundle::has_any_saved_bundle_evidence(store, slot)
            || accounts::chatgpt::slot_has_legacy_binding(store, slot))
    }

    fn data_domain_for_slot(&self, slot: &str) -> String {
        format!("chatgpt_bundle_domain:{}", slot.to_ascii_uppercase())
    }

    fn status(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        _online: bool,
    ) -> Result<Value> {
        accounts::chatgpt::status_with_login(store, &RunnerRef(runner))
    }

    fn check_health(&self, store: &StateStore, runner: &dyn ReadRunner) -> Result<Value> {
        accounts::chatgpt_bundle::check_product_health(store, &RunnerRef(runner), "chatgpt")
    }

    fn observe_live_identity(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
    ) -> LiveAccountObservation {
        accounts::chatgpt_bundle::observe_live_chatgpt_identity_for_engine(store)
    }

    fn read_identity(&self, store: &StateStore, runner: &dyn ReadRunner) -> Result<Value> {
        accounts::chatgpt::identity::read(store, &RunnerRef(runner))
    }

    fn save_slot_native(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        target_slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        let parsed_in = input.cloned().unwrap_or_else(|| json!({}));
        let slot = accounts::chatgpt::Slot::parse(target_slot)?;
        if let Some(raw_json) = parsed_in
            .get("raw_auth_json")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let fallback_email = parsed_in
                .get("email")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            accounts::chatgpt_bundle::import_chatgpt_auth_json(store, slot, raw_json, fallback_email)
        } else {
            let token = parsed_in["source_token"].as_str().unwrap_or("");
            accounts::chatgpt::save(store, &RunnerRef(runner), slot, token)
        }
    }

    fn reconcile_slot_native(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
        target_slot: &str,
        allow_overwrite: bool,
        _sync_legacy: bool,
    ) -> Result<Value> {
        let slot = accounts::chatgpt::Slot::parse(Some(target_slot))?;
        accounts::chatgpt_bundle::reconcile_chatgpt_bundle(store, slot, allow_overwrite)
    }

    fn has_pending_native_switch_journal(&self, store: &StateStore) -> bool {
        accounts::chatgpt_bundle::has_pending_chatgpt_switch_journal(store)
    }

    fn recover_native_journal(&self, store: &StateStore, _runner: &dyn ReadRunner) -> Result<()> {
        accounts::chatgpt_bundle::recover_pending_chatgpt_switch(store)
    }

    fn verify_unbind_preconditions(
        &self, store: &StateStore, runner: &dyn ReadRunner, _slot: &str, purge_live: bool,
    ) -> Result<()> {
        if purge_live { Self::ensure_openai_stopped(store, runner)?; }
        Ok(())
    }

    fn unbind_slot_with_runner(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
        slot: &str,
        purge_live_login: bool,
    ) -> Result<Value> {
        let parsed = accounts::chatgpt::Slot::parse(Some(slot))?;
        if purge_live_login {
            Self::ensure_openai_stopped(store, runner)?;
        }
        accounts::chatgpt::unbind_with_options(store, parsed, purge_live_login)
    }

    fn clear_unassigned_live_login(
        &self,
        store: &StateStore,
        runner: &dyn ReadRunner,
    ) -> Result<Value> {
        Self::ensure_openai_stopped(store, runner)?;
        accounts::chatgpt_bundle::clear_unassigned_chatgpt_live_login(store)
    }
}

pub struct AntigravityAccountAdapter;

impl AgentAccountAdapter for AntigravityAccountAdapter {
    fn descriptor(&self) -> &'static AgentManifest {
        &ANTIGRAVITY_MANIFEST
    }

    fn resolve_slot_key(&self, store: &StateStore, raw_slot_or_id: &str) -> Result<String> {
        let trimmed = raw_slot_or_id.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new("invalid_account", "请指定目标 Antigravity 槽位"));
        }
        if let Some(letter) = accounts::antigravity::resolve_slot_letter_for_store(store, trimmed) {
            return Ok(letter);
        }
        if let Some(canon) = canonical_account_slot(trimmed) {
            return Ok(canon.to_owned());
        }
        Err(CoreError::new("invalid_account", "Antigravity 槽位或归档未找到"))
    }

    fn valid_slot_reference(&self, slot: &str) -> bool {
        !slot.is_empty() && slot.len() <= 128
            && slot.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    fn active_slot_hint(&self, store: &StateStore) -> Option<String> {
        accounts::antigravity::active_antigravity_slot_for_store(store)
    }

    fn has_legacy_slot(&self, store: &StateStore, slot: &str) -> bool {
        accounts::antigravity::has_stored_account(store, slot)
    }

    fn native_archive_present(&self, store: &StateStore, slot: &str) -> Result<bool> {
        accounts::antigravity::verify_stored_account_readonly(store, slot)
    }

    fn data_domain_for_slot(&self, _slot: &str) -> String {
        "antigravity_shared_credentials".into()
    }

    fn status(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
        online: bool,
    ) -> Result<Value> {
        accounts::antigravity::status_with_options(store, online)
    }

    fn check_health(&self, store: &StateStore, _runner: &dyn ReadRunner) -> Result<Value> {
        accounts::antigravity::check_health(store)
    }

    fn observe_live_identity(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
    ) -> LiveAccountObservation {
        accounts::antigravity::observe_live_antigravity_identity_for_engine(store)
    }

    fn save_slot_native(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
        target_slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        accounts::antigravity::save_or_update(store, target_slot, input)
    }

    fn import_accounts_native(&self, store: &StateStore, apply: bool) -> Result<Value> {
        accounts::antigravity::import_from_cockpit(store, apply)
    }

    fn collect_isolated_cli_sessions(&self, store: &StateStore) -> Vec<(String, u32)> {
        accounts::antigravity::active_isolated_cli_slot_leases(store)
    }

    fn unbind_slot_with_runner(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
        slot: &str,
        purge_live_login: bool,
    ) -> Result<Value> {
        accounts::antigravity::unbind_account_with_options(store, slot, purge_live_login)
    }

    fn clear_unassigned_live_login(
        &self,
        store: &StateStore,
        _runner: &dyn ReadRunner,
    ) -> Result<Value> {
        accounts::antigravity::clear_unassigned_antigravity_live_login(store)
    }
}

struct RunnerRef<'a>(&'a dyn ReadRunner);
impl ReadRunner for RunnerRef<'_> {
    fn run(
        &self,
        command: crate::commands::ReadCommand,
        input: &[u8],
        timeout: std::time::Duration,
        limit: usize,
    ) -> Result<crate::commands::Output> {
        self.0.run(command, input, timeout, limit)
    }
}

pub struct UnifiedSlotEngine;

/// Fine-grained persistence checkpoints during `unbind_slot_with_confirmation_and_observer_in`
/// for deterministic R57 persistence-fault injection tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnbindPersistenceStep {
    BeforeJournalReservation,
    BeforeAppliedJournal,
    BeforeIndexCommit,
    BeforeEnvironmentRetire,
    BeforeSyncAuthorizationRetire,
    BeforeFinalizeReceipt,
}

impl UnifiedSlotEngine {
    pub fn adapter_for(product: &str) -> Result<&'static dyn AgentAccountAdapter> {
        use std::sync::OnceLock;
        static ADAPTERS: OnceLock<AccountAdapterRegistry> = OnceLock::new();
        ADAPTERS.get_or_init(AccountAdapterRegistry::production)
            .require(CatalogRegistry::production(), product)
    }

    /// Reads `agent:<agent_id>:index-v2` without mutating disk when vault is uninitialized;
    /// fails closed (`archive_index_v2_unreadable`) if an existing v2 index blob fails AEAD authentication (§8.1).
    pub fn load_index_v2(store: &StateStore, product: &str) -> Result<AgentArchiveIndexV2> {
        Self::load_index_v2_in(store, CatalogRegistry::production(), product)
    }

    pub fn load_index_v2_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        product: &str,
    ) -> Result<AgentArchiveIndexV2> {
        let manifest = catalog.require_agent(Some(product))?;
        let key = index_v2_logical_key(manifest.id);
        match encrypted_vault::read_blob_json::<AgentArchiveIndexV2>(store, &key) {
            Ok(Some(idx)) => Ok(idx),
            Ok(None) => Ok(AgentArchiveIndexV2::empty(manifest.id)),
            Err(err) => Err(CoreError::new(
                "archive_index_v2_unreadable",
                &format!(
                    "产品 {} 的归档索引 index-v2 无法解密或完整性受损，已拒绝当作空库初始化: {err}",
                    manifest.id
                ),
            )),
        }
    }

    pub fn save_index_v2(store: &StateStore, index: &AgentArchiveIndexV2) -> Result<()> {
        let key = index_v2_logical_key(&index.agent_id);
        encrypted_vault::write_blob_json(store, &key, index)
    }

    /// Pure read-only lookup of a committed `ArchiveSlotEntryV2` in `index-v2` (R33):
    /// NEVER lazily mints a new `ArchiveId`, NEVER migrates legacy slot files, and NEVER writes to disk!
    pub fn lookup_committed_archive_slot_readonly(
        store: &StateStore,
        product: &str,
        slot: &str,
    ) -> Result<Option<ArchiveSlotEntryV2>> {
        Self::lookup_committed_archive_slot_readonly_in(
            store,
            CatalogRegistry::production(),
            product,
            slot,
        )
    }

    pub fn lookup_committed_archive_slot_readonly_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        product: &str,
        slot: &str,
    ) -> Result<Option<ArchiveSlotEntryV2>> {
        let manifest = catalog.require_agent(Some(product))?;
        let norm_slot = canonical_account_slot(slot)
            .map(str::to_owned)
            .unwrap_or_else(|| slot.trim().to_owned());
        let idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let found = idx
            .stored_slots
            .get(&norm_slot)
            .or_else(|| {
                idx.stored_slots.values().find(|e| {
                    e.archive_id == norm_slot || e.account_uid.as_deref() == Some(&norm_slot)
                })
            })
            .filter(|e| e.stored)
            .cloned();
        Ok(found)
    }

    /// Pure read-only check of whether a legacy v1 stored slot exists on disk whose v2 `ArchiveId`
    /// has not yet been confirmed/committed into `index-v2` (R33).
    pub fn is_legacy_slot_pending_archive_confirmation_readonly(
        store: &StateStore,
        product: &str,
        slot: &str,
    ) -> bool {
        let Ok(adapter) = Self::adapter_for(product) else {
            return false;
        };
        let manifest = adapter.descriptor();
        let norm_slot = canonical_account_slot(slot)
            .map(str::to_owned)
            .unwrap_or_else(|| slot.trim().to_owned());
        if let Ok(Some(_)) =
            Self::lookup_committed_archive_slot_readonly(store, manifest.id, &norm_slot)
        {
            return false;
        }
        let resolved_slot = adapter
            .resolve_slot_key(store, &norm_slot)
            .unwrap_or_else(|_| norm_slot.clone());
        crate::slot_passport_store::slot_has_bound_account(store, manifest.id, &norm_slot)
            || crate::slot_passport_store::slot_has_bound_account(store, manifest.id, &resolved_slot)
    }

    pub fn current_archive_id_for_slot(
        store: &StateStore,
        product: &str,
        slot: &str,
    ) -> Option<String> {
        Self::lookup_committed_archive_slot_readonly(store, product, slot)
            .ok()
            .flatten()
            .map(|entry| entry.archive_id)
    }

    /// Enumerates live per-instance supervised sessions via adapter hooks (zero product-name branches, R44, R71).
    pub fn collect_active_concurrent_sessions(
        store: &StateStore,
        agent_id: &str,
    ) -> Vec<ConcurrentClientSession> {
        Self::collect_active_concurrent_sessions_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            agent_id,
        )
    }

    pub fn collect_active_concurrent_sessions_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        agent_id: &str,
    ) -> Vec<ConcurrentClientSession> {
        let Some(manifest) = catalog.agent(agent_id) else {
            return Vec::new();
        };
        let family = manifest.policy_family_id();
        let now = native::now();
        let mut out = Vec::new();
        let mut covered_pids = std::collections::BTreeSet::<u32>::new();

        // 1. Live isolated CLI container leases queried through the registered `AgentAccountAdapter`
        if let Ok(adapter) = adapters.require(catalog, manifest.id) {
            for (slot_id, pid) in adapter.collect_isolated_cli_sessions(store) {
                let arc = Self::lookup_committed_archive_slot_readonly_in(
                    store,
                    catalog,
                    manifest.id,
                    &slot_id,
                )
                .ok()
                .flatten()
                .map(|e| e.archive_id);
                let env_rev = crate::slot_passport_store::read_slot_passport_in(
                    store,
                    catalog,
                    adapters,
                    manifest.id,
                    &slot_id,
                )
                .map(|p| p.environment_revision);
                covered_pids.insert(pid);
                out.push(ConcurrentClientSession {
                    session_id: format!("iso-cli-{}-{slot_id}-{pid}", manifest.id),
                    agent_id: manifest.id.to_owned(),
                    client_id: "cli".into(),
                    role: ClientRole::Cli,
                    slot_id: Some(slot_id.clone()),
                    archive_id: arc,
                    environment_revision: env_rev,
                    data_domain: Some(format!("{}_isolated_cli:{slot_id}", manifest.id)),
                    tunnel_id: "controlled-pf".into(),
                    pids: vec![pid],
                });
            }
        }

        // 2. Active supervised `SessionStore` record (including explicit `client_instances_v1`)
        if let Ok(Some(sess)) =
            crate::session_store::SessionStore::for_family(store.clone(), family).load(now)
        {
            if matches!(
                sess.state,
                agent_watch_core::session::Phase::Active
                    | agent_watch_core::session::Phase::Rechecking
            ) {
                if let Some(explicit_instances) = sess
                    .extra
                    .get(crate::session_store::SESSION_CLIENT_INSTANCES_KEY)
                    .and_then(|v| {
                        serde_json::from_value::<Vec<ConcurrentClientSession>>(v.clone()).ok()
                    })
                {
                    for inst in explicit_instances {
                        if inst.agent_id == manifest.id {
                            for &pid in &inst.pids {
                                covered_pids.insert(pid);
                            }
                            out.push(inst);
                        }
                    }
                }

                let bound_slot = sess
                    .extra
                    .get(crate::session_store::SESSION_BOUND_SLOT_KEY)
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let bound_arc = sess
                    .extra
                    .get(crate::session_store::SESSION_BOUND_ARCHIVE_KEY)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        bound_slot.as_deref().and_then(|sl| {
                            Self::lookup_committed_archive_slot_readonly(store, manifest.id, sl)
                                .ok()
                                .flatten()
                                .map(|e| e.archive_id)
                        })
                    });
                let env_rev = sess
                    .extra
                    .get(crate::session_store::SESSION_BOUND_ENV_REV_KEY)
                    .and_then(Value::as_u64);
                let bound_client_id = sess
                    .extra
                    .get(crate::session_store::SESSION_BOUND_CLIENT_KEY)
                    .and_then(Value::as_str);
                let bound_data_domain = sess
                    .extra
                    .get(crate::session_store::SESSION_BOUND_DATA_DOMAIN_KEY)
                    .and_then(Value::as_str)
                    .map(str::to_owned);

                let procs = crate::session_store::SessionStore::channel_processes(&sess)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let mut desktop_pids = Vec::new();
                let mut cli_pids = Vec::new();
                for p in &procs {
                    if covered_pids.contains(&p.pid) {
                        continue;
                    }
                    if p.role == ProcessRole::Cli {
                        cli_pids.push(p.pid);
                    } else if p.role == ProcessRole::DesktopMain {
                        desktop_pids.push(p.pid);
                    }
                }

                if !desktop_pids.is_empty() {
                    let resolved_gui = bound_client_id
                        .and_then(|cid| manifest.clients.iter().find(|c| c.client_id == cid))
                        .filter(|c| matches!(c.role, ClientRole::Desktop | ClientRole::Ide))
                        .or_else(|| {
                            let gui_candidates: Vec<_> = manifest
                                .clients
                                .iter()
                                .filter(|c| matches!(c.role, ClientRole::Desktop | ClientRole::Ide))
                                .collect();
                            (gui_candidates.len() == 1).then(|| gui_candidates[0])
                        });
                    if let Some(gui_client) = resolved_gui {
                        out.push(ConcurrentClientSession {
                            session_id: sess.session_id.clone(),
                            agent_id: manifest.id.to_owned(),
                            client_id: gui_client.client_id.to_owned(),
                            role: gui_client.role,
                            slot_id: bound_slot.clone(),
                            archive_id: bound_arc.clone(),
                            environment_revision: env_rev,
                            data_domain: bound_data_domain
                                .clone()
                                .or_else(|| gui_client.shared_data_domain.map(str::to_owned)),
                            tunnel_id: sess.context_id.clone(),
                            pids: desktop_pids,
                        });
                    }
                }

                if !cli_pids.is_empty() {
                    if let Some(cli_client) = bound_client_id
                        .and_then(|cid| manifest.clients.iter().find(|c| c.client_id == cid))
                        .filter(|c| c.role == ClientRole::Cli)
                        .or_else(|| manifest.clients.iter().find(|c| c.role == ClientRole::Cli))
                    {
                        let cli_shares_bound_archive = bound_client_id == Some(cli_client.client_id)
                            || (cli_client.shared_data_domain.is_some()
                                && bound_data_domain.as_deref() == cli_client.shared_data_domain);
                        out.push(ConcurrentClientSession {
                            session_id: if bound_client_id == Some(cli_client.client_id) {
                                sess.session_id.clone()
                            } else {
                                format!("{}-cli", sess.session_id)
                            },
                            agent_id: manifest.id.to_owned(),
                            client_id: cli_client.client_id.to_owned(),
                            role: ClientRole::Cli,
                            slot_id: if cli_shares_bound_archive {
                                bound_slot
                            } else {
                                None
                            },
                            archive_id: if cli_shares_bound_archive {
                                bound_arc
                            } else {
                                None
                            },
                            environment_revision: if cli_shares_bound_archive {
                                env_rev
                            } else {
                                None
                            },
                            data_domain: cli_client.shared_data_domain.map(str::to_owned),
                            tunnel_id: sess.context_id,
                            pids: cli_pids,
                        });
                    }
                }
            }
        }

        // 3. Live controlled slot browser instances (`ControlledWebContainer`)
        if let Some(web_client) = manifest.web_client() {
            if let Some(ns) = manifest.webcache_ns() {
                let (_, live_profiles) =
                    crate::controlled_browser::active_pf_slot_browser_tokens_and_profiles(store);
                let prefix = store.paths.home.join(".cache/io.darwin.webcache").join(ns);
                for prof in live_profiles {
                    let p = std::path::Path::new(&prof);
                    if let Ok(rel) = p.strip_prefix(&prefix) {
                        if let Some(name) = rel.to_str().and_then(|s| s.strip_prefix("slot-")) {
                            let sl = name.to_ascii_uppercase();
                            let arc =
                                Self::lookup_committed_archive_slot_readonly(store, manifest.id, &sl)
                                    .ok()
                                    .flatten()
                                    .map(|e| e.archive_id);
                            let env_rev = crate::slot_passport_store::read_slot_passport(
                                store,
                                manifest.id,
                                &sl,
                            )
                            .map(|pp| pp.environment_revision);
                            out.push(ConcurrentClientSession {
                                session_id: format!("web-{}-{sl}", manifest.id),
                                agent_id: manifest.id.to_owned(),
                                client_id: web_client.client_id.to_owned(),
                                role: ClientRole::Web,
                                slot_id: Some(sl.clone()),
                                archive_id: arc,
                                environment_revision: env_rev,
                                data_domain: Some(format!(
                                    "controlled_web_slot:{}:{sl}",
                                    manifest.id
                                )),
                                tunnel_id: "controlled-pf".into(),
                                pids: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_launch_via_microkernel_scheduler(
        store: &StateStore,
        config: &Config,
        target: LaunchTarget,
        explicit_slot: Option<&str>,
        target_archive_id: Option<&str>,
        switching_in_place: bool,
        check_active_slot_consistency: bool,
        audit: &Value,
        egress: &Value,
        now_secs: f64,
    ) -> Result<(PhaseExecutionPlan, crate::phase_executor::PhaseExecutionReport)> {
        let catalog = CatalogRegistry::production();
        let (manifest, client) = try_manifest_for_target(target).ok_or_else(|| {
            CoreError::new("unknown_client", "未在 AgentManifest 目录中找到启动目标客户端")
        })?;
        let op_id = format!("launch-{}-{}", manifest.id, Uuid::new_v4().simple());
        let ctx = crate::phase_executor::PhaseExecutionContext {
            store,
            catalog,
            account_adapters: &AccountAdapterRegistry::production(),
            config,
            launch_target: Some(target),
            target_slot: explicit_slot,
            target_archive_id,
            client_instance_id: None,
            expected_fact_generation: None,
            sampled_facts: &[],
            switching_in_place,
            check_active_slot_consistency,
            audit_evidence: Some(audit),
            egress_evidence: Some(egress),
            now_secs,
        };
        crate::phase_executor::build_and_execute_production_phase(
            &ctx,
            manifest.id,
            Some(client.client_id),
            LifecyclePhase::Launch,
            &op_id,
            "launch_admission",
        )
    }

    pub fn hydrate_index_from_adapter_status(
        store: &StateStore,
        agent_id: &str,
        adapter_status: &Value,
    ) -> Result<AgentArchiveIndexV2> {
        Self::hydrate_index_from_adapter_status_in(
            store,
            CatalogRegistry::production(),
            agent_id,
            adapter_status,
        )
    }

    pub fn hydrate_index_from_adapter_status_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        agent_id: &str,
        adapter_status: &Value,
    ) -> Result<AgentArchiveIndexV2> {
        let (idx, _) = Self::project_or_commit_index_from_adapter_status_in(
            store,
            catalog,
            agent_id,
            adapter_status,
            true,
        )?;
        Ok(idx)
    }

    fn project_or_commit_index_from_adapter_status_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        agent_id: &str,
        adapter_status: &Value,
        persist_changes: bool,
    ) -> Result<(AgentArchiveIndexV2, bool)> {
        let mut idx = Self::load_index_v2_in(store, catalog, agent_id)?;
        let mut mutated = false;
        let ts = now_ms();

        if let Some(sel) = adapter_status
            .get("selected")
            .or_else(|| adapter_status.get("current"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm_sel = canonical_account_slot(sel)
                .map(str::to_owned)
                .unwrap_or_else(|| sel.to_owned());
            if idx.selected_slot.as_deref() != Some(norm_sel.as_str()) {
                idx.selected_slot = Some(norm_sel);
                mutated = true;
            }
        }

        let journal_exists =
            encrypted_vault::blob_exists(store, &tx_journal_v2_logical_key(agent_id))
                || adapter_status
                    .get("recovery_required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
        if idx.recovery_required != journal_exists {
            idx.recovery_required = journal_exists;
            mutated = true;
        }

        if let Some(arr) = adapter_status.get("accounts").and_then(Value::as_array) {
            for row in arr {
                let raw_slot = row
                    .get("slot")
                    .or_else(|| row.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let Some(slot_str) =
                    canonical_account_slot(raw_slot)
                        .map(str::to_owned)
                        .or_else(|| {
                            let t = raw_slot.trim();
                            (!t.is_empty()).then(|| t.to_owned())
                        })
                else {
                    continue;
                };
                let is_stored = row
                    .get("stored")
                    .or_else(|| row.get("saved"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let uid = row
                    .get("account_uid")
                    .or_else(|| row.get("user_id"))
                    .or_else(|| row.get("uuid"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let email = row
                    .get("email")
                    .or_else(|| row.get("account_label"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let plan_type = row
                    .get("plan_type")
                    .or_else(|| row.get("plan"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let dev_short = row
                    .get("device_id_short")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                if is_stored {
                    if !persist_changes {
                        let entry = idx.stored_slots.get(&slot_str);
                        let current_archive = entry.is_some_and(|entry| entry.stored && !is_distinct_account_identity(
                            entry.account_uid.as_deref(), entry.email.as_deref(), uid.as_deref(), email.as_deref(),
                        ));
                        if !current_archive {
                            idx.stored_slots.remove(&slot_str);
                            mutated = true;
                        }
                        continue;
                    }
                    match idx.stored_slots.get_mut(&slot_str) {
                        Some(existing) => {
                            let distinct = is_distinct_account_identity(
                                existing.account_uid.as_deref(),
                                existing.email.as_deref(),
                                uid.as_deref(),
                                email.as_deref(),
                            );
                            if !existing.stored || distinct {
                                existing.archive_id = mint_fresh_archive_id();
                                existing.revision = 1;
                                existing.stored = true;
                                existing.account_uid = uid;
                                existing.email = email;
                                existing.plan_type = plan_type;
                                existing.device_id_short = dev_short;
                                existing.updated_at_ms = ts;
                                if persist_changes {
                                    write_archive_meta_blob(store, agent_id, existing)?;
                                }
                                mutated = true;
                            } else if existing.account_uid != uid
                                || existing.email != email
                                || existing.plan_type != plan_type
                                || existing.device_id_short != dev_short
                            {
                                existing.revision = existing.revision.saturating_add(1);
                                if uid.is_some() {
                                    existing.account_uid = uid;
                                }
                                if email.is_some() {
                                    existing.email = email;
                                }
                                if plan_type.is_some() {
                                    existing.plan_type = plan_type;
                                }
                                if dev_short.is_some() {
                                    existing.device_id_short = dev_short;
                                }
                                existing.updated_at_ms = ts;
                                if persist_changes {
                                    write_archive_meta_blob(store, agent_id, existing)?;
                                }
                                mutated = true;
                            }
                        }
                        None => {
                            let entry = ArchiveSlotEntryV2 {
                                slot_id: slot_str.clone(),
                                archive_id: mint_fresh_archive_id(),
                                revision: 1,
                                stored: true,
                                account_uid: uid,
                                email,
                                plan_type,
                                device_id_short: dev_short,
                                cleanup_pending: Vec::new(),
                                updated_at_ms: ts,
                            };
                            if persist_changes {
                                write_archive_meta_blob(store, agent_id, &entry)?;
                            }
                            idx.stored_slots.insert(slot_str, entry);
                            mutated = true;
                        }
                    }
                } else if idx.stored_slots.remove(&slot_str).is_some() {
                    mutated = true;
                }
            }
        }

        if mutated && persist_changes {
            idx.revision = idx.revision.saturating_add(1);
            Self::save_index_v2(store, &idx)?;
        }
        Ok((idx, mutated))
    }

    pub fn record_slot_commit(
        store: &StateStore,
        product: &str,
        slot: &str,
        account_uid: Option<&str>,
        email: Option<&str>,
        plan_type: Option<&str>,
        force_new_archive_id: bool,
    ) -> Result<ArchiveSlotEntryV2> {
        Self::record_slot_commit_in(
            store,
            CatalogRegistry::production(),
            product,
            slot,
            account_uid,
            email,
            plan_type,
            force_new_archive_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_slot_commit_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        product: &str,
        slot: &str,
        account_uid: Option<&str>,
        email: Option<&str>,
        plan_type: Option<&str>,
        force_new_archive_id: bool,
    ) -> Result<ArchiveSlotEntryV2> {
        let manifest = catalog.require_agent(Some(product))?;
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("record_slot_commit"))?;
        let _sync_auth = store.lock(&crate::conversation_sync::sync_auth_lock_name(manifest.id), None)?;
        if encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &tx_journal_v2_logical_key(manifest.id))?.is_some() {
            return Err(CoreError::new("account_transaction_in_progress", "账号索引仍有在途事务"));
        }
        let norm_slot = canonical_account_slot(slot)
            .map(str::to_owned)
            .unwrap_or_else(|| slot.trim().to_owned());
        let mut idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let ts = now_ms();

        let entry = match idx.stored_slots.get(&norm_slot) {
            Some(prev)
                if prev.stored
                    && !force_new_archive_id
                    && !is_distinct_account_identity(
                        prev.account_uid.as_deref(),
                        prev.email.as_deref(),
                        account_uid,
                        email,
                    ) =>
            {
                ArchiveSlotEntryV2 {
                    slot_id: norm_slot.clone(),
                    archive_id: prev.archive_id.clone(),
                    revision: prev.revision.saturating_add(1),
                    stored: true,
                    account_uid: account_uid
                        .map(str::to_owned)
                        .or_else(|| prev.account_uid.clone()),
                    email: email.map(str::to_owned).or_else(|| prev.email.clone()),
                    plan_type: plan_type
                        .map(str::to_owned)
                        .or_else(|| prev.plan_type.clone()),
                    device_id_short: prev.device_id_short.clone(),
                    cleanup_pending: Vec::new(),
                    updated_at_ms: ts,
                }
            }
            _ => ArchiveSlotEntryV2 {
                slot_id: norm_slot.clone(),
                archive_id: mint_fresh_archive_id(),
                revision: 1,
                stored: true,
                account_uid: account_uid.map(str::to_owned),
                email: email.map(str::to_owned),
                plan_type: plan_type.map(str::to_owned),
                device_id_short: None,
                cleanup_pending: Vec::new(),
                updated_at_ms: ts,
            },
        };

        write_archive_meta_blob(store, manifest.id, &entry)?;
        idx.reserved_slots.remove(&norm_slot);
        idx.stored_slots.insert(norm_slot, entry.clone());
        idx.revision = idx.revision.saturating_add(1);
        Self::save_index_v2(store, &idx)?;
        Ok(entry)
    }

    // MARK: - Mandatory Destructive Confirmation Preparation & Verification (R36)

    /// Pure read-only snapshot generator for destructive account confirmations (`account prepare-confirm`, R36).
    /// Zero disk mutation; reads actual live credential identity and current archive/index revisions.
    pub fn prepare_destructive_confirmation(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        slot_opt: Option<&str>,
        action: &str,
        cleanup_scope: &str,
    ) -> Result<DestructiveAccountConfirmation> {
        Self::prepare_destructive_confirmation_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            slot_opt,
            action,
            cleanup_scope,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_destructive_confirmation_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        slot_opt: Option<&str>,
        action: &str,
        cleanup_scope: &str,
    ) -> Result<DestructiveAccountConfirmation> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let projected_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let resolved_slot = match slot_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(adapter.resolve_slot_key(store, s)?),
            None => None,
        };
        let slot_entry = resolved_slot
            .as_deref()
            .and_then(|sl| projected_idx.stored_slots.get(sl));
        let live_obs = adapter.observe_live_identity(store, runner);
        let live_token = live_obs.identity_token().map(str::to_owned);

        Ok(DestructiveAccountConfirmation {
            operation_id: Some(format!(
                "confirm-{}-{}-{}",
                manifest.id,
                action,
                Uuid::new_v4().simple()
            )),
            agent_id: Some(manifest.id.to_owned()),
            expected_environment_revision: (action == "cleanup_environment").then(|| {
                resolved_slot.as_deref().and_then(|slot| {
                    crate::slot_passport_store::read_slot_passport_in(
                        store,
                        catalog,
                        adapters,
                        manifest.id,
                        slot,
                    )
                }).map_or(0, |passport| passport.environment_revision)
            }),
            expected_slot_id: resolved_slot,
            expected_archive_id: slot_entry.map(|e| e.archive_id.clone()),
            expected_archive_revision: slot_entry.map(|e| e.revision),
            expected_index_revision: Some(projected_idx.revision),
            expected_live_identity: live_token,
            action: Some(action.to_owned()),
            cleanup_scope: Some(cleanup_scope.to_owned()),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_destructive_confirmation_locked(
        confirmation: &DestructiveAccountConfirmation,
        agent_id: &str,
        expected_slot: Option<&str>,
        expected_action: &str,
        expected_scope: &str,
        current_index_revision: u64,
        current_slot_entry: Option<&ArchiveSlotEntryV2>,
        live_obs: &LiveAccountObservation,
        touches_live_credentials: bool,
    ) -> Result<String> {
        let op_id = confirmation
            .operation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "破坏性账号操作缺少确认关联的 operation_id，请求已被拒绝",
                )
            })?
            .to_owned();

        let conf_agent = confirmation
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "破坏性账号确认缺少绑定的 agent_id",
                )
            })?;
        if conf_agent != agent_id {
            return Err(CoreError::new(
                "destructive_confirmation_target_mismatch",
                &format!(
                    "破坏性确认绑定的产品 ({conf_agent}) 与实际请求目标 ({agent_id}) 不一致"
                ),
            ));
        }

        let conf_action = confirmation
            .action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "破坏性账号确认缺少绑定的 action 操作类型",
                )
            })?;
        let conf_scope = confirmation
            .cleanup_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "破坏性账号确认缺少绑定的 cleanup_scope 清理范围",
                )
            })?;
        if conf_action != expected_action || conf_scope != expected_scope {
            return Err(CoreError::new(
                "destructive_confirmation_scope_mismatch",
                &format!(
                    "确认的清理范围 ({conf_action}/{conf_scope}) 与本次执行范围 ({expected_action}/{expected_scope}) 不符，请求已被拒绝"
                ),
            ));
        }

        if let Some(exp_slot) = expected_slot {
            let Some(conf_slot) = confirmation
                .expected_slot_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(CoreError::new(
                    "missing_destructive_confirmation",
                    "破坏性账号确认缺少绑定的目标槽位 expected_slot_id",
                ));
            };
            if !conf_slot.eq_ignore_ascii_case(exp_slot) {
                return Err(CoreError::new(
                    "destructive_confirmation_target_mismatch",
                    &format!("确认绑定的槽位 ({conf_slot}) 与执行槽位 ({exp_slot}) 不一致"),
                ));
            }
        } else if confirmation.expected_slot_id.is_some() {
            return Err(CoreError::new("destructive_confirmation_target_mismatch", "此确认不能绑定已归档槽位"));
        }

        let Some(exp_idx_rev) = confirmation.expected_index_revision else {
            return Err(CoreError::new(
                "missing_destructive_confirmation",
                "破坏性账号确认缺少 expected_index_revision 索引修订",
            ));
        };
        if current_index_revision != exp_idx_rev {
            return Err(CoreError::new(
                "stale_destructive_confirmation",
                &format!(
                    "确认窗口打开后账号索引已发生变化（预期修订 {exp_idx_rev}，当前 {current_index_revision}），旧确认已失效，请刷新后重新确认"
                ),
            ));
        }

        if let Some(entry) = current_slot_entry {
            if confirmation.expected_archive_id.as_deref() != Some(entry.archive_id.as_str()) {
                return Err(CoreError::new(
                    "stale_destructive_confirmation",
                    "确认窗口打开后目标槽位的归档账号身份已被替换或缺少归档身份绑定，旧确认已失效",
                ));
            }
            if confirmation.expected_archive_revision != Some(entry.revision) {
                return Err(CoreError::new(
                    "stale_destructive_confirmation",
                    "确认窗口打开后目标归档的登录资料修订已变更，旧确认已失效",
                ));
            }
        } else if confirmation.expected_archive_id.is_some() || confirmation.expected_archive_revision.is_some() {
            return Err(CoreError::new(
                "stale_destructive_confirmation",
                "确认窗口打开后目标槽位归档已被移除，旧确认已失效",
            ));
        }

        if touches_live_credentials {
            let Some(actual_live) = live_obs.identity_token() else {
                return Err(CoreError::new(
                    "live_identity_unverified",
                    "无法核实当前本机实际登录凭据身份，已暂停清理操作",
                ));
            };
            let expected = confirmation.expected_live_identity.as_deref().filter(|value| !value.trim().is_empty())
                .ok_or_else(|| CoreError::new("missing_destructive_confirmation", "确认缺少所见的实际登录身份"))?;
            if actual_live != expected {
                return Err(CoreError::new("stale_destructive_confirmation", "确认窗口打开后实际登录身份已变更"));
            }
        } else if let (Some(ref exp_live), Some(actual_live)) =
            (&confirmation.expected_live_identity, live_obs.identity_token())
        {
            if actual_live != exp_live {
                return Err(CoreError::new(
                    "stale_destructive_confirmation",
                    "确认窗口打开后本机当前登录身份已变更",
                ));
            }
        }

        Ok(op_id)
    }

    /// Stage 1 (`planned`): Read-only preview of a switch operation with zero disk/process mutation (§7.2).
    pub fn plan_switch(
        store: &StateStore,
        product: &str,
        target_slot: &str,
        launch_after: bool,
    ) -> Result<Value> {
        let adapter = Self::adapter_for(product)?;
        let manifest = adapter.descriptor();
        let norm_slot = adapter.resolve_slot_key(store, target_slot)?;
        let cfg = (ConfigStore {
            storage: store.clone(),
        })
        .load()?;
        let require_exit = cfg.require_exit_before_switch_for_agent(manifest.id);
        let require_same_account = cfg.require_desktop_cli_same_account_for_agent(manifest.id);
        let confirm_version = cfg.require_verified_version_for_agent(manifest.id);
        let supports_hot_reload = manifest.has_capability(NativeCapability::AccountHotReload);
        let idx = Self::load_index_v2(store, manifest.id)?;
        let target_entry = idx.stored_slots.get(&norm_slot);
        let passport =
            crate::slot_passport_store::read_slot_passport(store, manifest.id, &norm_slot);

        Ok(json!({
            "status": "ok",
            "stage": AccountTxStage::Planned.as_str(),
            "grants_launch_permission": false,
            "effective": false,
            "agent_id": manifest.id,
            "target_slot": norm_slot,
            "target_archive_id": target_entry.map(|e| &e.archive_id),
            "target_archive_revision": target_entry.map(|e| e.revision),
            "expected_index_revision": idx.revision,
            "require_exit_before_switch": require_exit,
            "supports_hot_reload": supports_hot_reload,
            "effective_mode": if require_exit || !supports_hot_reload { "quiesce_and_exit" } else { "controlled_hot_reload" },
            "require_same_account": require_same_account,
            "confirm_new_version": confirm_version,
            "dedicated_environment_revision": passport.as_ref().map(|p| p.environment_revision),
            "launch_after": launch_after,
        }))
    }

    // MARK: - Atomic Reservation, Concurrency & 6-State OperationId Idempotency (R37)

    pub fn reserve_operation(
        store: &StateStore,
        product: &str,
        operation_id: &str,
        action: &str,
        target_slot: &str,
        payload_fingerprint: &str,
        launch_after: bool,
    ) -> Result<(AgentArchiveIndexV2, Option<Value>, AccountTxJournalV2)> {
        Self::reserve_operation_with_expected_revision(
            store,
            product,
            operation_id,
            action,
            target_slot,
            payload_fingerprint,
            launch_after,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reserve_operation_with_expected_revision(
        store: &StateStore,
        product: &str,
        operation_id: &str,
        action: &str,
        target_slot: &str,
        payload_fingerprint: &str,
        launch_after: bool,
        expected_index_revision: Option<u64>,
    ) -> Result<(AgentArchiveIndexV2, Option<Value>, AccountTxJournalV2)> {
        let catalog = CatalogRegistry::production();
        let manifest = catalog.require_agent(Some(product))?;
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("reserve_operation"))?;
        match Self::reserve_operation_locked_in(
            store,
            catalog,
            manifest.id,
            operation_id,
            action,
            target_slot,
            &format!("{}:slot:{target_slot}", manifest.id),
            payload_fingerprint,
            launch_after,
            false,
            expected_index_revision,
        )? {
            ReservationOutcome::Reserved { index, journal } => Ok((index, None, journal)),
            ReservationOutcome::ImmediateReceipt(val) => {
                let idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
                let dummy = AccountTxJournalV2 {
                    schema: 2,
                    operation_id: operation_id.trim().to_owned(),
                    agent_id: manifest.id.to_owned(),
                    action: action.to_owned(),
                    stage: AccountTxStage::Completed,
                    source_slot: idx.selected_slot.clone(),
                    source_archive_id: None,
                    source_archive_revision: None,
                    target_slot: target_slot.to_owned(),
                    target_archive_id: String::new(),
                    target_archive_revision: None,
                    data_domain: String::new(),
                    expected_index_revision: idx.revision,
                    payload_fingerprint: payload_fingerprint.to_owned(),
                    require_exit: true,
                    launch_after,
                    purge_live_login: false,
                    pre_unbind_live: None,
                    saved_archive_candidate: None,
                    post_switch_sync_pending: false,
                    pending_intent: None,
                    pause_reason: None,
                    started_at_ms: now_ms(),
                    updated_at_ms: now_ms(),
                    verified_steps: vec!["immediate_disposition".into()],
                };
                Ok((idx, Some(val), dummy))
            }
            ReservationOutcome::RouteToRecovery(j) => Err(CoreError::new(
                "account_transaction_recovery_required",
                &format!(
                    "相同 operation_id '{}' 的原事务处于待恢复状态 (阶段 {})，请通过恢复判断收敛，禁止重置为新事务",
                    j.operation_id,
                    j.stage.as_str()
                ),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_operation_locked_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        agent_id: &str,
        operation_id: &str,
        action: &str,
        target_slot: &str,
        data_domain: &str,
        payload_fingerprint: &str,
        launch_after: bool,
        purge_live_login: bool,
        expected_index_revision: Option<u64>,
    ) -> Result<ReservationOutcome> {
        let op_id = operation_id.trim();
        if op_id.is_empty() || op_id.len() > 128 {
            return Err(CoreError::new(
                "invalid_operation_id",
                "operation_id 不能为空或超长",
            ));
        }
        let manifest = catalog.require_agent(Some(agent_id))?;
        let norm_slot = canonical_account_slot(target_slot)
            .map(str::to_owned)
            .unwrap_or_else(|| target_slot.trim().to_owned());
        let mut idx = Self::load_index_v2_in(store, catalog, manifest.id)?;

        // 1. Inspect active `tx-journal-v2` FIRST under `account-tx-<agent_id>` lock (zero TOCTOU race!)
        let journal_key = tx_journal_v2_logical_key(manifest.id);
        match encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &journal_key) {
            Err(err) => {
                return Err(CoreError::new(
                    "tx_journal_corrupted_recovery_required",
                    &format!(
                        "产品 {} 的账号事务日志 tx-journal-v2 损坏或无法解密，已保留恢复证据并阻止覆盖: {err}",
                        manifest.id
                    ),
                ));
            }
            Ok(Some(active_journal)) => {
                if active_journal.operation_id == op_id {
                    if active_journal.action != action
                        || active_journal.target_slot != norm_slot
                        || active_journal.payload_fingerprint != payload_fingerprint
                    {
                        return Err(CoreError::new(
                            "operation_id_conflict",
                            &format!(
                                "operation_id '{op_id}' 已绑定其他目标或参数，禁止篡改目标重放"
                            ),
                        ));
                    }
                    // R37 6-state table for active/uncompleted journal with the SAME `operation_id`:
                    return match active_journal.stage {
                        AccountTxStage::Paused => Ok(ReservationOutcome::ImmediateReceipt(json!({
                            "status": "paused",
                            "operation_id": op_id,
                            "agent_id": manifest.id,
                            "stage": "paused",
                            "pause_reason": active_journal.pause_reason,
                            "target_slot": active_journal.target_slot,
                            "verified_steps": active_journal.verified_steps,
                        }))),
                        AccountTxStage::RecoveryRequired => {
                            Ok(ReservationOutcome::RouteToRecovery(active_journal))
                        }
                        AccountTxStage::Completed => {
                            Ok(ReservationOutcome::ImmediateReceipt(json!({
                                "status": "ok",
                                "idempotent_replay": true,
                                "operation_id": op_id,
                                "agent_id": manifest.id,
                                "stage": "completed",
                            })))
                        }
                        in_prog => Ok(ReservationOutcome::ImmediateReceipt(json!({
                            "status": "in_progress",
                            "operation_id": op_id,
                            "agent_id": manifest.id,
                            "stage": in_prog.as_str(),
                            "pending_intent": active_journal.pending_intent,
                            "target_slot": active_journal.target_slot,
                            "verified_steps": active_journal.verified_steps,
                        }))),
                    };
                }
                // Different `operation_id` while another transaction holds `tx-journal-v2`: reject!
                return Err(CoreError::new(
                    "account_transaction_in_progress",
                    &format!(
                        "产品 {} 存在未完成的账号事务 '{}' (阶段 {})，请先执行恢复或等待当前事务结束，禁止覆盖既有事务日志",
                        manifest.id,
                        active_journal.operation_id,
                        active_journal.stage.as_str()
                    ),
                ));
            }
            Ok(None) => {}
        }

        // 2. Check historical `idx.operations` for completed / paused / recovery records with `op_id`
        if let Some(existing) = idx.operations.iter().find(|o| o.operation_id == op_id) {
            if existing.action != action
                || existing.target_slot.as_deref() != Some(norm_slot.as_str())
                || existing.payload_fingerprint != payload_fingerprint
            {
                return Err(CoreError::new(
                    "operation_id_conflict",
                    &format!(
                        "operation_id '{op_id}' 已绑定其他目标或参数，禁止篡改目标重放"
                    ),
                ));
            }
            if existing.completed {
                let mut cached = existing.receipt_summary.clone().unwrap_or_else(|| {
                    json!({
                        "status": "ok",
                        "operation_id": op_id,
                        "stage": existing.stage.as_str(),
                    })
                });
                if let Some(obj) = cached.as_object_mut() {
                    obj.insert("idempotent_replay".into(), json!(true));
                    obj.insert("operation_id".into(), json!(op_id));
                }
                return Ok(ReservationOutcome::ImmediateReceipt(cached));
            }
            if existing.stage == AccountTxStage::Paused {
                return Ok(ReservationOutcome::ImmediateReceipt(json!({
                    "status": "paused",
                    "operation_id": op_id,
                    "agent_id": manifest.id,
                    "stage": "paused",
                    "pause_reason": existing.pause_reason,
                })));
            }
            if existing.stage == AccountTxStage::RecoveryRequired {
                return Err(CoreError::new(
                    "account_transaction_recovery_required",
                    "原操作处于待恢复状态，请先执行事务恢复核验",
                ));
            }
            return Ok(ReservationOutcome::ImmediateReceipt(json!({
                "status": "in_progress",
                "operation_id": op_id,
                "agent_id": manifest.id,
                "stage": existing.stage.as_str(),
            })));
        }

        // 3. Validate `expected_index_revision` and `cleanup_pending_slots`
        if let Some(exp_rev) = expected_index_revision {
            if idx.revision != exp_rev {
                return Err(CoreError::new(
                    "account_index_revision_conflict",
                    &format!(
                        "产品 {} 账号归档索引修订已变更（预期 {}，当前 {}），请刷新后重试",
                        manifest.id, exp_rev, idx.revision
                    ),
                ));
            }
        }
        if idx.cleanup_pending_slots.iter().any(|s| s == &norm_slot) {
            return Err(CoreError::new(
                "slot_cleanup_pending",
                &format!(
                    "槽位 {norm_slot} 尚有未确认完成的凭据隔离清理任务 (cleanup_pending)，完成核验前禁止复用该槽位"
                ),
            ));
        }

        let cfg = (ConfigStore {
            storage: store.clone(),
        })
        .load()?;
        let require_exit = cfg.require_exit_before_switch_for_agent_in(catalog, manifest.id);
        let source_slot = idx.selected_slot.clone();
        let source_archive_id = source_slot
            .as_deref()
            .and_then(|s| idx.stored_slots.get(s))
            .map(|e| e.archive_id.clone());
        let target_archive_id = idx
            .stored_slots
            .get(&norm_slot)
            .map(|e| e.archive_id.clone())
            .unwrap_or_else(mint_fresh_archive_id);

        let ts = now_ms();
        let journal = AccountTxJournalV2 {
            schema: 2,
            operation_id: op_id.to_owned(),
            agent_id: manifest.id.to_owned(),
            action: action.to_owned(),
            stage: AccountTxStage::Reserved,
            source_archive_revision: source_slot.as_deref().and_then(|slot| idx.stored_slots.get(slot)).map(|entry| entry.revision),
            source_slot,
            source_archive_id,
            target_slot: norm_slot.clone(),
            target_archive_id: target_archive_id.clone(),
            target_archive_revision: idx.stored_slots.get(&norm_slot).map(|entry| entry.revision),
            data_domain: data_domain.to_owned(),
            expected_index_revision: idx.revision,
            payload_fingerprint: payload_fingerprint.to_owned(),
            require_exit,
            launch_after,
            purge_live_login,
            pre_unbind_live: None,
            saved_archive_candidate: None,
            post_switch_sync_pending: false,
            pending_intent: None,
            pause_reason: None,
            started_at_ms: ts,
            updated_at_ms: ts,
            verified_steps: vec![
                "planned:request_validated".into(),
                "reserved:domain_locked_and_journaled".into(),
            ],
        };

        if idx.operations.len() >= 64 {
            let retired = idx.operations.iter().position(|entry| entry.completed
                && entry.receipt_summary.as_ref().is_none_or(|receipt| receipt["post_switch_conversation_sync"]["status"] != "pending"))
                .ok_or_else(|| CoreError::new("account_operation_history_pending", "存在过多未完成的账号操作，需先恢复"))?;
            idx.operations.remove(retired);
        }
        let _sync_auth = store.lock(&crate::conversation_sync::sync_auth_lock_name(manifest.id), None)?;
        encrypted_vault::write_blob_json(store, &journal_key, &journal)?;

        if !idx.stored_slots.contains_key(&norm_slot) {
            idx.reserved_slots.insert(
                norm_slot.clone(),
                ReservedSlotEntryV2 {
                    slot_id: norm_slot.clone(),
                    archive_id: target_archive_id.clone(),
                    operation_id: op_id.to_owned(),
                    action: action.to_owned(),
                    stage: AccountTxStage::Reserved,
                    reserved_at_ms: ts,
                },
            );
        }
        idx.operations.push(AccountOperationRecordV2 {
            operation_id: op_id.to_owned(),
            action: action.to_owned(),
            target_slot: Some(norm_slot),
            target_archive_id: Some(target_archive_id),
            payload_fingerprint: payload_fingerprint.to_owned(),
            stage: AccountTxStage::Reserved,
            completed: false,
            pause_reason: None,
            updated_at_ms: ts,
            receipt_summary: None,
        });
        Self::save_index_v2(store, &idx)?;
        Ok(ReservationOutcome::Reserved {
            index: idx,
            journal,
        })
    }

    /// Verifies that `tx-journal-v2` on disk still belongs to `journal.operation_id` before
    /// advancing stages, finalizing, or releasing resources (R37).
    pub fn verify_journal_ownership_on_disk(
        store: &StateStore,
        journal: &AccountTxJournalV2,
    ) -> Result<()> {
        let key = tx_journal_v2_logical_key(&journal.agent_id);
        match encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &key)? {
            Some(on_disk) if on_disk.operation_id == journal.operation_id => Ok(()),
            Some(other) => Err(CoreError::new(
                "tx_journal_ownership_mismatch",
                &format!(
                    "事务日志归属已变更（预期 '{}'，磁盘当前 '{}'），拒绝继续修改或释放资源",
                    journal.operation_id, other.operation_id
                ),
            )),
            None => Err(CoreError::new(
                "tx_journal_missing_during_active_op",
                &format!("活动事务 '{}' 的日志记录丢失，已拒绝静默提交", journal.operation_id),
            )),
        }
    }

    pub fn advance_journal_stage(
        store: &StateStore,
        journal: &mut AccountTxJournalV2,
        next_stage: AccountTxStage,
        step_note: &str,
    ) -> Result<()> {
        Self::verify_journal_ownership_on_disk(store, journal)?;
        journal.stage = next_stage;
        journal.updated_at_ms = now_ms();
        journal
            .verified_steps
            .push(format!("{}:{step_note}", next_stage.as_str()));
        encrypted_vault::write_blob_json(
            store,
            &tx_journal_v2_logical_key(&journal.agent_id),
            journal,
        )
    }

    pub fn finalize_operation(
        store: &StateStore,
        journal: &AccountTxJournalV2,
        final_stage: AccountTxStage,
        receipt_summary: Value,
    ) -> Result<()> {
        Self::finalize_operation_in(
            store,
            CatalogRegistry::production(),
            journal,
            final_stage,
            receipt_summary,
        )
    }

    pub fn finalize_operation_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        journal: &AccountTxJournalV2,
        final_stage: AccountTxStage,
        receipt_summary: Value,
    ) -> Result<()> {
        Self::verify_journal_ownership_on_disk(store, journal)?;
        let keep_journal = matches!(
            final_stage,
            AccountTxStage::RecoveryRequired | AccountTxStage::Paused
        );
        let mut idx = Self::load_index_v2_in(store, catalog, &journal.agent_id)?;
        if !keep_journal {
            idx.reserved_slots.remove(&journal.target_slot);
        }
        idx.recovery_required = keep_journal;
        if let Some(op) = idx
            .operations
            .iter_mut()
            .find(|o| o.operation_id == journal.operation_id)
        {
            op.stage = final_stage;
            op.completed = !keep_journal;
            op.pause_reason = journal.pause_reason.clone();
            op.updated_at_ms = now_ms();
            op.receipt_summary = Some(receipt_summary);
        }
        idx.revision = idx.revision.saturating_add(1);
        Self::save_index_v2(store, &idx)?;
        if !keep_journal {
            encrypted_vault::delete_blob(store, &tx_journal_v2_logical_key(&journal.agent_id));
        }
        Ok(())
    }

    fn abort_pre_apply_reservation_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        journal: &AccountTxJournalV2,
    ) {
        if Self::verify_journal_ownership_on_disk(store, journal).is_err() {
            return;
        }
        if let Ok(mut idx) = Self::load_index_v2_in(store, catalog, &journal.agent_id) {
            idx.reserved_slots.remove(&journal.target_slot);
            idx.operations
                .retain(|o| o.operation_id != journal.operation_id);
            if Self::save_index_v2(store, &idx).is_ok() {
                encrypted_vault::delete_blob(store, &tx_journal_v2_logical_key(&journal.agent_id));
            }
        }
    }

    // MARK: - Unified Read & Health Entry Points (R44)

    pub fn status(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        online: bool,
    ) -> Result<Value> {
        Self::status_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            online,
            MAX_DYNAMIC_ACCOUNT_SLOTS,
        )
    }

    pub fn status_with_capacity_limit(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        online: bool,
        capacity_limit: usize,
    ) -> Result<Value> {
        Self::status_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            online,
            capacity_limit,
        )
    }

    pub fn status_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        online: bool,
        capacity_limit: usize,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let mut raw = adapter.status(store, runner, online)?;
        let (idx, unpersisted_legacy_hydration) =
            Self::project_or_commit_index_from_adapter_status_in(
                store,
                catalog,
                manifest.id,
                &raw,
                false,
            )?;
        let live_obs = adapter.observe_live_identity(store, runner);
        Self::enrich_account_receipt_with_index_v2(
            &mut raw,
            manifest.id,
            &idx,
            &live_obs,
            capacity_limit,
            unpersisted_legacy_hydration,
            true,
        );
        Ok(raw)
    }

    fn enrich_account_receipt_with_index_v2(
        raw: &mut Value,
        agent_id: &str,
        idx: &AgentArchiveIndexV2,
        live_obs: &LiveAccountObservation,
        capacity_limit: usize,
        unpersisted_legacy_hydration: bool,
        always_include_snapshot_meta: bool,
    ) {
        let has_account_rows = raw.get("accounts").and_then(Value::as_array).is_some()
            || raw.get("slots").and_then(Value::as_array).is_some();
        for arr_key in ["accounts", "slots"] {
            if let Some(arr) = raw.get_mut(arr_key).and_then(Value::as_array_mut) {
                for row in arr {
                    let raw_slot = row
                        .get("slot")
                        .or_else(|| row.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let key = canonical_account_slot(raw_slot)
                        .map(str::to_owned)
                        .unwrap_or_else(|| raw_slot.trim().to_owned());
                    if let Some(entry) = idx.stored_slots.get(&key) {
                        row["archive_id"] = json!(entry.archive_id);
                        row["archive_revision"] = json!(entry.revision);
                    }
                }
            }
        }

        if let Some(obj) = raw.as_object_mut() {
            obj.insert("agent_id".into(), json!(agent_id));
            obj.insert("index_revision".into(), json!(idx.revision));
            obj.insert("live_identity".into(), json!(live_obs.identity_token()));
            if always_include_snapshot_meta || has_account_rows {
                let next_free = idx.next_free_slot_with_limit(capacity_limit);
                let stored_slots: Vec<Value> = idx
                    .stored_slots
                    .values()
                    .filter(|e| e.stored)
                    .map(|e| {
                        json!({
                            "slot_id": e.slot_id,
                            "archive_id": e.archive_id,
                            "revision": e.revision,
                            "stored": e.stored,
                            "email": e.email,
                            "plan_type": e.plan_type,
                        })
                    })
                    .collect();
                obj.insert("stored_slots".into(), json!(stored_slots));
                obj.insert("selected_slot".into(), json!(idx.selected_slot));
                obj.insert("next_free_slot".into(), json!(next_free));
                obj.insert("slot_capacity_reached".into(), json!(next_free.is_none()));
                obj.insert(
                    "cleanup_pending_slots".into(),
                    json!(idx.cleanup_pending_slots),
                );
                if unpersisted_legacy_hydration {
                    obj.insert("legacy_hydration_projected".into(), json!(true));
                }
                if idx.recovery_required {
                    obj.insert("recovery_required".into(), json!(true));
                }
            }
        }
    }

    pub fn check_health(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
    ) -> Result<Value> {
        AccountAdapterRegistry::production()
            .require(CatalogRegistry::production(), product)?
            .check_health(store, runner)
    }

    pub fn read_identity(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
    ) -> Result<Value> {
        AccountAdapterRegistry::production()
            .require(CatalogRegistry::production(), product)?
            .read_identity(store, runner)
    }

    pub fn read_current_source(store: &StateStore, product: &str) -> Result<Value> {
        AccountAdapterRegistry::production()
            .require(CatalogRegistry::production(), product)?
            .read_current_source(store)
    }

    // MARK: - Unified Destructive Unbind, Clear-Live, CLI-Reset & Env-Unbind (R36–R38)

    /// Unified destructive unbind / archive removal across all products (§4.2–§4.4, §7.3, R36–R38).
    /// Confirmation is MANDATORY (no optional bypass!).
    pub fn unbind_slot_with_confirmation(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        slot: &str,
        purge_live_login: bool,
        confirmation: &DestructiveAccountConfirmation,
    ) -> Result<Value> {
        Self::unbind_slot_with_confirmation_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            slot,
            purge_live_login,
            confirmation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unbind_slot_with_confirmation_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        slot: &str,
        purge_live_login: bool,
        confirmation: &DestructiveAccountConfirmation,
    ) -> Result<Value> {
        Self::unbind_slot_with_confirmation_and_observer_in(
            store,
            catalog,
            adapters,
            runner,
            product,
            slot,
            purge_live_login,
            confirmation,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unbind_slot_with_confirmation_and_observer_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        slot: &str,
        purge_live_login: bool,
        confirmation: &DestructiveAccountConfirmation,
        mut on_persistence_step: impl FnMut(UnbindPersistenceStep) -> Result<()>,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("unbind"))?;
        let resolved_slot = adapter.resolve_slot_key(store, slot)?;

        let pre_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let slot_entry = pre_idx.stored_slots.get(&resolved_slot).or_else(|| {
            pre_idx.stored_slots.values().find(|e| {
                e.archive_id == slot.trim() || e.account_uid.as_deref() == Some(slot.trim())
            })
        });
        let live_obs = adapter.observe_live_identity(store, runner);
        let expected_action = if purge_live_login {
            "unbind_and_purge_live"
        } else {
            "unbind_archive"
        };
        let expected_scope = if purge_live_login {
            "archive_and_verified_live"
        } else {
            "archive_only"
        };

        let op_id = Self::verify_destructive_confirmation_locked(
            confirmation,
            manifest.id,
            Some(&resolved_slot),
            expected_action,
            expected_scope,
            pre_idx.revision,
            slot_entry,
            &live_obs,
            purge_live_login,
        )?;

        let slot_entry = slot_entry.filter(|entry| entry.stored).ok_or_else(|| {
            CoreError::new("archive_identity_unconfirmed", "解绑前必须确认目标账号归档身份")
        })?;
        if matches!(live_obs, LiveAccountObservation::Unreadable { .. }) {
            return Err(CoreError::new("live_identity_unverified", "解绑前无法核验实际登录状态"));
        }
        let retired_archive_id = &slot_entry.archive_id;
        let sessions = Self::collect_active_concurrent_sessions(store, manifest.id);
        ensure_archive_not_occupied_before_delete(&sessions, retired_archive_id)?;
        adapter.verify_unbind_preconditions(store, runner, &resolved_slot, purge_live_login)?;
        if !adapter.native_archive_present(store, &resolved_slot)? {
            return Err(CoreError::new("native_archive_unverified", "当前归档索引与原生存档不一致"));
        }
        on_persistence_step(UnbindPersistenceStep::BeforeJournalReservation)?;
        let fp = format!(
            "unbind:{}:{resolved_slot}:arc={}:purge={purge_live_login}",
            manifest.id,
            retired_archive_id
        );
        let mut journal = match Self::reserve_operation_locked_in(
            store,
            catalog,
            manifest.id,
            &op_id,
            "unbind",
            &resolved_slot,
            &adapter.data_domain_for_slot(&resolved_slot),
            &fp,
            false,
            purge_live_login,
            Some(pre_idx.revision),
        )? {
            ReservationOutcome::Reserved { journal, .. } => journal,
            ReservationOutcome::ImmediateReceipt(val) => return Ok(val),
            ReservationOutcome::RouteToRecovery(j) => {
                let _worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
                return Self::recover_journal_locked_in(store, catalog, adapters, runner, &j);
            }
        };

        // The durable account reservation blocks concurrent conversation commits until this
        // operation is retired. It does not change or snapshot the user's current authorizations.
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Prechecked, "confirmation_and_occupancy_verified")?;
        }
        journal.pre_unbind_live = Some(live_obs);
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.record_intent("native_unbind_and_credential_cleanup")?;
        }
        let _worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
        drop(_tx_lock);
        let mut receipt =
            match adapter.unbind_slot_with_runner(store, runner, &resolved_slot, purge_live_login) {
                Ok(val) => val,
                Err(e) => {
                    Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &e.code)?;
                    return Err(e);
                }
            };
        let partial_cleanup = receipt
            .get("cleanup_pending")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let observed_after = adapter.observe_live_identity(store, runner);
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("unbind_commit"))?;
        if partial_cleanup || !Self::verify_unbind_effect(store, adapter, &journal, &observed_after)? {
            Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, "native_unbind_readback_unverified")?;
            return Err(CoreError::new("unbind_recovery_required", "归档解绑或登录退出尚未核验，已保留事务和原授权记录"));
        }
        if let Err(step_err) = on_persistence_step(UnbindPersistenceStep::BeforeAppliedJournal) {
            let _ = Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &step_err.code);
            return Err(step_err);
        }
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Applied, "native_unbind_and_live_state_verified")?;
        }

        if let Err(step_err) = on_persistence_step(UnbindPersistenceStep::BeforeIndexCommit) {
            let _ = Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &step_err.code);
            return Err(step_err);
        }
        let mut idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        idx.stored_slots.remove(&resolved_slot);
        idx.reserved_slots.remove(&resolved_slot);
        idx.cleanup_pending_slots.retain(|s| s != &resolved_slot);
        if idx.selected_slot.as_deref() == Some(resolved_slot.as_str()) {
            idx.selected_slot = None;
        }
        idx.revision = idx.revision.saturating_add(1);
        if let Err(commit_err) = Self::save_index_v2(store, &idx) {
            let _ = Self::advance_journal_stage(
                store,
                &mut journal,
                AccountTxStage::RecoveryRequired,
                &commit_err.code,
            );
            return Err(commit_err);
        }

        if let Err(re_err) = Self::retire_unbound_archive_effects_with_observer(store, &journal, &mut on_persistence_step) {
            let _ = Self::advance_journal_stage(
                store,
                &mut journal,
                AccountTxStage::RecoveryRequired,
                &re_err.code,
            );
            return Err(re_err);
        }

        if let Err(step_err) = on_persistence_step(UnbindPersistenceStep::BeforeFinalizeReceipt) {
            let _ = Self::advance_journal_stage(
                store,
                &mut journal,
                AccountTxStage::RecoveryRequired,
                &step_err.code,
            );
            return Err(step_err);
        }
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("agent_id".into(), json!(manifest.id));
            obj.insert("operation_id".into(), json!(op_id));
            obj.insert(
                "unbind_mode".into(),
                json!(if purge_live_login {
                    UnbindMode::UnbindPurgeLive.as_str()
                } else {
                    UnbindMode::UnbindKeepLive.as_str()
                }),
            );
            obj.insert("slot_released".into(), json!(true));
            obj.insert("retired_archive_id".into(), json!(retired_archive_id));
        }
        let summary = json!({
            "status": "ok",
            "agent_id": manifest.id,
            "slot": resolved_slot,
            "retired_archive_id": retired_archive_id,
            "slot_released": true,
        });
        Self::finalize_operation_in(
            store,
            catalog,
            &journal,
            AccountTxStage::Completed,
            summary,
        )?;
        if let Ok(final_idx) = Self::load_index_v2_in(store, catalog, manifest.id) {
            Self::enrich_account_receipt_with_index_v2(
                &mut receipt,
                manifest.id,
                &final_idx,
                &observed_after,
                MAX_DYNAMIC_ACCOUNT_SLOTS,
                false,
                false,
            );
        }
        Ok(receipt)
    }

    fn verify_unbind_effect(
        store: &StateStore, adapter: &dyn AgentAccountAdapter, journal: &AccountTxJournalV2,
        live: &LiveAccountObservation,
    ) -> Result<bool> {
        let Some(previous) = journal.pre_unbind_live.as_ref() else { return Ok(false); };
        if journal.target_archive_revision.is_none()
            || adapter.native_archive_present(store, &journal.target_slot)?
            || adapter.data_domain_for_slot(&journal.target_slot) != journal.data_domain
            || matches!(live, LiveAccountObservation::Unreadable { .. })
            || live.matches_archive(&journal.target_slot, &journal.target_archive_id)
        {
            return Ok(false);
        }
        if journal.purge_live_login && previous.matches_archive(&journal.target_slot, &journal.target_archive_id) {
            return Ok(matches!(live, LiveAccountObservation::SignedOut));
        }
        Ok(previous.identity_token().is_some() && previous.identity_token() == live.identity_token())
    }

    fn retire_unbound_archive_effects(store: &StateStore, journal: &AccountTxJournalV2) -> Result<()> {
        Self::retire_unbound_archive_effects_with_observer(store, journal, &mut |_| Ok(()))
    }

    fn retire_unbound_archive_effects_with_observer(
        store: &StateStore,
        journal: &AccountTxJournalV2,
        on_step: &mut dyn FnMut(UnbindPersistenceStep) -> Result<()>,
    ) -> Result<()> {
        on_step(UnbindPersistenceStep::BeforeEnvironmentRetire)?;
        {
            let _lock = store.lock("operation", None)?;
            crate::slot_passport_store::remove_slot_passport_for_retired_archive_unlocked(
                store, &journal.agent_id, &journal.target_archive_id,
            )?;
        }
        on_step(UnbindPersistenceStep::BeforeSyncAuthorizationRetire)?;
        crate::conversation_sync::revoke_archive_sync_authorizations(store, &journal.agent_id, &journal.target_archive_id)?;
        Ok(())
    }

    /// Clears unassigned live login ONLY after verifying mandatory `DestructiveAccountConfirmation` (R36).
    pub fn clear_unassigned_live_login_with_confirmation(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        confirmation: &DestructiveAccountConfirmation,
    ) -> Result<Value> {
        let catalog = CatalogRegistry::production();
        let adapters = AccountAdapterRegistry::production();
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("clear_live"))?;

        let pre_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let live_obs = adapter.observe_live_identity(store, runner);
        let op_id = Self::verify_destructive_confirmation_locked(
            confirmation,
            manifest.id,
            None,
            "clear_unassigned_live",
            "unassigned_live_only",
            pre_idx.revision,
            None,
            &live_obs,
            true,
        )?;
        if !matches!(live_obs, LiveAccountObservation::SignedIn { matched_slot: None, matched_archive_id: None, .. }) {
            return Err(CoreError::new("unassigned_login_unverified", "只可清除已确认的未归槽登录"));
        }

        let fp = format!("clear_live:{}", manifest.id);
        let mut journal = match Self::reserve_operation_locked_in(
            store,
            catalog,
            manifest.id,
            &op_id,
            "clear-live",
            "LIVE",
            &format!("{}:live_login", manifest.id),
            &fp,
            false,
            true,
            Some(pre_idx.revision),
        )? {
            ReservationOutcome::Reserved { journal, .. } => journal,
            ReservationOutcome::ImmediateReceipt(val) => return Ok(val),
            ReservationOutcome::RouteToRecovery(j) => {
                return Self::recover_journal_locked_in(store, catalog, &adapters, runner, &j);
            }
        };
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Prechecked, "live_unassigned_verified")?;
            driver.record_intent("clear_unassigned_live_credentials")?;
        }
        let mut receipt = match adapter.clear_unassigned_live_login(store, runner) {
            Ok(v) => v,
            Err(err) => {
                Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &err.code)?;
                return Err(err);
            }
        };
        if !matches!(adapter.observe_live_identity(store, runner), LiveAccountObservation::SignedOut) {
            Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, "clear_live_readback_unverified")?;
            return Err(CoreError::new("clear_live_recovery_required", "本机登录清除尚未通过读回核验"));
        }
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Applied, "unassigned_live_cleared")?;
        }
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("agent_id".into(), json!(manifest.id));
            obj.insert("operation_id".into(), json!(op_id));
        }
        Self::finalize_operation_in(
            store,
            catalog,
            &journal,
            AccountTxStage::Completed,
            json!({"status": "ok", "agent_id": manifest.id, "cleared_live_login": true}),
        )?;
        Ok(receipt)
    }

    /// Unified CLI-only credential reset (`account reset-cli`) bound to mandatory `DestructiveAccountConfirmation` (R36).
    pub fn reset_cli_login_with_confirmation(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot: &str,
        confirmation: &DestructiveAccountConfirmation,
    ) -> Result<Value> {
        let catalog = CatalogRegistry::production();
        let adapters = AccountAdapterRegistry::production();
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("reset_cli"))?;
        let norm_slot = adapter.resolve_slot_key(store, target_slot)?;

        let pre_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let slot_entry = pre_idx.stored_slots.get(&norm_slot);
        let live_obs = adapter.observe_live_identity(store, runner);
        let op_id = Self::verify_destructive_confirmation_locked(
            confirmation,
            manifest.id,
            Some(&norm_slot),
            "reset_cli",
            "cli_auth_only",
            pre_idx.revision,
            slot_entry,
            &live_obs,
            false,
        )?;
        if !slot_entry.is_some_and(|entry| entry.stored) {
            return Err(CoreError::new("archive_identity_unconfirmed", "重置 CLI 登录前必须确认目标归档"));
        }

        let fp = format!("reset_cli:{}:{norm_slot}", manifest.id);
        let mut journal = match Self::reserve_operation_locked_in(
            store,
            catalog,
            manifest.id,
            &op_id,
            "reset-cli",
            &norm_slot,
            &format!("{}:cli_slot:{norm_slot}", manifest.id),
            &fp,
            false,
            false,
            Some(pre_idx.revision),
        )? {
            ReservationOutcome::Reserved { journal, .. } => journal,
            ReservationOutcome::ImmediateReceipt(val) => return Ok(val),
            ReservationOutcome::RouteToRecovery(j) => {
                return Self::recover_journal_locked_in(store, catalog, &adapters, runner, &j);
            }
        };
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Prechecked, "cli_reset_target_verified")?;
            driver.record_intent("reset_slot_cli_credentials")?;
        }
        let mut receipt = match adapter.reset_slot_cli_native(store, runner, &norm_slot) {
            Ok(v) => v,
            Err(err) => {
                Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &err.code)?;
                return Err(err);
            }
        };
        if !Self::cli_reset_verified(store, adapter, &journal, &pre_idx) {
            Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, "cli_reset_readback_unverified")?;
            return Err(CoreError::new("cli_reset_recovery_required", "CLI 登录清除或目标归档尚未通过读回核验"));
        }
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Applied, "cli_auth_reset_applied")?;
        }
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("agent_id".into(), json!(manifest.id));
            obj.insert("operation_id".into(), json!(op_id));
            obj.insert("unbind_mode".into(), json!(UnbindMode::ResetCliOnly.as_str()));
        }
        Self::finalize_operation_in(
            store,
            catalog,
            &journal,
            AccountTxStage::Completed,
            json!({"status": "ok", "agent_id": manifest.id, "slot": norm_slot}),
        )?;
        Ok(receipt)
    }

    fn cli_reset_verified(
        store: &StateStore, adapter: &dyn AgentAccountAdapter,
        journal: &AccountTxJournalV2, index: &AgentArchiveIndexV2,
    ) -> bool {
        journal.verified_steps.iter().any(|step| step == "intent:reset_slot_cli_credentials")
            && index.stored_slots.get(&journal.target_slot).is_some_and(|entry| {
                entry.stored && entry.archive_id == journal.target_archive_id
                    && Some(entry.revision) == journal.target_archive_revision
            })
            && !adapter.slot_cli_credentials_present(store, &journal.target_slot)
    }

    /// Unified slot environment cleanup (`account unbind-env`) bound to mandatory `DestructiveAccountConfirmation` (R36, R71).
    pub fn unbind_slot_environment_with_confirmation(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        slot: &str,
        confirmation: &DestructiveAccountConfirmation,
    ) -> Result<Value> {
        Self::unbind_slot_environment_with_confirmation_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            slot,
            confirmation,
        )
    }

    pub fn unbind_slot_environment_with_confirmation_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        slot: &str,
        confirmation: &DestructiveAccountConfirmation,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("unbind_env"))?;
        let resolved_slot = adapter.resolve_slot_key(store, slot)?;

        let pre_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let slot_entry = pre_idx.stored_slots.get(&resolved_slot);
        let live_obs = adapter.observe_live_identity(store, runner);
        let op_id = Self::verify_destructive_confirmation_locked(
            confirmation,
            manifest.id,
            Some(&resolved_slot),
            "cleanup_environment",
            "slot_environment_only",
            pre_idx.revision,
            slot_entry,
            &live_obs,
            false,
        )?;
        let archive = slot_entry.filter(|entry| entry.stored).ok_or_else(|| {
            CoreError::new("archive_identity_unconfirmed", "解绑独立环境前必须确认归档")
        })?;
        let expected_revision = confirmation.expected_environment_revision.ok_or_else(|| {
            CoreError::new("missing_environment_expectation", "解绑独立环境必须携带所见环境修订")
        })?;
        if encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &tx_journal_v2_logical_key(manifest.id))?.is_some() {
            return Err(CoreError::new("account_transaction_in_progress", "账号事务尚未完成，环境写入已暂停"));
        }
        let mut receipt = crate::slot_passport_store::unbind_slot_passport_in(
            store, catalog, adapters, manifest.id, &resolved_slot, &archive.archive_id, expected_revision,
        )?;
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("operation_id".into(), json!(op_id));
        }
        Ok(receipt)
    }

    // MARK: - Unified Account Save, Import & Reconcile (R36–R38, R44)

    pub fn save_slot_via_adapter(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        Self::save_slot_via_adapter_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            target_slot,
            input,
        )
    }

    pub fn save_slot_via_adapter_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        Self::save_slot_in(
            store,
            catalog,
            adapters,
            runner,
            product,
            target_slot,
            input,
            |_| adapter.save_slot_native(store, runner, target_slot, input),
        )
    }

    pub fn import_accounts_via_adapter(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        apply: bool,
    ) -> Result<Value> {
        let catalog = CatalogRegistry::production();
        let adapters = AccountAdapterRegistry::production();
        let adapter = adapters.require(catalog, product)?;
        if !apply {
            return adapter.import_accounts_native(store, false);
        }
        Self::save_slot_in(
            store,
            catalog,
            &adapters,
            runner,
            product,
            Some("import"),
            None,
            |_| adapter.import_accounts_native(store, true),
        )
    }

    pub fn sync_legacy_slots_via_adapter(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
    ) -> Result<Value> {
        let catalog = CatalogRegistry::production();
        let adapters = AccountAdapterRegistry::production();
        let adapter = adapters.require(catalog, product)?;
        Self::save_slot_in(
            store,
            catalog,
            &adapters,
            runner,
            product,
            Some("sync-legacy"),
            None,
            |_| adapter.sync_legacy_slots_native(store),
        )
    }

    pub fn reconcile_slot_via_adapter(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot: &str,
        allow_overwrite: bool,
        sync_legacy: bool,
        overwrite_confirmation: Option<&DestructiveAccountConfirmation>,
    ) -> Result<Value> {
        let catalog = CatalogRegistry::production();
        let adapters = AccountAdapterRegistry::production();
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let norm_slot = adapter.resolve_slot_key(store, target_slot)?;

        let mut extra_input = json!({"allow_overwrite":allow_overwrite,"sync_legacy":sync_legacy});
        if allow_overwrite {
            let conf = overwrite_confirmation.ok_or_else(|| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "覆盖已有账号槽位必须携带确认绑定的 DestructiveAccountConfirmation",
                )
            })?;
            let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("reconcile_check"))?;
            let pre_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
            let slot_entry = pre_idx.stored_slots.get(&norm_slot);
            let live_obs = adapter.observe_live_identity(store, runner);
            let op_id = Self::verify_destructive_confirmation_locked(
                conf,
                manifest.id,
                Some(&norm_slot),
                "overwrite_archive",
                "archive_overwrite",
                pre_idx.revision,
                slot_entry,
                &live_obs,
                true,
            )?;
            extra_input["operation_id"] = json!(op_id);
            extra_input["expected_index_revision"] = json!(pre_idx.revision);
            extra_input["overwrite_confirmed_live_identity"] = json!(conf.expected_live_identity);
        }

        Self::save_slot_in(
            store,
            catalog,
            &adapters,
            runner,
            product,
            Some(&norm_slot),
            Some(&extra_input),
            |_| {
                adapter.reconcile_slot_native(
                    store,
                    runner,
                    &norm_slot,
                    allow_overwrite,
                    sync_legacy,
                )
            },
        )
    }

    pub fn save_slot(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot: Option<&str>,
        input: Option<&Value>,
        native_save: impl FnOnce(&'static AgentManifest) -> Result<Value>,
    ) -> Result<Value> {
        Self::save_slot_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            runner,
            product,
            target_slot,
            input,
            native_save,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_slot_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot: Option<&str>,
        input: Option<&Value>,
        native_save: impl FnOnce(&'static AgentManifest) -> Result<Value>,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let live_before = adapter.observe_live_identity(store, runner);
        if let Some(expected) = input.and_then(|value| value["overwrite_confirmed_live_identity"].as_str()) {
            if live_before.identity_token() != Some(expected) {
                return Err(CoreError::new("stale_destructive_confirmation", "覆盖保存前实际登录身份已变更"));
            }
        }

        let op_id = input
            .and_then(|v| v.get("operation_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("save-{}-{}", manifest.id, Uuid::new_v4().simple()));
        let expected_rev = input
            .and_then(|v| v.get("expected_index_revision"))
            .and_then(Value::as_u64);
        let slot_hint = match target_slot.map(str::trim).filter(|s| !s.is_empty()) {
            None => "auto".into(),
            Some(special @ ("auto" | "new" | "import" | "sync-legacy")) => special.to_owned(),
            Some(raw_target) => canonical_account_slot(raw_target)
                .map(str::to_owned)
                .or_else(|| adapter.resolve_slot_key(store, raw_target).ok())
                .unwrap_or_else(|| raw_target.to_owned()),
        };
        let fp = crate::storage::sha256(&serde_json::to_vec(&json!({
            "agent": manifest.id,
            "slot": slot_hint,
            "input": input,
            "live_identity": live_before.identity_token(),
        })).map_err(|_| CoreError::new("invalid_save_input", "无法绑定保存请求"))?);

        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("save"))?;
        let mut journal = match Self::reserve_operation_locked_in(
            store,
            catalog,
            manifest.id,
            &op_id,
            "save",
            &slot_hint,
            &adapter.data_domain_for_slot(&slot_hint),
            &fp,
            false,
            false,
            expected_rev,
        )? {
            ReservationOutcome::Reserved { journal, .. } => journal,
            ReservationOutcome::ImmediateReceipt(val) => return Ok(val),
            ReservationOutcome::RouteToRecovery(j) => {
                let _worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
                return Self::recover_journal_locked_in(store, catalog, adapters, runner, &j);
            }
        };
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Prechecked, "save_target_validated")?;
            driver.record_intent("stage_and_persist_native_archive")?;
        }
        let _worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
        drop(_tx_lock);
        if live_before.identity_token() != adapter.observe_live_identity(store, runner).identity_token() {
            let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("save_abort"))?;
            Self::abort_pre_apply_reservation_in(store, catalog, &journal);
            return Err(CoreError::new("save_source_identity_changed", "保存前实际登录身份已发生变化"));
        }
        let native_result = native_save(manifest);
        let status = native_result.as_ref().ok().map(|_| adapter.status(store, runner, false));
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("save_commit"))?;
        let (mut receipt, raw_status) = match (native_result, status) {
            (Ok(value), Some(Ok(status))) => (value, status),
            (Err(error), _) | (_, Some(Err(error))) => {
                Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &error.code)?;
                return Err(error);
            }
            _ => unreachable!("native results are read back before taking the index lock"),
        };

        let only_paths_save = input
            .and_then(|v| v.get("only_paths"))
            .and_then(Value::as_bool)
            == Some(true)
            || receipt.get("only_paths").and_then(Value::as_bool) == Some(true);
        let resolved_slot = receipt.get("account").or_else(|| receipt.get("slot"))
            .and_then(Value::as_str).unwrap_or(&slot_hint).to_owned();
        let commit = (|| -> Result<Option<String>> {
            if only_paths_save {
                let _ = Self::load_index_v2_in(store, catalog, manifest.id)?;
                let mut driver = AccountTxStageDriver::new(store, &mut journal);
                driver.complete_stage(AccountTxStage::Applied, "client_paths_saved")?;
                driver.complete_stage(AccountTxStage::Committed, "client_paths_committed")?;
                return Ok(None);
            }
            if matches!(slot_hint.as_str(), "import" | "sync-legacy") {
                Self::hydrate_index_from_adapter_status_in(store, catalog, manifest.id, &raw_status)?;
                return Ok(None);
            }
            let imported_slots = receipt["imported_slots"].as_array().map(|slots| {
                slots.iter().map(|slot| slot.as_str().filter(|slot| adapter.valid_slot_reference(slot)))
                    .collect::<Option<std::collections::BTreeSet<_>>>()
            }).flatten().unwrap_or_default();
            let mut index = Self::load_index_v2_in(store, catalog, manifest.id)?;
            if imported_slots.len() > 1 && imported_slots.contains(resolved_slot.as_str()) {
                if imported_slots.iter().any(|slot| index.stored_slots.contains_key(*slot)) {
                    return Err(CoreError::new("save_target_mismatch", "批量导入回执包含原有账号槽位"));
                }
                for slot in &imported_slots {
                    Self::saved_native_identity(&raw_status, slot)?;
                    if !adapter.native_archive_present(store, slot)? {
                        return Err(CoreError::new("native_archive_unverified", "无法核验全部已导入账号"));
                    }
                }
                let rows = raw_status["accounts"].as_array().into_iter().flatten().filter(|row| {
                    row.get("slot").or_else(|| row.get("id")).and_then(Value::as_str)
                        .is_some_and(|slot| imported_slots.contains(slot))
                }).cloned().collect::<Vec<_>>();
                let saved = Self::hydrate_index_from_adapter_status_in(
                    store, catalog, manifest.id, &json!({"accounts": rows}),
                )?;
                let mut driver = AccountTxStageDriver::new(store, &mut journal);
                driver.complete_stage(AccountTxStage::Applied, "batch_imported_archives_verified")?;
                driver.complete_stage(AccountTxStage::Committed, "batch_imported_index_committed")?;
                return Ok(saved.stored_slots.get(&resolved_slot).map(|entry| entry.archive_id.clone()));
            }
            let allocates_fresh_slot = (slot_hint == "new" || imported_slots.contains(resolved_slot.as_str()))
                && !index.stored_slots.contains_key(&resolved_slot);
            if slot_hint != "auto" && resolved_slot != slot_hint && !allocates_fresh_slot {
                return Err(CoreError::new("save_target_mismatch", "原生保存回执与待保存槽位不一致"));
            }
            let (uid, email, plan_type, device_id_short) =
                Self::saved_native_identity(&raw_status, &resolved_slot)?;
            if !adapter.native_archive_present(store, &resolved_slot)? {
                return Err(CoreError::new("native_archive_unverified", "未读回实际保存的账号归档"));
            }
            let existing = index.stored_slots.get(&resolved_slot);
            let same = existing.filter(|entry| {
                entry.stored && agent_watch_core::account::is_same_account_identity(
                    entry.account_uid.as_deref(), entry.email.as_deref(), uid.as_deref(), email.as_deref(),
                )
            });
            let entry = ArchiveSlotEntryV2 {
                slot_id: resolved_slot.clone(),
                archive_id: same.map(|entry| entry.archive_id.clone()).unwrap_or_else(|| {
                    if existing.is_none() { journal.target_archive_id.clone() } else { mint_fresh_archive_id() }
                }),
                revision: same.map_or(1, |entry| entry.revision.saturating_add(1)),
                stored: true, account_uid: uid, email, plan_type, device_id_short,
                cleanup_pending: Vec::new(), updated_at_ms: now_ms(),
            };
            journal.saved_archive_candidate = Some(entry.clone());
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(AccountTxStage::Applied, "saved_native_archive_identity_verified")?;
            driver.record_intent("commit_verified_saved_archive")?;
            write_archive_meta_blob(store, manifest.id, &entry)?;
            index.stored_slots.insert(resolved_slot.clone(), entry.clone());
            index.revision = index.revision.saturating_add(1);
            Self::save_index_v2(store, &index)?;
            driver.complete_stage(AccountTxStage::Committed, "save_archive_index_verified")?;
            Ok(Some(entry.archive_id))
        })();
        let committed_arc = match commit {
            Ok(archive) => archive,
            Err(error) => {
                let _ = Self::advance_journal_stage(store, &mut journal, AccountTxStage::RecoveryRequired, &error.code);
                return Err(error);
            }
        };
        if let Some(ref arc_id) = committed_arc {
            if let Some(obj) = receipt.as_object_mut() {
                obj.insert("archive_id".into(), json!(arc_id));
                obj.insert("operation_id".into(), json!(op_id));
            }
        }
        let summary = json!({
            "status": "ok",
            "agent_id": manifest.id,
            "slot": resolved_slot,
            "archive_id": committed_arc,
            "operation_id": op_id,
        });
        Self::finalize_operation_in(
            store,
            catalog,
            &journal,
            AccountTxStage::Completed,
            summary,
        )?;
        if let Ok(final_idx) = Self::load_index_v2_in(store, catalog, manifest.id) {
            let live_after = adapter.observe_live_identity(store, runner);
            Self::enrich_account_receipt_with_index_v2(
                &mut receipt,
                manifest.id,
                &final_idx,
                &live_after,
                MAX_DYNAMIC_ACCOUNT_SLOTS,
                false,
                false,
            );
        }
        Ok(receipt)
    }

    fn saved_native_identity(status: &Value, slot: &str) -> Result<(Option<String>, Option<String>, Option<String>, Option<String>)> {
        let row = ["accounts", "slots"].into_iter().filter_map(|key| status[key].as_array())
            .flatten().find(|row| {
                row.get("slot").or_else(|| row.get("id")).and_then(Value::as_str) == Some(slot)
                    && row["stored"] == true
            }).ok_or_else(|| CoreError::new("native_archive_unverified", "原生状态没有返回指定槽位的归档"))?;
        let field = |keys: &[&str]| keys.iter().find_map(|&key| row[key].as_str()
            .map(str::trim).filter(|value| !value.is_empty()).map(str::to_owned));
        let uid = field(&["account_uid", "user_id", "uuid"]);
        let email = field(&["email", "account_label"]);
        if uid.is_none() && email.is_none() {
            return Err(CoreError::new("native_archive_identity_missing", "无法核验新保存归档的账号身份"));
        }
        Ok((uid, email, field(&["plan_type", "plan"]), field(&["device_id_short"])))
    }

    // MARK: - Unified 10-Stage Synchronized Switch Execution & Isolated CLI Separation (R38)

    /// Executes an isolated CLI container launch or command-copy request WITHOUT mutating shared
    /// `selected_slot` or recording a shared account switch commit (R38).
    pub fn execute_isolated_cli_or_command_generation(
        store: &StateStore,
        product: &str,
        target_slot_or_id: &str,
        native_action: impl FnOnce(&'static AgentManifest, &str) -> Result<Value>,
    ) -> Result<Value> {
        let catalog = CatalogRegistry::production();
        let adapters = AccountAdapterRegistry::production();
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let resolved_slot = adapter.resolve_slot_key(store, target_slot_or_id)?;
        // Enforce target slot's dedicated environment passport before generating/launching isolated CLI!
        crate::slot_passport_store::verify_quiet_switch_slot_passport_gate(
            store,
            manifest.id,
            &resolved_slot,
        )?;
        let mut receipt = native_action(manifest, &resolved_slot)?;
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("agent_id".into(), json!(manifest.id));
            obj.insert("shared_account_switched".into(), json!(false));
            obj.insert("tx_stage".into(), json!("isolated_command_completed"));
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_switch(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot_or_id: &str,
        client_hint: Option<&str>,
        launch_after: bool,
        requested_hot_reload: bool,
        operation_id_opt: Option<&str>,
        native_switch: impl FnOnce(&'static AgentManifest, Option<&str>, bool) -> Result<Value>,
    ) -> Result<Value> {
        Self::execute_switch_with_driver_in(
            store,
            CatalogRegistry::production(),
            &AccountAdapterRegistry::production(),
            &crate::phase_executor::PhaseHandlerRegistry::production(),
            &crate::conversation_sync::ConversationAdapterRegistry::production(),
            runner,
            product,
            target_slot_or_id,
            client_hint,
            launch_after,
            requested_hot_reload,
            operation_id_opt,
            None,
            |manifest, cid, hot, driver| {
                driver.record_intent("invoke_native_switch")?;
                let receipt = native_switch(manifest, cid, hot)?;
                driver.complete_stage(AccountTxStage::Applied, "native_switch_returned")?;
                Ok(receipt)
            },
        )
    }

    /// Full 10-stage step-synchronized switch orchestrator accepting an explicit `AccountTxStageDriver`
    /// callback and pluggable registries (`CatalogRegistry`, `AccountAdapterRegistry`, `PhaseHandlerRegistry`)
    /// for both production execution and isolated 4th-agent extensibility verification (R38, R44, R45).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_switch_with_driver_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        phase_handlers: &crate::phase_executor::PhaseHandlerRegistry,
        conversation_adapters: &crate::conversation_sync::ConversationAdapterRegistry,
        runner: &dyn ReadRunner,
        product: &str,
        target_slot_or_id: &str,
        client_hint: Option<&str>,
        launch_after: bool,
        requested_hot_reload: bool,
        operation_id_opt: Option<&str>,
        request_binding: Option<&Value>,
        native_switch_with_driver: impl FnOnce(
            &'static AgentManifest,
            Option<&str>,
            bool,
            &mut AccountTxStageDriver<'_>,
        ) -> Result<Value>,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("switch"))?;
        let cfg = (ConfigStore {
            storage: store.clone(),
        })
        .load()?;

        let require_unique_client =
            manifest.has_capability(NativeCapability::AccountHotReload) && manifest.clients.len() > 1;
        let (_, resolved_client_opt) =
            catalog.resolve_target(Some(manifest.id), client_hint, require_unique_client)?;
        let canonical_client_id: Option<String> =
            resolved_client_opt.map(|c| c.client_id.to_owned());

        let resolved_slot = adapter.resolve_slot_key(store, target_slot_or_id)?;
        let op_id = operation_id_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("sw-{}-{}", manifest.id, Uuid::new_v4().simple()));

        // Stage 1 (`planned`): Build microkernel `LifecyclePhase::Switch` execution plan
        let phase_plan = build_phase_execution_plan(
            catalog,
            &cfg,
            manifest.id,
            canonical_client_id.as_deref(),
            LifecyclePhase::Switch,
            &op_id,
            agent_watch_core::scheduler::PhasePurpose::SwitchAdmission.as_str(),
        )?;
        let require_exit = cfg.require_exit_before_switch_for_agent_in(catalog, manifest.id);
        let supports_hot_reload = manifest.has_capability(NativeCapability::AccountHotReload);
        let effective_hot_reload = requested_hot_reload && supports_hot_reload && !require_exit;

        let fp = crate::storage::sha256(&serde_json::to_vec(&json!({
            "agent": manifest.id, "slot": resolved_slot, "client": canonical_client_id,
            "launch": launch_after, "hot_reload": requested_hot_reload, "request": request_binding,
        })).map_err(|_| CoreError::new("invalid_switch_input", "无法绑定切换请求"))?);

        // Stage 2 (`reserved`): Atomic reservation under `account-tx-<agent_id>` lock (R37)
        let (pre_idx, mut journal) = match Self::reserve_operation_locked_in(
            store,
            catalog,
            manifest.id,
            &op_id,
            "switch",
            &resolved_slot,
            &adapter.data_domain_for_slot(&resolved_slot),
            &fp,
            launch_after,
            false,
            None,
        )? {
            ReservationOutcome::Reserved { index, journal } => (index, journal),
            ReservationOutcome::ImmediateReceipt(mut receipt) => {
                drop(_tx_lock);
                if receipt["post_switch_conversation_sync"]["status"] == "pending" {
                    Self::finish_post_switch_sync(store, catalog, conversation_adapters, adapter, runner,
                        &op_id, &mut receipt);
                }
                return Ok(receipt);
            },
            ReservationOutcome::RouteToRecovery(j) => {
                let _worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
                let mut receipt = Self::recover_journal_locked_in(store, catalog, adapters, runner, &j)?;
                drop(_worker);
                drop(_tx_lock);
                if receipt["post_switch_conversation_sync"]["status"] == "pending" {
                    Self::finish_post_switch_sync(store, catalog, conversation_adapters, adapter, runner,
                        &op_id, &mut receipt);
                }
                return Ok(receipt);
            }
        };

        let outgoing_slot = pre_idx.selected_slot.clone();
        let target_pre_arc = pre_idx
            .stored_slots
            .get(&resolved_slot)
            .map(|e| e.archive_id.clone());

        let worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
        drop(_tx_lock);

        // Stage 3 (`prechecked`): Execute microkernel `LifecyclePhase::Switch` task plan
        let outgoing_live = adapter.observe_live_identity(store, runner);
        if matches!(outgoing_live, LiveAccountObservation::Unreadable { .. }) {
            Self::abort_pre_apply_reservation_in(store, catalog, &journal);
            return Err(CoreError::new("switch_live_identity_unavailable", "切换前无法读取当前登录状态"));
        }
        let switch_phase_ctx = crate::phase_executor::PhaseExecutionContext {
            store,
            catalog,
            account_adapters: adapters,
            config: &cfg,
            launch_target: None,
            target_slot: Some(&resolved_slot),
            target_archive_id: target_pre_arc.as_deref(),
            client_instance_id: None,
            expected_fact_generation: None,
            sampled_facts: &[],
            switching_in_place: true,
            check_active_slot_consistency: false,
            audit_evidence: None,
            egress_evidence: None,
            now_secs: native::now(),
        };
        let phase_report = match crate::phase_executor::execute_scheduled_phase_plan(
            &switch_phase_ctx,
            phase_handlers,
            &phase_plan,
        ) {
            Ok(rep) => rep,
            Err(err) => {
                Self::abort_pre_apply_reservation_in(store, catalog, &journal);
                return Err(err);
            }
        };
        {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.complete_stage(
                AccountTxStage::Prechecked,
                "passport_and_scheduler_verified",
            )?;
        }

        let pre_switch_sync_snapshot = outgoing_slot.as_deref()
            .and_then(|slot| pre_idx.stored_slots.get(slot))
            .zip(pre_idx.stored_slots.get(&resolved_slot))
            .filter(|(source, target)| source.archive_id != target.archive_id
                && outgoing_live.matches_archive(&source.slot_id, &source.archive_id))
            .map_or(Ok(None), |(source, target)| {
                crate::conversation_sync::capture_pre_switch_authorized_snapshot(
                    store, catalog, conversation_adapters, manifest.id, &op_id, source, target,
                )
            });
        let capture_failure = match pre_switch_sync_snapshot {
            Ok(Some(snapshot)) => {
                match crate::conversation_sync::persist_post_switch_snapshot(store, &snapshot) {
                    Ok(()) => {
                        journal.post_switch_sync_pending = true;
                        AccountTxStageDriver::new(store, &mut journal)
                            .complete_stage(AccountTxStage::Prechecked, "post_switch_scope_recorded")?;
                        None
                    }
                    Err(error) => Some(json!({"status":"failed", "code":error.code, "message":error.message})),
                }
            }
            Ok(None) => None,
            Err(error) => Some(json!({"status":"failed", "code":error.code, "message":error.message})),
        };

        // Stages 4–6 (`Quiesced -> Staged -> Applied`) driven synchronously by `AccountTxStageDriver`!
        let commit_before_launch = |journal: &mut AccountTxJournalV2| {
            let _lock = store.lock(&account_tx_lock_name(manifest.id), Some("switch_commit_before_launch"))?;
            if journal.stage != AccountTxStage::Applied || adapter.has_pending_native_switch_journal(store) {
                return Err(CoreError::new("native_switch_commit_unverified", "启动前必须核验原生资料已提交"));
            }
            let index = Self::load_index_v2_in(store, catalog, manifest.id)?;
            let live = adapter.observe_live_identity(store, runner);
            if !Self::switch_target_matches(adapter, journal, &index, &live) {
                return Err(CoreError::new("switch_readback_identity_unverified", "启动前无法核验切换目标的实际登录状态"));
            }
            Self::commit_switch_projection(store, journal, index)
        };
        let mut receipt = {
            let mut driver = AccountTxStageDriver::new(store, &mut journal);
            driver.commit_before_launch = Some(&commit_before_launch);
            match native_switch_with_driver(
                manifest,
                canonical_client_id.as_deref(),
                effective_hot_reload,
                &mut driver,
            ) {
                Ok(val) => val,
                Err(err) if journal.stage == AccountTxStage::Committed => {
                    json!({"status":"ok","launched":false,"fresh_login":journal.target_archive_revision.is_none(),
                        "launch_result":{"status":"failed","code":err.code,"message":err.message}})
                }
                Err(err) => {
                    let native_pending = adapter.has_pending_native_switch_journal(store)
                        || journal.pending_intent.is_some()
                        || journal.stage >= AccountTxStage::Quiesced;
                    if native_pending {
                        let _ = Self::advance_journal_stage(
                            store,
                            &mut journal,
                            AccountTxStage::RecoveryRequired,
                            &err.code,
                        );
                        let _ = Self::finalize_operation_in(
                            store,
                            catalog,
                            &journal,
                            AccountTxStage::RecoveryRequired,
                            json!({"status": "error", "code": err.code}),
                        );
                    } else {
                        Self::abort_pre_apply_reservation_in(store, catalog, &journal);
                    }
                    return Err(err);
                }
            }
        };

        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("switch_commit"))?;
        let live = adapter.observe_live_identity(store, runner);
        let index_after_apply = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let identity_verified = receipt["status"] == "ok"
            && Self::switch_target_matches(adapter, &journal, &index_after_apply, &live)
            && (journal.target_archive_revision.is_some() || receipt["fresh_login"] == true
                || receipt["fresh_slot"] == resolved_slot);
        let confirmed_native_execution = matches!(journal.stage, AccountTxStage::Applied | AccountTxStage::Committed)
            || (journal.stage == AccountTxStage::Prechecked && journal.pending_intent.is_none()
                && outgoing_slot.as_deref() == Some(resolved_slot.as_str()));
        if !identity_verified || !confirmed_native_execution {
            Self::advance_journal_stage(
                store, &mut journal, AccountTxStage::RecoveryRequired, "live_switch_identity_unverified",
            )?;
            return Err(CoreError::new(
                "switch_readback_identity_unverified",
                "无法证实目标账号、归档修订与实际登录一致，已保留恢复记录",
            ));
        }

        // Stage 7 (`committed`): Refresh `index-v2` and persist `selected_slot`.
        // R16 & R38: Any stage or index persistence failure after native apply MUST retain `tx-journal-v2`
        // recovery evidence and return `account_index_commit_failed`!
        let commit_index_result = if journal.stage == AccountTxStage::Committed {
            Ok(())
        } else {
            Self::commit_switch_projection(store, &mut journal, index_after_apply)
        };
        if let Err(commit_err) = commit_index_result {
            let _ = Self::advance_journal_stage(
                store,
                &mut journal,
                AccountTxStage::RecoveryRequired,
                &format!("index_commit_failed:{}", commit_err.code),
            );
            return Err(CoreError::new(
                "account_index_commit_failed",
                &format!(
                    "原生账号资料已切换，但归档索引或阶段提交失败 ({})；已保留 tx-journal-v2 恢复证据，请运行恢复完成索引对齐",
                    commit_err.message
                ),
            ));
        }

        let verified_switch_receipts = vec!["native_apply_readback".into(), "archive_index_v2_commit".into()];
        agent_watch_core::scheduler::verify_phase_service_receipts(&phase_plan, "account_engine", &verified_switch_receipts)?;
        receipt["switch_service_receipts"] = json!(verified_switch_receipts);

        // Stage 8 (`bound`): Recorded ONLY when `launch_after` is true AND real instance-binding
        // reservation evidence (`daemon_admission_reservation`) is present in `launch_execution` (R53–R55)!
        // A bare `launched == true` without binding evidence keeps `tx_stage` at `"committed"` and reports
        // `process_started_binding_unconfirmed` instead of fabricating `"verified"` or `Bound`.
        let launch_outcome = Self::classify_switch_launch_outcome(launch_after, &receipt);
        let process_started = launch_outcome["process_started"].as_bool().unwrap_or(false);
        let instance_bound = launch_outcome["instance_bound"].as_bool().unwrap_or(false);
        let protection_verified = launch_outcome["protection_verified"].as_bool().unwrap_or(false);
        if launch_after && instance_bound {
            AccountTxStageDriver::new(store, &mut journal)
                .complete_stage(AccountTxStage::Bound, "launched_instance_bound")?;
        }
        receipt["launch_result"] = launch_outcome.clone();
        receipt["launched"] = json!(process_started);

        let target_arc = Self::lookup_committed_archive_slot_readonly_in(
            store,
            catalog,
            manifest.id,
            &resolved_slot,
        )
        .ok()
        .flatten()
        .map(|e| e.archive_id);
        // Stage 9 (`completed`): Final verification & journal retirement with separate status columns
        let reported_tx_stage = if launch_after && instance_bound {
            "completed"
        } else {
            "committed"
        };
        let instance_binding_status = if !launch_after {
            "not_requested"
        } else if instance_bound {
            "bound"
        } else {
            "unconfirmed"
        };
        let protection_status = if !launch_after {
            "not_requested"
        } else if protection_verified {
            "verified"
        } else {
            "pending_verification"
        };
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("agent_id".into(), json!(manifest.id));
            if let Some(ref cid) = canonical_client_id {
                obj.insert("canonical_client_id".into(), json!(cid));
            }
            obj.insert("operation_id".into(), json!(op_id));
            obj.insert("tx_stage".into(), json!(reported_tx_stage));
            obj.insert("final_tx_stage".into(), json!(AccountTxStage::Completed.as_str()));
            obj.insert("account_commit_status".into(), json!("committed"));
            obj.insert("launch_status".into(), launch_outcome["status"].clone());
            obj.insert("instance_binding_status".into(), json!(instance_binding_status));
            obj.insert("protection_status".into(), json!(protection_status));
            obj.insert("scheduled_tasks".into(), json!(phase_plan.tasks.len()));
            obj.insert(
                "executed_phase_tasks".into(),
                json!(phase_report.executed_task_count()),
            );
            obj.insert(
                "deduplicated_fact_hits".into(),
                json!(phase_report.deduplicated_fact_hits),
            );
            obj.insert("effective_hot_reload".into(), json!(effective_hot_reload));
            if let Some(ref arc) = target_arc {
                obj.insert("archive_id".into(), json!(arc));
            }
        }
        let summary = json!({
            "status": "ok",
            "agent_id": manifest.id,
            "slot": resolved_slot,
            "archive_id": target_arc,
            "tx_stage": reported_tx_stage,
            "final_tx_stage": AccountTxStage::Completed.as_str(),
            "account_commit_status": "committed",
            "launched": process_started,
            "launch_status": launch_outcome["status"],
            "instance_binding_status": instance_binding_status,
            "protection_status": protection_status,
            "launch_result": launch_outcome,
            "post_switch_conversation_sync": capture_failure.clone().or_else(||
                journal.post_switch_sync_pending.then(|| json!({"status": "pending"}))),
        });
        Self::finalize_operation_in(
            store,
            catalog,
            &journal,
            AccountTxStage::Completed,
            summary,
        )?;
        if let Ok(final_idx) = Self::load_index_v2_in(store, catalog, manifest.id) {
            let live_after = adapter.observe_live_identity(store, runner);
            Self::enrich_account_receipt_with_index_v2(
                &mut receipt,
                manifest.id,
                &final_idx,
                &live_after,
                MAX_DYNAMIC_ACCOUNT_SLOTS,
                false,
                false,
            );
        }
        drop(_tx_lock);
        drop(worker);
        if let Some(failure) = capture_failure { receipt["post_switch_conversation_sync"] = failure; }
        if journal.post_switch_sync_pending {
            Self::finish_post_switch_sync(store, catalog, conversation_adapters, adapter, runner, &op_id, &mut receipt);
        }
        Ok(receipt)
    }

    /// Classifies the post-switch launch, instance-binding, and protection evidence without ever
    /// fabricating `"verified"` from a bare `launched == true` boolean (R53–R55, R74).
    pub fn classify_switch_launch_outcome(launch_after: bool, receipt: &Value) -> Value {
        if !launch_after {
            return json!({
                "status": "not_requested",
                "process_started": false,
                "instance_bound": false,
                "protection_verified": false,
                "receipts": [],
            });
        }
        if let Some(existing) = receipt.get("launch_result") {
            if existing.get("status").and_then(Value::as_str) == Some("failed") {
                return json!({
                    "status": "failed",
                    "code": existing.get("code").cloned().unwrap_or(Value::Null),
                    "message": existing.get("message").cloned().unwrap_or(Value::Null),
                    "process_started": false,
                    "instance_bound": false,
                    "protection_verified": false,
                    "receipts": [],
                });
            }
        }
        let pid = receipt
            .get("pid")
            .and_then(Value::as_u64)
            .or_else(|| {
                receipt
                    .pointer("/launch_receipt/pid")
                    .and_then(Value::as_u64)
            })
            .filter(|&p| p > 0);
        let process_started = pid.is_some()
            || receipt.get("launched").and_then(Value::as_bool) == Some(true);
        let terminal_requested = receipt
            .get("terminal_requested")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let exec = receipt
            .get("launch_execution")
            .or_else(|| receipt.pointer("/launch_receipt/launch_execution"));
        let receipts: Vec<String> = exec
            .and_then(|e| e.get("receipts"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let has_admission = receipts.iter().any(|r| r == "daemon_admission_reservation");
        let has_pf = receipts.iter().any(|r| r == "pf_enforcement_receipt");
        let exec_verified = exec
            .and_then(|e| e.get("status"))
            .and_then(Value::as_str)
            == Some("verified");

        let (status, instance_bound, protection_verified) = if exec_verified && has_admission && has_pf {
            ("verified", true, true)
        } else if has_admission {
            ("bound_protection_pending", true, false)
        } else if process_started {
            ("process_started_binding_unconfirmed", false, false)
        } else {
            ("pending_verification", false, false)
        };

        let mut out = json!({
            "status": status,
            "process_started": process_started,
            "terminal_requested": terminal_requested,
            "instance_bound": instance_bound,
            "protection_verified": protection_verified,
            "receipts": receipts,
        });
        if let Some(p) = pid {
            out["pid"] = json!(p);
        }
        out
    }

    fn switch_target_matches(
        adapter: &dyn AgentAccountAdapter, journal: &AccountTxJournalV2,
        index: &AgentArchiveIndexV2, live: &LiveAccountObservation,
    ) -> bool {
        if adapter.data_domain_for_slot(&journal.target_slot) != journal.data_domain {
            return false;
        }
        let target = index.stored_slots.get(&journal.target_slot);
        match journal.target_archive_revision {
            Some(revision) => target.is_some_and(|entry| entry.stored && entry.revision == revision
                && entry.archive_id == journal.target_archive_id
                && live.matches_archive(&entry.slot_id, &entry.archive_id)),
            None => target.is_none() && matches!(live, LiveAccountObservation::SignedOut),
        }
    }

    fn commit_switch_projection(
        store: &StateStore, journal: &mut AccountTxJournalV2, mut index: AgentArchiveIndexV2,
    ) -> Result<()> {
        AccountTxStageDriver::new(store, journal).record_intent("commit_verified_switch_projection")?;
        index.selected_slot = Some(journal.target_slot.clone());
        index.revision = index.revision.saturating_add(1);
        Self::save_index_v2(store, &index)?;
        AccountTxStageDriver::new(store, journal).complete_stage(AccountTxStage::Committed, "index_v2_committed")
    }

    fn finish_post_switch_sync(
        store: &StateStore,
        catalog: &CatalogRegistry,
        conversations: &crate::conversation_sync::ConversationAdapterRegistry,
        adapter: &dyn AgentAccountAdapter,
        runner: &dyn ReadRunner,
        op_id: &str,
        receipt: &mut Value,
    ) {
        let agent = adapter.descriptor().id;
        let key = crate::conversation_sync::post_switch_snapshot_key(agent, op_id);
        receipt["post_switch_conversation_sync"] = json!({"status":"pending"});
        let worker_lock = format!("post-switch-{}", &crate::storage::sha256(key.as_bytes())[..40]);
        let Ok(_worker) = store.lock(&worker_lock, None) else { return; };
        let result = (|| -> Result<Value> {
            let idx = Self::load_index_v2_in(store, catalog, agent)?;
            let operation = idx.operations.iter().find(|op| op.operation_id == op_id && op.completed)
                .ok_or_else(|| CoreError::new("post_switch_commit_missing", "缺少切号提交记录"))?;
            if let Some(prior) = operation.receipt_summary.as_ref().and_then(|summary| summary.get("post_switch_conversation_sync")) {
                if prior["status"] != "pending" {
                    return Ok(prior.clone());
                }
            }
            let (slot, archive_id) = operation.target_slot.as_deref()
                .zip(operation.target_archive_id.as_deref())
                .ok_or_else(|| CoreError::new("post_switch_commit_missing", "切号提交未绑定目标归档"))?;
            if idx.selected_slot.as_deref() != Some(slot)
                || !adapter.observe_live_identity(store, runner).matches_archive(slot, archive_id)
            {
                return Err(CoreError::new("post_switch_target_changed", "切号目标的实际登录已经变化"));
            }
            Ok(crate::conversation_sync::run_authorized_post_switch_sync_with_snapshot(
                store, catalog, conversations, agent, op_id, slot, archive_id,
            ))
        })().unwrap_or_else(|error| json!({"status":"failed", "code":error.code, "message":error.message}));
        receipt["post_switch_conversation_sync"] = result.clone();
        let saved = (|| -> Result<()> {
            let _lock = store.lock(&account_tx_lock_name(agent), None)?;
            let mut index = Self::load_index_v2_in(store, catalog, agent)?;
            let summary = index.operations.iter_mut().find(|op| op.operation_id == op_id && op.completed)
                .and_then(|op| op.receipt_summary.as_mut())
                .ok_or_else(|| CoreError::new("post_switch_commit_missing", "缺少可更新的切号回执"))?;
            summary["post_switch_conversation_sync"] = result;
            Self::save_index_v2(store, &index)
        })();
        match saved {
            Ok(()) => encrypted_vault::delete_blob(store, &key),
            Err(error) => receipt["post_switch_receipt_persistence"] = json!({"status":"failed","code":error.code}),
        }
    }

    // MARK: - Real-State-Driven Unified Transaction Recovery (R39)

    pub fn recover_transactions(
        store: &StateStore,
        runner: &dyn ReadRunner,
        product: &str,
    ) -> Result<Value> {
        Self::recover_transactions_in(store, CatalogRegistry::production(), &AccountAdapterRegistry::production(),
            &crate::conversation_sync::ConversationAdapterRegistry::production(), runner, product)
    }

    pub fn recover_transactions_in(
        store: &StateStore, catalog: &CatalogRegistry, adapters: &AccountAdapterRegistry,
        conversations: &crate::conversation_sync::ConversationAdapterRegistry, runner: &dyn ReadRunner, product: &str,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, product)?;
        let manifest = adapter.descriptor();
        let _tx_lock = store.lock(&account_tx_lock_name(manifest.id), Some("recover"))?;
        let _worker = store.lock(&account_worker_lock_name(manifest.id), None)?;
        let journal_key = tx_journal_v2_logical_key(manifest.id);

        // 1. Inspect `tx-journal-v2` integrity — NEVER delete corrupted journal blobs (R18, R39)!
        let existing_journal =
            match encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &journal_key) {
                Ok(j) => j,
                Err(err) => {
                    if let Ok(mut idx) = Self::load_index_v2_in(store, catalog, manifest.id) {
                        idx.recovery_required = true;
                        let _ = Self::save_index_v2(store, &idx);
                    }
                    return Err(CoreError::new(
                        "tx_journal_corrupted_evidence_retained",
                        &format!(
                            "产品 {} 的事务日志 tx-journal-v2 已损坏或无法校验完整性，已保留原始恢复证据并暂停自动清理: {err}",
                            manifest.id
                        ),
                    ));
                }
            };

        adapter.recover_native_journal(store, runner)?;

        match existing_journal {
            Some(journal) => {
                let mut receipt = Self::recover_journal_locked_in(store, catalog, adapters, runner, &journal)?;
                drop(_worker);
                drop(_tx_lock);
                if receipt["post_switch_conversation_sync"]["status"] == "pending" {
                    Self::finish_post_switch_sync(store, catalog, conversations, adapter, runner, &journal.operation_id, &mut receipt);
                }
                Ok(receipt)
            }
            None => {
                let idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
                if !idx.reserved_slots.is_empty() || idx.recovery_required {
                    return Err(CoreError::new("account_recovery_evidence_missing", "归档索引有未决记录，缺少可核验的事务日志"));
                }
                let post_switch_operation = idx.operations.iter().rev().find(|op| op.completed
                    && op.receipt_summary.as_ref().is_some_and(|summary| summary["post_switch_conversation_sync"]["status"] == "pending")
                ).map(|op| op.operation_id.clone());
                drop(_worker);
                drop(_tx_lock);
                let status = Self::status_in(
                    store,
                    catalog,
                    adapters,
                    runner,
                    manifest.id,
                    false,
                    MAX_DYNAMIC_ACCOUNT_SLOTS,
                )?;
                let mut receipt = json!({
                    "status": "ok",
                    "agent_id": manifest.id,
                    "recovered": true,
                    "recovered_operation_id": Value::Null,
                    "recovered_from_stage": Value::Null,
                    "resolution": "no_pending_journal",
                    "accounts": status,
                });
                if let Some(operation) = post_switch_operation {
                    Self::finish_post_switch_sync(store, catalog, conversations, adapter, runner, &operation, &mut receipt);
                }
                Ok(receipt)
            }
        }
    }

    fn recover_journal_locked_in(
        store: &StateStore,
        catalog: &CatalogRegistry,
        adapters: &AccountAdapterRegistry,
        runner: &dyn ReadRunner,
        journal: &AccountTxJournalV2,
    ) -> Result<Value> {
        let adapter = adapters.require(catalog, &journal.agent_id)?;
        let manifest = adapter.descriptor();
        let journal_key = tx_journal_v2_logical_key(manifest.id);
        let config = ConfigStore { storage: store.clone() }.load()?;
        let plan = build_phase_execution_plan(catalog, &config, manifest.id, None,
            LifecyclePhase::Recover, &journal.operation_id,
            agent_watch_core::scheduler::PhasePurpose::Recovery.as_str())?;

        if adapter.has_pending_native_switch_journal(store) {
            return Err(CoreError::new(
                "recovery_paused_native_journal_pending",
                "底层原生切换日志仍处于未决或损坏状态，已保留 tx-journal-v2 恢复证据并暂停冲突操作",
            ));
        }

        let live_obs = adapter.observe_live_identity(store, runner);
        if let LiveAccountObservation::Unreadable { ref reason } = live_obs {
            return Err(CoreError::new(
                "recovery_live_state_unreadable",
                &format!(
                    "恢复期间无法读取产品 {} 的实际登录状态 ({reason})，已保留原始事务日志并返回待恢复",
                    manifest.id
                ),
            ));
        }

        let mut idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let is_pre_apply = matches!(
            journal.stage,
            AccountTxStage::Planned | AccountTxStage::Reserved | AccountTxStage::Prechecked
        ) && journal.pending_intent.is_none();

        let resolution: &str;

        match journal.action.as_str() {
            "switch" => {
                let target_verified = Self::switch_target_matches(adapter, journal, &idx, &live_obs)
                    && (journal.target_archive_revision.is_some() || (
                        journal.verified_steps.iter().any(|step| step.starts_with("applied:"))
                            && adapter.active_slot_hint(store).as_deref() == Some(journal.target_slot.as_str())
                            && !adapter.native_archive_present(store, &journal.target_slot)?
                    ));
                let source_verified = journal.source_slot.as_ref().is_some_and(|slot| {
                    idx.stored_slots.get(slot).is_some_and(|entry| {
                        entry.stored
                            && journal.source_archive_revision == Some(entry.revision)
                            && journal.source_archive_id.as_deref() == Some(entry.archive_id.as_str())
                            && live_obs.matches_archive(slot, &entry.archive_id)
                    })
                });
                if is_pre_apply {
                    resolution = "pre_apply_cancelled";
                } else if target_verified {
                    idx.selected_slot = Some(journal.target_slot.clone());
                    resolution = "target_confirmed_committed";
                } else if source_verified {
                    idx.selected_slot = journal.source_slot.clone();
                    resolution = "source_intact_rolled_back";
                } else {
                    return Err(CoreError::new(
                        "recovery_paused_state_unverified",
                        "当前登录、归档修订或资料域无法证实切换结果，已保留恢复记录",
                    ));
                }
            }
            "save" => {
                if is_pre_apply {
                    resolution = "pre_apply_save_cancelled";
                } else if let Some(candidate) = journal.saved_archive_candidate.as_ref() {
                    let native = adapter.status(store, runner, false)?;
                    let (uid, email, _, _) = Self::saved_native_identity(&native, &candidate.slot_id)?;
                    let index_accepts_candidate = idx.stored_slots.get(&candidate.slot_id)
                        .map_or(journal.target_archive_revision.is_none(), |current| {
                            current == candidate || (current.archive_id == journal.target_archive_id
                                && Some(current.revision) == journal.target_archive_revision)
                        });
                    if !index_accepts_candidate || !adapter.native_archive_present(store, &candidate.slot_id)?
                        || !agent_watch_core::account::is_same_account_identity(
                            candidate.account_uid.as_deref(), candidate.email.as_deref(), uid.as_deref(), email.as_deref(),
                        )
                    {
                        return Err(CoreError::new("recovery_paused_state_unverified", "归档或原生保存结果已变化，已保留恢复记录"));
                    }
                    write_archive_meta_blob(store, manifest.id, candidate)?;
                    idx.stored_slots.insert(candidate.slot_id.clone(), candidate.clone());
                    resolution = "saved_archive_verified_committed";
                } else {
                    return Err(CoreError::new("recovery_paused_state_unverified", "缺少保存目标的读回证据，已保留恢复记录"));
                }
            }
            "unbind" => {
                let same_archive = idx.stored_slots.get(&journal.target_slot).is_some_and(|entry| {
                    entry.stored && entry.archive_id == journal.target_archive_id
                        && Some(entry.revision) == journal.target_archive_revision
                });
                let slot_replaced = idx.stored_slots.contains_key(&journal.target_slot) && !same_archive;
                let applied_already_verified = journal
                    .verified_steps
                    .iter()
                    .any(|step| step == "applied:native_unbind_and_live_state_verified")
                    && journal.target_archive_revision.is_some()
                    && !adapter.native_archive_present(store, &journal.target_slot)?
                    && adapter.data_domain_for_slot(&journal.target_slot) == journal.data_domain
                    && !live_obs.matches_archive(&journal.target_slot, &journal.target_archive_id)
                    && (!journal.purge_live_login || matches!(live_obs, LiveAccountObservation::SignedOut));
                if is_pre_apply && same_archive {
                    resolution = "pre_apply_unbind_cancelled";
                } else if same_archive && journal.pre_unbind_live.as_ref() == Some(&live_obs)
                    && adapter.native_archive_present(store, &journal.target_slot)?
                    && !journal.verified_steps.iter().any(|step| step == "applied:native_unbind_and_live_state_verified")
                {
                    resolution = "native_archive_and_login_intact_cancelled";
                } else if !slot_replaced && (applied_already_verified || Self::verify_unbind_effect(store, adapter, journal, &live_obs)?) {
                    idx.stored_slots.remove(&journal.target_slot);
                    idx.cleanup_pending_slots.retain(|slot| slot != &journal.target_slot);
                    if idx.selected_slot.as_deref() == Some(journal.target_slot.as_str()) {
                        idx.selected_slot = None;
                    }
                    Self::retire_unbound_archive_effects(store, journal)?;
                    resolution = "unbind_verified_committed";
                } else {
                    return Err(CoreError::new(
                        "recovery_paused_state_unverified",
                        "解绑后的归档或登录退出尚未核验，已保留事务和权限状态",
                    ));
                }
            }
            "clear-live" => match &live_obs {
                _ if is_pre_apply => {
                    resolution = "pre_apply_clear_live_cancelled";
                }
                LiveAccountObservation::SignedOut if journal.verified_steps.iter()
                    .any(|step| step == "intent:clear_unassigned_live_credentials") => {
                    resolution = "clear_live_verified_signed_out";
                }
                _ => {
                    return Err(CoreError::new(
                        "recovery_paused_state_unverified",
                        "未归槽登录清理中断后本机仍处于登录态，已暂停自动重清并保留日志供确认",
                    ));
                }
            },
            "reset-cli" => {
                if is_pre_apply {
                    resolution = "pre_apply_reset_cli_cancelled";
                } else if Self::cli_reset_verified(store, adapter, journal, &idx) {
                    resolution = "reset_cli_verified_cleared";
                } else {
                    return Err(CoreError::new(
                        "recovery_paused_state_unverified",
                        "CLI 重置中断后凭据文件仍存在，已暂停自动重清并保留恢复日志",
                    ));
                }
            }
            _ => {
                if !is_pre_apply {
                    return Err(CoreError::new(
                        "recovery_paused_state_unverified",
                        "未知操作类型的未决事务无法自动核实，已保留恢复证据",
                    ));
                }
                resolution = "pre_apply_cancelled";
            }
        }

        // Persist updated `index-v2` BEFORE deleting `tx-journal-v2` (if `save_index_v2` fails, journal is preserved! R39)
        idx.reserved_slots.remove(&journal.target_slot);
        let cancelled = is_pre_apply || resolution.ends_with("rolled_back") || resolution.ends_with("cancelled");
        let pending_sync = journal.post_switch_sync_pending && resolution == "target_confirmed_committed" && !cancelled;
        if cancelled {
            idx.operations
                .retain(|o| !(o.operation_id == journal.operation_id && !o.completed));
        } else if let Some(op) = idx
            .operations
            .iter_mut()
            .find(|o| o.operation_id == journal.operation_id)
        {
            op.stage = AccountTxStage::Completed;
            op.completed = true;
            op.updated_at_ms = now_ms();
            op.receipt_summary = Some(json!({
                "status": "ok",
                "recovered": true,
                "resolution": resolution,
                "post_switch_conversation_sync": pending_sync.then(|| json!({"status":"pending"})),
            }));
        }
        idx.recovery_required = false;
        idx.revision = idx.revision.saturating_add(1);
        let expected_committed_rev = idx.revision;
        Self::save_index_v2(store, &idx)?;
        encrypted_vault::delete_blob(store, &journal_key);
        if cancelled && journal.post_switch_sync_pending {
            encrypted_vault::delete_blob(store, &crate::conversation_sync::post_switch_snapshot_key(
                manifest.id, &journal.operation_id,
            ));
        }

        // R75: Emit and verify `account_recovery_readback` ONLY AFTER persisted `index-v2` and
        // `tx-journal-v2` readback confirm the committed state on disk!
        let persisted_idx = Self::load_index_v2_in(store, catalog, manifest.id)?;
        let journal_still_present =
            encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &journal_key)?.is_some();
        if persisted_idx.recovery_required
            || persisted_idx.revision != expected_committed_rev
            || journal_still_present
        {
            return Err(CoreError::new(
                "recovery_readback_mismatch",
                "恢复落盘后的索引或事务日志读回不一致，未签发恢复完成回执",
            ));
        }
        let recovery_service_receipts = vec!["account_recovery_readback".into()];
        agent_watch_core::scheduler::verify_phase_service_receipts(
            &plan,
            "encrypted_vault",
            &recovery_service_receipts,
        )?;

        let status = Self::status_in(
            store,
            catalog,
            adapters,
            runner,
            manifest.id,
            false,
            MAX_DYNAMIC_ACCOUNT_SLOTS,
        )?;
        Ok(json!({
            "status": "ok",
            "agent_id": manifest.id,
            "recovered": true,
            "recovered_operation_id": journal.operation_id,
            "recovered_from_stage": journal.stage.as_str(),
            "resolution": resolution,
            "recovery_service_receipts": recovery_service_receipts,
            "post_switch_conversation_sync": pending_sync.then(|| json!({"status":"pending"})),
            "accounts": status,
        }))
    }
}

fn write_archive_meta_blob(
    store: &StateStore,
    agent_id: &str,
    entry: &ArchiveSlotEntryV2,
) -> Result<()> {
    let meta = ArchiveMetaV2 {
        schema: 2,
        agent_id: agent_id.to_owned(),
        archive_id: entry.archive_id.clone(),
        slot_id: entry.slot_id.clone(),
        revision: entry.revision,
        account_uid: entry.account_uid.clone(),
        email: entry.email.clone(),
        plan_type: entry.plan_type.clone(),
        device_id_short: entry.device_id_short.clone(),
        legacy_source_key: Some(format!("{agent_id}:slot:{}", entry.slot_id)),
        committed_at_ms: entry.updated_at_ms,
    };
    let key = archive_meta_v2_logical_key(agent_id, &entry.archive_id, entry.revision);
    encrypted_vault::write_blob_json(store, &key, &meta)
}

#![forbid(unsafe_code)]

//! Cross-Account Conversation Sync (`A -> B`) and Standalone Network-Free UTF-8 JSON
//! Conversation Export/Import Use-Cases (`watch-runtime::conversation_sync`, §9, R01–R12, R28–R35, R44, R46).
//!
//! Guarantees:
//! 1. Strictly zero network requests during sync, export, or import.
//! 2. Four-layer authorization (`conversation_sync` policy + epoch, unidirectional `ArchiveId` pair,
//!    strictly separated manual vs auto conversation sets, independent trigger flags) adjudicated
//!    by a single service across persistent relations and preview-minted `OneShotSyncGrant` tokens.
//! 3. Queries and previews (`list`, `auth-show`, `auth-preview`, `preview-sync`) are 100% read-only
//!    and never lazily mint or persist `ArchiveId`s on disk (R33).
//! 4. Batch sync never holds the global `"operation"` lock across items: authorization metadata uses
//!    short-lived `"conv-sync-auth-<agent>"` locks and per-item target writes linearize through
//!    `"conv-sync-target-<agent>-<slot>" -> "conv-sync-auth-<agent>"`, enabling real concurrent
//!    `auth-revoke` to stop uncommitted items immediately (R35).
//! 5. Target workspace inspection unifies both archive and active mounted workspaces with ordered
//!    dual-write readback verification and rollback on partial failure (R46).
//! 6. Zero product-name branches in public orchestration via `ConversationAdapterRegistry` (R44).

use crate::{
    account_engine::{ArchiveSlotEntryV2, UnifiedSlotEngine},
    accounts::chatgpt::Slot as ChatGptSlot,
    config_store::ConfigStore,
    encrypted_vault, native,
    pf_enforcer::{ensure_dirs_unfrozen_and_user_readable, SlotCustodySwitchGuard},
    storage::StateStore,
};
use agent_watch_core::{
    account::canonical_account_slot,
    agent_registry::{AgentManifest, NativeCapability},
    conversation_sync::{
        evaluate_five_state_continuation_grade, plan_idempotent_conversation_sync_with_workspace,
        redact_archive_hint, validate_portable_bundle, ConversationContinuationGrade,
        ConversationExportSourceExpectation, ConversationImportPreview, ConversationSummaryItem,
        ConversationSyncHistoryRecord, ConversationSyncMappingEntry,
        ConversationSyncRelation, ExportOverwriteTargetIdentity, OneShotGrantState,
        OneShotSyncGrant, PlannedConversationSyncStep, PortableConversationBundleV1,
        PortableConversationMessage, PortableConversationRecord, ProductConversationSyncDocV1,
        SyncIdentityExpectation, SyncOperationLedgerEntry, SyncOperationLedgerStatus,
        TargetConversationWorkspaceState, CONVERSATION_BUNDLE_FORMAT_V1,
        MAX_CONVERSATIONS_PER_BATCH, MAX_MESSAGES_PER_CONVERSATION,
    },
    error::{CoreError, Result},
    microkernel_catalog::CatalogRegistry,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
};

const ONE_SHOT_GRANT_TTL_MS: i64 = 10 * 60 * 1000;

fn sync_doc_vault_key(agent_id: &str) -> String {
    format!("agent:{agent_id}:conv-sync-doc-v1")
}

fn mapping_lookup_key(source_arc: &str, source_conv_id: &str, target_arc: &str) -> String {
    format!("{source_arc}::{source_conv_id}::{target_arc}")
}

fn resolve_canonical_or_ancestor_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cursor = path;
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            if name != std::ffi::OsStr::new(".") {
                tail.push(name.to_os_string());
            }
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut rebuilt = canon_parent;
            for part in tail.into_iter().rev() {
                rebuilt.push(part);
            }
            return rebuilt;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

/// Normalizes an adapter data-domain identifier (including symlinked filesystem paths such as
/// `/tmp/...` vs `/private/tmp/...` or trailing `/.`) into a canonical physical resource key (R79).
pub fn canonicalize_physical_data_domain(effective_data_domain: &str) -> String {
    let trimmed = effective_data_domain.trim();
    if let Some((prefix, maybe_path)) = trimmed.split_once(':') {
        if maybe_path.starts_with('/') {
            return format!(
                "{}:{}",
                prefix.trim().to_ascii_lowercase(),
                resolve_canonical_or_ancestor_path(Path::new(maybe_path)).to_string_lossy()
            );
        }
    }
    if trimmed.starts_with('/') {
        return resolve_canonical_or_ancestor_path(Path::new(trimmed))
            .to_string_lossy()
            .into_owned();
    }
    trimmed.to_ascii_lowercase()
}

pub(crate) fn sync_auth_lock_name(agent_id: &str) -> String {
    let norm = agent_id.trim().to_ascii_lowercase();
    let digest = &crate::storage::sha256(norm.as_bytes())[..32];
    format!("cs-auth-{digest}")
}

pub fn sync_target_domain_lock_name(agent_id: &str, effective_data_domain: &str) -> String {
    let norm_agent = agent_id.trim().to_ascii_lowercase();
    let canon_domain = canonicalize_physical_data_domain(effective_data_domain);
    let key = format!("{norm_agent}\0{canon_domain}");
    let digest = &crate::storage::sha256(key.as_bytes())[..32];
    format!("cs-tgt-{digest}")
}

fn now_ms() -> i64 {
    (native::now() * 1000.0) as i64
}

// MARK: - Pluggable Conversation Workspace Adapter Trait & Registry (R44, R45, R46)

/// Result of probing a mapped target conversation across both archive and active workspaces (R46).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetWorkspaceProbe {
    /// Neither archive nor active workspace holds a file for `target_local_conv_id` yet.
    Missing {
        effective_data_domain: String,
        active_mounted_for_target: bool,
        active_identity_verified: bool,
        supports_safe_append: bool,
    },
    /// At least the archive (or verified active) workspace holds the conversation file.
    Present(TargetConversationWorkspaceState),
}

/// Verified SHA-256 digests returned after writing target archive (and active, when mounted) replicas (R46).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenReplicaDigests {
    pub archive_digest: String,
    pub active_digest: Option<String>,
}

/// Product-specific conversation storage & active/archive workspace adapter (R44, R46).
/// Public sync orchestration dispatches strictly through this trait without product-name `match` blocks.
pub trait AgentConversationAdapter: Send + Sync {
    fn agent_id(&self) -> &'static str;

    fn slot_data_domain(&self, store: &StateStore, slot: &str) -> String;

    fn is_target_view_readable(&self, store: &StateStore, slot: &str) -> bool;

    fn read_slot_conversations(
        &self,
        store: &StateStore,
        slot: &str,
        slot_archive_id: Option<&str>,
        slot_account_uid: Option<&str>,
    ) -> Result<(
        Vec<PortableConversationRecord>,
        Vec<PortableConversationRecord>,
    )>;

    fn inspect_target_workspace(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
    ) -> Result<TargetWorkspaceProbe>;

    fn reconcile_target_write(
        &self, _store: &StateStore, _target_slot: &str, _archive_id: &str,
        _local_id: &str, _committed_file_digest: Option<&str>,
    ) -> Result<()> {
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn write_target_conversation_replicas(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
        title: &str,
        messages: &[PortableConversationMessage],
        append_only: bool,
    ) -> Result<WrittenReplicaDigests>;
}

pub struct ConversationAdapterRegistry {
    adapters: BTreeMap<String, Box<dyn AgentConversationAdapter>>,
}

impl ConversationAdapterRegistry {
    pub fn empty() -> Self {
        Self {
            adapters: BTreeMap::new(),
        }
    }

    pub fn production() -> Self {
        let mut reg = Self::empty();
        reg.register_checked(Box::new(ClaudeConversationAdapter))
            .expect("built-in claude conversation adapter must be unique");
        reg.register_checked(Box::new(ChatGptConversationAdapter))
            .expect("built-in chatgpt conversation adapter must be unique");
        reg.register_checked(Box::new(AntigravityConversationAdapter))
            .expect("built-in antigravity conversation adapter must be unique");
        reg
    }

    /// Strict registration rejecting duplicate horizontal `AgentConversationAdapter` bindings (R49, R50, R67).
    pub fn register_checked(&mut self, adapter: Box<dyn AgentConversationAdapter>) -> Result<()> {
        let aid = adapter.agent_id();
        if self.adapters.contains_key(aid) {
            return Err(CoreError::new(
                "duplicate_conversation_adapter",
                &format!("产品 '{aid}' 存在重复注册的会话工作区适配器"),
            ));
        }
        self.adapters.insert(aid.to_owned(), adapter);
        Ok(())
    }

    pub fn get(&self, agent_id: &str) -> Option<&dyn AgentConversationAdapter> {
        self.adapters.get(agent_id).map(|b| b.as_ref())
    }

    pub fn require(&self, agent_id: &str) -> Result<&dyn AgentConversationAdapter> {
        self.get(agent_id).ok_or_else(|| {
            CoreError::new(
                "conversation_adapter_not_registered",
                &format!("产品 '{agent_id}' 尚未注册会话工作区适配器"),
            )
        })
    }

    fn require_for(&self, agent: &AgentManifest) -> Result<&dyn AgentConversationAdapter> {
        if !agent.supports_accounts() || !agent.has_capability(NativeCapability::ConversationListExport) {
            return Err(CoreError::new("conversation_sync_not_applicable", "产品未声明绑定归档的会话读取能力"));
        }
        self.require(agent.id)
    }
}

pub fn load_sync_doc(store: &StateStore, agent_id: &str) -> Result<ProductConversationSyncDocV1> {
    let key = sync_doc_vault_key(agent_id);
    match encrypted_vault::read_blob_json::<ProductConversationSyncDocV1>(store, &key) {
        Ok(Some(doc)) => Ok(doc),
        Ok(None) => Ok(ProductConversationSyncDocV1 {
            schema: 2,
            agent_id: agent_id.to_owned(),
            relations: Vec::new(),
            mappings: Default::default(),
            completed_operations: Default::default(),
            operations_ledger: Default::default(),
            one_shot_grants: Default::default(),
            import_previews: Default::default(),
            history: Vec::new(),
        }),
        Err(err) => Err(CoreError::new(
            "conversation_sync_vault_unreadable",
            &format!("对话同步映射金库无法读取或解密，已停止写入: {err}"),
        )),
    }
}

fn save_sync_doc(store: &StateStore, doc: &ProductConversationSyncDocV1) -> Result<()> {
    let key = sync_doc_vault_key(&doc.agent_id);
    encrypted_vault::write_blob_json(store, &key, doc)
}

/// Caller holds the authorization lock shared by account reservation and conversation commits.
fn verify_account_transaction_clear(store: &StateStore, agent_id: &str) -> Result<()> {
    let key = crate::account_engine::tx_journal_v2_logical_key(agent_id);
    if encrypted_vault::read_blob_json::<crate::account_engine::AccountTxJournalV2>(store, &key)?
        .is_some()
    {
        return Err(CoreError::new(
            "account_transaction_in_progress",
            "账号资料域仍有在途事务，已暂停会话资料写入",
        ));
    }
    Ok(())
}

/// Step 3 of unbind/delete (§4.4): Permanently revokes sync authorizations involving
/// `retired_archive_id` while preserving already-imported conversations on disk.
pub fn revoke_archive_sync_authorizations(
    store: &StateStore,
    agent_id: &str,
    retired_archive_id: &str,
) -> Result<usize> {
    if retired_archive_id.trim().is_empty() {
        return Ok(0);
    }
    let _auth_lock = store.lock(&sync_auth_lock_name(agent_id), Some("conv_sync_revoke_arc"))?;
    let mut doc = load_sync_doc(store, agent_id)?;
    let mut revoked_count = 0usize;
    for rel in &mut doc.relations {
        if (rel.source_archive_id == retired_archive_id
            || rel.target_archive_id == retired_archive_id)
            && (!rel.frozen || rel.enabled
                || rel.auto_sync_after_switch
                || !rel.manual_authorized_conversation_ids.is_empty()
                || !rel.auto_authorized_conversation_ids.is_empty()
                || !rel.authorized_conversation_ids.is_empty())
        {
            rel.enabled = false;
            rel.frozen = true;
            rel.allow_manual_sync = false;
            rel.auto_sync_after_switch = false;
            rel.auto_sync_paused_reconfirm_required = true;
            rel.manual_authorized_conversation_ids.clear();
            rel.auto_authorized_conversation_ids.clear();
            rel.authorized_conversation_ids.clear();
            rel.scope_schema_version = 2;
            rel.direction_epoch = rel.direction_epoch.saturating_add(1);
            rel.revision = rel.revision.saturating_add(1);
            revoked_count += 1;
        }
    }
    let mut grant_revoked = false;
    for grant in doc.one_shot_grants.values_mut() {
        if grant.source_archive_id == retired_archive_id || grant.target_archive_id == retired_archive_id {
            grant_revoked |= grant.revoke();
        }
    }
    if revoked_count > 0 || grant_revoked {
        save_sync_doc(store, &doc)?;
    }
    Ok(revoked_count)
}

/// Invoked whenever `(agent_id, "conversation_sync")` transitions from `true -> false` (§2.2 rule 7, R08, R34):
/// Disables `auto_sync_after_switch`, marks `auto_sync_paused_reconfirm_required = true`, invalidates
/// unconsumed one-shot grants, and propagates any vault persistence error to the caller!
pub fn suspend_auto_sync_on_policy_disable(store: &StateStore, agent_id: &str) -> Result<usize> {
    let _auth_lock = store.lock(&sync_auth_lock_name(agent_id), Some("conv_sync_policy_off"))?;
    suspend_auto_sync_on_policy_disable_locked(store, agent_id)
}

pub(crate) fn suspend_auto_sync_on_policy_disable_locked(store: &StateStore, agent_id: &str) -> Result<usize> {
    let mut doc = load_sync_doc(store, agent_id)?;
    let mut touched = 0usize;
    for rel in &mut doc.relations {
        if rel.auto_sync_after_switch || !rel.auto_sync_paused_reconfirm_required {
            if rel.auto_sync_after_switch {
                rel.auto_sync_after_switch = false;
                touched += 1;
            }
            rel.auto_sync_paused_reconfirm_required = true;
            rel.revision = rel.revision.saturating_add(1);
        }
    }
    let mut grant_invalidated = false;
    for grant in doc.one_shot_grants.values_mut() {
        grant_invalidated |= grant.revoke();
    }
    if touched > 0 || grant_invalidated || !doc.relations.is_empty() {
        save_sync_doc(store, &doc).map_err(|e| {
            CoreError::new(
                "conversation_sync_suspend_persist_failed",
                &format!("关闭会话同步总权限时暂停已有自动授权持久化失败: {e}"),
            )
        })?;
    }
    Ok(touched)
}

fn require_committed_slot_entry_readonly(
    store: &StateStore,
    catalog: &CatalogRegistry,
    agent_id: &str,
    slot: &str,
    missing_code: &str,
    missing_label: &str,
) -> Result<ArchiveSlotEntryV2> {
    if let Some(entry) =
        UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(store, catalog, agent_id, slot)?
    {
        return Ok(entry);
    }
    if UnifiedSlotEngine::is_legacy_slot_pending_archive_confirmation_readonly(
        store, agent_id, slot,
    ) {
        return Err(CoreError::new(
            "archive_identity_pending",
            &format!(
                "槽位 {slot} 存在尚未完成稳定归档身份确认的旧版资料，请先在账号页读取核验后再配置或执行同步"
            ),
        ));
    }
    Err(CoreError::new(missing_code, missing_label))
}

fn require_identity(expectation: Option<&SyncIdentityExpectation>) -> Result<&SyncIdentityExpectation> {
    expectation.ok_or_else(|| CoreError::new("missing_sync_identity", "提交会话操作必须携带所见归档、资料域、关系修订和权限代次"))
}

fn verify_data_domain_compatible(expected_or_stored: &str, current_physical: &str) -> bool {
    !expected_or_stored.is_empty()
        && canonicalize_physical_data_domain(expected_or_stored)
            == canonicalize_physical_data_domain(current_physical)
}

fn current_process_owner_stamp() -> (Option<u32>, Option<u64>, Option<u32>) {
    let pid = std::process::id();
    match agent_watch_system::inspect_process_identity(pid) {
        Some(ident) => (
            Some(pid),
            Some(ident.start_seconds),
            Some(ident.start_microseconds),
        ),
        None => (Some(pid), None, None),
    }
}

fn ledger_owner_process_is_alive(ledger: &SyncOperationLedgerEntry) -> bool {
    let Some(pid) = ledger.owner_pid.filter(|&p| p > 1) else {
        // Legacy or synthetic entries without an owner PID remain treated as live in-progress.
        return true;
    };
    let Some(live) = agent_watch_system::inspect_process_identity(pid) else {
        return false;
    };
    match (ledger.owner_start_seconds, ledger.owner_start_microseconds) {
        (Some(sec), Some(usec)) => {
            live.start_seconds == sec && live.start_microseconds == usec
        }
        (Some(sec), None) => live.start_seconds == sec,
        _ => true,
    }
}

fn verify_identity_expectation(
    exp: &SyncIdentityExpectation,
    src_entry: &ArchiveSlotEntryV2,
    dst_entry: &ArchiveSlotEntryV2,
    src_domain: &str,
    dst_domain: &str,
    actual_relation_revision: u64,
    actual_policy_epoch: u64,
) -> Result<()> {
    if exp.expected_policy_epoch != actual_policy_epoch {
        return Err(CoreError::new("sync_policy_epoch_changed", "会话同步权限代次已变更，请重新确认"));
    }
    if exp.source_archive_id != src_entry.archive_id {
        return Err(CoreError::new(
            "sync_source_archive_mismatch",
            "来源槽位对应的账号归档身份已发生变化，原请求已被拒绝",
        ));
    }
    if exp.target_archive_id != dst_entry.archive_id {
        return Err(CoreError::new(
            "sync_target_archive_mismatch",
            "目标槽位对应的账号归档已被解绑或替换为其他账号，原请求已被拒绝",
        ));
    }
    if exp.source_archive_revision == 0 || exp.source_archive_revision != src_entry.revision {
        return Err(CoreError::new(
            "sync_source_archive_revision_conflict",
            "来源账号归档修订已更新，请重新核验后再提交",
        ));
    }
    if exp.target_archive_revision == 0 || exp.target_archive_revision != dst_entry.revision {
        return Err(CoreError::new(
            "sync_target_archive_revision_conflict",
            "目标账号归档修订已更新，请重新核验后再提交",
        ));
    }
    if !verify_data_domain_compatible(&exp.source_data_domain, src_domain) {
        return Err(CoreError::new(
            "sync_data_domain_changed",
            "来源账号资料域与确认时不一致，操作已被拒绝",
        ));
    }
    if !verify_data_domain_compatible(&exp.target_data_domain, dst_domain) {
        return Err(CoreError::new(
            "sync_data_domain_changed",
            "目标账号资料域与确认时不一致，操作已被拒绝",
        ));
    }
    if exp.expected_relation_revision != actual_relation_revision {
        return Err(CoreError::new(
            "sync_authorization_revision_conflict",
            &format!(
                "同步授权在确认后已被修改（预期修订 {}，当前 {}），旧提交已被拒绝",
                exp.expected_relation_revision, actual_relation_revision
            ),
        ));
    }
    Ok(())
}

fn relation_matches_binding(
    relation: &ConversationSyncRelation,
    source: &ArchiveSlotEntryV2,
    target: &ArchiveSlotEntryV2,
    source_domain: &str,
    target_domain: &str,
    policy_epoch: u64,
) -> bool {
    let legacy_logical_ok = |stored: &str, current: &str, slot: &str| {
        verify_data_domain_compatible(stored, current)
            || (!stored.contains('/')
                && stored
                    .rsplit_once(':')
                    .is_some_and(|(_, s)| s.eq_ignore_ascii_case(slot)))
    };
    relation.source_archive_id == source.archive_id
        && relation.target_archive_id == target.archive_id
        && relation.source_archive_revision == source.revision
        && relation.target_archive_revision == target.revision
        && legacy_logical_ok(&relation.source_data_domain, source_domain, &source.slot_id)
        && legacy_logical_ok(&relation.target_data_domain, target_domain, &target.slot_id)
        && relation.authorized_policy_epoch == Some(policy_epoch)
}

fn verify_sync_pair_still_current(
    store: &StateStore,
    catalog: &CatalogRegistry,
    agent: &str,
    source: &ArchiveSlotEntryV2,
    target: &ArchiveSlotEntryV2,
) -> Result<()> {
    let index = UnifiedSlotEngine::load_index_v2_in(store, catalog, agent)?;
    if [source, target].iter().all(|expected| {
        index.stored_slots.get(&expected.slot_id).is_some_and(|entry| {
            entry.stored && entry.archive_id == expected.archive_id && entry.revision == expected.revision
        })
    }) {
        Ok(())
    } else {
        Err(CoreError::new("sync_archive_changed_before_commit", "来源或目标账号归档已变更，请重新确认"))
    }
}

// MARK: - Four-Layer Authorization Configuration Service (§2.1–§2.6, R01–R09, R31–R34)

/// Pure read-only query of directional sync authorization(s) & recent history for `product` (§2.6, R33).
/// NEVER mints `ArchiveId`s, NEVER migrates legacy records on disk, and NEVER alters permissions!
pub fn query_sync_authorization(
    store: &StateStore,
    product: &str,
    from_slot: Option<&str>,
    to_slot: Option<&str>,
) -> Result<Value> {
    query_sync_authorization_in(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        from_slot,
        to_slot,
    )
}

pub fn query_sync_authorization_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    from_slot: Option<&str>,
    to_slot: Option<&str>,
) -> Result<Value> {
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()?;
    let policy_enabled = cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id);
    let policy_epoch = cfg.conversation_sync_policy_epoch(manifest.id);
    let doc = load_sync_doc(store, manifest.id)?;

    if let (Some(raw_from), Some(raw_to)) = (from_slot, to_slot) {
        let src_slot = canonical_account_slot(raw_from)
            .ok_or_else(|| CoreError::new("invalid_account", "来源槽位标识无效"))?;
        let dst_slot = canonical_account_slot(raw_to)
            .ok_or_else(|| CoreError::new("invalid_account", "目标槽位标识无效"))?;

        let src_entry = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
            store,
            catalog,
            manifest.id,
            src_slot,
        )?;
        let dst_entry = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
            store,
            catalog,
            manifest.id,
            dst_slot,
        )?;
        let src_pending = src_entry.is_none()
            && UnifiedSlotEngine::is_legacy_slot_pending_archive_confirmation_readonly(
                store,
                manifest.id,
                src_slot,
            );
        let dst_pending = dst_entry.is_none()
            && UnifiedSlotEngine::is_legacy_slot_pending_archive_confirmation_readonly(
                store,
                manifest.id,
                dst_slot,
            );

        let src_arc = src_entry.as_ref().map(|e| e.archive_id.clone());
        let dst_arc = dst_entry.as_ref().map(|e| e.archive_id.clone());
        let src_domain = adapter.slot_data_domain(store, src_slot);
        let dst_domain = adapter.slot_data_domain(store, dst_slot);
        let grade = probe_verified_target_continuation_grade_with(store, manifest, adapter, dst_slot);

        let mut matched_rel = match (src_arc.as_deref(), dst_arc.as_deref()) {
            (Some(sa), Some(da)) => doc
                .relations
                .iter()
                .find(|r| r.source_archive_id == sa && r.target_archive_id == da)
                .cloned(),
            _ => None,
        };
        let legacy_mixed_paused = matched_rel
            .as_ref()
            .is_some_and(|r| r.has_legacy_mixed_scope_ambiguity());
        let auto_paused_by_epoch = matched_rel
            .as_ref()
            .is_some_and(|r| r.is_auto_sync_paused_for_epoch(policy_epoch));
        if let Some(ref mut r) = matched_rel {
            if auto_paused_by_epoch {
                r.auto_sync_after_switch = false;
            }
        }

        let auth_status = if src_pending || dst_pending {
            "archive_identity_pending"
        } else {
            match &matched_rel {
                Some(r) if r.frozen => "frozen",
                Some(r) if legacy_mixed_paused => "reconfirmation_required",
                Some(r) if r.enabled => "saved",
                Some(_) => "revoked",
                None => "unconfigured",
            }
        };
        let bound_relation = matched_rel.as_ref().filter(|relation| {
            src_entry.as_ref().zip(dst_entry.as_ref()).is_some_and(|(source, target)| {
                relation_matches_binding(relation, source, target, &src_domain, &dst_domain, policy_epoch)
            })
        });
        let can_sync = policy_enabled && grade.allows_target_import() && src_slot != dst_slot;
        let manual_effective_ids: BTreeSet<_> = bound_relation.filter(|_| can_sync)
            .map(|relation| relation.effective_manual_ids().into_iter()
                .filter(|id| relation.authorizes_manual_conversation(id)).collect())
            .unwrap_or_default();
        let can_preview_one_shot = can_sync && src_entry.is_some() && dst_entry.is_some()
            && matched_rel.as_ref().is_none_or(|_| {
                bound_relation.is_some_and(|r| r.enabled && !r.frozen && r.allow_manual_sync
                    && !r.has_legacy_mixed_scope_ambiguity())
            });
        let last_exec = match (src_arc.as_deref(), dst_arc.as_deref()) {
            (Some(sa), Some(da)) => doc
                .history
                .iter()
                .rev()
                .find(|h| h.source_archive_id == sa && h.target_archive_id == da)
                .cloned(),
            _ => None,
        };
        return Ok(json!({
            "status": "ok",
            "agent_id": manifest.id,
            "conversation_sync_policy_enabled": policy_enabled,
            "conversation_sync_policy_epoch": policy_epoch,
            "source_slot": src_slot,
            "source_archive_id": src_arc,
            "source_archive_revision": src_entry.as_ref().map(|e| e.revision).unwrap_or(0),
            "source_data_domain": src_domain,
            "target_slot": dst_slot,
            "target_archive_id": dst_arc,
            "target_archive_revision": dst_entry.as_ref().map(|e| e.revision).unwrap_or(0),
            "target_data_domain": dst_domain,
            "target_continuation_grade": grade.as_str(),
            "target_continuation_label": grade.label_zh(),
            "authorization_status": auth_status,
            "effective_manual_conversation_ids": manual_effective_ids,
            "can_preview_one_shot": can_preview_one_shot,
            "legacy_mixed_scope_reconfirmation_required": legacy_mixed_paused,
            "auto_sync_paused_reconfirm_required": auto_paused_by_epoch,
            "relation": matched_rel,
            "manual_authorized_conversation_ids": matched_rel.as_ref().map(|r| r.effective_manual_ids()).unwrap_or_default(),
            "auto_authorized_conversation_ids": matched_rel.as_ref().filter(|r| r.scope_schema_version >= 2)
                .map(|r| &r.auto_authorized_conversation_ids).cloned().unwrap_or_default(),
            "revision": matched_rel.as_ref().map(|r| r.revision).unwrap_or(0),
            "last_execution": last_exec,
            "grants_launch_permission": false,
        }));
    }

    Ok(json!({
        "status": "ok",
        "agent_id": manifest.id,
        "conversation_sync_policy_enabled": policy_enabled,
        "conversation_sync_policy_epoch": policy_epoch,
        "relations": doc.relations,
        "recent_history": doc.history.iter().rev().take(20).collect::<Vec<_>>(),
        "grants_launch_permission": false,
    }))
}

/// Pure read-only preview of an authorization change (`auth-preview`, §2.6, R09, R31, R33).
#[allow(clippy::too_many_arguments)]
pub fn preview_sync_authorization_change(
    store: &StateStore,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    enabled: bool,
    allow_manual_sync: bool,
    auto_sync_after_switch: bool,
    manual_conversation_ids: &[String],
    auto_conversation_ids: &[String],
) -> Result<Value> {
    let catalog = CatalogRegistry::production();
    let adapters = ConversationAdapterRegistry::production();
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()?;
    if !cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id) && enabled {
        return Err(CoreError::new(
            "conversation_sync_disabled_by_policy",
            &format!(
                "产品 {} 的“跨账号会话同步”功能权限尚未开启，请先在权限矩阵开启后再配置同步关系",
                manifest.display_name
            ),
        ));
    }
    let src_slot = canonical_account_slot(source_slot)
        .ok_or_else(|| CoreError::new("invalid_account", "来源槽位标识无效"))?;
    let dst_slot = canonical_account_slot(target_slot)
        .ok_or_else(|| CoreError::new("invalid_account", "目标槽位标识无效"))?;
    let src_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        src_slot,
        "source_slot_not_archived",
        "来源槽位尚未保存归档账号",
    )?;
    let dst_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        dst_slot,
        "target_slot_not_archived",
        "目标槽位尚未保存归档账号",
    )?;
    ConversationSyncRelation::validate_pair(
        manifest.id,
        &src_entry.archive_id,
        manifest.id,
        &dst_entry.archive_id,
    )?;

    let doc = load_sync_doc(store, manifest.id)?;
    let existing = doc.relations.iter().find(|r| {
        r.source_archive_id == src_entry.archive_id && r.target_archive_id == dst_entry.archive_id
    });
    let current_rev = existing.map(|r| r.revision).unwrap_or(0);
    let grade = probe_verified_target_continuation_grade_with(store, manifest, adapter, dst_slot);
    let clean_manual = clean_sorted_ids(manual_conversation_ids);
    let clean_auto = clean_sorted_ids(auto_conversation_ids);

    Ok(json!({
        "status": "ok",
        "effective": false,
        "grants_launch_permission": false,
        "agent_id": manifest.id,
        "source_slot": src_slot,
        "source_archive_id": src_entry.archive_id,
        "source_archive_revision": src_entry.revision,
        "source_data_domain": adapter.slot_data_domain(store, src_slot),
        "target_slot": dst_slot,
        "target_archive_id": dst_entry.archive_id,
        "target_archive_revision": dst_entry.revision,
        "target_data_domain": adapter.slot_data_domain(store, dst_slot),
        "expected_revision": current_rev,
        "next_revision": current_rev.saturating_add(1),
        "proposed": {
            "enabled": enabled,
            "allow_manual_sync": allow_manual_sync,
            "auto_sync_after_switch": auto_sync_after_switch,
            "manual_authorized_conversation_ids": clean_manual,
            "auto_authorized_conversation_ids": clean_auto,
        },
        "target_continuation_grade": grade.as_str(),
        "target_continuation_label": grade.label_zh(),
    }))
}

fn clean_sorted_ids(ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Saves directional 4-layer sync authorization with full `SyncIdentityExpectation` verification (R33).
/// While product-level `conversation_sync` policy is OFF, shrinking or disabling existing authorization
/// is permitted (R34), while creating or expanding active authorization is rejected.
#[allow(clippy::too_many_arguments)]
pub fn save_sync_authorization_with_identity(
    store: &StateStore,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    enabled: bool,
    allow_manual_sync: bool,
    auto_sync_after_switch: bool,
    manual_conversation_ids: &[String],
    auto_conversation_ids: &[String],
    expected_revision: u64,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    save_sync_authorization_in(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        source_slot,
        target_slot,
        enabled,
        allow_manual_sync,
        auto_sync_after_switch,
        manual_conversation_ids,
        auto_conversation_ids,
        expected_revision,
        identity_expectation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_sync_authorization_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    enabled: bool,
    allow_manual_sync: bool,
    auto_sync_after_switch: bool,
    manual_conversation_ids: &[String],
    auto_conversation_ids: &[String],
    expected_revision: u64,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let _auth_lock = store.lock(&sync_auth_lock_name(manifest.id), Some("conv_sync_save"))?;
    verify_account_transaction_clear(store, manifest.id)?;
    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()?;
    let policy_enabled = cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id);
    let policy_epoch = cfg.conversation_sync_policy_epoch(manifest.id);

    let src_slot = canonical_account_slot(source_slot)
        .ok_or_else(|| CoreError::new("invalid_account", "来源槽位标识无效"))?;
    let dst_slot = canonical_account_slot(target_slot)
        .ok_or_else(|| CoreError::new("invalid_account", "目标槽位标识无效"))?;
    let src_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        src_slot,
        "source_slot_not_archived",
        "来源槽位尚未保存归档账号",
    )?;
    let dst_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        dst_slot,
        "target_slot_not_archived",
        "目标槽位尚未保存归档账号",
    )?;
    ConversationSyncRelation::validate_pair(
        manifest.id,
        &src_entry.archive_id,
        manifest.id,
        &dst_entry.archive_id,
    )?;

    let clean_manual = clean_sorted_ids(manual_conversation_ids);
    let clean_auto = clean_sorted_ids(auto_conversation_ids);
    if clean_manual.len() > MAX_CONVERSATIONS_PER_BATCH
        || clean_auto.len() > MAX_CONVERSATIONS_PER_BATCH
    {
        return Err(CoreError::new(
            "conversation_batch_limit_exceeded",
            "授权对话列表超出单向安全上限",
        ));
    }

    let mut doc = load_sync_doc(store, manifest.id)?;
    let existing_idx = doc.relations.iter().position(|r| {
        r.source_archive_id == src_entry.archive_id && r.target_archive_id == dst_entry.archive_id
    });
    let current_rev = existing_idx.map(|i| doc.relations[i].revision).unwrap_or(0);
    let src_domain = adapter.slot_data_domain(store, src_slot);
    let dst_domain = adapter.slot_data_domain(store, dst_slot);

    let exp = require_identity(identity_expectation)?;
    if expected_revision != exp.expected_relation_revision {
        return Err(CoreError::new("sync_authorization_revision_conflict", "请求携带的关系修订不一致"));
    }
    verify_identity_expectation(exp, &src_entry, &dst_entry, &src_domain, &dst_domain, current_rev, policy_epoch)?;

    if let Some(i) = existing_idx {
        if doc.relations[i].frozen && enabled {
            return Err(CoreError::new(
                "sync_relation_frozen",
                "该同步关系涉及已解绑或身份变更归档，已处于冻结状态，禁止重新开启旧关系",
            ));
        }
    }

    // R34: When product-level `conversation_sync` policy is OFF, allow ONLY disabling or shrinking
    // an already-saved relation; reject creating or expanding active grants!
    if !policy_enabled {
        let is_pure_shrink_or_disable = match existing_idx.map(|i| &doc.relations[i]) {
            Some(old) => {
                let old_m = old.effective_manual_ids();
                let old_a = old.effective_auto_ids();
                let m_subset = clean_manual.iter().all(|c| old_m.contains(c));
                let a_subset = clean_auto.iter().all(|c| old_a.contains(c));
                let no_trigger_escalation = (!enabled || old.enabled)
                    && (!allow_manual_sync || old.allow_manual_sync)
                    && !auto_sync_after_switch;
                (!enabled) || (m_subset && a_subset && no_trigger_escalation)
            }
            None => false,
        };
        if !is_pure_shrink_or_disable {
            return Err(CoreError::new(
                "conversation_sync_disabled_by_policy",
                &format!(
                    "产品 {} 的“跨账号会话同步”功能权限处于关闭状态，仅允许撤销或缩小既有授权，不能新增或扩大授权",
                    manifest.display_name
                ),
            ));
        }
    }

    let next_rev = current_rev.saturating_add(1);
    let old_rel = existing_idx.map(|i| &doc.relations[i]);
    let prev_dir_epoch = old_rel.map(|r| r.direction_epoch).unwrap_or(0);
    let direction_wide_revoked_or_changed = match old_rel {
        Some(old) => {
            (!enabled && old.enabled)
                || (!allow_manual_sync && old.allow_manual_sync)
                || (old.auto_sync_after_switch && !(policy_enabled && auto_sync_after_switch))
                || old.source_archive_id != src_entry.archive_id
                || old.target_archive_id != dst_entry.archive_id
                || old.source_archive_revision != src_entry.revision
                || old.target_archive_revision != dst_entry.revision
                || !verify_data_domain_compatible(&old.source_data_domain, &src_domain)
                || !verify_data_domain_compatible(&old.target_data_domain, &dst_domain)
        }
        None => !enabled,
    };
    let next_dir_epoch = if direction_wide_revoked_or_changed {
        prev_dir_epoch.saturating_add(1)
    } else {
        prev_dir_epoch
    };

    let mut conv_revs = old_rel
        .map(|r| r.conversation_revisions.clone())
        .unwrap_or_default();
    let mut changed_convs = BTreeSet::new();
    if let Some(old) = old_rel {
        let old_m = old.effective_manual_ids();
        let new_m: BTreeSet<String> = clean_manual.iter().cloned().collect();
        for cid in old_m.symmetric_difference(&new_m) {
            changed_convs.insert(cid.clone());
        }
        let old_a = old.effective_auto_ids();
        let new_a: BTreeSet<String> = clean_auto.iter().cloned().collect();
        for cid in old_a.symmetric_difference(&new_a) {
            changed_convs.insert(cid.clone());
        }
    } else {
        changed_convs.extend(clean_manual.iter().cloned());
        changed_convs.extend(clean_auto.iter().cloned());
    }
    for cid in &changed_convs {
        let e = conv_revs.entry(cid.clone()).or_insert(0);
        *e = e.saturating_add(1);
    }

    let saved_rel = ConversationSyncRelation {
        agent_id: manifest.id.to_owned(),
        source_archive_id: src_entry.archive_id.clone(),
        target_archive_id: dst_entry.archive_id.clone(),
        source_archive_revision: src_entry.revision,
        target_archive_revision: dst_entry.revision,
        source_data_domain: src_domain,
        target_data_domain: dst_domain,
        allow_manual_sync,
        auto_sync_after_switch: policy_enabled && auto_sync_after_switch,
        manual_authorized_conversation_ids: clean_manual,
        auto_authorized_conversation_ids: clean_auto,
        authorized_conversation_ids: Vec::new(),
        scope_schema_version: 2,
        authorized_policy_epoch: Some(policy_epoch),
        auto_sync_paused_reconfirm_required: !policy_enabled,
        enabled,
        frozen: existing_idx.is_some_and(|i| doc.relations[i].frozen),
        revision: next_rev,
        direction_epoch: next_dir_epoch,
        conversation_revisions: conv_revs,
    };

    match existing_idx {
        Some(i) => doc.relations[i] = saved_rel.clone(),
        None => doc.relations.push(saved_rel.clone()),
    }
    // R87: Direction-wide disable/trigger-disable invalidates all grants for `A -> B`;
    // scope edits invalidate ONLY one-shot grants touching a conversation whose scope changed!
    for grant in doc.one_shot_grants.values_mut() {
        if grant.source_archive_id == src_entry.archive_id
            && grant.target_archive_id == dst_entry.archive_id
            && (direction_wide_revoked_or_changed
                || grant
                    .conversation_digests
                    .keys()
                    .any(|cid| changed_convs.contains(cid)))
        {
            grant.revoke();
        }
    }
    save_sync_doc(store, &doc)?;

    Ok(json!({
        "status": "ok",
        "agent_id": manifest.id,
        "source_slot": src_slot,
        "target_slot": dst_slot,
        "relation": saved_rel,
        "revision": next_rev,
        "executed_sync": false,
        "grants_launch_permission": false,
    }))
}

pub fn revoke_sync_authorization_with_identity(
    store: &StateStore,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    specific_conversation_ids: &[String],
    expected_revision: Option<u64>,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    revoke_sync_authorization_in(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        source_slot,
        target_slot,
        specific_conversation_ids,
        expected_revision,
        identity_expectation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn revoke_sync_authorization_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    specific_conversation_ids: &[String],
    expected_revision: Option<u64>,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let _auth_lock = store.lock(&sync_auth_lock_name(manifest.id), Some("conv_sync_revoke"))?;

    let src_slot = canonical_account_slot(source_slot)
        .ok_or_else(|| CoreError::new("invalid_account", "来源槽位标识无效"))?;
    let dst_slot = canonical_account_slot(target_slot)
        .ok_or_else(|| CoreError::new("invalid_account", "目标槽位标识无效"))?;
    let src_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        src_slot,
        "source_slot_not_archived",
        "来源槽位尚未保存归档账号",
    )?;
    let dst_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        dst_slot,
        "target_slot_not_archived",
        "目标槽位尚未保存归档账号",
    )?;
    let src_domain = adapter.slot_data_domain(store, src_slot);
    let dst_domain = adapter.slot_data_domain(store, dst_slot);

    let mut doc = load_sync_doc(store, manifest.id)?;
    let current_rev = doc
        .relations
        .iter()
        .find(|r| {
            r.source_archive_id == src_entry.archive_id
                && r.target_archive_id == dst_entry.archive_id
        })
        .map(|r| r.revision)
        .unwrap_or(0);

    {
            let exp = require_identity(identity_expectation)?;
        verify_identity_expectation(
            exp,
            &src_entry,
            &dst_entry,
            &src_domain,
            &dst_domain,
            current_rev,
            ConfigStore { storage: store.clone() }.load()?.conversation_sync_policy_epoch(manifest.id),
        )?;
    }

    // R78: On full-direction revoke (`specific_conversation_ids.is_empty()`), invalidate ALL
    // outstanding one-shot grants for `A -> B`. On partial scope revoke, invalidate ONLY one-shot
    // grants touching any revoked conversation ID so unrelated grants remain intact!
    let partial_drop_set: BTreeSet<&str> =
        specific_conversation_ids.iter().map(String::as_str).collect();
    let mut grant_revoked = false;
    for grant in doc.one_shot_grants.values_mut() {
        if grant.source_archive_id == src_entry.archive_id
            && grant.target_archive_id == dst_entry.archive_id
            && (partial_drop_set.is_empty()
                || grant
                    .conversation_digests
                    .keys()
                    .any(|cid| partial_drop_set.contains(cid.as_str())))
        {
            grant_revoked |= grant.revoke();
        }
    }

    let Some(rel) = doc.relations.iter_mut().find(|r| {
        r.source_archive_id == src_entry.archive_id && r.target_archive_id == dst_entry.archive_id
    }) else {
        if grant_revoked {
            save_sync_doc(store, &doc)?;
        }
        return Ok(json!({
            "status": "ok",
            "agent_id": manifest.id,
            "source_slot": src_slot,
            "target_slot": dst_slot,
            "revoked": grant_revoked,
            "revision": 0,
        }));
    };

    if let Some(exp_rev) = expected_revision {
        if rel.revision != exp_rev {
            return Err(CoreError::new(
                "sync_authorization_revision_conflict",
                &format!(
                    "同步授权修订已变更（预期 {}，当前 {}），请刷新后重试撤销",
                    exp_rev, rel.revision
                ),
            ));
        }
    }

    if specific_conversation_ids.is_empty() {
        rel.enabled = false;
        rel.allow_manual_sync = false;
        rel.auto_sync_after_switch = false;
        rel.auto_sync_paused_reconfirm_required = true;
        rel.manual_authorized_conversation_ids.clear();
        rel.auto_authorized_conversation_ids.clear();
        rel.authorized_conversation_ids.clear();
        rel.scope_schema_version = 2;
        rel.direction_epoch = rel.direction_epoch.saturating_add(1);
    } else {
        let drop_set: BTreeSet<&str> =
            specific_conversation_ids.iter().map(String::as_str).collect();
        if rel.scope_schema_version < 2
            && !rel.authorized_conversation_ids.is_empty()
            && rel.manual_authorized_conversation_ids.is_empty()
            && !rel.auto_sync_after_switch
        {
            rel.manual_authorized_conversation_ids = rel.authorized_conversation_ids.clone();
        }
        rel.authorized_conversation_ids.clear();
        rel.manual_authorized_conversation_ids
            .retain(|id| !drop_set.contains(id.as_str()));
        rel.auto_authorized_conversation_ids
            .retain(|id| !drop_set.contains(id.as_str()));
        for &cid in &drop_set {
            let entry = rel
                .conversation_revisions
                .entry(cid.to_owned())
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
    rel.revision = rel.revision.saturating_add(1);
    let updated_rel = rel.clone();
    save_sync_doc(store, &doc)?;

    Ok(json!({
        "status": "ok",
        "agent_id": manifest.id,
        "source_slot": src_slot,
        "target_slot": dst_slot,
        "revoked": true,
        "relation": updated_rel,
        "grants_launch_permission": false,
    }))
}

/// Read-only query of sync execution history (`conversation history`, §2.6).
pub fn query_sync_history(store: &StateStore, product: &str) -> Result<Value> {
    let manifest = CatalogRegistry::production().require_agent(Some(product))?;
    let doc = load_sync_doc(store, manifest.id)?;
    Ok(json!({
        "status": "ok",
        "agent_id": manifest.id,
        "history": doc.history,
        "grants_launch_permission": false,
    }))
}

/// Pure read-only listing of local conversations in `(product, slot)` (R33).
pub fn list_slot_conversations(store: &StateStore, product: &str, slot: &str) -> Result<Value> {
    list_slot_conversations_in(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        slot,
    )
}

pub fn list_slot_conversations_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    slot: &str,
) -> Result<Value> {
    let manifest = catalog.require_agent(Some(product))?;
    if !manifest.supports_accounts() {
        return Err(CoreError::new(
            "conversation_sync_not_applicable",
            &format!("产品 {} 无多账号归档系统，不适用会话同步", manifest.id),
        ));
    }
    let adapter = adapters.require_for(manifest)?;
    let norm_slot = canonical_account_slot(slot).ok_or_else(|| {
        CoreError::new("invalid_account", "请选择合法的来源槽位字母（A、B、C…）")
    })?;
    let entry =
        UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(store, catalog, manifest.id, norm_slot)?;
    let archive_id = entry.as_ref().map(|e| e.archive_id.clone());
    let account_uid = entry.as_ref().and_then(|e| e.account_uid.clone());
    let (records, unverified_shared) = adapter.read_slot_conversations(
        store,
        norm_slot,
        archive_id.as_deref(),
        account_uid.as_deref(),
    )?;
    let to_summary = |r: PortableConversationRecord| -> ConversationSummaryItem {
        let snippet = r
            .messages
            .last()
            .map(|m| m.content_text.chars().take(96).collect::<String>())
            .unwrap_or_default();
        ConversationSummaryItem {
            conversation_id: r.source_conversation_id,
            title: r.title,
            message_count: r.messages.len(),
            updated_at_ms: r.updated_at_ms,
            preview_snippet: snippet,
            record_digest: r.record_digest,
        }
    };
    let summaries: Vec<ConversationSummaryItem> = records.into_iter().map(to_summary).collect();
    let unverified_summaries: Vec<ConversationSummaryItem> =
        unverified_shared.into_iter().map(to_summary).collect();
    let grade = probe_verified_target_continuation_grade_with(store, manifest, adapter, norm_slot);
    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()?;
    Ok(json!({
        "status": "ok",
        "agent_id": manifest.id,
        "slot": norm_slot,
        "archive_id": archive_id,
        "archive_revision": entry.as_ref().map(|e| e.revision).unwrap_or(0),
        "data_domain": adapter.slot_data_domain(store, norm_slot),
        "conversation_sync_policy_enabled": cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id),
        "conversation_sync_policy_epoch": cfg.conversation_sync_policy_epoch(manifest.id),
        "target_continuation_grade": grade.as_str(),
        "target_continuation_label": grade.label_zh(),
        "conversations": summaries,
        "unverified_shared_conversations": unverified_summaries,
        "grants_launch_permission": false,
    }))
}

fn probe_initial_target_workspace_for_new_record(
    store: &StateStore,
    adapter: &dyn AgentConversationAdapter,
    dst_slot: &str,
    dst_arc: &str,
    rec: &PortableConversationRecord,
) -> Result<TargetConversationWorkspaceState> {
    let preview_create = agent_watch_core::conversation_sync::plan_idempotent_conversation_sync(
        rec, dst_arc, None,
    );
    let candidate_local_id = match &preview_create {
        PlannedConversationSyncStep::CreateNewInTarget {
            target_local_conversation_id,
            ..
        } => target_local_conversation_id.as_str(),
        _ => "sync-probe",
    };
    match adapter.inspect_target_workspace(store, dst_slot, dst_arc, candidate_local_id)? {
        TargetWorkspaceProbe::Missing {
            effective_data_domain,
            active_mounted_for_target,
            active_identity_verified,
            supports_safe_append,
        } => {
            if active_mounted_for_target && !active_identity_verified {
                return Err(CoreError::new(
                    "target_workspace_occupied_or_diverged",
                    "目标账号当前挂载的活动工作区登录身份未通过核验或被外部账号占用，已拒绝写入与预览",
                ));
            }
            Ok(TargetConversationWorkspaceState {
                effective_data_domain,
                archive_digest: None,
                active_workspace_mounted_for_target: active_mounted_for_target,
                active_identity_verified_for_target: active_identity_verified,
                active_digest: None,
                supports_safe_append,
                occupancy_conflict: false,
            })
        }
        TargetWorkspaceProbe::Present(ws) => {
            if ws.occupancy_conflict || ws.archive_digest.is_some() || ws.active_digest.is_some() {
                return Err(CoreError::new(
                    "target_workspace_occupied_or_diverged",
                    "目标工作区已存在未建立映射的同名会话副本或活动身份冲突，已暂停同步核验以防覆盖",
                ));
            }
            Ok(ws)
        }
    }
}

fn plan_steps_for_records(
    store: &StateStore,
    adapter: &dyn AgentConversationAdapter,
    dst_slot: &str,
    src_arc: &str,
    dst_arc: &str,
    records: &[PortableConversationRecord],
    mappings: &BTreeMap<String, ConversationSyncMappingEntry>,
) -> Result<Vec<PlannedConversationSyncStep>> {
    let mut steps = Vec::with_capacity(records.len());
    for rec in records {
        let k = mapping_lookup_key(src_arc, &rec.source_conversation_id, dst_arc);
        let existing = mappings.get(&k);
        let ws = match existing {
            Some(m) => match adapter.inspect_target_workspace(
                store,
                dst_slot,
                dst_arc,
                &m.target_local_conversation_id,
            )? {
                TargetWorkspaceProbe::Present(ws_state) => {
                    if ws_state.occupancy_conflict {
                        return Err(CoreError::new(
                            "target_workspace_occupied_or_diverged",
                            "目标账号活动工作区与归档工作区存在未确认归属差异或占用冲突，已暂停同步核验",
                        ));
                    }
                    ws_state
                }
                TargetWorkspaceProbe::Missing { .. } => {
                    return Err(CoreError::new(
                        "target_conversation_verification_paused",
                        &format!(
                            "已映射的目标对话文件 '{}' 丢失，已暂停写入核验以防重复或错误覆盖",
                            m.target_local_conversation_id
                        ),
                    ));
                }
            },
            None => probe_initial_target_workspace_for_new_record(
                store, adapter, dst_slot, dst_arc, rec,
            )?,
        };
        steps.push(plan_idempotent_conversation_sync_with_workspace(
            rec, dst_arc, existing, &ws,
        ));
    }
    Ok(steps)
}

/// Pure read-only preview of a same-product directional sync `source_slot -> target_slot` (§2.6, §9.1, R33, R46).
pub fn preview_cross_account_sync(
    store: &StateStore,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
) -> Result<Value> {
    let catalog = CatalogRegistry::production();
    let adapters = ConversationAdapterRegistry::production();
    let (manifest, adapter, src_slot, dst_slot, src_entry, dst_entry, selected_records, grade, epoch) =
        prepare_and_validate_sync_pair(
            store,
            catalog,
            &adapters,
            product,
            source_slot,
            target_slot,
            selected_conversation_ids,
            allow_degraded_mode,
            None,
        )?;

    let doc = load_sync_doc(store, manifest.id)?;
    let rel = doc.relations.iter().find(|r| {
        r.source_archive_id == src_entry.archive_id && r.target_archive_id == dst_entry.archive_id
    });
    let steps = plan_steps_for_records(
        store,
        adapter,
        dst_slot,
        &src_entry.archive_id,
        &dst_entry.archive_id,
        &selected_records,
        &doc.mappings,
    )?;

    Ok(json!({
        "status": "ok",
        "effective": false,
        "grants_launch_permission": false,
        "agent_id": manifest.id,
        "source_slot": src_slot,
        "source_archive_id": src_entry.archive_id,
        "source_archive_revision": src_entry.revision,
        "target_slot": dst_slot,
        "target_archive_id": dst_entry.archive_id,
        "target_archive_revision": dst_entry.revision,
        "authorized": rel.is_some_and(|r| {
            relation_matches_binding(r, &src_entry, &dst_entry, &adapter.slot_data_domain(store, src_slot), &adapter.slot_data_domain(store, dst_slot), epoch)
                && selected_records.iter().all(|record| r.authorizes_manual_conversation(&record.source_conversation_id))
        }),
        "auth_revision": rel.map(|r| r.revision).unwrap_or(0),
        "continuation_grade": grade.as_str(),
        "continuation_label": grade.label_zh(),
        "planned_steps": steps,
    }))
}

/// Mints a previewed, single-use `OneShotSyncGrant` through the unified 4-layer permission adjudicator (R32).
/// Rejects if product policy is OFF, if an existing `A -> B` relation is revoked/disabled/frozen,
/// or if `A -> B` explicitly disabled manual sync (`allow_manual_sync == false`).
/// Unconfigured directions (`existing_rel.is_none()`) are permitted for a previewed one-shot grant
/// and will NOT create any persistent relation upon execution!
#[allow(clippy::too_many_arguments)]
pub fn preview_one_shot_sync_grant(
    store: &StateStore,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    let op_id = operation_id.trim();
    if op_id.is_empty() || op_id.len() > 128 {
        return Err(CoreError::new(
            "invalid_operation_id",
            "一次性同步预览必须绑定有效 operation_id",
        ));
    }
    let catalog = CatalogRegistry::production();
    let adapters = ConversationAdapterRegistry::production();
    let (
        manifest,
        adapter,
        src_slot,
        dst_slot,
        src_entry,
        dst_entry,
        selected_records,
        grade,
        policy_epoch,
    ) = prepare_and_validate_sync_pair(
        store,
        catalog,
        &adapters,
        product,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        None,
    )?;

    let bundle = PortableConversationBundleV1 {
        schema: 1,
        format: CONVERSATION_BUNDLE_FORMAT_V1.into(),
        agent_id: manifest.id.to_owned(),
        exported_at_ms: now_ms(),
        redacted_source_archive_hint: Some(redact_archive_hint(&src_entry.archive_id)),
        conversations: selected_records.clone(),
    };
    validate_portable_bundle(&bundle)?;

    let _auth_lock = store.lock(
        &sync_auth_lock_name(manifest.id),
        Some("conv_sync_oneshot_preview"),
    )?;
    verify_account_transaction_clear(store, manifest.id)?;
    let fresh = ConfigStore { storage: store.clone() }.load()?;
    if !fresh.conversation_sync_enabled_for_agent_in(catalog, manifest.id)
        || fresh.conversation_sync_policy_epoch(manifest.id) != policy_epoch
    {
        return Err(CoreError::new("sync_policy_epoch_changed", "会话同步权限在预览期间变更"));
    }
    verify_sync_pair_still_current(store, catalog, manifest.id, &src_entry, &dst_entry)?;
    let mut doc = load_sync_doc(store, manifest.id)?;
    let src_domain = adapter.slot_data_domain(store, src_slot);
    let dst_domain = adapter.slot_data_domain(store, dst_slot);

    let existing_rel = doc.relations.iter().find(|r| {
        r.source_archive_id == src_entry.archive_id && r.target_archive_id == dst_entry.archive_id
    });
    let current_rel_rev = existing_rel.map(|r| r.revision).unwrap_or(0);

    {
            let exp = require_identity(identity_expectation)?;
        verify_identity_expectation(
            exp,
            &src_entry,
            &dst_entry,
            &src_domain,
            &dst_domain,
            current_rel_rev,
            policy_epoch,
        )?;
    }

    // R32 unified adjudication: one-shot NEVER bypasses frozen, revoked/disabled, or manual-disabled relations!
    if let Some(rel) = existing_rel {
        if rel.frozen {
            return Err(CoreError::new(
                "sync_relation_frozen",
                "该方向同步关系涉及解绑或身份变更，处于冻结状态，一次性同步不能绕过",
            ));
        }
        if !rel.enabled {
            return Err(CoreError::new(
                "sync_direction_revoked_or_disabled",
                "该方向同步关系已被撤销或明确禁用，需先明确重新保存授权，一次性入口不能绕过",
            ));
        }
        if !rel.allow_manual_sync {
            return Err(CoreError::new(
                "sync_trigger_not_authorized",
                "该方向已明确关闭手动同步许可，一次性入口不能绕过",
            ));
        }
        if rel.has_legacy_mixed_scope_ambiguity()
            || !relation_matches_binding(rel, &src_entry, &dst_entry, &src_domain, &dst_domain, policy_epoch)
        {
            return Err(CoreError::new("sync_authorization_stale", "同步授权需要按当前归档、资料域与权限代次重新确认"));
        }
    }

    let steps = plan_steps_for_records(
        store,
        adapter,
        dst_slot,
        &src_entry.archive_id,
        &dst_entry.archive_id,
        &selected_records,
        &doc.mappings,
    )?;

    let issued = now_ms();
    let grant_id = format!("osg-{}", uuid::Uuid::new_v4().simple());
    let mut conv_digests = BTreeMap::new();
    let mut conv_revs = BTreeMap::new();
    for rec in &selected_records {
        conv_digests.insert(rec.source_conversation_id.clone(), rec.record_digest.clone());
        let crev = existing_rel
            .map(|r| r.conversation_revision(&rec.source_conversation_id))
            .unwrap_or(0);
        conv_revs.insert(rec.source_conversation_id.clone(), crev);
    }
    let current_dir_epoch = existing_rel.map(|r| r.direction_epoch).unwrap_or(0);
    let grant = OneShotSyncGrant {
        grant_id: grant_id.clone(),
        operation_id: op_id.to_owned(),
        agent_id: manifest.id.to_owned(),
        source_slot: src_slot.to_owned(),
        source_archive_id: src_entry.archive_id.clone(),
        source_archive_revision: src_entry.revision,
        source_data_domain: src_domain,
        target_slot: dst_slot.to_owned(),
        target_archive_id: dst_entry.archive_id.clone(),
        target_archive_revision: dst_entry.revision,
        target_data_domain: dst_domain,
        conversation_digests: conv_digests,
        policy_epoch,
        relation_revision: current_rel_rev,
        direction_epoch: current_dir_epoch,
        conversation_revisions: conv_revs,
        trigger_mode: "one_shot_manual".into(),
        allow_degraded: allow_degraded_mode,
        issued_at_ms: issued,
        expires_at_ms: issued.saturating_add(ONE_SHOT_GRANT_TTL_MS),
        state: OneShotGrantState::Ready,
        legacy_consumed: false,
    };
    // Evict expired/consumed grants when map grows beyond 64 entries
    if doc.one_shot_grants.len() >= 64 {
        doc.one_shot_grants
            .retain(|_, g| (g.is_ready() || g.state == OneShotGrantState::Claimed) && g.expires_at_ms >= issued);
        if doc.one_shot_grants.len() >= 64 {
            return Err(CoreError::new("one_shot_grant_limit", "有效的一次性会话确认数量已达上限"));
        }
    }
    doc.one_shot_grants.insert(grant_id.clone(), grant.clone());
    save_sync_doc(store, &doc)?;

    Ok(json!({
        "status": "ok",
        "effective": false,
        "grants_launch_permission": false,
        "one_shot_grant_id": grant_id,
        "one_shot_grant": grant,
        "continuation_grade": grade.as_str(),
        "continuation_label": grade.label_zh(),
        "planned_steps": steps,
    }))
}

/// Executes a single-use previewed `OneShotSyncGrant` (R32).
/// Validates every bound identity, revision, digest, policy epoch, and TTL field; consumes the grant
/// atomically; and leaves persistent `doc.relations` 100% untouched!
#[allow(clippy::too_many_arguments)]
pub fn execute_one_shot_sync_with_grant(
    store: &StateStore,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    one_shot_grant_id: &str,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    if one_shot_grant_id.trim().is_empty() {
        return Err(CoreError::new(
            "missing_one_shot_grant",
            "一次性会话同步必须先生成授权预览并携带有效的 one_shot_grant_id",
        ));
    }
    execute_authorized_sync_internal(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        operation_id,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        false,
        Some(one_shot_grant_id.trim()),
        identity_expectation,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_cross_account_sync_with_identity(
    store: &StateStore,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    execute_authorized_sync_internal(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        operation_id,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        false,
        None,
        identity_expectation,
        None,
        None,
    )
}

/// Executes batch sync with an observer callback invoked BEFORE each conversation `idx` acquires its
/// per-item target + auth locks (with ZERO locks held!), enabling multi-thread concurrency barriers
/// against real `revoke_sync_authorization` calls (R35).
#[allow(clippy::too_many_arguments)]
pub fn execute_cross_account_sync_with_item_observer<'a>(
    store: &StateStore,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    grant: Option<&str>,
    identity_expectation: &SyncIdentityExpectation,
    before_item_unlocked: impl FnMut(usize, &StateStore) -> Result<()> + 'a,
) -> Result<Value> {
    execute_authorized_sync_internal(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        operation_id,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        false,
        grant,
        Some(identity_expectation),
        None,
        Some(Box::new(before_item_unlocked)),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_cross_account_sync_in_with_observer<'a>(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    grant: Option<&str>,
    identity_expectation: &SyncIdentityExpectation,
    before_item_unlocked: impl FnMut(usize, &StateStore) -> Result<()> + 'a,
) -> Result<Value> {
    execute_authorized_sync_internal(
        store,
        catalog,
        adapters,
        product,
        operation_id,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        false,
        grant,
        Some(identity_expectation),
        None,
        Some(Box::new(before_item_unlocked)),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_authorized_sync_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    identity_expectation: Option<&SyncIdentityExpectation>,
) -> Result<Value> {
    execute_authorized_sync_internal(
        store,
        catalog,
        adapters,
        product,
        operation_id,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        false,
        None,
        identity_expectation,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_authorized_sync_internal<'a>(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    operation_id: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    is_post_switch_auto_trigger: bool,
    one_shot_grant_id: Option<&str>,
    identity_expectation: Option<&SyncIdentityExpectation>,
    pre_switch_snapshot: Option<&PreSwitchSyncSnapshot>,
    mut before_item_unlocked: Option<Box<dyn FnMut(usize, &StateStore) -> Result<()> + 'a>>,
) -> Result<Value> {
    let op_id = operation_id.trim();
    if op_id.is_empty() || op_id.len() > 128 {
        return Err(CoreError::new(
            "invalid_operation_id",
            "同步操作缺少有效 operation_id",
        ));
    }

    // Phase 1: Prepare & validate source records + pure bundle check WITHOUT holding global `"operation"` lock!
    let (
        manifest,
        adapter,
        src_slot,
        dst_slot,
        src_entry,
        dst_entry,
        selected_records,
        grade,
        initial_policy_epoch,
    ) = prepare_and_validate_sync_pair(
        store,
        catalog,
        adapters,
        product,
        source_slot,
        target_slot,
        selected_conversation_ids,
        allow_degraded_mode,
        pre_switch_snapshot.map(|snapshot| snapshot.records.as_slice()),
    )?;

    let bundle = PortableConversationBundleV1 {
        schema: 1,
        format: CONVERSATION_BUNDLE_FORMAT_V1.into(),
        agent_id: manifest.id.to_owned(),
        exported_at_ms: now_ms(),
        redacted_source_archive_hint: Some(redact_archive_hint(&src_entry.archive_id)),
        conversations: selected_records.clone(),
    };
    validate_portable_bundle(&bundle)?;

    let fingerprint = format!(
        "{}:{}->{}:auto={is_post_switch_auto_trigger}:grant={}:{}",
        manifest.id,
        src_entry.archive_id,
        dst_entry.archive_id,
        one_shot_grant_id.unwrap_or("-"),
        selected_records
            .iter()
            .map(|r| format!("{}:{}", r.source_conversation_id, r.record_digest))
            .collect::<Vec<_>>()
            .join(",")
    );

    let expected_src_domain = adapter.slot_data_domain(store, src_slot);
    let expected_dst_domain = adapter.slot_data_domain(store, dst_slot);

    // Phase 2: Short `"cs-auth-<sha256>"` lock to check idempotency/in-flight ledger and verify initial 4-layer permission / one-shot grant!
    let mut prior_ledger_entry: Option<SyncOperationLedgerEntry> = None;
    let mut resuming_crashed_one_shot = false;
    let (initial_dir_epoch, initial_conv_revs): (Option<u64>, BTreeMap<String, u64>) = {
        let _auth_lock = store.lock(
            &sync_auth_lock_name(manifest.id),
            Some("conv_sync_init_check"),
        )?;
        verify_account_transaction_clear(store, manifest.id)?;
        verify_sync_pair_still_current(store, catalog, manifest.id, &src_entry, &dst_entry)?;
        if let Some(snapshot) = pre_switch_snapshot {
            verify_post_switch_selection(store, catalog, snapshot)?;
        }
        let fresh_config = ConfigStore { storage: store.clone() }.load()?;
        if !fresh_config.conversation_sync_enabled_for_agent_in(catalog, manifest.id)
            || fresh_config.conversation_sync_policy_epoch(manifest.id) != initial_policy_epoch
        {
            return Err(CoreError::new("sync_policy_epoch_changed", "会话同步权限在提交前已变更"));
        }
        let mut doc = load_sync_doc(store, manifest.id)?;

        // R79 / R91: Check `operations_ledger` BEFORE relational checks for parameter-conflict detection,
        // live-owner in-progress status, dead-owner crash takeover, and completed idempotent replay!
        if let Some(ledger) = doc.operations_ledger.get(op_id).cloned() {
            if ledger.fingerprint != fingerprint {
                return Err(CoreError::new(
                    "operation_id_conflict",
                    "相同的对话同步 operation_id 不能换用不同账号、触发参数或对话集合重放",
                ));
            }
            match ledger.status {
                SyncOperationLedgerStatus::InProgress => {
                    if ledger_owner_process_is_alive(&ledger) {
                        return Ok(json!({
                            "status": "in_progress",
                            "idempotent_replay": true,
                            "operation_id": op_id,
                            "agent_id": manifest.id,
                            "source_slot": src_slot,
                            "target_slot": dst_slot,
                            "completed_count": ledger.completed_conversation_ids.len(),
                            "total_count": selected_records.len(),
                            "created_count": ledger.created_count,
                            "appended_count": ledger.appended_count,
                            "forked_count": ledger.forked_count,
                            "unchanged_count": ledger.unchanged_count,
                            "continuation_grade": grade.as_str(),
                            "grants_launch_permission": false,
                        }));
                    }
                    // Previous worker process crashed or exited mid-batch! Take over remaining items (R91).
                    prior_ledger_entry = Some(ledger);
                    resuming_crashed_one_shot = one_shot_grant_id.is_some();
                }
                SyncOperationLedgerStatus::Completed => {
                    return Ok(json!({
                        "status": "ok",
                        "idempotent_replay": true,
                        "operation_id": op_id,
                        "agent_id": manifest.id,
                        "source_slot": src_slot,
                        "target_slot": dst_slot,
                        "completed_count": ledger.completed_conversation_ids.len(),
                        "created_count": ledger.created_count,
                        "appended_count": ledger.appended_count,
                        "forked_count": ledger.forked_count,
                        "unchanged_count": ledger.unchanged_count,
                        "continuation_grade": grade.as_str(),
                        "grants_launch_permission": false,
                    }));
                }
                SyncOperationLedgerStatus::PartiallyCompleted
                | SyncOperationLedgerStatus::PendingVerification => {
                    prior_ledger_entry = Some(ledger);
                    resuming_crashed_one_shot = one_shot_grant_id.is_some();
                }
            }
        }

        let existing_rel = doc.relations.iter().find(|r| {
            r.source_archive_id == src_entry.archive_id
                && r.target_archive_id == dst_entry.archive_id
        });
        let cur_rel_rev = existing_rel.map(|r| r.revision).unwrap_or(0);
        let cur_dir_epoch = existing_rel.map(|r| r.direction_epoch).unwrap_or(0);

        {
            let exp = require_identity(identity_expectation)?;
            let effective_expected_rev = if one_shot_grant_id.is_some() {
                // R87: For a previewed OneShotSyncGrant, partial revocation of unrelated conversations
                // bumps `cur_rel_rev` while keeping `direction_epoch` and this grant's `conversation_revisions`
                // intact; validate against `cur_rel_rev` so granular grant checks decide per-conversation validity!
                cur_rel_rev
            } else {
                exp.expected_relation_revision
            };
            let adjusted_exp = SyncIdentityExpectation {
                expected_relation_revision: effective_expected_rev,
                ..exp.clone()
            };
            verify_identity_expectation(
                &adjusted_exp,
                &src_entry,
                &dst_entry,
                &expected_src_domain,
                &expected_dst_domain,
                cur_rel_rev,
                initial_policy_epoch,
            )?;
        }

        if let Some(prev_fp) = doc.completed_operations.get(op_id) {
            if prev_fp != &fingerprint {
                return Err(CoreError::new(
                    "operation_id_conflict",
                    "相同的对话同步 operation_id 不能换用不同账号或对话集合重放",
                ));
            }
            return Ok(json!({
                "status": "ok",
                "idempotent_replay": true,
                "operation_id": op_id,
                "agent_id": manifest.id,
                "source_slot": src_slot,
                "target_slot": dst_slot,
                "continuation_grade": grade.as_str(),
                "grants_launch_permission": false,
            }));
        }

        if let Some(rel) = existing_rel {
            if rel.frozen {
                return Err(CoreError::new(
                    "sync_relation_frozen",
                    "该方向同步关系涉及已解绑或身份变更归档，当前处于冻结状态",
                ));
            }
            let src_dom_ok = rel.source_data_domain.is_empty()
                || verify_data_domain_compatible(&rel.source_data_domain, &expected_src_domain)
                || (!rel.source_data_domain.contains('/')
                    && rel
                        .source_data_domain
                        .rsplit_once(':')
                        .is_some_and(|(_, s)| s.eq_ignore_ascii_case(src_slot)));
            let dst_dom_ok = rel.target_data_domain.is_empty()
                || verify_data_domain_compatible(&rel.target_data_domain, &expected_dst_domain)
                || (!rel.target_data_domain.contains('/')
                    && rel
                        .target_data_domain
                        .rsplit_once(':')
                        .is_some_and(|(_, s)| s.eq_ignore_ascii_case(dst_slot)));
            if !src_dom_ok || !dst_dom_ok {
                return Err(CoreError::new(
                    "sync_data_domain_changed",
                    "来源或目标账号的资料域已发生变化，同步已停止核验",
                ));
            }
        }

        let (owner_pid, owner_start_seconds, owner_start_microseconds) =
            current_process_owner_stamp();

        if let Some(gid) = one_shot_grant_id {
            if is_post_switch_auto_trigger {
                return Err(CoreError::new(
                    "invalid_one_shot_trigger",
                    "一次性授权不能用于切号后自动同步触发",
                ));
            }
            let Some(grant) = doc.one_shot_grants.get(gid).cloned() else {
                return Err(CoreError::new(
                    "invalid_one_shot_grant",
                    "一次性同步确认令牌不存在或已失效",
                ));
            };
            let claimable_after_crash =
                resuming_crashed_one_shot && grant.state == OneShotGrantState::Claimed;
            if !grant.is_ready() && !claimable_after_crash {
                return Err(CoreError::new(
                    "one_shot_grant_already_consumed",
                    "该一次性同步确认已被消费或因权限变更失效，请重新预览确认",
                ));
            }
            if now_ms() > grant.expires_at_ms {
                return Err(CoreError::new(
                    "one_shot_grant_expired",
                    "一次性同步确认已过期，请重新预览并确认",
                ));
            }
            let conv_revs_unchanged = grant.conversation_digests.keys().all(|cid| {
                let current_conv_rev = existing_rel
                    .map(|r| r.conversation_revision(cid))
                    .unwrap_or(0);
                let expected_conv_rev = grant.conversation_revisions.get(cid).copied().unwrap_or(0);
                current_conv_rev == expected_conv_rev
            });
            if grant.operation_id != op_id
                || grant.agent_id != manifest.id
                || grant.source_archive_id != src_entry.archive_id
                || grant.source_archive_revision != src_entry.revision
                || grant.target_archive_id != dst_entry.archive_id
                || grant.target_archive_revision != dst_entry.revision
                || !verify_data_domain_compatible(&grant.source_data_domain, &expected_src_domain)
                || !verify_data_domain_compatible(&grant.target_data_domain, &expected_dst_domain)
                || grant.policy_epoch != initial_policy_epoch
                || grant.allow_degraded != allow_degraded_mode
                || grant.direction_epoch != cur_dir_epoch
                || !conv_revs_unchanged
            {
                return Err(CoreError::new(
                    "one_shot_grant_target_mismatch",
                    "一次性同步确认关联的目标账号、归档修订、方向纪元或会话授权已发生变化，请求已被拒绝",
                ));
            }
            if grant.conversation_digests.len() != selected_records.len()
                || selected_records.iter().any(|r| {
                    grant.conversation_digests.get(&r.source_conversation_id)
                        != Some(&r.record_digest)
                })
            {
                return Err(CoreError::new(
                    "one_shot_grant_scope_mismatch",
                    "一次性同步提交的对话范围或内容与确认预览不一致，请求已被拒绝",
                ));
            }
            // Also re-check relation rules (cannot bypass revoked/disabled/manual-disabled relations!)
            if let Some(rel) = existing_rel {
                if !rel.enabled {
                    return Err(CoreError::new(
                        "sync_direction_revoked_or_disabled",
                        "该方向同步关系已撤销或禁用，一次性同步确认已失效",
                    ));
                }
                if !rel.allow_manual_sync {
                    return Err(CoreError::new(
                        "sync_trigger_not_authorized",
                        "该方向禁止手动同步，一次性同步确认不能绕过",
                    ));
                }
            }
            // Atomically reserve/consume the single-use grant and persist `InProgress` ledger before dropping `_auth_lock`!
            if let Some(g_mut) = doc.one_shot_grants.get_mut(gid) {
                g_mut.state = OneShotGrantState::Claimed;
            }
            let base = prior_ledger_entry.clone();
            doc.operations_ledger.insert(
                op_id.to_owned(),
                SyncOperationLedgerEntry {
                    fingerprint: fingerprint.clone(),
                    status: SyncOperationLedgerStatus::InProgress,
                    completed_conversation_ids: base
                        .as_ref()
                        .map(|b| b.completed_conversation_ids.clone())
                        .unwrap_or_default(),
                    created_count: base.as_ref().map_or(0, |b| b.created_count),
                    appended_count: base.as_ref().map_or(0, |b| b.appended_count),
                    forked_count: base.as_ref().map_or(0, |b| b.forked_count),
                    unchanged_count: base.as_ref().map_or(0, |b| b.unchanged_count),
                    cancelled_count: 0,
                    failed_count: 0,
                    pending_verification_count: 0,
                    cancellation_code: None,
                    owner_pid,
                    owner_start_seconds,
                    owner_start_microseconds,
                    updated_at_ms: now_ms(),
                },
            );
            save_sync_doc(store, &doc)?;
            (Some(cur_dir_epoch), grant.conversation_revisions.clone())
        } else {
            let Some(rel) = existing_rel.filter(|r| r.enabled) else {
                return Err(CoreError::new(
                    "sync_direction_not_authorized",
                    &format!(
                        "尚未授权从槽位 {src_slot} 向槽位 {dst_slot} 的单向会话同步关系，请先保存授权"
                    ),
                ));
            };
            if rel.has_legacy_mixed_scope_ambiguity() {
                return Err(CoreError::new(
                    "legacy_mixed_authorization_reconfirm_required",
                    "检测到旧版本混合会话授权记录，已暂停同步执行，请先在会话同步页面分别确认手动与自动范围",
                ));
            }
            if !relation_matches_binding(rel, &src_entry, &dst_entry, &expected_src_domain, &expected_dst_domain, initial_policy_epoch)
            {
                return Err(CoreError::new("sync_authorization_stale", "同步授权需要按当前归档、资料域与权限代次重新确认"));
            }
            if is_post_switch_auto_trigger {
                if !rel.auto_sync_after_switch
                    || rel.is_auto_sync_paused_for_epoch(initial_policy_epoch)
                {
                    return Err(CoreError::new(
                        "sync_trigger_not_authorized",
                        "该同步关系未授权“切换账号后自动同步”或已在总权限关闭后暂停待重确认",
                    ));
                }
                for rec in &selected_records {
                    if !rel.authorizes_auto_conversation_at_epoch(
                        &rec.source_conversation_id,
                        initial_policy_epoch,
                    ) {
                        return Err(CoreError::new(
                            "conversation_not_in_authorized_scope",
                            &format!(
                                "对话 '{}' 不在已保存的自动同步授权范围内",
                                rec.source_conversation_id
                            ),
                        ));
                    }
                }
            } else {
                if !rel.allow_manual_sync {
                    return Err(CoreError::new(
                        "sync_trigger_not_authorized",
                        "该同步关系未开启手动同步触发许可",
                    ));
                }
                for rec in &selected_records {
                    if !rel.authorizes_manual_conversation(&rec.source_conversation_id) {
                        return Err(CoreError::new(
                            "conversation_not_in_authorized_scope",
                            &format!(
                                "对话 '{}' 未在当前方向的手动同步内容中获得授权",
                                rec.source_conversation_id
                            ),
                        ));
                    }
                }
            }
            let dir_epoch = rel.direction_epoch;
            let mut conv_revs = BTreeMap::new();
            for rec in &selected_records {
                conv_revs.insert(
                    rec.source_conversation_id.clone(),
                    rel.conversation_revision(&rec.source_conversation_id),
                );
            }
            let base = prior_ledger_entry.clone();
            doc.operations_ledger.insert(
                op_id.to_owned(),
                SyncOperationLedgerEntry {
                    fingerprint: fingerprint.clone(),
                    status: SyncOperationLedgerStatus::InProgress,
                    completed_conversation_ids: base
                        .as_ref()
                        .map(|b| b.completed_conversation_ids.clone())
                        .unwrap_or_default(),
                    created_count: base.as_ref().map_or(0, |b| b.created_count),
                    appended_count: base.as_ref().map_or(0, |b| b.appended_count),
                    forked_count: base.as_ref().map_or(0, |b| b.forked_count),
                    unchanged_count: base.as_ref().map_or(0, |b| b.unchanged_count),
                    cancelled_count: 0,
                    failed_count: 0,
                    pending_verification_count: 0,
                    cancellation_code: None,
                    owner_pid,
                    owner_start_seconds,
                    owner_start_microseconds,
                    updated_at_ms: now_ms(),
                },
            );
            save_sync_doc(store, &doc)?;
            (Some(dir_epoch), conv_revs)
        }
    };
    // `_auth_lock` is now DROPPED! Concurrent `revoke_sync_authorization` can execute immediately!

    // Phase 3: Per-conversation execution & commit loop (R35, R46, R79)
    let total_items = selected_records.len();
    let mut already_done_ids: BTreeSet<String> = prior_ledger_entry
        .as_ref()
        .map(|b| b.completed_conversation_ids.clone())
        .unwrap_or_default();
    let mut created_count = prior_ledger_entry.as_ref().map_or(0, |b| b.created_count);
    let mut appended_count = prior_ledger_entry.as_ref().map_or(0, |b| b.appended_count);
    let mut forked_count = prior_ledger_entry.as_ref().map_or(0, |b| b.forked_count);
    let mut skipped_unchanged = prior_ledger_entry.as_ref().map_or(0, |b| b.unchanged_count);
    let mut completed_count = already_done_ids.len();
    let mut cancelled_count = 0usize;
    let mut failed_count = 0usize;
    let mut pending_verification_count = 0usize;
    let mut cancellation_code: Option<&'static str> = None;
    let mut cancellation_msg: Option<String> = None;
    let mut applied_steps = Vec::new();

    for (idx, rec) in selected_records.iter().enumerate() {
        if already_done_ids.contains(&rec.source_conversation_id) {
            continue;
        }
        if let Some(ref mut cb) = before_item_unlocked {
            cb(idx, store)?;
        }

        // Fixed lock order: `conv-sync-target-<agent>-<domain_sha256>` -> `conv-sync-auth-<agent>`!
        let dst_domain_for_lock = adapter.slot_data_domain(store, dst_slot);
        let _target_lock = store.lock(
            &sync_target_domain_lock_name(manifest.id, &dst_domain_for_lock),
            Some("conv_sync_item_target"),
        )?;
        let _auth_lock = store.lock(
            &sync_auth_lock_name(manifest.id),
            Some("conv_sync_item_commit"),
        )?;

        if let Err(error) = verify_account_transaction_clear(store, manifest.id) {
            if error.code != "account_transaction_in_progress" {
                return Err(error);
            }
            cancelled_count += total_items - idx;
            cancellation_code = Some("account_transaction_in_progress");
            cancellation_msg = Some(error.message);
            break;
        }

        // Re-verify Layer 1 policy + policy_epoch, live ArchiveIds + revisions, and directional authorization!
        let fresh_cfg = (ConfigStore {
            storage: store.clone(),
        })
        .load()?;
        if !fresh_cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id)
            || fresh_cfg.conversation_sync_policy_epoch(manifest.id) != initial_policy_epoch
        {
            cancelled_count += total_items - idx;
            cancellation_code = Some("sync_revoked_before_commit");
            cancellation_msg = Some(
                "同步执行期间产品“跨账号会话同步”功能权限已被关闭或变更，剩余未提交写入已立即停止"
                    .into(),
            );
            break;
        }

        if let Err(error) = verify_sync_pair_still_current(store, catalog, manifest.id, &src_entry, &dst_entry) {
            if error.code != "sync_archive_changed_before_commit" {
                return Err(error);
            }
            cancelled_count += total_items - idx;
            cancellation_code = Some("sync_archive_changed_before_commit");
            cancellation_msg = Some(
                "同步执行期间来源或目标账号归档发生变化，剩余未提交写入已立即停止".into(),
            );
            break;
        }

        let mut fresh_doc = load_sync_doc(store, manifest.id)?;
        if let Some(snapshot) = pre_switch_snapshot {
            if let Err(error) = verify_post_switch_selection(store, catalog, snapshot) {
                if error.code != "post_switch_target_changed" { return Err(error); }
                cancelled_count += total_items - idx;
                cancellation_code = Some("post_switch_target_changed");
                cancellation_msg = Some(error.message);
                break;
            }
        }
        let cur_rel = fresh_doc.relations.iter().find(|r| {
            r.source_archive_id == src_entry.archive_id
                && r.target_archive_id == dst_entry.archive_id
        });

        let item_conv_rev_expected = initial_conv_revs
            .get(&rec.source_conversation_id)
            .copied()
            .unwrap_or(0);
        let item_still_authorized = if let Some(gid) = one_shot_grant_id {
            let cur_dir_ep = cur_rel.map(|r| r.direction_epoch).unwrap_or(0);
            let cur_conv_rev = cur_rel
                .map(|r| r.conversation_revision(&rec.source_conversation_id))
                .unwrap_or(0);
            let grant_ok = fresh_doc.one_shot_grants.get(gid).is_some_and(|g| {
                g.state == OneShotGrantState::Claimed
                    && g.operation_id == op_id
                    && g.policy_epoch == initial_policy_epoch
                    && now_ms() <= g.expires_at_ms
                    && g.direction_epoch == cur_dir_ep
                    && g.conversation_revisions
                        .get(&rec.source_conversation_id)
                        .copied()
                        .unwrap_or(0)
                        == cur_conv_rev
            });
            let rel_ok = cur_rel.map_or(true, |r| !r.frozen && r.enabled && r.allow_manual_sync);
            grant_ok && rel_ok
        } else if let Some(rel) = cur_rel {
            if rel.frozen || !rel.enabled {
                false
            } else if is_post_switch_auto_trigger {
                initial_dir_epoch == Some(rel.direction_epoch)
                    && rel.conversation_revision(&rec.source_conversation_id)
                        == item_conv_rev_expected
                    && rel.authorizes_auto_conversation_at_epoch(
                        &rec.source_conversation_id,
                        initial_policy_epoch,
                    )
            } else {
                // R87: Check direction_epoch AND this specific conversation's revision + scope membership!
                // Partial revocation of Conversation 1 cancels Conversation 1 while allowing Conversation 2
                // in an in-flight batch (or a separate operation) unless direction_epoch changed!
                initial_dir_epoch.map_or(true, |exp_ep| rel.direction_epoch == exp_ep)
                    && rel.conversation_revision(&rec.source_conversation_id)
                        == item_conv_rev_expected
                    && rel.authorizes_manual_conversation(&rec.source_conversation_id)
            }
        } else {
            false
        };

        if !item_still_authorized {
            // If only THIS specific conversation was partially revoked mid-batch while direction_epoch
            // and other conversations in `selected_records` remain authorized, skip/cancel only this item
            // when direction is still live, or abort remaining items when the entire direction was revoked!
            let whole_direction_revoked = one_shot_grant_id.is_some()
                || cur_rel.is_none_or(|r| {
                    r.frozen
                        || !r.enabled
                        || initial_dir_epoch.is_some_and(|exp_ep| r.direction_epoch != exp_ep)
                        || (is_post_switch_auto_trigger && !r.auto_sync_after_switch)
                        || (!is_post_switch_auto_trigger && !r.allow_manual_sync)
                });
            if whole_direction_revoked {
                cancelled_count += total_items - idx;
                cancellation_code = Some("sync_revoked_before_commit");
                cancellation_msg = Some(
                    "同步执行期间授权已被撤销或修改，剩余未提交写入已立即停止".into(),
                );
                break;
            } else {
                cancelled_count += 1;
                cancellation_code = Some("sync_revoked_before_commit");
                cancellation_msg = Some(
                    "部分对话在同步期间已被局部撤销授权，已跳过被撤销对话".into(),
                );
                continue;
            }
        }

        let map_key = mapping_lookup_key(
            &src_entry.archive_id,
            &rec.source_conversation_id,
            &dst_entry.archive_id,
        );
        let existing_map = fresh_doc.mappings.get(&map_key).cloned();
        if let Some(mapping) = &existing_map {
            if let Err(error) = adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id,
                &mapping.target_local_conversation_id, mapping.last_target_file_digest.as_deref())
            {
                if total_items == 1 { return Err(error); }
                pending_verification_count += 1;
                continue;
            }
        }

        // Inspect target archive + active workspace right before writing this single conversation (R46)!
        let ws_state = match &existing_map {
            Some(m) => match adapter.inspect_target_workspace(
                store,
                dst_slot,
                &dst_entry.archive_id,
                &m.target_local_conversation_id,
            ) {
                Ok(TargetWorkspaceProbe::Present(ws)) => {
                    if ws.occupancy_conflict || missing_required_replica(&ws) {
                        pending_verification_count += 1;
                        if completed_count == 0 && total_items == 1 {
                            return Err(CoreError::new(
                                "target_workspace_occupied_or_diverged",
                                "目标账号活动工作区与归档副本身份或状态不一致，已暂停核验",
                            ));
                        }
                        continue;
                    }
                    ws
                }
                Ok(TargetWorkspaceProbe::Missing { .. }) => {
                    pending_verification_count += 1;
                    if completed_count == 0 && total_items == 1 {
                        return Err(CoreError::new(
                            "target_conversation_verification_paused",
                            &format!(
                                "目标对话文件 '{}' 丢失或无法读取，已暂停同步核验以防覆盖或重复导入",
                                m.target_local_conversation_id
                            ),
                        ));
                    }
                    continue;
                }
                Err(err) => {
                    pending_verification_count += 1;
                    if completed_count == 0 && total_items == 1 {
                        fresh_doc.operations_ledger.remove(op_id);
                        let _ = save_sync_doc(store, &fresh_doc);
                        return Err(err);
                    }
                    continue;
                }
            },
            None => match probe_initial_target_workspace_for_new_record(
                store,
                adapter,
                dst_slot,
                &dst_entry.archive_id,
                rec,
            ) {
                Ok(ws) => ws,
                Err(err) => {
                    pending_verification_count += 1;
                    if completed_count == 0 && total_items == 1 {
                        fresh_doc.operations_ledger.remove(op_id);
                        let _ = save_sync_doc(store, &fresh_doc);
                        return Err(err);
                    }
                    continue;
                }
            },
        };

        let step = plan_idempotent_conversation_sync_with_workspace(
            rec,
            &dst_entry.archive_id,
            existing_map.as_ref(),
            &ws_state,
        );
        let ts = now_ms();

        match &step {
            PlannedConversationSyncStep::AlreadyUpToDate { .. }
            | PlannedConversationSyncStep::PreserveTargetIndependentEdits { .. } => {
                skipped_unchanged += 1;
                completed_count += 1;
                already_done_ids.insert(rec.source_conversation_id.clone());
                if let Some(le) = fresh_doc.operations_ledger.get_mut(op_id) {
                    le.completed_conversation_ids
                        .insert(rec.source_conversation_id.clone());
                    le.unchanged_count = skipped_unchanged;
                    le.updated_at_ms = ts;
                }
                save_sync_doc(store, &fresh_doc)?;
                applied_steps.push(step.receipt_summary());
            }
            PlannedConversationSyncStep::CreateNewInTarget {
                target_local_conversation_id,
                ..
            } => {
                match adapter.write_target_conversation_replicas(
                    store,
                    dst_slot,
                    &dst_entry.archive_id,
                    target_local_conversation_id,
                    &rec.title,
                    &rec.messages,
                    false,
                ) {
                    Ok(digests) => {
                        let msg_ids: BTreeSet<String> =
                            rec.messages.iter().map(|m| m.message_id.clone()).collect();
                        fresh_doc.mappings.insert(
                            map_key,
                            ConversationSyncMappingEntry {
                                source_archive_id: src_entry.archive_id.clone(),
                                source_conversation_id: rec.source_conversation_id.clone(),
                                target_archive_id: dst_entry.archive_id.clone(),
                                target_local_conversation_id: target_local_conversation_id.clone(),
                                last_record_digest: rec.record_digest.clone(),
                                last_target_file_digest: Some(digests.archive_digest),
                                last_active_target_file_digest: digests.active_digest,
                                fork_generation: 0,
                                synced_message_ids: msg_ids,
                                updated_at_ms: ts,
                            },
                        );
                        created_count += 1;
                        completed_count += 1;
                        already_done_ids.insert(rec.source_conversation_id.clone());
                        if let Some(le) = fresh_doc.operations_ledger.get_mut(op_id) {
                            le.completed_conversation_ids
                                .insert(rec.source_conversation_id.clone());
                            le.created_count = created_count;
                            le.updated_at_ms = ts;
                        }
                        save_sync_doc(store, &fresh_doc)?;
                        let committed = fresh_doc.mappings.values().find(|mapping| {
                            mapping.target_archive_id == dst_entry.archive_id
                                && mapping.target_local_conversation_id == *target_local_conversation_id
                        }).and_then(|mapping| mapping.last_target_file_digest.as_deref());
                        if adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id,
                            target_local_conversation_id, committed).is_err() {
                            pending_verification_count += 1;
                        }
                        applied_steps.push(step.receipt_summary());
                    }
                    Err(err) => {
                        failed_count += 1;
                        if completed_count == 0 && total_items == 1 {
                            fresh_doc.operations_ledger.remove(op_id);
                            let _ = save_sync_doc(store, &fresh_doc);
                            return Err(err);
                        }
                    }
                }
            }
            PlannedConversationSyncStep::IncrementalAppendToTarget {
                target_local_conversation_id,
                new_messages,
                ..
            } => {
                match adapter.write_target_conversation_replicas(
                    store,
                    dst_slot,
                    &dst_entry.archive_id,
                    target_local_conversation_id,
                    &rec.title,
                    new_messages,
                    true,
                ) {
                    Ok(digests) => {
                        let entry = fresh_doc.mappings.entry(map_key).or_insert_with(|| {
                            ConversationSyncMappingEntry {
                                source_archive_id: src_entry.archive_id.clone(),
                                source_conversation_id: rec.source_conversation_id.clone(),
                                target_archive_id: dst_entry.archive_id.clone(),
                                target_local_conversation_id: target_local_conversation_id.clone(),
                                last_record_digest: rec.record_digest.clone(),
                                last_target_file_digest: None,
                                last_active_target_file_digest: None,
                                fork_generation: 0,
                                synced_message_ids: BTreeSet::new(),
                                updated_at_ms: ts,
                            }
                        });
                        for m in new_messages {
                            entry.synced_message_ids.insert(m.message_id.clone());
                        }
                        entry.last_record_digest = rec.record_digest.clone();
                        entry.last_target_file_digest = Some(digests.archive_digest);
                        entry.last_active_target_file_digest = digests.active_digest;
                        entry.updated_at_ms = ts;
                        appended_count += 1;
                        completed_count += 1;
                        already_done_ids.insert(rec.source_conversation_id.clone());
                        if let Some(le) = fresh_doc.operations_ledger.get_mut(op_id) {
                            le.completed_conversation_ids
                                .insert(rec.source_conversation_id.clone());
                            le.appended_count = appended_count;
                            le.updated_at_ms = ts;
                        }
                        save_sync_doc(store, &fresh_doc)?;
                        let committed = fresh_doc.mappings.values().find(|mapping| {
                            mapping.target_archive_id == dst_entry.archive_id
                                && mapping.target_local_conversation_id == *target_local_conversation_id
                        }).and_then(|mapping| mapping.last_target_file_digest.as_deref());
                        if adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id,
                            target_local_conversation_id, committed).is_err() {
                            pending_verification_count += 1;
                        }
                        applied_steps.push(step.receipt_summary());
                    }
                    Err(err) => {
                        failed_count += 1;
                        if completed_count == 0 && total_items == 1 {
                            fresh_doc.operations_ledger.remove(op_id);
                            let _ = save_sync_doc(store, &fresh_doc);
                            return Err(err);
                        }
                    }
                }
            }
            PlannedConversationSyncStep::ForkNewBranchOnTargetConflict {
                forked_target_conversation_id,
                ..
            } => {
                let fork_title = format!("{} (同步分支)", rec.title);
                match adapter.write_target_conversation_replicas(
                    store,
                    dst_slot,
                    &dst_entry.archive_id,
                    forked_target_conversation_id,
                    &fork_title,
                    &rec.messages,
                    false,
                ) {
                    Ok(digests) => {
                        let prev_gen = fresh_doc
                            .mappings
                            .get(&map_key)
                            .map(|m| m.fork_generation)
                            .unwrap_or(0);
                        fresh_doc.mappings.insert(
                            map_key,
                            ConversationSyncMappingEntry {
                                source_archive_id: src_entry.archive_id.clone(),
                                source_conversation_id: rec.source_conversation_id.clone(),
                                target_archive_id: dst_entry.archive_id.clone(),
                                target_local_conversation_id: forked_target_conversation_id.clone(),
                                last_record_digest: rec.record_digest.clone(),
                                last_target_file_digest: Some(digests.archive_digest),
                                last_active_target_file_digest: digests.active_digest,
                                fork_generation: prev_gen.saturating_add(1),
                                synced_message_ids: rec
                                    .messages
                                    .iter()
                                    .map(|m| m.message_id.clone())
                                    .collect(),
                                updated_at_ms: ts,
                            },
                        );
                        forked_count += 1;
                        completed_count += 1;
                        already_done_ids.insert(rec.source_conversation_id.clone());
                        if let Some(le) = fresh_doc.operations_ledger.get_mut(op_id) {
                            le.completed_conversation_ids
                                .insert(rec.source_conversation_id.clone());
                            le.forked_count = forked_count;
                            le.updated_at_ms = ts;
                        }
                        save_sync_doc(store, &fresh_doc)?;
                        let committed = fresh_doc.mappings.values().find(|mapping| {
                            mapping.target_archive_id == dst_entry.archive_id
                                && mapping.target_local_conversation_id == *forked_target_conversation_id
                        }).and_then(|mapping| mapping.last_target_file_digest.as_deref());
                        if adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id,
                            forked_target_conversation_id, committed).is_err() {
                            pending_verification_count += 1;
                        }
                        applied_steps.push(step.receipt_summary());
                    }
                    Err(err) => {
                        failed_count += 1;
                        if completed_count == 0 && total_items == 1 {
                            fresh_doc.operations_ledger.remove(op_id);
                            let _ = save_sync_doc(store, &fresh_doc);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    // If 0 items completed before revocation, clear transient InProgress reservation and return the
    // revocation error directly (preserving R12 contract), while recording partial completion
    // (`partially_cancelled`) when >= 1 items committed before mid-batch revocation (R35, R79)!
    if let Some(code) = cancellation_code {
        if completed_count == 0 {
            if let Ok(_auth_lock) = store.lock(
                &sync_auth_lock_name(manifest.id),
                Some("conv_sync_abort_zero"),
            ) {
                if let Ok(mut abort_doc) = load_sync_doc(store, manifest.id) {
                    abort_doc.operations_ledger.remove(op_id);
                    let _ = save_sync_doc(store, &abort_doc);
                }
            }
            return Err(CoreError::new(
                code,
                cancellation_msg
                    .as_deref()
                    .unwrap_or("同步执行期间授权已撤销，未提交写入已停止"),
            ));
        }
    }

    let overall_status = if cancelled_count > 0 {
        "partially_cancelled"
    } else if failed_count > 0 || pending_verification_count > 0 {
        if completed_count > 0 {
            "partial_success"
        } else {
            "pending_verification"
        }
    } else {
        "ok"
    };

    let trigger_str = if is_post_switch_auto_trigger {
        "auto_after_switch"
    } else if one_shot_grant_id.is_some() {
        "one_shot_manual"
    } else {
        "manual"
    };

    {
        let _auth_lock = store.lock(
            &sync_auth_lock_name(manifest.id),
            Some("conv_sync_finalize"),
        )?;
        let mut final_doc = load_sync_doc(store, manifest.id)?;
        let ts = now_ms();
        if final_doc.history.len() >= 128 {
            final_doc.history.remove(0);
        }
        final_doc.history.push(ConversationSyncHistoryRecord {
            operation_id: op_id.to_owned(),
            agent_id: manifest.id.to_owned(),
            source_slot: src_slot.to_owned(),
            source_archive_id: src_entry.archive_id.clone(),
            target_slot: dst_slot.to_owned(),
            target_archive_id: dst_entry.archive_id.clone(),
            trigger_mode: trigger_str.to_owned(),
            conversation_ids: selected_records
                .iter()
                .map(|r| r.source_conversation_id.clone())
                .collect(),
            created_count,
            appended_count,
            forked_count,
            unchanged_count: skipped_unchanged,
            cancelled_count,
            failed_count,
            pending_verification_count,
            continuation_grade: grade.as_str().to_owned(),
            status: overall_status.to_owned(),
            executed_at_ms: ts,
        });
        if let Some(grant) = one_shot_grant_id.and_then(|id| final_doc.one_shot_grants.get_mut(id)) {
            if grant.state == OneShotGrantState::Claimed && grant.operation_id == op_id {
                grant.state = OneShotGrantState::Completed;
            }
        }
        let ledger_status = match overall_status {
            "ok" => SyncOperationLedgerStatus::Completed,
            "pending_verification" => SyncOperationLedgerStatus::PendingVerification,
            _ => SyncOperationLedgerStatus::PartiallyCompleted,
        };
        final_doc.operations_ledger.insert(
            op_id.to_owned(),
            SyncOperationLedgerEntry {
                fingerprint: fingerprint.clone(),
                status: ledger_status,
                completed_conversation_ids: already_done_ids,
                created_count,
                appended_count,
                forked_count,
                unchanged_count: skipped_unchanged,
                cancelled_count,
                failed_count,
                pending_verification_count,
                cancellation_code: cancellation_code.map(str::to_owned),
                owner_pid: None,
                owner_start_seconds: None,
                owner_start_microseconds: None,
                updated_at_ms: ts,
            },
        );
        if overall_status == "ok" {
            final_doc
                .completed_operations
                .insert(op_id.to_owned(), fingerprint);
        }
        save_sync_doc(store, &final_doc)?;
    }

    Ok(json!({
        "status": overall_status,
        "operation_id": op_id,
        "agent_id": manifest.id,
        "source_slot": src_slot,
        "source_archive_id": src_entry.archive_id,
        "target_slot": dst_slot,
        "target_archive_id": dst_entry.archive_id,
        "trigger_mode": trigger_str,
        "continuation_grade": grade.as_str(),
        "continuation_label": grade.label_zh(),
        "completed_count": completed_count,
        "cancelled_count": cancelled_count,
        "cancellation_code": cancellation_code,
        "failed_count": failed_count,
        "pending_verification_count": pending_verification_count,
        "created_count": created_count,
        "appended_count": appended_count,
        "forked_count": forked_count,
        "unchanged_count": skipped_unchanged,
        "applied_steps": applied_steps,
        "grants_launch_permission": false,
    }))
}

/// §9.2 Step 1–2: Before leaving `source_slot`, checks whether an active `auto_sync_after_switch`
/// authorization `source_archive_id -> target_archive_id` exists at the current `policy_epoch`
/// (and is NOT paused by legacy mixed-scope ambiguity or policy toggle!) and captures a snapshot
/// ONLY for `auto_authorized_conversation_ids`.
#[derive(Serialize, Deserialize)]
pub struct PreSwitchSyncSnapshot {
    agent_id: String,
    operation_id: String,
    source_slot: String,
    target_slot: String,
    identity: SyncIdentityExpectation,
    records: Vec<PortableConversationRecord>,
}

pub fn capture_pre_switch_authorized_snapshot(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    agent_id: &str,
    operation_id: &str,
    source: &ArchiveSlotEntryV2,
    target: &ArchiveSlotEntryV2,
) -> Result<Option<PreSwitchSyncSnapshot>> {
    let manifest = catalog.require_agent(Some(agent_id))?;
    let cfg = ConfigStore { storage: store.clone() }.load()?;
    if !cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id) {
        return Ok(None);
    }
    let epoch = cfg.conversation_sync_policy_epoch(manifest.id);
    let doc = load_sync_doc(store, manifest.id)?;
    let Some(relation) = doc.relations.iter().find(|rel| {
        rel.source_archive_id == source.archive_id
            && rel.target_archive_id == target.archive_id
            && rel.source_archive_revision == source.revision
            && rel.target_archive_revision == target.revision
            && rel.enabled && !rel.frozen
            && rel.auto_sync_after_switch && !rel.is_auto_sync_paused_for_epoch(epoch)
    }) else { return Ok(None); };
    let adapter = adapters.require_for(manifest)?;
    let source_domain = adapter.slot_data_domain(store, &source.slot_id);
    let target_domain = adapter.slot_data_domain(store, &target.slot_id);
    if !relation_matches_binding(relation, source, target, &source_domain, &target_domain, epoch) {
        return Err(CoreError::new("sync_authorization_stale", "切号前会话授权的归档、资料域或权限代次已变更"));
    }
    let ids = relation.effective_auto_ids();
    if ids.is_empty() {
        return Ok(None);
    }
    let (all, _) = adapter.read_slot_conversations(
        store, &source.slot_id, Some(&source.archive_id), source.account_uid.as_deref(),
    )?;
    let records: Vec<_> = all.into_iter().filter(|r| ids.contains(&r.source_conversation_id)).collect();
    if records.len() != ids.len() {
        return Err(CoreError::new("post_switch_source_snapshot_unavailable", "部分已授权会话暂不可见，切换后同步已暂停"));
    }
    Ok(Some(PreSwitchSyncSnapshot {
        agent_id: manifest.id.into(),
        operation_id: operation_id.into(),
        source_slot: source.slot_id.clone(),
        target_slot: target.slot_id.clone(),
        identity: SyncIdentityExpectation {
            source_archive_id: source.archive_id.clone(),
            source_archive_revision: source.revision,
            target_archive_id: target.archive_id.clone(),
            target_archive_revision: target.revision,
            source_data_domain: source_domain,
            target_data_domain: target_domain,
            expected_relation_revision: relation.revision,
            expected_policy_epoch: epoch,
        },
        records,
    }))
}

pub(crate) fn post_switch_snapshot_key(agent_id: &str, operation_id: &str) -> String {
    format!("agent:{agent_id}:post-switch:{}", crate::storage::sha256(operation_id.as_bytes()))
}

fn verify_post_switch_selection(store: &StateStore, catalog: &CatalogRegistry, snapshot: &PreSwitchSyncSnapshot) -> Result<()> {
    let index = UnifiedSlotEngine::load_index_v2_in(store, catalog, &snapshot.agent_id)?;
    let last_switch = index.operations.iter().rev().find(|operation| operation.completed && operation.action == "switch");
    if index.selected_slot.as_deref() != Some(snapshot.target_slot.as_str())
        || last_switch.is_none_or(|operation| operation.operation_id != snapshot.operation_id)
    {
        return Err(CoreError::new("post_switch_target_changed", "原切号操作已被后续选择取代，会话同步已停止"));
    }
    Ok(())
}

pub fn persist_post_switch_snapshot(store: &StateStore, snapshot: &PreSwitchSyncSnapshot) -> Result<()> {
    let key = post_switch_snapshot_key(&snapshot.agent_id, &snapshot.operation_id);
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|_| CoreError::new("post_switch_snapshot_invalid", "无法编码切号前会话快照"))?;
    if bytes.len() > 12 * 1024 * 1024 {
        return Err(CoreError::new("post_switch_snapshot_too_large", "切号前会话快照超出可恢复大小"));
    }
    let path = encrypted_vault::blob_path(store, &key)?;
    encrypted_vault::seal_file_at(store, &path, &key, &bytes)
}

/// Post-switch synchronization consumes only the scope bound before the native transition.
pub fn run_authorized_post_switch_sync_with_snapshot(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    agent_id: &str,
    operation_id: &str,
    verified_target_slot: &str,
    verified_target_archive: &str,
) -> Value {
    let key = post_switch_snapshot_key(agent_id, operation_id);
    let snapshot = match encrypted_vault::read_blob_json::<PreSwitchSyncSnapshot>(store, &key) {
        Ok(Some(snapshot)) if snapshot.agent_id == agent_id && snapshot.operation_id == operation_id
            && snapshot.target_slot == verified_target_slot
            && snapshot.identity.target_archive_id == verified_target_archive => snapshot,
        _ => return json!({"status":"failed","code":"post_switch_snapshot_unverified","message":"切号前会话快照缺失或无法核验"}),
    };
    let ids: Vec<String> = snapshot.records.iter().map(|record| record.source_conversation_id.clone()).collect();
    let operation_id = format!("post-sw-{}", crate::storage::sha256(snapshot.operation_id.as_bytes()));
    match execute_authorized_sync_internal(
        store,
        catalog,
        adapters,
        agent_id,
        &operation_id,
        &snapshot.source_slot,
        &snapshot.target_slot,
        &ids,
        true,
        true,
        None,
        Some(&snapshot.identity),
        Some(&snapshot),
        None,
    ) {
        Ok(result) => result,
        Err(error) => json!({"status": "failed", "code": error.code, "message": error.message}),
    }
}

/// Exports selected conversations from `(product, source_slot)` to a user-chosen local JSON file
/// (`0600` atomic write, zero network calls, zero credentials, zero mutation of sync authorizations;
/// R31-6, W9, T51, T54). Verifies the user-seen source `ArchiveId`, archive `revision`, `data_domain`,
/// per-conversation `record_digest`, and explicit `allow_overwrite` confirmation before writing.
pub fn export_conversations_to_file_with_expectation(
    store: &StateStore,
    product: &str,
    source_slot: &str,
    selected_conversation_ids: &[String],
    destination_file: &Path,
    expectation: Option<&ConversationExportSourceExpectation>,
) -> Result<Value> {
    export_conversations_to_file_in(
        store,
        CatalogRegistry::production(),
        &ConversationAdapterRegistry::production(),
        product,
        source_slot,
        selected_conversation_ids,
        destination_file,
        expectation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn export_conversations_to_file_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    adapters: &ConversationAdapterRegistry,
    product: &str,
    source_slot: &str,
    selected_conversation_ids: &[String],
    destination_file: &Path,
    expectation: Option<&ConversationExportSourceExpectation>,
) -> Result<Value> {
    validate_user_selected_export_path(store, destination_file, true)?;
    let exp = expectation.ok_or_else(|| {
        CoreError::new(
            "missing_export_source_expectation",
            "导出会话文件必须绑定用户所见的来源归档身份、修订、内容版本与覆盖确认",
        )
    })?;
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let src_slot = canonical_account_slot(source_slot).ok_or_else(|| {
        CoreError::new("invalid_account", "请选择合法的导出槽位字母（A、B、C…）")
    })?;
    if selected_conversation_ids.is_empty() {
        return Err(CoreError::new(
            "empty_conversation_selection",
            "请至少选择一段要导出的对话",
        ));
    }
    if exp.allow_overwrite {
        let Some(ref expected_target) = exp.overwrite_target_identity else {
            return Err(CoreError::new(
                "missing_export_overwrite_target_identity",
                "覆盖导出请求必须绑定用户确认时所见的目标文件身份 (dev/ino/size/mtime)，禁止仅凭布尔标志覆盖",
            ));
        };
        let _ = verify_export_overwrite_target_unchanged(destination_file, expected_target)?;
    } else {
        match fs::symlink_metadata(destination_file) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::new(
                    "symlink_export_target_forbidden",
                    "拒绝向符号链接路径写入会话导出文件",
                ));
            }
            Ok(_) => {
                return Err(CoreError::new(
                    "export_destination_exists_unconfirmed",
                    "目标导出文件已存在且未经覆盖确认，已拒绝覆盖既有文件",
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::new(
                    "export_io_failed",
                    &format!("无法核验导出目标路径状态: {err}"),
                ));
            }
        }
    }
    let entry = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
        store,
        catalog,
        manifest.id,
        src_slot,
    )?
    .ok_or_else(|| {
        CoreError::new(
            "export_source_archive_unconfirmed",
            "导出前必须确认来源槽位的稳定账号归档身份，拒绝从未归档或身份未确认槽位导出",
        )
    })?;
    let actual_domain = adapter.slot_data_domain(store, src_slot);
    if exp.source_archive_id.trim().is_empty() || exp.source_archive_id != entry.archive_id {
        return Err(CoreError::new(
            "export_source_archive_changed",
            "预览后来源槽位对应的账号归档已发生变化，已取消导出以避免导出错误账号的会话",
        ));
    }
    if exp.source_archive_revision == 0 || exp.source_archive_revision != entry.revision {
        return Err(CoreError::new(
            "export_source_archive_revision_conflict",
            "来源账号归档修订已更新，请刷新对话列表重新确认后再导出",
        ));
    }
    if !verify_data_domain_compatible(&exp.source_data_domain, &actual_domain) {
        return Err(CoreError::new(
            "export_source_data_domain_changed",
            "来源账号资料域与确认时不一致，导出请求已被拒绝",
        ));
    }

    let (all_records, _) = adapter.read_slot_conversations(
        store,
        src_slot,
        Some(entry.archive_id.as_str()),
        entry.account_uid.as_deref(),
    )?;
    let wanted: BTreeSet<&str> = selected_conversation_ids.iter().map(String::as_str).collect();
    let chosen: Vec<PortableConversationRecord> = all_records
        .into_iter()
        .filter(|r| wanted.contains(r.source_conversation_id.as_str()))
        .collect();
    if chosen.len() != wanted.len() {
        return Err(CoreError::new(
            "conversation_not_found",
            "部分所选对话在来源账号中不存在或已被移除",
        ));
    }
    for rec in &chosen {
        let Some(expected_digest) = exp
            .expected_record_digests
            .get(&rec.source_conversation_id)
            .map(String::as_str)
            .filter(|d| !d.trim().is_empty())
        else {
            return Err(CoreError::new(
                "missing_export_content_version",
                &format!(
                    "导出请求缺少对话 '{}' 的所见内容版本摘要",
                    rec.source_conversation_id
                ),
            ));
        };
        if expected_digest != rec.record_digest {
            return Err(CoreError::new(
                "export_conversation_content_changed",
                &format!(
                    "对话 '{}' 的正文内容在勾选后已发生变化，请刷新列表重新确认后再导出",
                    rec.source_conversation_id
                ),
            ));
        }
    }
    let bundle = PortableConversationBundleV1 {
        schema: 1,
        format: CONVERSATION_BUNDLE_FORMAT_V1.into(),
        agent_id: manifest.id.to_owned(),
        exported_at_ms: now_ms(),
        redacted_source_archive_hint: Some(redact_archive_hint(&entry.archive_id)),
        conversations: chosen,
    };
    validate_portable_bundle(&bundle)?;

    if let Some(parent) = destination_file.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CoreError::new("export_io_failed", &format!("创建导出目录失败: {e}")))?;
    }
    let mut bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|_| CoreError::new("export_serialize_failed", "序列化会话导出文件失败"))?;
    bytes.push(b'\n');
    write_user_export_file_atomic(
        destination_file,
        &bytes,
        exp.allow_overwrite,
        exp.overwrite_target_identity.as_ref(),
    )?;

    Ok(json!({
        "status": "ok",
        "agent_id": manifest.id,
        "source_slot": src_slot,
        "source_archive_id": entry.archive_id,
        "source_archive_revision": entry.revision,
        "exported_file": destination_file,
        "conversation_count": bundle.conversations.len(),
        "grants_launch_permission": false,
    }))
}

pub struct ConversationImportTarget<'a> {
    pub archive_id: &'a str,
    pub archive_revision: u64,
    pub data_domain: &'a str,
    pub policy_epoch: u64,
}

/// Prepares or commits one file import. `confirmation_id` is issued only after planning the
/// selected file against the target archive. No source account or direction is required.
#[allow(clippy::too_many_arguments)]
pub fn import_conversations_with_target_identity(
    store: &StateStore,
    product: &str,
    target_slot: &str,
    source_file: &Path,
    operation_id: &str,
    allow_degraded_mode: bool,
    expected: ConversationImportTarget<'_>,
    confirmation_id: Option<&str>,
) -> Result<Value> {
    validate_user_selected_export_path(store, source_file, false)?;
    let op_id = operation_id.trim();
    if op_id.is_empty() || op_id.len() > 128 {
        return Err(CoreError::new(
            "invalid_operation_id",
            "导入操作缺少有效 operation_id",
        ));
    }
    let catalog = CatalogRegistry::production();
    let adapters = ConversationAdapterRegistry::production();
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let dst_slot = canonical_account_slot(target_slot).ok_or_else(|| {
        CoreError::new("invalid_account", "请选择合法的目标槽位字母（A、B、C…）")
    })?;
    let grade = probe_verified_target_continuation_grade_with(store, manifest, adapter, dst_slot);
    if !grade.allows_target_import() {
        return Err(CoreError::new(
            "target_client_import_unsupported",
            grade.label_zh(),
        ));
    }
    if grade == ConversationContinuationGrade::ViewOnly && !allow_degraded_mode {
        return Err(CoreError::new(
            "degraded_import_confirmation_required",
            "目标客户端仅支持导入本地查看副本（不支持原生续聊），需显式确认降级模式后才能导入",
        ));
    }

    let meta = fs::symlink_metadata(source_file)
        .map_err(|e| CoreError::new("import_file_unreadable", &format!("无法读取会话文件: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 12 * 1024 * 1024 {
        return Err(CoreError::new(
            "invalid_import_file",
            "导入文件必须是大小不超过 12 MiB 的普通 JSON 文件",
        ));
    }
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut raw_bytes = Vec::new();
    fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source_file)
        .and_then(|file| file.take(12 * 1024 * 1024 + 1).read_to_end(&mut raw_bytes))
        .map_err(|_| CoreError::new("import_file_unreadable", "读取会话文件失败"))?;
    if raw_bytes.len() > 12 * 1024 * 1024 {
        return Err(CoreError::new("invalid_import_file", "导入文件超过 12 MiB"));
    }
    let bundle: PortableConversationBundleV1 = serde_json::from_slice(&raw_bytes).map_err(|_| {
        CoreError::new(
            "corrupted_conversation_bundle",
            "会话导出文件 JSON 格式无效或包含不支持的字段",
        )
    })?;
    validate_portable_bundle(&bundle)?;

    if bundle.agent_id != manifest.id {
        return Err(CoreError::new(
            "cross_product_import_forbidden",
            &format!(
                "会话文件属于产品 '{}'，不能跨产品导入到 '{}'",
                bundle.agent_id, manifest.id
            ),
        ));
    }

    let dst_domain_for_lock = adapter.slot_data_domain(store, dst_slot);
    let _target_lock = store.lock(
        &sync_target_domain_lock_name(manifest.id, &dst_domain_for_lock),
        Some("conversation_import_target"),
    )?;
    let _auth_lock = store.lock(
        &sync_auth_lock_name(manifest.id),
        Some("conversation_import_auth"),
    )?;
    verify_account_transaction_clear(store, manifest.id)?;
    let config = ConfigStore { storage: store.clone() }.load()?;
    if !config.conversation_sync_enabled_for_agent_in(catalog, manifest.id)
        || config.conversation_sync_policy_epoch(manifest.id) != expected.policy_epoch
    {
        return Err(CoreError::new("conversation_import_policy_changed", "当前权限不允许按此预览导入会话"));
    }
    let dst_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        dst_slot,
        "target_slot_not_archived",
        &format!("目标槽位 {dst_slot} 尚未绑定已保存的账号归档，请先登录并保存目标账号"),
    )?;
    if expected.archive_id != dst_entry.archive_id {
            return Err(CoreError::new(
                "sync_target_archive_mismatch",
                "目标槽位账号在确认后已发生替换，会话导入已被拒绝",
            ));
    }
    if expected.archive_revision == 0 || expected.archive_revision != dst_entry.revision {
            return Err(CoreError::new(
                "sync_target_archive_revision_conflict",
                "目标槽位账号归档修订已变更，请刷新后重新导入",
            ));
    }
    let target_domain = adapter.slot_data_domain(store, dst_slot);
    if !verify_data_domain_compatible(expected.data_domain, &target_domain) {
        return Err(CoreError::new("sync_data_domain_changed", "会话导入目标资料域已变更"));
    }

    let mut doc = load_sync_doc(store, manifest.id)?;
    let src_hint = bundle
        .redacted_source_archive_hint
        .clone()
        .unwrap_or_else(|| "file-import".into());
    let file_digest = crate::storage::sha256(&raw_bytes);
    let steps = plan_steps_for_records(store, adapter, dst_slot, &src_hint,
        &dst_entry.archive_id, &bundle.conversations, &doc.mappings)?;
    let fingerprint = crate::storage::sha256(&serde_json::to_vec(&json!({
        "operation": op_id, "archive": dst_entry.archive_id, "revision": dst_entry.revision,
        "agent": manifest.id, "domain": target_domain, "epoch": expected.policy_epoch,
        "allow_degraded": allow_degraded_mode, "grade": grade.as_str(), "file": file_digest,
        "steps": steps,
    })).map_err(|_| CoreError::new("invalid_import_file", "无法绑定导入预览"))?);
    let ts = now_ms();
    let Some(confirmation_id) = confirmation_id else {
        doc.import_previews.retain(|_, preview| preview.expires_at_ms >= ts);
        if doc.import_previews.len() >= 64 {
            return Err(CoreError::new("conversation_import_preview_limit", "有效的会话导入预览过多"));
        }
        let id = format!("import-preview-{}", uuid::Uuid::new_v4().simple());
        doc.import_previews.insert(id.clone(), ConversationImportPreview {
            fingerprint, expires_at_ms: ts.saturating_add(ONE_SHOT_GRANT_TTL_MS),
        });
        save_sync_doc(store, &doc)?;
        return Ok(json!({"status": "ok", "preview_id": id, "target_archive_id": dst_entry.archive_id,
            "target_archive_revision": dst_entry.revision, "target_slot": dst_slot,
            "planned_steps": steps.iter().map(PlannedConversationSyncStep::receipt_summary).collect::<Vec<_>>(),
            "continuation_grade": grade.as_str(), "continuation_label": grade.label_zh()}));
    };
    if !doc.import_previews.get(confirmation_id).is_some_and(|preview| {
        preview.expires_at_ms >= ts && preview.fingerprint == fingerprint
    }) {
        return Err(CoreError::new("conversation_import_preview_stale", "会话文件、目标状态或权限已变更，请重新预览"));
    }
    doc.import_previews.remove(confirmation_id);
    save_sync_doc(store, &doc)?;
    drop(_auth_lock);
    let mut created_count = 0usize;
    let mut appended_count = 0usize;
    let mut forked_count = 0usize;
    let mut unchanged_count = 0usize;

    let mut interrupted = None;
    for (item, rec) in bundle.conversations.iter().enumerate() {
        let item_result = (|| -> Result<()> {
            let _auth_lock = store.lock(&sync_auth_lock_name(manifest.id), Some("conversation_import_item"))?;
            verify_account_transaction_clear(store, manifest.id)?;
            let current_policy = ConfigStore { storage: store.clone() }.load()?;
            if !current_policy.conversation_sync_enabled_for_agent_in(catalog, manifest.id)
                || current_policy.conversation_sync_policy_epoch(manifest.id) != expected.policy_epoch
            {
                return Err(CoreError::new("conversation_import_policy_changed", "导入期间会话权限已变更"));
            }
            let current = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(store, catalog, manifest.id, dst_slot)?;
            if current.as_ref().is_none_or(|entry| entry.archive_id != dst_entry.archive_id || entry.revision != dst_entry.revision)
                || probe_verified_target_continuation_grade_with(store, manifest, adapter, dst_slot) != grade
            {
                return Err(CoreError::new("conversation_import_preview_stale", "导入期间目标归档或客户端能力已变更"));
            }
            let mut doc = load_sync_doc(store, manifest.id)?;
            let map_key = mapping_lookup_key(
                &src_hint,
                &rec.source_conversation_id,
                &dst_entry.archive_id,
            );
            let existing_map = doc.mappings.get(&map_key);
            let ws_state = match existing_map {
                Some(m) => match adapter.inspect_target_workspace(
                    store,
                    dst_slot,
                    &dst_entry.archive_id,
                    &m.target_local_conversation_id,
                )? {
                    TargetWorkspaceProbe::Present(ws) => {
                        if ws.occupancy_conflict || missing_required_replica(&ws) {
                            return Err(CoreError::new(
                                "target_workspace_occupied_or_diverged",
                                "目标活动工作区与归档工作区不一致，已暂停文件导入核验",
                            ));
                        }
                        ws
                    }
                    TargetWorkspaceProbe::Missing { .. } => {
                        return Err(CoreError::new(
                            "target_conversation_verification_paused",
                            "目标对话文件丢失或不可读，已暂停文件导入核验",
                        ));
                    }
                },
                None => probe_initial_target_workspace_for_new_record(
                    store,
                    adapter,
                    dst_slot,
                    &dst_entry.archive_id,
                    rec,
                )?,
            };
            let current_step = plan_idempotent_conversation_sync_with_workspace(
                rec,
                &dst_entry.archive_id,
                existing_map,
                &ws_state,
            );
            if steps.get(item) != Some(&current_step) {
                return Err(CoreError::new("conversation_import_preview_stale", "目标会话已变更，请重新预览"));
            }
            match current_step {
                PlannedConversationSyncStep::AlreadyUpToDate { .. }
                | PlannedConversationSyncStep::PreserveTargetIndependentEdits { .. } => {
                    unchanged_count += 1;
                }
                PlannedConversationSyncStep::CreateNewInTarget {
                    target_local_conversation_id,
                    ..
                } => {
                    let digests = adapter.write_target_conversation_replicas(
                        store,
                        dst_slot,
                        &dst_entry.archive_id,
                        &target_local_conversation_id,
                        &rec.title,
                        &rec.messages,
                        false,
                    )?;
                    doc.mappings.insert(
                        map_key,
                        ConversationSyncMappingEntry {
                            source_archive_id: src_hint.clone(),
                            source_conversation_id: rec.source_conversation_id.clone(),
                            target_archive_id: dst_entry.archive_id.clone(),
                            target_local_conversation_id: target_local_conversation_id.clone(),
                            last_record_digest: rec.record_digest.clone(),
                            last_target_file_digest: Some(digests.archive_digest),
                            last_active_target_file_digest: digests.active_digest,
                            fork_generation: 0,
                            synced_message_ids: rec
                                .messages
                                .iter()
                                .map(|m| m.message_id.clone())
                                .collect(),
                            updated_at_ms: ts,
                        },
                    );
                    save_sync_doc(store, &doc)?;
                    let committed = doc.mappings.values().find(|mapping| {
                        mapping.target_archive_id == dst_entry.archive_id && mapping.target_local_conversation_id == target_local_conversation_id
                    }).and_then(|mapping| mapping.last_target_file_digest.as_deref());
                    adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id, &target_local_conversation_id, committed)?;
                    created_count += 1;
                }
                PlannedConversationSyncStep::IncrementalAppendToTarget {
                    target_local_conversation_id,
                    new_messages,
                    ..
                } => {
                    let digests = adapter.write_target_conversation_replicas(
                        store,
                        dst_slot,
                        &dst_entry.archive_id,
                        &target_local_conversation_id,
                        &rec.title,
                        &new_messages,
                        true,
                    )?;
                    if let Some(entry) = doc.mappings.get_mut(&map_key) {
                        for m in &new_messages {
                            entry.synced_message_ids.insert(m.message_id.clone());
                        }
                        entry.last_record_digest = rec.record_digest.clone();
                        entry.last_target_file_digest = Some(digests.archive_digest);
                        entry.last_active_target_file_digest = digests.active_digest;
                        entry.updated_at_ms = ts;
                    }
                    save_sync_doc(store, &doc)?;
                    let committed = doc.mappings.values().find(|mapping| {
                        mapping.target_archive_id == dst_entry.archive_id && mapping.target_local_conversation_id == target_local_conversation_id
                    }).and_then(|mapping| mapping.last_target_file_digest.as_deref());
                    adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id, &target_local_conversation_id, committed)?;
                    appended_count += 1;
                }
                PlannedConversationSyncStep::ForkNewBranchOnTargetConflict {
                    forked_target_conversation_id,
                    ..
                } => {
                    let fork_title = format!("{} (导入分支)", rec.title);
                    let digests = adapter.write_target_conversation_replicas(
                        store,
                        dst_slot,
                        &dst_entry.archive_id,
                        &forked_target_conversation_id,
                        &fork_title,
                        &rec.messages,
                        false,
                    )?;
                    let prev_gen = doc
                        .mappings
                        .get(&map_key)
                        .map(|m| m.fork_generation)
                        .unwrap_or(0);
                    doc.mappings.insert(
                        map_key,
                        ConversationSyncMappingEntry {
                            source_archive_id: src_hint.clone(),
                            source_conversation_id: rec.source_conversation_id.clone(),
                            target_archive_id: dst_entry.archive_id.clone(),
                            target_local_conversation_id: forked_target_conversation_id.clone(),
                            last_record_digest: rec.record_digest.clone(),
                            last_target_file_digest: Some(digests.archive_digest),
                            last_active_target_file_digest: digests.active_digest,
                            fork_generation: prev_gen.saturating_add(1),
                            synced_message_ids: rec
                                .messages
                                .iter()
                                .map(|m| m.message_id.clone())
                                .collect(),
                            updated_at_ms: ts,
                        },
                    );
                    save_sync_doc(store, &doc)?;
                    let committed = doc.mappings.values().find(|mapping| {
                        mapping.target_archive_id == dst_entry.archive_id && mapping.target_local_conversation_id == forked_target_conversation_id
                    }).and_then(|mapping| mapping.last_target_file_digest.as_deref());
                    adapter.reconcile_target_write(store, dst_slot, &dst_entry.archive_id, &forked_target_conversation_id, committed)?;
                    forked_count += 1;
                }
            }
            Ok(())
        })();
        if let Err(error) = item_result {
            if created_count + appended_count + forked_count + unchanged_count == 0 {
                return Err(error);
            }
            interrupted = Some((item, error.code));
            break;
        }
    }

    Ok(json!({
        "status": if interrupted.is_some() { "partial_success" } else { "ok" },
        "interruption_code": interrupted.as_ref().map(|(_, code)| code),
        "pending_count": interrupted.as_ref().map_or(0, |(item, _)| bundle.conversations.len() - item),
        "operation_id": op_id,
        "agent_id": manifest.id,
        "target_slot": dst_slot,
        "target_archive_id": dst_entry.archive_id,
        "continuation_grade": grade.as_str(),
        "continuation_label": grade.label_zh(),
        "created_count": created_count,
        "appended_count": appended_count,
        "forked_count": forked_count,
        "unchanged_count": unchanged_count,
        "grants_launch_permission": false,
    }))
}

fn missing_required_replica(workspace: &TargetConversationWorkspaceState) -> bool {
    workspace.archive_digest.is_none()
        || (workspace.active_workspace_mounted_for_target && workspace.active_digest.is_none())
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn prepare_and_validate_sync_pair<'a>(
    store: &StateStore,
    catalog: &'a CatalogRegistry,
    adapters: &'a ConversationAdapterRegistry,
    product: &str,
    source_slot: &str,
    target_slot: &str,
    selected_conversation_ids: &[String],
    allow_degraded_mode: bool,
    pre_switch_snapshot: Option<&[PortableConversationRecord]>,
) -> Result<(
    &'a AgentManifest,
    &'a dyn AgentConversationAdapter,
    &'static str,
    &'static str,
    ArchiveSlotEntryV2,
    ArchiveSlotEntryV2,
    Vec<PortableConversationRecord>,
    ConversationContinuationGrade,
    u64,
)> {
    let manifest = catalog.require_agent(Some(product))?;
    let adapter = adapters.require_for(manifest)?;
    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()?;
    if !cfg.conversation_sync_enabled_for_agent_in(catalog, manifest.id) {
        return Err(CoreError::new(
            "conversation_sync_disabled_by_policy",
            &format!(
                "产品 {} 的“跨账号会话同步”权限当前为关闭状态，请先在权限矩阵中开启后再同步",
                manifest.display_name
            ),
        ));
    }
    let policy_epoch = cfg.conversation_sync_policy_epoch(manifest.id);
    let src_slot = canonical_account_slot(source_slot).ok_or_else(|| {
        CoreError::new("invalid_account", "来源槽位必须是有效字母标识（A、B、C…）")
    })?;
    let dst_slot = canonical_account_slot(target_slot).ok_or_else(|| {
        CoreError::new("invalid_account", "目标槽位必须是有效字母标识（A、B、C…）")
    })?;
    if src_slot == dst_slot {
        return Err(CoreError::new(
            "same_archive_sync_invalid",
            "来源槽位与目标槽位不能相同",
        ));
    }
    let src_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        src_slot,
        "source_slot_not_archived",
        &format!("来源槽位 {src_slot} 尚未绑定已保存的归档账号"),
    )?;
    let dst_entry = require_committed_slot_entry_readonly(
        store,
        catalog,
        manifest.id,
        dst_slot,
        "target_slot_not_archived",
        &format!("目标槽位 {dst_slot} 尚未绑定已保存的归档账号"),
    )?;
    ConversationSyncRelation::validate_pair(
        manifest.id,
        &src_entry.archive_id,
        manifest.id,
        &dst_entry.archive_id,
    )?;

    let grade = probe_verified_target_continuation_grade_with(store, manifest, adapter, dst_slot);
    if !grade.allows_target_import() {
        return Err(CoreError::new(
            "target_client_import_unsupported",
            grade.label_zh(),
        ));
    }
    if grade == ConversationContinuationGrade::ViewOnly && !allow_degraded_mode {
        return Err(CoreError::new(
            "degraded_sync_confirmation_required",
            "目标客户端仅支持查看副本（不承诺原生续聊），需明确确认降级模式后才能继续",
        ));
    }

    if selected_conversation_ids.is_empty() {
        return Err(CoreError::new(
            "empty_conversation_selection",
            "请至少选择一段要同步的对话",
        ));
    }
    if selected_conversation_ids.len() > MAX_CONVERSATIONS_PER_BATCH {
        return Err(CoreError::new(
            "conversation_batch_limit_exceeded",
            "单次同步对话数量超出安全上限",
        ));
    }

    let all_src = match pre_switch_snapshot {
        Some(snap) => snap.to_vec(),
        None => {
            let (verified, _) = adapter.read_slot_conversations(
                store,
                src_slot,
                Some(&src_entry.archive_id),
                src_entry.account_uid.as_deref(),
            )?;
            verified
        }
    };
    let wanted: BTreeSet<&str> = selected_conversation_ids.iter().map(String::as_str).collect();
    let selected: Vec<PortableConversationRecord> = all_src
        .into_iter()
        .filter(|r| wanted.contains(r.source_conversation_id.as_str()))
        .collect();
    if selected.len() != wanted.len() {
        return Err(CoreError::new(
            "conversation_not_found",
            "部分选定对话在来源账号中不存在",
        ));
    }

    Ok((
        manifest,
        adapter,
        src_slot,
        dst_slot,
        src_entry,
        dst_entry,
        selected,
        grade,
        policy_epoch,
    ))
}

// MARK: - Honest 5-State Continuation Evidence (§9.1, R29)

fn continuation_evidence_vault_key(agent_id: &str) -> String {
    format!("agent:{agent_id}:client-continuation-evidence-v1")
}

/// Records positive native client continuation compatibility evidence for `(product, slot)` after
/// real native client read/continue verification succeeds (§9.1, R29).
pub fn record_verified_client_continuation_evidence(
    store: &StateStore,
    product: &str,
    slot: &str,
    client_version: &str,
) -> Result<()> {
    let manifest = CatalogRegistry::production().require_agent(Some(product))?;
    let norm_slot = canonical_account_slot(slot)
        .ok_or_else(|| CoreError::new("invalid_account", "槽位标识无效"))?;
    let key = continuation_evidence_vault_key(manifest.id);
    let mut map = encrypted_vault::read_blob_json::<BTreeMap<String, Value>>(store, &key)
        .ok()
        .flatten()
        .unwrap_or_default();
    map.insert(
        norm_slot.to_owned(),
        json!({
            "verified": true,
            "client_version": client_version,
            "verified_at_ms": now_ms(),
        }),
    );
    encrypted_vault::write_blob_json(store, &key, &map)
}

fn probe_verified_target_continuation_grade_with(
    store: &StateStore,
    manifest: &AgentManifest,
    adapter: &dyn AgentConversationAdapter,
    slot: &str,
) -> ConversationContinuationGrade {
    let target_view_readable = adapter.is_target_view_readable(store, slot);
    let key = continuation_evidence_vault_key(manifest.id);
    let positive_client_verified = canonical_account_slot(slot).is_some_and(|norm_slot| {
        encrypted_vault::read_blob_json::<BTreeMap<String, Value>>(store, &key)
            .ok()
            .flatten()
            .and_then(|m| m.get(norm_slot).cloned())
            .and_then(|v| v.get("verified").and_then(Value::as_bool))
            .unwrap_or(false)
    });
    evaluate_five_state_continuation_grade(
        manifest,
        target_view_readable,
        positive_client_verified,
    )
}

// MARK: - Product Conversation Workspace Adapters (Claude, ChatGPT/Codex, Antigravity)

#[derive(Debug, Clone)]
struct ConversationScanRoot {
    path: PathBuf,
    is_shared_unattributed_pool: bool,
}

fn sanitize_local_conv_id(raw: &str) -> Result<String> {
    let safe_id: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(96)
        .collect();
    if safe_id.is_empty() {
        return Err(CoreError::new(
            "invalid_conversation_id",
            "目标本地对话 ID 无效",
        ));
    }
    Ok(safe_id)
}

fn probe_file_digest_strict(
    path: &Path,
    expected_archive_id: Option<&str>,
) -> Result<(Option<String>, Option<String>)> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((None, None)),
        Err(e) => Err(CoreError::new(
            "target_conversation_verification_paused",
            &format!(
                "无法核验目标会话文件元数据 ({}): {e}，已暂停同步写入",
                path.display()
            ),
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CoreError::new(
                    "target_conversation_verification_paused",
                    "目标会话路径不是普通文件，已暂停同步核验",
                ));
            }
            let bytes = fs::read(path).map_err(|e| {
                CoreError::new(
                    "target_conversation_verification_paused",
                    &format!(
                        "目标会话文件存在但无法读取 ({}): {e}，已暂停同步以避免误判为空文件覆盖目标内容",
                        path.display()
                    ),
                )
            })?;
            let owner = extract_file_archive_owner(&bytes);
            if let (Some(exp), Some(ref act)) = (expected_archive_id, &owner) {
                if exp != act {
                    return Err(CoreError::new(
                        "target_workspace_occupied_or_diverged",
                        &format!(
                            "目标会话文件归属归档 ({act}) 与目标账号归档 ({exp}) 不一致，已暂停写入核验"
                        ),
                    ));
                }
            }
            Ok((Some(crate::storage::sha256(&bytes)), owner))
        }
    }
}

fn extract_file_archive_owner(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines().take(16) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(arc) = val
                .get("agent_watch_target_archive_id")
                .or_else(|| val.pointer("/payload/agent_watch_target_archive_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(arc.to_owned());
            }
        }
    }
    None
}

struct ChatGptConversationAdapter;

#[derive(Serialize, Deserialize)]
struct CodexReplicaWriteIntent {
    archive_before: Option<String>,
    archive_after_digest: String,
    active: Option<(Option<String>, String)>,
}

impl ChatGptConversationAdapter {
    fn replica_intent_key(archive_id: &str, local_id: &str) -> String {
        format!("codex:conversation-replica:{archive_id}:{local_id}")
    }

    fn reconcile_replica_intent(
        store: &StateStore, slot: &str, archive_id: &str, local_id: &str,
        committed_file_digest: Option<&str>,
    ) -> Result<()> {
        let key = Self::replica_intent_key(archive_id, local_id);
        let Some(intent) = encrypted_vault::read_blob_json::<CodexReplicaWriteIntent>(store, &key)? else {
            return Ok(());
        };
        if committed_file_digest != Some(intent.archive_after_digest.as_str()) {
            if let Some((before, after_digest)) = &intent.active {
                if Self::active_mount_status(store, slot, archive_id) != (true, true) {
                    return Err(CoreError::new("conversation_replica_recovery_required", "需核验原目标登录后才能恢复活动会话副本"));
                }
                restore_replica_if_unchanged(store, &Self::active_synced_file(store, local_id),
                    before.as_deref().map(str::as_bytes), after_digest, archive_id)?;
            }
            restore_replica_if_unchanged(store, &Self::archive_synced_file(store, slot, local_id)?,
                intent.archive_before.as_deref().map(str::as_bytes), &intent.archive_after_digest, archive_id)?;
        }
        encrypted_vault::delete_blob(store, &key);
        if encrypted_vault::blob_exists(store, &key) {
            return Err(CoreError::new("conversation_replica_recovery_required", "无法确认会话副本恢复记录已收敛"));
        }
        Ok(())
    }

    fn archive_synced_file(store: &StateStore, target_slot: &str, safe_id: &str) -> Result<PathBuf> {
        let parsed_slot = ChatGptSlot::parse(Some(target_slot))?;
        let slot_ws = encrypted_vault::container_root(store)
            .join("codex-ws")
            .join(parsed_slot.label().to_ascii_lowercase());
        ensure_dirs_unfrozen_and_user_readable(store, std::slice::from_ref(&slot_ws))?;
        Ok(slot_ws
            .join("sessions/synced")
            .join(format!("{safe_id}.jsonl")))
    }

    fn active_synced_file(store: &StateStore, safe_id: &str) -> PathBuf {
        store
            .paths
            .home
            .join(".codex/sessions/synced")
            .join(format!("{safe_id}.jsonl"))
    }

    /// Determines whether target_slot is currently mounted in active `~/.codex` AND whether
    /// live bundle/index identity agrees with `target_archive_id` (R46).
    fn active_mount_status(
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
    ) -> (bool, bool) {
        let Ok(parsed_slot) = ChatGptSlot::parse(Some(target_slot)) else {
            return (false, false);
        };
        let bundle_state = crate::accounts::chatgpt_bundle::read_bundle_state(store);
        if bundle_state.active_slot.as_deref() != Some(parsed_slot.label()) {
            return (false, true);
        }
        let verified = matches!(
            crate::accounts::chatgpt_bundle::observe_live_chatgpt_identity_for_engine(store),
            crate::account_engine::LiveAccountObservation::SignedIn {
                matched_slot: Some(slot),
                matched_archive_id: Some(archive_id),
                ..
            } if slot == parsed_slot.label() && archive_id == target_archive_id
        );
        (true, verified)
    }
}

impl AgentConversationAdapter for ChatGptConversationAdapter {
    fn agent_id(&self) -> &'static str {
        "chatgpt"
    }

    fn slot_data_domain(&self, store: &StateStore, slot: &str) -> String {
        let dir = encrypted_vault::container_root(store)
            .join("codex-ws")
            .join(slot.to_ascii_lowercase())
            .join("sessions");
        canonicalize_physical_data_domain(&dir.to_string_lossy())
    }

    fn is_target_view_readable(&self, _store: &StateStore, slot: &str) -> bool {
        canonical_account_slot(slot)
            .and_then(|s| ChatGptSlot::parse(Some(s)).ok())
            .is_some()
    }

    fn reconcile_target_write(
        &self, store: &StateStore, target_slot: &str, target_archive_id: &str,
        target_local_id: &str, committed_digest: Option<&str>,
    ) -> Result<()> {
        let _custody = SlotCustodySwitchGuard::acquire(store, "chatgpt");
        let local_id = sanitize_local_conv_id(target_local_id)?;
        Self::reconcile_replica_intent(store, target_slot, target_archive_id, &local_id, committed_digest)
    }

    fn read_slot_conversations(
        &self,
        store: &StateStore,
        slot: &str,
        slot_archive_id: Option<&str>,
        slot_account_uid: Option<&str>,
    ) -> Result<(
        Vec<PortableConversationRecord>,
        Vec<PortableConversationRecord>,
    )> {
        let _custody = SlotCustodySwitchGuard::acquire(store, "chatgpt");
        let mut roots = Vec::new();
        if slot_archive_id.is_some_and(|archive_id| {
            Self::active_mount_status(store, slot, archive_id) == (true, true)
        }) {
            let live = store.paths.home.join(".codex/sessions");
            if live.is_dir() {
                roots.push(ConversationScanRoot {
                    path: live,
                    is_shared_unattributed_pool: false,
                });
            }
        }
        let ws_dir = encrypted_vault::container_root(store)
            .join("codex-ws")
            .join(slot.to_ascii_lowercase());
        ensure_dirs_unfrozen_and_user_readable(store, std::slice::from_ref(&ws_dir))?;
        let ws_sessions = ws_dir.join("sessions");
        if !roots.iter().any(|r| r.path == ws_sessions) {
            roots.push(ConversationScanRoot {
                path: ws_sessions,
                is_shared_unattributed_pool: false,
            });
        }
        scan_conversation_roots(&roots, slot_archive_id, slot_account_uid)
    }

    fn inspect_target_workspace(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
    ) -> Result<TargetWorkspaceProbe> {
        let safe_id = sanitize_local_conv_id(target_local_conv_id)?;
        let _custody = SlotCustodySwitchGuard::acquire(store, "chatgpt");
        let archive_path = Self::archive_synced_file(store, target_slot, &safe_id)?;
        let (archive_digest, _) = probe_file_digest_strict(&archive_path, Some(target_archive_id))?;
        let (mounted, verified) = Self::active_mount_status(store, target_slot, target_archive_id);
        let active_digest = if mounted && verified {
            let active_path = Self::active_synced_file(store, &safe_id);
            let (d, _) = probe_file_digest_strict(&active_path, Some(target_archive_id))?;
            d
        } else {
            None
        };
        let domain = self.slot_data_domain(store, target_slot);
        let occupancy_conflict = mounted && !verified;
        if archive_digest.is_none() && active_digest.is_none() {
            return Ok(TargetWorkspaceProbe::Missing {
                effective_data_domain: domain,
                active_mounted_for_target: mounted,
                active_identity_verified: verified,
                supports_safe_append: true,
            });
        }
        Ok(TargetWorkspaceProbe::Present(
            TargetConversationWorkspaceState {
                effective_data_domain: domain,
                archive_digest,
                active_workspace_mounted_for_target: mounted,
                active_identity_verified_for_target: verified,
                active_digest,
                supports_safe_append: true,
                occupancy_conflict,
            },
        ))
    }

    fn write_target_conversation_replicas(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
        title: &str,
        messages: &[PortableConversationMessage],
        append_only: bool,
    ) -> Result<WrittenReplicaDigests> {
        self.write_target_replicas_with(
            store, target_slot, target_archive_id, target_local_conv_id, title, messages, append_only,
            |path, bytes| store.atomic_bytes(path, bytes, 0o600),
        )
    }
}

impl ChatGptConversationAdapter {
    #[allow(clippy::too_many_arguments)]
    fn write_target_replicas_with(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
        title: &str,
        messages: &[PortableConversationMessage],
        append_only: bool,
        mut write_bytes: impl FnMut(&Path, &[u8]) -> Result<()>,
    ) -> Result<WrittenReplicaDigests> {
        let _custody = SlotCustodySwitchGuard::acquire(store, "chatgpt");
        let safe_id = sanitize_local_conv_id(target_local_conv_id)?;
        Self::reconcile_replica_intent(store, target_slot, target_archive_id, &safe_id, None)?;
        let (mounted, verified) = Self::active_mount_status(store, target_slot, target_archive_id);
        if mounted && !verified {
            return Err(CoreError::new(
                "target_workspace_occupied_or_diverged",
                "活动工作区的实际登录未证实属于目标归档",
            ));
        }
        let archive_path = Self::archive_synced_file(store, target_slot, &safe_id)?;
        let active_path = mounted.then(|| Self::active_synced_file(store, &safe_id));
        let archive_before = read_synced_replica(&archive_path, Some(target_archive_id))?;
        let active_before = active_path.as_deref().map(|path| read_synced_replica(path, Some(target_archive_id)))
            .transpose()?.flatten();
        if append_only && mounted {
            match (&archive_before, &active_before) {
                (Some(archive), Some(active)) if replica_messages(archive)? == replica_messages(active)? => {}
                _ => return Err(CoreError::new("target_replicas_diverged", "归档和活动会话副本缺失或消息不一致")),
            }
        }

        let render = |before: Option<&[u8]>| render_codex_replica(
            before, &safe_id, title, store.paths.home.to_str().unwrap_or("/tmp"),
            Some(target_archive_id), messages, append_only,
        );
        let archive_after = render(archive_before.as_deref())?;
        let active_after = active_path.as_ref().map(|_| render(active_before.as_deref())).transpose()?;
        let intent_key = Self::replica_intent_key(target_archive_id, &safe_id);
        let before_text = |bytes: Option<&[u8]>| bytes.map(|raw| {
            std::str::from_utf8(raw).map(str::to_owned)
                .map_err(|_| CoreError::new("target_conversation_unreadable", "无法核验会话副本编码"))
        }).transpose();
        if archive_after.len() > 12 * 1024 * 1024 || active_after.as_ref().is_some_and(|text| text.len() > 12 * 1024 * 1024) {
            return Err(CoreError::new("target_conversation_too_large", "会话副本超过可核验大小"));
        }
        let intent = serde_json::to_vec(&CodexReplicaWriteIntent {
            archive_before: before_text(archive_before.as_deref())?,
            archive_after_digest: crate::storage::sha256(archive_after.as_bytes()),
            active: active_after.as_deref().map(|after| -> Result<_> {
                Ok((before_text(active_before.as_deref())?, crate::storage::sha256(after.as_bytes())))
            }).transpose()?,
        }).map_err(|_| CoreError::new("conversation_replica_intent_invalid", "无法记录会话副本写入意图"))?;
        if intent.len() >= 15 * 1024 * 1024 {
            return Err(CoreError::new("target_conversation_too_large", "会话副本超出可恢复的大小"));
        }
        let intent_path = encrypted_vault::blob_path(store, &intent_key)?;
        encrypted_vault::seal_file_at(store, &intent_path, &intent_key, &intent)?;
        let mut write = |path: &Path, before: Option<&[u8]>, after: &str| -> Result<String> {
            if let Some(parent) = path.parent() {
                store.private_dir(parent)?;
            }
            if read_synced_replica(path, Some(target_archive_id))?.as_deref() != before {
                return Err(CoreError::new("target_workspace_occupied_or_diverged", "会话副本在写入前已经变更"));
            }
            if before != Some(after.as_bytes()) {
                write_bytes(path, after.as_bytes())?;
            }
            verify_written_codex_rollout_schema(path, &safe_id)?;
            let actual = read_synced_replica(path, Some(target_archive_id))?;
            if actual.as_deref() != Some(after.as_bytes()) {
                return Err(CoreError::new("native_conversation_readback_failed", "会话副本写入结果无法确认"));
            }
            Ok(crate::storage::sha256(after.as_bytes()))
        };
        let result = (|| {
            let archive_digest = write(&archive_path, archive_before.as_deref(), &archive_after)?;
            let active_digest = match active_path.as_deref().zip(active_after.as_deref()) {
                Some((path, after)) => {
                    if Self::active_mount_status(store, target_slot, target_archive_id) != (true, true) {
                        return Err(CoreError::new("target_workspace_occupied_or_diverged", "活动工作区登录已变更"));
                    }
                    Some(write(path, active_before.as_deref(), after)?)
                }
                None => None,
            };
            Ok(WrittenReplicaDigests { archive_digest, active_digest })
        })();
        let Err(write_error) = result else { return result; };
        Self::reconcile_replica_intent(store, target_slot, target_archive_id, &safe_id, None)
            .map_err(|_| CoreError::new("conversation_replica_recovery_required", "会话副本未能完成回滚核验，已保留恢复记录"))?;
        Err(write_error)
    }
}

fn read_synced_replica(path: &Path, expected_owner: Option<&str>) -> Result<Option<Vec<u8>>> {
    let invalid = || CoreError::new("target_conversation_unreadable", "无法核验普通会话副本及归档归属");
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(invalid()),
    };
    if !meta.file_type().is_file() || meta.len() > 12 * 1024 * 1024 {
        return Err(invalid());
    }
    let bytes = fs::read(path).map_err(|_| invalid())?;
    if expected_owner.is_some() && extract_file_archive_owner(&bytes).as_deref() != expected_owner {
        return Err(invalid());
    }
    Ok(Some(bytes))
}

fn replica_messages(bytes: &[u8]) -> Result<Vec<(String, String, String)>> {
    let invalid = || CoreError::new("target_conversation_unreadable", "目标会话消息无法核验");
    let contents = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut messages = Vec::new();
    for line in contents.lines().filter(|line| !line.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).map_err(|_| invalid())?;
        if let Some((role, content)) = extract_dialogue_turn(&row) {
            let id = row.get("id").or_else(|| row.get("uuid")).or_else(|| row.pointer("/payload/id"))
                .and_then(Value::as_str).ok_or_else(invalid)?;
            messages.push((id.to_owned(), role, content));
        }
    }
    Ok(messages)
}

fn pending_replica_messages<'a>(
    before: Option<&[u8]>,
    requested: &'a [PortableConversationMessage],
    append: bool,
) -> Result<&'a [PortableConversationMessage]> {
    let conflict = || CoreError::new("target_workspace_occupied_or_diverged", "会话副本已存在不一致的消息");
    let Some(before) = before else {
        return if append { Err(conflict()) } else { Ok(requested) };
    };
    let actual = replica_messages(before)?;
    let matches = |observed: &(String, String, String), wanted: &PortableConversationMessage| {
        observed.0 == wanted.message_id && observed.1 == wanted.role && observed.2 == wanted.content_text
    };
    if !append {
        return if actual.len() == requested.len() && actual.iter().zip(requested).all(|(left, right)| matches(left, right)) {
            Ok(&[])
        } else {
            Err(conflict())
        };
    }
    // A previous interrupted write may already have committed a prefix of the same delta.
    let already_written = (1..=actual.len().min(requested.len())).rev().find(|count| {
        actual[actual.len() - count..].iter().zip(requested).all(|(left, right)| matches(left, right))
    }).unwrap_or(0);
    let pending = &requested[already_written..];
    if pending.iter().any(|wanted| actual.iter().any(|observed| observed.0 == wanted.message_id)) {
        return Err(conflict());
    }
    Ok(pending)
}

fn restore_replica_if_unchanged(
    store: &StateStore, path: &Path, before: Option<&[u8]>, after_digest: &str, archive_id: &str,
) -> Result<()> {
    let failed = || CoreError::new("conversation_replica_recovery_required", "会话副本回滚状态无法确认");
    let actual = read_synced_replica(path, Some(archive_id))?;
    if actual.as_deref() == before {
        return Ok(());
    }
    if actual.as_deref().is_none_or(|actual| crate::storage::sha256(actual) != after_digest) {
        return Err(failed());
    }
    match before {
        Some(bytes) => store.atomic_bytes(path, bytes, 0o600)?,
        None => fs::remove_file(path).map_err(|_| failed())?,
    }
    if read_synced_replica(path, Some(archive_id))?.as_deref() != before {
        return Err(failed());
    }
    Ok(())
}

struct ClaudeConversationAdapter;

impl ClaudeConversationAdapter {
    fn slot_synced_file(store: &StateStore, target_slot: &str, safe_id: &str) -> Result<PathBuf> {
        let slot_cli = crate::accounts::claude_slot_config_dir(&store.paths.home, target_slot)
            .ok_or_else(|| CoreError::new("invalid_account", "目标 Claude 槽位标识无效"))?;
        ensure_dirs_unfrozen_and_user_readable(store, std::slice::from_ref(&slot_cli))?;
        Ok(slot_cli
            .join("projects/agent-watch-synced")
            .join(format!("{safe_id}.jsonl")))
    }
}

impl AgentConversationAdapter for ClaudeConversationAdapter {
    fn agent_id(&self) -> &'static str {
        "claude"
    }

    fn slot_data_domain(&self, store: &StateStore, slot: &str) -> String {
        if let Some(dir) = crate::accounts::claude_slot_config_dir(&store.paths.home, slot) {
            return canonicalize_physical_data_domain(&dir.join("projects").to_string_lossy());
        }
        format!("claude_cli_slot_bucket:{}", slot.to_ascii_lowercase())
    }

    fn is_target_view_readable(&self, store: &StateStore, slot: &str) -> bool {
        crate::accounts::claude_slot_config_dir(&store.paths.home, slot).is_some()
    }

    fn read_slot_conversations(
        &self,
        store: &StateStore,
        slot: &str,
        slot_archive_id: Option<&str>,
        slot_account_uid: Option<&str>,
    ) -> Result<(
        Vec<PortableConversationRecord>,
        Vec<PortableConversationRecord>,
    )> {
        let _custody = SlotCustodySwitchGuard::acquire(store, "claude");
        let mut roots = Vec::new();
        if let Some(slot_cli) = crate::accounts::claude_slot_config_dir(&store.paths.home, slot) {
            ensure_dirs_unfrozen_and_user_readable(store, std::slice::from_ref(&slot_cli))?;
            roots.push(ConversationScanRoot {
                path: slot_cli.join("projects"),
                is_shared_unattributed_pool: false,
            });
        }
        let rt_dir = store.paths.base().join("runtime-cache/claude").join(slot);
        ensure_dirs_unfrozen_and_user_readable(store, std::slice::from_ref(&rt_dir))?;
        let rt_proj = rt_dir.join(".claude/projects");
        if rt_proj.is_dir() && !roots.iter().any(|r| r.path == rt_proj) {
            roots.push(ConversationScanRoot {
                path: rt_proj,
                is_shared_unattributed_pool: false,
            });
        }
        let active = crate::accounts::active_claude_slot_for_home(&store.paths.home);
        if active.as_deref() == Some(slot) {
            let live_proj = store.paths.home.join(".claude/projects");
            if live_proj.is_dir() && !roots.iter().any(|r| r.path == live_proj) {
                roots.push(ConversationScanRoot {
                    path: live_proj,
                    is_shared_unattributed_pool: true,
                });
            }
        }
        scan_conversation_roots(&roots, slot_archive_id, slot_account_uid)
    }

    fn inspect_target_workspace(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
    ) -> Result<TargetWorkspaceProbe> {
        let safe_id = sanitize_local_conv_id(target_local_conv_id)?;
        let _custody = SlotCustodySwitchGuard::acquire(store, "claude");
        let primary_path = Self::slot_synced_file(store, target_slot, &safe_id)?;
        let (archive_digest, _) = probe_file_digest_strict(&primary_path, Some(target_archive_id))?;
        let domain = self.slot_data_domain(store, target_slot);
        // The controlled CLI reads this slot's own config dir, so it is the only replica.
        let Some(archive_digest) = archive_digest else {
            return Ok(TargetWorkspaceProbe::Missing {
                effective_data_domain: domain,
                active_mounted_for_target: false,
                active_identity_verified: true,
                supports_safe_append: true,
            });
        };
        Ok(TargetWorkspaceProbe::Present(
            TargetConversationWorkspaceState {
                effective_data_domain: domain,
                archive_digest: Some(archive_digest),
                active_workspace_mounted_for_target: false,
                active_identity_verified_for_target: true,
                active_digest: None,
                supports_safe_append: true,
                occupancy_conflict: false,
            },
        ))
    }

    fn write_target_conversation_replicas(
        &self,
        store: &StateStore,
        target_slot: &str,
        target_archive_id: &str,
        target_local_conv_id: &str,
        _title: &str,
        messages: &[PortableConversationMessage],
        append_only: bool,
    ) -> Result<WrittenReplicaDigests> {
        let _custody = SlotCustodySwitchGuard::acquire(store, "claude");
        let safe_id = sanitize_local_conv_id(target_local_conv_id)?;
        let cwd_hint = store.paths.home.to_str().unwrap_or("/tmp").to_owned();
        let dst_file = Self::slot_synced_file(store, target_slot, &safe_id)?;
        if let Some(parent) = dst_file.parent() {
            store.private_dir(parent)?;
        }
        let written_digest = write_or_append_claude_jsonl(
            store,
            &dst_file,
            &safe_id,
            &cwd_hint,
            Some(target_archive_id),
            messages,
            append_only,
        )?;
        verify_written_claude_project_schema(&dst_file, &safe_id)?;
        Ok(WrittenReplicaDigests {
            archive_digest: written_digest,
            active_digest: None,
        })
    }
}

struct AntigravityConversationAdapter;

impl AgentConversationAdapter for AntigravityConversationAdapter {
    fn agent_id(&self) -> &'static str {
        "antigravity"
    }

    fn slot_data_domain(&self, store: &StateStore, slot: &str) -> String {
        let dir = store
            .paths
            .base()
            .join("runtime-cache/antigravity")
            .join(slot.to_ascii_uppercase())
            .join("conversations");
        canonicalize_physical_data_domain(&dir.to_string_lossy())
    }

    fn is_target_view_readable(&self, _store: &StateStore, _slot: &str) -> bool {
        false
    }

    fn read_slot_conversations(
        &self,
        store: &StateStore,
        slot: &str,
        slot_archive_id: Option<&str>,
        slot_account_uid: Option<&str>,
    ) -> Result<(
        Vec<PortableConversationRecord>,
        Vec<PortableConversationRecord>,
    )> {
        let _custody = SlotCustodySwitchGuard::acquire(store, "antigravity");
        let rt_dir = store
            .paths
            .base()
            .join("runtime-cache/antigravity")
            .join(slot);
        ensure_dirs_unfrozen_and_user_readable(store, std::slice::from_ref(&rt_dir))?;
        let roots = vec![ConversationScanRoot {
            path: rt_dir.join("conversations"),
            is_shared_unattributed_pool: false,
        }];
        scan_conversation_roots(&roots, slot_archive_id, slot_account_uid)
    }

    fn inspect_target_workspace(
        &self,
        store: &StateStore,
        target_slot: &str,
        _target_archive_id: &str,
        _target_local_conv_id: &str,
    ) -> Result<TargetWorkspaceProbe> {
        Ok(TargetWorkspaceProbe::Missing {
            effective_data_domain: self.slot_data_domain(store, target_slot),
            active_mounted_for_target: false,
            active_identity_verified: false,
            supports_safe_append: false,
        })
    }

    fn write_target_conversation_replicas(
        &self,
        _store: &StateStore,
        _target_slot: &str,
        _target_archive_id: &str,
        _target_local_conv_id: &str,
        _title: &str,
        _messages: &[PortableConversationMessage],
        _append_only: bool,
    ) -> Result<WrittenReplicaDigests> {
        Err(CoreError::new(
            "target_client_import_unsupported",
            "目标客户端当前仅支持导出会话副本，暂不支持原生对话写入",
        ))
    }
}

fn scan_conversation_roots(
    roots: &[ConversationScanRoot],
    slot_archive_id: Option<&str>,
    slot_account_uid: Option<&str>,
) -> Result<(
    Vec<PortableConversationRecord>,
    Vec<PortableConversationRecord>,
)> {
    let mut verified = Vec::new();
    let mut unverified_shared = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_unverified_ids = BTreeSet::new();

    for root_spec in roots {
        if !root_spec.path.is_dir() {
            continue;
        }
        let mut jsonl_files = Vec::new();
        collect_conversation_files_bounded(&root_spec.path, 0, &mut jsonl_files);
        jsonl_files.sort();
        for path in jsonl_files.into_iter().take(MAX_CONVERSATIONS_PER_BATCH * 2) {
            let Some((rec, file_archive_owner, file_account_uid)) =
                parse_jsonl_conversation_file_with_owner(&root_spec.path, &path)
            else {
                continue;
            };
            if let Some(ref owner_arc) = file_archive_owner {
                if slot_archive_id != Some(owner_arc.as_str()) {
                    continue;
                }
            }
            if root_spec.is_shared_unattributed_pool {
                let matches_arc =
                    file_archive_owner.is_some() && file_archive_owner.as_deref() == slot_archive_id;
                let matches_uid =
                    file_account_uid.is_some() && file_account_uid.as_deref() == slot_account_uid;
                if !matches_arc && !matches_uid {
                    if !seen_ids.contains(&rec.source_conversation_id)
                        && seen_unverified_ids.insert(rec.source_conversation_id.clone())
                    {
                        unverified_shared.push(rec);
                    }
                    continue;
                }
            }
            if seen_ids.insert(rec.source_conversation_id.clone()) {
                verified.push(rec);
            }
        }
    }
    verified.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.source_conversation_id.cmp(&b.source_conversation_id))
    });
    unverified_shared.sort_by(|a, b| {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.source_conversation_id.cmp(&b.source_conversation_id))
    });
    Ok((verified, unverified_shared))
}

fn collect_conversation_files_bounded(dir: &Path, depth: usize, acc: &mut Vec<PathBuf>) {
    if depth > 5 || acc.len() >= 256 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_conversation_files_bounded(&p, depth + 1, acc);
        } else if meta.is_file()
            && meta.len() > 0
            && meta.len() <= 8 * 1024 * 1024
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| matches!(ext, "jsonl" | "json"))
        {
            acc.push(p);
        }
    }
}

fn parse_jsonl_conversation_file_with_owner(
    root: &Path,
    path: &Path,
) -> Option<(PortableConversationRecord, Option<String>, Option<String>)> {
    let text = fs::read_to_string(path).ok()?;
    let rel_id = path
        .strip_prefix(root)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("conversation")
        })
        .trim_end_matches(".jsonl")
        .trim_end_matches(".json")
        .replace('/', "__");

    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        if let Ok(rec) = serde_json::from_str::<PortableConversationRecord>(&text) {
            return Some((rec, None, None));
        }
    }

    let file_mtime_ms = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_800_000_000_000);

    let mut messages = Vec::new();
    let mut prev_id: Option<String> = None;
    let mut title_candidate: Option<String> = None;
    let mut archive_owner: Option<String> = None;
    let mut account_uid_owner: Option<String> = None;

    for (idx, line) in text.lines().enumerate() {
        if messages.len() >= MAX_MESSAGES_PER_CONVERSATION {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        if archive_owner.is_none() {
            archive_owner = val
                .get("agent_watch_target_archive_id")
                .or_else(|| val.pointer("/payload/agent_watch_target_archive_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if account_uid_owner.is_none() {
            account_uid_owner = val
                .get("accountUuid")
                .or_else(|| val.pointer("/payload/account_uid"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }

        if title_candidate.is_none() {
            if let Some(meta_title) = val
                .pointer("/payload/title")
                .or_else(|| val.get("summary"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                title_candidate = Some(meta_title.chars().take(48).collect());
            }
        }

        let Some((role, content)) = extract_dialogue_turn(&val) else {
            continue;
        };
        if content.trim().is_empty() {
            continue;
        }
        if title_candidate.is_none() && role == "user" {
            title_candidate = Some(
                content
                    .lines()
                    .next()
                    .unwrap_or("对话")
                    .chars()
                    .take(48)
                    .collect(),
            );
        }
        let msg_id = val
            .get("id")
            .or_else(|| val.get("uuid"))
            .or_else(|| val.pointer("/payload/id"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{rel_id}-m{idx}"));
        let msg = PortableConversationMessage::new(
            msg_id.clone(),
            prev_id.clone(),
            role,
            content,
            file_mtime_ms,
            None,
        );
        prev_id = Some(msg_id);
        messages.push(msg);
    }

    if messages.is_empty() {
        return None;
    }
    let title = title_candidate.unwrap_or_else(|| rel_id.clone());
    Some((
        PortableConversationRecord::build(rel_id, title, file_mtime_ms, file_mtime_ms, messages),
        archive_owner,
        account_uid_owner,
    ))
}

fn extract_dialogue_turn(val: &Value) -> Option<(String, String)> {
    if let Some(role) = val
        .get("role")
        .and_then(Value::as_str)
        .filter(|r| matches!(*r, "user" | "assistant"))
    {
        if let Some(txt) = extract_content_text(val.get("content")?) {
            return Some((role.to_owned(), txt));
        }
    }
    if let Some(payload) = val.get("payload") {
        if let Some(role) = payload
            .get("role")
            .and_then(Value::as_str)
            .filter(|r| matches!(*r, "user" | "assistant"))
        {
            if let Some(c) = payload.get("content").and_then(extract_content_text) {
                return Some((role.to_owned(), c));
            }
        }
    }
    if let Some(msg) = val.get("message") {
        if let Some(role) = msg
            .get("role")
            .and_then(Value::as_str)
            .filter(|r| matches!(*r, "user" | "assistant"))
        {
            if let Some(c) = msg.get("content").and_then(extract_content_text) {
                return Some((role.to_owned(), c));
            }
        }
    }
    None
}

fn extract_content_text(content: &Value) -> Option<String> {
    match content {
        Value::String(s) => Some(s.clone()),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    parts.push(s.to_owned());
                } else if let Some(t) = item
                    .get("text")
                    .or_else(|| item.get("input_text"))
                    .or_else(|| item.get("output_text"))
                    .and_then(Value::as_str)
                {
                    parts.push(t.to_owned());
                }
            }
            (!parts.is_empty()).then(|| parts.join("\n"))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn render_codex_replica(
    before: Option<&[u8]>,
    conv_id: &str,
    title: &str,
    cwd_hint: &str,
    target_archive_id: Option<&str>,
    messages: &[PortableConversationMessage],
    append_only: bool,
) -> Result<String> {
    let messages = pending_replica_messages(before, messages, append_only)?;
    let mut out = if let Some(bytes) = before {
        std::str::from_utf8(bytes)
            .map_err(|_| CoreError::new("target_conversation_unreadable", "会话副本不是 UTF-8"))?
            .to_owned()
    } else {
        let mut header = json!({
            "timestamp": "2027-01-01T00:00:00.000Z",
            "type": "session_meta",
            "payload": {
                "id": conv_id,
                "timestamp": "2027-01-01T00:00:00.000Z",
                "cwd": cwd_hint,
                "title": title,
                "originator": "codex_cli_rs"
            }
        });
        if let Some(arc) = target_archive_id {
            header["agent_watch_target_archive_id"] = json!(arc);
        }
        format!("{header}\n")
    };
    for m in messages {
        let item_type = if m.role == "assistant" {
            "output_text"
        } else {
            "input_text"
        };
        let row = json!({
            "timestamp": "2027-01-01T00:00:01.000Z",
            "id": m.message_id,
            "type": "response_item",
            "payload": {
                "id": m.message_id,
                "type": "message",
                "role": m.role,
                "content": [{ "type": item_type, "text": m.content_text }]
            }
        });
        out.push_str(&row.to_string());
        out.push('\n');
    }
    Ok(out)
}

fn write_or_append_claude_jsonl(
    store: &StateStore,
    file_path: &Path,
    conv_id: &str,
    cwd_hint: &str,
    target_archive_id: Option<&str>,
    messages: &[PortableConversationMessage],
    append_only: bool,
) -> Result<String> {
    let before = read_synced_replica(file_path, target_archive_id)?;
    let messages = pending_replica_messages(before.as_deref(), messages, append_only)?;
    let mut last_parent_uuid: Option<String> = None;
    let mut out = if let Some(bytes) = before {
        let existing = String::from_utf8(bytes)
            .map_err(|_| CoreError::new("target_conversation_unreadable", "目标 Claude 会话不是 UTF-8"))?;
        for line in existing.lines().rev() {
            if let Ok(val) = serde_json::from_str::<Value>(line) {
                if let Some(uid) = val.get("uuid").and_then(Value::as_str) {
                    last_parent_uuid = Some(uid.to_owned());
                    break;
                }
            }
        }
        existing
    } else {
        String::new()
    };
    for m in messages {
        let parent_val = m
            .parent_message_id
            .clone()
            .or_else(|| last_parent_uuid.clone());
        let mut row = json!({
            "parentUuid": parent_val,
            "isSidechain": false,
            "userType": "external",
            "cwd": cwd_hint,
            "sessionId": conv_id,
            "version": "1.0.0",
            "uuid": m.message_id,
            "type": m.role,
            "timestamp": "2027-01-01T00:00:01.000Z",
            "message": {
                "role": m.role,
                "content": m.content_text
            }
        });
        if let Some(arc) = target_archive_id {
            row["agent_watch_target_archive_id"] = json!(arc);
        }
        last_parent_uuid = Some(m.message_id.clone());
        out.push_str(&row.to_string());
        out.push('\n');
    }
    store.atomic_bytes(file_path, out.as_bytes(), 0o600)?;
    Ok(crate::storage::sha256(out.as_bytes()))
}

fn verify_written_codex_rollout_schema(file_path: &Path, expected_id: &str) -> Result<()> {
    let raw = fs::read_to_string(file_path).map_err(|_| {
        CoreError::new(
            "native_conversation_readback_failed",
            "无法回读校验 Codex 会话文件",
        )
    })?;
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let first: Value = serde_json::from_str(lines.next().unwrap_or("")).map_err(|_| {
        CoreError::new(
            "native_conversation_schema_invalid",
            "Codex rollout 首行 JSON 无效",
        )
    })?;
    if first.get("type").and_then(Value::as_str) != Some("session_meta")
        || first.pointer("/payload/id").and_then(Value::as_str) != Some(expected_id)
        || first.pointer("/payload/cwd").and_then(Value::as_str).is_none()
    {
        return Err(CoreError::new(
            "native_conversation_schema_invalid",
            "写入的 Codex 会话文件缺少原生续聊必需的 session_meta (id/cwd) 头信息",
        ));
    }
    let mut message_turns = 0usize;
    for line in lines {
        let row: Value = serde_json::from_str(line).map_err(|_| {
            CoreError::new(
                "native_conversation_schema_invalid",
                "Codex rollout 消息行 JSON 无效",
            )
        })?;
        if row.get("type").and_then(Value::as_str) == Some("response_item")
            && row.pointer("/payload/type").and_then(Value::as_str) == Some("message")
        {
            message_turns += 1;
        }
    }
    if message_turns == 0 {
        return Err(CoreError::new(
            "native_conversation_schema_invalid",
            "写入的 Codex 会话文件未包含有效 response_item 对话轮次",
        ));
    }
    Ok(())
}

fn verify_written_claude_project_schema(file_path: &Path, expected_id: &str) -> Result<()> {
    let raw = fs::read_to_string(file_path).map_err(|_| {
        CoreError::new(
            "native_conversation_readback_failed",
            "无法回读校验 Claude Code 会话文件",
        )
    })?;
    let mut turns = 0usize;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).map_err(|_| {
            CoreError::new(
                "native_conversation_schema_invalid",
                "Claude Code JSONL 行格式无效",
            )
        })?;
        if row.get("sessionId").and_then(Value::as_str) != Some(expected_id)
            || row.get("uuid").and_then(Value::as_str).is_none()
            || row.get("cwd").and_then(Value::as_str).is_none()
            || row.pointer("/message/role").and_then(Value::as_str).is_none()
        {
            return Err(CoreError::new(
                "native_conversation_schema_invalid",
                "写入的 Claude Code 会话文件缺少原生续聊必需的 sessionId / uuid / cwd / message.role 字段",
            ));
        }
        turns += 1;
    }
    if turns == 0 {
        return Err(CoreError::new(
            "native_conversation_schema_invalid",
            "写入的 Claude Code 会话文件未包含有效对话轮次",
        ));
    }
    Ok(())
}

fn validate_user_selected_export_path(
    store: &StateStore,
    path: &Path,
    is_write: bool,
) -> Result<()> {
    if !path.is_absolute() {
        return Err(CoreError::new(
            "invalid_conversation_file_path",
            "会话导入/导出路径必须是用户明确选择的绝对路径",
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CoreError::new(
            "invalid_conversation_file_path",
            "会话文件路径不能包含父级目录跳转 (..)",
        ));
    }
    let vault_root = encrypted_vault::container_root(store);
    if path.starts_with(&vault_root) || path.starts_with(store.paths.base()) {
        return Err(CoreError::new(
            "protected_vault_path_forbidden",
            "会话导入/导出文件不能指向 Agent Watch 受保护金库或内部状态目录",
        ));
    }
    if is_write
        && fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(CoreError::new(
            "symlink_export_target_forbidden",
            "拒绝向符号链接路径写入会话导出文件",
        ));
    }
    Ok(())
}

fn verify_export_overwrite_target_unchanged(
    dest: &Path,
    expected: &ExportOverwriteTargetIdentity,
) -> Result<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let lmeta = fs::symlink_metadata(dest).map_err(|_| {
        CoreError::new(
            "export_overwrite_target_changed",
            "确认覆盖的目标导出文件在提交前已被移除或无法访问，已停止写入",
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(CoreError::new(
            "symlink_export_target_forbidden",
            "拒绝向符号链接路径写入会话导出文件",
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(CoreError::new(
            "export_overwrite_target_changed",
            "导出覆盖目标不是普通文件，已停止写入",
        ));
    }
    let held = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dest)
        .map_err(|_| {
            CoreError::new(
                "export_overwrite_target_changed",
                "无法安全锁定并复核待覆盖目标文件身份，已停止写入",
            )
        })?;
    let fmeta = held.metadata().map_err(|_| {
        CoreError::new(
            "export_overwrite_target_changed",
            "无法读取待覆盖目标文件元数据，已停止写入",
        )
    })?;
    let matches_meta = |m: &fs::Metadata| {
        m.dev() == expected.dev
            && m.ino() == expected.ino
            && m.len() == expected.size
            && m.mtime() == expected.mtime_sec
            && m.mtime_nsec() == expected.mtime_nsec
    };
    if !matches_meta(&lmeta) || !matches_meta(&fmeta) {
        return Err(CoreError::new(
            "export_overwrite_target_changed",
            "待覆盖的目标导出文件在确认后已被替换或修改，已保护原文件并停止导出",
        ));
    }
    Ok(held)
}

fn write_user_export_file_atomic(
    dest: &Path,
    bytes: &[u8],
    allow_overwrite: bool,
    overwrite_target_identity: Option<&ExportOverwriteTargetIdentity>,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if allow_overwrite {
        // R92: Overwrite commit opens `dest` ONCE with `O_RDWR | O_NOFOLLOW` (no `O_CREAT`, no `O_TRUNC`
        // before check), acquires `flock(LOCK_EX | LOCK_NB)`, verifies `fstat(fd)` against `expected_target`
        // `(dev, ino, size, mtime_sec, mtime_nsec, S_ISREG, st_nlink == 1)`, and truncates + writes + fsyncs
        // directly through that open file descriptor — eliminating the `fstat` -> `fs::rename` path TOCTOU window!
        let Some(expected_target) = overwrite_target_identity else {
            return Err(CoreError::new(
                "missing_export_overwrite_target_identity",
                "覆盖导出请求缺少确认时的目标文件身份",
            ));
        };
        return match agent_watch_system::anchored_files::overwrite_verified_regular_file_in_place(
            dest,
            expected_target.dev,
            expected_target.ino,
            expected_target.size,
            expected_target.mtime_sec,
            expected_target.mtime_nsec,
            bytes,
        ) {
            Ok(()) => Ok(()),
            Err(agent_watch_system::anchored_files::VerifiedOverwriteError::SymlinkTarget) => {
                Err(CoreError::new(
                    "symlink_export_target_forbidden",
                    "拒绝向符号链接路径写入会话导出文件",
                ))
            }
            Err(agent_watch_system::anchored_files::VerifiedOverwriteError::TargetChanged) => {
                Err(CoreError::new(
                    "export_overwrite_target_changed",
                    "待覆盖的目标导出文件在确认后已被替换或修改，已保护原文件并停止导出",
                ))
            }
            Err(agent_watch_system::anchored_files::VerifiedOverwriteError::Busy) => {
                Err(CoreError::new(
                    "export_target_busy",
                    "待覆盖的目标导出文件正被其他写入操作占用，已停止覆盖",
                ))
            }
            Err(agent_watch_system::anchored_files::VerifiedOverwriteError::IoFailed) => {
                Err(CoreError::new(
                    "export_io_failed",
                    "向已核验目标文件句柄写入会话导出内容失败",
                ))
            }
        };
    }

    let parent = dest
        .parent()
        .ok_or_else(|| CoreError::new("invalid_conversation_file_path", "导出文件缺少父目录"))?;
    let tmp = parent.join(format!(
        ".agent-watch-conv-export-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| CoreError::new("export_io_failed", &format!("创建导出临时文件失败: {e}")))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            CoreError::new("export_io_failed", &format!("写入会话导出文件失败: {e}"))
        })?;
    drop(f);

    // R81: `link(2)` atomically fails with `AlreadyExists` in the kernel if ANY file or symlink
    // exists at `dest` at commit time, guaranteeing zero accidental overwrite across TOCTOU windows!
    match fs::hard_link(&tmp, dest) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            if fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(CoreError::new(
                    "symlink_export_target_forbidden",
                    "拒绝向符号链接路径写入会话导出文件",
                ));
            }
            Err(CoreError::new(
                "export_destination_exists_unconfirmed",
                "目标导出文件在提交前已被创建且未经覆盖确认，已保护既有文件并停止导出",
            ))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            Err(CoreError::new(
                "export_io_failed",
                &format!("原子创建会话导出文件失败: {err}"),
            ))
        }
    }
}

#[cfg(test)]
mod replica_contracts {
    use super::*;

    fn fixture_home() -> (PathBuf, StateStore) {
        let home = std::env::temp_dir().join(format!("watch-replica-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&home).unwrap();
        let store = StateStore::new(crate::storage::Paths::new(&home).unwrap());
        (home, store)
    }

    #[test]
    fn r64_first_write_rejects_an_existing_conversation_with_different_body() {
        let (home, store) = fixture_home();
        let adapter = ChatGptConversationAdapter;
        let owner = "arc-r64";
        let id = "sync-r64";
        let first = PortableConversationMessage::new("message", None, "user", "original contents", 1, None);
        let second = PortableConversationMessage::new("message", None, "user", "independent edit", 1, None);
        let receipt = adapter.write_target_conversation_replicas(&store, "A", owner, id, "Fixture", &[first.clone()], false).unwrap();
        adapter.reconcile_target_write(&store, "A", owner, id, Some(&receipt.archive_digest)).unwrap();
        let file = ChatGptConversationAdapter::archive_synced_file(&store, "A", id).unwrap();
        let before = fs::read(&file).unwrap();
        assert_eq!(adapter.write_target_conversation_replicas(&store, "A", owner, id, "Fixture", &[second], false)
            .unwrap_err().code, "target_workspace_occupied_or_diverged");
        assert_eq!(fs::read(&file).unwrap(), before);
        let replay = adapter.write_target_conversation_replicas(&store, "A", owner, id, "Fixture", &[first], false).unwrap();
        assert_eq!(replay.archive_digest, receipt.archive_digest);
        assert_eq!(fs::read(&file).unwrap(), before);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn r64_second_replica_io_failure_restores_first_replica_via_the_production_transaction() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let (home, store) = fixture_home();
        let slot = ChatGptSlot::A;
        let claims = json!({"sub":"replica-user","email":"replica-user@fixture.invalid","exp":4_102_444_800_u64});
        let token = format!("e30.{}.fixture", URL_SAFE_NO_PAD.encode(claims.to_string()));
        crate::accounts::chatgpt_bundle::import_chatgpt_auth_json(&store, slot, &json!({
            "access_token":token,"id_token":token,"refresh_token":"replica-fixture-refresh"
        }).to_string(), None).unwrap();
        let archive = UnifiedSlotEngine::record_slot_commit(&store, "chatgpt", "A",
            Some("replica-user"), Some("replica-user@fixture.invalid"), None, false).unwrap();
        crate::accounts::chatgpt_bundle::switch_chatgpt_bundle_files(&store, slot).unwrap();
        assert_eq!(ChatGptConversationAdapter::active_mount_status(&store, "A", &archive.archive_id), (true, true));
        let adapter = ChatGptConversationAdapter;
        let id = "sync-second-replica";
        let message = PortableConversationMessage::new("first", None, "user", "Fixture content", 1, None);
        let archive_path = ChatGptConversationAdapter::archive_synced_file(&store, "A", id).unwrap();
        let active_path = ChatGptConversationAdapter::active_synced_file(&store, id);
        let mut writes = 0;
        let error = adapter.write_target_replicas_with(&store, "A", &archive.archive_id, id, "Fixture",
            &[message.clone()], false, |path, bytes| {
                writes += 1;
                if path == active_path {
                    assert!(archive_path.is_file());
                    return Err(CoreError::new("fixture_second_replica_failed", "Injected second-replica write error"));
                }
                store.atomic_bytes(path, bytes, 0o600)
            }).unwrap_err();
        assert_eq!(error.code, "fixture_second_replica_failed");
        assert_eq!(writes, 2);
        assert!(!archive_path.exists());
        assert!(!active_path.exists());
        let committed = adapter.write_target_conversation_replicas(&store, "A", &archive.archive_id, id,
            "Fixture", &[message], false).unwrap();
        assert!(committed.active_digest.is_some());
        adapter.reconcile_target_write(&store, "A", &archive.archive_id, id, Some(&committed.archive_digest)).unwrap();
        let archive_bytes = fs::read(&archive_path).unwrap();
        let active_bytes = fs::read(&active_path).unwrap();
        let other_claims = json!({"sub":"external-user","email":"external-user@fixture.invalid","exp":4_102_444_800_u64});
        let other_token = format!("e30.{}.fixture", URL_SAFE_NO_PAD.encode(other_claims.to_string()));
        let auth = home.join(".codex/auth.json");
        let different_login = json!({"access_token":other_token,"id_token":other_token,"refresh_token":"external-fixture-refresh"});
        for bytes in [serde_json::to_vec(&different_login).unwrap(), b"{unreadable fixture".to_vec()] {
            fs::write(&auth, bytes).unwrap();
            assert_eq!(ChatGptConversationAdapter::active_mount_status(&store, "A", &archive.archive_id), (true, false));
            let retry = PortableConversationMessage::new("second", None, "user", "Must not write", 2, None);
            assert_eq!(adapter.write_target_conversation_replicas(&store, "A", &archive.archive_id, id,
                "Fixture", &[retry], true).unwrap_err().code, "target_workspace_occupied_or_diverged");
            assert_eq!(fs::read(&archive_path).unwrap(), archive_bytes);
            assert_eq!(fs::read(&active_path).unwrap(), active_bytes);
        }
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn r64_recovery_retains_independent_edits_and_rolls_back_only_the_exact_write() {
        let (home, store) = fixture_home();
        let owner = "arc-r64";
        let id = "sync-recover";
        let path = ChatGptConversationAdapter::archive_synced_file(&store, "A", id).unwrap();
        let message = |body| PortableConversationMessage::new("first", None, "user", body, 1, None);
        let candidate = |body| render_codex_replica(None, id, "Fixture", "/tmp", Some(owner), &[message(body)], false).unwrap();
        let before = candidate("baseline");
        let after = candidate("verified interrupted output");
        let edited = candidate("independent modification");
        let key = ChatGptConversationAdapter::replica_intent_key(owner, id);
        encrypted_vault::write_blob_json(&store, &key, &CodexReplicaWriteIntent {
            archive_before: Some(before.clone()),
            archive_after_digest: crate::storage::sha256(after.as_bytes()),
            active: None,
        }).unwrap();
        store.atomic_bytes(&path, edited.as_bytes(), 0o600).unwrap();
        assert_eq!(ChatGptConversationAdapter::reconcile_replica_intent(&store, "A", owner, id, None)
            .unwrap_err().code, "conversation_replica_recovery_required");
        assert!(encrypted_vault::blob_exists(&store, &key));
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        store.atomic_bytes(&path, after.as_bytes(), 0o600).unwrap();
        ChatGptConversationAdapter::reconcile_replica_intent(&store, "A", owner, id, None).unwrap();
        ChatGptConversationAdapter::reconcile_replica_intent(&store, "A", owner, id, None).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        assert!(!encrypted_vault::blob_exists(&store, &key));
        let _ = fs::remove_dir_all(home);
    }
}

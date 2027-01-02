#![forbid(unsafe_code)]

//! Pure Cross-Account Conversation Sync (`A -> B`) and Standalone Conversation Export/Import
//! Schema, Honest Continuation Grading, Deduplication, and Zero-Credential Guardrails (§9, T46–T54).
//!
//! Architectural Invariants:
//! 1. Same-product only (`source_agent_id == target_agent_id`), distinct archives (`source_archive_id != target_archive_id`).
//! 2. Conversation payloads NEVER carry tokens, cookies, refresh tokens, API keys, `SlotEnvironmentPassport`,
//!    `SessionId`, `BoundProcessToken`, or channel permits. Any payload containing credential markers is rejected.
//! 3. Target client capability determines honest grading (`verified_continuable`, `view_only`, `export_only`).
//!    Downgrading to `view_only` or `export_only` NEVER proceeds silently without explicit user acknowledgement.
//! 4. Deduplication & incremental append preserve `A`'s source conversations and `B`'s independent messages.

use crate::agent_registry::{AgentManifest, NativeCapability};
use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const CONVERSATION_BUNDLE_FORMAT_V1: &str = "agent-watch.conversation-export.v1";
pub const MAX_CONVERSATIONS_PER_BATCH: usize = 100;
pub const MAX_MESSAGES_PER_CONVERSATION: usize = 4096;
pub const MAX_BUNDLE_TEXT_BYTES: usize = 8 * 1024 * 1024;

/// Honest 5-state capability grade for importing/syncing conversations into a target product/client
/// (§9.1, R29). NEVER reports `VerifiedContinuable` merely because a file was written or lacks an
/// error lock — positive target native client continuation evidence is mandatory!
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationContinuationGrade {
    /// No safe conversation read or format conversion capability exists.
    Unsupported,
    /// Can safely read/export selected conversations, no safe local target import.
    ExportOnly,
    /// Target can reliably read/view imported conversation copies without promising continuation.
    ViewOnly,
    /// Target declares continuation capability, but positive native client compatibility evidence is not yet recorded on this host.
    PendingVerification,
    /// Target native client has verified compatibility evidence for importing and continuing dialogue.
    VerifiedContinuable,
}

impl ConversationContinuationGrade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::ExportOnly => "export_only",
            Self::ViewOnly => "view_only",
            Self::PendingVerification => "pending_verification",
            Self::VerifiedContinuable => "verified_continuable",
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Unsupported => "不支持（当前客户端无安全会话读写能力）",
            Self::ExportOnly => "仅导出（支持安全读取并导出会话文件，暂不支持原生导入）",
            Self::ViewOnly => "可查看（目标可读取对话副本，不承诺客户端原生续聊）",
            Self::PendingVerification => "待验证（已支持本地会话副本格式，目标客户端原生续聊兼容性待实机验证）",
            Self::VerifiedContinuable => "可续聊（目标原生客户端已验证支持导入并继续对话）",
        }
    }

    pub const fn allows_target_import(self) -> bool {
        matches!(
            self,
            Self::ViewOnly | Self::PendingVerification | Self::VerifiedContinuable
        )
    }
}

/// Evaluates the static capability ceiling declared by `agent` (§3.2, §9.1, R29).
/// Even when `ConversationImportContinue` is declared, static evaluation returns `PendingVerification`
/// until positive runtime client continuation evidence is supplied!
pub fn evaluate_agent_continuation_grade(agent: &AgentManifest) -> ConversationContinuationGrade {
    if agent.has_capability(NativeCapability::ConversationImportContinue) {
        ConversationContinuationGrade::PendingVerification
    } else if agent.has_capability(NativeCapability::ConversationImportView) {
        ConversationContinuationGrade::ViewOnly
    } else if agent.has_capability(NativeCapability::ConversationListExport) {
        ConversationContinuationGrade::ExportOnly
    } else {
        ConversationContinuationGrade::Unsupported
    }
}

/// Evaluates the honest runtime 5-state continuation grade by combining `AgentManifest` capability
/// declarations with positive target client compatibility evidence (§9.1, R29):
/// - `positive_client_continuation_verified == true` -> `VerifiedContinuable`
/// - `positive_client_continuation_verified == false` & `target_view_readable` -> `PendingVerification`
/// - `!target_view_readable` -> `ExportOnly` (or `Unsupported` if export isn't supported either).
pub fn evaluate_verified_continuation_grade(
    agent: &AgentManifest,
    positive_client_continuation_verified: bool,
) -> ConversationContinuationGrade {
    evaluate_five_state_continuation_grade(agent, true, positive_client_continuation_verified)
}

pub fn evaluate_five_state_continuation_grade(
    agent: &AgentManifest,
    target_view_readable: bool,
    positive_client_continuation_verified: bool,
) -> ConversationContinuationGrade {
    let can_export = agent.has_capability(NativeCapability::ConversationListExport);
    let can_view = agent.has_capability(NativeCapability::ConversationImportView);
    let can_cont = agent.has_capability(NativeCapability::ConversationImportContinue);

    if can_cont && target_view_readable {
        if positive_client_continuation_verified {
            ConversationContinuationGrade::VerifiedContinuable
        } else {
            ConversationContinuationGrade::PendingVerification
        }
    } else if (can_view || can_cont) && target_view_readable {
        ConversationContinuationGrade::ViewOnly
    } else if can_export {
        ConversationContinuationGrade::ExportOnly
    } else {
        ConversationContinuationGrade::Unsupported
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableConversationMessage {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_message_id: Option<String>,
    pub role: String,
    pub content_text: String,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    pub content_sha256: String,
}

impl PortableConversationMessage {
    pub fn new(
        message_id: impl Into<String>,
        parent_message_id: Option<String>,
        role: impl Into<String>,
        content_text: impl Into<String>,
        created_at_ms: i64,
        branch_id: Option<String>,
    ) -> Self {
        let message_id = message_id.into();
        let role = role.into();
        let content_text = content_text.into();
        let content_sha256 = sha256_hex(format!("{role}\0{content_text}").as_bytes());
        Self {
            message_id,
            parent_message_id,
            role,
            content_text,
            created_at_ms,
            branch_id,
            content_sha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableConversationRecord {
    pub source_conversation_id: String,
    pub title: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub messages: Vec<PortableConversationMessage>,
    pub record_digest: String,
}

impl PortableConversationRecord {
    pub fn build(
        source_conversation_id: impl Into<String>,
        title: impl Into<String>,
        created_at_ms: i64,
        updated_at_ms: i64,
        messages: Vec<PortableConversationMessage>,
    ) -> Self {
        let source_conversation_id = source_conversation_id.into();
        let title = title.into();
        let record_digest = compute_conversation_digest(&source_conversation_id, &messages);
        Self {
            source_conversation_id,
            title,
            created_at_ms,
            updated_at_ms,
            messages,
            record_digest,
        }
    }
}

/// Standalone portable UTF-8 JSON conversation export bundle (§9.3).
/// Strictly excludes credentials, cookies, passports, session leases, and process tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableConversationBundleV1 {
    pub schema: u32,
    pub format: String,
    pub agent_id: String,
    pub exported_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_source_archive_hint: Option<String>,
    pub conversations: Vec<PortableConversationRecord>,
}

/// Validates a `PortableConversationBundleV1` for schema, size bounds, digest integrity,
/// and strict absence of embedded credential material (§9.3, §9.4, T50, T51, T52).
pub fn validate_portable_bundle(bundle: &PortableConversationBundleV1) -> Result<()> {
    if bundle.schema != 1 || bundle.format != CONVERSATION_BUNDLE_FORMAT_V1 {
        return Err(CoreError::new(
            "unsupported_conversation_bundle_schema",
            "会话导出包版本或格式标识不受支持",
        ));
    }
    if bundle.agent_id.trim().is_empty() || bundle.agent_id.len() > 64 {
        return Err(CoreError::new(
            "invalid_conversation_agent",
            "会话导出包缺少有效的产品标识 agent_id",
        ));
    }
    if bundle.conversations.is_empty() {
        return Err(CoreError::new(
            "empty_conversation_selection",
            "未选择任何要同步或导出的对话记录",
        ));
    }
    if bundle.conversations.len() > MAX_CONVERSATIONS_PER_BATCH {
        return Err(CoreError::new(
            "conversation_batch_limit_exceeded",
            &format!("单次最多允许处理 {MAX_CONVERSATIONS_PER_BATCH} 段对话"),
        ));
    }
    if let Some(ref hint) = bundle.redacted_source_archive_hint {
        if contains_forbidden_secret_marker(hint) || hint.contains('@') {
            return Err(CoreError::new(
                "credential_material_rejected_in_conversation_payload",
                "会话包来源标识包含未脱敏邮箱或敏感凭据片段，已拒绝处理",
            ));
        }
    }

    let mut total_bytes = 0usize;
    let mut seen_conv_ids = BTreeSet::new();
    for conv in &bundle.conversations {
        if conv.source_conversation_id.trim().is_empty() || conv.source_conversation_id.len() > 256
        {
            return Err(CoreError::new(
                "invalid_conversation_id",
                "对话标识为空或超出长度限制",
            ));
        }
        if !seen_conv_ids.insert(conv.source_conversation_id.as_str()) {
            return Err(CoreError::new(
                "duplicate_conversation_id_in_bundle",
                &format!("会话包内存在重复的对话标识: {}", conv.source_conversation_id),
            ));
        }
        if conv.messages.is_empty() || conv.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
            return Err(CoreError::new(
                "invalid_conversation_message_count",
                &format!(
                    "对话 {} 的消息数量无效（须在 1..={MAX_MESSAGES_PER_CONVERSATION} 范围内）",
                    conv.source_conversation_id
                ),
            ));
        }
        for msg in &conv.messages {
            if !matches!(msg.role.as_str(), "user" | "assistant" | "system" | "tool") {
                return Err(CoreError::new(
                    "invalid_conversation_message_role",
                    &format!("不支持的消息角色类型: '{}'", msg.role),
                ));
            }
            if contains_forbidden_secret_marker(&msg.content_text) {
                return Err(CoreError::new(
                    "credential_material_rejected_in_conversation_payload",
                    "检测到对话载荷内夹带 OAuth / Session / Cookie 原始令牌字段，已阻断导入导出",
                ));
            }
            let expected_msg_hash =
                sha256_hex(format!("{}\0{}", msg.role, msg.content_text).as_bytes());
            if msg.content_sha256 != expected_msg_hash {
                return Err(CoreError::new(
                    "corrupted_conversation_bundle",
                    &format!("消息 {} 的完整性校验摘要不匹配", msg.message_id),
                ));
            }
            total_bytes = total_bytes.saturating_add(msg.content_text.len());
            if total_bytes > MAX_BUNDLE_TEXT_BYTES {
                return Err(CoreError::new(
                    "conversation_bundle_too_large",
                    "会话包总文本体积超出单次安全预算上限",
                ));
            }
        }
        let expected_digest =
            compute_conversation_digest(&conv.source_conversation_id, &conv.messages);
        if conv.record_digest != expected_digest {
            return Err(CoreError::new(
                "corrupted_conversation_bundle",
                &format!("对话 {} 的整体完整性摘要不匹配", conv.source_conversation_id),
            ));
        }
    }
    Ok(())
}

/// Explicit identity & revision expectation bound to cross-account conversation sync
/// authorization, execution, and file import mutations (R33).
/// Slot letters are UI locators only — mutations must match committed `ArchiveId`,
/// `ArchiveRevision`, `DataDomain`, and `expected_relation_revision` (`0` for initial creation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncIdentityExpectation {
    pub source_archive_id: String,
    pub source_archive_revision: u64,
    pub target_archive_id: String,
    pub target_archive_revision: u64,
    pub source_data_domain: String,
    pub target_data_domain: String,
    pub expected_relation_revision: u64,
    pub expected_policy_epoch: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OneShotGrantState {
    #[default]
    Ready,
    Claimed,
    Revoked,
    Completed,
}

/// Preview-minted, single-use one-shot manual sync confirmation token (R32).
/// Bound to exact `(operation_id, agent_id, source/target archive + revision + data_domain,
/// conversation_digests, policy_epoch, relation_revision, expires_at_ms, trigger_mode)`.
/// Cannot bypass disabled product policy, revoked/frozen relations, or disabled manual triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneShotSyncGrant {
    pub grant_id: String,
    pub operation_id: String,
    pub agent_id: String,
    pub source_slot: String,
    pub source_archive_id: String,
    pub source_archive_revision: u64,
    pub source_data_domain: String,
    pub target_slot: String,
    pub target_archive_id: String,
    pub target_archive_revision: u64,
    pub target_data_domain: String,
    /// Exact map of `source_conversation_id -> verified source record_digest`.
    pub conversation_digests: BTreeMap<String, String>,
    pub policy_epoch: u64,
    pub relation_revision: u64,
    /// Monotonic epoch bumped ONLY on direction-wide revoke/disable/freeze/archive change (R87).
    #[serde(default)]
    pub direction_epoch: u64,
    /// Per-conversation revision snapshot at grant issuance so partial revocation of Conversation 1
    /// never invalidates an unrelated `OneShotSyncGrant` for Conversation 2 (R87).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conversation_revisions: BTreeMap<String, u64>,
    pub trigger_mode: String,
    #[serde(default)]
    pub allow_degraded: bool,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    #[serde(default)]
    pub state: OneShotGrantState,
    /// Tokens consumed before execution state was stored cannot be resumed.
    #[serde(default, rename = "consumed")]
    pub legacy_consumed: bool,
}

impl OneShotSyncGrant {
    pub fn is_ready(&self) -> bool {
        !self.legacy_consumed && self.state == OneShotGrantState::Ready
    }

    pub fn revoke(&mut self) -> bool {
        if matches!(self.state, OneShotGrantState::Ready | OneShotGrantState::Claimed) {
            self.state = OneShotGrantState::Revoked;
            true
        } else {
            false
        }
    }
}

/// Persisted 4-layer directional sync authorization (`A -> B`) within a single product
/// (Chapter 2 §2.1–§2.6, R01–R12, R31–R34):
/// - Strictly unidirectional (`A -> B` never implies `B -> A`, and `A -> B` + `B -> C` never implies `A -> C`);
/// - Bound to stable `(source_archive_id, target_archive_id)` + `(source_data_domain, target_data_domain)`;
/// - Separates manual sync scope (`manual_authorized_conversation_ids`) from post-switch auto-sync
///   scope (`auto_authorized_conversation_ids`) with `scope_schema_version = 2` so manual sync NEVER
///   pollutes auto-sync scope and legacy mixed records pause auto-sync until re-confirmed (R31);
/// - Binds `authorized_policy_epoch` so disabling & re-enabling product permission never self-resumes
///   old auto-sync tasks even across crashes or vault write errors (R34);
/// - Optimistic concurrency guarded by monotonic `revision` (R09, R33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSyncRelation {
    pub agent_id: String,
    pub source_archive_id: String,
    pub target_archive_id: String,
    #[serde(default)]
    pub source_archive_revision: u64,
    #[serde(default)]
    pub target_archive_revision: u64,
    #[serde(default)]
    pub source_data_domain: String,
    #[serde(default)]
    pub target_data_domain: String,
    #[serde(default = "default_true_flag")]
    pub allow_manual_sync: bool,
    pub auto_sync_after_switch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manual_authorized_conversation_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_authorized_conversation_ids: Vec<String>,
    /// Legacy v1 mixed field retained read-only for backward deserialization; NEVER inferred into auto-sync (R31-7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_conversation_ids: Vec<String>,
    /// `2` for separated manual/auto scope saves; `< 2` indicates legacy v1 record requiring reconfirmation for auto-sync.
    #[serde(default)]
    pub scope_schema_version: u32,
    /// Product `conversation_sync_policy_epoch` at the moment this authorization was confirmed (R34).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_policy_epoch: Option<u64>,
    #[serde(default)]
    pub auto_sync_paused_reconfirm_required: bool,
    pub enabled: bool,
    pub frozen: bool,
    pub revision: u64,
    /// Monotonic epoch bumped ONLY on direction-wide revoke/disable/freeze/archive/trigger-disable change (R87).
    #[serde(default)]
    pub direction_epoch: u64,
    /// Per-conversation monotonic revision map bumped ONLY for conversations whose manual/auto scope changed (R87).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conversation_revisions: BTreeMap<String, u64>,
}

fn default_true_flag() -> bool {
    true
}

impl ConversationSyncRelation {
    pub fn validate_pair(
        source_agent_id: &str,
        source_archive_id: &str,
        target_agent_id: &str,
        target_archive_id: &str,
    ) -> Result<()> {
        if source_agent_id.trim().is_empty() || source_agent_id != target_agent_id {
            return Err(CoreError::new(
                "cross_product_sync_forbidden",
                "跨账号对话同步仅允许在同一产品的不同本地归档账号之间执行",
            ));
        }
        if source_archive_id.trim().is_empty()
            || target_archive_id.trim().is_empty()
            || source_archive_id == target_archive_id
        {
            return Err(CoreError::new(
                "same_archive_sync_invalid",
                "对话同步的来源归档与目标归档必须是同一产品下两个不同的账号",
            ));
        }
        Ok(())
    }

    /// True when this record originated from a legacy v1 mixed `authorized_conversation_ids` list
    /// whose manual vs auto scope cannot be reliably distinguished without user re-confirmation (R31-7).
    pub fn has_legacy_mixed_scope_ambiguity(&self) -> bool {
        self.scope_schema_version < 2
            && !self.authorized_conversation_ids.is_empty()
            && self.auto_authorized_conversation_ids.is_empty()
    }

    /// True when auto-sync is paused because of legacy mixed-scope ambiguity, a product-level policy
    /// disable/re-enable epoch bump (R34), or an explicit re-confirmation flag.
    pub fn is_auto_sync_paused_for_epoch(&self, current_policy_epoch: u64) -> bool {
        if self.auto_sync_paused_reconfirm_required || self.has_legacy_mixed_scope_ambiguity() {
            return true;
        }
        match self.authorized_policy_epoch {
            Some(ep) => ep != current_policy_epoch,
            None => current_policy_epoch > 0,
        }
    }

    pub fn effective_manual_ids(&self) -> BTreeSet<String> {
        if self.scope_schema_version >= 2 {
            return self
                .manual_authorized_conversation_ids
                .iter()
                .cloned()
                .collect();
        }
        let mut set: BTreeSet<String> = self
            .manual_authorized_conversation_ids
            .iter()
            .cloned()
            .collect();
        if set.is_empty() && !self.auto_sync_after_switch && !self.authorized_conversation_ids.is_empty() {
            set.extend(self.authorized_conversation_ids.iter().cloned());
        }
        set
    }

    /// Returns the explicit auto-sync conversation set ONLY; NEVER copies from `manual_authorized_conversation_ids`
    /// or legacy mixed `authorized_conversation_ids` (R31-4, R31-7).
    pub fn effective_auto_ids(&self) -> BTreeSet<String> {
        if self.has_legacy_mixed_scope_ambiguity() || self.auto_sync_paused_reconfirm_required {
            return BTreeSet::new();
        }
        self.auto_authorized_conversation_ids
            .iter()
            .cloned()
            .collect()
    }

    pub fn authorizes_manual_conversation(&self, conv_id: &str) -> bool {
        self.enabled
            && !self.frozen
            && !self.has_legacy_mixed_scope_ambiguity()
            && self.allow_manual_sync
            && self.effective_manual_ids().contains(conv_id)
    }

    pub fn authorizes_auto_conversation(&self, conv_id: &str) -> bool {
        self.authorizes_auto_conversation_at_epoch(conv_id, self.authorized_policy_epoch.unwrap_or(0))
    }

    pub fn authorizes_auto_conversation_at_epoch(
        &self,
        conv_id: &str,
        current_policy_epoch: u64,
    ) -> bool {
        self.enabled
            && !self.frozen
            && self.auto_sync_after_switch
            && !self.is_auto_sync_paused_for_epoch(current_policy_epoch)
            && self.effective_auto_ids().contains(conv_id)
    }

    pub fn conversation_revision(&self, conv_id: &str) -> u64 {
        self.conversation_revisions
            .get(conv_id)
            .copied()
            .unwrap_or(0)
    }
}

/// Immutable audit history entry for an executed conversation sync operation (§2.4, §2.6).
/// Stored separately from `ConversationSyncRelation` so sync history NEVER grants future authorization!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSyncHistoryRecord {
    pub operation_id: String,
    pub agent_id: String,
    pub source_slot: String,
    pub source_archive_id: String,
    pub target_slot: String,
    pub target_archive_id: String,
    pub trigger_mode: String,
    pub conversation_ids: Vec<String>,
    pub created_count: usize,
    pub appended_count: usize,
    pub forked_count: usize,
    pub unchanged_count: usize,
    #[serde(default)]
    pub cancelled_count: usize,
    #[serde(default)]
    pub failed_count: usize,
    #[serde(default)]
    pub pending_verification_count: usize,
    pub continuation_grade: String,
    pub status: String,
    pub executed_at_ms: i64,
}

/// Mapping record tracking `(source_archive_id, source_conversation_id) -> target_local_conversation_id`,
/// already-synced message IDs, and the last written target file digest so local edits in target B
/// are detected and forked cleanly rather than overwritten (§3.1, §9.2, T49).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSyncMappingEntry {
    pub source_archive_id: String,
    pub source_conversation_id: String,
    pub target_archive_id: String,
    pub target_local_conversation_id: String,
    pub last_record_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_target_file_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_active_target_file_digest: Option<String>,
    #[serde(default)]
    pub fork_generation: u32,
    pub synced_message_ids: BTreeSet<String>,
    pub updated_at_ms: i64,
}

/// Snapshot of target archive + active workspace state for a single mapped conversation (R46).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetConversationWorkspaceState {
    pub effective_data_domain: String,
    pub archive_digest: Option<String>,
    pub active_workspace_mounted_for_target: bool,
    pub active_identity_verified_for_target: bool,
    pub active_digest: Option<String>,
    pub supports_safe_append: bool,
    pub occupancy_conflict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PlannedConversationSyncStep {
    CreateNewInTarget {
        source_conversation_id: String,
        target_local_conversation_id: String,
        message_count: usize,
    },
    IncrementalAppendToTarget {
        source_conversation_id: String,
        target_local_conversation_id: String,
        new_messages: Vec<PortableConversationMessage>,
    },
    /// Source has no new messages while target account B modified its active or archive copy;
    /// preserve B's local edits untouched without overwriting or resetting B's file (R46).
    PreserveTargetIndependentEdits {
        source_conversation_id: String,
        target_local_conversation_id: String,
    },
    /// Target account B modified its local copy (in archive OR active live workspace) AND source A
    /// also has new messages; fork a clean branch copy so BOTH A's and B's messages are preserved (§9.2, R46).
    ForkNewBranchOnTargetConflict {
        source_conversation_id: String,
        previous_target_conversation_id: String,
        forked_target_conversation_id: String,
        message_count: usize,
    },
    AlreadyUpToDate {
        source_conversation_id: String,
        target_local_conversation_id: String,
    },
}

impl PlannedConversationSyncStep {
    /// Returns the operation and message count without serializing message bodies or local IDs.
    pub fn receipt_summary(&self) -> serde_json::Value {
        let (action, count) = match self {
            Self::CreateNewInTarget { message_count, .. } => ("create_new_in_target", *message_count),
            Self::IncrementalAppendToTarget { new_messages, .. } => ("incremental_append_to_target", new_messages.len()),
            Self::PreserveTargetIndependentEdits { .. } => ("preserve_target_independent_edits", 0),
            Self::ForkNewBranchOnTargetConflict { message_count, .. } => ("fork_new_branch_on_target_conflict", *message_count),
            Self::AlreadyUpToDate { .. } => ("already_up_to_date", 0),
        };
        serde_json::json!({"action": action, "message_count": count})
    }
}

/// Computes idempotent creation vs incremental append vs target-edit preservation vs conflict-safe
/// branch fork vs no-op across both archive and active target workspaces (§9.2, T49, R46).
pub fn plan_idempotent_conversation_sync(
    record: &PortableConversationRecord,
    target_archive_id: &str,
    existing_mapping: Option<&ConversationSyncMappingEntry>,
) -> PlannedConversationSyncStep {
    plan_idempotent_conversation_sync_with_target_state(
        record,
        target_archive_id,
        existing_mapping,
        None,
    )
}

pub fn plan_idempotent_conversation_sync_with_target_state(
    record: &PortableConversationRecord,
    target_archive_id: &str,
    existing_mapping: Option<&ConversationSyncMappingEntry>,
    observed_target_file_digest: Option<&str>,
) -> PlannedConversationSyncStep {
    let ws = TargetConversationWorkspaceState {
        effective_data_domain: String::new(),
        archive_digest: observed_target_file_digest.map(str::to_owned),
        active_workspace_mounted_for_target: false,
        active_identity_verified_for_target: true,
        active_digest: None,
        supports_safe_append: true,
        occupancy_conflict: false,
    };
    plan_idempotent_conversation_sync_with_workspace(record, target_archive_id, existing_mapping, &ws)
}

pub fn plan_idempotent_conversation_sync_with_workspace(
    record: &PortableConversationRecord,
    target_archive_id: &str,
    existing_mapping: Option<&ConversationSyncMappingEntry>,
    workspace: &TargetConversationWorkspaceState,
) -> PlannedConversationSyncStep {
    if let Some(map) = existing_mapping {
        let expected_archive = map.last_target_file_digest.as_deref();
        let expected_active = map
            .last_active_target_file_digest
            .as_deref()
            .or(expected_archive);

        let archive_diverged = match (expected_archive, workspace.archive_digest.as_deref()) {
            (Some(exp), Some(act)) => exp != act,
            _ => false,
        };
        let active_diverged = if workspace.active_workspace_mounted_for_target
            && workspace.active_identity_verified_for_target
        {
            match (expected_active, workspace.active_digest.as_deref()) {
                (Some(exp), Some(act)) => exp != act,
                (None, Some(act)) if workspace.archive_digest.as_deref() != Some(act) => true,
                _ => false,
            }
        } else {
            false
        };
        let target_diverged = archive_diverged || active_diverged;

        let source_unchanged = map.last_record_digest == record.record_digest;
        let source_prefix_intact = record.messages.get(..map.synced_message_ids.len())
            .is_some_and(|prefix| !prefix.is_empty()
                && prefix.iter().all(|message| map.synced_message_ids.contains(&message.message_id))
                && compute_conversation_digest(&record.source_conversation_id, prefix) == map.last_record_digest);

        if source_unchanged && target_diverged {
            return PlannedConversationSyncStep::PreserveTargetIndependentEdits {
                source_conversation_id: record.source_conversation_id.clone(),
                target_local_conversation_id: map.target_local_conversation_id.clone(),
            };
        }

        if source_unchanged {
            return PlannedConversationSyncStep::AlreadyUpToDate {
                source_conversation_id: record.source_conversation_id.clone(),
                target_local_conversation_id: map.target_local_conversation_id.clone(),
            };
        }

        if target_diverged || !workspace.supports_safe_append || !source_prefix_intact
            || expected_archive.is_none() || workspace.archive_digest.is_none()
            || (workspace.active_workspace_mounted_for_target
                && (!workspace.active_identity_verified_for_target || workspace.active_digest.is_none()))
        {
            let next_fork = map.fork_generation.saturating_add(1);
            let base_id = map
                .target_local_conversation_id
                .split("-fork-")
                .next()
                .unwrap_or(&map.target_local_conversation_id);
            let forked_id = format!("{base_id}-fork-{next_fork}");
            return PlannedConversationSyncStep::ForkNewBranchOnTargetConflict {
                source_conversation_id: record.source_conversation_id.clone(),
                previous_target_conversation_id: map.target_local_conversation_id.clone(),
                forked_target_conversation_id: forked_id,
                message_count: record.messages.len(),
            };
        }

        let delta: Vec<PortableConversationMessage> = record
            .messages
            .iter()
            .filter(|m| !map.synced_message_ids.contains(&m.message_id))
            .cloned()
            .collect();
        return PlannedConversationSyncStep::IncrementalAppendToTarget {
            source_conversation_id: record.source_conversation_id.clone(),
            target_local_conversation_id: map.target_local_conversation_id.clone(),
            new_messages: delta,
        };
    }

    let short_arc: String = target_archive_id
        .trim_start_matches("arc-")
        .chars()
        .take(8)
        .collect();
    let short_digest: String = record.record_digest.chars().take(10).collect();
    let target_local_id = format!("sync-{short_arc}-{short_digest}");
    PlannedConversationSyncStep::CreateNewInTarget {
        source_conversation_id: record.source_conversation_id.clone(),
        target_local_conversation_id: target_local_id,
        message_count: record.messages.len(),
    }
}

pub fn redact_archive_hint(archive_id: &str) -> String {
    let clean: String = archive_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(12)
        .collect();
    if clean.is_empty() {
        "arc-redacted".into()
    } else {
        clean
    }
}

pub fn compute_conversation_digest(
    source_conversation_id: &str,
    messages: &[PortableConversationMessage],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source_conversation_id.as_bytes());
    hasher.update([0u8]);
    for m in messages {
        hasher.update(m.message_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(m.content_sha256.as_bytes());
        hasher.update([0u8]);
    }
    let out = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn sha256_hex(bytes: &[u8]) -> String {
    let out = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in out {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn contains_forbidden_secret_marker(text: &str) -> bool {
    // Reject serialized raw auth bundles, JWT bearer headers, or Anthropic/OpenAI session keys
    // accidentally stuffed into conversation payloads (§9.3, §9.4, T50, T52).
    let markers = [
        "\"refresh_token\":",
        "\"access_token\":",
        "\"id_token\":",
        "\"sessionKey\":",
        "sk-ant-sid01-",
        "sk-ant-oat01-",
        "\"slot-bindings-v1\"",
        "\"bound_audit_token\"",
    ];
    markers.iter().any(|m| text.contains(m))
}

/// Summary row returned when listing selectable conversations in a source slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSummaryItem {
    pub conversation_id: String,
    pub title: String,
    pub message_count: usize,
    pub updated_at_ms: i64,
    pub preview_snippet: String,
    #[serde(default)]
    pub record_digest: String,
}

/// Exact regular-file identity (`lstat` dev, ino, size, mtime) bound when the user explicitly
/// confirms overwriting an existing destination file during standalone conversation export (R81).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportOverwriteTargetIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

/// User-observed source identity, per-conversation content digests, and overwrite confirmation
/// required before standalone conversation file export commits any write (W9, T51, T54, R81).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationExportSourceExpectation {
    pub source_archive_id: String,
    pub source_archive_revision: u64,
    pub source_data_domain: String,
    #[serde(default)]
    pub expected_record_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_overwrite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite_target_identity: Option<ExportOverwriteTargetIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationImportPreview {
    pub fingerprint: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOperationLedgerStatus {
    InProgress,
    PartiallyCompleted,
    PendingVerification,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOperationLedgerEntry {
    pub fingerprint: String,
    pub status: SyncOperationLedgerStatus,
    #[serde(default)]
    pub completed_conversation_ids: BTreeSet<String>,
    pub created_count: usize,
    pub appended_count: usize,
    pub forked_count: usize,
    pub unchanged_count: usize,
    pub cancelled_count: usize,
    pub failed_count: usize,
    pub pending_verification_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_start_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_start_microseconds: Option<u32>,
    pub updated_at_ms: i64,
}

/// Persistent mapping, authorization, and history document stored per product in the encrypted vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductConversationSyncDocV1 {
    pub schema: u32,
    pub agent_id: String,
    pub relations: Vec<ConversationSyncRelation>,
    pub mappings: BTreeMap<String, ConversationSyncMappingEntry>,
    #[serde(default)]
    pub completed_operations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operations_ledger: BTreeMap<String, SyncOperationLedgerEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub one_shot_grants: BTreeMap<String, OneShotSyncGrant>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub import_previews: BTreeMap<String, ConversationImportPreview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<ConversationSyncHistoryRecord>,
}

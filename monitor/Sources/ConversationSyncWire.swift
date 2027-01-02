import Foundation

struct ConversationListItemModel: Codable, Identifiable, Equatable {
    let conversation_id: String
    let title: String
    let message_count: Int
    let updated_at_ms: Int64
    let preview_snippet: String
    let record_digest: String?

    var id: String { conversation_id }
}

struct ConversationListResponseModel: Codable, Equatable {
    let status: String
    let agent_id: String
    let slot: String
    let archive_id: String?
    let archive_revision: UInt64?
    let data_domain: String?
    let conversation_sync_policy_enabled: Bool
    let conversation_sync_policy_epoch: UInt64?
    let target_continuation_grade: String
    let target_continuation_label: String
    let conversations: [ConversationListItemModel]
}

struct ConversationAuthRelationModel: Codable, Equatable {
    let agent_id: String
    let source_archive_id: String
    let target_archive_id: String
    let allow_manual_sync: Bool?
    let auto_sync_after_switch: Bool
    let manual_authorized_conversation_ids: [String]?
    let auto_authorized_conversation_ids: [String]?
    let enabled: Bool
    let frozen: Bool
    let revision: UInt64
}

struct ConversationHistoryItemModel: Codable, Equatable {
    let operation_id: String
    let trigger_mode: String
    let created_count: Int
    let appended_count: Int
    let forked_count: Int
    let unchanged_count: Int
    let cancelled_count: Int?
    let failed_count: Int?
    let pending_verification_count: Int?
    let status: String
    let executed_at_ms: Int64
}

struct ConversationAuthShowResponseModel: Codable, Equatable {
    let status: String
    let agent_id: String
    let conversation_sync_policy_enabled: Bool
    let conversation_sync_policy_epoch: UInt64?
    let source_slot: String?
    let source_archive_id: String?
    let source_archive_revision: UInt64?
    let source_data_domain: String?
    let target_slot: String?
    let target_archive_id: String?
    let target_archive_revision: UInt64?
    let target_data_domain: String?
    let target_continuation_grade: String?
    let target_continuation_label: String?
    let authorization_status: String?
    let effective_manual_conversation_ids: [String]?
    let can_preview_one_shot: Bool?
    let legacy_mixed_scope_reconfirmation_required: Bool?
    let auto_sync_paused_reconfirm_required: Bool?
    let relation: ConversationAuthRelationModel?
    let manual_authorized_conversation_ids: [String]?
    let auto_authorized_conversation_ids: [String]?
    let revision: UInt64?
    let last_execution: ConversationHistoryItemModel?
}

struct ExportOverwriteTargetIdentityModel: Codable, Equatable {
    let dev: UInt64
    let ino: UInt64
    let size: UInt64
    let mtime_sec: Int64
    let mtime_nsec: Int64

    static func probeRegularFile(atPath path: String) -> ExportOverwriteTargetIdentityModel? {
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0 else { return nil }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        return ExportOverwriteTargetIdentityModel(
            dev: UInt64(bitPattern: Int64(st.st_dev)),
            ino: st.st_ino,
            size: UInt64(max(0, st.st_size)),
            mtime_sec: Int64(st.st_mtimespec.tv_sec),
            mtime_nsec: Int64(st.st_mtimespec.tv_nsec)
        )
    }

    func toJSONDictionary() -> [String: Any] {
        [
            "dev": dev,
            "ino": ino,
            "size": size,
            "mtime_sec": mtime_sec,
            "mtime_nsec": mtime_nsec
        ]
    }
}

/// Pure wire-payload builder for cross-account conversation sync requests (R31, R32, R33, R47, R78, R81).
/// Exposed as deterministic functions so protocol tests can verify exact Swift -> Rust wire JSON
/// without any set merging or missing identity/revision fields!
enum ConversationSyncRequestBuilder {
    static func buildIdentityExpectationFields(from authMeta: ConversationAuthShowResponseModel?) -> [String: Any] {
        var fields: [String: Any] = [:]
        if let revision = authMeta?.revision { fields["expected_revision"] = revision }
        if let epoch = authMeta?.conversation_sync_policy_epoch { fields["expected_policy_epoch"] = epoch }
        if let srcArc = authMeta?.source_archive_id, !srcArc.isEmpty,
           let dstArc = authMeta?.target_archive_id, !dstArc.isEmpty {
            fields["source_archive_id"] = srcArc
            fields["source_archive_revision"] = authMeta?.source_archive_revision ?? UInt64(0)
            fields["source_data_domain"] = authMeta?.source_data_domain ?? ""
            fields["target_archive_id"] = dstArc
            fields["target_archive_revision"] = authMeta?.target_archive_revision ?? UInt64(0)
            fields["target_data_domain"] = authMeta?.target_data_domain ?? ""
        }
        return fields
    }

    /// Builds `conversation auth-save` payload preserving `manualSelectedIds` and `autoSelectedIds`
    /// as completely independent sets — NEVER taking `Set.union` and NEVER copying one set into the other (R31)!
    static func buildAuthSavePayload(
        directionEnabled: Bool,
        allowManualSync: Bool,
        autoSyncAfterSwitch: Bool,
        manualSelectedIds: Set<String>,
        autoSelectedIds: Set<String>,
        authMeta: ConversationAuthShowResponseModel?
    ) -> [String: Any] {
        var payload: [String: Any] = [
            "enabled": directionEnabled,
            "allow_manual_sync": allowManualSync,
            "auto_sync_after_switch": autoSyncAfterSwitch,
            "manual_conversation_ids": Array(manualSelectedIds).sorted(),
            "auto_conversation_ids": Array(autoSelectedIds).sorted()
        ]
        for (k, v) in buildIdentityExpectationFields(from: authMeta) {
            payload[k] = v
        }
        return payload
    }

    static func buildAuthRevokePayload(
        specificConversationIds: [String] = [],
        authMeta: ConversationAuthShowResponseModel?
    ) -> [String: Any] {
        var payload = buildIdentityExpectationFields(from: authMeta)
        if !specificConversationIds.isEmpty {
            payload["conversation_ids"] = specificConversationIds.sorted()
        }
        return payload
    }

    static func buildManualSyncPayload(
        operationId: String,
        manualSelectedIds: Set<String>,
        allowDegradedMode: Bool,
        oneShotGrantId: String?,
        authMeta: ConversationAuthShowResponseModel?
    ) -> [String: Any] {
        var payload: [String: Any] = [
            "operation_id": operationId,
            "conversation_ids": Array(manualSelectedIds).sorted(),
            "allow_degraded": allowDegradedMode
        ]
        if let gid = oneShotGrantId, !gid.isEmpty {
            payload["one_shot_grant_id"] = gid
        }
        for (k, v) in buildIdentityExpectationFields(from: authMeta) {
            payload[k] = v
        }
        return payload
    }

    static func buildExportPayload(
        exportSelectedIds: Set<String>,
        listMeta: ConversationListResponseModel?,
        confirmedOverwriteTarget: ExportOverwriteTargetIdentityModel? = nil
    ) -> [String: Any] {
        let sortedIds = Array(exportSelectedIds).sorted()
        var digests: [String: String] = [:]
        if let conversations = listMeta?.conversations {
            for item in conversations where exportSelectedIds.contains(item.conversation_id) {
                if let digest = item.record_digest, !digest.isEmpty {
                    digests[item.conversation_id] = digest
                }
            }
        }
        var payload: [String: Any] = [
            "conversation_ids": sortedIds,
            "expected_record_digests": digests,
            "allow_overwrite": confirmedOverwriteTarget != nil
        ]
        if let confirmedOverwriteTarget {
            payload["overwrite_target_identity"] = confirmedOverwriteTarget.toJSONDictionary()
        }
        if let arc = listMeta?.archive_id, !arc.isEmpty {
            payload["source_archive_id"] = arc
        }
        if let rev = listMeta?.archive_revision, rev > 0 {
            payload["source_archive_revision"] = rev
        }
        if let domain = listMeta?.data_domain, !domain.isEmpty {
            payload["source_data_domain"] = domain
        }
        return payload
    }

    static func buildImportPayload(
        operationId: String,
        allowDegradedMode: Bool,
        targetArchiveId: String,
        targetArchiveRevision: UInt64,
        targetDataDomain: String,
        policyEpoch: UInt64,
        previewId: String? = nil
    ) -> [String: Any] {
        var payload: [String: Any] = [
            "operation_id": operationId,
            "allow_degraded": allowDegradedMode,
            "target_archive_id": targetArchiveId,
            "target_archive_revision": targetArchiveRevision,
            "target_data_domain": targetDataDomain,
            "expected_policy_epoch": policyEpoch
        ]
        if let previewId { payload["preview_id"] = previewId }
        return payload
    }
}

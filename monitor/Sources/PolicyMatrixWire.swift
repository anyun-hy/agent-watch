import Foundation

// MARK: - Pure Wire Codable Models for Two-Axis Policy Matrix Preview & Commit (R76, R77, R82)

enum MatrixValue: Codable, Equatable, Hashable {
    case bool(Bool)
    case text(String)
    case int(Int64)

    var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    var stringValue: String? {
        if case .text(let s) = self { return s }
        return nil
    }

    var intValue: Int64? {
        if case .int(let n) = self { return n }
        return nil
    }

    var displayLabel: String {
        switch self {
        case .bool(let b):
            return b ? "✓ 开启" : "关"
        case .text(let s):
            switch s {
            case "force": return "强退"
            case "close": return "正常退出"
            case "warn": return "仅告警"
            default: return s
            }
        case .int(let n):
            return "\(n)"
        }
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? c.decode(Int64.self) {
            self = .int(n)
        } else if let s = try? c.decode(String.self) {
            self = .text(s)
        } else {
            throw DecodingError.typeMismatch(
                MatrixValue.self,
                .init(codingPath: decoder.codingPath, debugDescription: "Unsupported MatrixValue")
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .bool(let b): try c.encode(b)
        case .text(let s): try c.encode(s)
        case .int(let n): try c.encode(n)
        }
    }

    func toFoundationObject() -> Any {
        switch self {
        case .bool(let b): return b
        case .text(let s): return s
        case .int(let n): return n
        }
    }
}

struct MatrixCellPatchPayload: Codable, Equatable, Identifiable {
    let agent_id: String
    let policy_id: String
    let value: MatrixValue

    var id: String { "\(agent_id):\(policy_id)" }
}

enum MatrixEditScopePayload: Codable, Equatable {
    case cells([MatrixCellPatchPayload])
    case rowBatch(policyId: String, agentIds: [String], value: MatrixValue)
    case columnPreset(agentId: String, presetId: String)

    private enum CodingKeys: String, CodingKey {
        case kind
        case patches
        case policy_id
        case agent_ids
        case value
        case agent_id
        case preset_id
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .cells(let patches):
            try c.encode("cells", forKey: .kind)
            try c.encode(patches, forKey: .patches)
        case .rowBatch(let policyId, let agentIds, let value):
            try c.encode("row_batch", forKey: .kind)
            try c.encode(policyId, forKey: .policy_id)
            try c.encode(agentIds, forKey: .agent_ids)
            try c.encode(value, forKey: .value)
        case .columnPreset(let agentId, let presetId):
            try c.encode("column_preset", forKey: .kind)
            try c.encode(agentId, forKey: .agent_id)
            try c.encode(presetId, forKey: .preset_id)
        }
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "cells":
            self = .cells(try c.decode([MatrixCellPatchPayload].self, forKey: .patches))
        case "row_batch":
            self = .rowBatch(
                policyId: try c.decode(String.self, forKey: .policy_id),
                agentIds: try c.decode([String].self, forKey: .agent_ids),
                value: try c.decode(MatrixValue.self, forKey: .value)
            )
        case "column_preset":
            self = .columnPreset(
                agentId: try c.decode(String.self, forKey: .agent_id),
                presetId: try c.decode(String.self, forKey: .preset_id)
            )
        default:
            throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown scope kind")
        }
    }
}

struct MatrixEditPreviewRequestPayload: Codable {
    let expected_catalog_revision: String?
    let expected_revision: UInt64?
    let scope: MatrixEditScopePayload
}

struct MatrixCellDiffPayload: Codable, Equatable, Identifiable {
    let agent_id: String
    let policy_id: String
    let old_value: MatrixValue?
    let effective_old_value: MatrixValue?
    let new_value: MatrixValue
    let affected_clients: [String]
    let requires_confirmation: Bool
    let closes_existing_protection: Bool

    var id: String { "\(agent_id):\(policy_id)" }
}

struct MatrixExcludedTargetPayload: Codable, Equatable, Identifiable {
    let agent_id: String
    let policy_id: String
    let status: String
    let reason_code: String

    var id: String { "\(agent_id):\(policy_id)" }
}

struct MatrixEditPreviewPayload: Codable, Equatable {
    let catalog_revision: String
    let base_revision: UInt64
    let proposal_digest: String
    let changes: [MatrixCellDiffPayload]
    let unchanged: [MatrixCellPatchPayload]
    let excluded: [MatrixExcludedTargetPayload]
    let uncovered_policies: [String]
    let closing_protections: [String]
    let required_force_confirmations: [String]
}

struct MatrixEditCommitRequestPayload: Codable {
    let expected_catalog_revision: String
    let expected_revision: UInt64
    let expected_proposal_digest: String?
    let scope: MatrixEditScopePayload
    let confirmed_force_cells: [String]
}

struct MatrixEditCommitReceiptPayload: Codable, Equatable {
    let catalog_revision: String
    let saved_revision: UInt64
    let noop: Bool
    let applied_changes: [MatrixCellDiffPayload]
    let affected_agents: [String]
}

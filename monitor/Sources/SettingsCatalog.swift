import Foundation

struct FlagSetting: Hashable {
    let key: String
}

struct TextSetting: Hashable {
    let key: String
}

struct ChoiceSetting: Hashable {
    let key: String
    let fallback: String
}

enum Setting {
    static let enabled = FlagSetting(key: "enabled")
    static let guardEnabled = FlagSetting(key: "guard_enabled")
    static let timezoneWatchdog = FlagSetting(key: "timezone_watchdog")
    static let autoUpdate = FlagSetting(key: "auto_update")
    static let returnToOverview = FlagSetting(key: "return_to_overview_after_launch")
    static let requireIPv6Off = FlagSetting(key: "require_ipv6_off")
    static let requireEnglish = FlagSetting(key: "require_english")
    static let requireDNS = FlagSetting(key: "require_dns")
    static let requireStun = FlagSetting(key: "require_stun")
    static let requirePinnedRules = FlagSetting(key: "require_pinned_rules")
    static let requireLocationOff = FlagSetting(key: "require_location_off")
    static let requireBrowserLocationOff = FlagSetting(key: "require_browser_location_off")
    static let gptRequireIPv6Off = FlagSetting(key: "gpt_require_ipv6_off")
    static let gptRequireDNS = FlagSetting(key: "gpt_require_dns")
    static let gptRequireStun = FlagSetting(key: "gpt_require_stun")
    static let gptRequirePinnedRules = FlagSetting(key: "gpt_require_pinned_rules")
    static let gptRequireLocationOff = FlagSetting(key: "gpt_require_location_off")
    static let gptRequireBrowserLocationOff = FlagSetting(key: "gpt_require_browser_location_off")
    static let agyRequireIPv6Off = FlagSetting(key: "agy_require_ipv6_off")
    static let agyRequireDNS = FlagSetting(key: "agy_require_dns")
    static let agyRequireStun = FlagSetting(key: "agy_require_stun")
    static let agyRequirePinnedRules = FlagSetting(key: "agy_require_pinned_rules")
    static let agyRequireLocationOff = FlagSetting(key: "agy_require_location_off")
    static let agyRequireBrowserLocationOff = FlagSetting(key: "agy_require_browser_location_off")
    static let requireResidentialASN = FlagSetting(key: "require_residential_asn")
    static let updateURL = TextSetting(key: "update_url")
    static let updatePublicKey = TextSetting(key: "update_public_key")
    static let country = TextSetting(key: "country")
    static let locale = TextSetting(key: "locale")
    static let networkBackend = ChoiceSetting(key: "network_backend", fallback: "pf_kernel")
    static let pfLanPolicy = ChoiceSetting(key: "pf_lan_policy", fallback: "ssh_only")
    static let pfKeepWindowsOnCutoff = FlagSetting(key: "pf_keep_windows_on_cutoff")
}

enum BackgroundServiceCatalog {
    struct Descriptor {
        let symbol: String
        let toggle: FlagSetting?
        let enableTitle: String
        let disableTitle: String
        let syncTitle: String
        let note: String?
        let requiresEnabled: Bool
        let requiresSource: Bool
    }
    static let byID: [String: Descriptor] = [
        "guard": .init(
            symbol: "shield.lefthalf.filled", toggle: Setting.guardEnabled,
            enableTitle: "启用保护", disableTitle: "预览停用保护", syncTitle: "预览同步后台状态",
            note: nil, requiresEnabled: true, requiresSource: false),
        "watchdog": .init(
            symbol: "clock.badge.checkmark", toggle: Setting.timezoneWatchdog,
            enableTitle: "预览启用", disableTitle: "预览停用", syncTitle: "预览同步后台状态",
            note: nil, requiresEnabled: false, requiresSource: false),
        "updater": .init(
            symbol: "arrow.down.circle", toggle: Setting.autoUpdate,
            enableTitle: "预览启用", disableTitle: "预览停用", syncTitle: "预览同步后台状态",
            note: nil, requiresEnabled: false, requiresSource: true),
        "original": .init(
            symbol: "link", toggle: nil,
            enableTitle: "", disableTitle: "", syncTitle: "",
            note: "原版独立管理，与 Agent Watch 保持并行", requiresEnabled: false, requiresSource: false),
    ]
    static func descriptor(_ id: String) -> Descriptor {
        byID[id] ?? .init(symbol: "shield.lefthalf.filled", toggle: nil,
                          enableTitle: "", disableTitle: "", syncTitle: "",
                          note: nil, requiresEnabled: false, requiresSource: false)
    }
}

// MARK: - Two-Axis Microkernel Policy Matrix & Proposal Models (Single `(AgentId, PolicyId)` Source)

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

struct MatrixFeatureApplicability: Codable, Equatable {
    let status: String
    let affected_clients: [String]?
    let reason_code: String?

    var summaryBadgeText: String {
        switch status {
        case "supported": return "支持"
        case "required": return "必需"
        case "per_account_verified": return "按账号核验"
        case "warn_only": return "仅告警"
        case "unsupported": return "不支持"
        default: return "不适用"
        }
    }
}

struct MatrixCellApplicability: Codable, Equatable {
    let status: String
    let affected_clients: [String]?
    let missing_clients: [String]?
    let reason_code: String?
    let allowed_values: [String]?

    var isEditable: Bool {
        status == "supported" || status == "partially_supported"
    }

    var isPartial: Bool {
        status == "partially_supported"
    }

    var nonEditableLabel: String {
        switch status {
        case "unsupported": return "不支持"
        default: return "—"
        }
    }

    var localizedReason: String {
        switch reason_code ?? "" {
        case "agent_has_no_account_subsystem":
            return "该产品无多账号归档能力"
        case "agent_lacks_dual_desktop_and_cli_roles":
            return "该产品不同时具备桌面端与 CLI 双角色"
        case "no_client_matches_applicable_role":
            return "客户端角色不适用此项规则"
        case "native_capability_not_provided":
            return "当前客户端原生适配未提供该能力"
        case "partial_client_capability_coverage":
            let affected = (affected_clients ?? []).joined(separator: ", ")
            let missing = (missing_clients ?? []).joined(separator: ", ")
            return "部分客户端支持（适用: \(affected)；未覆盖: \(missing)）"
        case "client_warn_only_no_process_termination":
            return "该客户端仅支持告警，不执行受管进程退出"
        default:
            return reason_code ?? "当前产品不适用此配置项"
        }
    }
}

struct MatrixProjectedClientMeta: Codable, Equatable, Identifiable {
    let client_id: String
    let role: String
    let role_label: String
    let launch_target: String?
    let shared_data_domain: String?

    var id: String { client_id }
}

struct MatrixProjectedAgentMeta: Codable, Equatable, Identifiable {
    let agent_id: String
    let display_name: String
    let icon_key: String
    let supports_accounts: Bool
    let clients: [MatrixProjectedClientMeta]
    let feature_applicability: [String: MatrixFeatureApplicability]

    var id: String { agent_id }

    var monitoredProduct: MonitoredProduct? {
        switch agent_id {
        case "claude": return .claude
        case "chatgpt", "openai": return .openAI
        case "antigravity": return .antigravity
        default: return nil
        }
    }
}

struct MatrixProjectedPolicyRowMeta: Codable, Equatable, Identifiable {
    let policy_id: String
    let feature_id: String
    let group: String
    let title: String
    let detail: String
    let symbol: String
    let domain_kind: String
    let enum_choices: [String]
    let confirm_required_values: [String]

    var id: String { policy_id }
}

struct MatrixProjectedPresetMeta: Codable, Equatable, Identifiable {
    let preset_id: String
    let title: String
    let summary: String
    let symbol: String
    let suggested_risk_action: String

    var id: String { preset_id }
}

struct MatrixProjectedCell: Codable, Equatable {
    let selection_state: String
    let stored_value: MatrixValue?
    let effective_value: MatrixValue?
    let force_confirmed: Bool
    let applicability: MatrixCellApplicability
}

struct PolicyMatrixProjectionCodable: Codable, Equatable {
    let catalog_revision: String
    let saved_revision: UInt64
    let schema: UInt32
    let matrix_authoritative: Bool
    let agents: [MatrixProjectedAgentMeta]
    let policies: [MatrixProjectedPolicyRowMeta]
    let presets: [MatrixProjectedPresetMeta]
    let cells: [String: [String: MatrixProjectedCell]]

    static func unverifiedPending() -> PolicyMatrixProjectionCodable {
        PolicyMatrixProjectionCodable(
            catalog_revision: GeneratedPolicyCatalog.catalogRevision,
            saved_revision: 0,
            schema: 4,
            matrix_authoritative: false,
            agents: [],
            policies: [],
            presets: [],
            cells: [:]
        )
    }

    /// UI_REVIEW / isolated fixture projection ONLY: reads explicit `policy_cells` from fixture
    /// dictionary without computing any product-name default rules in Swift (§2.1, §10.2).
    static func uiReviewFixture(settings: [String: Any]) -> PolicyMatrixProjectionCodable {
        let rawRev = (settings["revision"] as? NSNumber)?.uint64Value ?? 1
        let rawSchema = (settings["schema"] as? NSNumber)?.uint32Value ?? 4
        let storedCells = settings["policy_cells"] as? [String: [String: Any]] ?? [:]

        let agents: [MatrixProjectedAgentMeta] = GeneratedPolicyCatalog.agents.map { ag in
            let clients = ag.clients.map { cl in
                MatrixProjectedClientMeta(
                    client_id: cl.clientId,
                    role: cl.role,
                    role_label: cl.roleLabel,
                    launchTargetCompat: cl.launchTarget,
                    sharedDataDomainCompat: cl.sharedDataDomain
                )
            }
            var featMap: [String: MatrixFeatureApplicability] = [:]
            for ft in GeneratedPolicyCatalog.features {
                let status: String
                if !ag.supportsAccounts && ["vault_and_recovery", "account_switching", "account_environment", "controlled_browser", "conversation_sync"].contains(ft.featureId) {
                    status = "not_applicable"
                } else if ft.supportMode == "mandatory_when_applicable" {
                    status = "required"
                } else if ft.supportMode == "per_account_verified" {
                    status = "per_account_verified"
                } else {
                    status = "supported"
                }
                featMap[ft.featureId] = MatrixFeatureApplicability(
                    status: status,
                    affected_clients: ag.clients.map(\.clientId),
                    reason_code: nil
                )
            }
            return MatrixProjectedAgentMeta(
                agent_id: ag.id,
                display_name: ag.displayName,
                icon_key: ag.iconKey,
                supports_accounts: ag.supportsAccounts,
                clients: clients,
                feature_applicability: featMap
            )
        }

        let policies: [MatrixProjectedPolicyRowMeta] = GeneratedPolicyCatalog.policyRows.map { pr in
            MatrixProjectedPolicyRowMeta(
                policy_id: pr.policyId,
                feature_id: pr.featureId,
                group: pr.group,
                title: pr.title,
                detail: pr.detail,
                symbol: pr.symbol,
                domain_kind: pr.domainKind,
                enum_choices: pr.enumChoices,
                confirm_required_values: pr.confirmRequiredValues
            )
        }

        let presets: [MatrixProjectedPresetMeta] = GeneratedPolicyCatalog.presets.map { ps in
            MatrixProjectedPresetMeta(
                preset_id: ps.presetId,
                title: ps.title,
                summary: ps.summary,
                symbol: ps.symbol,
                suggested_risk_action: ps.suggestedRiskAction
            )
        }

        var cells: [String: [String: MatrixProjectedCell]] = [:]
        for ag in GeneratedPolicyCatalog.agents {
            var agCells: [String: MatrixProjectedCell] = [:]
            let agStored = storedCells[ag.id] ?? [:]
            let hasGui = ag.clients.contains { $0.role == "desktop" || $0.role == "ide" }
            let hasCli = ag.clients.contains { $0.role == "cli" }
            for pr in GeneratedPolicyCatalog.policyRows {
                let editable = !(!ag.supportsAccounts && ["require_exit_on_switch", "require_same_account", "conversation_sync"].contains(pr.policyId))
                    && !(pr.policyId == "require_same_account" && !(hasGui && hasCli))
                let app = MatrixCellApplicability(
                    status: editable ? "supported" : "not_applicable",
                    affected_clients: editable ? ag.clients.map(\.clientId) : nil,
                    missing_clients: nil,
                    reason_code: editable ? nil : "not_applicable",
                    allowed_values: pr.enumChoices.isEmpty ? nil : pr.enumChoices
                )
                let parsedStored = Self.parseMatrixValue(agStored[pr.policyId])
                let defaultUnset: MatrixValue = pr.domainKind == "enum" ? .text("close") : .bool(pr.policyId == "require_exit_on_switch")
                let eff = editable ? (parsedStored ?? defaultUnset) : nil
                agCells[pr.policyId] = MatrixProjectedCell(
                    selection_state: editable ? (parsedStored != nil ? "set" : "unset") : "not_applicable",
                    stored_value: parsedStored,
                    effective_value: eff,
                    force_confirmed: eff?.stringValue == "force",
                    applicability: app
                )
            }
            cells[ag.id] = agCells
        }

        return PolicyMatrixProjectionCodable(
            catalog_revision: GeneratedPolicyCatalog.catalogRevision,
            saved_revision: rawRev,
            schema: rawSchema,
            matrix_authoritative: true,
            agents: agents,
            policies: policies,
            presets: presets,
            cells: cells
        )
    }

    private static func parseMatrixValue(_ raw: Any?) -> MatrixValue? {
        if let num = raw as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return .bool(num.boolValue)
            }
            return .int(num.int64Value)
        }
        if let s = raw as? String {
            return .text(s)
        }
        return nil
    }
}

private extension MatrixProjectedClientMeta {
    init(
        client_id: String,
        role: String,
        role_label: String,
        launchTargetCompat: String?,
        sharedDataDomainCompat: String?
    ) {
        self.client_id = client_id
        self.role = role
        self.role_label = role_label
        self.launch_target = launchTargetCompat
        self.shared_data_domain = sharedDataDomainCompat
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

struct MatrixPendingProposal: Identifiable, Equatable {
    let id = UUID()
    let title: String
    let subtitle: String
    let scope: MatrixEditScopePayload
    let preview: MatrixEditPreviewPayload
}

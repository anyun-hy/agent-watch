// Generated from crates/watch-core/src/{policy,agent_registry,microkernel_catalog}.rs.
// Do not edit. Run: python3 tools/generate-ai-policy-swift.py --write
// The Rust two-axis catalog owns AgentManifests, FeatureDeclarations, PolicyRows, and Presets.

struct GeneratedPolicyCriterion {
    let id: String
    let fallback: String
}

struct GeneratedPolicyFamily {
    let id: String
    let keyPrefix: String
    let criteria: [GeneratedPolicyCriterion]
    let actions: [String]
    let defaultAction: String
}

struct GeneratedAgentClientSpec: Equatable {
    let clientId: String
    let aliases: [String]
    let role: String
    let roleLabel: String
    let launchTarget: String?
    let bundleId: String?
    let cliName: String?
    let sharedDataDomain: String?
    let webOrigin: String?
    let capabilities: [String]
}

struct GeneratedAgentManifestSpec: Equatable {
    let id: String
    let displayName: String
    let iconKey: String
    let aliases: [String]
    let supportsAccounts: Bool
    let fingerprintBadgeLabel: String
    let legacyPolicyFamily: String?
    let legacyConfigPrefix: String?
    let clients: [GeneratedAgentClientSpec]
}

struct GeneratedFeatureSpec: Equatable {
    let featureId: String
    let version: String
    let title: String
    let ownerService: String
    let supportMode: String
    let phases: [String]
    let dependsOnFeatures: [String]
    let policyIds: [String]
}

struct GeneratedPolicyRowSpec: Equatable {
    let policyId: String
    let featureId: String
    let legacyFlagSuffix: String?
    let riskCriterionId: String?
    let group: String
    let title: String
    let detail: String
    let symbol: String
    let domainKind: String
    let enumChoices: [String]
    let confirmRequiredValues: [String]
}

struct GeneratedPresetSwitchSuggestion: Equatable {
    let policyId: String
    let suggestedValue: Bool
}

struct GeneratedPresetSpec: Equatable {
    let presetId: String
    let title: String
    let summary: String
    let symbol: String
    let suggestions: [GeneratedPresetSwitchSuggestion]
    let suggestedRiskAction: String
}

struct GeneratedOnboardingPresetHint: Equatable {
    let agentId: String
    let recommendedPresetId: String
}

enum GeneratedPolicyCatalog {
    static let catalogRevision: String = "cat-v1-4be102fc502054c245263356"

    static let families: [GeneratedPolicyFamily] = [
        .init(
            id: "claude", keyPrefix: "claude",
            criteria: [
                .init(id: "ip", fallback: "force"),
                .init(id: "cn", fallback: "force"),
                .init(id: "dns", fallback: "force"),
                .init(id: "webrtc", fallback: "force"),
                .init(id: "session", fallback: "close"),
            ],
            actions: ["force", "close", "warn"],
            defaultAction: "force"
        ),
        .init(
            id: "openai", keyPrefix: "gpt",
            criteria: [
                .init(id: "ip", fallback: "close"),
                .init(id: "cn", fallback: "close"),
                .init(id: "dns", fallback: "close"),
                .init(id: "webrtc", fallback: "close"),
                .init(id: "session", fallback: "close"),
            ],
            actions: ["force", "close", "warn"],
            defaultAction: "close"
        ),
        .init(
            id: "antigravity", keyPrefix: "agy",
            criteria: [
                .init(id: "ip", fallback: "close"),
                .init(id: "cn", fallback: "close"),
                .init(id: "dns", fallback: "close"),
                .init(id: "webrtc", fallback: "close"),
                .init(id: "session", fallback: "close"),
            ],
            actions: ["force", "close", "warn"],
            defaultAction: "close"
        ),
    ]

    static let agents: [GeneratedAgentManifestSpec] = [
        .init(
            id: "claude",
            displayName: "Claude",
            iconKey: "claude",
            aliases: [],
            supportsAccounts: true,
            fingerprintBadgeLabel: "ant-did",
            legacyPolicyFamily: "claude",
            legacyConfigPrefix: "claude",
            clients: [
                .init(
                    clientId: "desktop",
                    aliases: ["claude", "claude_desktop"],
                    role: "desktop",
                    roleLabel: "Claude Desktop",
                    launchTarget: "claude-desktop",
                    bundleId: "com.anthropic.claudefordesktop",
                    cliName: nil,
                    sharedDataDomain: "claude_desktop_profile",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "external_tool_coexistence"]
                ),
                .init(
                    clientId: "cli",
                    aliases: ["claude_cli"],
                    role: "cli",
                    roleLabel: "Claude Code CLI",
                    launchTarget: "claude-cli",
                    bundleId: nil,
                    cliName: "claude",
                    sharedDataDomain: "claude_cli_slot_bucket",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "isolated_concurrent_cli", "cli_only_auth_reset", "external_tool_coexistence", "conversation_list_export", "conversation_import_view", "conversation_import_continue"]
                ),
                .init(
                    clientId: "web",
                    aliases: ["claude_web"],
                    role: "web",
                    roleLabel: "Claude Isolated Web",
                    launchTarget: nil,
                    bundleId: nil,
                    cliName: nil,
                    sharedDataDomain: nil,
                    webOrigin: "https://claude.ai",
                    capabilities: ["process_identity", "controlled_web_container"]
                ),
            ]
        ),
        .init(
            id: "chatgpt",
            displayName: "ChatGPT / Codex",
            iconKey: "chatgpt",
            aliases: ["openai", "gpt", "codex"],
            supportsAccounts: true,
            fingerprintBadgeLabel: "inst",
            legacyPolicyFamily: "openai",
            legacyConfigPrefix: "gpt",
            clients: [
                .init(
                    clientId: "chatgpt_desktop",
                    aliases: ["chatgpt"],
                    role: "desktop",
                    roleLabel: "ChatGPT Desktop",
                    launchTarget: "chatgpt-desktop",
                    bundleId: "com.openai.chat",
                    cliName: nil,
                    sharedDataDomain: "codex_shared_home",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "account_token_json_import", "conversation_list_export"]
                ),
                .init(
                    clientId: "codex_desktop",
                    aliases: ["codex_app"],
                    role: "desktop",
                    roleLabel: "Codex Desktop",
                    launchTarget: "codex-desktop",
                    bundleId: "com.openai.codex",
                    cliName: nil,
                    sharedDataDomain: "codex_shared_home",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "account_token_json_import", "conversation_list_export", "conversation_import_view", "conversation_import_continue"]
                ),
                .init(
                    clientId: "cli",
                    aliases: ["codex_cli"],
                    role: "cli",
                    roleLabel: "Codex CLI",
                    launchTarget: "codex-cli",
                    bundleId: nil,
                    cliName: "codex",
                    sharedDataDomain: "codex_shared_home",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "account_token_json_import", "conversation_list_export", "conversation_import_view", "conversation_import_continue"]
                ),
                .init(
                    clientId: "web",
                    aliases: ["chatgpt_web"],
                    role: "web",
                    roleLabel: "ChatGPT Isolated Web",
                    launchTarget: nil,
                    bundleId: nil,
                    cliName: nil,
                    sharedDataDomain: nil,
                    webOrigin: "https://chatgpt.com",
                    capabilities: ["process_identity", "controlled_web_container"]
                ),
            ]
        ),
        .init(
            id: "antigravity",
            displayName: "Antigravity",
            iconKey: "antigravity",
            aliases: ["agy"],
            supportsAccounts: true,
            fingerprintBadgeLabel: "mach-id",
            legacyPolicyFamily: "antigravity",
            legacyConfigPrefix: "agy",
            clients: [
                .init(
                    clientId: "desktop",
                    aliases: ["antigravity", "antigravity_desktop"],
                    role: "desktop",
                    roleLabel: "Antigravity",
                    launchTarget: "antigravity-desktop",
                    bundleId: "com.google.antigravity",
                    cliName: nil,
                    sharedDataDomain: "antigravity_vscdb",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "account_o_auth_interactive", "account_token_json_import", "account_hot_reload", "external_tool_coexistence", "conversation_list_export"]
                ),
                .init(
                    clientId: "ide",
                    aliases: ["antigravity_ide"],
                    role: "ide",
                    roleLabel: "Antigravity IDE",
                    launchTarget: "antigravity-ide",
                    bundleId: "com.google.antigravity-ide",
                    cliName: nil,
                    sharedDataDomain: "antigravity_ide_vscdb",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "account_o_auth_interactive", "account_token_json_import", "account_hot_reload", "external_tool_coexistence"]
                ),
                .init(
                    clientId: "cli",
                    aliases: ["antigravity_cli", "agy_cli"],
                    role: "cli",
                    roleLabel: "agy CLI",
                    launchTarget: "antigravity-cli",
                    bundleId: nil,
                    cliName: "agy",
                    sharedDataDomain: "antigravity_cli_profile",
                    webOrigin: nil,
                    capabilities: ["process_identity", "supervised_process_termination", "version_probe", "client_language_fact", "account_live_observe", "account_archive_read_write", "isolated_concurrent_cli"]
                ),
                .init(
                    clientId: "web",
                    aliases: ["antigravity_web"],
                    role: "web",
                    roleLabel: "Antigravity OAuth Isolated Web",
                    launchTarget: nil,
                    bundleId: nil,
                    cliName: nil,
                    sharedDataDomain: nil,
                    webOrigin: "https://accounts.google.com",
                    capabilities: ["process_identity", "controlled_web_container"]
                ),
            ]
        ),
    ]

    static let features: [GeneratedFeatureSpec] = [
        .init(
            featureId: "process_discovery",
            version: "1.0.0",
            title: "进程识别与外部纳管",
            ownerService: "target_discovery",
            supportMode: "standard",
            phases: ["register", "match", "preflight", "launch", "runtime", "exit"],
            dependsOnFeatures: [],
            policyIds: ["strict_heartbeat", "confirm_new_version", "adopt_external"]
        ),
        .init(
            featureId: "vault_and_recovery",
            version: "1.0.0",
            title: "归档加密与事务恢复",
            ownerService: "encrypted_vault",
            supportMode: "mandatory_when_applicable",
            phases: ["register", "match", "switch", "recover", "retire"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: []
        ),
        .init(
            featureId: "account_switching",
            version: "1.0.0",
            title: "账号切换",
            ownerService: "account_engine",
            supportMode: "standard",
            phases: ["register", "match", "configure", "preflight", "switch", "recover", "exit"],
            dependsOnFeatures: ["process_discovery", "vault_and_recovery"],
            policyIds: ["require_exit_on_switch", "require_same_account"]
        ),
        .init(
            featureId: "account_environment",
            version: "1.0.0",
            title: "账号独立环境",
            ownerService: "slot_passport_store",
            supportMode: "standard",
            phases: ["register", "match", "preflight", "launch", "runtime", "switch", "recover"],
            dependsOnFeatures: ["account_switching"],
            policyIds: []
        ),
        .init(
            featureId: "controlled_browser",
            version: "1.0.0",
            title: "隔离浏览器与目录托管",
            ownerService: "controlled_browser",
            supportMode: "standard",
            phases: ["register", "match", "launch", "runtime", "switch", "exit"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: []
        ),
        .init(
            featureId: "host_environment_hygiene",
            version: "1.0.0",
            title: "本机环境防漏核验",
            ownerService: "audit",
            supportMode: "standard",
            phases: ["register", "match", "configure", "preflight", "launch"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: ["require_english", "require_system_location_off", "require_browser_location_off", "require_ipv6_off"]
        ),
        .init(
            featureId: "routing_verification",
            version: "1.0.0",
            title: "代理与隧道分流核验",
            ownerService: "rules",
            supportMode: "standard",
            phases: ["register", "match", "configure", "preflight", "launch", "runtime"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: ["require_routing"]
        ),
        .init(
            featureId: "egress_residence",
            version: "1.0.0",
            title: "出口归属与住宅 ASN 核验",
            ownerService: "channel_supervisor",
            supportMode: "standard",
            phases: ["register", "match", "configure", "preflight", "launch", "runtime", "anomaly", "recover"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: ["require_residential_asn"]
        ),
        .init(
            featureId: "dns_verification",
            version: "1.0.0",
            title: "DNS 出口核验",
            ownerService: "channel_supervisor",
            supportMode: "standard",
            phases: ["register", "match", "configure", "preflight", "launch", "runtime", "anomaly", "recover"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: ["require_dns", "risk_action.dns"]
        ),
        .init(
            featureId: "webrtc_verification",
            version: "1.0.0",
            title: "UDP / STUN / WebRTC 核验",
            ownerService: "channel_supervisor",
            supportMode: "standard",
            phases: ["register", "match", "configure", "preflight", "launch", "runtime", "anomaly", "recover"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: ["require_webrtc", "risk_action.webrtc"]
        ),
        .init(
            featureId: "anomaly_response",
            version: "1.0.0",
            title: "异常响应",
            ownerService: "channel_supervisor",
            supportMode: "risk_response_grading",
            phases: ["register", "match", "configure", "runtime", "anomaly", "recover"],
            dependsOnFeatures: ["process_discovery"],
            policyIds: ["risk_action.ip", "risk_action.cn", "risk_action.session"]
        ),
        .init(
            featureId: "conversation_sync",
            version: "1.0.0",
            title: "跨账号对话同步",
            ownerService: "conversation_sync",
            supportMode: "per_account_verified",
            phases: ["register", "match", "configure", "switch", "recover", "retire"],
            dependsOnFeatures: ["account_switching", "vault_and_recovery"],
            policyIds: ["conversation_sync"]
        ),
    ]

    static let policyRows: [GeneratedPolicyRowSpec] = [
        .init(
            policyId: "strict_heartbeat",
            featureId: "process_discovery",
            legacyFlagSuffix: "require_guard_lease",
            riskCriterionId: nil,
            group: "privilege",
            title: "附加严格心跳",
            detail: "守护后台失联或保护心跳未就绪时拦截启动；基础内核身份与 PF 校验始终保留",
            symbol: "shield.lefthalf.filled",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_english",
            featureId: "host_environment_hygiene",
            legacyFlagSuffix: "require_english",
            riskCriterionId: nil,
            group: "privilege",
            title: "客户端首选英语",
            detail: "核对系统与客户端首选语言事实为英文 (en-US)",
            symbol: "character.bubble",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_exit_on_switch",
            featureId: "account_switching",
            legacyFlagSuffix: "require_exit_before_switch",
            riskCriterionId: nil,
            group: "privilege",
            title: "切换前完全退出",
            detail: "开启时强制确认客户端进程树完全退出后再切号；关闭且客户端原生支持热重载时允许在线热切",
            symbol: "power.circle",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_same_account",
            featureId: "account_switching",
            legacyFlagSuffix: "require_desktop_cli_same_account",
            riskCriterionId: nil,
            group: "privilege",
            title: "桌面与 CLI 同号",
            detail: "核对同产品桌面端与 CLI 登录身份一致；客户端无 CLI 时自动标为不适用",
            symbol: "link.badge.plus",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "confirm_new_version",
            featureId: "process_discovery",
            legacyFlagSuffix: "require_verified_version",
            riskCriterionId: nil,
            group: "privilege",
            title: "未验证版本确认",
            detail: "客户端升级至未登记版本时在启动或切号前要求明确确认",
            symbol: "checkmark.seal",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "adopt_external",
            featureId: "process_discovery",
            legacyFlagSuffix: "auto_adopt_desktop",
            riskCriterionId: nil,
            group: "privilege",
            title: "外部启动自动纳管",
            detail: "从 Dock 或终端直接启动客户端时按可信内核身份复核并纳入通道监督",
            symbol: "sparkles.rectangle.stack",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_residential_asn",
            featureId: "egress_residence",
            legacyFlagSuffix: "require_residential_asn",
            riskCriterionId: nil,
            group: "network_gate",
            title: "住宅 ASN 要求",
            detail: "共享出口观测事实，各产品列独立判定是否要求原生家庭宽带 ASN",
            symbol: "building.2",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_system_location_off",
            featureId: "host_environment_hygiene",
            legacyFlagSuffix: "require_location_off",
            riskCriterionId: nil,
            group: "network_gate",
            title: "系统定位关闭",
            detail: "核对 macOS CoreLocation 系统地理定位总开关已关闭",
            symbol: "location.slash",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_browser_location_off",
            featureId: "host_environment_hygiene",
            legacyFlagSuffix: "require_browser_location_off",
            riskCriterionId: nil,
            group: "network_gate",
            title: "浏览器定位关闭",
            detail: "核对宿主浏览器与受控隔离浏览器网站定位权限关闭",
            symbol: "safari",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_ipv6_off",
            featureId: "host_environment_hygiene",
            legacyFlagSuffix: "require_ipv6_off",
            riskCriterionId: nil,
            group: "network_gate",
            title: "IPv6 关闭",
            detail: "核对目标所在网络上下文已关闭 IPv6 防旁路直连",
            symbol: "network.slash",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_routing",
            featureId: "routing_verification",
            legacyFlagSuffix: "require_pinned_rules",
            riskCriterionId: nil,
            group: "network_gate",
            title: "代理分流覆盖",
            detail: "仅核对当前产品适用服务的必检域名分流与负载均衡跳 IP 风险",
            symbol: "arrow.triangle.branch",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_dns",
            featureId: "dns_verification",
            legacyFlagSuffix: "require_dns",
            riskCriterionId: nil,
            group: "network_gate",
            title: "DNS 出口检查",
            detail: "启动前核验符合用途和实际路径的新鲜 DNS 递归出口证据",
            symbol: "server.rack",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "require_webrtc",
            featureId: "webrtc_verification",
            legacyFlagSuffix: "require_stun",
            riskCriterionId: nil,
            group: "network_gate",
            title: "UDP / STUN / WebRTC 检查",
            detail: "启动前核验原生 STUN / WebRTC 公网候选与实测 HTTP 出口一致",
            symbol: "waveform.path.ecg",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "conversation_sync",
            featureId: "conversation_sync",
            legacyFlagSuffix: nil,
            riskCriterionId: nil,
            group: "collaboration",
            title: "跨账号会话同步",
            detail: "允许在本产品已归档账号间选择指定对话定向同步；默认关闭，勾选本身不自动复制数据",
            symbol: "arrow.left.arrow.right.square",
            domainKind: "boolean",
            enumChoices: [],
            confirmRequiredValues: []
        ),
        .init(
            policyId: "risk_action.ip",
            featureId: "anomaly_response",
            legacyFlagSuffix: nil,
            riskCriterionId: "ip",
            group: "risk_action",
            title: "出口 IP 变化处置",
            detail: "运行中出口公网 IP 偏离会话基线时的进程响应动作",
            symbol: "globe.badge.chevron.backward",
            domainKind: "enum",
            enumChoices: ["force", "close", "warn"],
            confirmRequiredValues: ["force"]
        ),
        .init(
            policyId: "risk_action.cn",
            featureId: "anomaly_response",
            legacyFlagSuffix: nil,
            riskCriterionId: "cn",
            group: "risk_action",
            title: "地区 / 城市 / 机房漂移处置",
            detail: "运行中命中中国大陆出口、跨城跳变、运营商 ASN 变化或机房标记时的进程响应动作",
            symbol: "mappin.slash.circle",
            domainKind: "enum",
            enumChoices: ["force", "close", "warn"],
            confirmRequiredValues: ["force"]
        ),
        .init(
            policyId: "risk_action.dns",
            featureId: "dns_verification",
            legacyFlagSuffix: nil,
            riskCriterionId: "dns",
            group: "risk_action",
            title: "DNS 风险处置",
            detail: "运行期 DNS 递归出口偏离会话基线或出现泄漏风险时的进程响应动作",
            symbol: "exclamationmark.shield",
            domainKind: "enum",
            enumChoices: ["force", "close", "warn"],
            confirmRequiredValues: ["force"]
        ),
        .init(
            policyId: "risk_action.webrtc",
            featureId: "webrtc_verification",
            legacyFlagSuffix: nil,
            riskCriterionId: "webrtc",
            group: "risk_action",
            title: "WebRTC 风险处置",
            detail: "运行期 STUN / WebRTC 公网候选偏离会话基线时的进程响应动作",
            symbol: "wifi.exclamationmark",
            domainKind: "enum",
            enumChoices: ["force", "close", "warn"],
            confirmRequiredValues: ["force"]
        ),
        .init(
            policyId: "risk_action.session",
            featureId: "anomaly_response",
            legacyFlagSuffix: nil,
            riskCriterionId: "session",
            group: "risk_action",
            title: "受管会话未确认处置",
            detail: "运行中进程未能维持有效受管会话或本地隧道校验失败时的进程响应动作",
            symbol: "lock.trianglebadge.exclamationmark",
            domainKind: "enum",
            enumChoices: ["force", "close", "warn"],
            confirmRequiredValues: ["force"]
        ),
    ]

    static let presets: [GeneratedPresetSpec] = [
        .init(
            presetId: "strict_s",
            title: "严格 S",
            summary: "建议开启附加心跳、英文环境、退出切号、双端同号、新版本确认、外部纳管、定位/IPv6关闭与分流覆盖，异常处置建议强退",
            symbol: "shield.checkered",
            suggestions: [
                .init(policyId: "strict_heartbeat", suggestedValue: true),
                .init(policyId: "require_english", suggestedValue: true),
                .init(policyId: "require_exit_on_switch", suggestedValue: true),
                .init(policyId: "require_same_account", suggestedValue: true),
                .init(policyId: "confirm_new_version", suggestedValue: true),
                .init(policyId: "adopt_external", suggestedValue: true),
                .init(policyId: "require_residential_asn", suggestedValue: false),
                .init(policyId: "require_system_location_off", suggestedValue: true),
                .init(policyId: "require_browser_location_off", suggestedValue: true),
                .init(policyId: "require_ipv6_off", suggestedValue: true),
                .init(policyId: "require_routing", suggestedValue: true),
                .init(policyId: "require_dns", suggestedValue: false),
                .init(policyId: "require_webrtc", suggestedValue: false),
            ],
            suggestedRiskAction: "force"
        ),
        .init(
            presetId: "standard_a",
            title: "标准 A",
            summary: "建议开启退出后切号与外部自动纳管，异常处置建议正常退出",
            symbol: "checkmark.shield",
            suggestions: [
                .init(policyId: "strict_heartbeat", suggestedValue: false),
                .init(policyId: "require_english", suggestedValue: false),
                .init(policyId: "require_exit_on_switch", suggestedValue: true),
                .init(policyId: "require_same_account", suggestedValue: false),
                .init(policyId: "confirm_new_version", suggestedValue: false),
                .init(policyId: "adopt_external", suggestedValue: true),
                .init(policyId: "require_residential_asn", suggestedValue: false),
                .init(policyId: "require_system_location_off", suggestedValue: false),
                .init(policyId: "require_browser_location_off", suggestedValue: false),
                .init(policyId: "require_ipv6_off", suggestedValue: false),
                .init(policyId: "require_routing", suggestedValue: false),
                .init(policyId: "require_dns", suggestedValue: false),
                .init(policyId: "require_webrtc", suggestedValue: false),
            ],
            suggestedRiskAction: "close"
        ),
        .init(
            presetId: "lightweight_b",
            title: "轻量 B",
            summary: "建议开启外部自动纳管，允许受支持客户端热切与轻量开发，异常处置建议正常退出",
            symbol: "bolt.horizontal.circle",
            suggestions: [
                .init(policyId: "strict_heartbeat", suggestedValue: false),
                .init(policyId: "require_english", suggestedValue: false),
                .init(policyId: "require_exit_on_switch", suggestedValue: false),
                .init(policyId: "require_same_account", suggestedValue: false),
                .init(policyId: "confirm_new_version", suggestedValue: false),
                .init(policyId: "adopt_external", suggestedValue: true),
                .init(policyId: "require_residential_asn", suggestedValue: false),
                .init(policyId: "require_system_location_off", suggestedValue: false),
                .init(policyId: "require_browser_location_off", suggestedValue: false),
                .init(policyId: "require_ipv6_off", suggestedValue: false),
                .init(policyId: "require_routing", suggestedValue: false),
                .init(policyId: "require_dns", suggestedValue: false),
                .init(policyId: "require_webrtc", suggestedValue: false),
            ],
            suggestedRiskAction: "close"
        ),
    ]

    static let onboardingHints: [GeneratedOnboardingPresetHint] = [
        .init(agentId: "claude", recommendedPresetId: "strict_s"),
        .init(agentId: "chatgpt", recommendedPresetId: "standard_a"),
        .init(agentId: "antigravity", recommendedPresetId: "lightweight_b"),
    ]
}

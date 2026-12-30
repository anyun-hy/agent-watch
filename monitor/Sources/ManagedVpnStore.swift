import Foundation
import Combine

enum ManagedVpnMode: String, Codable, CaseIterable, Identifiable {
    case external
    case managed

    var id: String { rawValue }

    var title: String {
        switch self {
        case .external: return "复用本机 VPN"
        case .managed: return "独立内置 VPN（原生 Root TUN）"
        }
    }
}

struct ManagedVpnCoreStatus: Codable, Equatable, Sendable {
    let available: Bool
    let source: String?
    let sha256_prefix: String?
    let error_code: String?
    let message: String?
}

struct ManagedVpnRuntimeInfo: Codable, Equatable, Sendable {
    let schema: Int?
    let mode: String
    let state: String
    let pid: UInt32?
    let node_id: String?
    let node_name: String?
    let protocol_label: String?
    var utun_interface: String? = nil
    var outbound_interface: String? = nil
    var host_relay_target: String? = nil
    let upstream_endpoint: String?
    var verified_egress_ip: String? = nil
    var verified_country: String? = nil
    let started_at: Double?
    let updated_at: Double?
    let error_code: String?
    let error_message: String?
}

struct ManagedVpnConfigPayload: Codable, Equatable, Sendable {
    var relay_via_host_vpn: Bool? = nil
}

struct ManagedVpnServiceSummary: Codable, Equatable, Sendable {
    let configured: Bool
    let label: String
    let host: String
    let has_token: Bool
    let last_synced_at: UInt64?
    let last_error: String?
    let notice: String?
}

struct ManagedVpnNodeProbe: Codable, Equatable, Sendable {
    let latency_ms: UInt64?
    let egress_ip: String?
    let country: String?
    let region: String?
    let isp: String?
    let checked_at: Double?
    let error: String?
}

struct ManagedVpnNode: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let name: String
    let provider_kind: String
    let source_id: String?
    let `protocol`: String
    let protocol_label: String
    let server_masked: String
    let port: UInt16
    let sni: String?
    let fingerprint: String?
    let flow: String?
    let reality: Bool
    let protocol_note: String?
    var probe: ManagedVpnNodeProbe? {
        didSet {
            guard probe != oldValue else { return }
            refreshProbeDependentFields()
        }
    }

    let cleanDisplayName: String
    let compactProtocolLabel: String
    let engineerBadgeLabel: String
    let engineerBadgeObfs: String?
    private let fallbackRegionCode: String
    private let baseSearchHaystack: String
    private(set) var regionCode: String
    private(set) var searchHaystack: String

    private enum CodingKeys: String, CodingKey {
        case id, name, provider_kind, source_id
        case `protocol` = "protocol"
        case protocol_label, server_masked, port, sni, fingerprint, flow, reality, protocol_note, probe
    }

    init(
        id: String,
        name: String,
        provider_kind: String,
        source_id: String?,
        protocol proto: String,
        protocol_label: String,
        server_masked: String,
        port: UInt16,
        sni: String?,
        fingerprint: String?,
        flow: String?,
        reality: Bool,
        protocol_note: String?,
        probe: ManagedVpnNodeProbe? = nil
    ) {
        self.id = id
        self.name = name
        self.provider_kind = provider_kind
        self.source_id = source_id
        self.`protocol` = proto
        self.protocol_label = protocol_label
        self.server_masked = server_masked
        self.port = port
        self.sni = sni
        self.fingerprint = fingerprint
        self.flow = flow
        self.reality = reality
        self.protocol_note = protocol_note
        self.probe = probe

        let normalizedClean = Self.normalizeEscapedUnicode(name)
        let displayClean = normalizedClean.replacingOccurrences(of: "\u{1F1F9}\u{1F1FC}", with: "[TW]")
        let compactProto = protocol_label
            .replacingOccurrences(of: "Shadowsocks", with: "SS")
            .replacingOccurrences(of: "Hysteria2", with: "Hy2")
        let badge = Self.computeEngineerBadge(
            proto: proto,
            rawLabel: protocol_label,
            reality: reality,
            protocolNote: protocol_note
        )
        let nameRegion = Self.detectRegionFromNormalizedName(normalizedClean)
        let resolvedRegion = Self.resolveRegionCode(probe: probe, fallback: nameRegion)
        let baseHaystack = [
            name,
            displayClean,
            server_masked,
            protocol_label,
            compactProto,
            badge.label,
            badge.obfs ?? "",
            nameRegion
        ].joined(separator: "\n").lowercased()

        self.cleanDisplayName = displayClean
        self.compactProtocolLabel = compactProto
        self.engineerBadgeLabel = badge.label
        self.engineerBadgeObfs = badge.obfs
        self.fallbackRegionCode = nameRegion
        self.baseSearchHaystack = baseHaystack
        self.regionCode = resolvedRegion
        self.searchHaystack = Self.composeSearchHaystack(base: baseHaystack, region: resolvedRegion, probe: probe)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decode(String.self, forKey: .id),
            name: try c.decode(String.self, forKey: .name),
            provider_kind: try c.decode(String.self, forKey: .provider_kind),
            source_id: try c.decodeIfPresent(String.self, forKey: .source_id),
            protocol: try c.decode(String.self, forKey: .protocol),
            protocol_label: try c.decode(String.self, forKey: .protocol_label),
            server_masked: try c.decode(String.self, forKey: .server_masked),
            port: try c.decode(UInt16.self, forKey: .port),
            sni: try c.decodeIfPresent(String.self, forKey: .sni),
            fingerprint: try c.decodeIfPresent(String.self, forKey: .fingerprint),
            flow: try c.decodeIfPresent(String.self, forKey: .flow),
            reality: try c.decode(Bool.self, forKey: .reality),
            protocol_note: try c.decodeIfPresent(String.self, forKey: .protocol_note),
            probe: try c.decodeIfPresent(ManagedVpnNodeProbe.self, forKey: .probe)
        )
    }

    private mutating func refreshProbeDependentFields() {
        let resolved = Self.resolveRegionCode(probe: probe, fallback: fallbackRegionCode)
        regionCode = resolved
        searchHaystack = Self.composeSearchHaystack(base: baseSearchHaystack, region: resolved, probe: probe)
    }

    private static func resolveRegionCode(probe: ManagedVpnNodeProbe?, fallback: String) -> String {
        if let cc = probe?.country?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
           cc.count == 2, cc.allSatisfy(\.isLetter) {
            return cc == "UK" ? "GB" : cc
        }
        return fallback
    }

    private static func composeSearchHaystack(base: String, region: String, probe: ManagedVpnNodeProbe?) -> String {
        var result = base
        if !region.isEmpty {
            result.append("\n")
            result.append(region.lowercased())
        }
        if let ip = probe?.egress_ip, !ip.isEmpty {
            result.append("\n")
            result.append(ip.lowercased())
        }
        return result
    }

    private static func computeEngineerBadge(
        proto: String,
        rawLabel: String,
        reality: Bool,
        protocolNote: String?
    ) -> (label: String, obfs: String?) {
        let protoLower = proto.lowercased()
        let tokens = rawLabel
            .components(separatedBy: "·")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let extras = tokens.dropFirst().filter { tok in
            let low = tok.lowercased()
            return low != "reality" && low != "tls"
        }
        if protoLower == "vless" || rawLabel.localizedCaseInsensitiveContains("vless") {
            let isReality = reality || rawLabel.localizedCaseInsensitiveContains("reality")
            return (isReality ? "VLESS-Reality" : "VLESS", extras.isEmpty ? nil : extras.joined(separator: "+"))
        }
        if protoLower == "trojan" || rawLabel.localizedCaseInsensitiveContains("trojan") {
            return ("Trojan", extras.isEmpty ? nil : extras.joined(separator: "+"))
        }
        if protoLower == "hysteria2" || protoLower == "hy2" || rawLabel.localizedCaseInsensitiveContains("hysteria2") {
            let obfs = extras.isEmpty ? (protocolNote?.isEmpty == false ? "Obfs" : nil) : extras.joined(separator: "+")
            return ("Hysteria2", obfs)
        }
        if protoLower == "vmess" || rawLabel.localizedCaseInsensitiveContains("vmess") {
            return ("VMess", extras.isEmpty ? nil : extras.joined(separator: "+"))
        }
        if protoLower == "shadowsocks" || protoLower == "ss" || rawLabel.localizedCaseInsensitiveContains("shadowsocks") {
            return ("Shadowsocks", extras.isEmpty ? nil : extras.joined(separator: "+"))
        }
        if protoLower == "tuic" || rawLabel.localizedCaseInsensitiveContains("tuic") {
            return ("TUIC", extras.isEmpty ? nil : extras.joined(separator: "+"))
        }
        return (rawLabel.isEmpty ? proto.uppercased() : rawLabel, nil)
    }

    var isBuiltinService: Bool { provider_kind == "builtin_service" }

    static func normalizeEscapedUnicode(_ raw: String) -> String {
        guard raw.contains("\\U") || raw.contains("\\u") else { return raw }
        var out = ""
        var i = raw.startIndex
        while i < raw.endIndex {
            let ch = raw[i]
            let next = raw.index(after: i)
            if ch == "\\", next < raw.endIndex {
                let kind = raw[next]
                if kind == "U", let end = raw.index(next, offsetBy: 9, limitedBy: raw.endIndex) {
                    let hex = raw[raw.index(after: next)..<end]
                    if hex.count == 8, let v = UInt32(hex, radix: 16), let sc = UnicodeScalar(v) {
                        out.append(Character(sc))
                        i = end
                        continue
                    }
                } else if kind == "u", let end = raw.index(next, offsetBy: 5, limitedBy: raw.endIndex) {
                    let hex = raw[raw.index(after: next)..<end]
                    if hex.count == 4, let v = UInt32(hex, radix: 16), let sc = UnicodeScalar(v) {
                        out.append(Character(sc))
                        i = end
                        continue
                    }
                }
            }
            out.append(ch)
            i = next
        }
        return out
    }

    private static let countryRules: [(code: String, flagsAndNames: [String], tokens: Set<String>, cities: [String])] = [
        ("HK", ["🇭🇰", "香港"], ["HK", "HKG"], ["HONG KONG", "HONGKONG"]),
        ("MO", ["🇲🇴", "澳门", "澳門"], ["MO", "MAC"], ["MACAU", "MACAO"]),
        ("TW", ["🇹🇼", "台湾", "台灣"], ["TW", "TWN"], ["TAIPEI", "TAICHUNG", "KAOHSIUNG"]),
        ("JP", ["🇯🇵", "日本"], ["JP", "JPN"], ["TOKYO", "OSAKA", "NAGOYA"]),
        ("SG", ["🇸🇬", "新加坡", "狮城"], ["SG", "SGP"], ["SINGAPORE"]),
        ("US", ["🇺🇸", "美国", "美國"], ["US", "USA"], ["LOS ANGELES", "NEW YORK", "SAN JOSE", "SEATTLE", "DALLAS", "SILICON"]),
        ("GB", ["🇬🇧", "英国", "英國"], ["GB", "UK", "GBR"], ["LONDON", "MANCHESTER"]),
        ("DE", ["🇩🇪", "德国", "德國"], ["DE", "DEU"], ["FRANKFURT", "BERLIN"]),
        ("KR", ["🇰🇷", "韩国", "韓國"], ["KR", "KOR"], ["SEOUL", "BUSAN"]),
        ("FR", ["🇫🇷", "法国", "法國"], ["FR", "FRA"], ["PARIS", "MARSEILLE"]),
        ("NL", ["🇳🇱", "荷兰", "荷蘭"], ["NL", "NLD"], ["AMSTERDAM"]),
        ("CA", ["🇨🇦", "加拿大"], ["CA", "CAN"], ["TORONTO", "VANCOUVER", "MONTREAL"]),
        ("AU", ["🇦🇺", "澳大利亚", "澳洲"], ["AU", "AUS"], ["SYDNEY", "MELBOURNE"]),
        ("IN", ["🇮🇳", "印度"], ["IN", "IND"], ["MUMBAI", "DELHI", "CHENNAI"]),
        ("TR", ["🇹🇷", "土耳其"], ["TR", "TUR"], ["ISTANBUL", "ANKARA"]),
        ("RU", ["🇷🇺", "俄罗斯", "俄羅斯"], ["RU", "RUS"], ["MOSCOW", "PETERSBURG"]),
        ("BR", ["🇧🇷", "巴西"], ["BR", "BRA"], ["SAO PAULO"]),
        ("TH", ["🇹🇭", "泰国", "泰國"], ["TH", "THA"], ["BANGKOK"]),
        ("MY", ["🇲🇾", "马来西亚", "大马"], ["MY", "MYS"], ["KUALA LUMPUR", "JOHOR"]),
        ("VN", ["🇻🇳", "越南"], ["VN", "VNM"], ["HANOI", "HO CHI MINH"]),
        ("ID", ["🇮🇩", "印尼", "印度尼西亚"], ["ID", "IDN"], ["JAKARTA"]),
        ("PH", ["🇵🇭", "菲律宾"], ["PH", "PHL"], ["MANILA"]),
        ("AE", ["🇦🇪", "阿联酋", "迪拜"], ["AE", "UAE"], ["DUBAI", "ABU DHABI"]),
        ("CH", ["🇨🇭", "瑞士"], ["CH", "CHE"], ["ZURICH", "GENEVA"]),
        ("SE", ["🇸🇪", "瑞典"], ["SE", "SWE"], ["STOCKHOLM"]),
        ("IT", ["🇮🇹", "意大利"], ["IT", "ITA"], ["MILAN", "ROME"]),
        ("ES", ["🇪🇸", "西班牙"], ["ES", "ESP"], ["MADRID", "BARCELONA"]),
    ]

    private static func detectRegionFromNormalizedName(_ clean: String) -> String {
        let upper = clean.uppercased()
        let wordTokens = Set(upper.components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty })
        for rule in countryRules {
            if rule.flagsAndNames.contains(where: { clean.contains($0) }) { return rule.code }
            if !wordTokens.isDisjoint(with: rule.tokens) { return rule.code }
            if rule.cities.contains(where: { upper.contains($0) }) { return rule.code }
        }
        return "OTHER"
    }

    static func regionLabel(_ code: String) -> String {
        switch code {
        case "GB": return "🇬🇧 英国"
        case "US": return "🇺🇸 美国"
        case "JP": return "🇯🇵 日本"
        case "SG": return "🇸🇬 新加坡"
        case "HK": return "🇭🇰 香港"
        case "MO": return "🇲🇴 澳门"
        // Avoid raw 🇹🇼 emoji which renders as missing-glyph box `☒` on CN-SKU macOS fonts
        case "TW": return "◈ 台湾"
        case "DE": return "🇩🇪 德国"
        case "KR": return "🇰🇷 韩国"
        case "FR": return "🇫🇷 法国"
        case "NL": return "🇳🇱 荷兰"
        case "CA": return "🇨🇦 加拿大"
        case "AU": return "🇦🇺 澳洲"
        case "IN": return "🇮🇳 印度"
        case "TR": return "🇹🇷 土耳其"
        case "RU": return "🇷🇺 俄罗斯"
        case "BR": return "🇧🇷 巴西"
        case "TH": return "🇹🇭 泰国"
        case "MY": return "🇲🇾 大马"
        case "VN": return "🇻🇳 越南"
        case "ID": return "🇮🇩 印尼"
        case "PH": return "🇵🇭 菲律宾"
        case "AE": return "🇦🇪 阿联酋"
        case "CH": return "🇨🇭 瑞士"
        case "SE": return "🇸🇪 瑞典"
        case "IT": return "🇮🇹 意大利"
        case "ES": return "🇪🇸 西班牙"
        default: return "🌐 其他"
        }
    }
}

struct ManagedVpnSubscription: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let label: String
    let host: String
    let node_count: Int
    let upload_bytes: UInt64?
    let download_bytes: UInt64?
    let total_bytes: UInt64?
    let expire_at: UInt64?
    let last_synced_at: UInt64?
    let last_error: String?
}

struct ExternalVpnGroupOption: Codable, Equatable, Identifiable, Sendable {
    var id: String { name }
    let name: String
    let kind: String?
    let now: String?
    let resolved_leaf: String?
    let nodes: [String]
}

struct ExternalVpnControllerInfo: Codable, Equatable, Sendable {
    let available: Bool
    let client_label: String?
    let current_mode: String?
    let tun_enabled: Bool?
    let active_group: String?
    let active_node: String?
    let groups: [ExternalVpnGroupOption]
}

typealias ExternalControllerSummary = ExternalVpnControllerInfo

struct ManagedVpnStatusPayload: Codable, Equatable, Sendable {
    let status: String
    let mode: String
    var managed_config: ManagedVpnConfigPayload? = nil
    var active_physical_interface: String? = nil
    var active_host_relay: String? = nil
    let runtime: ManagedVpnRuntimeInfo
    let core: ManagedVpnCoreStatus
    let service: ManagedVpnServiceSummary
    let subscriptions: [ManagedVpnSubscription]?
    let selected_node: ManagedVpnNode?
    let node_count: Int
    let nodes: [ManagedVpnNode]
    var external_controller: ExternalVpnControllerInfo? = nil
}

struct ManagedVpnQuotaPreview: Codable, Equatable {
    let upload_bytes: UInt64?
    let download_bytes: UInt64?
    let total_bytes: UInt64?
    let expire_at: UInt64?
}

struct ManagedVpnImportPreviewPayload: Codable, Equatable {
    let status: String
    let preview: Bool?
    let remote: Bool?
    let subscription_label: String?
    let quota: ManagedVpnQuotaPreview?
    let count: Int
    let nodes: [ManagedVpnNode]
}

struct ManagedVpnProbeResponse: Codable, Equatable {
    let status: String
    let id: String
    let name: String
    let probe: ManagedVpnNodeProbe
}

struct ManagedVpnBatchProbeRow: Codable, Equatable {
    let id: String
    let probe: ManagedVpnNodeProbe
}

struct ManagedVpnBatchProbeResponse: Codable, Equatable {
    let status: String
    let count: Int
    let results: [ManagedVpnBatchProbeRow]
    let message: String?
}

/// Thin UI state adapter for `watch-engine vpn ...`.
/// Never parses credentials, never spawns `watch-vpn-core`, and never stores secrets.
@MainActor
final class ManagedVpnStore: ObservableObject {
    let isFixture: Bool

    @Published private(set) var mode: ManagedVpnMode = .external
    @Published private(set) var activePhysicalInterface: String? = nil
    @Published private(set) var runtime: ManagedVpnRuntimeInfo?
    @Published private(set) var core: ManagedVpnCoreStatus?
    @Published private(set) var service: ManagedVpnServiceSummary?
    @Published private(set) var subscriptions: [ManagedVpnSubscription] = []
    @Published private(set) var selectedNode: ManagedVpnNode?
    @Published private(set) var nodes: [ManagedVpnNode] = []
    @Published private(set) var externalController: ExternalVpnControllerInfo? = nil
    @Published private(set) var busy = false
    @Published private(set) var batchProbing = false
    @Published private(set) var probingNodeIDs: Set<String> = []
    @Published private(set) var message: String = ""
    @Published private(set) var messageIsWarning = false
    @Published private(set) var errorMessage: String?
    private var messageClearTask: Task<Void, Never>?
    private var lastRefreshedAt: Date? = nil
    private var refreshGeneration: UInt64 = 0
    private var inFlightRefreshTask: Task<Void, Never>?
    private var inFlightRefreshGeneration: UInt64 = 0
    var onConfigurationPersisted: (() async -> Void)?

    init(isFixture: Bool = false) {
        self.isFixture = isFixture
        if isFixture {
            self.mode = .external
            self.core = ManagedVpnCoreStatus(available: true, source: "fixture", sha256_prefix: "fixture00000", error_code: nil, message: nil)
            self.service = ManagedVpnServiceSummary(configured: false, label: "", host: "", has_token: false, last_synced_at: nil, last_error: nil, notice: nil)
            self.runtime = ManagedVpnRuntimeInfo(schema: 1, mode: "external", state: "inactive", pid: nil, node_id: nil, node_name: nil, protocol_label: nil, upstream_endpoint: nil, started_at: nil, updated_at: nil, error_code: nil, error_message: nil)
            self.externalController = ExternalVpnControllerInfo(
                available: true,
                client_label: "TAG (Mihomo)",
                current_mode: "global",
                tun_enabled: true,
                active_group: "GLOBAL",
                active_node: "🇯🇵 日本家宽 11丨3x JP",
                groups: [
                    ExternalVpnGroupOption(
                        name: "GLOBAL",
                        kind: "Selector",
                        now: "🇯🇵 日本家宽 11丨3x JP",
                        resolved_leaf: "🇯🇵 日本家宽 11丨3x JP",
                        nodes: ["🇯🇵 日本家宽 11丨3x JP", "🇯🇵 日本家宽 01丨3x JP", "🇺🇸 美国-家宽 01丨5x US", "🇰🇷 韩国家宽 01丨5x KR"]
                    ),
                    ExternalVpnGroupOption(
                        name: "🧲 海外AI",
                        kind: "Selector",
                        now: "🙂 TAGSS",
                        resolved_leaf: "🇯🇵 日本家宽 11丨3x JP",
                        nodes: ["🇯🇵 日本家宽 11丨3x JP", "🇯🇵 日本家宽 01丨3x JP", "🇺🇸 美国-家宽 01丨5x US"]
                    ),
                    ExternalVpnGroupOption(
                        name: "🙂 TAGSS",
                        kind: "Selector",
                        now: "🇯🇵 日本家宽 11丨3x JP",
                        resolved_leaf: "🇯🇵 日本家宽 11丨3x JP",
                        nodes: ["🇯🇵 日本家宽 11丨3x JP", "🇯🇵 日本家宽 01丨3x JP", "🇺🇸 美国-家宽 01丨5x US"]
                    )
                ]
            )
        }
    }

    var selectedNodeID: String? { selectedNode?.id }
    var builtinNodes: [ManagedVpnNode] { nodes.filter(\.isBuiltinService) }
    var customNodes: [ManagedVpnNode] { nodes.filter { !$0.isBuiltinService } }

    func refreshIfNeeded(maxAge: TimeInterval = 5.0, yieldForTransition: Bool = true) async {
        guard !isFixture else { return }
        if let last = lastRefreshedAt, Date().timeIntervalSince(last) < maxAge {
            return
        }
        if yieldForTransition && lastRefreshedAt != nil {
            try? await Task.sleep(nanoseconds: 180_000_000)
            guard !Task.isCancelled else { return }
            if let last = lastRefreshedAt, Date().timeIntervalSince(last) < maxAge {
                return
            }
        }
        await refresh()
    }

    func refresh() async {
        guard !isFixture else { return }
        if let existing = inFlightRefreshTask {
            if inFlightRefreshGeneration == refreshGeneration {
                await existing.value
                return
            }
            existing.cancel()
            inFlightRefreshTask = nil
        }
        let generation = refreshGeneration
        inFlightRefreshGeneration = generation
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.inFlightRefreshGeneration == generation {
                    self.inFlightRefreshTask = nil
                }
            }
            do {
                let decoded = try await Task.detached(priority: .utility) {
                    let data = try SwitcherCommandRunner.run(["vpn", "status"])
                    return try JSONDecoder().decode(ManagedVpnStatusPayload.self, from: data)
                }.value
                guard !Task.isCancelled, generation == self.refreshGeneration else { return }
                self.lastRefreshedAt = Date()
                self.applyStatus(decoded)
                if self.errorMessage != nil {
                    self.errorMessage = nil
                }
            } catch {
                guard !Task.isCancelled, generation == self.refreshGeneration else { return }
                let nextErr = self.extractErrorMessage(error)
                if self.errorMessage != nextErr {
                    self.errorMessage = nextErr
                }
            }
        }
        inFlightRefreshTask = task
        await task.value
    }

    func dismissMessage() {
        messageClearTask?.cancel()
        message = ""
        messageIsWarning = false
    }

    private func setStatusMessage(_ text: String, warning: Bool) {
        messageClearTask?.cancel()
        message = text
        messageIsWarning = warning
        if !warning && !text.isEmpty {
            messageClearTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 3_500_000_000)
                guard !Task.isCancelled, let self else { return }
                if self.message == text && !self.messageIsWarning {
                    self.message = ""
                }
            }
        }
    }

    func setMode(_ target: ManagedVpnMode) async {
        guard !isFixture else {
            mode = target
            setStatusMessage(
                target == .managed ? "已切换为独立内置 VPN 模式（示例）" : "已切换为复用本机 VPN 模式（示例）",
                warning: false
            )
            await onConfigurationPersisted?()
            return
        }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "mode", "--mode", target.rawValue, "--apply"])
            let ready = extractBool(from: data, key: "verified_ready") ?? false
            setStatusMessage(
                extractMessage(from: data) ?? (ready
                    ? (target == .managed ? "已启用独立内置 VPN，端到端连通核验通过" : "已切回复用本机外部 VPN，当前 VPN 已核验就绪")
                    : "已切换通道模式，但当前 VPN 尚未确认放行（受控网关保持阻断）"),
                warning: !ready
            )
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func previewImport(
        text: String? = nil,
        url: String? = nil,
        label: String? = nil,
        provider: String = "custom"
    ) async -> Result<ManagedVpnImportPreviewPayload, Error> {
        guard !isFixture else {
            return .success(ManagedVpnImportPreviewPayload(
                status: "ok", preview: true, remote: false, subscription_label: nil, quota: nil, count: 0, nodes: []
            ))
        }
        do {
            var payload: [String: Any] = [:]
            if let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["text"] = text
            }
            if let url, !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["url"] = url
            }
            if let label, !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["label"] = label.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await runCommand(["vpn", "import", "--preview", "--provider", provider], input: body)
            let decoded = try JSONDecoder().decode(ManagedVpnImportPreviewPayload.self, from: data)
            return .success(decoded)
        } catch {
            return .failure(error)
        }
    }

    func commitImport(text: String?, url: String?, label: String? = nil, provider: String = "custom") async -> Bool {
        guard !isFixture else { return true }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            var payload: [String: Any] = [:]
            if let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["text"] = text
            }
            if let url, !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["url"] = url
            }
            if let label, !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["label"] = label.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await runCommand(["vpn", "import", "--apply", "--provider", provider], input: body)
            setStatusMessage(extractMessage(from: data) ?? "节点导入完成", warning: false)
            await refresh()
            await onConfigurationPersisted?()
            return true
        } catch {
            errorMessage = extractErrorMessage(error)
            return false
        }
    }

    func selectNode(id: String) async {
        guard !isFixture else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let args = mode == .external
                ? ["vpn", "select", "--id", id, "--mode", "keep", "--apply"]
                : ["vpn", "select", "--id", id, "--apply"]
            let data = try await runCommand(args)
            if mode == .external {
                setStatusMessage(
                    extractMessage(from: data) ?? "已选定候选节点（启用独立内置 VPN 后生效）",
                    warning: false
                )
            } else {
                let ready = extractBool(from: data, key: "verified_ready") ?? false
                setStatusMessage(
                    extractMessage(from: data) ?? "已切换独立节点",
                    warning: !ready
                )
            }
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func selectAndActivateNode(id: String) async {
        guard !isFixture else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "select", "--id", id, "--apply"])
            let ready = extractBool(from: data, key: "verified_ready") ?? false
            setStatusMessage(
                extractMessage(from: data) ?? "已启用独立内置节点",
                warning: !ready
            )
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func reconnectSelectedNode() async {
        if let id = selectedNodeID ?? nodes.first?.id {
            await selectAndActivateNode(id: id)
        } else {
            await setMode(.managed)
        }
    }

    func deleteNode(id: String) async {
        guard !isFixture else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "delete", "--id", id, "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "已删除节点", warning: false)
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func syncSubscription(id: String) async {
        guard !isFixture else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "sub-sync", "--id", id, "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "订阅已同步", warning: false)
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
            await refresh()
        }
    }

    func deleteSubscription(id: String) async {
        guard !isFixture else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "sub-delete", "--id", id, "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "订阅已删除", warning: false)
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func probeNode(id: String, silent: Bool = false) async {
        guard !isFixture, !probingNodeIDs.contains(id) else { return }
        probingNodeIDs.insert(id)
        if !silent {
            errorMessage = nil
        }
        defer { probingNodeIDs.remove(id) }
        do {
            let data = try await runCommand(["vpn", "probe", "--id", id])
            if let decoded = try? JSONDecoder().decode(ManagedVpnProbeResponse.self, from: data) {
                applyProbeUpdates([decoded.id: decoded.probe])
            } else {
                await refresh()
            }
        } catch {
            if !silent {
                errorMessage = extractErrorMessage(error)
            }
        }
    }

    func refreshSelectedNodeLatency(silent: Bool = false) async {
        guard let id = selectedNodeID, !busy, !batchProbing else { return }
        if silent,
           let checkedAt = selectedNode?.probe?.checked_at,
           checkedAt.isFinite,
           Date().timeIntervalSince1970 - checkedAt < 60.0 {
            return
        }
        await probeNode(id: id, silent: silent)
    }

    func probeBatch(ids: [String]) async {
        guard !isFixture, !batchProbing, !ids.isEmpty else { return }
        batchProbing = true
        errorMessage = nil
        let targetIDs = ids
        for id in targetIDs { probingNodeIDs.insert(id) }
        defer {
            batchProbing = false
            for id in targetIDs { probingNodeIDs.remove(id) }
        }
        do {
            let body = try JSONSerialization.data(withJSONObject: ["ids": targetIDs])
            let data = try await runCommand(["vpn", "probe-batch"], input: body)
            if let decoded = try? JSONDecoder().decode(ManagedVpnBatchProbeResponse.self, from: data) {
                var map: [String: ManagedVpnNodeProbe] = [:]
                var reachable = 0
                for row in decoded.results {
                    map[row.id] = row.probe
                    if row.probe.latency_ms != nil {
                        reachable += 1
                    }
                }
                applyProbeUpdates(map)
                setStatusMessage(
                    "已完成 \(decoded.count) 个节点并发测速（\(reachable) 个连通）",
                    warning: reachable == 0 && decoded.count > 0
                )
            } else {
                setStatusMessage(extractMessage(from: data) ?? "已完成并发测速", warning: false)
                await refresh()
            }
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    private func applyProbeUpdates(_ updates: [String: ManagedVpnNodeProbe]) {
        guard !updates.isEmpty else { return }
        var updatedNodes = nodes
        for idx in updatedNodes.indices {
            if let nextProbe = updates[updatedNodes[idx].id] {
                updatedNodes[idx].probe = nextProbe
            }
        }
        nodes = updatedNodes
        if var sel = selectedNode, let nextProbe = updates[sel.id] {
            sel.probe = nextProbe
            selectedNode = sel
        }
    }

    func saveAndSyncBuiltinService(url: String, token: String, label: String) async -> Bool {
        guard !isFixture else { return true }
        refreshGeneration &+= 1
        guard !busy else { return false }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            var payload: [String: Any] = ["url": url.trimmingCharacters(in: .whitespacesAndNewlines)]
            if !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["token"] = token.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                payload["label"] = label.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            _ = try await runCommand(["vpn", "service-set", "--apply"], input: body)
            let syncData = try await runCommand(["vpn", "service-sync", "--apply"])
            if let obj = try? JSONSerialization.jsonObject(with: syncData) as? [String: Any],
               let count = obj["count"] as? Int {
                setStatusMessage("自带 VPN 服务已同步，共获取 \(count) 个节点", warning: false)
            } else {
                setStatusMessage("自带 VPN 服务已保存并同步", warning: false)
            }
            await refresh()
            await onConfigurationPersisted?()
            return true
        } catch {
            errorMessage = extractErrorMessage(error)
            await refresh()
            return false
        }
    }

    func syncBuiltinService() async {
        guard !isFixture, !busy else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let syncData = try await runCommand(["vpn", "service-sync", "--apply"])
            if let obj = try? JSONSerialization.jsonObject(with: syncData) as? [String: Any],
               let count = obj["count"] as? Int {
                setStatusMessage("自带 VPN 服务同步完成（共 \(count) 个节点）", warning: false)
            } else {
                setStatusMessage("自带 VPN 服务同步完成", warning: false)
            }
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
            await refresh()
        }
    }

    func clearBuiltinService() async {
        guard !isFixture, !busy else { return }
        refreshGeneration &+= 1
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "service-clear", "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "已清除自带 VPN 服务配置", warning: false)
            await refresh()
            await onConfigurationPersisted?()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func applyStatus(_ payload: ManagedVpnStatusPayload) {
        let nextMode = ManagedVpnMode(rawValue: payload.mode) ?? .external
        if mode != nextMode { mode = nextMode }

        let nextPhys = payload.runtime.outbound_interface ?? payload.active_physical_interface
        if activePhysicalInterface != nextPhys { activePhysicalInterface = nextPhys }

        if runtime != payload.runtime { runtime = payload.runtime }
        if core != payload.core { core = payload.core }
        if service != payload.service { service = payload.service }

        let nextSubs = payload.subscriptions ?? []
        if subscriptions != nextSubs { subscriptions = nextSubs }

        if selectedNode != payload.selected_node { selectedNode = payload.selected_node }
        if nodes != payload.nodes { nodes = payload.nodes }
        if externalController != payload.external_controller { externalController = payload.external_controller }
    }

    private func runCommand(_ args: [String], input: Data? = nil) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try SwitcherCommandRunner.run(args, input: input)
        }.value
    }

    private func extractMessage(from data: Data) -> String? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return obj["message"] as? String
    }

    private func extractBool(from data: Data, key: String) -> Bool? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return obj[key] as? Bool
    }

    private func extractErrorMessage(_ error: Error) -> String {
        let raw = error.localizedDescription
        if let data = raw.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let msg = obj["message"] as? String, !msg.isEmpty {
            return msg
        }
        return raw
    }
}

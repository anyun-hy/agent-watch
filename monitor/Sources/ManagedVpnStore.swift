import Foundation
import Combine

enum ManagedVpnMode: String, Codable, CaseIterable, Identifiable {
    case external
    case managed

    var id: String { rawValue }

    var title: String {
        switch self {
        case .external: return "复用本机 VPN"
        case .managed: return "独立内置 VPN（不影响本机）"
        }
    }
}

struct ManagedVpnCoreStatus: Codable, Equatable {
    let available: Bool
    let source: String?
    let sha256_prefix: String?
    let error_code: String?
    let message: String?
}

struct ManagedVpnRuntimeInfo: Codable, Equatable {
    let schema: Int?
    let mode: String
    let state: String
    let pid: UInt32?
    let node_id: String?
    let node_name: String?
    let protocol_label: String?
    let upstream_endpoint: String?
    let started_at: Double?
    let updated_at: Double?
    let error_code: String?
    let error_message: String?
}

struct ManagedVpnServiceSummary: Codable, Equatable {
    let configured: Bool
    let label: String
    let host: String
    let has_token: Bool
    let last_synced_at: UInt64?
    let last_error: String?
    let notice: String?
}

struct ManagedVpnNodeProbe: Codable, Equatable {
    let latency_ms: UInt64?
    let egress_ip: String?
    let country: String?
    let region: String?
    let isp: String?
    let checked_at: Double?
    let error: String?
}

struct ManagedVpnNode: Codable, Equatable, Identifiable {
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
    let probe: ManagedVpnNodeProbe?

    var isBuiltinService: Bool { provider_kind == "builtin_service" }

    var regionCode: String {
        if let cc = probe?.country?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
           cc.count == 2, cc.allSatisfy(\.isLetter) {
            return cc == "UK" ? "GB" : cc
        }
        let upper = name.uppercased()
        if name.contains("🇬🇧") || name.contains("英国") || upper.contains(" UK") || upper.contains("UK ") || upper.hasPrefix("UK") || upper.contains("LONDON") { return "GB" }
        if name.contains("🇺🇸") || name.contains("美国") || upper.contains(" US") || upper.contains("US ") || upper.hasPrefix("US") || upper.contains("LOS ANGELES") || upper.contains("NEW YORK") || upper.contains("SAN JOSE") { return "US" }
        if name.contains("🇯🇵") || name.contains("日本") || upper.contains(" JP") || upper.contains("JP ") || upper.hasPrefix("JP") || upper.contains("TOKYO") || upper.contains("OSAKA") { return "JP" }
        if name.contains("🇸🇬") || name.contains("新加坡") || upper.contains(" SG") || upper.contains("SG ") || upper.hasPrefix("SG") || upper.contains("SINGAPORE") { return "SG" }
        if name.contains("🇭🇰") || name.contains("香港") || upper.contains(" HK") || upper.contains("HK ") || upper.hasPrefix("HK") || upper.contains("HONG KONG") { return "HK" }
        if name.contains("🇹🇼") || name.contains("台湾") || upper.contains(" TW") || upper.contains("TW ") || upper.hasPrefix("TW") || upper.contains("TAIPEI") { return "TW" }
        if name.contains("🇩🇪") || name.contains("德国") || upper.contains(" DE") || upper.contains("DE ") || upper.hasPrefix("DE") || upper.contains("FRANKFURT") { return "DE" }
        if name.contains("🇰🇷") || name.contains("韩国") || upper.contains(" KR") || upper.contains("KR ") || upper.hasPrefix("KR") || upper.contains("SEOUL") { return "KR" }
        return "OTHER"
    }

    static func regionLabel(_ code: String) -> String {
        switch code {
        case "GB": return "🇬🇧 英国"
        case "US": return "🇺🇸 美国"
        case "JP": return "🇯🇵 日本"
        case "SG": return "🇸🇬 新加坡"
        case "HK": return "🇭🇰 香港"
        case "TW": return "🇹🇼 台湾"
        case "DE": return "🇩🇪 德国"
        case "KR": return "🇰🇷 韩国"
        default: return "🌐 其他"
        }
    }
}

struct ManagedVpnSubscription: Codable, Equatable, Identifiable {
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

struct ManagedVpnStatusPayload: Codable, Equatable {
    let status: String
    let mode: String
    let runtime: ManagedVpnRuntimeInfo
    let core: ManagedVpnCoreStatus
    let service: ManagedVpnServiceSummary
    let subscriptions: [ManagedVpnSubscription]?
    let selected_node: ManagedVpnNode?
    let node_count: Int
    let nodes: [ManagedVpnNode]
}

struct ManagedVpnImportPreviewPayload: Codable, Equatable {
    let status: String
    let preview: Bool?
    let count: Int
    let nodes: [ManagedVpnNode]
}

struct ManagedVpnProbeResponse: Codable, Equatable {
    let status: String
    let id: String
    let name: String
    let probe: ManagedVpnNodeProbe
}

/// Thin UI state adapter for `watch-engine vpn ...`.
/// Never parses credentials, never spawns `watch-vpn-core`, and never stores secrets.
@MainActor
final class ManagedVpnStore: ObservableObject {
    let isFixture: Bool

    @Published private(set) var mode: ManagedVpnMode = .external
    @Published private(set) var runtime: ManagedVpnRuntimeInfo?
    @Published private(set) var core: ManagedVpnCoreStatus?
    @Published private(set) var service: ManagedVpnServiceSummary?
    @Published private(set) var subscriptions: [ManagedVpnSubscription] = []
    @Published private(set) var selectedNode: ManagedVpnNode?
    @Published private(set) var nodes: [ManagedVpnNode] = []
    @Published private(set) var busy = false
    @Published private(set) var batchProbing = false
    @Published private(set) var probingNodeIDs: Set<String> = []
    @Published private(set) var message: String = ""
    @Published private(set) var messageIsWarning = false
    @Published private(set) var errorMessage: String?
    private var messageClearTask: Task<Void, Never>?

    init(isFixture: Bool = false) {
        self.isFixture = isFixture
        if isFixture {
            self.mode = .external
            self.core = ManagedVpnCoreStatus(available: true, source: "fixture", sha256_prefix: "fixture00000", error_code: nil, message: nil)
            self.service = ManagedVpnServiceSummary(configured: false, label: "", host: "", has_token: false, last_synced_at: nil, last_error: nil, notice: nil)
            self.runtime = ManagedVpnRuntimeInfo(schema: 1, mode: "external", state: "inactive", pid: nil, node_id: nil, node_name: nil, protocol_label: nil, upstream_endpoint: nil, started_at: nil, updated_at: nil, error_code: nil, error_message: nil)
        }
    }

    var selectedNodeID: String? { selectedNode?.id }
    var builtinNodes: [ManagedVpnNode] { nodes.filter(\.isBuiltinService) }
    var customNodes: [ManagedVpnNode] { nodes.filter { !$0.isBuiltinService } }

    func refresh() async {
        guard !isFixture else { return }
        do {
            let data = try await runCommand(["vpn", "status"])
            let decoded = try JSONDecoder().decode(ManagedVpnStatusPayload.self, from: data)
            applyStatus(decoded)
            errorMessage = nil
        } catch {
            errorMessage = extractErrorMessage(error)
        }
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
            return
        }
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
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func previewImport(text: String, provider: String = "custom") async -> Result<[ManagedVpnNode], Error> {
        guard !isFixture else { return .success([]) }
        do {
            let body = try JSONSerialization.data(withJSONObject: ["text": text])
            let data = try await runCommand(["vpn", "import", "--preview", "--provider", provider], input: body)
            let decoded = try JSONDecoder().decode(ManagedVpnImportPreviewPayload.self, from: data)
            return .success(decoded.nodes)
        } catch {
            return .failure(error)
        }
    }

    func commitImport(text: String?, url: String?, label: String? = nil, provider: String = "custom") async -> Bool {
        guard !isFixture else { return true }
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
            return true
        } catch {
            errorMessage = extractErrorMessage(error)
            return false
        }
    }

    func selectNode(id: String) async {
        guard !isFixture else { return }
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
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func selectAndActivateNode(id: String) async {
        guard !isFixture else { return }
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
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func deleteNode(id: String) async {
        guard !isFixture else { return }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "delete", "--id", id, "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "已删除节点", warning: false)
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func syncSubscription(id: String) async {
        guard !isFixture else { return }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "sub-sync", "--id", id, "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "订阅已同步", warning: false)
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
            await refresh()
        }
    }

    func deleteSubscription(id: String) async {
        guard !isFixture else { return }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "sub-delete", "--id", id, "--apply"])
            setStatusMessage(extractMessage(from: data) ?? "订阅已删除", warning: false)
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func probeNode(id: String) async {
        guard !isFixture else { return }
        probingNodeIDs.insert(id)
        errorMessage = nil
        defer { probingNodeIDs.remove(id) }
        do {
            let data = try await runCommand(["vpn", "probe", "--id", id])
            _ = try? JSONDecoder().decode(ManagedVpnProbeResponse.self, from: data)
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func probeBatch(ids: [String]) async {
        guard !isFixture, !batchProbing else { return }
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
            setStatusMessage(extractMessage(from: data) ?? "已完成并发测速", warning: false)
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    func saveAndSyncBuiltinService(url: String, token: String, label: String) async -> Bool {
        guard !isFixture else { return true }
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
                message = "自带 VPN 服务已同步，共获取 \(count) 个节点"
            } else {
                message = "自带 VPN 服务已保存并同步"
            }
            await refresh()
            return true
        } catch {
            errorMessage = extractErrorMessage(error)
            await refresh()
            return false
        }
    }

    func syncBuiltinService() async {
        guard !isFixture else { return }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let syncData = try await runCommand(["vpn", "service-sync", "--apply"])
            if let obj = try? JSONSerialization.jsonObject(with: syncData) as? [String: Any],
               let count = obj["count"] as? Int {
                message = "自带 VPN 服务同步完成（共 \(count) 个节点）"
            } else {
                message = "自带 VPN 服务同步完成"
            }
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
            await refresh()
        }
    }

    func clearBuiltinService() async {
        guard !isFixture else { return }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let data = try await runCommand(["vpn", "service-clear", "--apply"])
            message = extractMessage(from: data) ?? "已清除自带 VPN 服务配置"
            await refresh()
        } catch {
            errorMessage = extractErrorMessage(error)
        }
    }

    private func applyStatus(_ payload: ManagedVpnStatusPayload) {
        mode = ManagedVpnMode(rawValue: payload.mode) ?? .external
        runtime = payload.runtime
        core = payload.core
        service = payload.service
        subscriptions = payload.subscriptions ?? []
        selectedNode = payload.selected_node
        nodes = payload.nodes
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

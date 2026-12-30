import Foundation
import Combine

struct IpScoreFactor: Codable, Identifiable, Sendable {
    let id: String
    let label: String
    let delta: Int
    let status: String
    let detail: String
}

struct IpScoreSummary: Codable, Sendable {
    let value: Int
    let tier: String
    let label: String
    let factors: [IpScoreFactor]
}

struct IpUsageProfile: Codable, Sendable {
    let kind: String
    let label: String
    let native_status: String
    let native_label: String
    let native_detail: String
    let registered_country_code: String
    let registered_country_source: String
    let system_timezone: String
    let timezone_aligned: Bool?
}

struct IpAbuserMetric: Codable, Sendable {
    let raw: String
    let ratio: Double?
    let tier: String
    let tier_zh: String
}

struct IpAbuserSummary: Codable, Sendable {
    let company: IpAbuserMetric
    let asn: IpAbuserMetric
}

struct IpRealtimeRisk: Codable, Sendable {
    let score: Int
    let tier: String
    let tier_zh: String
    let summary: String
    let source: String
}

struct IpPeeringSummary: Codable, Sendable {
    var info_type: String? = nil
    var info_scope: String? = nil
    var policy: String? = nil
    var irr_as_set: String? = nil
    var ipv4_prefixes: Int? = nil
    var ipv6_prefixes: Int? = nil
    var ix_count: Int? = nil
    var fac_count: Int? = nil
}

struct IpRpkiRoa: Codable, Sendable {
    let origin: String
    let prefix: String
    let max_length: Int?
    let validity: String
}

struct IpRpkiSummary: Codable, Sendable {
    let status: String
    let label: String
    let prefix: String
    let resource: String
    let roas: [IpRpkiRoa]
}

struct IpGeoSourceRow: Codable, Identifiable, Sendable {
    let source: String
    let country_code: String
    let country: String
    let region: String
    let city: String
    let latitude: Double?
    let longitude: Double?
    let timezone: String
    var id: String { source }
}

struct IpCoordinates: Codable, Sendable {
    let lat: Double
    let lon: Double
}

struct IpGeoConsistency: Codable, Sendable {
    let consistent: Bool
    let countries: [String]
    let max_drift_km: Double?
    let coordinates: IpCoordinates?
    let sources: [IpGeoSourceRow]
}

struct IpScenarioVerdict: Codable, Sendable {
    let grade: String
    let status: String
    let detail: String
}

struct IpAiScenarios: Codable, Sendable {
    let claude: IpScenarioVerdict
    let chatgpt: IpScenarioVerdict
    let api: IpScenarioVerdict
}

struct IpEdgeTrace: Codable, Sendable {
    let ip: String
    let country_code: String
    let colo: String
    let colo_city: String
    let tls: String
    let http: String
    let sni: String
    let warp: String
    let kex: String
    let gateway: String
}

struct IpRelatedDomain: Codable, Identifiable, Sendable {
    let domain: String
    let via: String
    var id: String { domain + ":" + via }
}

struct IpIntelReport: Codable, Sendable {
    let schema: Int?
    let status: String
    var ip: String? = nil
    var query: String? = nil
    var queriedAt: Double? = nil
    var finishedAt: Double? = nil
    var transport: String? = nil
    var error: String? = nil
    var sha256: String? = nil
    var cache_state: String? = nil

    var country: String? = nil
    var countryCode: String? = nil
    var registered_country_code: String? = nil
    var region: String? = nil
    var city: String? = nil
    var timezone: String? = nil
    var local_time: String? = nil
    var cidr: String? = nil
    var rdns: String? = nil
    var rdns_class: String? = nil
    var rdns_note: String? = nil
    var asn: Int? = nil
    var asOrganization: String? = nil
    var asn_kind: String? = nil
    var asn_allocated: String? = nil
    var allocation_status: String? = nil
    var rir: String? = nil
    var company_name: String? = nil
    var company_type: String? = nil
    var company_domain: String? = nil
    var company_network: String? = nil
    var company_address: String? = nil
    var datacenter_name: String? = nil
    var vpn_service: String? = nil
    var vpn_region: String? = nil
    var abuse_email: String? = nil

    var is_residential: Bool? = nil
    var is_datacenter: Bool? = nil
    var is_hosting: Bool? = nil
    var is_vpn: Bool? = nil
    var is_proxy: Bool? = nil
    var is_tor: Bool? = nil
    var is_crawler: Bool? = nil
    var is_abuser: Bool? = nil
    var is_mobile: Bool? = nil
    var is_satellite: Bool? = nil
    var is_anycast: Bool? = nil
    var is_bogon: Bool? = nil

    var score: IpScoreSummary? = nil
    var usage: IpUsageProfile? = nil
    var abuser: IpAbuserSummary? = nil
    var realtime_risk: IpRealtimeRisk? = nil
    var peering: IpPeeringSummary? = nil
    var rpki: IpRpkiSummary? = nil
    var geo_consistency: IpGeoConsistency? = nil
    var ai_scenarios: IpAiScenarios? = nil
    var edge_trace: IpEdgeTrace? = nil
    var related_domains: [IpRelatedDomain]? = nil
    var source_statuses: CoffeeJSON? = nil

    var isComplete: Bool {
        status == "complete" && score != nil && (ip?.isEmpty == false)
    }

    static func failure(query: String, message: String) -> IpIntelReport {
        let now = Date().timeIntervalSince1970
        return IpIntelReport(
            schema: 1,
            status: "error",
            ip: query.isEmpty ? nil : query,
            query: query,
            queriedAt: now,
            finishedAt: now,
            error: message
        )
    }
}

private final class IpIntelRunner: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var cancelled = false

    func cancel() {
        lock.lock()
        cancelled = true
        let child = process
        lock.unlock()
        if let child, child.isRunning {
            let pid = child.processIdentifier
            child.terminate()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) {
                if child.isRunning && pid > 0 {
                    kill(pid, SIGKILL)
                }
            }
        }
    }

    func run(ip: String?, force: Bool = false) -> IpIntelReport {
        let query = ip?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard let engine = Bundle.main.url(forResource: "watch-engine", withExtension: nil),
              FileManager.default.isExecutableFile(atPath: engine.path) else {
            return .failure(query: query, message: "找不到 Rust 权威 IP 情报引擎组件（watch-engine）。")
        }
        let task = Process()
        let out = Pipe()
        task.executableURL = engine
        var args = query.isEmpty ? ["ip-intel"] : ["ip-intel", "--ip", query]
        if force { args.append("--refresh") }
        task.arguments = args
        var env = ProcessInfo.processInfo.environment
        env["CW_UI_LANG"] = WatchDisplayPreferences.shared.effectiveLanguage.rawValue
        task.environment = env
        task.standardOutput = out
        task.standardError = FileHandle.nullDevice

        lock.lock()
        if cancelled {
            lock.unlock()
            return .failure(query: query, message: tr("查询已取消"))
        }
        process = task
        do {
            try task.run()
        } catch {
            process = nil
            lock.unlock()
            return .failure(query: query, message: "启动 IP 情报组件失败")
        }
        lock.unlock()

        let killer = DispatchWorkItem { [weak self] in self?.cancel() }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 22, execute: killer)
        let bytes = out.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        killer.cancel()

        lock.lock()
        process = nil
        let wasCancelled = cancelled
        lock.unlock()

        if wasCancelled {
            return .failure(query: query, message: "查询已取消或超过时限")
        }
        guard bytes.count <= 1_048_576,
              let decoded = try? JSONDecoder().decode(IpIntelReport.self, from: bytes) else {
            return .failure(query: query, message: "IP 情报回执解析失败")
        }
        return decoded
    }
}

// MARK: - BGP Routing Topology & Network Address Attribution Models

struct BgpTopologyNode: Codable, Equatable, Identifiable {
    var id: String { "\(role):\(asn)" }
    let asn: Int
    let asn_label: String
    let holder: String
    let as_name: String
    let org_name: String
    let role: String
    let is_tier1: Bool
    let country_code: String
    let country_zh: String
    let rir: String
    let short_address: String
    let registered_address: String
    let network_scope: String
    let primary_prefix: String?
    let route_count: Int?
    let share_percent: Double?
    let abuse_mailbox: String?
}

struct BgpTopologyEdge: Codable, Equatable, Identifiable {
    var id: String { "\(layer):\(from_asn)->\(to_asn)" }
    let from_asn: Int
    let to_asn: Int
    let layer: Int
    let route_count: Int
    let share_percent: Double
}

struct BgpSnapshotOption: Codable, Equatable, Identifiable {
    let id: String
    let label: String
    let date: String
    let active: Bool
}

struct BgpTopologyReport: Codable, Equatable {
    let schema: Int?
    let status: String
    let ip: String?
    let prefix: String?
    let queryTime: String?
    let snapshotDate: String?
    let isHistorical: Bool?
    let totalRoutes: Int?
    let totalDirectUpstreams: Int?
    let snapshots: [BgpSnapshotOption]?
    let origin: BgpTopologyNode?
    let directUpstreams: [BgpTopologyNode]?
    let secondUpstreams: [BgpTopologyNode]?
    let edges: [BgpTopologyEdge]?
    let queriedAt: Double?
    let finishedAt: Double?
    let transport: String?
    let error: String?

    var isComplete: Bool { status == "complete" && origin != nil }

    var allNodesOrdered: [BgpTopologyNode] {
        var list: [BgpTopologyNode] = []
        if let o = origin { list.append(o) }
        list.append(contentsOf: directUpstreams ?? [])
        list.append(contentsOf: secondUpstreams ?? [])
        return list
    }

    static func failure(ip: String, message: String) -> BgpTopologyReport {
        let now = Date().timeIntervalSince1970
        return BgpTopologyReport(
            schema: 1, status: "error", ip: ip, prefix: nil, queryTime: nil,
            snapshotDate: nil, isHistorical: false, totalRoutes: nil, totalDirectUpstreams: nil,
            snapshots: nil, origin: nil, directUpstreams: nil, secondUpstreams: nil, edges: nil,
            queriedAt: now, finishedAt: now, transport: nil, error: message
        )
    }
}

final class BgpTopologyRunner: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var cancelled = false

    func cancel() {
        lock.lock()
        cancelled = true
        let active = process
        lock.unlock()
        if active?.isRunning == true {
            active?.terminate()
        }
    }

    func run(ip: String?, date: String?, force: Bool = false) -> BgpTopologyReport {
        let queryIP = ip?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let queryDate = date?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard let engine = Bundle.main.url(forResource: "watch-engine", withExtension: nil),
              FileManager.default.isExecutableFile(atPath: engine.path) else {
            return .failure(ip: queryIP, message: "找不到 Rust 权威路由引擎组件（watch-engine）。")
        }
        let task = Process()
        let out = Pipe()
        task.executableURL = engine
        var args = ["bgp-topology"]
        if !queryIP.isEmpty { args += ["--ip", queryIP] }
        if !queryDate.isEmpty && queryDate != "live" { args += ["--date", queryDate] }
        if force { args.append("--refresh") }
        task.arguments = args
        var env = ProcessInfo.processInfo.environment
        env["CW_UI_LANG"] = WatchDisplayPreferences.shared.effectiveLanguage.rawValue
        task.environment = env
        task.standardOutput = out
        task.standardError = FileHandle.nullDevice

        lock.lock()
        if cancelled {
            lock.unlock()
            return .failure(ip: queryIP, message: tr("BGP 拓扑查询已取消"))
        }
        process = task
        do {
            try task.run()
        } catch {
            process = nil
            lock.unlock()
            return .failure(ip: queryIP, message: "启动 BGP 路由拓扑引擎失败")
        }
        lock.unlock()

        let killer = DispatchWorkItem { [weak self] in self?.cancel() }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 25, execute: killer)
        let bytes = out.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        killer.cancel()

        lock.lock()
        process = nil
        let wasCancelled = cancelled
        lock.unlock()

        if wasCancelled {
            return .failure(ip: queryIP, message: "BGP 路由拓扑查询已取消或超过时限")
        }
        guard bytes.count <= 2_097_152,
              let decoded = try? JSONDecoder().decode(BgpTopologyReport.self, from: bytes) else {
            return .failure(ip: queryIP, message: "BGP 路由拓扑回执解析失败")
        }
        return decoded
    }
}

@MainActor
final class IpIntelStore: ObservableObject {
    @Published var queryInput = ""
    @Published private(set) var customQueryIP: String? = nil
    @Published private(set) var currentExitIP = ""
    @Published private(set) var reports: [String: IpIntelReport] = [:]
    @Published private(set) var isRunning = false
    @Published private(set) var errorMessage: String?
    @Published private(set) var ipapiKeyMasked: String?
    @Published private(set) var ipapiKeyFeedback: String?
    @Published private(set) var savingKey = false
    @Published private(set) var bgpReports: [String: BgpTopologyReport] = [:]
    @Published private(set) var bgpRunning = false
    @Published private(set) var bgpErrorMessage: String?
    @Published var selectedBgpDate: String? = nil

    var selectedIP: String { customQueryIP ?? currentExitIP }

    let isFixture: Bool
    private static let maxCachedReports = 32
    private static let maxCachedBgpReports = 16
    private let ttl: TimeInterval = 1800
    private var runner: IpIntelRunner?
    private var activeGeneration: UUID?
    private var activeQueryTargetIP: String?
    private var activeQueryIsCustom = false
    private var activeQueryStartedAt: Date?
    private var ipapiKeyLoaded = false
    private var ipapiKeyLoading = false
    private var bgpRunner: BgpTopologyRunner?
    private var activeBgpGeneration: UUID?

    init(isFixture: Bool = false) {
        #if UI_REVIEW
        self.isFixture = true
        #else
        self.isFixture = isFixture
        #endif
        if self.isFixture {
            loadFixture()
        }
    }

    var currentReport: IpIntelReport? {
        if let custom = customQueryIP, !custom.isEmpty {
            return reports[custom]
        }
        if !currentExitIP.isEmpty {
            return reports[currentExitIP]
        }
        return nil
    }

    func report(for ip: String) -> IpIntelReport? {
        guard let canonical = LeakIPAddress(ip)?.canonical else { return nil }
        return reports[canonical]
    }

    func isFresh(_ ip: String, now: Date = Date()) -> Bool {
        guard let r = report(for: ip), let ts = r.finishedAt else { return false }
        let age = now.timeIntervalSince1970 - ts
        return age >= 0 && age < ttl
    }

    private func storeReport(_ report: IpIntelReport, for canonical: String) {
        reports[canonical] = report
        trimReportsCache()
    }

    private func trimReportsCache() {
        guard reports.count > Self.maxCachedReports else { return }
        let pinned = Set([currentExitIP, customQueryIP ?? ""].filter { !$0.isEmpty })
        let evictionCandidates = reports
            .filter { !pinned.contains($0.key) }
            .sorted { ($0.value.finishedAt ?? $0.value.queriedAt ?? 0) < ($1.value.finishedAt ?? $1.value.queriedAt ?? 0) }
        var excess = reports.count - Self.maxCachedReports
        for item in evictionCandidates where excess > 0 {
            reports.removeValue(forKey: item.key)
            excess -= 1
        }
    }

    private func storeBgpReport(_ report: BgpTopologyReport, for key: String) {
        bgpReports[key] = report
        trimBgpReportsCache()
    }

    private func trimBgpReportsCache() {
        guard bgpReports.count > Self.maxCachedBgpReports else { return }
        let activeKey = selectedIP.isEmpty ? "" : "\(selectedIP)#\(selectedBgpDate ?? "live")"
        let evictionCandidates = bgpReports
            .filter { $0.key != activeKey }
            .sorted { ($0.value.finishedAt ?? $0.value.queriedAt ?? 0) < ($1.value.finishedAt ?? $1.value.queriedAt ?? 0) }
        var excess = bgpReports.count - Self.maxCachedBgpReports
        for item in evictionCandidates where excess > 0 {
            bgpReports.removeValue(forKey: item.key)
            excess -= 1
        }
    }

    func noteLiveExit(_ rawIP: String) {
        guard let parsed = LeakIPAddress(rawIP), parsed.isPublic else { return }
        let ip = parsed.canonical
        let changed = (ip != currentExitIP)
        if changed {
            currentExitIP = ip
        }
        if customQueryIP == ip {
            customQueryIP = nil
        }
        if isFixture {
            if reports[ip] == nil {
                storeReport(Self.fixtureReport(for: ip), for: ip)
            }
            return
        }
        guard customQueryIP == nil else { return }
        if changed {
            if isRunning && !activeQueryIsCustom {
                if activeQueryTargetIP == ip {
                    return
                }
                if activeQueryTargetIP == nil,
                   let startedAt = activeQueryStartedAt,
                   Date().timeIntervalSince(startedAt) < 2.0 {
                    return
                }
            }
            query(ip: ip, force: false, isCustom: false)
        } else if !isFresh(ip) && !isRunning {
            query(ip: ip, force: false, isCustom: false)
        }
    }

    func noteEnvironmentExit(_ rawIP: String) {
        noteLiveExit(rawIP)
    }

    func refreshIfStaleOnWake() {
        guard !isFixture, customQueryIP == nil else { return }
        if currentExitIP.isEmpty {
            if !isRunning {
                queryCurrentExit(force: true)
            }
        } else if !isFresh(currentExitIP) {
            query(ip: currentExitIP, force: true, isCustom: false)
        }
    }

    func focusAndQuery(_ rawIP: String) {
        let trimmed = rawIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            customQueryIP = nil
            queryInput = ""
            queryCurrentExit(force: true)
            return
        }
        guard let parsed = LeakIPAddress(trimmed), parsed.isPublic else {
            errorMessage = "请输入有效的公网单播 IPv4 或 IPv6；本机与保留网段不提交查询。"
            return
        }
        let canonical = parsed.canonical
        if canonical == currentExitIP {
            customQueryIP = nil
            queryInput = ""
            query(ip: canonical, force: false, isCustom: false)
        } else {
            customQueryIP = canonical
            queryInput = canonical
            query(ip: canonical, force: false, isCustom: true)
        }
    }

    func queryCurrentExit(force: Bool = true) {
        customQueryIP = nil
        queryInput = ""
        if !force, !currentExitIP.isEmpty, isFresh(currentExitIP) {
            errorMessage = nil
            return
        }
        query(ip: nil, force: force, isCustom: false)
    }

    func submitCustomOrCurrent() {
        let trimmed = queryInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            queryCurrentExit(force: true)
        } else {
            guard let parsed = LeakIPAddress(trimmed), parsed.isPublic else {
                errorMessage = "请输入有效的公网单播 IPv4 或 IPv6；本机与保留网段不提交查询。"
                return
            }
            let canonical = parsed.canonical
            customQueryIP = (canonical == currentExitIP) ? nil : canonical
            query(ip: canonical, force: true, isCustom: canonical != currentExitIP)
        }
    }

    func cancel() {
        activeGeneration = nil
        activeQueryTargetIP = nil
        activeQueryIsCustom = false
        activeQueryStartedAt = nil
        runner?.cancel()
        runner = nil
        isRunning = false
        activeBgpGeneration = nil
        bgpRunner?.cancel()
        bgpRunner = nil
        bgpRunning = false
    }

    func loadIpapiKeyStatus(force: Bool = false) {
        if isFixture { return }
        if !force && (ipapiKeyLoaded || ipapiKeyLoading) { return }
        ipapiKeyLoading = true
        Task.detached(priority: .utility) {
            let data = try? SwitcherCommandRunner.run(["config", "ipapi-key-status"])
            let didLoad = (data != nil)
            let masked: String? = data.flatMap { bytes in
                (try? JSONSerialization.jsonObject(with: bytes) as? [String: Any])?["masked"] as? String
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.ipapiKeyLoading = false
                if didLoad {
                    self.ipapiKeyLoaded = true
                }
                if self.ipapiKeyMasked != masked {
                    self.ipapiKeyMasked = masked
                }
            }
        }
    }

    func saveIpapiKey(_ rawKey: String) async -> Bool {
        let trimmed = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            ipapiKeyFeedback = "请输入有效的 ipapi.is API Key。"
            return false
        }
        savingKey = true
        ipapiKeyFeedback = nil
        defer { savingKey = false }
        if isFixture {
            ipapiKeyMasked = "fixt••••key1"
            ipapiKeyFeedback = "已保存密钥。"
            return true
        }
        do {
            let payload = try JSONSerialization.data(withJSONObject: ["api_key": trimmed])
            let out = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["config", "ipapi-key-save", "--apply"], input: payload)
            }.value
            let obj = (try? JSONSerialization.jsonObject(with: out) as? [String: Any]) ?? [:]
            if obj["status"] as? String == "error" {
                ipapiKeyFeedback = (obj["message"] as? String) ?? "保存密钥失败。"
                return false
            }
            ipapiKeyLoaded = true
            ipapiKeyMasked = obj["masked"] as? String
            ipapiKeyFeedback = (obj["message"] as? String) ?? "已保存密钥并刷新缓存。"
            reports.removeAll()
            queryCurrentExit(force: true)
            return true
        } catch {
            ipapiKeyFeedback = error.localizedDescription
            return false
        }
    }

    func clearIpapiKey() async {
        savingKey = true
        ipapiKeyFeedback = nil
        defer { savingKey = false }
        if isFixture {
            ipapiKeyMasked = nil
            ipapiKeyFeedback = "已清除密钥。"
            return
        }
        do {
            let out = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["config", "ipapi-key-clear", "--apply"])
            }.value
            let obj = (try? JSONSerialization.jsonObject(with: out) as? [String: Any]) ?? [:]
            ipapiKeyLoaded = true
            ipapiKeyMasked = nil
            ipapiKeyFeedback = (obj["message"] as? String) ?? "已移除密钥。"
            reports.removeAll()
            queryCurrentExit(force: true)
        } catch {
            ipapiKeyFeedback = error.localizedDescription
        }
    }

    func query(ip: String?, force: Bool, isCustom: Bool = false) {
        if let ip, !ip.isEmpty, !force, isFresh(ip) {
            if isRunning {
                cancel()
            }
            if isCustom {
                customQueryIP = (ip == currentExitIP) ? nil : ip
            } else {
                customQueryIP = nil
            }
            errorMessage = nil
            return
        }
        if isFixture {
            loadFixture()
            if let ip, !ip.isEmpty {
                if isCustom {
                    customQueryIP = (ip == currentExitIP) ? nil : ip
                } else {
                    customQueryIP = nil
                }
                if reports[ip] == nil {
                    storeReport(Self.fixtureReport(for: ip), for: ip)
                }
            } else {
                customQueryIP = nil
            }
            errorMessage = nil
            return
        }

        cancel()
        let gen = UUID()
        let activeRunner = IpIntelRunner()
        activeGeneration = gen
        activeQueryTargetIP = ip
        activeQueryIsCustom = isCustom
        activeQueryStartedAt = Date()
        runner = activeRunner
        isRunning = true
        if isCustom || force || currentReport == nil {
            errorMessage = nil
        }
        if let ip, !ip.isEmpty {
            if isCustom {
                customQueryIP = (ip == currentExitIP) ? nil : ip
            } else {
                customQueryIP = nil
            }
        } else if !isCustom {
            customQueryIP = nil
        }

        Task { [weak self] in
            let report = await Task.detached(priority: .utility) {
                activeRunner.run(ip: ip, force: force)
            }.value
            guard let self, self.activeGeneration == gen else { return }
            let wasCustom = self.activeQueryIsCustom
            self.activeGeneration = nil
            self.activeQueryTargetIP = nil
            self.activeQueryIsCustom = false
            self.activeQueryStartedAt = nil
            self.runner = nil
            self.isRunning = false

            if report.isComplete, let resolvedIP = report.ip, let canonical = LeakIPAddress(resolvedIP)?.canonical {
                self.storeReport(report, for: canonical)
                if wasCustom {
                    self.customQueryIP = (canonical == self.currentExitIP) ? nil : canonical
                } else {
                    self.customQueryIP = nil
                    if ip == nil || ip?.isEmpty == true || self.currentExitIP.isEmpty {
                        if self.currentExitIP.isEmpty {
                            self.currentExitIP = canonical
                        } else if self.currentExitIP != canonical, !self.isFresh(self.currentExitIP) {
                            let followUpIP = self.currentExitIP
                            self.errorMessage = nil
                            self.query(ip: followUpIP, force: false, isCustom: false)
                            return
                        }
                    }
                }
                self.errorMessage = nil
            } else {
                // SWR: keep existing verified report for the same IP on transient background refresh failure
                let targetKey = (ip?.isEmpty == false) ? LeakIPAddress(ip!)?.canonical : self.currentExitIP
                let hasSameIpGood = targetKey.flatMap { self.reports[$0]?.isComplete } == true
                if wasCustom || force || !hasSameIpGood {
                    self.errorMessage = report.error ?? "未取得权威 IP 风控画像"
                }
            }
        }
    }

    var currentBgpReport: BgpTopologyReport? {
        let ip = selectedIP
        guard !ip.isEmpty else { return nil }
        let dateKey = selectedBgpDate ?? "live"
        return bgpReports["\(ip)#\(dateKey)"] ?? (dateKey == "live" ? bgpReports["\(ip)#live"] : nil)
    }

    func queryBgpTopology(ip: String? = nil, date: String? = nil, force: Bool = false) {
        let targetIP = (ip ?? (selectedIP.isEmpty ? nil : selectedIP))?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedDate = (date == nil || date == "live" || date?.isEmpty == true) ? nil : date
        selectedBgpDate = normalizedDate
        let dateKey = normalizedDate ?? "live"

        if isFixture {
            let resolved = (targetIP?.isEmpty == false) ? targetIP! : (currentExitIP.isEmpty ? "203.0.113.88" : currentExitIP)
            storeBgpReport(Self.fixtureBgpTopology(for: resolved, date: normalizedDate), for: "\(resolved)#\(dateKey)")
            bgpErrorMessage = nil
            return
        }

        if !force, let resolved = targetIP, !resolved.isEmpty,
           let cached = bgpReports["\(resolved)#\(dateKey)"],
           cached.isComplete,
           let ts = cached.finishedAt,
           Date().timeIntervalSince1970 - ts < (normalizedDate == nil ? 600 : 86400) {
            bgpErrorMessage = nil
            return
        }

        bgpRunner?.cancel()
        let nextRunner = BgpTopologyRunner()
        let gen = UUID()
        bgpRunner = nextRunner
        activeBgpGeneration = gen
        bgpRunning = true
        bgpErrorMessage = nil

        Task { [weak self] in
            let report = await Task.detached(priority: .utility) {
                nextRunner.run(ip: targetIP, date: normalizedDate, force: force)
            }.value
            guard let self, self.activeBgpGeneration == gen else { return }
            self.activeBgpGeneration = nil
            self.bgpRunner = nil
            self.bgpRunning = false

            if report.isComplete, let resolved = report.ip, let canonical = LeakIPAddress(resolved)?.canonical {
                self.storeBgpReport(report, for: "\(canonical)#\(dateKey)")
                if (targetIP == nil || targetIP?.isEmpty == true) && self.currentExitIP.isEmpty {
                    self.currentExitIP = canonical
                }
                self.bgpErrorMessage = nil
            } else {
                self.bgpErrorMessage = report.error ?? "未取得权威 BGP 路由拓扑数据"
            }
        }
    }

    func loadFixture() {
        let sample = Self.fixtureReport(for: "203.0.113.88")
        reports["203.0.113.88"] = sample
        reports["8.8.8.8"] = Self.fixtureReport(for: "8.8.8.8", datacenter: true)
        bgpReports["203.0.113.88#live"] = Self.fixtureBgpTopology(for: "203.0.113.88", date: nil)
        bgpReports["8.8.8.8#live"] = Self.fixtureBgpTopology(for: "8.8.8.8", date: nil)
        if currentExitIP.isEmpty {
            currentExitIP = "203.0.113.88"
        }
    }

    static func fixtureBgpTopology(for ip: String, date: String?) -> BgpTopologyReport {
        let now = Date().timeIntervalSince1970
        let snapDate = date ?? "2026-12-02"
        let origin = BgpTopologyNode(
            asn: 2516, asn_label: "AS2516", holder: "KDDI CORPORATION", as_name: "KDDI",
            org_name: "KDDI CORPORATION", role: "origin", is_tier1: false,
            country_code: "JP", country_zh: "日本", rir: "APNIC",
            short_address: "Chiyoda-ku, Tokyo · JP",
            registered_address: "Garden Air Tower, 3-10-10 Iidabashi, Chiyoda-ku, Tokyo 102-8460, Japan",
            network_scope: "日本自治域源起点 · 宣告网段 222.10.0.0/16",
            primary_prefix: "222.10.0.0/16", route_count: 331, share_percent: 100.0, abuse_mailbox: "abuse@dion.ne.jp"
        )
        let directs: [BgpTopologyNode] = [
            .init(asn: 1299, asn_label: "AS1299", holder: "TWELVE99 Arelion Sweden AB", as_name: "TWELVE99", org_name: "Arelion Sweden AB", role: "direct_upstream", is_tier1: true, country_code: "SE", country_zh: "瑞典", rir: "RIPE", short_address: "Solna, Stockholm · SE", registered_address: "Evenemangsgatan 2C, SE-169 79 Solna, Stockholm, Sweden", network_scope: "Tier-1 全球免结算骨干网 · Solna, Stockholm · SE", primary_prefix: nil, route_count: 74, share_percent: 22.4, abuse_mailbox: "abuse@twelve99.net"),
            .init(asn: 3356, asn_label: "AS3356", holder: "Level 3 Parent, LLC", as_name: "LEVEL3", org_name: "Level 3 Parent, LLC (Lumen)", role: "direct_upstream", is_tier1: true, country_code: "US", country_zh: "美国", rir: "ARIN", short_address: "Monroe, LA / Broomfield, CO · US", registered_address: "100 CenturyLink Drive, Monroe, LA 71203, United States", network_scope: "Tier-1 全球免结算骨干网 · Monroe, LA · US", primary_prefix: nil, route_count: 57, share_percent: 17.2, abuse_mailbox: "abuse@level3.com"),
            .init(asn: 174, asn_label: "AS174", holder: "Cogent Communications", as_name: "COGENT-174", org_name: "Cogent Communications", role: "direct_upstream", is_tier1: true, country_code: "US", country_zh: "美国", rir: "ARIN", short_address: "Washington, DC · US", registered_address: "2450 N Street NW, Washington, DC 20037, United States", network_scope: "Tier-1 全球免结算骨干网 · Washington, DC · US", primary_prefix: nil, route_count: 44, share_percent: 13.3, abuse_mailbox: "abuse@cogentco.com"),
            .init(asn: 3257, asn_label: "AS3257", holder: "GTT-BACKBONE GTT Communications", as_name: "GTT-BACKBONE", org_name: "GTT Communications Inc.", role: "direct_upstream", is_tier1: true, country_code: "US", country_zh: "美国", rir: "ARIN", short_address: "McLean, VA · US", registered_address: "7900 Tysons One Place, Suite 1450, McLean, VA 22102, United States", network_scope: "Tier-1 全球免结算骨干网 · McLean, VA · US", primary_prefix: nil, route_count: 28, share_percent: 8.5, abuse_mailbox: "abuse@gtt.net")
        ]
        let seconds: [BgpTopologyNode] = [
            .init(asn: 9002, asn_label: "AS9002", holder: "RETN-AS RETN Limited", as_name: "RETN-AS", org_name: "RETN Limited", role: "second_upstream", is_tier1: false, country_code: "GB", country_zh: "英国", rir: "RIPE", short_address: "Canary Wharf, London · GB", registered_address: "5 Harbour Exchange Square, London E14 9GE, United Kingdom", network_scope: "英国区域传输/上游自治域 · Canary Wharf, London · GB", primary_prefix: nil, route_count: 19, share_percent: 5.7, abuse_mailbox: nil),
            .init(asn: 2914, asn_label: "AS2914", holder: "NTT America, Inc.", as_name: "NTT-LTD-2914", org_name: "NTT America, Inc.", role: "second_upstream", is_tier1: true, country_code: "US", country_zh: "美国", rir: "ARIN", short_address: "Plano, TX · US", registered_address: "7500 Windrose Ave, Plano, TX 75024, United States", network_scope: "Tier-1 全球免结算骨干网 · Plano, TX · US", primary_prefix: nil, route_count: 24, share_percent: 7.3, abuse_mailbox: nil),
            .init(asn: 6461, asn_label: "AS6461", holder: "Zayo Bandwidth", as_name: "ZAYO-6461", org_name: "Zayo Bandwidth", role: "second_upstream", is_tier1: true, country_code: "US", country_zh: "美国", rir: "ARIN", short_address: "Boulder, CO · US", registered_address: "1821 30th Street, Unit A, Boulder, CO 80301, United States", network_scope: "Tier-1 全球免结算骨干网 · Boulder, CO · US", primary_prefix: nil, route_count: 31, share_percent: 9.4, abuse_mailbox: nil),
            .init(asn: 34549, asn_label: "AS34549", holder: "MEER-AS meerfarbig GmbH & Co. KG", as_name: "MEER-AS", org_name: "meerfarbig GmbH & Co. KG", role: "second_upstream", is_tier1: false, country_code: "DE", country_zh: "德国", rir: "RIPE", short_address: "Frankfurt am Main · DE", registered_address: "Mainzer Landstrasse, 60327 Frankfurt am Main, Germany", network_scope: "德国区域传输/上游自治域 · Frankfurt am Main · DE", primary_prefix: nil, route_count: 14, share_percent: 4.2, abuse_mailbox: nil),
            .init(asn: 48362, asn_label: "AS48362", holder: "TKSWF-AS Stadtwerke Feldkirch", as_name: "TKSWF-AS", org_name: "Stadtwerke Feldkirch", role: "second_upstream", is_tier1: false, country_code: "AT", country_zh: "奥地利", rir: "RIPE", short_address: "Feldkirch · AT", registered_address: "Leusbündtweg 49, 6800 Feldkirch, Austria", network_scope: "奥地利区域传输/上游自治域 · Feldkirch · AT", primary_prefix: nil, route_count: 11, share_percent: 3.3, abuse_mailbox: nil),
            .init(asn: 12779, asn_label: "AS12779", holder: "ITGATE IT.Gate S.p.A.", as_name: "ITGATE", org_name: "IT.Gate S.p.A.", role: "second_upstream", is_tier1: false, country_code: "IT", country_zh: "意大利", rir: "RIPE", short_address: "Torino · IT", registered_address: "Corso Unione Sovietica 612/3D, 10135 Torino, Italy", network_scope: "意大利区域传输/上游自治域 · Torino · IT", primary_prefix: nil, route_count: 9, share_percent: 2.7, abuse_mailbox: nil),
            .init(asn: 34927, asn_label: "AS34927", holder: "iFog-GmbH iFog GmbH", as_name: "IFOG-AS", org_name: "iFog GmbH", role: "second_upstream", is_tier1: false, country_code: "CH", country_zh: "瑞士", rir: "RIPE", short_address: "Chur / Zurich · CH", registered_address: "Sinergia, Comercialstrasse 20, 7000 Chur, Switzerland", network_scope: "瑞士区域传输/上游自治域 · Chur / Zurich · CH", primary_prefix: nil, route_count: 8, share_percent: 2.4, abuse_mailbox: nil)
        ]
        let edges: [BgpTopologyEdge] = [
            .init(from_asn: 2516, to_asn: 1299, layer: 1, route_count: 74, share_percent: 22.4),
            .init(from_asn: 2516, to_asn: 3356, layer: 1, route_count: 57, share_percent: 17.2),
            .init(from_asn: 2516, to_asn: 174, layer: 1, route_count: 44, share_percent: 13.3),
            .init(from_asn: 2516, to_asn: 3257, layer: 1, route_count: 28, share_percent: 8.5),
            .init(from_asn: 1299, to_asn: 34549, layer: 2, route_count: 14, share_percent: 4.2),
            .init(from_asn: 1299, to_asn: 48362, layer: 2, route_count: 11, share_percent: 3.3),
            .init(from_asn: 1299, to_asn: 34927, layer: 2, route_count: 8, share_percent: 2.4),
            .init(from_asn: 3356, to_asn: 2914, layer: 2, route_count: 24, share_percent: 7.3),
            .init(from_asn: 3356, to_asn: 6461, layer: 2, route_count: 16, share_percent: 4.8),
            .init(from_asn: 174, to_asn: 6461, layer: 2, route_count: 15, share_percent: 4.5),
            .init(from_asn: 3257, to_asn: 9002, layer: 2, route_count: 19, share_percent: 5.7),
            .init(from_asn: 3257, to_asn: 12779, layer: 2, route_count: 9, share_percent: 2.7)
        ]
        let snapshots: [BgpSnapshotOption] = [
            .init(id: "live", label: "当前实时", date: "2026-12-02", active: date == nil),
            .init(id: "7d", label: "7 天前", date: "2026-11-25", active: date == "2026-11-25"),
            .init(id: "30d", label: "30 天前", date: "2026-11-02", active: date == "2026-11-02"),
            .init(id: "90d", label: "90 天前", date: "2026-09-03", active: date == "2026-09-03")
        ]
        return BgpTopologyReport(
            schema: 1, status: "complete", ip: ip, prefix: "222.10.0.0/16",
            queryTime: "\(snapDate)T00:00:00", snapshotDate: snapDate, isHistorical: date != nil,
            totalRoutes: 331, totalDirectUpstreams: 5, snapshots: snapshots,
            origin: origin, directUpstreams: directs, secondUpstreams: seconds, edges: edges,
            queriedAt: now - 0.6, finishedAt: now, transport: "HTTPS CONNECT via http://127.0.0.1:7890", error: nil
        )
    }

    static func fixtureReport(for ip: String, datacenter: Bool = false) -> IpIntelReport {
        let now = Date().timeIntervalSince1970
        let val = datacenter ? 62 : 98
        return IpIntelReport(
            schema: 1,
            status: "complete",
            ip: ip,
            query: ip,
            queriedAt: now - 0.5,
            finishedAt: now,
            transport: "HTTPS CONNECT via http://127.0.0.1:7890",
            country: "Japan",
            countryCode: "JP",
            registered_country_code: "JP",
            region: "Tokyo",
            city: "Tokyo",
            timezone: "Asia/Tokyo",
            local_time: "2026-11-27T11:00:00+09:00",
            cidr: "\(ip)/24",
            rdns: datacenter ? "dns.google" : "ftth-tokyo-residential.jp.example",
            rdns_class: datacenter ? "public_infra" : "residential_dialup",
            rdns_note: datacenter ? "公共基础设施任播节点" : "主机名呈家庭宽带动态拨号 / FTTH 接入特征",
            asn: datacenter ? 15169 : 2516,
            asOrganization: datacenter ? "Google LLC" : "KDDI CORPORATION",
            asn_kind: datacenter ? "hosting" : "isp",
            asn_allocated: "2002-04-05",
            rir: "APNIC",
            company_name: datacenter ? "Google LLC" : "KDDI CORPORATION",
            company_type: datacenter ? "hosting" : "isp",
            company_domain: datacenter ? "google.com" : "kddi.com",
            company_network: "106.128.0.0/10",
            is_residential: !datacenter,
            is_datacenter: datacenter,
            is_hosting: datacenter,
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_crawler: false,
            is_abuser: false,
            is_mobile: false,
            is_satellite: false,
            is_anycast: datacenter,
            is_bogon: false,
            score: IpScoreSummary(
                value: val,
                tier: datacenter ? "fair" : "excellent",
                label: datacenter ? "一般可用" : "极度纯净",
                factors: [
                    IpScoreFactor(id: "host_type", label: datacenter ? "数据中心托管" : "ISP 家庭宽带宿主", delta: datacenter ? -24 : 0, status: datacenter ? "warn" : "pass", detail: datacenter ? "识别为机房托管网段" : "归属正规宽带接入商 (ISP)"),
                    IpScoreFactor(id: "native_ip", label: "RIR 原生归属 IP", delta: 0, status: "pass", detail: "落地定位国 (JP) 与 RIR 注册分配国 (JP) 完全一致"),
                    IpScoreFactor(id: "abuser_ratio", label: "网段历史滥用率极低", delta: 0, status: "pass", detail: "企业滥用度 0.04% · ASN 滥用度 0.05%"),
                    IpScoreFactor(id: "rpki", label: "RPKI 路由起源签名合法", delta: 0, status: "pass", detail: "RIPE NCC Routinator 验证 ROA 签名通过")
                ]
            ),
            usage: IpUsageProfile(
                kind: datacenter ? "hosting" : "isp",
                label: datacenter ? "数据中心 / 云服务器托管 (IDC)" : "家庭住宅宽带 (ISP)",
                native_status: "native",
                native_label: "原生 IP",
                native_detail: "落地定位国 (JP) 与 RIR 注册分配国 (JP) 完全一致",
                registered_country_code: "JP",
                registered_country_source: "RIPEstat RIR",
                system_timezone: "Asia/Tokyo",
                timezone_aligned: true
            ),
            abuser: IpAbuserSummary(
                company: IpAbuserMetric(raw: "0.0004 (Very Low)", ratio: 0.0004, tier: "very_low", tier_zh: "极度纯净"),
                asn: IpAbuserMetric(raw: "0.0005 (Very Low)", ratio: 0.0005, tier: "very_low", tier_zh: "极度纯净")
            ),
            rpki: IpRpkiSummary(
                status: "valid",
                label: "Valid（合法签名宣告）",
                prefix: "106.178.0.0/16",
                resource: "2516",
                roas: [IpRpkiRoa(origin: "AS2516", prefix: "106.178.0.0/16", max_length: 16, validity: "valid")]
            ),
            geo_consistency: IpGeoConsistency(
                consistent: true,
                countries: ["JP"],
                max_drift_km: 1.8,
                coordinates: IpCoordinates(lat: 35.6895, lon: 139.6917),
                sources: [
                    IpGeoSourceRow(source: "ipapi.is", country_code: "JP", country: "Japan", region: "Tokyo", city: "Tokyo", latitude: 35.6895, longitude: 139.6917, timezone: "Asia/Tokyo"),
                    IpGeoSourceRow(source: "ipinfo.io", country_code: "JP", country: "Japan", region: "Tokyo", city: "Shinjuku", latitude: 35.6938, longitude: 139.7034, timezone: "Asia/Tokyo"),
                    IpGeoSourceRow(source: "Cloudflare Edge", country_code: "JP", country: "JP", region: "", city: "东京 (Narita)", latitude: nil, longitude: nil, timezone: "")
                ]
            ),
            ai_scenarios: IpAiScenarios(
                claude: IpScenarioVerdict(grade: "极佳 · 原生家宽级", status: "pass", detail: "ISP 家宽宿主且滥用率极低，适合长期稳定登录 Claude 主力号"),
                chatgpt: IpScenarioVerdict(grade: "极佳 · 畅通无感", status: "pass", detail: "低滥用纯净出口，不易触发 Cloudflare 质询或降智限流"),
                api: IpScenarioVerdict(grade: "极佳 · 稳定直通", status: "pass", detail: "当前网段信誉满足生产与 CLI 高频调用")
            ),
            edge_trace: IpEdgeTrace(
                ip: ip,
                country_code: "JP",
                colo: "NRT",
                colo_city: "东京 (Narita)",
                tls: "TLSv1.3",
                http: "http/2",
                sni: "plaintext",
                warp: "off",
                kex: "X25519MLKEM768",
                gateway: "off"
            ),
            related_domains: [IpRelatedDomain(domain: "ftth-tokyo-residential.jp.example", via: "DoH PTR (in-addr.arpa)")]
        )
    }
}

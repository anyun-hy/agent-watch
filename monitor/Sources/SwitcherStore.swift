import AppKit
import Combine
import Foundation
import SwiftUI

struct HistoryEntry: Decodable, Identifiable {
    var id: String { (role ?? "item") + ":" + ip + ":" + String(first_seen ?? 0) }
    let ip: String
    var role: String? = nil
    var node: String? = nil
    var label: String? = nil
    var confirmed_at: Double? = nil
    var first_seen: Double? = nil
    var last_seen: Double? = nil
}

struct EnvironmentCheckRow: Decodable, Identifiable {
    let id, name, state, detail, scope: String
    let required: Bool
    var current: String? = nil
    var reference: String? = nil
    var source: String? = nil
    var sampled_at: Double? = nil
    /// True when this passing row's evidence is a reused observation (a receipt
    /// hit or a cached query) rather than a probe from the current round.
    var sample_reused: Bool? = nil
    var query_error: String? = nil
    var settings_url: String? = nil

    // ISP & Network Attribution
    var isp: String? = nil
    var company_name: String? = nil
    var as_org: String? = nil
    var nature: String? = nil
    var rdns: String? = nil
    var location: String? = nil
    var asn_num: String? = nil
    var asn_kind: String? = nil
    var is_residential: Bool? = nil
    var is_datacenter: Bool? = nil
    var trust_score: Int? = nil
    var asn_ipv4_count: Int? = nil
    var asn_tbps: String? = nil
    var asn_allocated: String? = nil

    // IP History & Baseline
    var confirmed_ip: String? = nil
    var baseline_changed: Bool? = nil
    var confirmed_at: Double? = nil
    var last_baseline_seen_at: Double? = nil
    var changed_detected_at: Double? = nil
    var history_entries: [HistoryEntry]? = nil
    var statusLabel: String {
        switch state {
        case "ok":
            return id == "reachability" || id == "chatgpt_reachability" ? "网络可达" : "已核对"
        case "fail": return "需处理"
        case "warn": return "提示"
        case "info": return "已读取"
        case "cached": return "上次有效"
        default: return "未取得"
        }
    }
    var statusSymbol: String {
        switch state { case "ok": return "checkmark.circle.fill"; case "fail": return "xmark.octagon.fill";
        case "warn": return "exclamationmark.triangle.fill"; case "info": return "info.circle.fill";
        case "cached": return "clock.arrow.circlepath"; default: return "questionmark.circle.fill" }
    }
    var categorySymbol: String {
        switch id {
        case "proxy": return "cpu"
        case "tun": return "network"
        case "egress": return "globe.asia.australia"
        case "ip_history": return "arrow.triangle.2.circlepath"
        case "timezone": return "clock"
        case "locale": return "calendar"
        case "location": return "location.slash"
        case "browser_location": return "safari"
        case "ipv6": return "6.circle"
        case "dns": return "server.rack"
        case "stun": return "antenna.radiowaves.left.and.right"
        case "guard": return "shield.lefthalf.filled"
        case "routing": return "list.bullet.rectangle"
        case "language": return "character.bubble"
        case "asn": return "building.2"
        case "reachability": return "link"
        case "chatgpt_reachability": return "bubble.left.and.text.bubble.right"
        default: return "checklist"
        }
    }
}
struct EnvironmentSourceNotice: Decodable, Identifiable {
    let id, title, detail, severity: String
}
struct EgressReference: Decodable {
    let ip, country, timezone: String?
    let checked_at: Double?
    var observed_at: Double? = nil
    // The real backend names this field `context` in egress_reference blocks;
    // Swift fixtures historically wrote `context_id`. Decode either so the
    // value survives both producers instead of silently decoding to nil.
    var context: String? = nil
    var context_id: String? = nil
    var resolvedContext: String? { context ?? context_id }
}
struct GuardRisk: Decodable, Identifiable {
    let id: String
    var source: String?
    var value: String?
    var reason: String?
    var required: Bool?
}
struct ProtectionFacts: Decodable {
    let state: String
    var risks: [GuardRisk]?
    var evidence: CoffeeJSON?
}
struct SessionGuardStatus: Decodable {
    let state: String
    var phase: String?
    var baseline: EgressReference?
    var current: EgressReference?
    var reason: SessionGuardReason?
    var risk_evidence: CoffeeJSON?
    var locked_at: Double?
    var sampled_at: Double? = nil
    var valid_until: Double? = nil
    var stop_state: String? = nil
    var stop_error: String? = nil
}
struct SessionGuardReason: Decodable {
    let code, detail: String
    var source: String?
    var observed_at: Double?
}
enum SwitcherReviewScenario: String, CaseIterable {
    case normal, ipChanged, cnRisk, transientFailure, evidenceExpired, recovered
    var title: String {
        switch self {
        case .normal: return "正常 JP"
        case .ipChanged: return "同国 IP 变化"
        case .cnRisk: return "中国出口风险"
        case .transientFailure: return "单次采样失败"
        case .evidenceExpired: return "证据过期"
        case .recovered: return "恢复待手动启动"
        }
    }
}
struct EnvironmentAuditReceipt: Decodable {
    var observed_at, expires_at: Double
    let ready: Bool
    let rows: [EnvironmentCheckRow]
    let blocked: [String]
    let message: String
    var policy: String? = nil
    var egress_reference: EgressReference?
    var facts: ProtectionFacts?
}
struct CurrentEnvironmentReceipt: Decodable {
    let purpose: String
    let grants_launch_permission: Bool
    var observed_at, expires_at: Double
    var audit_expires_at: Double?
    var rows: [EnvironmentCheckRow]
    let candidates: [String]
    let message: String
    var source_notices: [EnvironmentSourceNotice]?
    var netcoffee_lookup: CoffeeReceipt?
    var observation_id: String?
    var context_id: String?
    var context_transition: EnvironmentContextTransition?
    var policy_evaluation: EnvironmentPolicyEvaluation?
    var chatgpt_policy_evaluation: EnvironmentPolicyEvaluation? = nil
    var antigravity_policy_evaluation: EnvironmentPolicyEvaluation? = nil
    var egress_reference: EgressReference?
    var facts: ProtectionFacts?
    var session_guard: SessionGuardStatus?
    var display_facts: EnvironmentDisplayFacts?
    var initialization_receipts: InitializationReceiptEvidence?
    func count(_ state: String) -> Int { rows.filter { $0.state == state }.count }
    mutating func replaceDNSRow(_ row: EnvironmentCheckRow) {
        if let index = rows.firstIndex(where: { $0.id == "dns" }) { rows[index] = row }
        else { rows.append(row) }
    }
}
struct InitializationReceiptEvidence: Decodable {
    var dns, webrtc: InitializationBackendReceipt?
}
struct InitializationBackendReceipt: Decodable {
    var state, context_id: String?
    var sampled_at: Double?
    var network_state: String? = nil
}
/// Engine-side evidence for the routing row.  The audit row itself only carries
/// state and detail; the missing/bypass lists live here so the UI can name the
/// exact domains instead of showing a bare count.
struct EnvironmentDisplayFacts: Decodable {
    var local: EnvironmentLocalFacts?
    var online: EnvironmentOnlineFacts?
}
/// Online half of the captured sample, used by the summary strip (exit
/// country flag, IP, live exit-local clock). Evidence-only; never gates.
struct EnvironmentOnlineFacts: Decodable {
    var trace: EnvironmentTraceFacts?
    var geo: EnvironmentGeoFacts?
    var asn: EnvironmentAsnFacts? = nil
}
struct EnvironmentAsnFacts: Decodable {
    var number: Int?
    var organization: String?
    var registered_country: String? = nil
}
struct EnvironmentTraceFacts: Decodable {
    var ip: String?
    var loc: String?
}
struct EnvironmentGeoFacts: Decodable {
    var ip: String?
    var country: String?
    var city: String? = nil
    var region: String? = nil
    var timezone: String?
}
struct EnvironmentLocalFacts: Decodable {
    var rules: EnvironmentRulesEvidence?
    var tag: EnvironmentTagEvidence?
}
struct EnvironmentRulesEvidence: Decodable {
    var state: String?
    var actual_mode: String?
    var missing_domains: [String]?
    var bypass_domains: [String]?
    /// Rules the user switched off in the proxy client: present in the table,
    /// matching nothing.  Named so the gap between written and effective stays
    /// visible instead of reading as coverage.
    var disabled_domains: [String]?
    var covered_domains: [String]?
    var detail: String?
}
struct EnvironmentTagEvidence: Decodable {
    var pinned: Bool?
    var expected_group: String?
    var expected_node: String?
    var api: EnvironmentTagAPI?
}
struct EnvironmentTagAPI: Decodable {
    var mode: String?
    var global_node: String?
    var selected_node: String?
    var state: String?
    var reason: String?
}
/// A neutral recommendation, deliberately not a gate.  When the proxy runs in
/// rule mode the product suggests global mode, where one node handles every
/// flow and leaks have no rule-table gap to slip through.  This never touches
/// the routing audit row, the launch gate, or any required check: it is advice
/// the user may ignore, not a verdict about their configuration.
struct EnvironmentModeRecommendation {
    let title: String
    let detail: String
    static func evaluate(_ evidence: EnvironmentRulesEvidence?) -> EnvironmentModeRecommendation? {
        guard let evidence, let mode = evidence.actual_mode, !mode.isEmpty, mode != "global" else { return nil }
        return EnvironmentModeRecommendation(
            title: "推荐：切换到全局模式",
            detail: "当前代理为 \(mode) 模式。规则模式下流量按规则表逐条匹配，任何未覆盖的域名都可能绕过代理暴露本机 IP；全局模式下全部流量统一走单一节点出口，更能避免 IP 等信息泄漏。请在代理客户端（如 TAG）的模式选择中切换为 Global/全局；本产品只作建议，不代改代理配置。")
    }
}
struct EnvironmentContextTransition: Decodable {
    let state: String
    var changed_fields: [String]? = nil
    var unavailable: [String]? = nil
}
struct EnvironmentPolicyEvaluation: Decodable {
    let purpose: String
    let grants_launch_permission: Bool
    let observed_at, expires_at: Double
    let observation_id, context_id: String?
    let policy: String?
    let rows: [EnvironmentCheckRow]
    let blocked: [String]
    let ready: Bool
    let message: String?
    var egress_reference: EgressReference?
    var facts: ProtectionFacts?
    var session_guard: SessionGuardStatus?
    var launch_target: String? = nil
}
struct SwitcherRepairAction: Decodable, Identifiable {
    let id, title, scope: String
    var detail: String? = nil
    init(id: String, title: String, scope: String, detail: String? = nil) {
        self.id = id; self.title = title; self.scope = scope; self.detail = detail
    }
    private enum CodingKeys: String, CodingKey { case id, title, scope, detail, before, after }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id); title = try c.decode(String.self, forKey: .title)
        scope = try c.decode(String.self, forKey: .scope)
        detail = try c.decodeIfPresent(String.self, forKey: .detail)
        if detail == nil, c.contains(.before), c.contains(.after) {
            detail = try c.decode(PlanValue.self, forKey: .before).text + " → " + c.decode(PlanValue.self, forKey: .after).text
        }
    }
}
private indirect enum PlanValue: Decodable {
    case text(String)
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .text("未设置") }
        else if let v = try? c.decode(Bool.self) { self = .text(v ? "开启" : "关闭") }
        else if let v = try? c.decode(String.self) { self = .text(v) }
        else if let v = try? c.decode(Double.self) { self = .text(String(v)) }
        else { self = .text(try c.decode([PlanValue].self).map(\.text).joined(separator: ", ")) }
    }
    var text: String { switch self { case .text(let value): return value } }
}
struct BackgroundServiceRow: Decodable, Identifiable {
    let id, title, state, detail, source: String
    let desired: Bool?
    let last_checked: Double?
    var execution_verified: Bool? = nil
    var health_basis: String? = nil
    var reason_code: String? = nil
    var evidence_observed_at: Double? = nil
    var backend_alive: Bool? = nil
    var sampling_state: String? = nil
    var protection_ready: Bool? = nil
    var last_success_at: Double? = nil
    var statusLabel: String {
        if state == "inactive" { return "已停用" }
        if id == "guard" {
            if protection_ready == true && healthy { return "保护就绪" }
            if backend_alive == true && protection_ready != true { return "运行中 · 保护待核验" }
        }
        switch state {
        case "running": return id == "guard" && healthy ? "保护就绪" : "运行中"
        case "pending": return "保护待核验"
        case "scheduled":
            if id == "original", execution_verified == true, health_basis == "root_execution_receipt" { return "独立运行" }
            return execution_verified == false || (id == "original" && execution_verified == nil) ? "已加载（执行待确认）" : "已加载"
        case "inactive": return "已停用"
        case "unavailable": return "尚不可用"
        case "mismatch": return "待同步"
        case "error": return "需处理"
        default: return "未确认"
        }
    }
    var healthy: Bool {
        if id == "guard", let protection_ready {
            return protection_ready && state == "running" && backend_alive != false && execution_verified != false
        }
        if id == "original" { return state == "scheduled" && execution_verified == true && health_basis == "root_execution_receipt" }
        return (state == "running" || state == "scheduled") && execution_verified != false
    }
    var evidenceSummary: String? {
        var parts: [String] = []
        if let backend_alive { parts.append("后台活性：" + (backend_alive ? "已确认" : "未确认")) }
        if let sampling_state { parts.append("采样：" + BackgroundServiceReceipt.samplingLabel(sampling_state)) }
        if let protection_ready { parts.append("保护：" + (state == "inactive" ? "停用" : protection_ready ? "就绪" : "待核验")) }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}
struct PolicyIssue: Decodable, Identifiable { let id, title, detail: String }
private func isVerifiedStagedUpdateDirectory(_ path: String) -> Bool {
    var isDir: ObjCBool = false
    guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue else {
        return false
    }
    if (path as NSString).lastPathComponent.hasPrefix("update-stage-") {
        let manifest = (path as NSString).appendingPathComponent("release-manifest.json")
        var manifestIsDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: manifest, isDirectory: &manifestIsDir),
              !manifestIsDir.boolValue else {
            return false
        }
        let appBundle = (path as NSString).appendingPathComponent("payload/app/Agent Watch.app")
        var appIsDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: appBundle, isDirectory: &appIsDir) && appIsDir.boolValue
    }
    return true
}

func resolveValidStagedUpdateDirectory(_ raw: String?) -> String? {
    guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
          !trimmed.isEmpty else {
        return nil
    }
    if isVerifiedStagedUpdateDirectory(trimmed) {
        return trimmed
    }
    let legacyMarker = "/Library/Application Support/ClaudeWatch/"
    if trimmed.contains(legacyMarker) {
        let migrated = trimmed.replacingOccurrences(
            of: legacyMarker,
            with: "/Library/Application Support/AgentWatch/"
        )
        if isVerifiedStagedUpdateDirectory(migrated) {
            return migrated
        }
    }
    return nil
}

struct UpdateProgressModel: Decodable, Equatable, Sendable {
    let phase: String
    let percent: Int?
    let downloaded_bytes: UInt64?
    let total_bytes: UInt64?
    var stage_dir: String? = nil
    let updated_at: Double?
    let message: String?
    let error_code: String?
    let validStagedDir: String?

    private enum CodingKeys: String, CodingKey {
        case phase, percent, downloaded_bytes, total_bytes, stage_dir, updated_at, message, error_code
    }

    init(
        phase: String,
        percent: Int?,
        downloaded_bytes: UInt64?,
        total_bytes: UInt64?,
        stage_dir: String? = nil,
        updated_at: Double?,
        message: String?,
        error_code: String?
    ) {
        self.phase = phase
        self.percent = percent
        self.downloaded_bytes = downloaded_bytes
        self.total_bytes = total_bytes
        self.stage_dir = stage_dir
        self.updated_at = updated_at
        self.message = message
        self.error_code = error_code
        self.validStagedDir = resolveValidStagedUpdateDirectory(stage_dir)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedStageDir = try c.decodeIfPresent(String.self, forKey: .stage_dir)
        self.init(
            phase: try c.decode(String.self, forKey: .phase),
            percent: try c.decodeIfPresent(Int.self, forKey: .percent),
            downloaded_bytes: try c.decodeIfPresent(UInt64.self, forKey: .downloaded_bytes),
            total_bytes: try c.decodeIfPresent(UInt64.self, forKey: .total_bytes),
            stage_dir: decodedStageDir,
            updated_at: try c.decodeIfPresent(Double.self, forKey: .updated_at),
            message: try c.decodeIfPresent(String.self, forKey: .message),
            error_code: try c.decodeIfPresent(String.self, forKey: .error_code)
        )
    }
}

struct UpdateStatusReceipt: Decodable, Equatable, Sendable {
    let checked_at: Double?
    let status: String
    let version: String?
    let build: Int?
    let current_version: String?
    let current_build: Int?
    var release_notes: String? = nil
    var archive_size: UInt64? = nil
    var staged_dir: String? = nil
    var stage_dir: String? = nil
    let source_builtin: Bool?
    let message: String?
    let validStagedDir: String?

    private enum CodingKeys: String, CodingKey {
        case checked_at, status, version, build, current_version, current_build
        case release_notes, archive_size, staged_dir, stage_dir, source_builtin, message
    }

    init(
        checked_at: Double?,
        status: String,
        version: String?,
        build: Int?,
        current_version: String?,
        current_build: Int?,
        release_notes: String? = nil,
        archive_size: UInt64? = nil,
        staged_dir: String? = nil,
        stage_dir: String? = nil,
        source_builtin: Bool?,
        message: String?
    ) {
        self.checked_at = checked_at
        self.status = status
        self.version = version
        self.build = build
        self.current_version = current_version
        self.current_build = current_build
        self.release_notes = release_notes
        self.archive_size = archive_size
        self.staged_dir = staged_dir
        self.stage_dir = stage_dir
        self.source_builtin = source_builtin
        self.message = message
        self.validStagedDir = resolveValidStagedUpdateDirectory(staged_dir ?? stage_dir)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            checked_at: try c.decodeIfPresent(Double.self, forKey: .checked_at),
            status: try c.decode(String.self, forKey: .status),
            version: try c.decodeIfPresent(String.self, forKey: .version),
            build: try c.decodeIfPresent(Int.self, forKey: .build),
            current_version: try c.decodeIfPresent(String.self, forKey: .current_version),
            current_build: try c.decodeIfPresent(Int.self, forKey: .current_build),
            release_notes: try c.decodeIfPresent(String.self, forKey: .release_notes),
            archive_size: try c.decodeIfPresent(UInt64.self, forKey: .archive_size),
            staged_dir: try c.decodeIfPresent(String.self, forKey: .staged_dir),
            stage_dir: try c.decodeIfPresent(String.self, forKey: .stage_dir),
            source_builtin: try c.decodeIfPresent(Bool.self, forKey: .source_builtin),
            message: try c.decodeIfPresent(String.self, forKey: .message)
        )
    }

    var isAvailable: Bool {
        (status == "available" || status == "staged") && !(version ?? "").isEmpty
    }
    var versionLabel: String {
        guard let version, !version.isEmpty else { return "" }
        if let build { return "v\(version) (Build \(build))" }
        return "v\(version)"
    }
    var currentVersionLabel: String {
        guard let current_version, !current_version.isEmpty else { return "" }
        if let current_build { return "v\(current_version) (Build \(current_build))" }
        return "v\(current_version)"
    }
    var archiveSizeLabel: String? {
        guard let bytes = archive_size, bytes > 0 else { return nil }
        let mb = Double(bytes) / (1024.0 * 1024.0)
        return String(format: "%.1f MB", mb)
    }
}
struct AdminHelperStatusReceipt: Decodable, Equatable {
    let trusted: Bool?
    let abi: Int?
    let root_owned: Bool?
    var sha256: String? = nil
    var expected_sha256: String? = nil
    var source: String? = nil
}
struct BackgroundServiceReceipt: Decodable {
    let observed_at: Double
    let backend_healthy, update_source_ready: Bool
    let guard_backend_healthy: Bool?
    let backend_sampling_state: String?
    let services: [BackgroundServiceRow]
    let policy_issues: [PolicyIssue]
    var admin_helper: AdminHelperStatusReceipt? = nil
    var egress_reference: EgressReference?
    var facts: ProtectionFacts?
    var session_guard: SessionGuardStatus?
    var openai_session_guard: SessionGuardStatus? = nil
    var antigravity_session_guard: SessionGuardStatus? = nil
    var backend_diagnostics: BackendInitializationDiagnostics?
    var backend_alive: Bool? = nil
    var protection_ready: Bool? = nil
    var update_source_builtin: Bool? = nil

    static func samplingLabel(_ state: String) -> String {
        switch state {
        case "complete": return "有效"
        case "incomplete": return "不完整"
        case "stale": return "已过期"
        default: return "待核验"
        }
    }
    var evidenceSummary: String {
        let alive = backend_alive ?? guard_backend_healthy ?? backend_healthy
        let sampling = backend_sampling_state ?? (backend_healthy ? "complete" : "incomplete")
        let guardService = services.first(where: { $0.id == "guard" })
        let ready = protection_ready ?? guardService?.healthy ?? false
        let protection = guardService?.state == "inactive" || guardService?.desired == false ? "停用" : ready ? "就绪" : "待核验"
        return "后台活性：\(alive ? "已确认" : "未确认") · 监控采样：\(Self.samplingLabel(sampling)) · 保护：\(protection)"
    }
}
struct SwitcherRepairTargetSummary: Decodable, Equatable {
    let mode: String
    let country: String
    let timezone: String
    let locale: String
    var ip: String? = nil
    let sync_system: Bool
}
struct SwitcherRepairPlan: Decodable {
    let id: String
    let actions: [SwitcherRepairAction]
    var target_summary: SwitcherRepairTargetSummary? = nil
    var restorable_receipt_id: String? = nil
}
struct SlotPassportModel: Codable, Equatable {
    var environment_revision: UInt64? = nil
    let schema: Int?
    let product: String
    let slot: String
    let enabled: Bool
    let ip_policy: String
    let bound_ip: String?
    let bound_cidr24: String?
    let bound_cidr16: String?
    let bound_country: String
    let bound_city: String?
    var bound_region: String? = nil
    let bound_asn: String?
    let bound_isp: String?
    let bound_timezone: String
    let bound_locale: String
    let vpn_mode: String
    let bound_node_name: String?
    let bound_managed_node_id: String?
    let updated_at: Double?

    var policyShortLabel: String {
        ip_policy == "same_isp_city" ? "家宽同城同网重拨" : "静态锁死单 IP"
    }

    static func canonicalDisplayCity(
        countryCode: String?,
        region: String?,
        rawCity: String?
    ) -> String? {
        let cc = countryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
        let reg = region?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let city = rawCity?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch cc {
        case "SG": return "Singapore"
        case "HK": return "Hong Kong"
        case "MO": return "Macau"
        default: break
        }
        let regLower = reg.lowercased()
        let cityCompact = city.lowercased().filter { $0.isLetter || $0.isNumber }
        if cc == "JP" {
            let tokyoWards: Set<String> = [
                "hatsudai", "shibuya", "shinjuku", "nishishinjuku", "kabukicho",
                "minato", "roppongi", "akasaka", "shinbashi", "odaiba",
                "chiyoda", "marunouchi", "otemachi", "iidabashi", "akihabara",
                "chuo", "ginza", "nihonbashi", "shinagawa", "meguro", "ebisu",
                "setagaya", "shimokitazawa", "ota", "haneda", "nakano", "suginami",
                "toshima", "ikebukuro", "bunkyo", "taito", "ueno", "asakusa",
                "sumida", "koto", "kita", "arakawa", "itabashi", "nerima",
                "adachi", "katsushika", "edogawa", "yoyogi", "sasazuka", "kichijoji"
            ]
            if regLower == "tokyo" || regLower == "tokyo-to" || tokyoWards.contains(cityCompact) {
                return "Tokyo"
            }
        } else if cc == "KR" {
            for m in ["Seoul", "Busan", "Incheon", "Daegu", "Daejeon", "Gwangju", "Ulsan"] {
                if regLower.hasPrefix(m.lowercased()) { return m }
            }
        } else if cc == "TW" {
            for m in ["New Taipei", "Taipei", "Taoyuan", "Taichung", "Tainan", "Kaohsiung"] {
                if regLower.hasPrefix(m.lowercased()) { return m }
            }
        }
        guard !city.isEmpty else { return nil }
        for suffix in ["-to", "-shi", "-si", " Metropolis", " Prefecture", " Special City", " City"] {
            if city.count > suffix.count && city.lowercased().hasSuffix(suffix.lowercased()) {
                let base = String(city.dropLast(suffix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !base.isEmpty { return base }
            }
        }
        return city
    }

    var canonicalCityDisplay: String? {
        Self.canonicalDisplayCity(countryCode: bound_country, region: bound_region, rawCity: bound_city)
    }

    var summaryBadgeText: String {
        let parts = [
            bound_country,
            canonicalCityDisplay,
            bound_asn,
            bound_ip
        ].compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        return parts.joined(separator: " · ")
    }
}

struct LiveSlotObservationModel: Codable, Equatable {
    var egress_ip: String? = nil
    var egress_country: String? = nil
    var egress_city: String? = nil
    var egress_region: String? = nil
    var egress_asn: String? = nil
    var is_hosting: Bool? = nil
    var system_timezone: String? = nil
    var system_locale: String? = nil
    var vpn_mode: String? = nil
    var active_node_name: String? = nil
    var active_managed_node_id: String? = nil
}

struct SlotPassportBlockerModel: Codable, Equatable, Identifiable {
    let code: String
    let field: String
    let expected: String
    let observed: String
    let detail: String
    var id: String { "\(code):\(field)" }
}

struct SlotPassportVerdictModel: Codable, Equatable {
    let configured: Bool
    let passed: Bool
    let ip_policy: String
    let subnet_note: String?
    let blockers: [SlotPassportBlockerModel]
    let summary: String
}

struct SlotEnvironmentWriteExpectation: Codable, Equatable {
    let expected_archive_id: String
    let expected_archive_revision: UInt64
    let expected_environment_revision: UInt64
}

struct SlotPassportCheckResponse: Codable, Equatable {
    let status: String
    let product: String
    let slot: String
    let configured: Bool
    let passed: Bool
    let slot_passport: SlotPassportModel?
    let verdict: SlotPassportVerdictModel
    var observation: LiveSlotObservationModel? = nil
    var write_expectation: SlotEnvironmentWriteExpectation? = nil
}

struct AntigravityAccountItem: Codable, Identifiable, Equatable {
    let id: String
    var slot: String? = nil
    let index: Int
    let email: String
    var name: String? = nil
    var notes: String? = nil
    var plan_type: String? = nil
    let current: Bool
    let unified_oauth: Bool
    let missing_desktop_scope: Bool
    var project_id: String? = nil
    var is_gcp_tos: Bool? = nil
    let device_id_short: String
    let source: String
    let created_at: Int64
    var last_switched_at: Int64? = nil
    var slot_passport: SlotPassportModel? = nil
    var archive_id: String? = nil
    var archive_revision: UInt64? = nil

    var slotLetter: String {
        if let s = slot?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
            return s.uppercased()
        }
        return Self.indexToLetter(max(0, index - 1))
    }

    static func indexToLetter(_ idx: Int) -> String {
        var n = max(0, idx)
        var chars: [Character] = []
        repeat {
            let rem = n % 26
            chars.append(Character(UnicodeScalar(65 + rem)!))
            n = (n / 26) - 1
        } while n >= 0
        return String(chars.reversed())
    }
}

struct AntigravitySlotCardItem: Codable, Identifiable, Equatable {
    var id: String { slot }
    let slot: String
    var accountID: String? = nil
    let stored: Bool
    let current: Bool
    let email: String
    var name: String? = nil
    var notes: String? = nil
    var plan_type: String? = nil
    let unified_oauth: Bool
    let missing_desktop_scope: Bool
    var project_id: String? = nil
    var is_gcp_tos: Bool? = nil
    let device_id_short: String
    let source: String
    let created_at: Int64
    var last_switched_at: Int64? = nil
    var slot_passport: SlotPassportModel? = nil

    enum CodingKeys: String, CodingKey {
        case slot
        case accountID = "id"
        case stored, current, email, name, notes, plan_type, unified_oauth
        case missing_desktop_scope, project_id, is_gcp_tos, device_id_short
        case source, created_at, last_switched_at, slot_passport
    }
}

struct AntigravityClientInfo: Codable, Identifiable, Equatable {
    var id: String { client }
    let client: String
    let label: String
    let installed: Bool
    let resolved_path: String
    let default_path: String
    let is_custom_path: Bool
    var version: String? = nil
    let initialized: Bool
    let running: Bool
    let running_pids: [UInt32]
}

struct AntigravityUnassignedInfo: Codable, Equatable {
    let email: String
    let unified_oauth: Bool
    let source: String
    var recommended_slot: String? = nil
}

struct AntigravityCockpitImportInfo: Codable, Equatable {
    let available: Bool
    let count: Int
    var path: String? = nil
}

struct AntigravityAccountState: Codable, Equatable {
    let schema: Int
    let product: String
    var current: String? = nil
    var current_account_id: String? = nil
    let accounts: [AntigravityAccountItem]
    var slots: [AntigravitySlotCardItem]? = nil
    var active_unassigned: AntigravityUnassignedInfo? = nil
    let clients: [AntigravityClientInfo]
    let cockpit_import: AntigravityCockpitImportInfo
    var index_revision: UInt64? = nil
    var live_identity: String? = nil
    var recovery_required: Bool? = nil

    var activeAccount: AntigravityAccountItem? {
        if let cid = current_account_id, let found = accounts.first(where: { $0.id == cid }) {
            return found
        }
        if let cur = current, let found = accounts.first(where: { $0.slotLetter == cur.uppercased() || $0.id == cur }) {
            return found
        }
        return accounts.first(where: \.current)
    }

    var activeSlotLetter: String? {
        if let activeAccount { return activeAccount.slotLetter }
        if let cur = current?.trimmingCharacters(in: .whitespacesAndNewlines),
           !cur.isEmpty,
           cur.allSatisfy({ $0.isLetter }) {
            return cur.uppercased()
        }
        return nil
    }

    var resolvedSlots: [AntigravitySlotCardItem] {
        if let slots, !slots.isEmpty { return slots }
        let count = max(1, accounts.count + 1)
        return (0..<count).map { idx in
            let letter = AntigravityAccountItem.indexToLetter(idx)
            if let acct = accounts.first(where: { $0.slotLetter == letter }) {
                return AntigravitySlotCardItem(
                    slot: letter,
                    accountID: acct.id,
                    stored: true,
                    current: acct.current || activeAccount?.id == acct.id,
                    email: acct.email,
                    name: acct.name,
                    notes: acct.notes,
                    plan_type: acct.plan_type,
                    unified_oauth: acct.unified_oauth,
                    missing_desktop_scope: acct.missing_desktop_scope,
                    project_id: acct.project_id,
                    is_gcp_tos: acct.is_gcp_tos,
                    device_id_short: acct.device_id_short,
                    source: acct.source,
                    created_at: acct.created_at,
                    last_switched_at: acct.last_switched_at,
                    slot_passport: acct.slot_passport
                )
            }
            return AntigravitySlotCardItem(
                slot: letter,
                accountID: letter,
                stored: false,
                current: false,
                email: "",
                name: nil,
                notes: nil,
                plan_type: nil,
                unified_oauth: false,
                missing_desktop_scope: false,
                project_id: nil,
                is_gcp_tos: nil,
                device_id_short: "",
                source: "",
                created_at: 0,
                last_switched_at: nil,
                slot_passport: nil
            )
        }
    }

    var recommendedEmptySlot: String {
        if let rec = active_unassigned?.recommended_slot?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rec.isEmpty {
            return rec.uppercased()
        }
        return resolvedSlots.first(where: { !$0.stored })?.slot
            ?? AntigravityAccountItem.indexToLetter(resolvedSlots.count)
    }

    var asSwitcherAccountState: SwitcherAccountState {
        let mappedSlots: [SwitcherAccountSlot] = resolvedSlots.map { item in
            let fullUnified = item.unified_oauth && !item.missing_desktop_scope
            return SwitcherAccountSlot(
                id: item.slot,
                stored: item.stored,
                current: item.current,
                saved: item.stored,
                login_state: item.stored ? "signed_in" : "signed_out",
                profile_state: item.stored ? "present" : "empty",
                account_label: item.stored ? item.email : nil,
                plan_type: item.plan_type,
                device_id_short: item.device_id_short.isEmpty ? nil : item.device_id_short,
                slot_passport: item.slot_passport,
                cli_sync_state: fullUnified ? "synced" : "desktop_only",
                cli_account_label: fullUnified ? item.email : nil
            )
        }
        let mappedUnassigned: SwitcherAccountState.ActiveUnassignedAccount? = active_unassigned.map { un in
            SwitcherAccountState.ActiveUnassignedAccount(
                reason: "unassigned_live_account",
                login_state: "signed_in",
                account_label: un.email,
                email: un.email,
                account_uuid_short: nil,
                plan_type: nil,
                device_id_short: nil,
                previous_slot: nil,
                previous_slot_label: nil,
                recommended_slot: recommendedEmptySlot,
                matching_existing_slot: nil,
                empty_slot: recommendedEmptySlot,
                legacy_current: nil,
                legacy_backup_slot: nil
            )
        }
        return SwitcherAccountState(
            current: activeSlotLetter,
            recovery_required: false,
            accounts: mappedSlots,
            detail: "Antigravity 字母槽位隔离存储",
            selected: activeSlotLetter,
            login_checked: true,
            app_version: clientInfo("antigravity")?.version,
            build_version: clientInfo("antigravity_ide")?.version,
            legacy_conflict: nil,
            active_unassigned: mappedUnassigned,
            importable_legacy_slots: nil
        )
    }

    func clientInfo(_ kind: String) -> AntigravityClientInfo? {
        clients.first(where: { $0.client == kind })
    }
}

struct SwitcherAccountSlot: Decodable, Identifiable, Equatable {
    let id: String
    let stored, current: Bool
    var saved: Bool? = nil
    var login_state: String?
    var profile_state: String?
    var account_label: String?
    var plan_type: String? = nil
    var device_id_short: String? = nil
    var slot_passport: SlotPassportModel? = nil
    var cli_sync_state: String? = nil
    var cli_account_label: String? = nil
    var archive_id: String? = nil
    var archive_revision: UInt64? = nil
}

struct DynamicAgentStoredSlotItem: Decodable, Identifiable, Equatable {
    let slot_id: String
    let archive_id: String
    let revision: UInt64
    let stored: Bool
    var email: String? = nil
    var plan_type: String? = nil
    var slot_passport: SlotPassportModel? = nil

    var id: String { slot_id }
}

struct DynamicAgentAccountState: Equatable {
    let agent_id: String
    var index_revision: UInt64
    var selected_slot: String?
    var live_identity: String?
    var next_free_slot: String?
    var recovery_required: Bool
    var slot_capacity_reached: Bool
    var slots: [DynamicAgentStoredSlotItem]

    static func parse(agentId: String, raw: [String: Any]) -> DynamicAgentAccountState {
        let indexRev = (raw["index_revision"] as? NSNumber)?.uint64Value ?? 0
        let selected = (raw["selected_slot"] as? String)
            ?? (raw["selected"] as? String)
            ?? (raw["current"] as? String)
        let liveId = raw["live_identity"] as? String
        let nextFree = raw["next_free_slot"] as? String
        let recoveryReq = (raw["recovery_required"] as? Bool) ?? false
        let capReached = (raw["slot_capacity_reached"] as? Bool) ?? false

        var passportBySlot: [String: SlotPassportModel] = [:]
        for arrKey in ["accounts", "slots"] {
            if let rows = raw[arrKey] as? [[String: Any]] {
                for row in rows {
                    guard let s = (row["slot"] as? String) ?? (row["id"] as? String),
                          let ppObj = row["slot_passport"],
                          !(ppObj is NSNull),
                          let ppData = try? JSONSerialization.data(withJSONObject: ppObj),
                          let pp = try? JSONDecoder().decode(SlotPassportModel.self, from: ppData) else {
                        continue
                    }
                    passportBySlot[s.uppercased()] = pp
                }
            }
        }

        var parsedSlots: [DynamicAgentStoredSlotItem] = []
        if let storedArr = raw["stored_slots"] as? [[String: Any]] {
            for entry in storedArr {
                guard let slotId = (entry["slot_id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !slotId.isEmpty,
                      let archiveId = entry["archive_id"] as? String else {
                    continue
                }
                let rev = (entry["revision"] as? NSNumber)?.uint64Value ?? 1
                let stored = (entry["stored"] as? Bool) ?? true
                guard stored else { continue }
                let email = entry["email"] as? String
                let plan = entry["plan_type"] as? String
                let normSlot = slotId.uppercased()
                parsedSlots.append(
                    DynamicAgentStoredSlotItem(
                        slot_id: normSlot,
                        archive_id: archiveId,
                        revision: rev,
                        stored: stored,
                        email: email,
                        plan_type: plan,
                        slot_passport: passportBySlot[normSlot]
                    )
                )
            }
        } else if let rows = raw["accounts"] as? [[String: Any]] {
            for row in rows {
                let stored = (row["stored"] as? Bool) ?? (row["saved"] as? Bool) ?? false
                guard stored,
                      let s = ((row["slot"] as? String) ?? (row["id"] as? String))?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !s.isEmpty else {
                    continue
                }
                let normSlot = s.uppercased()
                let arc = (row["archive_id"] as? String) ?? ""
                let rev = (row["archive_revision"] as? NSNumber)?.uint64Value ?? 1
                let email = (row["email"] as? String) ?? (row["account_label"] as? String)
                let plan = row["plan_type"] as? String
                parsedSlots.append(
                    DynamicAgentStoredSlotItem(
                        slot_id: normSlot,
                        archive_id: arc,
                        revision: rev,
                        stored: true,
                        email: email,
                        plan_type: plan,
                        slot_passport: passportBySlot[normSlot]
                    )
                )
            }
        }
        parsedSlots.sort { (SwitcherStore.slotLetterToIndex($0.slot_id) ?? 9999) < (SwitcherStore.slotLetterToIndex($1.slot_id) ?? 9999) }

        return DynamicAgentAccountState(
            agent_id: agentId,
            index_revision: indexRev,
            selected_slot: selected?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? selected?.uppercased() : nil,
            live_identity: liveId?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? liveId : nil,
            next_free_slot: nextFree?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? nextFree?.uppercased() : nil,
            recovery_required: recoveryReq,
            slot_capacity_reached: capReached,
            slots: parsedSlots
        )
    }

    var unassignedLiveIdentity: String? {
        guard let live = live_identity, !live.isEmpty else { return nil }
        if let sel = selected_slot,
           let active = slots.first(where: { $0.slot_id == sel }),
           (active.email == live || active.archive_id == live) {
            return nil
        }
        if slots.contains(where: { $0.email == live }) && selected_slot != nil {
            return nil
        }
        return live
    }
}

struct ProductHealthCheckItem: Decodable, Identifiable, Equatable {
    let id: String
    let title: String
    let status: String
    let summary: String
    let detail: String
}

struct SlotProfileAuditSubItem: Decodable, Equatable, Hashable {
    let label: String
    let status: String
    let value: String
}

struct SlotProfileAuditEntry: Decodable, Identifiable, Equatable {
    let slot: String
    let occupied: Bool
    let is_current: Bool
    let status: String
    var account_label: String? = nil
    var plan_type: String? = nil
    let summary_badge: String
    let items: [SlotProfileAuditSubItem]
    var id: String { slot }
}

struct ProductHealthReport: Decodable, Equatable {
    let status: String
    let product: String
    let checked_at: Double
    let checks: [ProductHealthCheckItem]
    var slot_audit_passed: Bool? = nil
    var slot_audit_summary: String? = nil
    var slot_audits: [SlotProfileAuditEntry]? = nil
}
struct SwitcherAccountState: Decodable, Equatable {
    struct LegacyConflict: Decodable, Equatable {
        let code: String
        let message: String
        var watch_current: String? = nil
        var legacy_current: String? = nil

        var title: String {
            code == "external_switcher_locked" ? "原版切换器正在操作" : "检测到跨工具账号资料冲突"
        }

        var summaryDetail: String {
            var details = [message]
            if let watch = watch_current, !watch.isEmpty, let legacy = legacy_current, !legacy.isEmpty {
                details.append("Agent Watch 当前记录：\(watch) · 原版切换器记录：\(legacy)")
            } else if let legacy = legacy_current, !legacy.isEmpty {
                details.append("原版切换器当前记录：\(legacy)")
            } else if let watch = watch_current, !watch.isEmpty {
                details.append("Agent Watch 当前记录：\(watch)")
            }
            details.append("为防止资料错槽覆盖，Claude 账号切换与保存已暂停；请先核对实际登录资料并重新核对状态。")
            return details.joined(separator: "\n")
        }
    }

    struct ActiveUnassignedAccount: Decodable, Equatable {
        let reason: String
        let login_state: String
        var account_label: String? = nil
        var email: String? = nil
        var account_uuid_short: String? = nil
        var plan_type: String? = nil
        var device_id_short: String? = nil
        var previous_slot: String? = nil
        var previous_slot_label: String? = nil
        let recommended_slot: String
        var matching_existing_slot: String? = nil
        var empty_slot: String? = nil
        var legacy_current: String? = nil
        var legacy_backup_slot: String? = nil
    }

    struct ImportableLegacySlot: Decodable, Equatable, Identifiable {
        let legacy_slot: String
        let target_slot: String
        var account_label: String? = nil
        var email: String? = nil
        var plan_type: String? = nil
        var device_id_short: String? = nil
        var id: String { "\(legacy_slot)->\(target_slot)" }
    }

    let current: String?
    let recovery_required: Bool
    var accounts: [SwitcherAccountSlot]
    let detail: String
    var selected: String?
    var login_checked: Bool?
    var app_version: String? = nil
    var build_version: String? = nil
    var legacy_conflict: LegacyConflict? = nil
    var active_unassigned: ActiveUnassignedAccount? = nil
    var importable_legacy_slots: [ImportableLegacySlot]? = nil
    var index_revision: UInt64? = nil
    var live_identity: String? = nil

    var effectiveCurrentSlot: String? {
        if active_unassigned != nil || legacy_conflict != nil {
            return nil
        }
        return current ?? selected
    }
}
struct AIDesktopInstallInfo: Decodable, Equatable, Identifiable {
    let path: String
    let bundle_id: String
    let version: String
    let build_version: String
    let selected: Bool
    let sandbox_compat_mode: Bool
    var id: String { path }
}
struct AIDesktopVersionsInfo: Decodable, Equatable {
    let selected_version: String
    let selected_build: String
    let selected_path: String
    let selected_bundle_id: String
    let sandbox_compat_mode: Bool
    let installs: [AIDesktopInstallInfo]
    let multiple_versions: Bool
}
struct AICliInstallInfo: Decodable, Equatable, Identifiable {
    let path: String
    let source_kind: String
    let source_label: String
    let version: String
    let selected: Bool
    var id: String { path }
}
struct AICliVersionsInfo: Decodable, Equatable {
    let selected_version: String
    let selected_path: String
    let selected_source_label: String
    let installs: [AICliInstallInfo]
    let multiple_versions: Bool
    let redundant_versions: [String]
    let redundant_bytes: UInt64
}
struct AIEmbeddedCLIVersionsInfo: Decodable, Equatable {
    let present: Bool
    let latest: String
    let path: String
    let source_label: String
    let bundled_in_app: Bool
    let versions: [String]
    let redundant_versions: [String]
    let redundant_bytes: UInt64
    let legacy_redundant_versions: [String]

    var redundantMBText: String {
        let mb = Double(redundant_bytes) / (1024.0 * 1024.0)
        return String(format: "%.1f MB", mb)
    }
}
struct AIProductVersionsInfo: Decodable, Equatable {
    let product: String
    let desktop: AIDesktopVersionsInfo
    let embedded_cli: AIEmbeddedCLIVersionsInfo
    let standalone_cli: AICliVersionsInfo
    let prunable_versions: [String]
    let prunable_bytes: UInt64
    let has_warnings: Bool

    var prunableMBText: String {
        let mb = Double(prunable_bytes) / (1024.0 * 1024.0)
        return String(format: "%.1f MB", mb)
    }
}
struct AIVersionsReceipt: Decodable, Equatable {
    let claude: AIProductVersionsInfo
    let chatgpt: AIProductVersionsInfo
    let has_multi_version_warnings: Bool
}

struct EnvironmentValueRow: Decodable, Identifiable {
    let id, title, current, target, proposed, source, target_source, proposed_source: String
}
struct EnvironmentObservation: Decodable {
    let observed_at: Double
    let initialized: Bool
    let rows: [EnvironmentValueRow]
    let candidates: [String]
    let message: String
    let recovery_required: Bool
    let confirmed_at: Double?
}
struct EnvironmentCandidate: Decodable {
    let id: String
    let observed_at, expires_at: Double
    let rows: [EnvironmentValueRow]
    let message: String
    var vpn_expectation: VpnExpectationModel? = nil
}
struct EnvironmentSetupPlan: Decodable {
    let id, candidate_id: String
    let actions: [SwitcherRepairAction]
    let rows: [EnvironmentValueRow]
    let expires_at: Double
    var vpn_expectation: VpnExpectationModel? = nil
    var confirmation_lines: [String]? = nil
}

struct ProxyDiagnosticCheck: Decodable, Identifiable {
    let name: String
    let transport_reached: Bool
    let access: String
    let http_status: Int?
    let elapsed_seconds: Double?
    let error: String?
    var id: String { name }
    var title: String { name == "anthropic_api" ? "Anthropic API" : "Claude 网页" }
    var accessLabel: String {
        switch access {
        case "unauthenticated": return "需要账号认证"
        case "access_restricted": return "访问受限"
        case "server_error": return "服务端错误"
        case "http_response": return "已收到 HTTP 响应"
        default: return error == "probe_timeout" ? "请求超时" : "传输未确认"
        }
    }
}
struct ProxyDiagnosticReceipt: Decodable {
    let state, message: String
    let checks: [ProxyDiagnosticCheck]
    var reached: Bool { state == "transport_reached" }
}

enum SwitcherCommandRunner {
    static func run(_ args: [String], input: Data? = nil, cancellation: SwitcherReadCancellation? = nil,
                    setupProgress: SetupProgressReader? = nil) throws -> Data {
        let task = Process()
        guard let variant = BundledBackendVariant.current() else {
            throw NSError(domain: "Switcher", code: 1, userInfo: [NSLocalizedDescriptionKey: "构建包未声明后台类型，请重新构建界面。"])
        }
        switch variant {
        case .rustCandidate:
            guard let engine = Bundle.main.url(forResource: "watch-engine", withExtension: nil) else {
                throw NSError(domain: "Switcher", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少 Rust 账号与环境组件，请重新构建。"])
            }
            task.executableURL = engine
            task.arguments = args
        }
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
        env.removeValue(forKey: "BASH_ENV")
        env.removeValue(forKey: "AGENT_WATCH_DNS_REFRESH_TOKEN")
        env.removeValue(forKey: "CLAUDE_WATCH_DNS_REFRESH_TOKEN")
        env.removeValue(forKey: "CW_SETUP_PROGRESS")
        // Any command whose slow stage the user has to sit through streams its
        // stage announcements. A launch or a launch requirements preview used to
        // run with no progress at all, which read as a frozen button.
        let streamsProgress: Bool
        if case .rustCandidate = variant {
            streamsProgress = setupProgress != nil && (
                args.starts(with: ["setup", "apply"])
                || args.first == "launch"
                || args.first == "browser-launch"
                || args.first == "checkdetail"
                || (args.starts(with: ["account", "switch"]) && args.contains("--apply"))
            )
        } else { streamsProgress = false }
        if streamsProgress { env["CW_SETUP_PROGRESS"] = "1" }
        env["CW_UI_LANG"] = WatchDisplayPreferences.shared.effectiveLanguage.rawValue
        task.environment = env
        return try execute(task, input: input, cancellation: cancellation, setupProgress: streamsProgress ? setupProgress : nil)
    }
    enum CommandCategory {
        case readOnlyQuery
        case longRunningInteractive
        case mutatingTransaction

        static func classify(args: [String]?) -> CommandCategory {
            guard let args, let first = args.first else { return .readOnlyQuery }
            // Mutating transactions have their own recovery journal.
            // Never aggressively kill one because of a short timeout during directory renames.
            if first == "account" || args.contains("--apply") {
                return .mutatingTransaction
            }
            if first == "setup" || first == "update" || first == "launch" || first == "environment" || first == "diagnose-proxy" || (first == "vpn" && (args.contains("probe") || args.contains("probe-batch"))) {
                return .longRunningInteractive
            }
            return .readOnlyQuery
        }

        var timeoutSeconds: TimeInterval {
            switch self {
            case .readOnlyQuery: return 20.0
            case .longRunningInteractive: return 60.0
            case .mutatingTransaction: return 120.0
            }
        }

        static func timeoutSeconds(args: [String]?) -> TimeInterval {
            guard let args, let first = args.first else { return readOnlyQuery.timeoutSeconds }
            // Rust bounds a pair of native probes at 180 seconds. Leave IPC
            // response time; preflights also collect the other audit facts.
            if first == "evidence" { return 190 }
            if ["check", "checkdetail", "launch", "browser-launch"].contains(first)
                || args.starts(with: ["account", "switch"]) { return 240 }
            return classify(args: args).timeoutSeconds
        }
    }

    final class SafeExecutionState: @unchecked Sendable {
        private let lock = NSLock()
        private var timedOut = false
        private var exceededMaxBytes = false
        private var exitCode: Int32? = nil

        var isTimedOut: Bool {
            lock.lock()
            defer { lock.unlock() }
            return timedOut
        }

        func markTimedOut() {
            lock.lock()
            timedOut = true
            lock.unlock()
        }

        var isExceededMaxBytes: Bool {
            lock.lock()
            defer { lock.unlock() }
            return exceededMaxBytes
        }

        func markExceededMaxBytes() {
            lock.lock()
            exceededMaxBytes = true
            lock.unlock()
        }

        func setExitCode(_ code: Int32) {
            lock.lock()
            exitCode = code
            lock.unlock()
        }

        var terminationStatus: Int32? {
            lock.lock()
            defer { lock.unlock() }
            return exitCode
        }
    }

    private static func reapProcess(_ task: Process, exitGroup: DispatchGroup) {
        if task.isRunning {
            task.terminate()
            let pid = task.processIdentifier
            if pid > 0 {
                // Short grace interval for SIGTERM
                if exitGroup.wait(timeout: .now() + .milliseconds(300)) == .timedOut && task.isRunning {
                    kill(pid, SIGKILL)
                }
            }
        }
    }

    static func execute(_ task: Process, input: Data? = nil, cancellation: SwitcherReadCancellation? = nil,
                        setupProgress: SetupProgressReader? = nil) throws -> Data {
        let category = CommandCategory.classify(args: task.arguments)
        let timeoutSeconds = CommandCategory.timeoutSeconds(args: task.arguments)
        let deadline = DispatchTime.now() + timeoutSeconds

        let output = Pipe(), progressOutput = Pipe()
        task.standardOutput = output
        if let setupProgress {
            task.standardError = progressOutput
            progressOutput.fileHandleForReading.readabilityHandler = { handle in
                let data = handle.availableData
                if data.isEmpty { handle.readabilityHandler = nil }
                else { setupProgress.consume(data) }
            }
        } else { task.standardError = output }
        defer {
            setupProgress?.finish()
            progressOutput.fileHandleForReading.readabilityHandler = nil
        }

        let incoming = Pipe()
        task.standardInput = incoming

        let state = SafeExecutionState()
        let exitGroup = DispatchGroup()
        exitGroup.enter()

        task.terminationHandler = { t in
            state.setExitCode(t.terminationStatus)
            exitGroup.leave()
        }

        // 1. Start child process
        if let cancellation { try cancellation.start(task) } else { try task.run() }

        // 2. Safely stream input on background queue to prevent pipe deadlock
        if let input, !input.isEmpty {
            DispatchQueue.global(qos: .userInitiated).async {
                try? incoming.fileHandleForWriting.write(contentsOf: input)
                try? incoming.fileHandleForWriting.close()
            }
        } else {
            try? incoming.fileHandleForWriting.close()
        }

        // 3. Asynchronously read stdout in chunks with 4MB memory ceiling
        let outputGroup = DispatchGroup()
        let readLock = NSLock()
        var receivedData = Data()
        let maxAllowedBytes = 4_000_000

        outputGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { outputGroup.leave() }
            let handle = output.fileHandleForReading
            while true {
                // Read in 64KB chunks
                let chunk = handle.readData(ofLength: 65536)
                if chunk.isEmpty { break }
                readLock.lock()
                if receivedData.count + chunk.count > maxAllowedBytes {
                    state.markExceededMaxBytes()
                    readLock.unlock()
                    try? handle.close()
                    break
                }
                receivedData.append(chunk)
                readLock.unlock()
            }
            try? handle.close()
        }

        // 4. Bounded wait on process output
        let outputWaitResult = outputGroup.wait(timeout: deadline)

        // If reading exceeded 4MB, immediately terminate and reap
        if state.isExceededMaxBytes {
            try? incoming.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            reapProcess(task, exitGroup: exitGroup)
            _ = exitGroup.wait(timeout: .now() + 1.0)
            throw NSError(domain: "Switcher", code: 2, userInfo: [NSLocalizedDescriptionKey: "后台命令输出超出 4MB 限制，已终止进程。"])
        }

        if outputWaitResult == .timedOut {
            state.markTimedOut()
            try? incoming.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            reapProcess(task, exitGroup: exitGroup)
            _ = exitGroup.wait(timeout: .now() + 1.0)

            let errorMsg = category == .mutatingTransaction
                ? "事务操作执行超时（超过 \(Int(timeoutSeconds)) 秒），已中断子进程以防挂死；请检查事务恢复日志并重试。"
                : "后台命令执行超时（超过 \(Int(timeoutSeconds)) 秒），已强制终止以防挂死。"
            throw NSError(
                domain: "Switcher",
                code: 124,
                userInfo: [NSLocalizedDescriptionKey: errorMsg]
            )
        }

        // 5. Bounded wait on process exit itself (prevents hang if stdout is closed early)
        let exitWaitResult = exitGroup.wait(timeout: deadline)
        if exitWaitResult == .timedOut {
            state.markTimedOut()
            try? incoming.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            reapProcess(task, exitGroup: exitGroup)
            _ = exitGroup.wait(timeout: .now() + 1.0)

            let errorMsg = category == .mutatingTransaction
                ? "事务操作等待退出超时（超过 \(Int(timeoutSeconds)) 秒），已强制终止以防挂死；请检查事务恢复日志并重试。"
                : "后台命令等待退出超时（超过 \(Int(timeoutSeconds)) 秒），已强制终止以防挂死。"
            throw NSError(
                domain: "Switcher",
                code: 124,
                userInfo: [NSLocalizedDescriptionKey: errorMsg]
            )
        }

        if cancellation?.isCancelled == true { throw CancellationError() }

        readLock.lock()
        let finalData = receivedData
        readLock.unlock()

        guard finalData.count <= 4_000_000,
              (try? JSONSerialization.jsonObject(with: finalData)) is [String: Any] else {
            throw NSError(domain: "Switcher", code: 2, userInfo: [NSLocalizedDescriptionKey: "运行组件未返回完整结果；没有将此状态视为成功。"])
        }
        return finalData
    }
}

final class SwitcherReadCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var cancelled = false
    var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }
    func start(_ task: Process) throws {
        lock.lock(); defer { lock.unlock() }
        if cancelled { throw CancellationError() }
        try task.run(); process = task
    }
    func cancel() {
        lock.lock()
        cancelled = true
        let task = process
        if task?.isRunning == true { task?.terminate() }
        lock.unlock()
    }
}

extension Setting {
    static let blockExternalBypasses = FlagSetting(key: "block_external_bypasses")
}

@MainActor
final class SwitcherStore: ObservableObject {
    @Published var settings: [String: Any] = [:]
    @Published private(set) var legacyOpenAIForceReview: [String] = []
    @Published private(set) var audit: EnvironmentAuditReceipt?
    @Published private(set) var currentPolicyEvaluation: EnvironmentPolicyEvaluation?
    @Published private(set) var auditOperationMessage = ""
    @Published private(set) var currentEnvironment: CurrentEnvironmentReceipt?
    /// The receipt that preceded the current one, kept so the environment page
    /// can show what a refresh actually changed (刷新前后对比). Fixture and
    /// readback paths do not rotate it; only live re-detections do.
    @Published private(set) var previousEnvironment: CurrentEnvironmentReceipt?
    @Published private(set) var currentEnvironmentIsHistorical = false
    @Published private(set) var detectionError = ""
    @Published private(set) var dnsReceiptError = ""
    @Published private(set) var webRTCReceiptError = ""
    @Published private(set) var sourceNotices: [EnvironmentSourceNotice] = []
    @Published private(set) var accounts: SwitcherAccountState?
    @Published private(set) var chatGPTAccounts: SwitcherAccountState?
    @Published private(set) var chatGPTAccountsError: String?
    @Published private(set) var switchingChatGPTSlot: String?
    @Published private(set) var antigravityAccounts: AntigravityAccountState?
    @Published private(set) var antigravityAccountsError: String?
    @Published var antigravityFeedback: String = ""
    @Published private(set) var switchingAntigravityAccountID: String?
    @Published private(set) var dynamicAgentAccounts: [String: DynamicAgentAccountState] = [:]
    @Published private(set) var dynamicAgentFeedback: [String: String] = [:]
    @Published private(set) var dynamicAgentFeedbackIsError: [String: Bool] = [:]
    private struct CachedSlotPassportVerdict {
        let passed: Bool
        let egressIP: String
        let country: String
        let checkedAt: TimeInterval
    }
    private var antigravityAccountRevision = 0
    private var cachedSlotPassportVerdicts: [String: CachedSlotPassportVerdict] = [:]
    @Published private(set) var launchingBrowserSlot: String?
    @Published private(set) var lastBrowserLaunchAlreadyRunning = false
    @Published private(set) var releasingPfLock = false
    @Published private(set) var pfReleaseNotice: String? = nil
    private var chatGPTAccountRevision = 0
    @Published private(set) var manualAccounts: [MonitoredProduct: DesktopAccountCapture] = [:]
    @Published private(set) var accountFeedback: [MonitoredProduct: String] = [:]
    @Published private(set) var accountFeedbackIsError: [MonitoredProduct: Bool] = [:]
    @Published private(set) var readingAccount: MonitoredProduct?
    private var manualReadGeneration = 0
    var accountReadFixture: ((MonitoredProduct) async throws -> DesktopAccountCapture)?
    var accountCommandFixture: (([String], Data?) async throws -> Data)?
    private var destructiveConfirmationTasks: [String: Task<DestructiveConfirmationSnapshot, Error>] = [:]
    @Published private(set) var loginClock = Date()
    @Published private(set) var plan: SwitcherRepairPlan?
    @Published private(set) var planCommand = "repair"
    private var pendingRegionFlags: [String] = []
    @Published private(set) var busy = false
    @Published private(set) var waitingForEnvironmentRead = false
    @Published private(set) var message = ""
    @Published private(set) var failure = false
    @Published private(set) var claudeVersion = ""
    @Published private(set) var claudeBuild = ""
    @Published private(set) var chatgptVersion = ""
    @Published private(set) var chatgptBuild = ""
    @Published private(set) var aiVersions: AIVersionsReceipt?
    @Published private(set) var pruneCLIMessages: [MonitoredProduct: String] = [:]
    var pruneCLIMessage: String { pruneCLIMessages[.claude] ?? "" }
    @Published private(set) var loaded = false
    @Published private(set) var hasUnsavedSettings = false
    @Published private(set) var proxyGroups: [String] = []
    @Published private(set) var updateRecoveryRequired = false
    @Published private(set) var updateStatus: UpdateStatusReceipt? {
        didSet {
            let nextReady = updateStatus?.validStagedDir != nil
            if isStagedUpdateReady != nextReady {
                isStagedUpdateReady = nextReady
            }
        }
    }
    @Published private(set) var isStagedUpdateReady = false
    @Published private(set) var environment: EnvironmentObservation?
    @Published private(set) var candidate: EnvironmentCandidate?
    @Published private(set) var setupPlan: EnvironmentSetupPlan?
    @Published private(set) var setupRecoveryRequired = false
    @Published private(set) var background: BackgroundServiceReceipt?
    @Published private(set) var backgroundError = ""
    @Published private(set) var refreshingBackground = false
    private(set) var backgroundReadFailureCode: String?
    @Published private(set) var readingEnvironment = false
    /// MonitorStore consumes a new observation to refresh the matching IP
    /// quality summary.  No policy/configuration is changed by this callback.
    var onCurrentEnvironment: ((CurrentEnvironmentReceipt) -> Void)?
    /// The parameter is the receipt-age budget in seconds that the upcoming
    /// backend audit will actually apply: 300 (display TTL) for environment
    /// detections, 30 (DNS_LAUNCH_TTL) for launch-grade rounds.
    var onDNSReceiptRecorded: (() -> Void)?
    var onWebRTCRiskRecorded: (() -> Void)?
    var onBackgroundUpdated: (() -> Void)?
    var onConfigUpdated: (() -> Void)?
    /// Test-only transport; production configuration always uses the Rust command runner.
    var configurationCommandFixture: (([String], Data) async throws -> Data)?
    var diagnosticContextProvider: (() -> String?)?
    private(set) var initializationDNSReceipt: (context: String, state: String, sampled: Double)?
    private(set) var initializationWebRTCReceipt: (context: String, state: String, sampled: Double)?
    @Published private(set) var activity = ""
    /// Which stage of the pre-launch check is running, when the backend
    /// announces one. `nil` outside a launch-grade command, so the launch row
    /// can show a determinate progress indicator instead of a frozen button.
    @Published private(set) var activityStage: Int?
    @Published private(set) var operationLog = ""
    @Published var setupApplyEnvironment = true { didSet { setupPlan = nil } }
    @Published var setupEnablePolicy = true { didSet { setupPlan = nil } }
    @Published var setupGuard = false { didSet { setupPlan = nil } }
    @Published var pfReleaseEpoch = 0

    var isSavedGuardPaused: Bool {
        (savedSettings[Setting.guardEnabled.key] as? Bool == false)
            || (savedSettings[Setting.enabled.key] as? Bool == false)
    }
    @Published var setupWatchdog = false { didSet { setupPlan = nil } }
    @Published var setupUpdater = false { didSet { setupPlan = nil } }
    /// 代理客户端检测模式；换档即作废旧候选，避免跨模式误用。
    @Published var detectMode = "auto" { didSet { candidate = nil; setupPlan = nil } }
    static let detectModes = ["auto", "tag", "flclash", "clash-verge", "shadowrocket", "sing-box", "clashx", "surge"]
    @Published var diagnosticProxy = "http://127.0.0.1:7890"
    @Published private(set) var diagnostic: ProxyDiagnosticReceipt?
    @Published private(set) var diagnosticError = ""
    /// Separate from `busy` so the panel can show progress for this specific
    /// action instead of a blank panel until results pop in.
    @Published private(set) var diagnosticRunning = false
    let isFixture: Bool
    private var savedSettings: [String: Any] = [:]
    /// Only a deliberate new OpenAI Force selection may request a per-key
    /// authorization. A loaded legacy value never creates such a request.
    private var pendingOpenAIForceKeys = Set<String>()
    private var protectionChanges: [String: Bool]?
    private var detectionCancellation: SwitcherReadCancellation?
    private var environmentGeneration = 0
    private var backgroundRequest: Task<Void, Never>?
    private var reviewScenario: SwitcherReviewScenario?
    private var reviewBackground: BackgroundServiceReceipt?
    private var activityGeneration = 0
    var allowAutomaticEvidenceEnvironmentRefresh = true
    private var evidenceRefreshTask: Task<Void, Never>?
    var fixtureEnvironmentReadDelayNanoseconds: UInt64 = 0
    var environmentReadWaitTimeout: TimeInterval = 4
    #if UI_REVIEW
    var fullInitializationFixture = false
    func setInitializationReceiptForFixture(_ kind: LeakKind, context: String, state: String) {
        guard isFixture else { return }
        if kind == .dns { initializationDNSReceipt = (context, state, initializationDNSReceipt?.sampled ?? 0) }
        else { initializationWebRTCReceipt = (context, state, initializationWebRTCReceipt?.sampled ?? 0) }
    }
    func setInitializationReadbackForFixture(_ kind: LeakKind, sampled: Double) {
        guard isFixture, var value = currentEnvironment, var receipts = value.initialization_receipts else { return }
        if kind == .dns { receipts.dns?.sampled_at = sampled }
        else { receipts.webrtc?.sampled_at = sampled }
        value.initialization_receipts = receipts
        currentEnvironment = value
    }
    func setInitializationAuditExpiryForFixture(_ expiry: Double?) {
        guard isFixture, var value = currentEnvironment else { return }
        value.audit_expires_at = expiry
        currentEnvironment = value
    }
    #else
    private let fullInitializationFixture = false
    #endif
    private var fixtureInitialized = false

    init(isFixture: Bool = false) {
        #if UI_REVIEW
        self.isFixture = true
        self.policyMatrix = .uiReviewFixture(settings: [:])
        #else
        self.isFixture = isFixture
        self.policyMatrix = isFixture ? .uiReviewFixture(settings: [:]) : .unverifiedPending()
        #endif
    }
    func loadReviewScenario(_ scenario: SwitcherReviewScenario) {
        guard isFixture else { return }
        reviewScenario = scenario
        try? consumeStatus(Self.fixtureStatus())
        let now = Date().timeIntervalSince1970
        settings = ["schema": 1, "enabled": true, "online_enabled": true, "guard_enabled": true,
                    "proxy_mode": "auto", "country": "", "timezone": "", "locale": ""]
        savedSettings = settings; hasUnsavedSettings = false; loaded = true
        var environment = try! JSONDecoder().decode(CurrentEnvironmentReceipt.self, from: Self.fixtureCurrentEnvironment(settings: settings))
        var rows = normalizeReviewRows(environment.rows)
        let jp = EgressReference(ip: "8.8.8.8", country: "JP", timezone: "Asia/Tokyo",
                                 checked_at: now, context_id: environment.context_id)
        var facts = ProtectionFacts(state: "ok", risks: [], evidence: nil)
        var blocked: [String] = []
        var previewReady = true
        var transition = EnvironmentContextTransition(state: "stable", changed_fields: [], unavailable: [])
        var guardState = "safe"
        var guardReason: SessionGuardReason?
        switch scenario {
        case .normal:
            break
        case .ipChanged:
            rows = mutate(rows, id: "ip_history", state: "fail", current: "8.8.4.4",
                          detail: "会话建立后出口 IP 已变化；保护已请求退出 Claude。")
            facts = ProtectionFacts(state: "fail", risks: [.init(id: "egress_ip_changed", source: "会话基准", value: "8.8.4.4", reason: "会话出口 IP 与基准不一致。", required: true)], evidence: nil)
            blocked = ["ip_history"]; previewReady = false; guardState = "locked"
            guardReason = .init(code: "egress_ip_changed", detail: "会话出口 IP 已变化，已请求退出 Claude。", source: "会话基准", observed_at: now)
        case .cnRisk:
            rows = mutate(rows, id: "egress", state: "fail", current: "203.0.113.8 / CN",
                          detail: "实测出口位于中国；保护已请求退出 Claude。")
            facts = ProtectionFacts(state: "fail", risks: [.init(id: "egress_country_cn", source: "本轮出口", value: "CN", reason: "检测到中国出口。", required: true)], evidence: nil)
            blocked = ["egress"]; previewReady = false; guardState = "locked"
            guardReason = .init(code: "egress_country_cn", detail: "检测到中国出口，已请求退出 Claude。", source: "本轮出口", observed_at: now)
        case .transientFailure:
            transition = .init(state: "sampling_unavailable", changed_fields: [], unavailable: ["代理控制接口"])
            rows = mutate(rows, id: "proxy", state: "unknown", current: "未取得",
                          detail: "本轮采样未完成；上次有效会话基准仍保留，但不授予启动许可。")
            facts = ProtectionFacts(state: "ok", risks: [], evidence: nil)
            blocked = ["proxy"]; previewReady = false; guardState = "unknown"
        case .evidenceExpired:
            environment.expires_at = now - 1
            rows = mutate(rows, id: "dns", state: "unknown", current: "历史样本",
                          detail: "保护证据已过期，需要重新检测。")
            facts = ProtectionFacts(state: "fail", risks: [.init(id: "evidence_expired", source: "会话保护", value: "", reason: "保护证据已过期。", required: true)], evidence: nil)
            blocked = ["dns"]; guardState = "unknown"
        case .recovered:
            rows = mutate(rows, id: "guard", state: "ok", current: "保护心跳已确认",
                          detail: "风险已恢复；不会自动重新启动 Claude。")
            facts = ProtectionFacts(state: "ok", risks: [], evidence: nil)
            blocked = []; previewReady = true; guardState = "safe"
            auditOperationMessage = "网络已恢复。Claude 保持退出，需由用户手动检查并启动。"
        }
        environment.rows = rows
        environment.context_transition = transition
        environment.facts = facts
        currentEnvironmentIsHistorical = scenario == .evidenceExpired
        let preview = EnvironmentPolicyEvaluation(purpose: "launch_requirements_preview", grants_launch_permission: false,
            observed_at: environment.observed_at, expires_at: environment.expires_at, observation_id: environment.observation_id,
            context_id: environment.context_id, policy: "fixture", rows: rows, blocked: blocked, ready: previewReady,
            message: "隔离同轮启动要求预览。", egress_reference: jp, facts: facts)
        environment.policy_evaluation = preview
        var chatgptPreview = preview
        chatgptPreview.launch_target = "chatgpt-desktop"
        environment.chatgpt_policy_evaluation = chatgptPreview
        var antigravityPreview = preview
        antigravityPreview.launch_target = "antigravity-desktop"
        environment.antigravity_policy_evaluation = antigravityPreview
        currentEnvironment = environment
        currentPolicyEvaluation = Self.acceptsDisplayPolicy(preview, for: environment, hasUnsavedSettings: false) ? preview : nil
        let base = try! JSONDecoder().decode(BackgroundServiceReceipt.self, from: Self.fixtureBackground(settings: settings))
        background = .init(observed_at: now, backend_healthy: true, update_source_ready: base.update_source_ready,
                           guard_backend_healthy: true, backend_sampling_state: "complete",
                           services: base.services, policy_issues: base.policy_issues, egress_reference: jp, facts: facts,
                           session_guard: .init(state: guardState, baseline: jp,
                                                current: scenario == .ipChanged ? .init(ip: "8.8.4.4", country: "JP", timezone: "Asia/Tokyo", checked_at: now, context_id: environment.context_id) : jp,
                                                reason: guardReason, risk_evidence: nil))
        sourceNotices = []
    }
    func loadReviewReceipts(_ environment: CurrentEnvironmentReceipt, background: BackgroundServiceReceipt) {
        guard isFixture else { return }
        reviewBackground = background
        currentEnvironment = environment
        currentEnvironmentIsHistorical = environment.context_transition?.state == "changed"
        sourceNotices = environment.source_notices ?? []
        currentPolicyEvaluation = environment.policy_evaluation.flatMap {
            Self.acceptsDisplayPolicy($0, for: environment, hasUnsavedSettings: false) ? $0 : nil
        }
        self.background = background
        loaded = true
    }
    private func manualAccount(_ product: MonitoredProduct) async throws -> DesktopAccountCapture {
        if isFixture {
            if let accountReadFixture { return try await accountReadFixture(product) }
            return .init(state: "unknown", detail: "隔离样本尚未提供桌面身份。")
        }
        return try await Task.detached(priority: .userInitiated) { try DesktopAccountCapture.read(product) }.value
    }

    private func accountCommand(_ args: [String], input: Data? = nil) async throws -> Data {
        if isFixture {
            guard let accountCommandFixture else {
                throw NSError(domain: "Switcher", code: 4, userInfo: [NSLocalizedDescriptionKey: "隔离样本未提供账号操作回执。"])
            }
            return try await accountCommandFixture(args, input)
        }
        return try await Task.detached(priority: .userInitiated) { try SwitcherCommandRunner.run(args, input: input) }.value
    }

    func forgetManualAccount(_ product: MonitoredProduct) {
        if readingAccount == product { manualReadGeneration += 1 }
        manualAccounts[product] = nil
        accountFeedback[product] = nil
        accountFeedbackIsError[product] = false
    }

    func setAccountNotice(_ product: MonitoredProduct, _ text: String?, isError: Bool = false) {
        accountFeedback[product] = text
        accountFeedbackIsError[product] = isError && (text?.isEmpty == false)
    }

    @discardableResult
    func loadManualAccount(_ product: MonitoredProduct) async -> DesktopAccountCapture? {
        guard !busy else { return nil }
        forgetManualAccount(product)
        busy = true
        readingAccount = product
        let generation = manualReadGeneration
        defer { readingAccount = nil; busy = false }
        do {
            let reading = try await manualAccount(product)
            guard generation == manualReadGeneration else { return nil }
            manualAccounts[product] = reading
            return reading
        } catch {
            if generation == manualReadGeneration { accountFeedback[product] = error.localizedDescription }
            return nil
        }
    }

    static let validAccountSlots = ["A", "B", "C", "D"]

    static func isValidLetterSlot(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...2).contains(trimmed.count) else { return false }
        return trimmed.utf8.allSatisfy { $0 >= UInt8(ascii: "A") && $0 <= UInt8(ascii: "Z") }
    }

    nonisolated static func slotLetterToIndex(_ raw: String) -> Int? {
        let u = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let bytes = Array(u.utf8)
        if bytes.count == 1, bytes[0] >= UInt8(ascii: "A"), bytes[0] <= UInt8(ascii: "Z") {
            return Int(bytes[0] - UInt8(ascii: "A"))
        }
        if bytes.count == 2,
           bytes[0] >= UInt8(ascii: "A"), bytes[0] <= UInt8(ascii: "Z"),
           bytes[1] >= UInt8(ascii: "A"), bytes[1] <= UInt8(ascii: "Z") {
            return 26 + Int(bytes[0] - UInt8(ascii: "A")) * 26 + Int(bytes[1] - UInt8(ascii: "A"))
        }
        return nil
    }

    static func indexToSlotLetter(_ idx: Int) -> String {
        if idx < 26 {
            return String(UnicodeScalar(65 + max(0, idx))!)
        }
        let shifted = idx - 26
        let hi = (shifted / 26) % 26
        let lo = shifted % 26
        return "\(UnicodeScalar(65 + hi)!)\(UnicodeScalar(65 + lo)!)"
    }

    static func nextFreeSlotID(occupied: [String]) -> String {
        let usedIndices = Set(occupied.compactMap { slotLetterToIndex($0) })
        var idx = 0
        while usedIndices.contains(idx) && idx < 701 {
            idx += 1
        }
        return indexToSlotLetter(idx)
    }

    func saveManualAccount(_ product: MonitoredProduct, to slot: String, expectedToken: String) async {
        guard !busy, !hasUnsavedSettings, Self.isValidLetterSlot(slot),
              let original = manualAccounts[product], original.canSave,
              original.source_token == expectedToken, let label = original.label else { return }
        busy = true
        defer { busy = false }
        accountFeedback[product] = nil
        do {
            // Claude's public menu label comes from its live AX window. Read it
            // again before handing the process-bound profile token to Rust.
            if product == .claude {
                let latest = try await manualAccount(product)
                guard latest.canSave, latest.label == label, latest.source_token == expectedToken else {
                    forgetManualAccount(product)
                    accountFeedback[product] = "当前桌面账号已变化，请重新加载后再保存。"
                    return
                }
            }
            var source = ["source_token": expectedToken]
            if product == .claude { source["account_label"] = label }
            let data = try await accountCommand(["account", "save", slot, "--product", product == .claude ? "claude" : "chatgpt", "--apply"],
                                                input: try JSONEncoder().encode(source))
            struct Saved: Decodable { let saved: Bool; let account, message: String }
            let receipt = try JSONDecoder().decode(Saved.self, from: DesktopAccountCapture.checkedReceipt(data))
            guard receipt.saved, receipt.account == slot else {
                throw NSError(domain: "Switcher", code: 4, userInfo: [NSLocalizedDescriptionKey: "保存回执与所选槽位不符，请重新加载。"])
            }
            forgetManualAccount(product)
            accountFeedback[product] = receipt.message
            do {
                if product == .claude {
                    try consumeStatus(await accountCommand(["status"]))
                } else {
                    chatGPTAccountRevision += 1
                    let revision = chatGPTAccountRevision
                    let state = try await accountCommand(["account", "status", "--product", "chatgpt"])
                    if revision == chatGPTAccountRevision {
                        consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: state))
                        if chatGPTAccounts == nil { throw CocoaError(.coderReadCorrupt) }
                    }
                }
            } catch {
                accountFeedback[product] = receipt.message + " 槽位状态暂时未能重新读取。"
            }
        } catch {
            forgetManualAccount(product)
            accountFeedback[product] = error.localizedDescription
        }
    }

    private var hasActiveLoginOrCountdown: Bool {
        if launchingBrowserSlot != nil { return true }
        let nowEpoch = Date().timeIntervalSince1970
        if let until = sessionDisplayEvidence?.session.valid_until,
           until.isFinite,
           abs(until - nowEpoch) <= 15.0 {
            return true
        }
        if let observed = background?.observed_at,
           observed.isFinite,
           abs((observed + 35.0) - nowEpoch) <= 5.0 {
            return true
        }
        return false
    }

    func advanceLoginClock(_ date: Date, force: Bool = false) {
        let uninitialized = !loaded && background == nil && currentEnvironment == nil
        guard force
            || uninitialized
            || hasActiveLoginOrCountdown
            || abs(date.timeIntervalSince(loginClock)) >= 15.0 else {
            return
        }
        if loginClock != date {
            loginClock = date
        }
    }
    static func isLoginHistorical(observedAt: Double, now: Double) -> Bool {
        now - observedAt > 90
    }

    func sessionEvidence(for product: MonitoredProduct) -> SessionProtectionEvidence? {
        guard let value = background else { return nil }
        return SessionProtectionEvidence.fromBackground(value, product: product, error: backgroundError)
    }
    func sessionPresentation(for product: MonitoredProduct) -> SessionProtectionPresentation {
        sessionEvidence(for: product)?.presentation(at: loginClock.timeIntervalSince1970) ?? .unavailable(error: backgroundError)
    }
    var sessionDisplayEvidence: SessionProtectionEvidence? {
        sessionEvidence(for: .claude)
    }
    var sessionDisplay: SessionProtectionPresentation {
        sessionPresentation(for: .claude)
    }
    /// First-run & interactive consent path: registers the bundle with TCC via
    /// `AXIsProcessTrustedWithOptions` and deterministically opens System Settings
    /// › Privacy & Security › Accessibility so macOS 26 `recentlyDenied` prompt
    /// suppression never results in a silent no-op.
    func requestAccessibilityConsent() {
        guard !isFixture else { return }
        guard AccessibilityPermission.requestAndOpenSettings() else {
            failure = true
            message = "系统设置未能自动打开，请手动前往 系统设置 › 隐私与安全性 › 辅助功能，并允许 Agent Watch。"
            return
        }
    }
    func openAgentWatchAccessibilitySettings() {
        guard !isFixture else { return }
        guard AccessibilityPermission.requestAndOpenSettings() else {
            failure = true
            message = "系统设置未能自动打开，请手动前往 系统设置 › 隐私与安全性 › 辅助功能，并允许 Agent Watch。"
            return
        }
    }
    private func mutate(_ rows: [EnvironmentCheckRow], id: String, state: String, current: String, detail: String) -> [EnvironmentCheckRow] {
        rows.map { row in
            guard row.id == id else { return row }
            return .init(id: row.id, name: row.name, state: state, detail: detail, scope: row.scope, required: row.required,
                         current: current, reference: row.reference, source: row.source, sampled_at: row.sampled_at,
                         sample_reused: row.sample_reused, query_error: row.query_error)
        }
    }
    private func normalizeReviewRows(_ rows: [EnvironmentCheckRow]) -> [EnvironmentCheckRow] {
        rows.map { row in
            switch row.id {
            case "stun":
                return .init(id: row.id, name: row.name, state: "ok", detail: "原生 UDP/STUN 完整采样与本轮出口一致。",
                             scope: row.scope, required: row.required, current: "8.8.8.8", reference: "8.8.8.8", source: "隔离 fixture")
            case "routing":
                return .init(id: row.id, name: row.name, state: "ok", detail: "运行规则覆盖已确认。",
                             scope: row.scope, required: row.required, current: "13/13 已覆盖", reference: row.reference, source: "隔离 fixture")
            case "asn":
                return .init(id: row.id, name: row.name, state: "warn", detail: "ASN 注册资料仅供参考。",
                             scope: row.scope, required: row.required, current: "AS2516 · JP", reference: row.reference, source: "隔离 fixture")
            case "reachability":
                return .init(id: row.id, name: row.name, state: "warn", detail: "网页 403 需要浏览器验证；API 401 未提供密钥。",
                             scope: row.scope, required: row.required, current: "网络响应提示 · 网页：HTTP 403 / API：HTTP 401", reference: row.reference, source: "隔离 fixture")
            case "chatgpt_reachability":
                return .init(id: row.id, name: row.name, state: "warn", detail: "网页 403 需要浏览器验证；API 401 未提供密钥。",
                             scope: row.scope, required: row.required, current: "网络响应提示 · 网页：HTTP 403 / API：HTTP 401", reference: row.reference, source: "隔离 fixture")
            default: return row
            }
        }
    }
    private static let defaultTrueFlagKeys: Set<String> = [
        Setting.blockExternalBypasses.key,
        Setting.pfKeepWindowsOnCutoff.key,
        Setting.requireLocationOff.key,
        Setting.gptRequireLocationOff.key,
        Setting.agyRequireLocationOff.key,
        Setting.requireBrowserLocationOff.key,
        Setting.gptRequireBrowserLocationOff.key,
        Setting.agyRequireBrowserLocationOff.key
    ]

    private static let flagFallbackKeyMap: [String: String] = [
        Setting.gptRequireIPv6Off.key: Setting.requireIPv6Off.key,
        Setting.gptRequireDNS.key: Setting.requireDNS.key,
        Setting.gptRequireStun.key: Setting.requireStun.key,
        Setting.gptRequirePinnedRules.key: Setting.requirePinnedRules.key,
        Setting.gptRequireLocationOff.key: Setting.requireLocationOff.key,
        Setting.gptRequireBrowserLocationOff.key: Setting.requireBrowserLocationOff.key,
        Setting.agyRequireIPv6Off.key: Setting.requireIPv6Off.key,
        Setting.agyRequireDNS.key: Setting.requireDNS.key,
        Setting.agyRequireStun.key: Setting.requireStun.key,
        Setting.agyRequirePinnedRules.key: Setting.requirePinnedRules.key,
        Setting.agyRequireLocationOff.key: Setting.requireLocationOff.key,
        Setting.agyRequireBrowserLocationOff.key: Setting.requireBrowserLocationOff.key
    ]

    private static let externalOwnedConfigKeys: Set<String> = [
        "schema",
        "revision",
        "policy_cells",
        "force_approved_cells",
        "vpn_source_mode",
        "managed_vpn",
        "auto_adopt_claude_desktop",
        "auto_adopt_chatgpt_desktop",
        "auto_adopt_codex_desktop",
        "auto_adopt_antigravity_desktop"
    ]

    private static func effectiveBoolValue(in dict: [String: Any], key: String, fallbackKey: String? = nil) -> Bool {
        if let v = dict[key] as? Bool { return v }
        let fb = fallbackKey ?? flagFallbackKeyMap[key]
        if let fb, let fv = dict[fb] as? Bool { return fv }
        if defaultTrueFlagKeys.contains(key) || (fb.map { defaultTrueFlagKeys.contains($0) } ?? false) {
            return true
        }
        return false
    }

    private static func isBoolNSNumber(_ num: NSNumber) -> Bool {
        CFGetTypeID(num) == CFBooleanGetTypeID()
    }

    private static func isActualBoolValue(_ value: Any?) -> Bool {
        guard let value else { return false }
        if let num = value as? NSNumber {
            return isBoolNSNumber(num)
        }
        return value is Bool
    }

    private static func areConfigValuesEqual(_ lhs: Any?, _ rhs: Any?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil), (is NSNull, nil), (nil, is NSNull), (is NSNull, is NSNull):
            return true
        case let (lNum as NSNumber, rNum as NSNumber):
            let lIsBool = isBoolNSNumber(lNum)
            let rIsBool = isBoolNSNumber(rNum)
            guard lIsBool == rIsBool else { return false }
            return lIsBool ? (lNum.boolValue == rNum.boolValue) : lNum.isEqual(to: rNum)
        case let (lStr as String, rStr as String):
            return lStr == rStr
        case let (lArr as [Any], rArr as [Any]):
            guard lArr.count == rArr.count else { return false }
            return zip(lArr, rArr).allSatisfy { areConfigValuesEqual($0, $1) }
        case let (lDict as [String: Any], rDict as [String: Any]):
            let keys = Set(lDict.keys).union(rDict.keys)
            return keys.allSatisfy { areConfigValuesEqual(lDict[$0], rDict[$0]) }
        case let (lObj as NSObject, rObj as NSObject):
            return lObj.isEqual(rObj)
        default:
            return false
        }
    }

    func matrixAgentId(for product: MonitoredProduct) -> String {
        product.accountProductArg
    }

    func recoverPendingAccountTransactions() async {
        if accounts?.recovery_required == true {
            await perform(["account", "recover", "--product", "claude", "--apply"])
        }
        if chatGPTAccounts?.recovery_required == true {
            await perform(["account", "recover", "--product", "chatgpt", "--apply"])
        }
        if antigravityAccounts?.recovery_required == true {
            await perform(["account", "recover", "--product", "antigravity", "--apply"])
        }
        for (dynAgentId, dynState) in dynamicAgentAccounts where dynState.recovery_required {
            _ = await recoverDynamicAgentTransactions(agentId: dynAgentId)
        }
        await refreshChatGPTAccounts()
        await refreshAntigravityAccounts()
    }

    func matrixCell(agentId: String, policyId: String) -> MatrixProjectedCell? {
        policyMatrix.cells[agentId]?[policyId]
    }

    func matrixBoolValue(agentId: String, policyId: String) -> Bool {
        if let cell = matrixCell(agentId: agentId, policyId: policyId) {
            return cell.effective_value?.boolValue ?? cell.stored_value?.boolValue ?? false
        }
        return false
    }

    func matrixStringValue(agentId: String, policyId: String, fallback: String = "close") -> String {
        if let cell = matrixCell(agentId: agentId, policyId: policyId) {
            return cell.effective_value?.stringValue ?? cell.stored_value?.stringValue ?? fallback
        }
        return fallback
    }

    func matrixIntValue(agentId: String, policyId: String, fallback: Int64 = 0) -> Int64 {
        if let cell = matrixCell(agentId: agentId, policyId: policyId) {
            return cell.effective_value?.intValue ?? cell.stored_value?.intValue ?? fallback
        }
        return fallback
    }

    var matrixLoaded: Bool {
        !policyMatrix.agents.isEmpty
    }

    func reloadPolicyMatrixFromEngine() async {
        guard !isFixture else {
            policyMatrix = .uiReviewFixture(settings: settings)
            return
        }
        guard let data = try? await Task.detached(priority: .userInitiated, operation: {
            try SwitcherCommandRunner.run(["config", "matrix"])
        }).value,
        let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let matrixObj = raw["matrix"],
        !(matrixObj is NSNull),
        let encoded = try? JSONSerialization.data(withJSONObject: matrixObj),
        let decoded = try? JSONDecoder().decode(PolicyMatrixProjectionCodable.self, from: encoded) else {
            return
        }
        policyMatrix = decoded
    }

    private func decodeAndAcceptPolicyMatrix(_ rawObject: Any?, fallbackSettings: [String: Any]) {
        if let rawObject, !(rawObject is NSNull),
           let encoded = try? JSONSerialization.data(withJSONObject: rawObject),
           let decoded = try? JSONDecoder().decode(PolicyMatrixProjectionCodable.self, from: encoded) {
            policyMatrix = decoded
        } else if isFixture {
            policyMatrix = .uiReviewFixture(settings: fallbackSettings)
        } else {
            if policyMatrix.agents.isEmpty {
                policyMatrix = .unverifiedPending()
            }
            Task { await self.reloadPolicyMatrixFromEngine() }
        }
    }

    func setMatrixBoolCell(agentId: String, policyId: String, enabled: Bool) async {
        await applyMatrixCellPatches([
            MatrixCellPatchPayload(agent_id: agentId, policy_id: policyId, value: .bool(enabled))
        ])
    }

    func setMatrixEnumCell(agentId: String, policyId: String, actionValue: String) async {
        await applyMatrixCellPatches([
            MatrixCellPatchPayload(agent_id: agentId, policy_id: policyId, value: .text(actionValue))
        ])
    }

    func setMatrixIntCell(agentId: String, policyId: String, intValue: Int64) async {
        await applyMatrixCellPatches([
            MatrixCellPatchPayload(agent_id: agentId, policy_id: policyId, value: .int(intValue))
        ])
    }

    func setMatrixTextCell(agentId: String, policyId: String, textValue: String) async {
        await applyMatrixCellPatches([
            MatrixCellPatchPayload(agent_id: agentId, policy_id: policyId, value: .text(textValue))
        ])
    }

    private func runMatrixCommand(_ args: [String], input: Data) async throws -> Data {
        if isFixture, let configurationCommandFixture {
            return try await configurationCommandFixture(args, input)
        }
        return try await Task.detached(priority: .userInitiated) {
            try SwitcherCommandRunner.run(args, input: input)
        }.value
    }

    func applyMatrixCellPatches(_ patches: [MatrixCellPatchPayload]) async {
        guard !patches.isEmpty, !busy, !releasingPfLock else { return }
        let scope = MatrixEditScopePayload.cells(patches)
        if isFixture && configurationCommandFixture == nil {
            applyFixtureMatrixScope(scope)
            return
        }
        do {
            let previewReq = MatrixEditPreviewRequestPayload(
                expected_catalog_revision: policyMatrix.catalog_revision,
                expected_revision: policyMatrix.saved_revision,
                scope: scope
            )
            let reqData = try JSONEncoder().encode(previewReq)
            let previewRespData = try await runMatrixCommand(["config", "preview-cells"], input: reqData)
            let previewRaw = try JSONSerialization.jsonObject(with: previewRespData) as? [String: Any] ?? [:]
            if previewRaw["status"] as? String == "error" {
                failure = true
                message = previewRaw["message"] as? String ?? "矩阵预览校验未通过"
                return
            }
            guard let prevObj = previewRaw["preview"],
                  let prevBytes = try? JSONSerialization.data(withJSONObject: prevObj),
                  let preview = try? JSONDecoder().decode(MatrixEditPreviewPayload.self, from: prevBytes) else {
                failure = true
                message = "无法解析矩阵预览响应"
                return
            }
            if preview.changes.isEmpty {
                return
            }
            if !preview.required_force_confirmations.isEmpty {
                activeMatrixPreview = MatrixPendingProposal(
                    title: "确认启用强制结束 (Force / SIGKILL)",
                    subtitle: "所选异常处置包含强退动作，请核对受影响客户端并勾选确认后提交。",
                    scope: scope,
                    preview: preview
                )
                return
            }
            await commitMatrixScopeDirectly(scope: scope, preview: preview, confirmedForceCells: [])
        } catch {
            failure = true
            message = error.localizedDescription
        }
    }

    func previewColumnPresetProposal(agentId: String, presetId: String) async {
        guard !busy, !releasingPfLock else { return }
        let scope = MatrixEditScopePayload.columnPreset(agentId: agentId, presetId: presetId)
        let agentName = policyMatrix.agents.first(where: { $0.agent_id == agentId })?.display_name ?? agentId
        let presetName = policyMatrix.presets.first(where: { $0.preset_id == presetId })?.title ?? presetId
        await requestMatrixProposalSheet(
            scope: scope,
            title: "套用预设提案 · \(agentName) ← \(presetName)",
            subtitle: "预设仅生成一次性逐格修改清单，不会影响其他产品列或覆盖跨账号会话同步开关。"
        )
    }

    func previewRowBatchProposal(policyId: String, agentIds: [String], value: MatrixValue) async {
        guard !busy, !releasingPfLock else { return }
        let scope = MatrixEditScopePayload.rowBatch(policyId: policyId, agentIds: agentIds, value: value)
        let rowTitle = policyMatrix.policies.first(where: { $0.policy_id == policyId })?.title ?? policyId
        await requestMatrixProposalSheet(
            scope: scope,
            title: "整行批量修改预览 · \(rowTitle)",
            subtitle: "仅锁定并修改下方列出的适用产品，不支持或不适用目标已在排除清单中逐项列出。"
        )
    }

    private func requestMatrixProposalSheet(scope: MatrixEditScopePayload, title: String, subtitle: String) async {
        if isFixture && configurationCommandFixture == nil {
            let preview = buildFixturePreview(scope: scope)
            activeMatrixPreview = MatrixPendingProposal(title: title, subtitle: subtitle, scope: scope, preview: preview)
            return
        }
        do {
            let previewReq = MatrixEditPreviewRequestPayload(
                expected_catalog_revision: policyMatrix.catalog_revision,
                expected_revision: policyMatrix.saved_revision,
                scope: scope
            )
            let reqData = try JSONEncoder().encode(previewReq)
            let respData = try await runMatrixCommand(["config", "preview-cells"], input: reqData)
            let raw = try JSONSerialization.jsonObject(with: respData) as? [String: Any] ?? [:]
            if raw["status"] as? String == "error" {
                failure = true
                message = raw["message"] as? String ?? "无法生成修改清单预览"
                return
            }
            guard let prevObj = raw["preview"],
                  let prevBytes = try? JSONSerialization.data(withJSONObject: prevObj),
                  let preview = try? JSONDecoder().decode(MatrixEditPreviewPayload.self, from: prevBytes) else {
                failure = true
                message = "修改清单预览格式无效"
                return
            }
            activeMatrixPreview = MatrixPendingProposal(title: title, subtitle: subtitle, scope: scope, preview: preview)
        } catch {
            failure = true
            message = error.localizedDescription
        }
    }

    func commitMatrixProposal(_ proposal: MatrixPendingProposal, confirmedForceCells: Set<String>) async {
        guard !busy, !releasingPfLock else { return }
        if isFixture && configurationCommandFixture == nil {
            applyFixtureMatrixScope(proposal.scope)
            activeMatrixPreview = nil
            activeRowBatchPolicyId = nil
            return
        }
        await commitMatrixScopeDirectly(
            scope: proposal.scope,
            preview: proposal.preview,
            confirmedForceCells: Array(confirmedForceCells).sorted()
        )
        if !failure {
            activeMatrixPreview = nil
            activeRowBatchPolicyId = nil
        }
    }

    private func commitMatrixScopeDirectly(
        scope: MatrixEditScopePayload,
        preview: MatrixEditPreviewPayload,
        confirmedForceCells: [String]
    ) async {
        do {
            let commitReq = MatrixEditCommitRequestPayload(
                expected_catalog_revision: preview.catalog_revision,
                expected_revision: preview.base_revision,
                expected_proposal_digest: preview.proposal_digest,
                scope: scope,
                confirmed_force_cells: confirmedForceCells
            )
            let payload = try JSONEncoder().encode(commitReq)
            let respData = try await runMatrixCommand(["config", "apply-cells", "--apply"], input: payload)
            let raw = try JSONSerialization.jsonObject(with: respData) as? [String: Any] ?? [:]
            if raw["status"] as? String == "error" {
                failure = true
                message = raw["message"] as? String ?? "矩阵策略保存失败"
                if (raw["code"] as? String) == "revision_conflict" || (raw["code"] as? String) == "catalog_revision_mismatch" {
                    await reloadSavedConfig()
                }
                return
            }
            failure = false
            if let msg = raw["message"] as? String, !msg.isEmpty {
                message = msg
            }
            if let cfg = raw["config"] as? [String: Any] {
                acceptConfigurationSave(raw, vpnOnly: false)
                decodeAndAcceptPolicyMatrix(raw["policy_matrix"], fallbackSettings: cfg)
            }
        } catch {
            failure = true
            message = error.localizedDescription
        }
    }

    private func buildFixturePreview(scope: MatrixEditScopePayload) -> MatrixEditPreviewPayload {
        var diffs: [MatrixCellDiffPayload] = []
        switch scope {
        case .cells(let patches):
            for pt in patches {
                let oldVal = matrixCell(agentId: pt.agent_id, policyId: pt.policy_id)?.stored_value
                let effOld = matrixCell(agentId: pt.agent_id, policyId: pt.policy_id)?.effective_value
                if oldVal != pt.value {
                    diffs.append(MatrixCellDiffPayload(
                        agent_id: pt.agent_id,
                        policy_id: pt.policy_id,
                        old_value: oldVal,
                        effective_old_value: effOld,
                        new_value: pt.value,
                        affected_clients: ["desktop"],
                        requires_confirmation: pt.value.stringValue == "force",
                        closes_existing_protection: effOld?.boolValue == true && pt.value.boolValue == false
                    ))
                }
            }
        case .rowBatch(let pid, let aids, let val):
            for aid in aids {
                if let cell = matrixCell(agentId: aid, policyId: pid), cell.applicability.isEditable {
                    if cell.stored_value != val {
                        diffs.append(MatrixCellDiffPayload(
                            agent_id: aid,
                            policy_id: pid,
                            old_value: cell.stored_value,
                            effective_old_value: cell.effective_value,
                            new_value: val,
                            affected_clients: cell.applicability.affected_clients ?? [],
                            requires_confirmation: val.stringValue == "force",
                            closes_existing_protection: cell.effective_value?.boolValue == true && val.boolValue == false
                        ))
                    }
                }
            }
        case .columnPreset(let aid, let presetId):
            if let preset = GeneratedPolicyCatalog.presets.first(where: { $0.presetId == presetId }) {
                for s in preset.suggestions {
                    let nv = MatrixValue.bool(s.suggestedValue)
                    let cell = matrixCell(agentId: aid, policyId: s.policyId)
                    if cell?.applicability.isEditable == true && cell?.stored_value != nv {
                        diffs.append(MatrixCellDiffPayload(
                            agent_id: aid,
                            policy_id: s.policyId,
                            old_value: cell?.stored_value,
                            effective_old_value: cell?.effective_value,
                            new_value: nv,
                            affected_clients: cell?.applicability.affected_clients ?? [],
                            requires_confirmation: false,
                            closes_existing_protection: cell?.effective_value?.boolValue == true && !s.suggestedValue
                        ))
                    }
                }
            }
        }
        let reqForce = diffs.filter(\.requires_confirmation).map(\.id)
        let closing = diffs.filter(\.closes_existing_protection).map(\.id)
        return MatrixEditPreviewPayload(
            catalog_revision: policyMatrix.catalog_revision,
            base_revision: policyMatrix.saved_revision,
            proposal_digest: "prop-fixture",
            changes: diffs,
            unchanged: [],
            excluded: [],
            uncovered_policies: ["conversation_sync"],
            closing_protections: closing,
            required_force_confirmations: reqForce
        )
    }

    private func applyFixtureMatrixScope(_ scope: MatrixEditScopePayload) {
        let preview = buildFixturePreview(scope: scope)
        var allCells = (settings["policy_cells"] as? [String: [String: Any]]) ?? [:]
        for diff in preview.changes {
            var col = allCells[diff.agent_id] ?? [:]
            col[diff.policy_id] = diff.new_value.toFoundationObject()
            allCells[diff.agent_id] = col
        }
        let nextRev = ((settings["revision"] as? NSNumber)?.uint64Value ?? 0) + 1
        settings["schema"] = 4
        settings["revision"] = nextRev
        settings["policy_cells"] = allCells
        savedSettings = settings
        policyMatrix = .uiReviewFixture(settings: settings)
    }

    /// Read-only accessors. Every read goes through a declared handle so no
    /// call site carries a key literal.
    func isOn(_ key: FlagSetting, fallback: FlagSetting? = nil) -> Bool {
        Self.effectiveBoolValue(in: settings, key: key.key, fallbackKey: fallback?.key)
    }
    func value(_ key: TextSetting) -> String {
        settings[key.key] as? String ?? ""
    }
    func text(_ key: TextSetting) -> Binding<String> {
        Binding(get: { self.value(key) }, set: { newValue in
            if self.savedSettings[key.key] == nil && newValue.isEmpty {
                self.settings.removeValue(forKey: key.key)
            } else {
                self.settings[key.key] = newValue
            }
            self.updateSharedVpnField(key.key, value: newValue)
            self.markDraft()
        })
    }
    func flag(_ key: FlagSetting, fallback: FlagSetting? = nil) -> Binding<Bool> {
        Binding(get: { self.isOn(key, fallback: fallback) }, set: { newValue in
            if self.savedSettings[key.key] == nil,
               newValue == Self.effectiveBoolValue(in: self.savedSettings, key: key.key, fallbackKey: fallback?.key) {
                self.settings.removeValue(forKey: key.key)
            } else {
                self.settings[key.key] = newValue
            }
            self.markDraft()
        })
    }
    /// Three-state action selector. The fallback travels with the key, so a
    /// service is never read with another service's default.
    func choice(_ setting: ChoiceSetting) -> Binding<String> {
        Binding(get: { self.settings[setting.key] as? String ?? setting.fallback },
                set: { selected in
                    if setting.key.hasPrefix("gpt_close_") {
                        let saved = self.savedSettings[setting.key] as? String ?? setting.fallback
                        if selected == "force" && saved != "force" {
                            self.pendingOpenAIForceKeys.insert(setting.key)
                        } else {
                            self.pendingOpenAIForceKeys.remove(setting.key)
                        }
                    }
                    if self.savedSettings[setting.key] == nil && selected == setting.fallback {
                        self.settings.removeValue(forKey: setting.key)
                    } else {
                        self.settings[setting.key] = selected
                    }
                    self.markDraft()
                })
    }
    func addresses(_ key: String) -> Binding<String> {
        Binding(get: { (self.settings[key] as? [String] ?? []).joined(separator: ", ") }, set: {
            let parsed = $0.components(separatedBy: CharacterSet(charactersIn: ",，;； \n"))
                .filter { !$0.isEmpty }
            if self.savedSettings[key] == nil && parsed.isEmpty {
                self.settings.removeValue(forKey: key)
            } else {
                self.settings[key] = parsed
            }
            self.markDraft()
        })
    }

    private func settingsDiffersFromSaved() -> Bool {
        let allKeys = Set(settings.keys).union(savedSettings.keys)
        for key in allKeys {
            if key == "vpn_expectation" { continue }
            if Self.vpnSharedKeys.contains(key) {
                let fallback = (key == "proxy_mode") ? "auto" : ""
                let lhs = (settings[key] as? String) ?? fallback
                let rhs = (savedSettings[key] as? String) ?? fallback
                if lhs != rhs { return true }
                continue
            }
            let lhs = settings[key]
            let rhs = savedSettings[key]
            let lhsIsBool = Self.isActualBoolValue(lhs)
            let rhsIsBool = Self.isActualBoolValue(rhs)
            if (lhsIsBool || rhsIsBool) && (lhs == nil || rhs == nil || (lhsIsBool && rhsIsBool)) {
                if Self.effectiveBoolValue(in: settings, key: key) != Self.effectiveBoolValue(in: savedSettings, key: key) {
                    return true
                }
                continue
            }
            if rhs == nil {
                if let s = lhs as? String {
                    let expectedDefault: String
                    if key == Setting.networkBackend.key {
                        expectedDefault = Setting.networkBackend.fallback
                    } else if key == Setting.pfLanPolicy.key {
                        expectedDefault = Setting.pfLanPolicy.fallback
                    } else {
                        expectedDefault = ""
                    }
                    if s != expectedDefault { return true }
                    continue
                }
                if let arr = lhs as? [String], arr.isEmpty { continue }
            }
            if !Self.areConfigValuesEqual(lhs, rhs) {
                return true
            }
        }
        return false
    }

    func recomputeUnsavedSettings() {
        let dirty = settingsDiffersFromSaved() || hasUnsavedVpnExpectationChanges
        if hasUnsavedSettings != dirty {
            hasUnsavedSettings = dirty
        }
        if !dirty {
            pendingOpenAIForceKeys.removeAll()
        }
    }

    private func markDraft() {
        recomputeUnsavedSettings()
        plan = nil
        setupPlan = nil
        audit = nil
        if hasUnsavedSettings {
            currentPolicyEvaluation = nil
        } else if let env = currentEnvironment,
                  !currentEnvironmentIsHistorical,
                  let preview = env.policy_evaluation,
                  Self.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: false) {
            currentPolicyEvaluation = preview
        }
    }

    func discardChanges() {
        settings = savedSettings
        pendingOpenAIForceKeys.removeAll()
        syncVpnExpectationDraftFromSaved()
        hasUnsavedSettings = false
        setupPlan = nil
        plan = nil
        if let env = currentEnvironment,
           !currentEnvironmentIsHistorical,
           let preview = env.policy_evaluation,
           Self.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: false) {
            currentPolicyEvaluation = preview
        }
    }

    func discardVpnExpectationChanges() {
        for key in Self.vpnSharedKeys {
            if let savedVal = savedSettings[key] {
                settings[key] = savedVal
            } else {
                settings.removeValue(forKey: key)
            }
        }
        syncVpnExpectationDraftFromSaved()
        recomputeUnsavedSettings()
        if !hasUnsavedSettings,
           let env = currentEnvironment,
           !currentEnvironmentIsHistorical,
           let preview = env.policy_evaluation,
           Self.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: false) {
            currentPolicyEvaluation = preview
        }
    }

    /// Lightweight config sync triggered after `ManagedVpnStore` or `ManagedEntryControl`
    /// persists fields (`vpn_source_mode`, `managed_vpn`, `auto_adopt_*`) to `config.json`,
    /// preventing `SwitcherStore.save()` from overwriting them back to stale values.
    func reloadSavedConfig(fixturePatch: [String: Any]? = nil) async {
        if isFixture {
            if let fixturePatch {
                for (k, v) in fixturePatch {
                    savedSettings[k] = v
                    settings[k] = v
                }
                recomputeUnsavedSettings()
            }
            return
        }
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["status"])
            }.value
            guard let raw = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  raw["status"] as? String != "error",
                  let incoming = raw["config"] as? [String: Any] else {
                return
            }
            let oldSaved = savedSettings
            let hadUnsavedVpn = hasUnsavedVpnExpectationChanges
            var mergedDraft = incoming
            for key in Set(settings.keys).union(oldSaved.keys) {
                if Self.externalOwnedConfigKeys.contains(key) { continue }
                if key == "vpn_expectation" { continue }
                if Self.vpnSharedKeys.contains(key) && !hadUnsavedVpn { continue }
                if !Self.areConfigValuesEqual(settings[key], oldSaved[key]) {
                    if let userDraftVal = settings[key] {
                        mergedDraft[key] = userDraftVal
                    } else {
                        mergedDraft.removeValue(forKey: key)
                    }
                }
            }
            savedSettings = incoming
            settings = mergedDraft
            decodeAndAcceptPolicyMatrix(raw["policy_matrix"], fallbackSettings: incoming)
            if let syncState = raw["policy_sync_state"] as? String {
                policySyncState = PolicySyncState(rawValue: syncState) ?? .pendingApply
            }
            if !hadUnsavedVpn {
                syncVpnExpectationDraftFromSaved()
            }
            recomputeUnsavedSettings()
        } catch {
            // Keep existing draft intact on transient read error
        }
    }

    func syncPolicyStateFromChannel(_ channel: ChannelMonitorSnapshot?) {
        guard let channel, !channel.families.isEmpty else { return }
        let states = Array(channel.families.values)
        if states.contains(where: { $0.policy_sync_state == .applyFailed }) {
            policySyncState = .applyFailed
        } else if states.allSatisfy({
            $0.policy_sync_state == .applied
                && ($0.applied_policy_version == nil || $0.applied_policy_version == $0.saved_policy_version)
        }) {
            if policySyncState != .applied {
                policySyncState = .applied
            }
        } else if states.contains(where: { $0.policy_sync_state == .pendingApply }) {
            policySyncState = .pendingApply
        }
    }
    func dismissMessage() { message = "" }
    var policyWarnings: [String] {
        var items: [String] = []
        if isOn(Setting.autoUpdate) && !updateSourceReady { items.append("保存的自动更新意愿为开启，但发布源与公钥尚未配置。实际状态见后台保护。") }
        if !legacyOpenAIForceReview.isEmpty {
            items.append("历史 ChatGPT/Codex 强制结束设置已暂按普通关闭执行。若仍需要 Force，请在策略中逐项重新选择并保存。")
        }
        return items
    }
    var savedVpnExpectationSummary: String {
        guard let exp = savedSettings["vpn_expectation"] as? [String: Any],
              exp["configured"] as? Bool == true else {
            return "未配置 VPN 状态基线（将在保存策略后按只读观测比对）"
        }
        let mode = exp["running_mode"] as? String ?? "未限定"
        let node = exp["expected_node"] as? String ?? "未限定"
        let group = exp["proxy_group"] as? String ?? "未限定"
        return "只读 VPN 预期：模式 \(mode) · 分组 \(group) · 节点 \(node)（偏差立即断流保进程）"
    }

    @Published var vpnExpectationDraft = VpnExpectationModel()
    @Published private(set) var policySyncState: PolicySyncState?
    @Published private(set) var policyMatrix: PolicyMatrixProjectionCodable = .unverifiedPending()
    @Published var activeMatrixPreview: MatrixPendingProposal? = nil
    @Published var activeRowBatchPolicyId: String? = nil
    var policySyncPendingApply: Bool { policySyncState == .pendingApply }

    var savedVpnExpectationModel: VpnExpectationModel {
        let topMode = (savedSettings["proxy_mode"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let topUrl = (savedSettings["proxy_url"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let topGroup = savedSettings["proxy_group"] as? String ?? ""
        if let raw = savedSettings["vpn_expectation"] as? [String: Any],
           let data = try? JSONSerialization.data(withJSONObject: raw),
           var decoded = try? JSONDecoder().decode(VpnExpectationModel.self, from: data) {
            if decoded.proxy_mode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                decoded.proxy_mode = topMode.isEmpty ? "auto" : topMode
            }
            if decoded.proxy_url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                decoded.proxy_url = topUrl
            }
            if decoded.proxy_group.isEmpty && !topGroup.isEmpty {
                decoded.proxy_group = topGroup
            }
            return decoded
        }
        return VpnExpectationModel(
            configured: false,
            proxy_mode: topMode.isEmpty ? "auto" : topMode,
            proxy_url: topUrl,
            proxy_group: topGroup
        )
    }

    var hasUnsavedVpnExpectationChanges: Bool {
        vpnExpectationDraft != savedVpnExpectationModel
    }

    func syncVpnExpectationDraftFromSaved() {
        vpnExpectationDraft = savedVpnExpectationModel
    }

    func updateVpnExpectationDraft(
        proxyMode: String? = nil,
        proxyUrl: String? = nil,
        proxyGroup: String? = nil,
        runningMode: String? = nil,
        expectedNode: String? = nil,
        requireTun: Bool?? = nil,
        requireSystemProxy: Bool?? = nil
    ) {
        if let proxyMode {
            vpnExpectationDraft.proxy_mode = proxyMode
            settings["proxy_mode"] = proxyMode
        }
        if let proxyUrl {
            vpnExpectationDraft.proxy_url = proxyUrl
            settings["proxy_url"] = proxyUrl
        }
        if let proxyGroup {
            vpnExpectationDraft.proxy_group = proxyGroup
            settings["proxy_group"] = proxyGroup
        }
        if let runningMode { vpnExpectationDraft.running_mode = runningMode.isEmpty ? nil : runningMode }
        if let expectedNode { vpnExpectationDraft.expected_node = expectedNode.isEmpty ? nil : expectedNode }
        if let requireTun { vpnExpectationDraft.require_tun = requireTun }
        if let requireSystemProxy {
            vpnExpectationDraft.require_system_proxy = requireSystemProxy
        } else {
            vpnExpectationDraft.require_system_proxy = nil
        }
        vpnExpectationDraft.expected_chain = []
        vpnExpectationDraft.expected_rules_digest = nil
        vpnExpectationDraft.configured = true
        markDraft()
    }

    private func resolvedFallbackProxyURL() -> String {
        for candidate in [
            vpnExpectationDraft.proxy_url,
            settings["proxy_url"] as? String ?? "",
            savedSettings["proxy_url"] as? String ?? ""
        ] {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        if let proxyCurrent = currentEnvironment?.rows.first(where: { $0.id == "proxy" })?.current {
            for part in proxyCurrent.components(separatedBy: CharacterSet(charactersIn: " ·")) {
                let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.hasPrefix("http://127.0.0.1:") || trimmed.hasPrefix("http://[::1]:") {
                    return trimmed
                }
            }
        }
        return "http://127.0.0.1:7890"
    }

    private func resolvedFallbackProxyMode() -> String {
        for candidate in [
            vpnExpectationDraft.proxy_mode,
            settings["proxy_mode"] as? String ?? "",
            savedSettings["proxy_mode"] as? String ?? ""
        ] {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return "auto"
    }

    func adoptCurrentLiveVpnExpectation(from external: ExternalControllerSummary? = nil) async -> Bool {
        guard !busy else { return false }
        var previewCandidate: VpnExpectationModel? = nil
        let needsPreview = (external == nil && currentEnvironment?.display_facts?.local?.tag?.api == nil)
            || vpnExpectationDraft.proxy_url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || vpnExpectationDraft.proxy_mode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if !isFixture,
           needsPreview,
           let data = try? await Task.detached(priority: .userInitiated, operation: {
               try SwitcherCommandRunner.run(["config", "vpn-expectation-preview"])
           }).value,
           let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let candObj = raw["candidate_expectation"] as? [String: Any],
           let candData = try? JSONSerialization.data(withJSONObject: candObj),
           let candidate = try? JSONDecoder().decode(VpnExpectationModel.self, from: candData) {
            previewCandidate = candidate
        }
        if let ext = external, ext.available {
            let group = "GLOBAL"
            let matchedGroup = ext.groups.first(where: { $0.name == group })
            let node = (matchedGroup?.resolved_leaf ?? ext.active_node ?? matchedGroup?.nodes.first ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            vpnExpectationDraft.proxy_group = group
            settings["proxy_group"] = group
            vpnExpectationDraft.running_mode = "global"
            vpnExpectationDraft.expected_node = node.isEmpty ? nil : node
            vpnExpectationDraft.require_tun = true
            if let candidate = previewCandidate {
                if !candidate.proxy_mode.isEmpty {
                    vpnExpectationDraft.proxy_mode = candidate.proxy_mode
                    settings["proxy_mode"] = candidate.proxy_mode
                }
                if !candidate.proxy_url.isEmpty {
                    vpnExpectationDraft.proxy_url = candidate.proxy_url
                    settings["proxy_url"] = candidate.proxy_url
                }
            }
        } else if let api = currentEnvironment?.display_facts?.local?.tag?.api,
                  let rawMode = api.mode, !rawMode.isEmpty {
            let _ = rawMode
            let group = "GLOBAL"
            let node = ((api.global_node ?? api.selected_node) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            vpnExpectationDraft.proxy_group = group
            settings["proxy_group"] = group
            vpnExpectationDraft.running_mode = "global"
            vpnExpectationDraft.expected_node = node.isEmpty ? nil : node
            vpnExpectationDraft.require_tun = true
            if let candidate = previewCandidate {
                if !candidate.proxy_mode.isEmpty {
                    vpnExpectationDraft.proxy_mode = candidate.proxy_mode
                    settings["proxy_mode"] = candidate.proxy_mode
                }
                if !candidate.proxy_url.isEmpty {
                    vpnExpectationDraft.proxy_url = candidate.proxy_url
                    settings["proxy_url"] = candidate.proxy_url
                }
            }
        } else if let candidate = previewCandidate {
            if !candidate.proxy_mode.isEmpty {
                vpnExpectationDraft.proxy_mode = candidate.proxy_mode
                settings["proxy_mode"] = candidate.proxy_mode
            }
            if !candidate.proxy_url.isEmpty {
                vpnExpectationDraft.proxy_url = candidate.proxy_url
                settings["proxy_url"] = candidate.proxy_url
            }
            vpnExpectationDraft.proxy_group = candidate.proxy_group.isEmpty ? "GLOBAL" : candidate.proxy_group
            settings["proxy_group"] = vpnExpectationDraft.proxy_group
            vpnExpectationDraft.running_mode = "global"
            vpnExpectationDraft.expected_node = candidate.expected_node
            vpnExpectationDraft.require_tun = true
        }

        if vpnExpectationDraft.proxy_mode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let fallbackMode = resolvedFallbackProxyMode()
            vpnExpectationDraft.proxy_mode = fallbackMode
            settings["proxy_mode"] = fallbackMode
        }
        if vpnExpectationDraft.proxy_url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let fallbackURL = resolvedFallbackProxyURL()
            vpnExpectationDraft.proxy_url = fallbackURL
            settings["proxy_url"] = fallbackURL
        }
        vpnExpectationDraft.expected_chain = []
        vpnExpectationDraft.expected_rules_digest = nil
        vpnExpectationDraft.require_system_proxy = nil
        vpnExpectationDraft.configured = true
        recomputeUnsavedSettings()
        await confirmAndSaveVpnExpectation()
        return !failure
    }

    private static let vpnSharedKeys: Set<String> = ["proxy_mode", "proxy_url", "proxy_group"]

    private func updateSharedVpnField(_ key: String, value: String) {
        switch key {
        case "proxy_mode": vpnExpectationDraft.proxy_mode = value
        case "proxy_url": vpnExpectationDraft.proxy_url = value
        case "proxy_group": vpnExpectationDraft.proxy_group = value
        default: break
        }
    }

    /// Resolve both editors against their saved baseline; never silently pick an
    /// unchanged old value over a newly edited draft. Simultaneous conflicting
    /// programmatic edits are rejected rather than losing either edit.
    private func mergedVpnConfiguration() throws -> [String: Any] {
        var merged = settings
        guard vpnExpectationDraft.configured else { return merged }
        var draft = vpnExpectationDraft
        let draftValues = ["proxy_mode": draft.proxy_mode, "proxy_url": draft.proxy_url,
                           "proxy_group": draft.proxy_group]
        for (key, draftValue) in draftValues {
            let baseline = savedSettings[key] as? String ?? (key == "proxy_mode" ? "auto" : "")
            let ordinary = settings[key] as? String ?? baseline
            let chosen: String
            if ordinary != baseline && draftValue != baseline && ordinary != draftValue {
                throw NSError(domain: "Switcher", code: 8, userInfo: [NSLocalizedDescriptionKey:
                    "代理共享字段 \(key) 存在两处未保存的不同修改，请统一后再保存；没有丢弃草稿。"])
            }
            chosen = draftValue != baseline ? draftValue : ordinary
            merged[key] = chosen
            switch key {
            case "proxy_mode": draft.proxy_mode = chosen
            case "proxy_url": draft.proxy_url = chosen
            default: draft.proxy_group = chosen
            }
        }
        merged["vpn_expectation"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(draft))
        return merged
    }

    /// Commit only the acknowledged scope. A VPN-only save must retain ordinary
    /// settings the user has edited but has not asked this action to save.
    private func acceptConfigurationSave(_ raw: [String: Any], vpnOnly: Bool) {
        guard let result = raw["config"] as? [String: Any] else { return }
        var nextDraft = result
        if vpnOnly {
            for key in Set(settings.keys).union(savedSettings.keys)
                where key != "vpn_expectation" && !Self.vpnSharedKeys.contains(key) {
                if !Self.areConfigValuesEqual(savedSettings[key], settings[key]) {
                    if let val = settings[key] {
                        nextDraft[key] = val
                    } else {
                        nextDraft.removeValue(forKey: key)
                    }
                }
            }
        }
        savedSettings = result
        settings = nextDraft
        decodeAndAcceptPolicyMatrix(raw["policy_matrix"], fallbackSettings: result)
        syncVpnExpectationDraftFromSaved()
        recomputeUnsavedSettings()
        audit = nil
        policySyncState = PolicySyncState(rawValue: raw["policy_sync_state"] as? String ?? "pending_apply") ?? .pendingApply
        reconcileCurrentEnvironmentGuardRow()
        onConfigUpdated?()
    }

    /// Only the user-confirmed VPN expectation is persisted by this action.
    /// Failure preserves both drafts and the previous saved policy's sync state.
    func confirmAndSaveVpnExpectation() async {
        guard !busy else { return }
        do {
            var draft = vpnExpectationDraft
            if draft.proxy_mode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                draft.proxy_mode = resolvedFallbackProxyMode()
            }
            if draft.proxy_url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                draft.proxy_url = resolvedFallbackProxyURL()
            }
            draft.configured = true
            let payload = try JSONEncoder().encode(draft)
            await perform(["config", "vpn-expectation-save", "--apply"], input: payload)
        } catch {
            failure = true
            message = error.localizedDescription
        }
    }
    func load(automaticCheck: Bool = false) async {
        guard !busy else { return }
        busy = true
        do {
            let data = isFixture ? Self.fixtureStatus() : try await Task.detached {
                try SwitcherCommandRunner.run(["status"])
            }.value
            try consumeStatus(data)
            loaded = true
        } catch { message = error.localizedDescription; failure = true }
        busy = false
        if loaded { await inspectEnvironment() }
        if automaticCheck { _ = await detectCurrentEnvironment() }
    }
    func save() async {
        guard !busy, !releasingPfLock else { return }
        let startReleaseEpoch = pfReleaseEpoch
        do {
            var mergedSettings = try mergedVpnConfiguration()
            // Never overwrite or resend authoritative 2D matrix cells via ordinary `config set` (§4.1, §4.4).
            mergedSettings.removeValue(forKey: "policy_cells")
            mergedSettings.removeValue(forKey: "force_approved_cells")
            mergedSettings.removeValue(forKey: "revision")
            if releasingPfLock || pfReleaseEpoch != startReleaseEpoch {
                mergedSettings[Setting.guardEnabled.key] = false
            }
            let data = try JSONSerialization.data(withJSONObject: mergedSettings, options: [.sortedKeys])
            let approved = pendingOpenAIForceKeys.filter { settings[$0] as? String == "force" }.sorted()
            var args = ["config", "set", "--apply"]
            if !approved.isEmpty { args += ["--confirm-force", approved.joined(separator: ",")] }
            guard !releasingPfLock, pfReleaseEpoch == startReleaseEpoch else { return }
            await perform(args, input: data)
            if pfReleaseEpoch != startReleaseEpoch {
                settings[Setting.guardEnabled.key] = false
                savedSettings[Setting.guardEnabled.key] = false
                setupGuard = false
                recomputeUnsavedSettings()
            } else if !failure {
                pendingOpenAIForceKeys.removeAll()
            }
        } catch {
            failure = true
            message = error.localizedDescription
        }
    }
    func detectCurrentEnvironment(refreshStun: Bool = false) async -> Bool {
        guard !busy && !readingEnvironment else { return false }
        evidenceRefreshTask?.cancel()
        evidenceRefreshTask = nil
        readingEnvironment = true; detectionError = ""
        let activityToken = beginActivity("读取系统、检测出口并核对环境…")
        environmentGeneration += 1
        let generation = environmentGeneration
        let cancellation = SwitcherReadCancellation(); detectionCancellation = cancellation
        defer { readingEnvironment = false; detectionCancellation = nil; endActivity(activityToken) }
        do {
            if isFixture, fixtureEnvironmentReadDelayNanoseconds > 0 {
                try await Task.sleep(nanoseconds: fixtureEnvironmentReadDelayNanoseconds)
            }
            var cmdArgs = ["environment", "--online", "--record", "--mode", "auto"]
            if refreshStun { cmdArgs.append("--refresh-stun") }
            let finalArgs = cmdArgs
            let data = isFixture ? Self.fixtureCurrentEnvironment(settings: savedSettings, initialization: fullInitializationFixture,
                dnsReceipt: initializationDNSReceipt, webRTCReceipt: initializationWebRTCReceipt) : try await Task.detached {
                try SwitcherCommandRunner.run(finalArgs, cancellation: cancellation)
            }.value
            try checkedSetupResult(data)
            let result = try JSONDecoder().decode(CurrentEnvironmentReceipt.self, from: data)
            guard result.purpose == "environment_detection", !result.grants_launch_permission else {
                throw NSError(domain: "Switcher", code: 6, userInfo: [NSLocalizedDescriptionKey: "检测结果类型不符，请重新检测。"])
            }
            if !isFixture { GuardDiagnosticLogger.submit(from: data) }
            guard generation == environmentGeneration else { return false }
            advanceLoginClock(Date(), force: true)
            if let previous = currentEnvironment, previous.observation_id != result.observation_id {
                previousEnvironment = previous
            }
            currentEnvironment = result
            clearResolvedTransientReceiptErrors(for: result)
            // A newly received failed/unavailable observation is still current;
            // only an older receipt retained after a later context change is historical.
            currentEnvironmentIsHistorical = false
            sourceNotices = result.source_notices ?? []
            if let preview = result.policy_evaluation,
               Self.acceptsDisplayPolicy(preview, for: result, hasUnsavedSettings: hasUnsavedSettings) {
                currentPolicyEvaluation = preview
            } else {
                currentPolicyEvaluation = nil
            }
            onCurrentEnvironment?(result)
            return result.context_transition?.state == "stable"
        } catch is CancellationError { recordDetectionFailure("本轮检测已取消；下方若有结果，为此前样本。") }
        catch { recordDetectionFailure(error.localizedDescription) }
        return false
    }
    func recordDetectionFailure(_ reason: String) {
        invalidateCurrentEnvironmentRequest()
        detectionError = reason
    }
    private var resolvedCurrentMeasuredExitIP: String? {
        if let ip = currentEnvironment?.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines),
           !ip.isEmpty, ip != "unknown" {
            return ip
        }
        if let geoIP = currentEnvironment?.display_facts?.online?.geo?.ip?.trimmingCharacters(in: .whitespacesAndNewlines),
           !geoIP.isEmpty, geoIP != "unknown" {
            return geoIP
        }
        if let raw = currentEnvironment?.rows.first(where: { $0.id == "egress" })?.current,
           let first = raw.components(separatedBy: " / ").first?.trimmingCharacters(in: .whitespacesAndNewlines),
           !first.isEmpty, first != "unknown" {
            return first
        }
        return nil
    }

    func confirmBaseline(newIP: String? = nil) async -> Bool {
        guard !busy else { return false }
        var args = ["environment", "--confirm-baseline", "--apply"]
        let explicitIP = newIP?.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIP = (explicitIP?.isEmpty == false) ? explicitIP : resolvedCurrentMeasuredExitIP
        if let ip = effectiveIP, !ip.isEmpty {
            args += ["--ip", ip]
        }
        await perform(args, refresh: false)
        if !failure {
            await refreshBackground()
            _ = await detectCurrentEnvironment()
            return true
        }
        return false
    }
    func cancelCurrentDetection() {
        environmentGeneration += 1
        detectionCancellation?.cancel()
    }
    private func yieldEnvironmentReadForUserAction() async -> Bool {
        guard readingEnvironment else { return true }
        waitingForEnvironmentRead = true
        cancelCurrentDetection()
        let (finished, continuation) = AsyncStream<Void>.makeStream()
        let subscription = $readingEnvironment.first { !$0 }.sink { _ in continuation.finish() }
        let timeout = DispatchWorkItem { continuation.finish() }
        DispatchQueue.main.asyncAfter(deadline: .now() + environmentReadWaitTimeout, execute: timeout)
        defer { subscription.cancel(); timeout.cancel(); waitingForEnvironmentRead = false }
        var iterator = finished.makeAsyncIterator()
        _ = await iterator.next()
        return !Task.isCancelled && !readingEnvironment
    }
    private func beginActivity(_ text: String) -> Int {
        activityGeneration += 1
        activity = text
        activityStage = nil
        return activityGeneration
    }
    private func updateActivity(_ text: String, token: Int) {
        if token == activityGeneration { activity = text }
    }
    private func endActivity(_ token: Int) {
        if token == activityGeneration { activity = ""; activityStage = nil }
    }
    /// True for the commands whose slow stage the user has to sit through. They
    /// stream stage announcements so the UI can say what is being checked.
    private static func streamsPhases(_ args: [String]) -> Bool {
        args.starts(with: ["setup", "apply"])
            || args.first == "launch"
            || args.first == "checkdetail"
            || (args.starts(with: ["account", "switch"]) && args.contains("--apply"))
    }
    #if UI_REVIEW
    /// Test seam for the streaming rule above.
    static func streamsPhasesForTest(_ args: [String]) -> Bool { streamsPhases(args) }
    #endif
    static func acceptsDisplayPolicy(_ preview: EnvironmentPolicyEvaluation, for environment: CurrentEnvironmentReceipt,
                                     hasUnsavedSettings: Bool) -> Bool {
        guard let observationID = environment.observation_id, !observationID.isEmpty,
              let contextID = environment.context_id, !contextID.isEmpty else { return false }
        return preview.purpose == "launch_requirements_preview" && !preview.grants_launch_permission &&
            preview.observation_id == observationID && preview.context_id == contextID &&
            !preview.observation_id!.isEmpty && !preview.context_id!.isEmpty &&
            preview.observed_at == environment.observed_at &&
            preview.expires_at == environment.expires_at &&
            !hasUnsavedSettings &&
            (environment.context_transition?.state == "stable" || !preview.ready)
    }
    /// The graph uses the same current display preview as the environment page.
    /// This is only a UI gate; the launch command performs a fresh full audit.
    func graphLaunchBlockReason(for product: MonitoredProduct, at now: Date) -> String? {
        if busy { return "正在执行其他操作。" }
        if hasUnsavedSettings { return "请先保存或撤销未保存的设置。" }
        if setupRecoveryRequired { return "请先完成未结束的环境恢复。" }
        guard let environment = currentEnvironment, !currentEnvironmentIsHistorical else {
            return "请先在环境状态取得有效的同轮检查结果。"
        }
        let evaluation: EnvironmentPolicyEvaluation?
        let targetMatches: Bool
        switch product {
        case .claude:
            evaluation = currentPolicyEvaluation
            targetMatches = evaluation != nil
        case .openAI:
            evaluation = environment.chatgpt_policy_evaluation
            targetMatches = evaluation?.launch_target == "chatgpt-desktop"
        case .antigravity:
            evaluation = environment.antigravity_policy_evaluation ?? currentPolicyEvaluation
            targetMatches = evaluation != nil
        }
        guard let preview = evaluation,
              targetMatches,
              Self.acceptsDisplayPolicy(preview, for: environment, hasUnsavedSettings: hasUnsavedSettings) else {
            return "当前应用的同轮环境检查尚未完成，请重新检测。"
        }
        let time = now.timeIntervalSince1970
        guard time.isFinite, preview.observed_at.isFinite, preview.expires_at.isFinite,
              preview.observed_at <= time, preview.expires_at > time else {
            return "环境检查结果已过期或时间无效，请重新检测。"
        }
        guard preview.ready, preview.blocked.isEmpty, environment.context_transition?.state == "stable" else {
            if let row = preview.rows.first(where: { $0.id == "desktop_compatibility" && preview.blocked.contains($0.id) }) {
                return row.detail
            }
            return "环境检查尚未通过，请在环境状态查看原因。"
        }
        return nil
    }
    func policyEvaluation(for product: MonitoredProduct) -> EnvironmentPolicyEvaluation? {
        switch product {
        case .claude:
            return currentPolicyEvaluation
        case .openAI:
            if let env = currentEnvironment,
               let gptEval = env.chatgpt_policy_evaluation,
               Self.acceptsDisplayPolicy(gptEval, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return gptEval
            }
            return currentPolicyEvaluation
        case .antigravity:
            if let env = currentEnvironment,
               let agyEval = env.antigravity_policy_evaluation,
               Self.acceptsDisplayPolicy(agyEval, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return agyEval
            }
            return currentPolicyEvaluation
        }
    }

    static let controlledLaunchReuseWindowSeconds: TimeInterval = 1800.0
    private var cachedPersistedEnvironment: (receipt: CurrentEnvironmentReceipt, mtime: Date)?

    private static func persistedEnvironmentDetectionURL() -> URL {
        let env = ProcessInfo.processInfo.environment
        let homeURL: URL = {
            if let cwHome = env["CW_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
               !cwHome.isEmpty {
                return URL(fileURLWithPath: cwHome, isDirectory: true)
            }
            return FileManager.default.homeDirectoryForCurrentUser
        }()
        let primary = homeURL
            .appendingPathComponent("Library/Application Support/AgentWatch/switcher/last-environment-detection.json")
        if FileManager.default.fileExists(atPath: primary.path) {
            return primary
        }
        let legacy = homeURL
            .appendingPathComponent("Library/Application Support/ClaudeWatch/switcher/last-environment-detection.json")
        return FileManager.default.fileExists(atPath: legacy.path) ? legacy : primary
    }

    private static func synthesizePersistedEnvironmentReceipt(from data: Data) -> CurrentEnvironmentReceipt? {
        guard var raw = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let observedAt = raw["observed_at"] as? Double,
              observedAt.isFinite else {
            return nil
        }
        if let status = raw["status"] as? String, status == "error" || status == "partial" {
            return nil
        }
        let rawExpires = (raw["expires_at"] as? Double) ?? (observedAt + 30.0)
        let displayExpires = max(rawExpires, observedAt + 300.0)
        raw["purpose"] = "environment_detection"
        raw["grants_launch_permission"] = false
        if raw["audit_expires_at"] == nil {
            raw["audit_expires_at"] = rawExpires
        }
        raw["expires_at"] = displayExpires
        if raw["candidates"] == nil {
            let localCandidates = ((raw["display_facts"] as? [String: Any])?["local"] as? [String: Any])?["candidates"] as? [String]
            raw["candidates"] = localCandidates ?? []
        }
        if raw["message"] == nil {
            raw["message"] = "已读取最近环境检测回执。"
        }
        if raw["policy_evaluation"] == nil {
            var preview: [String: Any] = [
                "purpose": "launch_requirements_preview",
                "grants_launch_permission": false,
                "observed_at": observedAt,
                "expires_at": displayExpires,
                "rows": (raw["rows"] as? [[String: Any]]) ?? [],
                "blocked": (raw["blocked"] as? [String]) ?? [],
                "ready": (raw["ready"] as? Bool) ?? false,
                "message": (raw["message"] as? String) ?? ""
            ]
            for key in ["observation_id", "context_id", "policy", "egress_reference", "facts", "session_guard"] {
                if let val = raw[key], !(val is NSNull) {
                    preview[key] = val
                }
            }
            raw["policy_evaluation"] = preview
        }
        if raw["chatgpt_policy_evaluation"] == nil,
           var gptPreview = ((raw["display_facts"] as? [String: Any])?["chatgpt_preview"]) as? [String: Any] {
            gptPreview["purpose"] = "launch_requirements_preview"
            gptPreview["grants_launch_permission"] = false
            gptPreview["observed_at"] = observedAt
            gptPreview["expires_at"] = displayExpires
            raw["chatgpt_policy_evaluation"] = gptPreview
        }
        if raw["antigravity_policy_evaluation"] == nil,
           var agyPreview = ((raw["display_facts"] as? [String: Any])?["antigravity_preview"]) as? [String: Any] {
            agyPreview["purpose"] = "launch_requirements_preview"
            agyPreview["grants_launch_permission"] = false
            agyPreview["observed_at"] = observedAt
            agyPreview["expires_at"] = displayExpires
            raw["antigravity_policy_evaluation"] = agyPreview
        }
        guard let normalized = try? JSONSerialization.data(withJSONObject: raw) else { return nil }
        return try? JSONDecoder().decode(CurrentEnvironmentReceipt.self, from: normalized)
    }

    private func loadPersistedEnvironmentCandidate(now: TimeInterval) -> CurrentEnvironmentReceipt? {
        guard !isFixture else { return nil }
        let url = Self.persistedEnvironmentDetectionURL()
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              (attrs[.type] as? FileAttributeType) == .typeRegular,
              let size = (attrs[.size] as? NSNumber)?.intValue,
              size > 0, size <= 4_000_000 else {
            return nil
        }
        let mtime = (attrs[.modificationDate] as? Date) ?? .distantPast
        let receipt: CurrentEnvironmentReceipt
        if let cached = cachedPersistedEnvironment, cached.mtime == mtime {
            receipt = cached.receipt
        } else {
            guard let data = try? Data(contentsOf: url),
                  let decoded = Self.synthesizePersistedEnvironmentReceipt(from: data) else {
                return nil
            }
            cachedPersistedEnvironment = (decoded, mtime)
            receipt = decoded
        }
        let age = now - receipt.observed_at
        guard receipt.observed_at.isFinite,
              age >= -5.0,
              age < Self.controlledLaunchReuseWindowSeconds,
              receipt.context_transition?.state == "stable" else {
            return nil
        }
        if let auditPolicy = audit?.policy ?? currentPolicyEvaluation?.policy,
           let receiptPolicy = receipt.policy_evaluation?.policy,
           !auditPolicy.isEmpty, !receiptPolicy.isEmpty,
           auditPolicy != receiptPolicy {
            return nil
        }
        return receipt
    }

    private func evaluation(for product: MonitoredProduct, in env: CurrentEnvironmentReceipt) -> EnvironmentPolicyEvaluation? {
        if env.observation_id != nil && env.observation_id == currentEnvironment?.observation_id {
            if let liveEval = policyEvaluation(for: product) {
                return liveEval
            }
        }
        switch product {
        case .claude:
            if let preview = env.policy_evaluation,
               Self.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return preview
            }
            return nil
        case .openAI:
            if let gptEval = env.chatgpt_policy_evaluation,
               Self.acceptsDisplayPolicy(gptEval, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return gptEval
            }
            if let preview = env.policy_evaluation,
               Self.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return preview
            }
            return nil
        case .antigravity:
            if let agyEval = env.antigravity_policy_evaluation,
               Self.acceptsDisplayPolicy(agyEval, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return agyEval
            }
            if let preview = env.policy_evaluation,
               Self.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: hasUnsavedSettings) {
                return preview
            }
            return nil
        }
    }

    func canFastPathControlledLaunch(
        product: MonitoredProduct,
        targetSlot: String? = nil,
        monitor: MonitorStore? = nil
    ) -> Bool {
        guard !busy,
              !hasUnsavedSettings,
              !setupRecoveryRequired,
              !updateRecoveryRequired,
              accounts?.recovery_required != true,
              chatGPTAccounts?.recovery_required != true else {
            return false
        }
        if settings[Setting.enabled.key] as? Bool == false || settings[Setting.guardEnabled.key] as? Bool == false {
            return false
        }
        if let session = sessionEvidence(for: product)?.session {
            if session.phase == "locked" || session.state == "locked" || session.state == "risk" {
                return false
            }
        }
        if product == .claude, let claudeGuard = currentEnvironment?.session_guard {
            if claudeGuard.phase == "locked" || claudeGuard.state == "locked" || claudeGuard.state == "risk" {
                return false
            }
        }

        let isManagedConfig = (settings["vpn_source_mode"] as? String) == "managed"
            || (settings["proxy_mode"] as? String) == "managed-vpn"
        if isManagedConfig && monitor?.managedVpn.runtime?.state != "running" {
            return false
        }
        if let monitor {
            if !monitor.unmanagedPids(for: product).isEmpty {
                return false
            }
            if monitor.managedVpn.mode == .managed && monitor.managedVpn.runtime?.state != "running" {
                return false
            }
            if monitor.live {
                if let sup = monitor.vpnSupervision {
                    if sup.requires_migration == true { return false }
                    let supState = sup.vpn_match?.state ?? ""
                    if ["mismatched", "mismatch", "unknown", "stale"].contains(supState) {
                        return false
                    }
                }
                if let ch = monitor.channelState(for: product) {
                    if ch.backend != "pf_kernel" { return false }
                    if ch.coverage_scope?.hasVerifiedEndpoint != true { return false }
                    if ch.display_state == .blocked || ch.display_state == .failed || ch.display_state == .disconnecting {
                        return false
                    }
                    if let verdict = ch.vpn_match?.verdict,
                       ["mismatched", "mismatch", "unknown", "stale"].contains(verdict) {
                        return false
                    }
                }
                if let liveMode = monitor.liveEgress?.vpn_mode.trimmingCharacters(in: .whitespacesAndNewlines),
                   liveMode == "direct" {
                    return false
                }
                if let liveCC = monitor.liveEgress?.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
                   liveCC == "CN" {
                    return false
                }
            }
        }

        let now = Date().timeIntervalSince1970
        let resolvedEnv: CurrentEnvironmentReceipt? = {
            if let mem = currentEnvironment {
                return currentEnvironmentIsHistorical ? nil : mem
            }
            return loadPersistedEnvironmentCandidate(now: now)
        }()

        var verifiedByEnvironmentReceipt = false
        var fallbackExitIP: String? = nil
        var fallbackExitCC: String? = nil

        if let env = resolvedEnv {
            let age = now - env.observed_at
            let withinReuseWindow = env.observed_at.isFinite
                && age >= -5.0
                && (age < Self.controlledLaunchReuseWindowSeconds
                    || monitor?.isEnvironmentReceiptStillLiveSupervised(env) == true)
            if withinReuseWindow,
               env.context_transition?.state == "stable",
               let eval = evaluation(for: product, in: env),
               eval.ready,
               eval.blocked.isEmpty {
                let envIP = (env.egress_reference?.ip ?? env.display_facts?.online?.geo?.ip)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                let envCC = (env.egress_reference?.country ?? env.display_facts?.online?.geo?.country)?
                    .trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                if envCC == "CN" {
                    return false
                }
                if let monitor, monitor.live,
                   let live = monitor.liveEgress {
                    let liveIP = live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !liveIP.isEmpty, let envIP, !envIP.isEmpty, liveIP != envIP {
                        return false
                    }
                    let liveCC = live.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                    if !liveCC.isEmpty, let envCC, !envCC.isEmpty, liveCC != envCC {
                        return false
                    }
                    if let liveCtx = live.context_id?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !liveCtx.isEmpty,
                       let envCtx = env.context_id?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !envCtx.isEmpty,
                       liveCtx != envCtx {
                        return false
                    }
                }
                verifiedByEnvironmentReceipt = true
                fallbackExitIP = envIP
                fallbackExitCC = envCC
            }
        }

        if !verifiedByEnvironmentReceipt {
            guard currentEnvironment == nil,
                  !currentEnvironmentIsHistorical,
                  let monitor,
                  monitor.live,
                  let sup = monitor.vpnSupervision,
                  sup.requires_migration != true,
                  sup.vpn_match?.state == "matched",
                  let live = monitor.liveEgress else {
                return false
            }
            let liveIP = live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
            let liveCC = live.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let liveMode = live.vpn_mode.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !liveIP.isEmpty,
                  !liveCC.isEmpty,
                  liveCC != "CN",
                  liveMode != "direct" else {
                return false
            }
            if let audit, !audit.ready || !audit.blocked.isEmpty {
                return false
            }
            fallbackExitIP = liveIP
            fallbackExitCC = liveCC
        }

        let accountState: SwitcherAccountState?
        switch product {
        case .claude:
            accountState = accounts
        case .openAI:
            accountState = chatGPTAccounts
        case .antigravity:
            accountState = antigravityAccounts?.asSwitcherAccountState
        }
        if product == .claude, accountState?.legacy_conflict != nil {
            return false
        }
        return passesCachedSlotPassport(
            product: product,
            accountState: accountState,
            targetSlot: targetSlot,
            monitor: monitor,
            fallbackExitIP: fallbackExitIP,
            fallbackExitCC: fallbackExitCC,
            now: now
        )
    }

    private func passesCachedSlotPassport(
        product: MonitoredProduct,
        accountState: SwitcherAccountState?,
        targetSlot: String?,
        monitor: MonitorStore?,
        fallbackExitIP: String?,
        fallbackExitCC: String?,
        now: TimeInterval
    ) -> Bool {
        let effectiveSlot = targetSlot
            ?? accountState?.effectiveCurrentSlot
            ?? accountState?.current
            ?? accountState?.selected
        if let slotID = effectiveSlot,
           let slot = accountState?.accounts.first(where: { $0.id == slotID }),
           let passport = slot.slot_passport,
           passport.enabled {
            let liveIP = (monitor?.liveEgress?.ip ?? fallbackExitIP ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let liveCC = (monitor?.liveEgress?.country ?? fallbackExitCC ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let key = "\(product.accountProductArg):\(slotID.uppercased())"
            guard !liveIP.isEmpty,
                  !liveCC.isEmpty,
                  let cached = cachedSlotPassportVerdicts[key],
                  cached.passed,
                  now - cached.checkedAt >= -5.0,
                  now - cached.checkedAt < Self.controlledLaunchReuseWindowSeconds,
                  cached.egressIP == liveIP,
                  cached.country == liveCC else {
                return false
            }
            let boundTZ = passport.bound_timezone.trimmingCharacters(in: .whitespacesAndNewlines)
            if !boundTZ.isEmpty, TimeZone.current.identifier != boundTZ {
                return false
            }
        }
        return true
    }

    func invalidateCurrentEnvironmentRequest() {
        environmentGeneration += 1
        detectionCancellation?.cancel()
        currentPolicyEvaluation = nil
        if currentEnvironment != nil { currentEnvironmentIsHistorical = true }
    }

    func restoreCurrentEnvironmentFromHistoricalIfMatching() {
        guard currentEnvironmentIsHistorical,
              !readingEnvironment,
              let result = currentEnvironment else {
            return
        }
        currentEnvironmentIsHistorical = false
        detectionError = ""
        if currentPolicyEvaluation == nil,
           let preview = result.policy_evaluation,
           Self.acceptsDisplayPolicy(preview, for: result, hasUnsavedSettings: hasUnsavedSettings) {
            currentPolicyEvaluation = preview
        }
    }
    private static func applyingLeakRowUpdate(
        to eval: EnvironmentPolicyEvaluation,
        rowID: String,
        state: String,
        detail: String,
        sampledAt: Double?,
        reused: Bool
    ) -> EnvironmentPolicyEvaluation {
        guard let idx = eval.rows.firstIndex(where: { $0.id == rowID }) else { return eval }
        var nextRows = eval.rows
        let existing = nextRows[idx]
        var updated = EnvironmentCheckRow(
            id: existing.id,
            name: existing.name,
            state: state,
            detail: detail.isEmpty ? existing.detail : detail,
            scope: existing.scope,
            required: existing.required
        )
        updated.current = existing.current
        updated.reference = existing.reference
        updated.source = existing.source
        updated.sampled_at = sampledAt ?? existing.sampled_at
        updated.sample_reused = reused
        nextRows[idx] = updated

        var nextBlocked = eval.blocked.filter { $0 != rowID }
        if existing.required && state != "ok" {
            nextBlocked.append(rowID)
        }
        let nextReady = nextBlocked.isEmpty && (eval.facts?.state != "fail")
        return EnvironmentPolicyEvaluation(
            purpose: eval.purpose,
            grants_launch_permission: eval.grants_launch_permission,
            observed_at: eval.observed_at,
            expires_at: eval.expires_at,
            observation_id: eval.observation_id,
            context_id: eval.context_id,
            policy: eval.policy,
            rows: nextRows,
            blocked: nextBlocked,
            ready: nextReady,
            message: eval.message,
            egress_reference: eval.egress_reference,
            facts: eval.facts,
            session_guard: eval.session_guard,
            launch_target: eval.launch_target
        )
    }

    func reconcileCurrentEnvironmentGuardRow(pfArmed: Bool = false) {
        // Retired Swift-side guard row recomputation and timestamp restamping (§2.1, §5.2, §12.3).
        // Environment check rows and readiness verdicts come exclusively from Rust `watch-core::audit`.
        _ = pfArmed
    }

    private func scheduleEvidencePolicyRefreshIfNeeded() {
        guard allowAutomaticEvidenceEnvironmentRefresh, !isFixture, currentEnvironment == nil else {
            return
        }
        evidenceRefreshTask?.cancel()
        evidenceRefreshTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard !Task.isCancelled, let self else { return }
            guard self.allowAutomaticEvidenceEnvironmentRefresh,
                  self.currentEnvironment == nil,
                  !self.isFixture,
                  !self.busy,
                  !self.readingEnvironment else {
                return
            }
            _ = await self.detectCurrentEnvironment()
        }
    }

    func acceptEvidence(_ kind: LeakKind, reply: LeakEvidenceReply, item: LeakEvidenceItem) {
        let metadata = item.stored ? item.probe.map { (context: reply.context_id, state: item.state, sampled: $0.finishedAt) } : nil
        if kind == .dns {
            initializationDNSReceipt = metadata
            dnsReceiptError = item.stored ? "" : item.detail
            if item.stored,
               !currentEnvironmentIsHistorical,
               let env = currentEnvironment,
               (env.context_id == nil || env.context_id == reply.context_id),
               let existing = env.rows.first(where: { $0.id == "dns" }),
               ["ok", "fail", "unknown"].contains(item.state) {
                let sampledAt = item.probe?.finishedAt ?? existing.sampled_at
                let reused = (item.validity == "network")
                var updated = EnvironmentCheckRow(
                    id: existing.id,
                    name: existing.name,
                    state: item.state,
                    detail: item.detail.isEmpty ? existing.detail : item.detail,
                    scope: existing.scope,
                    required: existing.required
                )
                updated.current = existing.current
                updated.reference = existing.reference
                updated.source = existing.source
                updated.sampled_at = sampledAt
                updated.sample_reused = reused
                currentEnvironment?.replaceDNSRow(updated)
                if let eval = currentPolicyEvaluation {
                    currentPolicyEvaluation = Self.applyingLeakRowUpdate(
                        to: eval,
                        rowID: "dns",
                        state: item.state,
                        detail: updated.detail,
                        sampledAt: sampledAt,
                        reused: reused
                    )
                }
                if let gptEval = currentEnvironment?.chatgpt_policy_evaluation {
                    currentEnvironment?.chatgpt_policy_evaluation = Self.applyingLeakRowUpdate(
                        to: gptEval,
                        rowID: "dns",
                        state: item.state,
                        detail: updated.detail,
                        sampledAt: sampledAt,
                        reused: reused
                    )
                }
                if let agyEval = currentEnvironment?.antigravity_policy_evaluation {
                    currentEnvironment?.antigravity_policy_evaluation = Self.applyingLeakRowUpdate(
                        to: agyEval,
                        rowID: "dns",
                        state: item.state,
                        detail: updated.detail,
                        sampledAt: sampledAt,
                        reused: reused
                    )
                }
            }
            if item.stored {
                onDNSReceiptRecorded?()
                if currentEnvironment == nil {
                    scheduleEvidencePolicyRefreshIfNeeded()
                }
            }
        } else {
            let previousWebRTC = initializationWebRTCReceipt
            initializationWebRTCReceipt = metadata
            webRTCReceiptError = item.stored ? "" : item.detail
            if item.stored {
                let stateChanged = previousWebRTC != nil
                    && (previousWebRTC?.state != item.state || previousWebRTC?.context != reply.context_id)
                if item.state != "ok" || stateChanged {
                    onWebRTCRiskRecorded?()
                } else {
                    onDNSReceiptRecorded?()
                }
                if currentEnvironment == nil {
                    scheduleEvidencePolicyRefreshIfNeeded()
                }
            }
        }
    }
    func acceptEvidenceFailure(_ kind: LeakKind, detail: String) {
        if kind == .dns { initializationDNSReceipt = nil; dnsReceiptError = detail }
        else { initializationWebRTCReceipt = nil; webRTCReceiptError = detail }
    }

    private func clearResolvedTransientReceiptErrors(for result: CurrentEnvironmentReceipt) {
        let transientTokens = ["当前网络上下文未确认", "当前代理上下文不可用", "网络已变更"]
        let isTransient: (String) -> Bool = { message in
            !message.isEmpty && transientTokens.contains { message.contains($0) }
        }
        if result.rows.first(where: { $0.id == "dns" })?.state == "ok", isTransient(dnsReceiptError) {
            dnsReceiptError = ""
        }
        if result.facts?.state != "fail",
           result.rows.first(where: { $0.id == "stun" || $0.id == "webrtc" })?.state == "ok",
           isTransient(webRTCReceiptError) {
            webRTCReceiptError = ""
        }
    }
    func refreshBackground(maximumAge: TimeInterval = 0) async {
        if let request = backgroundRequest { await request.value; return }
        if maximumAge > 0, let background, backgroundError.isEmpty,
           (0..<maximumAge).contains(Date().timeIntervalSince1970 - background.observed_at) { return }
        let request = Task { await self.readBackground() }
        backgroundRequest = request
        await request.value
    }
    private func readBackground() async {
        refreshingBackground = true
        defer { refreshingBackground = false; backgroundRequest = nil }
        do {
            let value: BackgroundServiceReceipt
            if isFixture, let reviewBackground {
                value = reviewBackground
            } else if isFixture {
                value = try JSONDecoder().decode(BackgroundServiceReceipt.self, from: Self.fixtureBackground(settings: savedSettings, scenario: reviewScenario))
            } else {
                let data = try await Task.detached { try SwitcherCommandRunner.run(["service-status"]) }.value
                value = try JSONDecoder().decode(BackgroundServiceReceipt.self, from: data)
            }
            publishBackground(value)
        } catch {
            backgroundError = error.localizedDescription
            if case DecodingError.keyNotFound(let key, _) = error {
                backgroundReadFailureCode = "missing_" + BackendInitializationDiagnostics.code(key.stringValue)
            } else if error is DecodingError { backgroundReadFailureCode = "decode_failed" }
            else { backgroundReadFailureCode = "read_error_\((error as NSError).code)" }
            onBackgroundUpdated?()
        }
    }
    private func publishBackground(_ value: BackgroundServiceReceipt) {
        // Concurrent status reads must not replace a newer observation with an
        // older one. Advance the UI clock from the real completion time, not
        // from the receipt, so future timestamps remain invalid.
        if let previous = background, previous.observed_at.isFinite, previous.observed_at <= Date().timeIntervalSince1970,
           value.observed_at.isFinite, value.observed_at < previous.observed_at { return }
        advanceLoginClock(Date(), force: true)
        background = value; backgroundError = ""; backgroundReadFailureCode = nil
        reconcileCurrentEnvironmentGuardRow()
        onBackgroundUpdated?()
    }
    #if UI_REVIEW
    func publishBackgroundForFixture(_ value: BackgroundServiceReceipt) {
        guard isFixture else { return }
        publishBackground(value)
    }
    #endif
    /// First-run reads the same status consumed by the regular pages, with a
    /// success result so an old `loaded` value cannot conceal a failed read.
    func refreshInitializationStatus() async -> Bool {
        guard !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            let data = isFixture ? Self.fixtureStatus(settings: fullInitializationFixture && !savedSettings.isEmpty ? savedSettings : nil) : try await Task.detached {
                try SwitcherCommandRunner.run(["status"])
            }.value
            try consumeStatus(data)
            loaded = true
            return true
        } catch {
            message = error.localizedDescription; failure = true
            return false
        }
    }
    func previewProtection(_ key: String, enable: Bool) async {
        guard !busy, !hasUnsavedSettings else { return }
        protectionChanges = [key: enable]; planCommand = "protection"; plan = nil
        let input = try? JSONSerialization.data(withJSONObject: [key: enable])
        await perform(["protection", "preview"], input: input, refresh: false)
    }
    func checkLaunchConditions() async { await perform(["checkdetail", "--online"]) }
    var setupOptions: [String: Bool] {
        ["apply_environment": setupApplyEnvironment, "enable_policy": setupEnablePolicy,
         "guard_enabled": setupGuard, "timezone_watchdog": setupWatchdog, "auto_update": setupUpdater]
    }
    var updateSourceReady: Bool {
        let custom = !value(Setting.updateURL).isEmpty && !value(Setting.updatePublicKey).isEmpty
        return custom || (background?.update_source_ready == true)
    }
    var updateSourceIsBuiltin: Bool {
        value(Setting.updateURL).isEmpty && value(Setting.updatePublicKey).isEmpty
            && background?.update_source_builtin == true
    }
    var setupCanConfirm: Bool {
        guard let setupPlan else { return false }
        return !busy && !hasUnsavedSettings && !setupRecoveryRequired && setupPlan.expires_at > Date().timeIntervalSince1970
    }
    private func checkedSetupResult(_ data: Data) throws {
        let raw = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        if ["error", "partial"].contains(raw["status"] as? String ?? "") {
            if raw["recovery_required"] as? Bool == true { setupRecoveryRequired = true }
            throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: raw["message"] as? String ?? "初始化未完成"])
        }
    }
    func inspectEnvironment() async {
        guard !busy else { return }
        busy = true; candidate = nil; setupPlan = nil
        defer { busy = false }
        do {
            let data = isFixture ? Self.fixtureEnvironment(settings: savedSettings, initialized: fullInitializationFixture && fixtureInitialized) : try await Task.detached {
                try SwitcherCommandRunner.run(["setup", "inspect", "--mode", "auto"])
            }.value
            try checkedSetupResult(data)
            environment = try JSONDecoder().decode(EnvironmentObservation.self, from: data)
            setupRecoveryRequired = environment?.recovery_required ?? false
        } catch { message = error.localizedDescription; failure = true }
    }
    func detectEnvironment() async {
        guard !busy, !hasUnsavedSettings else { return }
        busy = true; candidate = nil; setupPlan = nil
        defer { busy = false }
        let mode = Self.detectModes.contains(detectMode) ? detectMode : "auto"
        do {
            let data = isFixture ? Self.fixtureCandidate(settings: savedSettings) : try await Task.detached {
                try SwitcherCommandRunner.run(["setup", "detect", "--online", "--mode", mode])
            }.value
            try checkedSetupResult(data)
            candidate = try JSONDecoder().decode(EnvironmentCandidate.self, from: data)
            message = candidate?.message ?? ""; failure = false
        } catch { message = error.localizedDescription; failure = true }
    }
    func previewEnvironment(candidateID: String? = nil) async {
        guard !busy, !hasUnsavedSettings, let id = candidateID ?? candidate?.id else { return }
        busy = true; setupPlan = nil
        defer { busy = false }
        do {
            if isFixture {
                let expires = id == candidate?.id ? candidate?.expires_at : currentEnvironment?.audit_expires_at
                guard let expires else { throw CocoaError(.fileReadCorruptFile) }
                setupPlan = .init(id: "fixture-setup", candidate_id: id, actions: [], rows: candidate?.rows ?? [], expires_at: expires)
            } else {
                let input = try JSONSerialization.data(withJSONObject: setupOptions)
                let data = try await Task.detached {
                    try SwitcherCommandRunner.run(["setup", "preview", "--candidate-id", id], input: input)
                }.value
                try checkedSetupResult(data)
                setupPlan = try JSONDecoder().decode(EnvironmentSetupPlan.self, from: data)
            }
            message = "请核对候选目标、选项与系统变更。确认后才会保存基线。"; failure = false
        } catch { message = error.localizedDescription; failure = true }
    }
    func applyEnvironment(refreshDetection: Bool = true, progress: SetupProgressObserver? = nil) async {
        guard setupCanConfirm, let setupPlan else { return }
        let input = try? JSONSerialization.data(withJSONObject: setupOptions)
        await perform(["setup", "apply", "--candidate-id", setupPlan.candidate_id, "--plan-id", setupPlan.id, "--apply"], input: input, setupProgress: progress)
        self.setupPlan = nil; candidate = nil
        // A successful setup changes the facts evaluated by the old audit,
        // including the guard row. Final verification must read them again.
        if !failure { invalidateCurrentEnvironmentRequest() }
        if !setupPlan.candidate_id.hasPrefix("confirmed-protection:") {
            progress?(.verifySettings)
            await inspectEnvironment()
        }
        if refreshDetection { _ = await detectCurrentEnvironment() }
    }
    func diagnoseProxy() async {
        guard !busy else { return }
        busy = true
        diagnosticRunning = true
        diagnostic = nil; diagnosticError = ""
        defer { busy = false; diagnosticRunning = false }
        do {
            // Credentials never enter process arguments, saved settings or status refreshes.
            let input = try JSONSerialization.data(withJSONObject: ["proxy_url": diagnosticProxy])
            let data = isFixture ? Self.fixtureDiagnostic() : try await Task.detached {
                try SwitcherCommandRunner.run(["diagnose-proxy", "--stdin-config"], input: input)
            }.value
            diagnostic = try JSONDecoder().decode(ProxyDiagnosticReceipt.self, from: data)
        } catch { diagnosticError = error.localizedDescription }
    }
    func preview(_ command: String) async {
        plan = nil; planCommand = command; pendingRegionFlags = []; protectionChanges = nil
        await perform([command], refresh: false)
    }
    func previewEnvironmentSettingsUpdate(manualCountry: String? = nil, manualTimezone: String? = nil, syncSystem: Bool = true) async {
        plan = nil
        planCommand = "set-region"
        protectionChanges = nil
        var flags: [String] = []
        if let cc = manualCountry?.trimmingCharacters(in: .whitespacesAndNewlines), !cc.isEmpty {
            flags += ["--country", cc]
            if let tz = manualTimezone?.trimmingCharacters(in: .whitespacesAndNewlines), !tz.isEmpty {
                flags += ["--timezone", tz]
            }
        }
        if !syncSystem {
            flags.append("--no-system-sync")
        }
        pendingRegionFlags = flags
        await perform(["set-region"] + flags, refresh: false)
    }
    func applyPreview() async {
        guard let plan else { return }
        let isRegionUpdate = planCommand == "set-region"
        if planCommand == "protection", let protectionChanges {
            let input = try? JSONSerialization.data(withJSONObject: protectionChanges)
            await perform(["protection", "apply", "--apply", "--plan-id", plan.id], input: input)
        } else if isRegionUpdate {
            await perform(["set-region", "--apply", "--plan-id", plan.id] + pendingRegionFlags)
        } else {
            await perform([planCommand, "--apply", "--plan-id", plan.id])
        }
        if !failure {
            self.plan = nil
            pendingRegionFlags = []
            if isRegionUpdate {
                await load()
                await refreshBackground()
                _ = await detectCurrentEnvironment()
            } else {
                await refreshBackground()
            }
        } else {
            await refreshBackground()
        }
    }
    func restoreLastSystemSettings(receiptID: String) async {
        guard !receiptID.isEmpty else { return }
        await perform(["restore-settings", receiptID, "--apply"])
        await load()
        await refreshBackground()
        if !failure {
            _ = await detectCurrentEnvironment()
        }
    }
    func switchChatGPTAccount(to id: String, launchAfter: Bool = true) async {
        guard !busy, switchingChatGPTSlot == nil, !hasUnsavedSettings,
              chatGPTAccounts?.accounts.contains(where: { $0.id == id && !$0.current }) == true else { return }
        switchingChatGPTSlot = id
        chatGPTAccountRevision += 1
        defer { switchingChatGPTSlot = nil }
        var args = ["account", "switch", id, "--product", "chatgpt", "--apply"]
        if !launchAfter { args.append("--no-launch") }
        await perform(args, refresh: false)
    }

    /// Quiet background save to Slot A–D (`< 0.1s`) without launching or restarting Desktop.
    @discardableResult
    func saveActiveAccountQuietly(_ product: MonitoredProduct, to slot: String) async -> Bool {
        guard !busy, !hasUnsavedSettings, Self.isValidLetterSlot(slot) else { return false }
        guard let reading = await loadManualAccount(product), reading.canSave,
              let token = reading.source_token else {
            if accountFeedback[product] == nil {
                accountFeedback[product] = readingAccountFailureFallback(for: product)
            }
            return false
        }
        await saveManualAccount(product, to: slot, expectedToken: token)
        if product == .claude {
            return accounts?.current == slot || accounts?.accounts.first(where: { $0.id == slot })?.stored == true
        } else {
            return chatGPTAccounts?.selected == slot || chatGPTAccounts?.current == slot
        }
    }

    private func readingAccountFailureFallback(for product: MonitoredProduct) -> String {
        if let detail = manualAccounts[product]?.detail, !detail.isEmpty {
            return detail
        }
        return product == .claude
            ? "未检测到可保存的本机 Claude 登录状态，请先登录再保存。"
            : "未检测到可保存的本机 ChatGPT 登录状态，请先登录再保存。"
    }

    static func accountActionMessage(_ receipt: [String: Any], fallback: String) -> String {
        var accountMessage = receipt["message"] as? String ?? fallback
        if let launch = receipt["launch_result"] as? [String: Any] {
            switch launch["status"] as? String {
            case "failed":
                let detail = launch["message"] as? String ?? "请查看启动详情。"
                accountMessage += "\n客户端启动失败（账号提交已完成）。\(detail)"
            case "process_started_binding_unconfirmed":
                accountMessage += "\n客户端进程已启动，会话实例绑定尚未确认。"
            case "bound_protection_pending":
                accountMessage += "\n客户端实例已绑定，网络保护执行回执待核验。"
            case "pending_verification":
                accountMessage += "\n客户端启动结果待核验。"
            case "verified":
                accountMessage += "\n客户端启动、实例绑定与网络保护均已核验。"
            default:
                break
            }
        }
        guard let sync = receipt["post_switch_conversation_sync"] as? [String: Any] else {
            return accountMessage
        }
        if sync["status"] as? String == "ok" {
            return "\(accountMessage)\n会话同步已完成。"
        }
        let detail = sync["message"] as? String ?? sync["status"] as? String ?? "待核验"
        return "\(accountMessage)\n会话同步未全部完成（\(detail)）。"
    }

    /// Quiet background credential swap (`--no-launch`) when Desktop is closed.
    @discardableResult
    func switchAccountQuietly(_ product: MonitoredProduct, to slot: String) async -> Bool {
        guard !busy, !hasUnsavedSettings, Self.isValidLetterSlot(slot) else { return false }
        accountFeedback[product] = nil
        if product == .openAI {
            await switchChatGPTAccount(to: slot, launchAfter: false)
            if !failure {
                accountFeedback[.openAI] = message.isEmpty ? "已静默切换至 ChatGPT 槽位 \(slot)（Desktop 与 Codex CLI 已同步）。" : message
            }
            return !failure
        } else {
            await perform(["account", "switch", slot, "--product", product.accountProductArg, "--no-launch", "--apply", "--ack-unverified-version"])
            if !failure {
                accountFeedback[product] = message
            }
            return !failure
        }
    }

    /// Runs the 6-dimension product & gateway health check (`account check --product ...`).
    func checkProductHealth(_ product: MonitoredProduct) async -> ProductHealthReport? {
        let prodArg = product.accountProductArg
        if isFixture {
            return ProductHealthReport(
                status: "ok",
                product: prodArg,
                checked_at: Date().timeIntervalSince1970,
                checks: [
                    .init(id: "credential_health", title: "会话凭证与自动回写", status: "ok", summary: "正常 · 已就绪", detail: "白名单凭据包 · 切走自动回写已开启"),
                    .init(id: "desktop_cli_sync", title: "Desktop 与 CLI 同步", status: "ok", summary: "双端一致", detail: "桌面端与命令行共享当前槽位身份"),
                    .init(id: "device_id_isolation", title: "动态多槽设备指纹硬隔离", status: "ok", summary: "独立隔离", detail: "各槽位拥有独立设备标识"),
                    .init(id: "sandbox_gateway", title: "XNU PF 内核双锚点与 Root 金库", status: "ok", summary: "已就绪", detail: "000.cutoff + 005.nic · 原生无沙箱全通"),
                    .init(id: "dock_auto_adopt", title: "Dock 原版图标与任意终端原生保护", status: "ok", summary: "全模式已开启", detail: "直点官方图标或任意终端启动均自动受控"),
                    .init(id: "cutoff_policy", title: "异常断流与分流规则覆盖", status: "ok", summary: "立即强杀 (SIGKILL)", detail: "毫秒级断流 + 核心域名全覆盖")
                ]
            )
        }
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["account", "check", "--product", prodArg])
            }.value
            return try JSONDecoder().decode(ProductHealthReport.self, from: data)
        } catch {
            return nil
        }
    }

    /// Binds the current live IP, city, ISP ASN, VPN node, and system timezone to `slot` (`A` or `B`),
    /// enforcing cross-slot non-collision (`slot_ip_collision` / `slot_node_collision`).
    func bindSlotPassport(
        _ product: MonitoredProduct,
        slot: String,
        ipPolicy: String,
        ipIntelReport: IpIntelReport? = nil,
        liveObservation: LiveSlotObservationModel? = nil,
        expectation: SlotEnvironmentWriteExpectation?
    ) async -> Result<String, Error> {
        let prodArg = product.accountProductArg
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已为槽位 \(slot) 绑定专属环境（\(ipPolicy == "same_isp_city" ? "家宽同城同运营商" : "静态精确锁 IP")）。"
            accountFeedback[product] = msg
            return .success(msg)
        }
        do {
            guard let expectation else {
                throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "请重新核对账号归档后打开环境编辑。"])
            }
            var payload: [String: Any] = [
                "ip_policy": ipPolicy,
                "expected_archive_id": expectation.expected_archive_id,
                "expected_archive_revision": expectation.expected_archive_revision,
                "expected_environment_revision": expectation.expected_environment_revision
            ]
            let liveIP = liveObservation?.egress_ip ?? currentEnvironment?.egress_reference?.ip
            let obsCity = liveObservation?.egress_city?.trimmingCharacters(in: .whitespacesAndNewlines)
            let geoCity = currentEnvironment?.display_facts?.online?.geo?.city?.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasAuthoritativeCity = (obsCity?.isEmpty == false) || (geoCity?.isEmpty == false)
            if let r = ipIntelReport, r.isComplete, (liveIP == nil || r.ip == liveIP) {
                if !hasAuthoritativeCity,
                   let city = r.city?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !city.isEmpty {
                    payload["bound_city"] = city
                }
                if let region = r.region?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !region.isEmpty {
                    payload["bound_region"] = region
                }
                if let asn = r.asn { payload["bound_asn"] = "AS\(asn)" }
                if let isp = r.company_name ?? r.asOrganization, !isp.isEmpty { payload["bound_isp"] = isp }
            }
            if payload["bound_region"] == nil,
               let region = (liveObservation?.egress_region ?? currentEnvironment?.display_facts?.online?.geo?.region)?
                   .trimmingCharacters(in: .whitespacesAndNewlines),
               !region.isEmpty {
                payload["bound_region"] = region
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(
                ["account", "bind-env", slot, "--product", prodArg, "--apply"],
                input: body
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已保存槽位 \(slot) 专属环境绑定。"
            accountFeedback[product] = msg
            if product == .claude {
                let st = try await accountCommand(["status"])
                try consumeStatus(st)
            } else if product == .antigravity {
                antigravityFeedback = msg
                if !isFixture { await readAntigravityAccounts() }
            } else if isFixture {
                let st = try await accountCommand(["account", "status", "--product", "chatgpt"])
                consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: st))
            } else {
                await readChatGPTAccounts()
            }
            return .success(msg)
        } catch {
            return .failure(error)
        }
    }

    /// Call when a destructive confirmation UI opens: binds the later request to the state the user is looking at.
    func beginDestructiveConfirmation(
        _ product: MonitoredProduct,
        slot: String?,
        actions: [DestructiveAccountAction]
    ) {
        if isFixture && accountCommandFixture == nil { return }
        let visible: (index: UInt64?, live: String?, id: String?, revision: UInt64?, environment: UInt64)
        if product == .antigravity {
            let row = antigravityAccounts?.accounts.first { $0.slotLetter == slot || $0.id == slot }
            visible = (antigravityAccounts?.index_revision, antigravityAccounts?.live_identity,
                       row?.archive_id, row?.archive_revision, row?.slot_passport?.environment_revision ?? 0)
        } else {
            let state = product == .claude ? accounts : chatGPTAccounts
            let row = state?.accounts.first { $0.id == slot }
            visible = (state?.index_revision, state?.live_identity, row?.archive_id, row?.archive_revision, row?.slot_passport?.environment_revision ?? 0)
        }
        for action in actions {
            let key = AccountDestructiveRequestBuilder.key(product.accountProductArg, slot: slot, action: action)
            destructiveConfirmationTasks[key]?.cancel()
            destructiveConfirmationTasks[key] = Task { [weak self] in
                guard let self else { throw CancellationError() }
                let prepared = try await self.prepareDestructiveConfirmation(product, slot: slot, action: action)
                let checksLive = action == .clearUnassignedLive || action == .unbindAndPurgeLive || action == .overwriteArchive
                guard self.isFixture || (visible.index != nil && prepared.expectedIndexRevision == visible.index
                    && prepared.expectedArchiveId == visible.id && prepared.expectedArchiveRevision == visible.revision
                    && (action != .cleanupEnvironment || prepared.expectedEnvironmentRevision == visible.environment)
                    && (!checksLive || (visible.live != nil && prepared.expectedLiveIdentity == visible.live))) else {
                    throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "显示的账号或登录状态已变更，请刷新账号页并重新确认。"])
                }
                return prepared
            }
        }
    }

    /// Cancels and discards any pending destructive confirmation snapshots when the user dismisses/cancels a dialog (R61).
    func cancelDestructiveConfirmation(
        _ product: MonitoredProduct,
        slot: String?,
        actions: [DestructiveAccountAction]
    ) {
        for action in actions {
            let key = AccountDestructiveRequestBuilder.key(product.accountProductArg, slot: slot, action: action)
            destructiveConfirmationTasks.removeValue(forKey: key)?.cancel()
        }
    }

    private func prepareDestructiveConfirmation(
        _ product: MonitoredProduct,
        slot: String?,
        action: DestructiveAccountAction
    ) async throws -> DestructiveConfirmationSnapshot {
        let args = AccountDestructiveRequestBuilder.prepareArgs(product.accountProductArg, slot: slot, action: action)
        let data = try await accountCommand(args)
        return try AccountDestructiveRequestBuilder.decode(DesktopAccountCapture.checkedReceipt(data))
    }

    /// Uses the snapshot associated with the displayed action.
    private func destructiveConfirmationPayload(
        _ product: MonitoredProduct,
        slot: String?,
        action: DestructiveAccountAction
    ) async throws -> Data {
        let key = AccountDestructiveRequestBuilder.key(product.accountProductArg, slot: slot, action: action)
        let captured = destructiveConfirmationTasks.removeValue(forKey: key)
        let slotPrefix = "\(product.accountProductArg)|\(slot ?? "")|"
        for sibling in Array(destructiveConfirmationTasks.keys) where sibling.hasPrefix(slotPrefix) {
            destructiveConfirmationTasks.removeValue(forKey: sibling)?.cancel()
        }
        guard let captured else {
            throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "确认快照已缺失，请重新打开确认。"])
        }
        return try await AccountDestructiveRequestBuilder.encode(captured.value)
    }

    func unbindSlotPassport(_ product: MonitoredProduct, slot: String) async -> Result<String, Error> {
        let prodArg = product.accountProductArg
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已解除槽位 \(slot) 专属绑定。"
            accountFeedback[product] = msg
            return .success(msg)
        }
        do {
            let confirmation = try await destructiveConfirmationPayload(product, slot: slot, action: .cleanupEnvironment)
            let data = try await accountCommand(
                ["account", "unbind-env", slot, "--product", prodArg, "--apply"],
                input: confirmation
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已解除槽位 \(slot) 专属环境绑定。"
            accountFeedback[product] = msg
            if product == .claude {
                let st = try await accountCommand(["status"])
                try consumeStatus(st)
            } else if product == .antigravity {
                antigravityFeedback = msg
                if !isFixture { await readAntigravityAccounts() }
            } else if isFixture {
                let st = try await accountCommand(["account", "status", "--product", "chatgpt"])
                consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: st))
            } else {
                await readChatGPTAccounts()
            }
            return .success(msg)
        } catch {
            return .failure(error)
        }
    }

    /// Atomically binds or aligns an externally switched / in-place replaced active account into `slot` (`A` or `B`),
    /// optionally syncing a fresher sibling backup from `~/.claude-switcher` (read-only) and scrubbing correlation caches.
    func reconcileActiveAccount(
        _ product: MonitoredProduct,
        to slot: String,
        allowOverwrite: Bool,
        syncLegacyBackup: Bool
    ) async -> Result<String, Error> {
        let prodArg = product.accountProductArg
        guard !busy, !hasUnsavedSettings, Self.isValidLetterSlot(slot) else {
            let errMsg = hasUnsavedSettings ? "请先保存或撤销未保存的设置草稿。" : "后台正在执行操作，请稍后再试。"
            setAccountNotice(product, errMsg, isError: true)
            return .failure(NSError(domain: "Switcher", code: 1, userInfo: [NSLocalizedDescriptionKey: errMsg]))
        }
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已将当前活动账号安全归入槽位 \(slot)。"
            accountFeedback[product] = msg
            return .success(msg)
        }
        busy = true
        defer { busy = false }
        forgetManualAccount(product)
        do {
            var args = ["account", "reconcile", slot, "--product", prodArg, "--apply"]
            var confirmation: Data?
            if allowOverwrite {
                args.append("--allow-overwrite")
                confirmation = try await destructiveConfirmationPayload(product, slot: slot, action: .overwriteArchive)
            }
            if product == .claude && syncLegacyBackup { args.append("--sync-legacy") }
            let data = try await accountCommand(args, input: confirmation)
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已将当前活动账号安全归入槽位 \(slot)。"
            accountFeedback[product] = msg
            if product == .claude {
                let st = try await accountCommand(["status"])
                try consumeStatus(st)
            } else if product == .antigravity {
                antigravityFeedback = msg
                if !isFixture { await readAntigravityAccounts() }
            } else if isFixture {
                let st = try await accountCommand(["account", "status", "--product", "chatgpt"])
                consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: st))
            } else {
                await readChatGPTAccounts()
            }
            return .success(msg)
        } catch {
            accountFeedback[product] = error.localizedDescription
            return .failure(error)
        }
    }

    /// Losslessly merges all unimported signed-in external `claude-switcher` accounts (`~/.claude-switcher/accounts/A..D`)
    /// into available empty Agent Watch slots (`A..D`), deduplicating all 5 device/telemetry identifiers and running the
    /// 4-slot deep profile integrity self-check immediately.
    func syncLegacyClaudeSlots() async -> Result<String, Error> {
        guard !busy, !hasUnsavedSettings else {
            let errMsg = hasUnsavedSettings ? "请先保存或撤销未保存的设置草稿。" : "后台正在执行操作，请稍后再试。"
            return .failure(NSError(domain: "Switcher", code: 1, userInfo: [NSLocalizedDescriptionKey: errMsg]))
        }
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已无损导入外部账号至空槽并完成四槽完整性自检。"
            accountFeedback[.claude] = msg
            return .success(msg)
        }
        busy = true
        defer { busy = false }
        forgetManualAccount(.claude)
        do {
            let data = try await accountCommand(["account", "sync-legacy", "--product", "claude", "--apply"])
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已完成外部卡槽无损导入与四槽完整性自检。"
            accountFeedback[.claude] = msg
            let st = try await accountCommand(["status"])
            try consumeStatus(st)
            return .success(msg)
        } catch {
            accountFeedback[.claude] = error.localizedDescription
            return .failure(error)
        }
    }

    /// Resets ONLY the CLI OAuth login state (`.claude.json` `oauthAccount` + slot-scoped Keychain entry)
    /// for a single Claude slot (`A..D`) while keeping its Desktop login and `projects/` history intact.
    func resetClaudeSlotCLI(slot: String) async -> Result<String, Error> {
        guard !busy, !hasUnsavedSettings, Self.isValidLetterSlot(slot) else {
            let errMsg = hasUnsavedSettings ? "请先保存或撤销未保存的设置草稿。" : "后台正在执行操作，请稍后再试。"
            setAccountNotice(.claude, errMsg, isError: true)
            return .failure(NSError(domain: "Switcher", code: 1, userInfo: [NSLocalizedDescriptionKey: errMsg]))
        }
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已重置槽位 \(slot) 的 Claude CLI 登录态（桌面登录完整保留）。"
            setAccountNotice(.claude, msg, isError: false)
            return .success(msg)
        }
        busy = true
        defer { busy = false }
        do {
            let confirmation = try await destructiveConfirmationPayload(.claude, slot: slot, action: .resetCLI)
            let data = try await accountCommand(
                ["account", "reset-cli", slot, "--product", "claude", "--apply"],
                input: confirmation
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已重置槽位 \(slot) 的 Claude CLI 登录态。"
            setAccountNotice(.claude, msg, isError: false)
            let st = try await accountCommand(["status"])
            try consumeStatus(st)
            return .success(msg)
        } catch {
            setAccountNotice(.claude, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func unbindAccountSlot(
        _ product: MonitoredProduct,
        slot: String,
        purgeLiveLogin: Bool = false
    ) async -> Result<String, Error> {
        let prodArg = product.accountProductArg
        if isFixture && accountCommandFixture == nil {
            let msg = purgeLiveLogin
                ? "隔离预览：已彻底移除槽位 \(slot) 存档并清空本机当前登录态。"
                : "隔离预览：已解绑槽位 \(slot) 存档与专属环境绑定（当前本机登录保持不变）。"
            setAccountNotice(product, msg, isError: false)
            return .success(msg)
        }
        do {
            var args = ["account", "unbind", slot, "--product", prodArg, "--apply"]
            if purgeLiveLogin {
                args.append("--purge-live")
            }
            let confirmation = try await destructiveConfirmationPayload(
                product,
                slot: slot,
                action: purgeLiveLogin ? .unbindAndPurgeLive : .unbindArchive
            )
            let data = try await accountCommand(args, input: confirmation)
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已解除槽位 \(slot) 的账号归档与专属环境绑定。"
            forgetManualAccount(product)
            setAccountNotice(product, msg, isError: false)
            if product == .claude {
                let st = try await accountCommand(["status"])
                try consumeStatus(st)
            } else if product == .antigravity {
                antigravityFeedback = msg
                if !isFixture { await readAntigravityAccounts() }
            } else if isFixture {
                let st = try await accountCommand(["account", "status", "--product", "chatgpt"])
                consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: st))
            } else {
                await readChatGPTAccounts()
            }
            return .success(msg)
        } catch {
            setAccountNotice(product, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func clearUnassignedLiveLogin(_ product: MonitoredProduct) async -> Result<String, Error> {
        let prodArg = product.accountProductArg
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已退出并清空本机未归槽的登录态。"
            setAccountNotice(product, msg, isError: false)
            return .success(msg)
        }
        do {
            let confirmation = try await destructiveConfirmationPayload(product, slot: nil, action: .clearUnassignedLive)
            let data = try await accountCommand(
                ["account", "clear-live", "--product", prodArg, "--apply"],
                input: confirmation
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已安全退出并清空本机未归槽登录态。"
            forgetManualAccount(product)
            setAccountNotice(product, msg, isError: false)
            if product == .claude {
                let st = try await accountCommand(["status"])
                try consumeStatus(st)
            } else if product == .antigravity {
                antigravityFeedback = msg
                if !isFixture { await readAntigravityAccounts() }
            } else if isFixture {
                let st = try await accountCommand(["account", "status", "--product", "chatgpt"])
                consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: st))
            } else {
                await readChatGPTAccounts()
            }
            return .success(msg)
        } catch {
            setAccountNotice(product, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func checkSlotPassport(
        _ product: MonitoredProduct,
        slot: String,
        liveIntel: IpIntelReport? = nil
    ) async -> SlotPassportCheckResponse? {
        let prodArg = product.accountProductArg
        let envGeo = currentEnvironment?.display_facts?.online?.geo
        let envIP = currentEnvironment?.egress_reference?.ip ?? envGeo?.ip
        if isFixture && accountCommandFixture == nil {
            let normCity = SlotPassportModel.canonicalDisplayCity(
                countryCode: currentEnvironment?.egress_reference?.country ?? envGeo?.country,
                region: envGeo?.region ?? liveIntel?.region,
                rawCity: envGeo?.city ?? liveIntel?.city
            )
            let obs = LiveSlotObservationModel(
                egress_ip: envIP,
                egress_country: currentEnvironment?.egress_reference?.country ?? envGeo?.country,
                egress_city: normCity,
                egress_region: envGeo?.region ?? liveIntel?.region,
                egress_asn: liveIntel?.asn.map { "AS\($0)" },
                is_hosting: liveIntel?.is_datacenter ?? false,
                system_timezone: TimeZone.current.identifier,
                system_locale: Locale.current.identifier,
                vpn_mode: "external",
                active_node_name: nil,
                active_managed_node_id: nil
            )
            return SlotPassportCheckResponse(
                status: "ok", product: prodArg, slot: slot, configured: false, passed: true, slot_passport: nil,
                verdict: .init(configured: false, passed: true, ip_policy: "none", subnet_note: nil, blockers: [], summary: "未配置槽位专属绑定"),
                observation: obs
            )
        }
        do {
            var extra: [String: Any] = [:]
            if let ip = envIP, !ip.isEmpty { extra["ip"] = ip }
            if let cc = currentEnvironment?.egress_reference?.country ?? envGeo?.country, !cc.isEmpty {
                extra["country"] = cc
            }
            if let reg = envGeo?.region, !reg.isEmpty { extra["region"] = reg }
            if let c = envGeo?.city, !c.isEmpty { extra["city"] = c }
            if let r = liveIntel, r.isComplete, (envIP == nil || r.ip == envIP) {
                if extra["region"] == nil, let reg = r.region, !reg.isEmpty { extra["region"] = reg }
                if extra["city"] == nil, let c = r.city, !c.isEmpty { extra["city"] = c }
                if let asn = r.asn { extra["asn"] = "AS\(asn)" }
                if r.is_datacenter == true || r.is_proxy == true || r.is_tor == true {
                    extra["is_hosting"] = true
                }
            }
            let inputData = extra.isEmpty ? nil : (try? JSONSerialization.data(withJSONObject: extra))
            let data = try await accountCommand(
                ["account", "check-slot", slot, "--product", prodArg],
                input: inputData
            )
            let decoded = try JSONDecoder().decode(SlotPassportCheckResponse.self, from: data)
            let obsIP = (decoded.observation?.egress_ip ?? envIP ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let obsCC = (decoded.observation?.egress_country
                ?? currentEnvironment?.egress_reference?.country
                ?? envGeo?.country
                ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            cachedSlotPassportVerdicts["\(prodArg):\(slot.uppercased())"] = CachedSlotPassportVerdict(
                passed: decoded.passed && decoded.verdict.passed,
                egressIP: obsIP,
                country: obsCC,
                checkedAt: Date().timeIntervalSince1970
            )
            return decoded
        } catch {
            return nil
        }
    }

    func isLaunchingBrowser(_ product: MonitoredProduct, slot: String) -> Bool {
        launchingBrowserSlot == "\(product.rawValue):\(slot)" || launchingBrowserSlot == slot
    }

    // MARK: - Generic Dynamic Registered Agent Account Workspace Operations (R89)

    func setDynamicAgentNotice(_ agentId: String, _ text: String?, isError: Bool = false) {
        dynamicAgentFeedback[agentId] = text
        dynamicAgentFeedbackIsError[agentId] = isError && (text?.isEmpty == false)
    }

    func refreshDynamicAgentAccounts(agentId: String) async {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !norm.isEmpty else { return }
        if isFixture && accountCommandFixture == nil {
            if dynamicAgentAccounts[norm] == nil {
                dynamicAgentAccounts[norm] = DynamicAgentAccountState(
                    agent_id: norm,
                    index_revision: 1,
                    selected_slot: nil,
                    live_identity: nil,
                    next_free_slot: "A",
                    recovery_required: false,
                    slot_capacity_reached: false,
                    slots: []
                )
            }
            return
        }
        do {
            let data = try await accountCommand(["account", "status", "--product", norm])
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            var parsed = DynamicAgentAccountState.parse(agentId: norm, raw: raw)
            for idx in parsed.slots.indices where parsed.slots[idx].slot_passport == nil {
                if let check = await checkDynamicAgentSlotPassport(agentId: norm, slot: parsed.slots[idx].slot_id),
                   let pp = check.slot_passport {
                    parsed.slots[idx].slot_passport = pp
                }
            }
            dynamicAgentAccounts[norm] = parsed
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
        }
    }

    func checkDynamicAgentSlotPassport(
        agentId: String,
        slot: String,
        liveIntel: IpIntelReport? = nil
    ) async -> SlotPassportCheckResponse? {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !norm.isEmpty else { return nil }
        let envGeo = currentEnvironment?.display_facts?.online?.geo
        let envIP = currentEnvironment?.egress_reference?.ip ?? envGeo?.ip
        if isFixture && accountCommandFixture == nil {
            let obs = LiveSlotObservationModel(
                egress_ip: envIP,
                egress_country: currentEnvironment?.egress_reference?.country ?? envGeo?.country,
                egress_city: envGeo?.city ?? liveIntel?.city,
                egress_region: envGeo?.region ?? liveIntel?.region,
                egress_asn: liveIntel?.asn.map { "AS\($0)" },
                is_hosting: liveIntel?.is_datacenter ?? false,
                system_timezone: TimeZone.current.identifier,
                system_locale: Locale.current.identifier,
                vpn_mode: "external",
                active_node_name: nil,
                active_managed_node_id: nil
            )
            let row = dynamicAgentAccounts[norm]?.slots.first(where: { $0.slot_id == slot.uppercased() })
            return SlotPassportCheckResponse(
                status: "ok",
                product: norm,
                slot: slot.uppercased(),
                configured: row?.slot_passport?.enabled == true,
                passed: true,
                slot_passport: row?.slot_passport,
                verdict: .init(configured: row?.slot_passport?.enabled == true, passed: true, ip_policy: row?.slot_passport?.ip_policy ?? "none", subnet_note: nil, blockers: [], summary: "隔离样本预览"),
                observation: obs,
                write_expectation: row.map {
                    SlotEnvironmentWriteExpectation(
                        expected_archive_id: $0.archive_id,
                        expected_archive_revision: $0.revision,
                        expected_environment_revision: $0.slot_passport?.environment_revision ?? 0
                    )
                }
            )
        }
        do {
            var extra: [String: Any] = [:]
            if let ip = envIP, !ip.isEmpty { extra["ip"] = ip }
            if let cc = currentEnvironment?.egress_reference?.country ?? envGeo?.country, !cc.isEmpty {
                extra["country"] = cc
            }
            if let reg = envGeo?.region, !reg.isEmpty { extra["region"] = reg }
            if let c = envGeo?.city, !c.isEmpty { extra["city"] = c }
            if let r = liveIntel, r.isComplete, (envIP == nil || r.ip == envIP) {
                if extra["region"] == nil, let reg = r.region, !reg.isEmpty { extra["region"] = reg }
                if extra["city"] == nil, let c = r.city, !c.isEmpty { extra["city"] = c }
                if let asn = r.asn { extra["asn"] = "AS\(asn)" }
                if r.is_datacenter == true || r.is_proxy == true || r.is_tor == true {
                    extra["is_hosting"] = true
                }
            }
            let inputData = extra.isEmpty ? nil : (try? JSONSerialization.data(withJSONObject: extra))
            let data = try await accountCommand(
                ["account", "check-slot", slot, "--product", norm],
                input: inputData
            )
            return try JSONDecoder().decode(SlotPassportCheckResponse.self, from: data)
        } catch {
            return nil
        }
    }

    func saveDynamicAgentAccount(
        agentId: String,
        slot: String?,
        rawPayloadJSON: String? = nil
    ) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !norm.isEmpty else {
            return .failure(NSError(domain: "Switcher", code: 2, userInfo: [NSLocalizedDescriptionKey: "缺少目标产品标识。"]))
        }
        do {
            var args = ["account", "save"]
            if let s = slot?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
                args.append(s.uppercased())
            }
            args += ["--product", norm, "--apply"]
            var inputData: Data? = nil
            if let raw = rawPayloadJSON?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
                _ = try JSONSerialization.jsonObject(with: Data(raw.utf8))
                inputData = Data(raw.utf8)
            }
            let data = try await accountCommand(args, input: inputData)
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let obj = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let savedSlot = (obj["slot"] as? String) ?? (obj["account"] as? String) ?? slot ?? ""
            let msg = (obj["message"] as? String) ?? "已保存 \(norm) 账号至槽位 \(savedSlot)。"
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func switchDynamicAgentAccount(
        agentId: String,
        slot: String,
        clientId: String?,
        launchAfter: Bool = false
    ) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normSlot = slot.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        do {
            var args = ["account", "switch", normSlot, "--product", norm]
            if let cid = clientId?.trimmingCharacters(in: .whitespacesAndNewlines), !cid.isEmpty {
                args += ["--client", cid]
            }
            if !launchAfter {
                args.append("--no-launch")
            }
            args += ["--apply", "--ack-unverified-version"]
            let data = try await accountCommand(args)
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let obj = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = Self.accountActionMessage(obj, fallback: "已切换 \(norm) 至槽位 \(normSlot)。")
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func beginDynamicAgentDestructiveConfirmation(
        agentId: String,
        slot: String?,
        actions: [DestructiveAccountAction]
    ) {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !norm.isEmpty else { return }
        if isFixture && accountCommandFixture == nil { return }
        let normSlot = slot?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let state = dynamicAgentAccounts[norm]
        let row = normSlot.flatMap { s in state?.slots.first(where: { $0.slot_id == s }) }
        let visible = (
            index: state?.index_revision,
            live: state?.live_identity,
            id: row?.archive_id,
            revision: row?.revision,
            environment: row?.slot_passport?.environment_revision ?? 0
        )
        for action in actions {
            let key = AccountDestructiveRequestBuilder.key(norm, slot: normSlot, action: action)
            destructiveConfirmationTasks[key]?.cancel()
            destructiveConfirmationTasks[key] = Task { [weak self] in
                guard let self else { throw CancellationError() }
                let args = AccountDestructiveRequestBuilder.prepareArgs(norm, slot: normSlot, action: action)
                let data = try await self.accountCommand(args)
                let prepared = try AccountDestructiveRequestBuilder.decode(DesktopAccountCapture.checkedReceipt(data))
                let checksLive = action == .clearUnassignedLive || action == .unbindAndPurgeLive || action == .overwriteArchive
                guard self.isFixture || (visible.index != nil
                    && prepared.expectedIndexRevision == visible.index
                    && prepared.expectedArchiveId == visible.id
                    && prepared.expectedArchiveRevision == visible.revision
                    && (action != .cleanupEnvironment || prepared.expectedEnvironmentRevision == visible.environment)
                    && (!checksLive || (visible.live != nil && prepared.expectedLiveIdentity == visible.live))) else {
                    throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "显示的账号或登录状态已变更，请刷新账号页并重新确认。"])
                }
                return prepared
            }
        }
    }

    func cancelDynamicAgentDestructiveConfirmation(
        agentId: String,
        slot: String?,
        actions: [DestructiveAccountAction]
    ) {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normSlot = slot?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        for action in actions {
            let key = AccountDestructiveRequestBuilder.key(norm, slot: normSlot, action: action)
            destructiveConfirmationTasks.removeValue(forKey: key)?.cancel()
        }
    }

    /// Uses the snapshot associated with the displayed action (generic by `agentId`).
    private func destructiveConfirmationPayload(
        agentId: String,
        slot: String?,
        action: DestructiveAccountAction
    ) async throws -> Data {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normSlot = slot?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let key = AccountDestructiveRequestBuilder.key(norm, slot: normSlot, action: action)
        let captured = destructiveConfirmationTasks.removeValue(forKey: key)
        let slotPrefix = "\(norm)|\(normSlot ?? "")|"
        for sibling in Array(destructiveConfirmationTasks.keys) where sibling.hasPrefix(slotPrefix) {
            destructiveConfirmationTasks.removeValue(forKey: sibling)?.cancel()
        }
        guard let captured else {
            throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "确认快照已缺失，请重新打开确认。"])
        }
        return try await AccountDestructiveRequestBuilder.encode(captured.value)
    }

    func bindDynamicAgentSlotPassport(
        agentId: String,
        slot: String,
        ipPolicy: String,
        ipIntelReport: IpIntelReport? = nil,
        liveObservation: LiveSlotObservationModel? = nil,
        expectation: SlotEnvironmentWriteExpectation?
    ) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normSlot = slot.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        do {
            guard let expectation else {
                throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "请重新核对账号归档后打开环境编辑。"])
            }
            var payload: [String: Any] = [
                "ip_policy": ipPolicy,
                "expected_archive_id": expectation.expected_archive_id,
                "expected_archive_revision": expectation.expected_archive_revision,
                "expected_environment_revision": expectation.expected_environment_revision
            ]
            let liveIP = liveObservation?.egress_ip ?? currentEnvironment?.egress_reference?.ip
            let obsCity = liveObservation?.egress_city?.trimmingCharacters(in: .whitespacesAndNewlines)
            let geoCity = currentEnvironment?.display_facts?.online?.geo?.city?.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasAuthoritativeCity = (obsCity?.isEmpty == false) || (geoCity?.isEmpty == false)
            if let r = ipIntelReport, r.isComplete, (liveIP == nil || r.ip == liveIP) {
                if !hasAuthoritativeCity,
                   let city = r.city?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !city.isEmpty {
                    payload["bound_city"] = city
                }
                if let region = r.region?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !region.isEmpty {
                    payload["bound_region"] = region
                }
                if let asn = r.asn { payload["bound_asn"] = "AS\(asn)" }
                if let isp = r.company_name ?? r.asOrganization, !isp.isEmpty { payload["bound_isp"] = isp }
            }
            if payload["bound_region"] == nil,
               let region = (liveObservation?.egress_region ?? currentEnvironment?.display_facts?.online?.geo?.region)?
                   .trimmingCharacters(in: .whitespacesAndNewlines),
               !region.isEmpty {
                payload["bound_region"] = region
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(
                ["account", "bind-env", normSlot, "--product", norm, "--apply"],
                input: body
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已保存 \(norm) 槽位 \(normSlot) 专属环境绑定。"
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func unbindDynamicAgentSlotPassport(
        agentId: String,
        slot: String
    ) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normSlot = slot.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        do {
            let confirmation = try await destructiveConfirmationPayload(
                agentId: norm,
                slot: normSlot,
                action: .cleanupEnvironment
            )
            let data = try await accountCommand(
                ["account", "unbind-env", normSlot, "--product", norm, "--apply"],
                input: confirmation
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已解除 \(norm) 槽位 \(normSlot) 专属环境绑定。"
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func unbindDynamicAgentSlot(
        agentId: String,
        slot: String,
        purgeLiveLogin: Bool = false
    ) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        let normSlot = slot.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        do {
            var args = ["account", "unbind", normSlot, "--product", norm, "--apply"]
            if purgeLiveLogin {
                args.append("--purge-live")
            }
            let confirmation = try await destructiveConfirmationPayload(
                agentId: norm,
                slot: normSlot,
                action: purgeLiveLogin ? .unbindAndPurgeLive : .unbindArchive
            )
            let data = try await accountCommand(args, input: confirmation)
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已解除 \(norm) 槽位 \(normSlot) 账号归档。"
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func clearDynamicAgentLiveLogin(agentId: String) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let confirmation = try await destructiveConfirmationPayload(
                agentId: norm,
                slot: nil,
                action: .clearUnassignedLive
            )
            let data = try await accountCommand(
                ["account", "clear-live", "--product", norm, "--apply"],
                input: confirmation
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已安全清除 \(norm) 未归槽本机登录态。"
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    func recoverDynamicAgentTransactions(agentId: String) async -> Result<String, Error> {
        let norm = agentId.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let data = try await accountCommand(["account", "recover", "--product", norm, "--apply"])
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let resolution = (raw["resolution"] as? String) ?? "recovered"
            let msg = (raw["message"] as? String) ?? "已完成 \(norm) 账号事务恢复（\(resolution)）。"
            setDynamicAgentNotice(norm, msg, isError: false)
            await refreshDynamicAgentAccounts(agentId: norm)
            return .success(msg)
        } catch {
            setDynamicAgentNotice(norm, error.localizedDescription, isError: true)
            return .failure(error)
        }
    }

    /// Launches a Seatbelt-controlled, per-slot cookie-isolated Chromium browser
    /// (`watch-engine browser-launch --product <claude|chatgpt> --slot <A|B> [--url ...] --apply`)
    /// after full real-time preflight & slot passport verification.
    func launchControlledBrowser(product: MonitoredProduct, slot: String, url: String? = nil) async {
        guard !busy, launchingBrowserSlot == nil else { return }
        guard !hasUnsavedSettings else {
            let msg = "请先保存或撤销未保存的工具设置，再启动受控浏览器。"
            failure = true
            message = msg
            accountFeedback[product] = msg
            return
        }
        guard Self.isValidLetterSlot(slot) else {
            let msg = "槽位标识无效，仅支持大写字母槽位（A、B、C…）。"
            failure = true
            message = msg
            setAccountNotice(product, msg, isError: true)
            return
        }

        let prodArg = product.accountProductArg
        let displayTitle: String = {
            switch product {
            case .claude: return "Claude"
            case .openAI: return "ChatGPT"
            case .antigravity: return "Antigravity"
            }
        }()
        var args = ["browser-launch", "--product", prodArg, "--slot", slot]
        if let cleanURL = url?.trimmingCharacters(in: .whitespacesAndNewlines), !cleanURL.isEmpty {
            args += ["--url", cleanURL]
        }
        args.append("--apply")

        busy = true
        failure = false
        lastBrowserLaunchAlreadyRunning = false
        launchingBrowserSlot = "\(product.rawValue):\(slot)"
        let progressMsg = "正在实时核验安全门禁并启动 \(displayTitle) 槽位 \(slot) 专属受控隔离浏览器…"
        message = progressMsg
        accountFeedback[product] = progressMsg

        var launchedOK = false
        do {
            let data: Data
            if isFixture && accountCommandFixture == nil {
                let simulated = [
                    "status": "ok",
                    "product": prodArg,
                    "slot": slot,
                    "message": "隔离预览：已在受控网关与槽位 \(slot) 独立容器中模拟启动 \(displayTitle) 受控浏览器。"
                ]
                data = try JSONSerialization.data(withJSONObject: simulated)
            } else {
                data = try await accountCommand(args)
            }
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = (try? JSONSerialization.jsonObject(with: checked) as? [String: Any]) ?? [:]
            lastBrowserLaunchAlreadyRunning = (raw["already_running"] as? Bool) == true
            let okMsg = (raw["message"] as? String)
                ?? "已在 PF 内核受控保护下启动 \(displayTitle) 槽位 \(slot) 专属隔离浏览器。"
            failure = false
            message = okMsg
            accountFeedback[product] = okMsg
            launchedOK = true
        } catch {
            let errMsg = error.localizedDescription
            failure = true
            message = errMsg
            accountFeedback[product] = errMsg
        }

        launchingBrowserSlot = nil
        busy = false

        if launchedOK {
            await refreshBackground()
            onConfigUpdated?()
        }
    }

    static let emergencyPfUnlockCommand = "sudo /bin/bash \"/Applications/Agent Watch.app/Contents/Resources/emergency-pf-unlock.sh\""

    /// Re-enable automatic guard and PF kernel lock through the authoritative config save path.
    @discardableResult
    func resumeGuardAndPfLock() async -> Bool {
        guard !busy, !releasingPfLock else { return false }
        settings[Setting.enabled.key] = true
        settings[Setting.guardEnabled.key] = true
        pfReleaseNotice = nil
        recomputeUnsavedSettings()
        await save()
        await refreshBackground(maximumAge: 0)
        reconcileCurrentEnvironmentGuardRow(pfArmed: !failure)
        if !failure && !isFixture {
            Task { @MainActor [weak self] in
                _ = await self?.detectCurrentEnvironment()
            }
        }
        return !failure
    }

    @discardableResult
    func refreshAdminHelperTrust() async -> Bool {
        guard !busy, !releasingPfLock else { return false }
        await perform(["services", "refresh-admin", "--apply"], refresh: false)
        await refreshBackground(maximumAge: 0)
        return !failure
    }

    /// Priority escape hatch that bypasses normal `busy` locks to disarm PF anchors,
    /// stop Managed Root TUN, pause `guard_enabled`, and restore account slot ownership.
    @discardableResult
    func emergencyReleasePfLock() async -> Bool {
        guard !releasingPfLock else { return false }
        releasingPfLock = true
        pfReleaseEpoch += 1
        defer { releasingPfLock = false }

        let applyLocalGuardPauseDraft = {
            self.settings[Setting.guardEnabled.key] = false
            self.savedSettings[Setting.guardEnabled.key] = false
            if var mvpn = self.settings["managed_vpn"] as? [String: Any] {
                mvpn["enabled"] = false
                self.settings["managed_vpn"] = mvpn
            }
            if var savedMvpn = self.savedSettings["managed_vpn"] as? [String: Any] {
                savedMvpn["enabled"] = false
                self.savedSettings["managed_vpn"] = savedMvpn
            }
            self.setupGuard = false
            self.recomputeUnsavedSettings()
        }

        if isFixture {
            applyLocalGuardPauseDraft()
            let msg = tr("已暂停自动守护、解除 PF 内核网络锁并归还所有账号槽位权限。")
            if !hasUnsavedSettings { failure = false }
            message = msg
            pfReleaseNotice = msg
            await refreshBackground(maximumAge: 0)
            onConfigUpdated?()
            return true
        }

        do {
            applyLocalGuardPauseDraft()
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["pf-release", "--apply"])
            }.value
            let raw = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            let status = (raw["status"] as? String) ?? "error"
            let msg = (raw["message"] as? String).map { tr($0) }
                ?? tr("已暂停自动守护并请求解除 PF 内核网络锁。")
            let ok = status == "ok"
            await reloadSavedConfig()
            applyLocalGuardPauseDraft()
            if !ok {
                failure = true
            } else if !hasUnsavedSettings {
                failure = false
            }
            message = msg
            pfReleaseNotice = msg
            reconcileCurrentEnvironmentGuardRow(pfArmed: false)
            await refreshBackground(maximumAge: 0)
            onConfigUpdated?()
            return ok
        } catch {
            let errMsg = error.localizedDescription
            failure = true
            message = errMsg
            pfReleaseNotice = errMsg
            return false
        }
    }

    /// Launches controlled `claude-cli`, `codex-cli`, or `antigravity-cli` (`agy`) inside the user's preferred macOS terminal
    /// AFTER mandatory preflight verification has passed.
    func launchControlledCLIInTerminal(_ product: MonitoredProduct, preferredTerminal: String) -> Result<String, Error> {
        let targetName: String
        let displayCLI: String
        switch product {
        case .claude:
            targetName = "claude-cli"
            displayCLI = "Claude Code CLI"
        case .openAI:
            targetName = "codex-cli"
            displayCLI = "Codex CLI"
        case .antigravity:
            targetName = "antigravity-cli"
            displayCLI = "Antigravity CLI (agy)"
        }
        if isFixture {
            let msg = "隔离预览：已通过预检并模拟在终端启动受控 \(displayCLI)。"
            accountFeedback[product] = msg
            return .success(msg)
        }
        guard let engineURL = Bundle.main.url(forResource: "watch-engine", withExtension: nil) else {
            return .failure(NSError(domain: "Switcher", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "未找到内置 watch-engine 组件，无法启动受控 CLI。"
            ]))
        }
        let escapedEngine = "'" + engineURL.path.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let isPfMode = (settings[Setting.networkBackend.key] as? String ?? Setting.networkBackend.fallback) == "pf_kernel"
        let pfReady = background?.services.first(where: { $0.id == "guard" })?.healthy == true
        let bannerText = isPfMode && pfReady
            ? "PF 内核双死锁已就绪 · 原生无沙箱正在启动"
            : (isPfMode ? "正在启动（PF 内核保护核验中）" : "正在启动受控会话")
        let shellCmd = "clear; printf '\\033[1;32m[Agent Watch]\\033[0m \(bannerText) \(displayCLI)...\\n\\n'; exec \(escapedEngine) launch --target \(targetName) --apply"

        let fileManager = FileManager.default
        let resolvedTerminal: String = {
            if preferredTerminal != "auto" { return preferredTerminal }
            if fileManager.fileExists(atPath: "/Applications/Ghostty.app") { return "ghostty" }
            if fileManager.fileExists(atPath: "/Applications/iTerm.app") { return "iterm" }
            return "terminal"
        }()

        do {
            if resolvedTerminal == "ghostty", fileManager.fileExists(atPath: "/Applications/Ghostty.app") {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                proc.arguments = ["-na", "/Applications/Ghostty.app", "--args", "-e", "/bin/zsh", "-lc", shellCmd]
                try proc.run()
                let msg = "已在 Ghostty 中启动受控 \(displayCLI)。"
                accountFeedback[product] = msg
                return .success(msg)
            }
            // Write a 0700 launcher `.command` script in temporary user cache and open with Terminal / iTerm
            let tmpDir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
                .appendingPathComponent("agent-watch-cli", isDirectory: true)
            try fileManager.createDirectory(at: tmpDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let scriptURL = tmpDir.appendingPathComponent("launch-\(targetName).command")
            let content = "#!/bin/zsh\n\(shellCmd)\n"
            try content.write(to: scriptURL, atomically: true, encoding: .utf8)
            try fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptURL.path)

            let openProc = Process()
            openProc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
            if resolvedTerminal == "iterm", fileManager.fileExists(atPath: "/Applications/iTerm.app") {
                openProc.arguments = ["-a", "/Applications/iTerm.app", scriptURL.path]
                try openProc.run()
                let msg = "已在 iTerm2 中启动受控 \(displayCLI)。"
                accountFeedback[product] = msg
                return .success(msg)
            } else {
                openProc.arguments = ["-a", "/System/Applications/Utilities/Terminal.app", scriptURL.path]
                try openProc.run()
                let msg = "已在 macOS 终端中启动受控 \(displayCLI)。"
                accountFeedback[product] = msg
                return .success(msg)
            }
        } catch {
            return .failure(error)
        }
    }

    func launchControlledAntigravityDesktopClient(_ client: String) async -> Result<String, Error> {
        let isIDE = (client == "antigravity_ide")
        let targetName = isIDE ? "antigravity-ide" : "antigravity-desktop"
        let displayName = isIDE ? "Antigravity IDE" : "Antigravity"
        var args = ["launch", "--target", targetName]
        if let info = antigravityAccounts?.clientInfo(client),
           info.is_custom_path {
            let rawPath = info.resolved_path.trimmingCharacters(in: .whitespacesAndNewlines)
            if let appRange = rawPath.range(of: ".app") {
                let bundlePath = String(rawPath[..<appRange.upperBound])
                args += ["--target-bundle", bundlePath]
            }
        }
        args.append("--apply")
        await perform(args, refresh: false)
        if failure {
            let errText = message.isEmpty ? "受控启动 \(displayName) 未通过安全门禁核验。" : message
            antigravityFeedback = errText
            accountFeedback[.antigravity] = errText
            return .failure(NSError(domain: "Switcher", code: 2, userInfo: [NSLocalizedDescriptionKey: errText]))
        }
        let isPfMode = (settings[Setting.networkBackend.key] as? String ?? Setting.networkBackend.fallback) == "pf_kernel"
        let fallbackOk = isPfMode
            ? "已在 PF 内核原生无沙箱保护下启动 \(displayName)。"
            : "已在 PF 内核原生保护下启动 \(displayName)。"
        let okMsg = message.isEmpty ? fallbackOk : message
        antigravityFeedback = okMsg
        accountFeedback[.antigravity] = okMsg
        return .success(okMsg)
    }

    private var lastClaudeAccountsReadAt: Date? = nil
    private var lastChatGPTAccountsReadAt: Date? = nil
    private var lastAntigravityAccountsReadAt: Date? = nil
    private var claudeAccountsRefreshTask: Task<Void, Never>? = nil
    private var chatGPTAccountsRefreshTask: Task<Void, Never>? = nil
    private var antigravityAccountsRefreshTask: Task<Void, Never>? = nil

    func refreshClaudeAccounts(maxAge: TimeInterval = 0) async {
        guard !isFixture else { return }
        if maxAge > 0, accounts != nil,
           let last = lastClaudeAccountsReadAt,
           Date().timeIntervalSince(last) < maxAge {
            return
        }
        if let existing = claudeAccountsRefreshTask {
            await existing.value
            return
        }
        guard !busy else { return }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.claudeAccountsRefreshTask = nil }
            do {
                let data = try await Task.detached {
                    try SwitcherCommandRunner.run(["status"])
                }.value
                guard !Task.isCancelled, !self.busy else { return }
                try self.consumeStatus(data)
                self.loaded = true
                self.lastClaudeAccountsReadAt = Date()
            } catch {}
        }
        claudeAccountsRefreshTask = task
        await task.value
    }

    func refreshChatGPTAccounts(maxAge: TimeInterval = 0) async {
        guard !isFixture, switchingChatGPTSlot == nil else { return }
        if maxAge > 0, chatGPTAccounts != nil,
           let last = lastChatGPTAccountsReadAt,
           Date().timeIntervalSince(last) < maxAge {
            return
        }
        if let statusTask = claudeAccountsRefreshTask {
            await statusTask.value
            if chatGPTAccounts != nil,
               let last = lastChatGPTAccountsReadAt,
               Date().timeIntervalSince(last) < max(maxAge, 2.0) {
                return
            }
        }
        if let existing = chatGPTAccountsRefreshTask {
            await existing.value
            return
        }
        guard loaded, !busy, switchingChatGPTSlot == nil else { return }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.chatGPTAccountsRefreshTask = nil }
            await self.readChatGPTAccounts()
        }
        chatGPTAccountsRefreshTask = task
        await task.value
    }

    func refreshAntigravityAccounts(maxAge: TimeInterval = 0) async {
        guard !isFixture, switchingAntigravityAccountID == nil else { return }
        if maxAge > 0, antigravityAccounts != nil,
           let last = lastAntigravityAccountsReadAt,
           Date().timeIntervalSince(last) < maxAge {
            return
        }
        if let existing = antigravityAccountsRefreshTask {
            await existing.value
            return
        }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.antigravityAccountsRefreshTask = nil }
            await self.readAntigravityAccounts()
        }
        antigravityAccountsRefreshTask = task
        await task.value
    }

    func refreshLocalizedReceiptsAfterLanguageChange() async {
        guard !isFixture, !busy else { return }
        async let claude: Void = refreshClaudeAccounts(maxAge: 0)
        async let antigravity: Void = refreshAntigravityAccounts(maxAge: 0)
        _ = await (claude, antigravity)
    }

    func readAntigravityAccounts(online: Bool = false) async {
        antigravityAccountRevision &+= 1
        let revision = antigravityAccountRevision
        let cmdArgs = online
            ? ["account", "status", "--product", "antigravity", "--online"]
            : ["account", "status", "--product", "antigravity"]
        do {
            let data = try await Task.detached {
                try SwitcherCommandRunner.run(cmdArgs)
            }.value
            guard !Task.isCancelled, revision == antigravityAccountRevision else { return }
            consumeAntigravityAccounts(try JSONSerialization.jsonObject(with: data), bumpRevision: false)
        } catch {
            guard !Task.isCancelled, revision == antigravityAccountRevision else { return }
            antigravityAccountsError = error.localizedDescription
        }
    }

    func consumeAntigravityAccounts(_ value: Any?, bumpRevision: Bool = true) {
        if bumpRevision {
            antigravityAccountRevision &+= 1
        }
        guard let object = value as? [String: Any] else { return }
        if object["product"] as? String == "antigravity",
           let data = try? JSONSerialization.data(withJSONObject: object),
           let state = try? JSONDecoder().decode(AntigravityAccountState.self, from: data) {
            lastAntigravityAccountsReadAt = Date()
            if antigravityAccounts != state {
                antigravityAccounts = state
            }
            if antigravityAccountsError != nil {
                antigravityAccountsError = nil
            }
        } else if let err = object["error"] as? String {
            if antigravityAccountsError != err {
                antigravityAccountsError = err
            }
        }
    }

    func saveCurrentAntigravityAccount() async -> Result<String, Error> {
        do {
            let data = try await accountCommand(["account", "save", "--product", "antigravity", "--apply"])
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            consumeAntigravityAccounts(raw)
            let msg = (raw["message"] as? String) ?? "已保存本机当前登录的 Antigravity 账号。"
            antigravityFeedback = msg
            return .success(msg)
        } catch {
            antigravityFeedback = error.localizedDescription
            return .failure(error)
        }
    }

    func importAntigravityFromCockpit() async -> Result<String, Error> {
        do {
            let data = try await accountCommand(["account", "import", "--product", "antigravity", "--apply"])
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            consumeAntigravityAccounts(raw)
            let msg = (raw["message"] as? String) ?? "已从 Cockpit Tools 导入 Antigravity 账号库。"
            antigravityFeedback = msg
            return .success(msg)
        } catch {
            antigravityFeedback = error.localizedDescription
            return .failure(error)
        }
    }

    func importAntigravityTokenJSON(rawJSON: String, email: String?, notes: String?) async -> Result<String, Error> {
        do {
            var payload: [String: Any] = ["raw_token_json": rawJSON]
            if let email = email?.trimmingCharacters(in: .whitespacesAndNewlines), !email.isEmpty {
                payload["email"] = email
            }
            if let notes = notes?.trimmingCharacters(in: .whitespacesAndNewlines), !notes.isEmpty {
                payload["notes"] = notes
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(
                ["account", "save", "new", "--product", "antigravity", "--apply"],
                input: body
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            consumeAntigravityAccounts(raw)
            let msg = (raw["message"] as? String) ?? "已导入 Antigravity 账号。"
            antigravityFeedback = msg
            return .success(msg)
        } catch {
            return .failure(error)
        }
    }

    func importChatGPTAuthJSON(
        preferredSlot: String,
        rawJSON: String,
        email: String? = nil
    ) async -> Result<String, Error> {
        let targetSlot = Self.isValidLetterSlot(preferredSlot) ? preferredSlot : "A"
        if isFixture && accountCommandFixture == nil {
            let msg = "隔离预览：已从 JSON 模拟导入 ChatGPT 账号至空闲槽位 \(targetSlot)。"
            accountFeedback[.openAI] = msg
            return .success(msg)
        }
        do {
            var payload: [String: Any] = ["raw_auth_json": rawJSON]
            if let email = email?.trimmingCharacters(in: .whitespacesAndNewlines), !email.isEmpty {
                payload["email"] = email
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(
                ["account", "save", targetSlot, "--product", "chatgpt", "--apply"],
                input: body
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            let msg = (raw["message"] as? String) ?? "已从 JSON 导入 ChatGPT 账号。"
            accountFeedback[.openAI] = msg
            if !isFixture {
                await readChatGPTAccounts()
            }
            return .success(msg)
        } catch {
            return .failure(error)
        }
    }

    func updateAntigravityAccountNotes(
        accountID: String,
        notes: String,
        planType: String? = nil
    ) async -> Result<String, Error> {
        do {
            var payload: [String: Any] = [
                "metadata_only": true,
                "notes": notes
            ]
            if let planType {
                payload["plan_type"] = planType
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(
                ["account", "save", accountID, "--product", "antigravity", "--apply"],
                input: body
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            consumeAntigravityAccounts(raw)
            let msg = "已更新账号备注与套餐标签。"
            antigravityFeedback = msg
            return .success(msg)
        } catch {
            return .failure(error)
        }
    }

    func saveAntigravityClientPath(client: String, path: String?) async -> Result<String, Error> {
        do {
            let key = client == "cli" ? "antigravity_cli" : client
            let pathsMap: [String: Any] = [key: path ?? ""]
            let payload: [String: Any] = [
                "only_paths": true,
                "client_paths": pathsMap
            ]
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(
                ["account", "save", "--product", "antigravity", "--apply"],
                input: body
            )
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            consumeAntigravityAccounts(raw)
            return .success("已更新客户端启动路径。")
        } catch {
            return .failure(error)
        }
    }

    func switchOrLaunchAntigravity(
        accountID: String,
        client: String,
        launch: Bool,
        hotReload: Bool,
        isolatedCLI: Bool,
        copyOnly: Bool,
        workingDir: String?,
        terminal: String?,
        customCommand: String?,
        clientPath: String?
    ) async -> Result<(message: String, copiedCommand: String?), Error> {
        guard switchingAntigravityAccountID == nil else {
            return .failure(NSError(domain: "Switcher", code: 1, userInfo: [NSLocalizedDescriptionKey: "正在执行另一项 Antigravity 切号操作，请稍候。"]))
        }
        switchingAntigravityAccountID = accountID
        defer { switchingAntigravityAccountID = nil }
        do {
            let canonicalClient: String = {
                let trimmed = client.trimmingCharacters(in: .whitespacesAndNewlines)
                if let ag = GeneratedPolicyCatalog.agents.first(where: { $0.id == "antigravity" }),
                   let matched = ag.clients.first(where: {
                       $0.clientId.caseInsensitiveCompare(trimmed) == .orderedSame
                       || $0.aliases.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame })
                   }) {
                    return matched.clientId
                }
                return trimmed
            }()
            var args = ["account", "switch", accountID, "--product", "antigravity", "--client", canonicalClient, "--apply"]
            if !launch && !copyOnly {
                args.append("--no-launch")
            }
            if hotReload {
                args.append("--hot-reload")
            }
            if isolatedCLI {
                args.append("--isolated-cli")
            }
            if copyOnly {
                args.append("--copy-only")
            }
            var payload: [String: Any] = ["hot_reload": hotReload]
            if let wd = workingDir?.trimmingCharacters(in: .whitespacesAndNewlines), !wd.isEmpty {
                payload["working_dir"] = wd
            }
            if let term = terminal?.trimmingCharacters(in: .whitespacesAndNewlines), !term.isEmpty {
                payload["terminal"] = term
            }
            if let cmd = customCommand?.trimmingCharacters(in: .whitespacesAndNewlines), !cmd.isEmpty {
                payload["custom_command"] = cmd
            }
            if let cp = clientPath?.trimmingCharacters(in: .whitespacesAndNewlines), !cp.isEmpty {
                payload["client_path"] = cp
            }
            let body = try JSONSerialization.data(withJSONObject: payload)
            let data = try await accountCommand(args, input: body)
            let checked = try DesktopAccountCapture.checkedReceipt(data)
            let raw = try JSONSerialization.jsonObject(with: checked) as? [String: Any] ?? [:]
            consumeAntigravityAccounts(raw)
            let msg = Self.accountActionMessage(raw, fallback: "已完成 Antigravity 切号操作。")
            let copied = raw["copied_command"] as? String
            antigravityFeedback = msg
            accountFeedback[.antigravity] = msg
            return .success((msg, copied))
        } catch {
            let errMsg = error.localizedDescription
            antigravityFeedback = errMsg
            accountFeedback[.antigravity] = errMsg
            return .failure(error)
        }
    }

    func checkAntigravityHealth() async -> ProductHealthReport? {
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["account", "check", "--product", "antigravity"])
            }.value
            return try JSONDecoder().decode(ProductHealthReport.self, from: data)
        } catch {
            return nil
        }
    }

    func checkAntigravityPassport(accountID: String) async -> SlotPassportCheckResponse? {
        let envGeo = currentEnvironment?.display_facts?.online?.geo
        let envIP = currentEnvironment?.egress_reference?.ip ?? envGeo?.ip
        do {
            var extra: [String: Any] = [:]
            if let ip = envIP, !ip.isEmpty { extra["ip"] = ip }
            if let cc = currentEnvironment?.egress_reference?.country ?? envGeo?.country, !cc.isEmpty {
                extra["country"] = cc
            }
            let body = extra.isEmpty ? nil : try? JSONSerialization.data(withJSONObject: extra)
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(
                    ["account", "check-slot", accountID, "--product", "antigravity"],
                    input: body
                )
            }.value
            return try JSONDecoder().decode(SlotPassportCheckResponse.self, from: data)
        } catch {
            return nil
        }
    }

    private func readChatGPTAccounts() async {
        chatGPTAccountRevision += 1
        let revision = chatGPTAccountRevision
        do {
            let data = try await Task.detached { try SwitcherCommandRunner.run(["account", "status", "--product", "chatgpt"]) }.value
            guard !Task.isCancelled, revision == chatGPTAccountRevision else { return }
            consumeChatGPTAccounts(try JSONSerialization.jsonObject(with: data))
        } catch {
            guard !Task.isCancelled, revision == chatGPTAccountRevision else { return }
            consumeChatGPTAccounts(["error": error.localizedDescription])
        }
    }

    func consumeChatGPTAccounts(_ value: Any?) {
        let object = value as? [String: Any]
        if object?["product"] as? String == "chatgpt", let object,
           let data = try? JSONSerialization.data(withJSONObject: object),
           var state = try? JSONDecoder().decode(SwitcherAccountState.self, from: data),
           !state.accounts.isEmpty,
           state.accounts.map(\.id).allSatisfy({ Self.isValidLetterSlot($0) }),
           Set(state.accounts.map(\.id)).count == state.accounts.count,
           state.accounts.filter(\.current).map(\.id) == (state.current.map { [$0] } ?? []),
           state.selected.map({ sel in state.accounts.contains(where: { $0.id == sel }) }) ?? true {
            if state.login_checked != true, let previous = chatGPTAccounts {
                let prevByID = Dictionary(previous.accounts.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
                for index in state.accounts.indices {
                    guard let prev = prevByID[state.accounts[index].id],
                          state.accounts[index].stored == prev.stored,
                          state.accounts[index].profile_state == prev.profile_state,
                          state.accounts[index].account_label == prev.account_label else { continue }
                    state.accounts[index].login_state = prev.login_state
                }
            }
            lastChatGPTAccountsReadAt = Date()
            if chatGPTAccounts != state {
                chatGPTAccounts = state
            }
            if chatGPTAccountsError != nil {
                chatGPTAccountsError = nil
            }
            if let version = state.app_version, !version.isEmpty, chatgptVersion != version { chatgptVersion = version }
            if let build = state.build_version, !build.isEmpty, chatgptBuild != build { chatgptBuild = build }
        } else {
            if chatGPTAccounts != nil { chatGPTAccounts = nil }
            let nextErr = object?["error"] as? String
            if chatGPTAccountsError != nextErr { chatGPTAccountsError = nextErr }
        }
    }

    func perform(_ args: [String], input: Data? = nil, refresh: Bool = true, setupProgress: SetupProgressObserver? = nil) async {
        guard !busy else { return }
        let startReleaseEpoch = pfReleaseEpoch
        let mutatesGuardPolicy = args.starts(with: ["config", "set"])
            || args.starts(with: ["protection", "apply"])
            || args.starts(with: ["setup", "apply"])
        let enforceEmergencyReleasePauseInMemory = {
            self.settings[Setting.guardEnabled.key] = false
            self.savedSettings[Setting.guardEnabled.key] = false
            if var mvpn = self.settings["managed_vpn"] as? [String: Any] {
                mvpn["enabled"] = false
                self.settings["managed_vpn"] = mvpn
            }
            if var savedMvpn = self.savedSettings["managed_vpn"] as? [String: Any] {
                savedMvpn["enabled"] = false
                self.savedSettings["managed_vpn"] = savedMvpn
            }
            self.setupGuard = false
            self.recomputeUnsavedSettings()
        }
        if mutatesGuardPolicy && releasingPfLock {
            enforceEmergencyReleasePauseInMemory()
            return
        }
        if args.starts(with: ["account", "switch"]) || args.starts(with: ["account", "reconcile"]) || args.starts(with: ["account", "sync-legacy"]) || args.starts(with: ["account", "recover"]) || (args.starts(with: ["account", "import"]) && args.contains("--apply")) {
            forgetManualAccount(args.contains("chatgpt") ? .openAI : .claude)
        }
        busy = true
        let activityToken = beginActivity("等待环境读取结束…")
        defer {
            busy = false
            waitingForEnvironmentRead = false
            endActivity(activityToken)
        }
        guard await yieldEnvironmentReadForUserAction() else {
            failure = true
            let text = "环境读取未在限定时间内结束，未执行此操作。请稍后重试。"
            if args.first == "checkdetail" {
                auditOperationMessage = text; message = ""
            } else {
                message = text
            }
            return
        }
        if mutatesGuardPolicy && (releasingPfLock || pfReleaseEpoch != startReleaseEpoch) {
            enforceEmergencyReleasePauseInMemory()
            return
        }
        updateActivity(args.first == "checkdetail" ? "按已接受策略检查启动条件…" : "正在核对并完成操作…", token: activityToken)
        do {
            if isFixture && (args.starts(with: ["config", "set"]) || args.starts(with: ["config", "vpn-expectation-save"])) {
                guard let input else { throw NSError(domain: "Switcher", code: 8) }
                let vpnOnly = args.starts(with: ["config", "vpn-expectation-save"])
                var raw: [String: Any]
                if let configurationCommandFixture {
                    let data = try await configurationCommandFixture(args, input)
                    raw = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
                } else {
                    let submitted = try JSONSerialization.jsonObject(with: input) as? [String: Any] ?? [:]
                    var result = vpnOnly ? savedSettings : submitted
                    if vpnOnly {
                        result["vpn_expectation"] = submitted
                        for key in Self.vpnSharedKeys { result[key] = submitted[key] }
                    }
                    raw = ["status": "ok", "config": result, "policy_sync_state": "pending_apply"]
                }
                failure = raw["status"] as? String != "ok" || raw["config"] as? [String: Any] == nil
                message = raw["message"] as? String ?? (failure ? "配置保存失败，草稿已保留。" : "隔离配置保存回执。")
                if !failure {
                    if mutatesGuardPolicy && (releasingPfLock || pfReleaseEpoch != startReleaseEpoch),
                       var cfg = raw["config"] as? [String: Any] {
                        cfg[Setting.guardEnabled.key] = false
                        if var mvpn = cfg["managed_vpn"] as? [String: Any] {
                            mvpn["enabled"] = false
                            cfg["managed_vpn"] = mvpn
                        }
                        raw["config"] = cfg
                    }
                    acceptConfigurationSave(raw, vpnOnly: vpnOnly)
                    if mutatesGuardPolicy && (releasingPfLock || pfReleaseEpoch != startReleaseEpoch) {
                        enforceEmergencyReleasePauseInMemory()
                    }
                }
            } else if isFixture {
                if args.first == "checkdetail" {
                    audit = Self.fixtureAudit()
                    auditOperationMessage = audit?.message ?? ""
                    message = ""
                }
                else if args == ["protection", "preview"], let change = protectionChanges?.first {
                    plan = .init(id: "fixture-protection", actions: [.init(id: "guard", title: "修改后台开关（模拟）", scope: "watch", detail: "\(settings[change.key] as? Bool == true ? "开启" : "关闭") → \(change.value ? "开启" : "关闭")；原版保镖保留")])
                }
                else if args == ["repair"] || args.first == "set-region" {
                    plan = .init(
                        id: "fixture-plan",
                        actions: [.init(id: "timezone", title: "设置时区（模拟）", scope: "administrator", detail: "Asia/Tokyo → Europe/London")],
                        target_summary: args.first == "set-region"
                            ? .init(mode: args.contains("--country") ? "manual" : "egress", country: "GB", timezone: "Europe/London", locale: "en_GB", ip: "57.129.160.113", sync_system: !args.contains("--no-system-sync"))
                            : nil
                    )
                }
                else if fullInitializationFixture && args.starts(with: ["setup", "apply"]) {
                    settings[Setting.enabled.key] = setupEnablePolicy
                    settings[Setting.guardEnabled.key] = (releasingPfLock || pfReleaseEpoch != startReleaseEpoch) ? false : setupGuard
                    settings[Setting.timezoneWatchdog.key] = setupWatchdog
                    settings[Setting.autoUpdate.key] = setupUpdater
                    savedSettings = settings; hasUnsavedSettings = false; fixtureInitialized = true
                    if releasingPfLock || pfReleaseEpoch != startReleaseEpoch {
                        enforceEmergencyReleasePauseInMemory()
                    }
                }
                else if args.starts(with: ["protection", "apply"]), let protectionChanges {
                    for (key, value) in protectionChanges { settings[key] = value }
                    if protectionChanges[Setting.guardEnabled.key] == true { settings[Setting.enabled.key] = true }
                    savedSettings = settings
                    if releasingPfLock || pfReleaseEpoch != startReleaseEpoch {
                        enforceEmergencyReleasePauseInMemory()
                    }
                }
                else if args.first == "logs" { operationLog = "隔离记录：没有访问真实操作日志。" }
                else if args.starts(with: ["account", "prune-cli"]) {
                    let targetProduct: MonitoredProduct = Self.explicitProductArg(in: args) == "chatgpt" ? .openAI : .claude
                    pruneCLIMessages[targetProduct] = "隔离预览：未删除真实 CLI 旧版本目录。"
                }
                else if args.starts(with: ["account", "switch"]), args.count > 2 {
                    let prodArg = Self.explicitProductArg(in: args)
                    if prodArg == "chatgpt", let previous = chatGPTAccounts {
                        chatGPTAccounts = .init(current: args[2], recovery_required: false, accounts: previous.accounts.map {
                            .init(id: $0.id, stored: $0.stored || $0.id == args[2], current: $0.id == args[2],
                                  login_state: $0.id == args[2] && $0.login_state == "uninitialized" ? "signed_out" : $0.login_state,
                                  profile_state: $0.id == args[2] ? "present" : $0.profile_state)
                        }, detail: previous.detail, selected: args[2], login_checked: previous.login_checked)
                    } else if prodArg == "claude" {
                        accounts = .init(current: args[2], recovery_required: false, accounts: Self.validAccountSlots.map {
                            .init(id: $0, stored: true, current: $0 == args[2])
                        }, detail: "隔离模拟账号")
                    }
                }
                if args.first != "checkdetail" { message = "隔离预览：未访问真实账号、未联网、未执行系统或进程操作。" }
                failure = false
            } else {
                let channel: SetupProgressReader?
                if Self.streamsPhases(args) {
                    channel = SetupProgressReader { [weak self] phase, stream in
                        Task { @MainActor in
                            guard let self, stream.isActive, self.busy, self.activityGeneration == activityToken else { return }
                            self.updateActivity(phase.detail, token: activityToken)
                            if let stage = phase.launchStage { self.activityStage = stage }
                            setupProgress?(phase)
                        }
                    }
                } else { channel = setupProgress.map { observer in
                    SetupProgressReader { [weak self] phase, stream in
                        Task { @MainActor in
                            guard let self, stream.isActive, self.busy, self.activityGeneration == activityToken else { return }
                            self.updateActivity(phase.detail, token: activityToken)
                            observer(phase)
                        }
                    }
                } }
                defer { channel?.finish() }
                let data = try await Task.detached {
                    try SwitcherCommandRunner.run(args, input: input, setupProgress: channel)
                }.value
                let raw = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
                let status = raw["status"] as? String ?? ""
                failure = ["error", "partial"].contains(status)
                if args.starts(with: ["account", "switch"]), let reqProd = Self.explicitProductArg(in: args), !failure {
                    let respProd = (raw["agent_id"] as? String) ?? (raw["product"] as? String)
                    let respSlot = (raw["account"] as? String) ?? (raw["slot"] as? String)
                    if reqProd == "chatgpt" {
                        guard status == "ok", respProd == "chatgpt", respSlot == args[2] else {
                            throw NSError(domain: "Switcher", code: 9, userInfo: [NSLocalizedDescriptionKey: "未取得目标 ChatGPT 账号的切换回执。"])
                        }
                    } else if let respProd, respProd != reqProd {
                        throw NSError(domain: "Switcher", code: 9, userInfo: [NSLocalizedDescriptionKey: "账号切换回执所属产品 (\(respProd)) 与请求目标 (\(reqProd)) 不一致。"])
                    }
                }
                var auditDecoded = false
                if let value = try? JSONDecoder().decode(EnvironmentAuditReceipt.self, from: data) {
                    audit = value
                    auditOperationMessage = value.message
                    message = ""
                    failure = !value.ready
                    auditDecoded = true
                } else if let value = try? JSONDecoder().decode(SwitcherRepairPlan.self, from: data), !args.contains("--apply") {
                    plan = value; message = value.actions.isEmpty ? "没有需要应用的修复项。" : "请核对变更列表后再应用。"
                } else {
                    message = Self.resolveOperationMessage(raw: raw, args: args, status: status, failure: failure)
                    if args.starts(with: ["account", "import"]), !args.contains("--apply") {
                        let found = (raw["accounts"] as? [String] ?? []).joined(separator: "、")
                        let config = raw["settings"] as? [String: String] ?? [:]
                        message = "旧版存档：" + (found.isEmpty ? "无" : found) + "\n"
                            + ["proxy_mode", "country", "timezone", "locale"].compactMap { key in config[key].map { key + " = " + $0 } }.joined(separator: "\n")
                            + "\n仅预览，尚未导入或停用旧后台。"
                    }
                    if args.starts(with: ["account", "prune-cli"]) {
                        let prodArg = Self.explicitProductArg(in: args)
                        let targetProduct: MonitoredProduct = prodArg == "antigravity"
                            ? .antigravity
                            : (prodArg == "chatgpt" ? .openAI : .claude)
                        pruneCLIMessages[targetProduct] = message
                    }
                    if args.count >= 2, args[0] == "protection", args[1] == "preview", !failure {
                        failure = true
                        message = "预览回执未能识别为变更计划，未生成变更列表。请重新预览；若仍然如此，请查看操作记录。"
                    }
                    if args.first == "checkdetail", !auditDecoded {
                        failure = true
                        message = "启动条件回执无法识别（后台版本可能不匹配），本轮未更新启动预检结论。请重新检测；若仍然如此，请查看操作记录。"
                    }
                }
                if args.first == "logs" { operationLog = raw["message"] as? String ?? "暂无操作记录" }
                if args.first == "update", !args.contains("--install-staged"),
                   var decoded = try? JSONDecoder().decode(UpdateStatusReceipt.self, from: data) {
                    if decoded.release_notes == nil, decoded.version == updateStatus?.version {
                        decoded.release_notes = updateStatus?.release_notes
                    }
                    if decoded.archive_size == nil, decoded.version == updateStatus?.version {
                        decoded.archive_size = updateStatus?.archive_size
                    }
                    updateStatus = decoded
                }
                let releaseIntervened = mutatesGuardPolicy && (releasingPfLock || pfReleaseEpoch != startReleaseEpoch)
                if releaseIntervened {
                    _ = try? await Task.detached(priority: .userInitiated) {
                        try SwitcherCommandRunner.run(["pf-release", "--apply"])
                    }.value
                }
                if (args.starts(with: ["config", "set"]) || args.starts(with: ["config", "vpn-expectation-save"])) && !failure {
                    guard var cfg = raw["config"] as? [String: Any] else {
                        throw NSError(domain: "Switcher", code: 8, userInfo: [NSLocalizedDescriptionKey:
                            "保存回执缺少配置，未确认保存成功；草稿已保留。"])
                    }
                    var nextRaw = raw
                    if releaseIntervened {
                        cfg[Setting.guardEnabled.key] = false
                        if var mvpn = cfg["managed_vpn"] as? [String: Any] {
                            mvpn["enabled"] = false
                            cfg["managed_vpn"] = mvpn
                        }
                        nextRaw["config"] = cfg
                    }
                    acceptConfigurationSave(nextRaw, vpnOnly: args.starts(with: ["config", "vpn-expectation-save"]))
                }
                if releaseIntervened {
                    enforceEmergencyReleasePauseInMemory()
                }
                if refresh && !(args.first == "config" && failure) {
                    setupProgress?(.verifySettings)
                    let state = try await Task.detached { try SwitcherCommandRunner.run(["status"]) }.value
                    try consumeStatus(state)
                    if releaseIntervened {
                        enforceEmergencyReleasePauseInMemory()
                    }
                }
            }
        } catch {
            if args.first == "checkdetail" {
                auditOperationMessage = error.localizedDescription
                message = ""
            } else {
                message = error.localizedDescription
            }
            failure = true
        }
        if let id = switchingChatGPTSlot, args.starts(with: ["account", "switch", id]), args.contains("chatgpt") {
            if !isFixture { await readChatGPTAccounts() }
            if !failure {
                let selected = chatGPTAccounts?.selected ?? chatGPTAccounts?.current
                let current = chatGPTAccounts?.current
                if selected != id || (current != nil && current != id) {
                    failure = true
                    message = "未能从桌面状态核实已选择账号 \(id)。请查看账号卡上的回读结果。"
                }
            }
        }
    }
    static func formattedVersion(_ version: String, build: String) -> String {
        let v = version.trimmingCharacters(in: .whitespacesAndNewlines)
        let b = build.trimmingCharacters(in: .whitespacesAndNewlines)
        if v.isEmpty && b.isEmpty { return "" }
        if b.isEmpty || b == v { return v }
        if v.isEmpty { return b }
        return "\(v) (\(b))"
    }
    static func resolveOperationMessage(raw: [String: Any], args: [String], status: String, failure: Bool) -> String {
        if let rawMessage = raw["message"] as? String {
            let trimmed = rawMessage.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return Self.accountActionMessage(raw, fallback: trimmed) }
        }
        if args.starts(with: ["account", "switch"]), status == "ok" {
            return Self.accountActionMessage(raw, fallback: "账号切换已完成。")
        }
        if failure { return "操作部分完成，请查看变更记录。" }
        if status == "available" { return "发现新版本；完整应用更新应在退出界面后执行。" }
        if args.first == "launch" && status == "ok" {
            return "启动检查通过并已请求打开 \(launchDisplayName(args))。实际运行与联网状态以通道回执为准。"
        }
        return "操作已完成。"
    }
    private static func explicitProductArg(in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: "--product"), idx + 1 < args.count else {
            return nil
        }
        return args[idx + 1]
    }
    private static func launchDisplayName(_ args: [String]) -> String {
        guard let index = args.firstIndex(of: "--target"), args.indices.contains(index + 1) else { return "Claude" }
        switch args[index + 1] {
        case "chatgpt-desktop": return "ChatGPT"
        case "codex-desktop", "codex-cli": return "Codex"
        case "antigravity-desktop": return "Antigravity"
        case "antigravity-ide": return "Antigravity IDE"
        case "antigravity-cli": return "Antigravity CLI (agy)"
        default: return "Claude"
        }
    }
    private func consumeStatus(_ data: Data) throws {
        let raw = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        if raw["status"] as? String == "error" {
            throw NSError(domain: "Switcher", code: 4,
                          userInfo: [NSLocalizedDescriptionKey: raw["message"] as? String ?? "读取未完成"])
        }
        let incoming = raw["config"] as? [String: Any] ?? [:]
        legacyOpenAIForceReview = raw["legacy_openai_force_review"] as? [String] ?? []
        savedSettings = incoming
        decodeAndAcceptPolicyMatrix(raw["policy_matrix"], fallbackSettings: incoming)
        if let syncState = raw["policy_sync_state"] as? String {
            policySyncState = PolicySyncState(rawValue: syncState) ?? .pendingApply
        }
        if !hasUnsavedSettings {
            settings = incoming
            pendingOpenAIForceKeys.removeAll()
            syncVpnExpectationDraftFromSaved()
        } else {
            for key in Self.externalOwnedConfigKeys {
                if let val = incoming[key] {
                    settings[key] = val
                } else {
                    settings.removeValue(forKey: key)
                }
            }
            if !hasUnsavedVpnExpectationChanges {
                syncVpnExpectationDraftFromSaved()
            }
        }
        recomputeUnsavedSettings()
        claudeVersion = raw["claude_version"] as? String ?? ""
        claudeBuild = raw["claude_build"] as? String ?? ""
        chatgptVersion = raw["chatgpt_version"] as? String ?? ""
        chatgptBuild = raw["chatgpt_build"] as? String ?? ""
        if let object = raw["ai_versions"], !(object is NSNull),
           let encoded = try? JSONSerialization.data(withJSONObject: object),
           let decoded = try? JSONDecoder().decode(AIVersionsReceipt.self, from: encoded) {
            aiVersions = decoded
            if claudeVersion.isEmpty { claudeVersion = decoded.claude.desktop.selected_version }
            if claudeBuild.isEmpty { claudeBuild = decoded.claude.desktop.selected_build }
            if chatgptVersion.isEmpty { chatgptVersion = decoded.chatgpt.desktop.selected_version }
            if chatgptBuild.isEmpty { chatgptBuild = decoded.chatgpt.desktop.selected_build }
        } else {
            aiVersions = nil
        }
        proxyGroups = raw["proxy_groups"] as? [String] ?? []
        updateRecoveryRequired = raw["update_recovery_required"] as? Bool ?? false
        if let object = raw["update_status"], !(object is NSNull),
           let encoded = try? JSONSerialization.data(withJSONObject: object),
           let decoded = try? JSONDecoder().decode(UpdateStatusReceipt.self, from: encoded) {
            updateStatus = decoded
        } else {
            updateStatus = nil
        }
        setupRecoveryRequired = raw["setup_recovery_required"] as? Bool ?? false
        setupGuard = isOn(Setting.guardEnabled)
        setupWatchdog = isOn(Setting.timezoneWatchdog)
        setupUpdater = isOn(Setting.autoUpdate)
        setupEnablePolicy = isOn(Setting.enabled)
        if let object = raw["service_status"] {
            publishBackground(try JSONDecoder().decode(BackgroundServiceReceipt.self, from: JSONSerialization.data(withJSONObject: object)))
        }
        if let object = raw["accounts"], !(object is NSNull) {
            accounts = try JSONDecoder().decode(SwitcherAccountState.self, from: JSONSerialization.data(withJSONObject: object))
            lastClaudeAccountsReadAt = Date()
        }
        consumeChatGPTAccounts(raw["chatgpt_accounts"])
        if let object = raw["audit"], !(object is NSNull) {
            audit = try JSONDecoder().decode(EnvironmentAuditReceipt.self, from: JSONSerialization.data(withJSONObject: object))
        }
    }
    static func fixtureAudit() -> EnvironmentAuditReceipt {
        let names = ["代理内核", "TUN 网卡", "出口国家", "IP 一致性", "时区", "地区与日期格式", "IPv6 策略",
                     "DNS", "UDP/STUN 出口", "保护后台", "代理规则覆盖", "系统语言", "系统地理定位", "浏览器定位服务",
                     "ASN 属性", "Claude 服务", "ChatGPT 服务"]
        let ids = ["proxy", "tun", "egress", "ip_history", "timezone", "locale", "ipv6", "dns", "stun", "guard", "routing", "language", "location", "browser_location", "asn", "reachability", "chatgpt_reachability"]
        return .init(observed_at: Date().timeIntervalSince1970, expires_at: Date().timeIntervalSince1970 + 30,
                     ready: false, rows: names.enumerated().map {
            .init(id: ids[$0.offset], name: $0.element, state: $0.offset == 8 ? "unknown" : "ok",
                  detail: $0.offset == 8 ? "未取得完整样本；不会显示为通过" : "隔离模拟结果",
                  scope: "模拟", required: true)
        }, blocked: ["stun"], message: "模拟环境存在未知项，未启动真实应用")
    }
    static func fixtureEnvironment(settings: [String: Any] = [:], initialized: Bool = false) -> Data {
        let value: [String: Any] = ["observed_at": Date().timeIntervalSince1970, "initialized": initialized,
            "candidates": ["tag"], "message": "隔离本机检测；没有联网或修改设置", "recovery_required": false,
            "rows": fixtureEnvironmentRows(settings: settings)]
        return try! JSONSerialization.data(withJSONObject: value)
    }
    static func fixtureCurrentEnvironment(settings: [String: Any] = [:], initialization: Bool = false,
        dnsReceipt: (context: String, state: String, sampled: Double)? = nil,
        webRTCReceipt: (context: String, state: String, sampled: Double)? = nil) -> Data {
        let audit = fixtureAudit()
        let now = Date().timeIntervalSince1970
        let guardOn = settings[Setting.guardEnabled.key] as? Bool == true && settings[Setting.enabled.key] as? Bool == true
        let values = ["tag · http://127.0.0.1:7890", "utun4", "8.8.8.8 / JP", "8.8.8.8", "Asia/Tokyo", "ja_JP · 示例 2026/10/23",
                      "已关闭", "8.8.8.8 / JP", "未知", guardOn ? "保护心跳有效" : "保护未启用", "未知", "en-JP", "已关闭", "已关闭",
                      "fixture ISP", "Claude HTTP 403 / API HTTP 401", "ChatGPT HTTP 403 / API HTTP 401"]
        let references = ["运行进程与监听者身份", "实际 TUN 路由", "本轮两个来源一致", "48 小时检测历史", "Asia/Tokyo（本轮出口）",
                          "ja_JP · 示例 2026/10/23", "实际 IPv6 状态", "本轮 HTTP 出口国家 JP", "8.8.8.8（本轮 HTTP 出口）", "当前心跳", "实际规则证据", "英文偏好", "关闭 CoreLocation 定位", "禁止网站获取位置",
                          "仅供参考", "响应不代表账号可用", "响应不代表账号可用"]
        let sources = ["进程清单 / 后台新鲜样本", "ifconfig / route", "Cloudflare + IPinfo", "独立检测历史", "/etc/localtime / IPinfo",
                       "Foundation 日期模板 / AppleLocale / 本轮 GeoIP", "networksetup Ethernet", "dig / Akamai", "原生 UDP/STUN", "保护心跳", "规则 / 连接证据", "系统 AppleLanguages", "CoreLocation", "浏览器配置",
                       "IPinfo", "本轮 HTTPS", "本轮 HTTPS"]
        let states = ["ok", "ok", "ok", "ok", "ok", "ok", "ok", "ok", "unknown", guardOn ? "ok" : "fail", "unknown", "ok", "ok", "ok", "warn", "warn", "warn"]
        let mandatory: Set<String> = ["proxy", "tun", "egress", "timezone", "locale", "dns", "stun", "guard", "reachability"]
        let rows: [[String: Any]] = audit.rows.enumerated().map { index, row in
            ["id": row.id, "name": row.name, "state": initialization ? (row.id == "guard" && !guardOn ? "fail" : "ok") : states[index], "detail": "隔离检测样本；未读取目标配置",
             "scope": row.scope, "required": initialization && mandatory.contains(row.id), "current": values[index], "reference": references[index], "source": sources[index]]
        }
        func evidence(_ value: (context: String, state: String, sampled: Double)?) -> [String: Any] {
            guard let value else { return [:] }
            return ["context_id": value.context, "state": value.state, "sampled_at": value.sampled]
        }
        return try! JSONSerialization.data(withJSONObject: [
            "status": "ok", "purpose": "environment_detection", "grants_launch_permission": false,
            "observation_id": "fixture-observation-0001", "context_id": "fixture-context-0001",
            "initialization_receipts": ["dns": evidence(dnsReceipt), "webrtc": evidence(webRTCReceipt)],
            // before/after are objects in the backend contract; Swift only
            // renders its stable/changed summary fields and safely ignores
            // opaque diagnostic objects.
            "context_transition": ["state": "stable",
                                   "before": ["proxy": "tag", "network": "en0"],
                                   "after": ["proxy": "tag", "network": "en0"]],
            "observed_at": now, "expires_at": now + 300, "audit_expires_at": now + 30, "rows": rows, "candidates": ["tag"],
            "egress_reference": ["ip": "8.8.8.8", "country": "JP", "timezone": "Asia/Tokyo", "checked_at": now, "context_id": "fixture-context-0001"],
            "facts": ["state": "ok", "risks": []],
            "policy_evaluation": ["purpose": "launch_requirements_preview", "grants_launch_permission": false,
                                  "observation_id": "fixture-observation-0001", "context_id": "fixture-context-0001",
                                  "observed_at": now, "expires_at": now + 300, "policy": "fixture",
                                  "rows": rows, "blocked": initialization ? (guardOn ? [] : ["guard"]) : ["stun"], "ready": initialization && guardOn,
                                  "egress_reference": ["ip": "8.8.8.8", "country": "JP", "timezone": "Asia/Tokyo", "checked_at": now, "context_id": "fixture-context-0001"],
                                  "facts": ["state": "ok", "risks": []],
                                  "message": "隔离同轮启动要求预览；不生成启动许可。"],
            "message": "模拟本轮实测结果；不会生成启动许可或保存目标。"])
    }
    static func fixtureEnvironmentRows(proposed: Bool = false, settings: [String: Any] = [:]) -> [[String: String]] {
        [("proxy_mode", "代理客户端", "tag", "运行进程身份"),
         ("runtime_mode", "运行模式", "全局模式", "TAG 控制接口"),
         ("proxy_url", "HTTP 入口", "http://127.0.0.1:7890", "后台监听者身份样本"),
         ("proxy_group", "代理组", "海外 AI", "TAG 控制接口"),
         ("node", "当前节点", "Japan 1", "TAG 控制接口"),
         ("network_service", "活动网络服务", "Ethernet", "scutil PrimaryService"),
         ("country", "出口国家", proposed ? "JP" : "未知", proposed ? "Cloudflare + IPinfo" : "未联网检测"),
         ("ip", "出口 IP", proposed ? "8.8.8.8" : "未知", proposed ? "Cloudflare + IPinfo" : "未联网检测"),
         ("timezone", "系统时区", "Asia/Tokyo", "/etc/localtime"),
         ("locale", "地区与日期格式", "ja_JP", "Foundation / AppleLocale"),
         ("language", "系统语言", "en-JP", "系统 AppleLanguages")].map { key, title, current, source in
            ["id": key, "title": title, "current": current, "target": (settings[key] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "未配置",
             "proposed": proposed ? current : "", "source": source, "target_source": "尚未确认",
             "proposed_source": proposed ? source : ""]
        }
    }
    static func fixtureCandidate(settings: [String: Any] = [:]) -> Data {
        let value: [String: Any] = ["id": "fixture-candidate", "observed_at": Date().timeIntervalSince1970,
            "expires_at": Date().timeIntervalSince1970 + 300, "rows": fixtureEnvironmentRows(proposed: true, settings: settings),
            "message": "隔离候选；尚未保存目标或修改系统"]
        return try! JSONSerialization.data(withJSONObject: value)
    }
    static func fixtureStatus(settings: [String: Any]? = nil) -> Data {
        let raw: [String: Any] = [
            "status": "ok", "config": settings ?? ["schema": 1, "enabled": false, "proxy_mode": "auto",
                                       "country": "", "timezone": "", "locale": "",
                                       "network_service": "Wi-Fi", "proxy_group": ""],
            "accounts": ["current": NSNull(), "recovery_required": false,
                         "accounts": [["id": "A", "stored": false, "current": false],
                                      ["id": "B", "stored": false, "current": false],
                                      ["id": "C", "stored": false, "current": false],
                                      ["id": "D", "stored": false, "current": false]],
                         "detail": "隔离账号槽位；没有真实登录信息"],
            "chatgpt_accounts": ["product": "chatgpt", "current": "A", "selected": "A", "login_checked": true, "recovery_required": false,
                                "app_version": "26.1117.31558", "build_version": "29513",
                                "accounts": [["id": "A", "stored": true, "current": true, "profile_state": "present", "login_state": "logged_in"],
                                             ["id": "B", "stored": false, "current": false, "profile_state": "absent", "login_state": "uninitialized"],
                                             ["id": "C", "stored": false, "current": false, "profile_state": "absent", "login_state": "uninitialized"],
                                             ["id": "D", "stored": false, "current": false, "profile_state": "absent", "login_state": "uninitialized"]],
                                "detail": "隔离的 ChatGPT 桌面账号"],
            "claude_version": "fixture",
            "claude_build": "fixture",
            "chatgpt_version": "26.1117.31558",
            "chatgpt_build": "29513",
            "ai_versions": [
                "claude": [
                    "product": "claude",
                    "desktop": [
                        "selected_version": "fixture", "selected_build": "fixture",
                        "selected_path": "/Applications/Claude.app", "selected_bundle_id": "com.anthropic.claudefordesktop",
                        "sandbox_compat_mode": false,
                        "installs": [[
                            "path": "/Applications/Claude.app", "bundle_id": "com.anthropic.claudefordesktop",
                            "version": "fixture", "build_version": "fixture",
                            "selected": true, "sandbox_compat_mode": false
                        ]],
                        "multiple_versions": false
                    ],
                    "embedded_cli": [
                        "present": true, "latest": "2.1.328",
                        "path": "/Users/fixture/Library/Application Support/Claude/claude-code/2.1.328/claude.app/Contents/MacOS/claude",
                        "source_label": "Claude 桌面端内置目录",
                        "bundled_in_app": false,
                        "versions": ["2.1.328"],
                        "redundant_versions": [], "redundant_bytes": 0, "legacy_redundant_versions": []
                    ],
                    "standalone_cli": [
                        "selected_version": "", "selected_path": "", "selected_source_label": "",
                        "installs": [], "multiple_versions": false,
                        "redundant_versions": [], "redundant_bytes": 0
                    ],
                    "prunable_versions": [], "prunable_bytes": 0, "has_warnings": false
                ],
                "chatgpt": [
                    "product": "chatgpt",
                    "desktop": [
                        "selected_version": "26.1117.31558", "selected_build": "29513",
                        "selected_path": "/Applications/ChatGPT.app", "selected_bundle_id": "com.openai.codex",
                        "sandbox_compat_mode": true,
                        "installs": [[
                            "path": "/Applications/ChatGPT.app", "bundle_id": "com.openai.codex",
                            "version": "26.1117.31558", "build_version": "29513",
                            "selected": true, "sandbox_compat_mode": true
                        ]],
                        "multiple_versions": false
                    ],
                    "embedded_cli": [
                        "present": true, "latest": "26.1117.31558",
                        "path": "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
                        "source_label": "ChatGPT.app 随包内置",
                        "bundled_in_app": true,
                        "versions": ["26.1117.31558"],
                        "redundant_versions": [], "redundant_bytes": 0, "legacy_redundant_versions": []
                    ],
                    "standalone_cli": [
                        "selected_version": "0.170.0",
                        "selected_path": "/opt/homebrew/Caskroom/codex/0.170.0/bin/codex",
                        "selected_source_label": "Homebrew Cask",
                        "installs": [[
                            "path": "/opt/homebrew/Caskroom/codex/0.170.0/bin/codex",
                            "source_kind": "daemon_path",
                            "source_label": "Homebrew Cask",
                            "version": "0.170.0",
                            "selected": true
                        ]],
                        "multiple_versions": false,
                        "redundant_versions": [], "redundant_bytes": 0
                    ],
                    "prunable_versions": [], "prunable_bytes": 0, "has_warnings": false
                ],
                "has_multi_version_warnings": false
            ]
        ]
        return try! JSONSerialization.data(withJSONObject: raw)
    }
    static func fixtureDiagnostic() -> Data {
        let raw: [String: Any] = [
            "state": "transport_reached", "message": "隔离模拟：已收到 HTTP 响应，账号状态未验证。",
            "checks": [
                ["name": "anthropic_api", "transport_reached": true, "http_status": 401,
                 "access": "unauthenticated", "elapsed_seconds": 0.1],
                ["name": "claude_web", "transport_reached": true, "http_status": 403,
                 "access": "access_restricted", "elapsed_seconds": 0.2]]]
        return try! JSONSerialization.data(withJSONObject: raw)
    }
    static func fixtureBackground(settings: [String: Any] = [:], scenario: SwitcherReviewScenario? = nil) -> Data {
        let guardOn = settings[Setting.guardEnabled.key] as? Bool == true && settings[Setting.enabled.key] as? Bool == true
        let clockOn = settings[Setting.timezoneWatchdog.key] as? Bool == true
        var issues: [[String: String]] = []
        if settings[Setting.enabled.key] as? Bool != true { issues.append(["id":"policy", "title":"启动策略尚未启用", "detail":"先确认自动检测的环境，再预览启用保护。"] ) }
        let now = Date().timeIntervalSince1970
        let session: [String: Any]
        switch scenario {
        case .ipChanged:
            session = ["state": "locked",
                       "baseline": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"],
                       "current": ["ip": "8.8.4.4", "country": "JP", "observed_at": now, "source": "fixture"],
                       "reason": ["code": "egress_ip_changed", "detail": "会话出口 IP 已变化，已请求退出 Claude。", "source": "fixture", "observed_at": now],
                       "locked_at": now]
        case .cnRisk:
            session = ["state": "locked",
                       "baseline": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"],
                       "current": ["ip": "203.0.113.8", "country": "CN", "observed_at": now, "source": "fixture"],
                       "reason": ["code": "egress_country_cn", "detail": "检测到中国出口，已请求退出 Claude。", "source": "fixture", "observed_at": now],
                       "locked_at": now]
        case .transientFailure, .evidenceExpired:
            session = ["state": "unknown",
                       "baseline": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"],
                       "reason": ["code": "egress_unconfirmed", "detail": "当前风险证据未确认。", "source": "fixture", "observed_at": now]]
        case .recovered:
            session = ["state": "safe",
                       "baseline": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"],
                       "current": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"]]
        default:
            session = ["state": guardOn ? "safe" : "missing",
                       "baseline": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"],
                       "current": ["ip": "8.8.8.8", "country": "JP", "observed_at": now, "source": "fixture"]]
        }
        let raw: [String: Any] = ["observed_at": now, "backend_healthy": true,
            "guard_backend_healthy": true, "backend_sampling_state": "complete",
            "update_source_ready": false, "policy_issues": issues,
            "egress_reference": ["ip": "8.8.8.8", "country": "JP", "timezone": "Asia/Tokyo", "checked_at": now, "context_id": "fixture-context-0001"],
            "facts": ["state": "ok", "risks": []],
            "session_guard": session,
            "services": [
                ["id":"guard", "title":"Agent Watch 保镖", "state":guardOn ? "running" : "inactive", "detail":guardOn ? "后台及保护心跳均有效。" : "保护已停用；后台采集继续运行。", "source":"本工具保护心跳 / 采集后台", "desired":settings[Setting.guardEnabled.key] as? Bool ?? false],
                ["id":"original", "title":"原版 Claude切换器保镖", "state":"scheduled", "detail":"已加载，每 10 秒检查；最近退出码：0。", "source":"原版系统任务；独立管理"],
                ["id":"watchdog", "title":"时区守护", "state":clockOn ? "scheduled" : "inactive", "detail":clockOn ? "实际目标：Asia/Tokyo；已接受目标：Asia/Tokyo。任务按计划运行。" : "实际目标：未设置；已接受目标：未配置。", "source":"系统任务 / 目标文件", "desired":clockOn],
                ["id":"updater", "title":"自动更新", "state":"unavailable", "detail":"尚未配置本项目发布源与固定公钥。", "source":"发布配置 / 用户任务", "desired":settings[Setting.autoUpdate.key] as? Bool ?? false]]]
        return try! JSONSerialization.data(withJSONObject: raw)
    }

    // MARK: - Saved Environment Settings Accessors

    var savedTargetCountry: String {
        (savedSettings["country"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }
    var savedTargetTimezone: String {
        (savedSettings["timezone"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }
    var savedTargetLocale: String {
        (savedSettings["locale"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }
    var savedRequireEnglish: Bool {
        (savedSettings["require_english"] as? Bool) ?? true
    }
    var savedConfirmedExitIP: String? {
        if let ip = currentEnvironment?.rows.first(where: { $0.id == "ip_history" })?.confirmed_ip, !ip.isEmpty {
            return ip
        }
        return nil
    }
}

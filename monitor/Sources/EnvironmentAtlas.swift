import AppKit
import CoreLocation
import MapKit
import SwiftUI

/// Evidence-only atlas from the same receipt. Displays the exit country/city on
/// native Apple Maps (`MapKit`) alongside live IP stability duration.
struct EnvironmentAtlasPlate: View {
    let result: CurrentEnvironmentReceipt
    let p: Palette
    let historical: Bool
    let previousObserved: Double?
    var compact: Bool = false
    var geoCountryCode: String? = nil
    var geoCoordinate: CLLocationCoordinate2D? = nil
    var geoCity: String? = nil
    var ispSummary: String? = nil
    var nativeBadge: String? = nil
    var liveEgress: LiveEgressModel? = nil
    var syncingEnvironment: Bool = false
    var leakChecks: LeakCheckStore? = nil

    @State private var ipCopied = false
    @State private var ipMasked = false
    @State private var stackMapVertically = false

    private var egress: EnvironmentCheckRow? { result.rows.first { $0.id == "egress" } }
    private var ipHistoryRow: EnvironmentCheckRow? { result.rows.first { $0.id == "ip_history" } }
    private var egressValue: String? {
        guard let raw = egress?.current, !raw.isEmpty, raw != "unknown" else { return nil }
        return raw
    }
    private var receiptExitIP: String? {
        if let ip = result.egress_reference?.ip, !ip.isEmpty { return ip }
        guard let raw = egressValue else { return nil }
        let first = raw.components(separatedBy: " / ").first?.trimmingCharacters(in: .whitespacesAndNewlines)
        return (first?.isEmpty == false) ? first : nil
    }
    private var activeLiveEgress: LiveEgressModel? {
        guard let live = liveEgress else { return nil }
        let ip = live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ip.isEmpty else { return nil }
        if ip == receiptExitIP || live.observed_at >= result.observed_at {
            return live
        }
        return nil
    }
    private var liveOverrideChangedIP: Bool {
        guard let live = activeLiveEgress else { return false }
        return live.ip.trimmingCharacters(in: .whitespacesAndNewlines) != receiptExitIP
    }
    private var currentExitIP: String? {
        if let live = activeLiveEgress {
            return live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return receiptExitIP
    }
    /// Earliest continuous timestamp observed for the current exit IP from backend `ip-history.json`.
    private var ipStableSince: Double? {
        guard let ip = currentExitIP else { return nil }
        if let row = ipHistoryRow {
            if let entries = row.history_entries {
                if let current = entries.first(where: { $0.role == "current" }),
                   (current.ip.isEmpty || current.ip == ip),
                   let ts = current.first_seen ?? current.confirmed_at, ts > 0 {
                    return ts
                }
                if let matched = entries.first(where: { $0.ip == ip }),
                   let ts = matched.first_seen ?? matched.confirmed_at, ts > 0 {
                    return ts
                }
            }
            if let confirmedIP = row.confirmed_ip, confirmedIP == ip, let ts = row.confirmed_at, ts > 0 {
                return ts
            }
        }
        if liveOverrideChangedIP, let liveTs = activeLiveEgress?.observed_at, liveTs > 0 {
            return liveTs
        }
        return nil
    }
    private var place: String {
        if let live = activeLiveEgress, !live.country.isEmpty {
            return live.country
        }
        // Use the country label already formatted by the producer, not the
        // timezone city or the IP registrant's administrative address.
        guard let raw = egressValue else { return "出口未取得" }
        let parts = raw.components(separatedBy: " / ")
        guard parts.count == 2, let country = parts[1].components(separatedBy: " · ").first,
              !country.isEmpty else { return raw }
        return country
    }
    private var modeAndNode: String? {
        if let live = activeLiveEgress {
            let modeRaw = live.vpn_mode.trimmingCharacters(in: .whitespacesAndNewlines)
            let modeTitle: String? = {
                switch modeRaw {
                case "global": return "全局模式"
                case "rule": return "规则模式"
                case "managed": return "独立内置 VPN"
                case "external": return "外部 VPN"
                case "direct": return "本机物理直连（无 VPN）"
                case "" : return nil
                default: return modeRaw
                }
            }()
            let chainText: String? = {
                let cleaned = live.proxy_chain.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                if !cleaned.isEmpty { return cleaned.joined(separator: " → ") }
                if let node = live.selected_node?.trimmingCharacters(in: .whitespacesAndNewlines), !node.isEmpty {
                    return node
                }
                return nil
            }()
            let combined = [modeTitle, chainText].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
            if !combined.isEmpty { return combined }
        }
        let local = result.display_facts?.local
        let api = local?.tag?.api
        guard let mode = api?.mode ?? local?.rules?.actual_mode, !mode.isEmpty else { return nil }
        let node = mode == "global" ? api?.global_node ?? api?.selected_node : api?.selected_node
        let title = mode == "global" ? "全局模式" : mode == "rule" ? "规则模式" : mode
        return [title, node].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
    }
    private var accent: Color { p.color(0x9CDACB, 0x216C64) }
    private var note: String {
        if activeLiveEgress != nil { return "实时事件直推" }
        if historical { return "历史样本" }
        if egress?.state == "cached" { return "上次有效采样" }
        if egress?.sample_reused == true { return "复用采样" }
        return "本轮观测"
    }
    private var effectiveCity: String? {
        if let geoCity, !geoCity.isEmpty { return geoCity }
        if let liveCity = activeLiveEgress?.city?.trimmingCharacters(in: .whitespacesAndNewlines), !liveCity.isEmpty {
            return liveCity
        }
        if let envCity = result.display_facts?.online?.geo?.city?.trimmingCharacters(in: .whitespacesAndNewlines), !envCity.isEmpty {
            return envCity
        }
        return nil
    }
    private var effectiveObservedAt: Double {
        if let live = activeLiveEgress, live.observed_at.isFinite, live.observed_at > 0 {
            return max(result.observed_at, live.observed_at)
        }
        return result.observed_at
    }

    private var countryCode: String? {
        if let live = activeLiveEgress, !live.country.isEmpty,
           let code = CountryIdentity.code(live.country, country: live.country) {
            return code
        }
        for candidate in [
            result.display_facts?.online?.geo?.country,
            result.egress_reference?.country,
            result.display_facts?.online?.trace?.loc,
            geoCountryCode
        ] {
            if let raw = candidate, !raw.isEmpty,
               let code = CountryIdentity.code(raw, country: raw) {
                return code
            }
        }
        if let raw = egressValue {
            let parts = raw.components(separatedBy: " / ")
            if parts.count == 2,
               let countryPart = parts[1].components(separatedBy: " · ").first,
               let code = CountryIdentity.code(countryPart, country: countryPart) {
                return code
            }
        }
        return nil
    }
    var body: some View {
        VStack(spacing: 0) {
            Group {
                if stackMapVertically {
                    VStack(spacing: 0) {
                        exitPlate
                        AtlasRegionPlate(
                            code: countryCode,
                            city: effectiveCity,
                            coordinate: geoCoordinate,
                            historical: historical && activeLiveEgress == nil,
                            p: p
                        )
                        .frame(height: 170)
                    }
                } else {
                    HStack(spacing: 0) {
                        exitPlate.frame(maxWidth: .infinity)
                        AtlasRegionPlate(
                            code: countryCode,
                            city: effectiveCity,
                            coordinate: geoCoordinate,
                            historical: historical && activeLiveEgress == nil,
                            p: p
                        )
                        .frame(maxWidth: compact ? 250 : 300)
                    }
                }
            }
            .onGeometryChange(for: Bool.self) { proxy in
                let width = proxy.size.width
                return width > 1 && width < (compact ? 510 : 580)
            } action: { shouldStack in
                if stackMapVertically != shouldStack {
                    stackMapVertically = shouldStack
                }
            }
            Divider()
            plot
        }
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .watchCardSurface(p, cornerRadius: 16)
    }

    private var localizedLocationLine: String {
        if let cc = countryCode {
            let flag = EnvironmentRegionCatalog.flag(for: cc)
            let regionName = WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: cc) ?? cc
            if let city = effectiveCity, !city.isEmpty, city.lowercased() != regionName.lowercased() {
                return "\(flag) \(regionName) · \(city) (\(cc))"
            }
            return "\(flag) \(regionName) (\(cc))"
        }
        return tr(place)
    }

    private static func maskIP(_ ip: String) -> String {
        let v4 = ip.split(separator: ".")
        if v4.count == 4 {
            return "\(v4[0]).\(v4[1]).•••.•••"
        }
        if ip.contains(":") {
            let prefix = ip.prefix(9)
            return "\(prefix):••••"
        }
        return "•••.•••.•••.•••"
    }

    private var exitPlate: some View {
        VStack(alignment: .leading, spacing: compact ? 7 : 9) {
            HStack(spacing: 8) {
                AtlasCaption(text: "当前实测出口", tint: accent)
                Spacer(minLength: 4)
                let statusBadge = liveOverrideChangedIP ? "已实时切换" : (egress?.statusLabel ?? "未取得")
                Text(tr(note) + " · " + tr(statusBadge))
                    .font(WatchTypography.small.weight(.semibold))
                    .foregroundStyle((historical && activeLiveEgress == nil) ? p.secondary : accent)
            }
            if let ip = currentExitIP {
                HStack(alignment: .center, spacing: 8) {
                    Text(ipMasked ? Self.maskIP(ip) : ip)
                        .font(.system(size: compact ? 22 : 25, weight: .bold, design: .monospaced))
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                        .textSelection(.enabled)
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(ip, forType: .string)
                        ipCopied = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            ipCopied = false
                        }
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: ipCopied ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 11, weight: .semibold))
                            if ipCopied {
                                Text(tr("已复制")).font(WatchTypography.custom(11.5, weight: .medium))
                            }
                        }
                        .foregroundStyle(ipCopied ? p.mint : p.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)
                        .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
                    }
                    .buttonStyle(WatchPressButtonStyle())
                    .help(tr("复制当前出口公网 IP"))

                    Button {
                        ipMasked.toggle()
                    } label: {
                        Image(systemName: ipMasked ? "eye.slash" : "eye")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(ipMasked ? p.blue : p.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 4)
                            .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
                    }
                    .buttonStyle(WatchPressButtonStyle())
                    .help(ipMasked ? "显示完整公网 IP" : "截图打码隐藏后段 IP")

                    Spacer(minLength: 0)
                }

                HStack(spacing: 7) {
                    Text(localizedLocationLine)
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                    if let isp = ispSummary, !isp.isEmpty {
                        Text("· " + isp)
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    if let badge = nativeBadge, !badge.isEmpty {
                        Badge(text: badge, color: p.mint)
                    }
                }
            } else {
                Text(tr(place))
                    .font(.system(size: compact ? 22 : 26, weight: .semibold))
                    .foregroundStyle(p.text)
            }
            if let stableSince = ipStableSince {
                TimelineView(.everyMinute) { clock in
                    let elapsed = max(0, clock.date.timeIntervalSince1970 - stableSince)
                    let durationLabel = Self.formatStableDuration(elapsed)
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.seal.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(p.mint)
                        Text(tr("此 IP 已连续稳定 \(durationLabel) 未变动"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Text(tr("（始于 \(Self.shortMonthDayTime(stableSince))）"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 5)
                    .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 7))
                    .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))
                }
            }
            Divider().padding(.vertical, compact ? 1 : 2)
            if let modeAndNode { Label(tr(modeAndNode), systemImage: "arrow.triangle.branch").lineLimit(1) }
            HStack(spacing: 14) {
                if !liveOverrideChangedIP,
                   let zone = result.display_facts?.online?.geo?.timezone.flatMap(TimeZone.init(identifier:)) {
                    TimelineView(.everyMinute) { clock in
                        Label(tr(exitClock(zone, clock.date)), systemImage: "clock")
                    }
                }
                Text(tr("采样于 ") + environmentSummaryTime(effectiveObservedAt))
                Spacer(minLength: 4)
                if liveOverrideChangedIP || syncingEnvironment {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.mini)
                        Text(tr("同步中…"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.blue)
                            .lineLimit(1)
                    }
                }
            }
            if !compact, let previousObserved, previousObserved > 0 { Text(tr("上一轮 ") + environmentSummaryTime(previousObserved)) }
        }.font(WatchTypography.caption).foregroundStyle(p.secondary)
            .padding(compact ? 16 : 20).frame(maxWidth: .infinity, alignment: .leading)
    }

    private static func formatStableDuration(_ seconds: Double) -> String {
        let totalMinutes = Int(seconds / 60)
        if totalMinutes < 1 { return "不足 1 分钟" }
        let days = totalMinutes / 1440
        let hours = (totalMinutes % 1440) / 60
        let minutes = totalMinutes % 60
        if days > 0 {
            return hours > 0 ? "\(days) 天 \(hours) 小时" : "\(days) 天"
        }
        if hours > 0 {
            return minutes > 0 ? "\(hours) 小时 \(minutes) 分钟" : "\(hours) 小时"
        }
        return "\(minutes) 分钟"
    }

    private static func shortMonthDayTime(_ ts: Double) -> String {
        let f = DateFormatter()
        f.dateFormat = "MM/dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: ts))
    }

    private var plot: some View {
        var okCount = result.count("ok") + result.count("info") + result.count("cached")
        var issueCount = result.count("fail") + result.count("warn")
        var pendingCount = result.count("unknown")
        var syntheticTotal = 0
        if let local = result.display_facts?.local {
            syntheticTotal += 1
            let mode = local.tag?.api?.mode ?? local.rules?.actual_mode ?? ""
            if mode.isEmpty {
                pendingCount += 1
            } else if mode == "rule" && (local.rules?.missing_domains?.count ?? 0) > 0 {
                issueCount += 1
            } else if mode == "global" || mode == "rule" {
                okCount += 1
            } else {
                pendingCount += 1
            }
        }
        if let rtc = leakChecks?.rtc {
            syntheticTotal += 1
            switch rtc.verdict.state {
            case .matched:
                okCount += 1
            case .difference:
                issueCount += 1
            case .incomplete, .unconfigured, .cancelled, .idle, .running:
                pendingCount += 1
            }
        }
        let totalItems = result.rows.count + syntheticTotal
        return HStack(spacing: 16) {
            AtlasCaption(text: "系统核对 · \(totalItems) 项" + (historical ? "（历史）" : ""), tint: p.secondary)
            HStack(spacing: 5) {
                Circle().fill(historical ? p.secondary : accent).frame(width: 6, height: 6)
                Text(tr("正常 \(okCount)")).font(WatchTypography.captionStrong)
            }
            HStack(spacing: 5) {
                Circle().fill(issueCount > 0 ? p.red : p.secondary.opacity(0.5)).frame(width: 6, height: 6)
                Text(tr("需处理 \(issueCount)")).font(WatchTypography.captionStrong)
                    .foregroundStyle(issueCount > 0 ? p.red : p.secondary)
            }
            if pendingCount > 0 {
                HStack(spacing: 5) {
                    Circle().fill(p.amber).frame(width: 6, height: 6)
                    Text(tr("待确认 \(pendingCount)")).font(WatchTypography.captionStrong).foregroundStyle(p.amber)
                }
            }
            Spacer(minLength: 0)
        }
        .monospacedDigit()
        .padding(.horizontal, 18).padding(.vertical, 10)
    }
    /// Live exit-local time plus the offset against this Mac, e.g.
    /// "出口 18:52 · 与本机差 +1h" or "+30m" for half-hour zones.
    private func exitClock(_ tz: TimeZone, _ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.timeZone = tz
        formatter.dateFormat = "HH:mm"
        let offset = (tz.secondsFromGMT(for: date) - TimeZone.current.secondsFromGMT(for: date)) / 60
        let diff: String
        if offset == 0 {
            diff = "与本机同"
        } else {
            var text = offset > 0 ? "+" : "-"
            let hours = abs(offset) / 60, minutes = abs(offset) % 60
            if hours > 0 { text += "\(hours)h" }
            if minutes > 0 { text += "\(minutes)m" }
            diff = "与本机差 \(text)"
        }
        return "出口 \(formatter.string(from: date)) · \(diff)"
    }
    private var series: [(key: String, label: String, tint: Color)] {
        [("ok", "核对", accent), ("fail", "需处理", p.red), ("unknown", "未取得", p.amber),
         ("warn", "提示", p.amber), ("info", "已读取", p.blue), ("cached", "上次有效", p.secondary)]
    }

}

/// Native macOS `MapKit` regional preview for the current exit country/city.
/// Non-interactive so scroll gestures pass smoothly to the page scroll view.
private struct AtlasRegionPlate: View {
    let code: String?
    let city: String?
    let coordinate: CLLocationCoordinate2D?
    let historical: Bool
    let p: Palette
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    private var countryName: String {
        code.flatMap { WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: $0) } ?? code ?? tr("地区未取得")
    }

    private var resolvedRegion: MKCoordinateRegion {
        if let coord = coordinate, CLLocationCoordinate2DIsValid(coord),
           !(coord.latitude == 0 && coord.longitude == 0) {
            return MKCoordinateRegion(
                center: coord,
                span: MKCoordinateSpan(latitudeDelta: 4.5, longitudeDelta: 5.5)
            )
        }
        let fallback = Self.countryCenters[code?.uppercased() ?? ""] ?? (lat: 35.6895, lon: 139.6917, span: 12.0)
        return MKCoordinateRegion(
            center: CLLocationCoordinate2D(latitude: fallback.lat, longitude: fallback.lon),
            span: MKCoordinateSpan(latitudeDelta: fallback.span, longitudeDelta: fallback.span * 1.25)
        )
    }

    private var displayLocation: String {
        if let city, !city.isEmpty, city.lowercased() != countryName.lowercased() {
            return "\(countryName) · \(city)"
        }
        return countryName
    }

    var body: some View {
        let region = resolvedRegion
        let highContrast = colorSchemeContrast == .increased
        let capsuleFill = (reduceTransparency || highContrast)
            ? p.surface
            : p.surface.opacity(p.dark ? 0.86 : 0.92)
        let capsuleBorder = highContrast ? p.borderStrong : p.border.opacity(0.55)
        let capsuleStroke: CGFloat = highContrast ? 1.0 : 0.5
        ZStack {
            EquatableAtlasMapCanvas(region: region, historical: historical, dark: p.dark)
                .equatable()

            VStack {
                HStack {
                    Text(tr("出口位置") + " · \(code ?? "—")")
                        .font(WatchTypography.custom(11.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(p.text)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(capsuleFill, in: Capsule())
                        .overlay(Capsule().strokeBorder(capsuleBorder, lineWidth: capsuleStroke))
                    Spacer(minLength: 0)
                }
                Spacer(minLength: 0)
                HStack {
                    Spacer(minLength: 0)
                    HStack(spacing: 6) {
                        Circle()
                            .fill(historical ? p.amber : p.mint)
                            .frame(width: 6, height: 6)
                        Text(tr(displayLocation))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                        if historical {
                            Text(tr("历史"))
                                .font(WatchTypography.custom(11.5, weight: .medium))
                                .foregroundStyle(p.amber)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(capsuleFill, in: Capsule())
                    .overlay(Capsule().strokeBorder(capsuleBorder, lineWidth: capsuleStroke))
                }
            }
            .padding(10)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay(alignment: .leading) {
            Rectangle().fill(p.border).frame(width: 0.5)
        }
    }

    private static let countryCenters: [String: (lat: Double, lon: Double, span: Double)] = [
        "JP": (35.6895, 139.6917, 7.5),
        "GB": (51.5074, -0.1278, 7.0),
        "UK": (51.5074, -0.1278, 7.0),
        "US": (37.7749, -122.4194, 16.0),
        "SG": (1.3521, 103.8198, 1.8),
        "HK": (22.3193, 114.1694, 1.5),
        "TW": (25.0330, 121.5654, 4.0),
        "DE": (50.1109, 8.6821, 7.0),
        "KR": (37.5665, 126.9780, 5.5),
        "NL": (52.3676, 4.9041, 4.5),
        "FR": (48.8566, 2.3522, 8.0),
        "CA": (43.6532, -79.3832, 14.0),
        "AU": (-33.8688, 151.2093, 14.0),
        "CH": (47.3769, 8.5417, 4.0),
        "IE": (53.3498, -6.2603, 5.0),
        "SE": (59.3293, 18.0686, 8.0),
        "CN": (31.2304, 121.4737, 16.0)
    ]
}

@MainActor
private final class AtlasMapSnapshotCache {
    static let shared = AtlasMapSnapshotCache()
    private let maxEntries = 8
    private var images: [String: NSImage] = [:]
    private var order: [String] = []

    func image(for key: String) -> NSImage? {
        images[key]
    }

    func store(_ image: NSImage, for key: String) {
        if images[key] != nil {
            order.removeAll { $0 == key }
        } else if order.count >= maxEntries, let evicted = order.first {
            order.removeFirst()
            images.removeValue(forKey: evicted)
        }
        images[key] = image
        order.append(key)
    }
}

/// Static cached MapKit snapshot wrapper so the non-interactive atlas preview
/// never keeps a live VectorKit DisplayLink / Metal render loop running on the
/// main thread.
private struct EquatableAtlasMapCanvas: View, Equatable {
    let region: MKCoordinateRegion
    let historical: Bool
    let dark: Bool

    @State private var renderedImage: NSImage?
    @State private var renderedKey: String?

    private static func quantize(_ value: Double) -> Int {
        guard value.isFinite else { return 0 }
        return Int((value * 1000.0).rounded())
    }

    private static func bucketDimension(_ value: CGFloat, minimum: CGFloat, maximum: CGFloat) -> Int {
        let clamped = min(maximum, max(minimum, value.isFinite ? value : minimum))
        let rounded = (clamped / 32.0).rounded(.up) * 32.0
        return Int(min(maximum, max(minimum, rounded)))
    }

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.historical == rhs.historical
            && lhs.dark == rhs.dark
            && quantize(lhs.region.center.latitude) == quantize(rhs.region.center.latitude)
            && quantize(lhs.region.center.longitude) == quantize(rhs.region.center.longitude)
            && quantize(lhs.region.span.latitudeDelta) == quantize(rhs.region.span.latitudeDelta)
            && quantize(lhs.region.span.longitudeDelta) == quantize(rhs.region.span.longitudeDelta)
    }

    private func makeCacheKey(width: Int, height: Int) -> String {
        let lat = Self.quantize(region.center.latitude)
        let lon = Self.quantize(region.center.longitude)
        let latSpan = Self.quantize(region.span.latitudeDelta)
        let lonSpan = Self.quantize(region.span.longitudeDelta)
        return "\(lat),\(lon),\(latSpan),\(lonSpan),\(dark ? "d" : "l"),\(width)x\(height)"
    }

    var body: some View {
        let p = Palette(dark: dark)
        GeometryReader { proxy in
            let bWidth = Self.bucketDimension(proxy.size.width, minimum: 192, maximum: 1024)
            let bHeight = Self.bucketDimension(proxy.size.height, minimum: 128, maximum: 640)
            let key = makeCacheKey(width: bWidth, height: bHeight)
            let displayImage = (renderedKey == key ? renderedImage : nil) ?? AtlasMapSnapshotCache.shared.image(for: key)

            ZStack {
                if let displayImage {
                    Image(nsImage: displayImage)
                        .resizable()
                        .scaledToFill()
                } else {
                    p.elevated
                }

                ZStack {
                    Circle()
                        .fill((historical ? p.amber : p.mint).opacity(0.24))
                        .frame(width: 28, height: 28)
                    Circle()
                        .fill(historical ? p.amber : p.mint)
                        .frame(width: 11, height: 11)
                        .overlay(Circle().stroke(.white, lineWidth: 2))
                }
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
            .clipped()
            .task(id: key) {
                if let cached = AtlasMapSnapshotCache.shared.image(for: key) {
                    if renderedKey != key {
                        renderedImage = cached
                        renderedKey = key
                    }
                    return
                }
                await loadSnapshot(key: key, width: bWidth, height: bHeight)
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    @MainActor
    private func loadSnapshot(key: String, width: Int, height: Int) async {
        let options = MKMapSnapshotter.Options()
        options.region = region
        options.size = CGSize(width: width, height: height)
        options.mapType = .mutedStandard
        options.showsBuildings = false
        options.pointOfInterestFilter = .excludingAll
        options.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)

        let snapshotter = MKMapSnapshotter(options: options)
        let image: NSImage? = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                snapshotter.start { snapshot, _ in
                    continuation.resume(returning: snapshot?.image)
                }
            }
        } onCancel: {
            snapshotter.cancel()
        }
        guard !Task.isCancelled, let image else { return }
        AtlasMapSnapshotCache.shared.store(image, for: key)
        renderedImage = image
        renderedKey = key
    }
}

/// Editorial grouping only. No cross-row verdict or newly inferred location.
enum AtlasSubject: String, CaseIterable, Identifiable {
    case exit = "出口与代理", time = "地区、时区与系统语言", leaks = "DNS、UDP 与 WebRTC", services = "服务与后台"
    case other = "其他检测"
    var id: Self { self }
    var index: String {
        switch self { case .exit: "01"; case .time: "02"; case .leaks: "03"; case .services: "04"; case .other: "05" }
    }
    var ids: [String] {
        switch self {
        case .exit: ["egress", "ip_history", "asn", "proxy", "tun", "routing"]
        case .time: ["timezone", "locale", "language", "location", "browser_location"]
        case .leaks: ["dns", "stun", "ipv6"]
        case .services: ["reachability", "chatgpt_reachability", "guard"]
        case .other: []
        }
    }
    func summary(_ rows: [EnvironmentCheckRow], extraCount: Int = 0, historical: Bool, rtc: LeakCheckState?) -> String {
        // Surface exceptions; do not duplicate every tile in a collapsed group's label.
        let total = rows.count + extraCount
        var lines: [String] = total == 0 ? [] : ["\(total) 项" + (historical ? " · 历史样本" : "")]
        if !historical {
            lines += rows.filter { ["warn", "fail", "unknown", "cached"].contains($0.state) }
                .map { $0.name + "：" + $0.statusLabel }
        }
        if self == .leaks, let rtc {
            lines.append("WebRTC：" + (historical ? "最近结果见详情" : (rtc.running ? "更新中" : rtc.verdict.title)))
        }
        return lines.isEmpty ? "暂无该组检测回执" : lines.joined(separator: "　")
    }
}

struct AtlasCheckGroups {
    var attention: [EnvironmentCheckRow] = []
    var sections: [AtlasSubject: [EnvironmentCheckRow]] = [:]

    init(rows: [EnvironmentCheckRow], historical: Bool) {
        for row in rows {
            if !historical && (row.state == "warn" || row.state == "fail") {
                attention.append(row)
            } else {
                let subject = AtlasSubject.allCases.first { $0.ids.contains(row.id) } ?? .other
                sections[subject, default: []].append(row)
            }
        }
    }
}

struct AtlasCaption: View {
    let text: String
    let tint: Color
    var body: some View {
        Text(tr(text)).font(WatchTypography.monoSmall.weight(.semibold))
            .tracking(1.1).foregroundStyle(tint)
    }
}

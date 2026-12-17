import AppKit
import CoreLocation
import SwiftUI

enum SwitcherSection: String, CaseIterable {
    case environment = "环境与网络诊断", accounts = "启动与账号", protection = "保护与设置"
    var caption: String {
        switch self {
        case .environment: return Page.environment.caption
        case .accounts: return Page.switcher.caption
        case .protection: return Page.protection.caption
        }
    }
}

struct SwitcherPage: View {
    @ObservedObject var store: SwitcherStore
    let p: Palette
    var monitor: MonitorStore? = nil
    var desktopPresence: WorkspaceDesktopPresence?
    var section: SwitcherSection = .environment
    var navigate: (SwitcherSection) -> Void = { _ in }
    var openLeakCheck: (LeakKind) -> Void = { _ in }
    var openNetwork: (MonitoredProduct) -> Void = { _ in }
    var openIPScore: (String) -> Void = { _ in }
    var channelState: (MonitoredProduct) -> FamilyChannelMonitorState? = { _ in nil }
    var leakChecks: LeakCheckStore? = nil
    var ipIntel: IpIntelStore? = nil
    var managedEntryControl: ManagedEntryControl? = nil
    let finished: () -> Void
    @AppStorage("returnToOverviewAfterSwitch") private var returnToOverviewAfterSwitch = true
    @State private var showEnvironmentAdjustment = false
    @State private var showSettings = false
    @State private var policyProduct: MonitoredProduct = .claude
    @State private var showSource = false
    @State private var showReview = false
    @State private var confirmation = false
    @State private var pendingTitle = ""
    @State private var pendingMessage = ""
    @State private var pendingAction = "确认"
    @State private var pendingDestructive = false
    @State private var pendingArguments: [String] = []
    @State private var applyingSetup = false
    @State private var showSourceNoticePopover = false

    private func confirm(_ title: String, _ message: String, _ args: [String], action: String, destructive: Bool = false) {
        pendingTitle = title; pendingMessage = message; pendingArguments = args
        pendingAction = action; pendingDestructive = destructive; applyingSetup = false; confirmation = true
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            if store.failure, !store.message.isEmpty, !showReview {
                HStack(alignment: .top) {
                    InlineNotice(title: "操作未完成", detail: store.message, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        .textSelection(.enabled)
                    Button { store.dismissMessage() } label: { Image(systemName: "xmark") }
                        .buttonStyle(.borderless).accessibilityLabel("关闭错误提示")
                }
            }
            if store.hasUnsavedSettings {
                HStack(alignment: .center, spacing: 10) {
                    InlineNotice(title: "有未保存的工具设置", detail: "请点击右侧立即保存或撤销草稿，再进行启动、切换或应用变更。实际后台状态仍按已保存设置展示。", symbol: "pencil.circle", tint: p.amber, p: p)
                    Button("立即保存") {
                        Task {
                            await store.save()
                            await store.refreshBackground()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.busy)

                    Button("撤销修改") {
                        store.discardChanges()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.busy)
                }
            }
            switch section {
            case .environment: environmentContent
            case .accounts: accountsContent
            case .protection: protectionContent
            }
        }.padding(.top, 24)
            .task(id: section) {
                if !store.loaded { await store.load() }
            }
            .alert(tr(pendingTitle), isPresented: $confirmation) {
                Button("取消", role: .cancel) {}
                Button(tr(pendingAction), role: pendingDestructive ? .destructive : nil) {
                    Task {
                        if applyingSetup { await store.applyEnvironment() }
                        else { await store.perform(pendingArguments) }
                        await store.refreshBackground()
                        if !store.failure && pendingArguments.contains("switch") &&
                            returnToOverviewAfterSwitch { finished() }
                    }
                }
            } message: { Text(tr(pendingMessage)) }
            .sheet(isPresented: $showReview) {
                changeReview
                    .watchDisplayEnvironment()
            }
            .sheet(isPresented: $showEnvironmentAdjustment) {
                EnvironmentSettingsSheet(
                    store: store,
                    monitor: monitor,
                    p: p,
                    onClose: { showEnvironmentAdjustment = false }
                )
                .watchDisplayEnvironment()
            }
    }
    private var header: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text(tr(section.rawValue)).font(WatchTypography.pageTitle)
                    .accessibilityAddTraits(.isHeader)
                Text(tr(section.caption)).font(WatchTypography.body).foregroundStyle(p.secondary).fixedSize(horizontal: false, vertical: true)
                if section != .environment && store.busy {
                    Label(tr(store.activity.isEmpty ? "正在读取…" : store.activity), systemImage: "hourglass")
                        .font(WatchTypography.caption).foregroundStyle(p.blue)
                }
            }
            Spacer(minLength: 8)
            if section == .environment {
                if !store.sourceNotices.isEmpty {
                    let noticeTint = sourceNoticeTint(store.sourceNotices)
                    Button {
                        showSourceNoticePopover.toggle()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "antenna.radiowaves.left.and.right")
                                .font(.system(size: 11, weight: .semibold))
                            Text(tr("数据源状态"))
                                .font(WatchTypography.small.weight(.semibold))
                        }
                        .foregroundStyle(noticeTint)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(noticeTint.opacity(0.10), in: Capsule())
                        .overlay(Capsule().strokeBorder(noticeTint.opacity(0.32), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .popover(isPresented: $showSourceNoticePopover, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(tr("数据源状态"))
                                    .font(WatchTypography.captionStrong)
                                    .foregroundStyle(p.text)
                                Spacer()
                                Button(tr("重新探测")) {
                                    showSourceNoticePopover = false
                                    if let monitor {
                                        monitor.triggerFullEnvironmentScan()
                                    } else {
                                        Task { _ = await store.detectCurrentEnvironment(refreshStun: true) }
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                                .disabled(store.readingEnvironment || store.busy)
                            }
                            ForEach(store.sourceNotices) { item in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(tr(item.title))
                                        .font(WatchTypography.small.weight(.semibold))
                                        .foregroundStyle(p.text)
                                    Text(tr(item.detail))
                                        .font(WatchTypography.small)
                                        .foregroundStyle(p.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                        .padding(12)
                        .frame(width: 320, alignment: .leading)
                        .watchDisplayEnvironment()
                    }
                }
                EnvironmentDetectionControl(reading: store.readingEnvironment, disabled: store.busy && !store.readingEnvironment) {
                    if store.readingEnvironment { store.cancelCurrentDetection() }
                    else if let monitor {
                        monitor.triggerFullEnvironmentScan()
                    } else {
                        Task {
                            _ = await store.detectCurrentEnvironment(refreshStun: true)
                            leakChecks?.forceRefresh(.dns)
                            leakChecks?.forceRefresh(.webrtc)
                        }
                    }
                }
                .help(store.readingEnvironment
                      ? (store.activity.isEmpty ? "正在检测环境；点击取消本轮检测。" : store.activity + "；点击取消本轮检测。")
                      : "重新探测当前通道出口、全景风控、AI 端点及系统环境。")
            } else if section == .protection {
                Button { Task { await store.refreshBackground() } } label: { Label("读取保护状态", systemImage: "arrow.clockwise") }.disabled(store.busy)
            }
        }
    }
    private var environmentContent: some View {
        Group {
            activeChannelStrip
            if let monitor {
                HomeUnifiedEnvironmentWorkbench(
                    monitor: monitor,
                    ipIntel: monitor.ipIntel,
                    p: p,
                    topNoticeAndHero: { AnyView(homeHeroPanel) },
                    systemBaselinePanel: { AnyView(homeSystemBaselineSection) }
                )
            } else {
                homeHeroPanel
                homeSystemBaselineSection
            }
        }
    }
    private func effectiveHeroExitIP(_ result: CurrentEnvironmentReceipt?) -> String? {
        if let liveIP = monitor?.liveEgress?.ip.trimmingCharacters(in: .whitespacesAndNewlines), !liveIP.isEmpty {
            return liveIP
        }
        guard let result else { return nil }
        let exitIP = result.egress_reference?.ip
            ?? result.rows.first(where: { $0.id == "egress" })?.current?.components(separatedBy: " / ").first?.trimmingCharacters(in: .whitespacesAndNewlines)
        return (exitIP?.isEmpty == false) ? exitIP : nil
    }
    private func matchedExitIntel(_ result: CurrentEnvironmentReceipt?) -> IpIntelReport? {
        guard let r = ipIntel?.currentReport, r.isComplete else { return nil }
        guard let exitIP = effectiveHeroExitIP(result),
              (r.ip == exitIP || r.query == exitIP) else { return nil }
        return r
    }
    private func exitGeoCountryCode(_ result: CurrentEnvironmentReceipt) -> String? {
        let heroIP = effectiveHeroExitIP(result)
        if let live = monitor?.liveEgress {
            let liveIP = live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
            if (heroIP == nil || liveIP == heroIP || live.observed_at >= result.observed_at),
               !live.country.isEmpty,
               let cc = CountryIdentity.code(live.country, country: live.country) {
                return cc
            }
        }
        for candidate in [
            result.display_facts?.online?.geo?.country,
            result.egress_reference?.country,
            result.display_facts?.online?.trace?.loc,
            matchedExitIntel(result)?.countryCode
        ] {
            if let raw = candidate, !raw.isEmpty,
               let cc = CountryIdentity.code(raw, country: raw) {
                return cc
            }
        }
        return nil
    }
    private func exitGeoCoordinate(_ result: CurrentEnvironmentReceipt) -> CLLocationCoordinate2D? {
        guard let report = matchedExitIntel(result) else { return nil }
        if let coords = report.geo_consistency?.coordinates {
            return CLLocationCoordinate2D(latitude: coords.lat, longitude: coords.lon)
        }
        guard let geo = report.geo_consistency?.sources.first(where: { $0.latitude != nil && $0.longitude != nil }),
              let lat = geo.latitude, let lon = geo.longitude else { return nil }
        return CLLocationCoordinate2D(latitude: lat, longitude: lon)
    }
    private func exitGeoCity(_ result: CurrentEnvironmentReceipt) -> String? {
        let cc = exitGeoCountryCode(result)
        let reg = matchedExitIntel(result)?.region ?? result.display_facts?.online?.geo?.region
        let heroIP = effectiveHeroExitIP(result)
        if let live = monitor?.liveEgress,
           (heroIP == nil || live.ip.trimmingCharacters(in: .whitespacesAndNewlines) == heroIP),
           let liveCity = live.city?.trimmingCharacters(in: .whitespacesAndNewlines),
           !liveCity.isEmpty {
            return SlotPassportModel.canonicalDisplayCity(countryCode: cc, region: reg, rawCity: liveCity)
        }
        if let envCity = result.display_facts?.online?.geo?.city?.trimmingCharacters(in: .whitespacesAndNewlines), !envCity.isEmpty {
            return SlotPassportModel.canonicalDisplayCity(countryCode: cc, region: reg, rawCity: envCity)
        }
        if let report = matchedExitIntel(result) {
            if let city = report.city, !city.isEmpty {
                return SlotPassportModel.canonicalDisplayCity(countryCode: cc, region: reg, rawCity: city)
            }
            if let geoCity = report.geo_consistency?.sources.first(where: { !$0.city.isEmpty })?.city {
                return SlotPassportModel.canonicalDisplayCity(countryCode: cc, region: reg, rawCity: geoCity)
            }
        }
        return nil
    }
    private func exitIspSummary(_ result: CurrentEnvironmentReceipt) -> String? {
        if let r = matchedExitIntel(result) {
            let org = (r.company_name ?? r.asOrganization)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let asnText = r.asn.map { "AS\($0)" }
            let parts = [org, asnText].compactMap { $0 }.filter { !$0.isEmpty }
            if !parts.isEmpty { return parts.joined(separator: " · ") }
        }
        if let asnFacts = result.display_facts?.online?.asn {
            let org = asnFacts.organization?.trimmingCharacters(in: .whitespacesAndNewlines)
            let asnText = asnFacts.number.flatMap { $0 > 0 ? "AS\($0)" : nil }
            let parts = [org, asnText].compactMap { $0 }.filter { !$0.isEmpty }
            if !parts.isEmpty { return parts.joined(separator: " · ") }
        }
        let heroIP = effectiveHeroExitIP(result)
        if let live = monitor?.liveEgress,
           (heroIP == nil || live.ip.trimmingCharacters(in: .whitespacesAndNewlines) == heroIP),
           let liveAsn = live.asn?.trimmingCharacters(in: .whitespacesAndNewlines),
           !liveAsn.isEmpty {
            return liveAsn
        }
        return nil
    }
    private func exitNativeBadge(_ result: CurrentEnvironmentReceipt) -> String? {
        guard let r = matchedExitIntel(result) else { return nil }
        if r.is_residential == true && r.usage?.native_status == "native" {
            return "原生家宽"
        }
        if r.usage?.native_status == "native" {
            return "原生 IP"
        }
        if r.is_residential == true {
            return "住宅宽带"
        }
        return nil
    }
    private var homeHeroPanel: some View {
        let isManagedInactive = (monitor?.managedVpn.mode == .managed)
            && (monitor?.managedVpn.runtime?.state != "running")
        let isDirectNoVpn = (monitor?.managedVpn.mode != .managed)
            && (monitor?.liveEgress?.vpn_mode == "direct")
        return VStack(alignment: .leading, spacing: 12) {
            if isManagedInactive {
                InlineNotice(
                    title: "独立内置 VPN 尚未启动",
                    detail: "当前处于「独立内置 VPN」模式但私有隧道尚未运行；为保护真实 IP 隐私已拒绝本机直连探测，受控 AI 网关保持 0 字节阻断。",
                    symbol: "lock.trianglebadge.exclamationmark.fill",
                    tint: p.amber,
                    p: p
                )
            } else if isDirectNoVpn {
                InlineNotice(
                    title: "当前处于本机物理网络直连（未开启有效 VPN）",
                    detail: "下方展示您当前真实物理网络出口 IP；受控 AI 网关已自动 0 字节阻断 AI 连接以防账号直连暴露。请先开启外部 VPN 或切换至独立内置 VPN。",
                    symbol: "exclamationmark.triangle.fill",
                    tint: p.red,
                    p: p
                )
            }
            if !store.detectionError.isEmpty && store.currentEnvironment == nil {
                InlineNotice(title: "本轮检测未完成", detail: store.detectionError, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }
            if let result = store.currentEnvironment {
                if let facts = result.facts, facts.state == "fail" {
                    InlineNotice(title: "当前环境风险", detail: facts.risks?.compactMap { $0.reason ?? $0.id }.joined(separator: "\n") ?? "本轮环境检测发现风险。",
                                 symbol: "exclamationmark.shield", tint: p.red, p: p)
                }
                if result.candidates.count > 1 {
                    InlineNotice(title: "检测到多个运行中的代理候选", detail: result.candidates.joined(separator: "、") + "。请核对实际监听入口与路由后重新检测；当前保持未确认。", symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                }
                TimelineView(.explicit(evidenceDisplayDates(until: result.expires_at))) { context in
                    let liveSupervised = monitor?.isEnvironmentReceiptStillLiveSupervised(result) == true
                    let expired = !liveSupervised && result.expires_at < context.date.timeIntervalSince1970
                    let historical = expired || store.currentEnvironmentIsHistorical
                    let previousRows = Dictionary(store.previousEnvironment.map { $0.rows.map { ($0.id, $0) } } ?? [],
                                                  uniquingKeysWith: { first, _ in first })
                    let checks = AtlasCheckGroups(rows: result.rows, historical: historical)
                    let resolvedCC = exitGeoCountryCode(result)
                    VStack(alignment: .leading, spacing: 10) {
                        ViewThatFits(in: .horizontal) {
                            HStack(alignment: .top, spacing: 14) {
                                EnvironmentAtlasPlate(result: result, p: p, historical: historical,
                                                      previousObserved: store.previousEnvironment?.observed_at,
                                                      compact: true,
                                                      geoCountryCode: resolvedCC,
                                                      geoCoordinate: exitGeoCoordinate(result),
                                                      geoCity: exitGeoCity(result),
                                                      ispSummary: exitIspSummary(result),
                                                      nativeBadge: exitNativeBadge(result),
                                                      liveEgress: monitor?.liveEgress,
                                                      syncingEnvironment: store.readingEnvironment,
                                                      leakChecks: leakChecks)
                                    .frame(minWidth: 460, maxWidth: .infinity)
                                sessionInspector.frame(minWidth: 400, maxWidth: 540)
                            }
                            VStack(spacing: 12) {
                                EnvironmentAtlasPlate(result: result, p: p, historical: historical,
                                                      previousObserved: store.previousEnvironment?.observed_at,
                                                      compact: true,
                                                      geoCountryCode: resolvedCC,
                                                      geoCoordinate: exitGeoCoordinate(result),
                                                      geoCity: exitGeoCity(result),
                                                      ispSummary: exitIspSummary(result),
                                                      nativeBadge: exitNativeBadge(result),
                                                      liveEgress: monitor?.liveEgress,
                                                      syncingEnvironment: store.readingEnvironment,
                                                      leakChecks: leakChecks)
                                sessionInspector
                            }
                        }
                        if historical && monitor?.liveEgress == nil {
                            Label(expired ? "历史样本 · 请重新检测" :
                                  store.detectionError.isEmpty ? "上下文已变化 · 上次样本仅供参考" : "本轮检测未完成 · 上次样本仅供参考",
                                  systemImage: "clock.badge.exclamationmark")
                                .font(WatchTypography.small).foregroundStyle(p.amber)
                        }
                        if !checks.attention.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                AtlasCaption(text: "本轮待核对 · \(checks.attention.count) 项", tint: p.amber)
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 280), alignment: .top)], spacing: 8) {
                                    ForEach(checks.attention) { row in
                                        environmentTile(row, historical: false, previous: previousRows[row.id])
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                Surface(p) {
                    VStack(alignment: .leading, spacing: 12) {
                        if let live = monitor?.liveEgress, !live.ip.isEmpty {
                            HStack(spacing: 10) {
                                Text(live.ip)
                                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                                    .textSelection(.enabled)
                                let loc = [live.country, live.city].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                                if !loc.isEmpty {
                                    Text(loc).font(WatchTypography.bodyStrong)
                                }
                                if let asn = live.asn, !asn.isEmpty {
                                    Text(asn).font(WatchTypography.caption).foregroundStyle(p.secondary)
                                }
                                Badge(text: "实时事件直推", color: p.mint)
                            }
                        }
                        Label(store.busy || store.readingEnvironment ? "正在同步详细环境检测项…" : "尚无完整环境回执。点击右上角「检测环境」开始检测。", systemImage: "network")
                            .font(WatchTypography.body).foregroundStyle(p.secondary)
                        sessionInspector
                    }
                }
            }
        }
    }
    private var homeSystemBaselineSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            environmentSettingsCard
            if let result = store.currentEnvironment {
                let historical = store.currentEnvironmentIsHistorical
                let previousRows = Dictionary(store.previousEnvironment.map { $0.rows.map { ($0.id, $0) } } ?? [],
                                              uniquingKeysWith: { first, _ in first })
                let checks = AtlasCheckGroups(rows: result.rows, historical: historical)
                ledger(result, checks: checks, historical: historical, previous: previousRows)
                HStack(spacing: 16) {
                    Label("悬停查看完整依据 · 点击固定 · Esc 关闭", systemImage: "cursorarrow")
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                    Spacer(minLength: 8)
                }
                DisclosureGroup("检测范围与数据来源") {
                    Text(tr(result.message)).padding(.top, 6)
                    Text("本次检测会请求出口、DNS、STUN 与服务响应，不携带账号凭据，也不保存候选为目标。受控启动的联网预检有独立开关。")
                    Text("DNS 与 UDP/STUN 为受控启动必检；国家相同不能替代实际出口与代理路径校验。WebRTC 检测只覆盖应用内 WebView，不能用来替其他应用作出无泄漏保证。")
                }.font(WatchTypography.caption).foregroundStyle(p.secondary)
            }
        }
    }
    private var activeChannelStrip: some View {
        let managed = monitor?.managedVpn
        let isManaged = managed?.mode == .managed
        let isManagedRunning = isManaged && managed?.runtime?.state == "running"
        let live = monitor?.liveEgress
        let isDirect = !isManaged && live?.vpn_mode == "direct"
        let stripIcon: String = {
            if isManaged { return isManagedRunning ? "lock.shield.fill" : "lock.trianglebadge.exclamationmark.fill" }
            if isDirect { return "exclamationmark.triangle.fill" }
            return "network.badge.shield.half.filled"
        }()
        let stripTint: Color = {
            if isManaged { return isManagedRunning ? p.mint : p.amber }
            if isDirect { return p.red }
            return p.blue
        }()
        let stripHeadline: String = {
            if isManaged {
                return isManagedRunning ? "受检通道：独立内置 VPN 隧道" : "受检通道：独立内置 VPN 未就绪"
            }
            if isDirect {
                return "受检通道：本机物理网络直连"
            }
            return "受检通道：复用本机外部 VPN"
        }()
        let nodeLabel: String = {
            if isManaged {
                if !isManagedRunning { return "已阻断本机直连回退" }
                return managed?.selectedNode?.name ?? managed?.runtime?.node_name ?? "未选定节点"
            }
            if isDirect {
                return "未开启有效外部 VPN"
            }
            if let liveNode = live?.selected_node?.trimmingCharacters(in: .whitespacesAndNewlines), !liveNode.isEmpty {
                return liveNode
            }
            let proxy = monitor?.snapshot?.proxy
            let raw = proxy?.mode == "global" ? proxy?.globalNode : proxy?.selectedNode
            if let raw, !raw.isEmpty { return raw }
            return "本机外部 VPN"
        }()
        return Surface(p, padding: 12) {
            HStack(spacing: 10) {
                Image(systemName: stripIcon)
                    .foregroundStyle(stripTint)
                Text(tr(stripHeadline))
                    .font(WatchTypography.captionStrong)
                Text("· \(tr(nodeLabel))")
                    .font(WatchTypography.caption)
                    .foregroundStyle(isDirect ? p.red : p.secondary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                PageLink(title: "切换 VPN 与节点", p: p) {
                    monitor?.page = .vpn
                }
            }
        }
    }
    private func environmentTile(_ row: EnvironmentCheckRow, historical: Bool, previous: EnvironmentCheckRow?) -> some View {
        EnvironmentCheckTile(row: row, p: p, stale: historical, previous: previous,
                             flags: row.id == "dns" ? dnsRecursiveFlags(leakChecks) : nil,
                             onConfirmBaseline: row.id == "ip_history" ? {
                                 Task {
                                     _ = await store.confirmBaseline()
                                     await store.refreshBackground()
                                 }
                             } : nil)
    }
    private func ledger(_ result: CurrentEnvironmentReceipt, checks: AtlasCheckGroups, historical: Bool, previous: [String: EnvironmentCheckRow]) -> some View {
        let subjects = AtlasSubject.allCases.filter { subject in
            checks.sections[subject] != nil ||
                (subject == .exit && result.display_facts?.local != nil) ||
                (subject == .leaks && leakChecks != nil)
        }
        let columns = [
            GridItem(.flexible(minimum: 340), spacing: 12, alignment: .top),
            GridItem(.flexible(minimum: 340), spacing: 12, alignment: .top)
        ]
        return Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    SectionHeading(title: "检测明细", p: p)
                    Spacer(minLength: 4)
                    Text("点击任意分组展开各项详情")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                LazyVGrid(columns: columns, alignment: .leading, spacing: 12) {
                    ForEach(subjects) { subject in
                        let rows = checks.sections[subject] ?? []
                        let hasModeTile = (subject == .exit && result.display_facts?.local != nil)
                        let hasRtcTile = (subject == .leaks && leakChecks != nil)
                        let extraCount = (hasModeTile ? 1 : 0) + (hasRtcTile ? 1 : 0)
                        let totalTileCount = rows.count + extraCount
                        let modeIssue: Int = {
                            guard hasModeTile, let local = result.display_facts?.local else { return 0 }
                            let m = local.tag?.api?.mode ?? local.rules?.actual_mode ?? ""
                            return (m == "rule" && (local.rules?.missing_domains?.count ?? 0) > 0) ? 1 : 0
                        }()
                        let modeUnknown: Int = {
                            guard hasModeTile, let local = result.display_facts?.local else { return 0 }
                            let m = local.tag?.api?.mode ?? local.rules?.actual_mode ?? ""
                            return (m.isEmpty || (m != "global" && m != "rule")) ? 1 : 0
                        }()
                        let rtcIssue: Int = {
                            guard hasRtcTile, let rtc = leakChecks?.rtc else { return 0 }
                            return rtc.verdict.state == .difference ? 1 : 0
                        }()
                        let rtcUnknown: Int = {
                            guard hasRtcTile, let rtc = leakChecks?.rtc else { return 0 }
                            return (rtc.verdict.state != .matched && rtc.verdict.state != .difference) ? 1 : 0
                        }()
                        let issueCount = rows.filter { ["fail", "warn"].contains($0.state) }.count + modeIssue + rtcIssue
                        let unknownCount = rows.filter { $0.state == "unknown" }.count + modeUnknown + rtcUnknown
                        let badgeText: String = {
                            if historical { return "\(totalTileCount) 项 · 历史" }
                            if issueCount > 0 { return "\(issueCount) 项待处理" }
                            if unknownCount > 0 { return "\(unknownCount) 项待确认" }
                            return "\(totalTileCount) 项正常"
                        }()
                        let badgeColor: Color = historical ? p.secondary : issueCount > 0 ? p.red : unknownCount > 0 ? p.amber : p.mint
                        DisclosureGroup {
                            VStack(spacing: 6) {
                                ForEach(rows) { row in
                                    environmentTile(row, historical: historical, previous: previous[row.id])
                                }
                                if subject == .exit, let local = result.display_facts?.local {
                                    EnvironmentModeTile(local: local, p: p, stale: historical)
                                }
                                if subject == .leaks, let leakChecks {
                                    EnvironmentWebRTCTile(state: leakChecks.rtc, p: p, stale: historical, open: { openLeakCheck(.webrtc) })
                                }
                            }.padding(.top, 8)
                        } label: {
                            HStack(alignment: .center, spacing: 10) {
                                Text(subject.index)
                                    .font(WatchTypography.monoSmall)
                                    .foregroundStyle(p.secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 3)
                                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(tr(subject.rawValue)).font(WatchTypography.bodyStrong)
                                    Text(tr(subject.summary(rows, extraCount: extraCount, historical: historical, rtc: leakChecks?.rtc)))
                                        .font(WatchTypography.small)
                                        .foregroundStyle(p.secondary)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 6)
                                Badge(text: badgeText, color: badgeColor)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
                        .padding(12)
                        .background(p.elevated.opacity(0.42), in: RoundedRectangle(cornerRadius: 9))
                        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
                    }
                }
            }.foregroundStyle(p.text)
        }
    }
    private var sessionInspector: some View {
        Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text("双 AI 会话与通道").font(WatchTypography.section)
                    Spacer(minLength: 4)
                    HStack(spacing: 10) {
                        Button { navigate(.accounts) } label: {
                            Label("启动与账号", systemImage: "arrow.right")
                        }.buttonStyle(.borderless)
                        Button { navigate(.protection) } label: {
                            Label("设置", systemImage: "slider.horizontal.3")
                        }.buttonStyle(.borderless)
                    }
                    .font(WatchTypography.small)
                }
                ForEach(MonitoredProduct.allCases) { product in
                    let session = store.sessionPresentation(for: product)
                    let channel = channelState(product)
                    let tint = sessionGuardTint(session)
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 15)
                            Text(product.title)
                                .font(WatchTypography.bodyStrong)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                            Spacer(minLength: 8)
                            Badge(text: channel?.protectionScopeLabel ?? session.title, color: tint)
                        }
                        Text(tr(session.detail.hasPrefix(session.title) ? session.detail : (session.title + " · " + session.detail)))
                            .font(WatchTypography.caption)
                            .foregroundStyle(session.tone == "danger" ? p.red : session.tone == "warning" ? p.amber : p.secondary)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
                }
                if hasLockedSession {
                    HStack(spacing: 8) {
                        Image(systemName: "lock.trianglebadge.exclamationmark.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(p.amber)
                        Text("会话因异常已锁定")
                            .font(WatchTypography.small.weight(.semibold))
                            .foregroundStyle(p.text)
                        Spacer(minLength: 4)
                        Button {
                            Task {
                                _ = await store.confirmBaseline()
                                await store.refreshBackground()
                            }
                        } label: {
                            Label("核准当前出口并解锁会话", systemImage: "lock.open.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.busy || store.hasUnsavedSettings)
                    }
                    .padding(.top, 2)
                }
            }.foregroundStyle(p.text).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
    private func isTransientReceiptMessage(_ text: String) -> Bool {
        text.contains("当前网络上下文未确认") || text.contains("当前代理上下文不可用") || text.contains("网络已变更")
    }

    /// Recursive-resolver countries from the latest DNS probe, de-duplicated
    /// in observation order; nil when nothing is on record.
    private func dnsRecursiveFlags(_ leakChecks: LeakCheckStore?) -> [String]? {
        guard let observations = leakChecks?.dns.result?.observations else { return nil }
        var seen = Set<String>()
        var order: [String] = []
        for item in observations where item.kind == "resolver" {
            if let country = item.country, !country.isEmpty, seen.insert(country).inserted { order.append(country) }
        }
        return order.isEmpty ? nil : order
    }
    private func sourceNoticeTint(_ notices: [EnvironmentSourceNotice]) -> Color {
        notices.contains { $0.severity == "fail" || $0.severity == "error" } ? p.red : notices.contains { $0.severity == "warn" } ? p.amber : p.secondary
    }
    private func contextTransitionDetail(_ value: EnvironmentContextTransition) -> String {
        if value.state == "changed" {
            let fields = value.changed_fields?.joined(separator: "、") ?? "代理或网络上下文"
            return "本轮开始后 \(fields) 已变化；结果不会作为当前启动许可。"
        }
        let unavailable = value.unavailable?.joined(separator: "、") ?? "代理上下文"
        return "\(unavailable) 暂未稳定；自动刷新会等待有效上下文后重试。"
    }
    private var hasLockedSession: Bool {
        for prod in MonitoredProduct.allCases {
            if let s = store.sessionEvidence(for: prod)?.session,
               (s.state == "locked" || s.phase == "locked") {
                return true
            }
        }
        if let s = store.currentEnvironment?.session_guard,
           (s.state == "locked" || s.phase == "locked") {
            return true
        }
        return false
    }

    private var environmentSettingsCard: some View {
        let savedCC = store.savedTargetCountry.uppercased()
        let savedTZ = store.savedTargetTimezone
        let savedLocale = store.savedTargetLocale
        let requireEN = store.savedRequireEnglish
        let savedIP = store.savedConfirmedExitIP

        let env = store.currentEnvironment
        let liveCC = (env?.egress_reference?.country ?? env?.display_facts?.online?.geo?.country ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let liveTZ = (env?.display_facts?.online?.geo?.timezone ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let liveIP = (env?.egress_reference?.ip ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        let ipRow = env?.rows.first(where: { $0.id == "ip_history" })
        let ipNeedsConfirm = (ipRow?.state == "warn" || ipRow?.state == "fail")
            && (!liveIP.isEmpty && (liveIP != (savedIP ?? "") || ipRow?.state == "fail"))
        let lockedSession = hasLockedSession

        let localDriftIDs: Set<String> = ["timezone", "locale", "language", "ipv6"]
        let localDriftRows = (env?.rows ?? []).filter {
            localDriftIDs.contains($0.id) && ["fail", "warn", "unknown"].contains($0.state)
        }
        let regionSwitched = !savedCC.isEmpty && liveCC.count == 2 && liveCC != savedCC

        let statusBadge: (text: String, color: Color) = {
            if lockedSession { return ("会话已锁定 · 待解锁", p.red) }
            if savedCC.isEmpty { return ("尚未设置", p.amber) }
            if regionSwitched { return ("出口地区已切换", p.blue) }
            if !localDriftRows.isEmpty { return ("\(localDriftRows.count) 项本机待对齐", p.amber) }
            if ipNeedsConfirm { return ("出口 IP 待核准", p.amber) }
            return ("已对齐", p.mint)
        }()

        let countryDisplay: String = {
            guard !savedCC.isEmpty else { return tr("未配置") }
            let name = WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: savedCC) ?? savedCC
            return "\(EnvironmentRegionCatalog.flag(for: savedCC)) \(name) (\(savedCC))"
        }()

        return Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 10) {
                    SectionHeading(title: "环境设置", p: p)
                    Badge(text: statusBadge.text, color: statusBadge.color)
                    Spacer(minLength: 8)
                    HStack(spacing: 8) {
                        if lockedSession {
                            Button {
                                Task {
                                    _ = await store.confirmBaseline()
                                    await store.refreshBackground()
                                }
                            } label: {
                                Label("核准当前出口并解锁会话", systemImage: "lock.open.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.amber)
                            .controlSize(.small)
                            .disabled(store.busy || store.hasUnsavedSettings)
                        } else if ipNeedsConfirm {
                            Button {
                                Task {
                                    _ = await store.confirmBaseline()
                                    await store.refreshBackground()
                                }
                            } label: {
                                Label("记住当前出口 IP", systemImage: "checkmark.circle")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(store.busy || store.hasUnsavedSettings)
                        }

                        if regionSwitched {
                            Button {
                                Task {
                                    await store.previewEnvironmentSettingsUpdate(syncSystem: true)
                                    if store.plan != nil && !store.failure {
                                        showReview = true
                                    }
                                }
                            } label: {
                                Label("同步为当前出口地区 (\(liveCC))…", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(store.busy || store.hasUnsavedSettings)
                        }

                        if !localDriftRows.isEmpty {
                            Button {
                                Task {
                                    await store.preview("repair")
                                    if let plan = store.plan, !plan.actions.isEmpty, !store.failure {
                                        showReview = true
                                    } else if !store.failure {
                                        _ = await store.detectCurrentEnvironment()
                                    }
                                }
                            } label: {
                                Label("一键对齐本机系统 (\(localDriftRows.count) 项)…", systemImage: "wrench.and.screwdriver")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(store.busy || store.hasUnsavedSettings)
                        }

                        Button("修改环境设置…") {
                            store.dismissMessage()
                            showEnvironmentAdjustment = true
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.busy || store.hasUnsavedSettings)
                    }
                }

                // Single concise summary strip of saved target settings
                HStack(spacing: 14) {
                    settingChip(label: "目标地区", value: countryDisplay, mono: false)
                    settingChip(label: "目标时区", value: savedTZ.isEmpty ? "—" : savedTZ, mono: true)
                    settingChip(label: "地区格式", value: savedLocale.isEmpty ? "—" : savedLocale, mono: true)
                    settingChip(label: "客户端语言", value: requireEN ? "English" : "不限", mono: false)
                    if let savedIP, !savedIP.isEmpty {
                        settingChip(label: "常用出口 IP", value: savedIP, mono: true)
                    }
                    Spacer(minLength: 0)
                }

                if lockedSession {
                    HStack(spacing: 8) {
                        Image(systemName: "lock.shield.fill").foregroundStyle(p.red)
                        Text(tr("检测到上次 AI 会话因网络波动进入安全锁存（即使出口已恢复为原 IP 也须人工确认）；确认当前出口安全后点击右上角「核准当前出口并解锁会话」即可恢复启动。"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                }

                if regionSwitched {
                    let liveName = WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: liveCC) ?? liveCC
                    let targetLocale = EnvironmentRegionCatalog.defaultLocale(for: liveCC)
                    HStack(spacing: 8) {
                        Image(systemName: "arrow.right.circle.fill").foregroundStyle(p.blue)
                        Text(tr("当前实测出口已变为 \(EnvironmentRegionCatalog.flag(for: liveCC)) \(liveName) (\(liveCC))"
                             + (liveTZ.isEmpty ? "" : " · 时区 \(savedTZ) → \(liveTZ)")
                             + " · 格式 \(savedLocale) → \(targetLocale)"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                }

                if !localDriftRows.isEmpty {
                    let summary = localDriftRows.map { "\(tr($0.name))：\(tr($0.current ?? $0.statusLabel))" }.joined(separator: "　·　")
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(p.amber)
                        Text(tr("检测到本机设置与目标环境不一致或待确认：\(summary)"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
                }

                if !lockedSession && ipNeedsConfirm {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill").foregroundStyle(p.amber)
                        Text(tr("当前实测出口 IP 为 \(liveIP)" + (savedIP.map { "（原基准 \($0)）" } ?? "") + "，核准后将更新基准并清理近期抖动轨迹。"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
                }

                if store.failure, !store.message.isEmpty {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill").foregroundStyle(p.red)
                        Text(tr(store.message))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                            .textSelection(.enabled)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                }
            }
        }
    }

    private func settingChip(label: String, value: String, mono: Bool) -> some View {
        HStack(spacing: 5) {
            Text(tr(label))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Text(tr(value))
                .font(mono ? WatchTypography.monoSmall : WatchTypography.captionStrong)
                .foregroundStyle(p.text)
                .lineLimit(1)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .background(p.elevated.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
    }
    private var accountsContent: some View {
        Group {
            UnifiedProductAccountCard(
                product: .claude,
                store: store,
                monitor: monitor,
                presence: desktopPresence,
                managedEntryControl: managedEntryControl,
                p: p,
                onConfirmPrune: { info in
                    confirm("清理 Claude 旧版 CLI",
                            "将删除 Watch 管理的 Claude 内置 CLI 与独立 CLI 旧版本目录（\(info.prunable_versions.joined(separator: "、"))，约 \(info.prunableMBText)），保留各来源当前最新版本。清理前需确保 Claude 桌面端与 CLI 已退出；不会触碰原版切换器目录。",
                            ["account", "prune-cli", "--product", "claude", "--apply"],
                            action: "清理旧版本",
                            destructive: true)
                },
                onOpenProtectionSettings: {
                    policyProduct = .claude
                    navigate(.protection)
                    monitor?.page = .protection
                },
                onFinishedSwitch: {
                    if returnToOverviewAfterSwitch { finished() }
                }
            )
            UnifiedProductAccountCard(
                product: .openAI,
                store: store,
                monitor: monitor,
                presence: desktopPresence,
                managedEntryControl: managedEntryControl,
                p: p,
                onConfirmPrune: { info in
                    confirm("清理 ChatGPT / Codex 旧版 CLI",
                            "将删除已检测到的 Codex CLI 旧版本目录（\(info.prunable_versions.joined(separator: "、"))，约 \(info.prunableMBText)），保留当前最新版本。清理前需确保 ChatGPT 桌面端与 Codex CLI 已退出。",
                            ["account", "prune-cli", "--product", "chatgpt", "--apply"],
                            action: "清理旧版本",
                            destructive: true)
                },
                onOpenProtectionSettings: {
                    policyProduct = .openAI
                    navigate(.protection)
                    monitor?.page = .protection
                },
                onFinishedSwitch: {
                    if returnToOverviewAfterSwitch { finished() }
                }
            )
            HStack {
                Label("环境与守护新鲜就绪时支持 <1s 免弹窗直通受控启动；存在阻断或未核验项时自动开启 5 项安全预检就地修复。", systemImage: "checkmark.shield")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                Spacer()
                Toggle("切换完成后自动返回环境页", isOn: $returnToOverviewAfterSwitch)
                    .font(WatchTypography.caption)
                    .controlSize(.small)
            }
            .padding(.horizontal, 4)
        }
    }

    /// Per-criterion actions for a running Claude session. The backend
    /// records a baseline at session start (HTTP exit, DNS recursive exit
    /// countries, WebRTC public candidates) and compares each round; a drift
    /// triggers the configured action, a missing or stale sample only warns.
    /// Each AI service declares its own policy, so the panel renders the
    /// catalog instead of one shape copied per service.
    private var protectionPolicyPanel: some View {
        let policy = AIPolicyCatalog.service(for: policyProduct)
        let gates = PrelaunchGateDescriptor.descriptors(for: policyProduct)
        let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]
        return Surface(p) {
            VStack(alignment: .leading, spacing: 14) {
                // Header: 02 · AI 应用专属配置 + Brand Pill Switcher + Live Channel Badge
                HStack(alignment: .center, spacing: 10) {
                    Text("02 · AI 应用配置")
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                    HStack(spacing: 4) {
                        ForEach(MonitoredProduct.allCases) { product in
                            let selected = policyProduct == product
                            Button {
                                withAnimation(.easeInOut(duration: 0.15)) { policyProduct = product }
                            } label: {
                                HStack(spacing: 6) {
                                    BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 14)
                                    Text(product.title)
                                        .font(selected ? WatchTypography.captionStrong : WatchTypography.caption)
                                }
                                .foregroundStyle(selected ? p.text : p.secondary)
                                .padding(.horizontal, 11).padding(.vertical, 5)
                                .background(
                                    selected ? p.surface : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 6)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6)
                                        .strokeBorder(selected ? p.border.opacity(0.85) : Color.clear, lineWidth: 1)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(3)
                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 8))
                    Spacer(minLength: 8)
                    if let badge = channelState(policyProduct)?.headerGatewayBadge {
                        Badge(
                            text: badge.text,
                            color: readinessColor(badge.tone)
                        )
                    } else {
                        Badge(text: "通道回执待读取", color: p.secondary)
                    }
                    PageLink(title: "查看连接路径", p: p) { openNetwork(policyProduct) }
                }

                Divider()

                // Sub-panel A: 受控桌面入口 (Opt-in) & 沙箱外旁路防线 & 当前所选应用会话详情
                VStack(alignment: .leading, spacing: 10) {
                    if let entryControl = managedEntryControl {
                        ManagedEntryPanel(control: entryControl, product: policyProduct, p: p)
                            .clipShape(RoundedRectangle(cornerRadius: 9))
                            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
                    }
                    ExternalBypassProtectionRow(store: store, autoSave: false, p: p)
                    if let evidence = store.sessionEvidence(for: policyProduct) {
                        DisclosureGroup("\(policyProduct.title) 当前会话基线详情") {
                            sessionGuardCard(evidence, product: policyProduct).padding(.top, 8)
                        }
                        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
                    }
                }

                Divider()

                // Sub-panel B: 启动前门禁要求（按当前所选 AI 应用独立配置）
                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .firstTextBaseline) {
                        Label("\(policyProduct.title) 启动前门禁要求", systemImage: "checkmark.shield")
                            .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                        Spacer()
                        Text("开启项未通过时将阻止受控启动；未开启项仅检测提示")
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                    LazyVGrid(columns: columns, spacing: 10) {
                        ForEach(gates) { gate in
                            prelaunchGateCard(gate)
                        }
                    }
                    ForEach(store.policyWarnings, id: \.self) {
                        Text(tr($0)).font(WatchTypography.small).foregroundStyle(p.amber)
                    }
                }
                .disabled(store.busy || !store.loaded)

                Divider()

                // Sub-panel C: 运行中异常处置策略（按当前所选 AI 应用独立配置）
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .firstTextBaseline) {
                        Label(tr(policy.title), systemImage: "bolt.shield")
                            .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                        Spacer()
                    }
                    Text(tr(policy.subtitle))
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    VStack(spacing: 0) {
                        ForEach(Array(policy.criteria.enumerated()), id: \.element.id) { index, criterion in
                            if index > 0 { Divider() }
                            policyCell(criterion, in: policy)
                                .padding(.horizontal, 12).padding(.vertical, 8)
                        }
                    }
                    .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
                }
                .disabled(store.busy || !store.loaded)

                Divider()

                // Sub-panel D: 当前 AI 应用卡片底部一体化保存栏
                HStack(alignment: .center, spacing: 12) {
                    Label(
                        tr(store.hasUnsavedSettings
                            ? "当前有未保存的 \(policyProduct.title) 保护策略修改"
                            : (channelState(policyProduct)?.policy_sync_label_zh ?? "当前应用保护策略已同步")),
                        systemImage: store.hasUnsavedSettings ? "pencil.circle.fill" : "checkmark.circle"
                    )
                    .font(WatchTypography.caption)
                    .foregroundStyle(store.hasUnsavedSettings ? p.amber : p.secondary)
                    Spacer()
                    if store.hasUnsavedSettings {
                        Button("撤销未保存修改") { store.discardChanges() }
                            .disabled(store.busy)
                    }
                    Button("保存 \(policyProduct.title) 设置") {
                        Task { await store.save(); await store.refreshBackground() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!store.hasUnsavedSettings || store.busy)
                }
            }
        }
    }

    private func prelaunchGateCard(_ gate: PrelaunchGateDescriptor) -> some View {
        let isManagedVpn = monitor?.managedVpn.mode == .managed
        let skippedInManaged = isManagedVpn && (gate.id == "claude_rules" || gate.id == "gpt_rules")
        let isEnabled = store.isOn(gate.setting, fallback: gate.fallback) && !skippedInManaged
        return HStack(alignment: .center, spacing: 10) {
            Image(systemName: gate.symbol)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(isEnabled ? p.blue : p.secondary)
                .frame(width: 26, height: 26)
                .background(p.elevated, in: RoundedRectangle(cornerRadius: 6))
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(tr(gate.title)).font(WatchTypography.captionStrong).foregroundStyle(p.text)
                    if skippedInManaged {
                        Text("内置 VPN 不适用")
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(p.elevated, in: RoundedRectangle(cornerRadius: 4))
                    } else if let badge = gate.badge {
                        Text(tr(badge))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.blue)
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(p.blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 4))
                    }
                }
                Text(tr(skippedInManaged ? "独立内置 VPN 模式下流量直通内置隧道，自动跳过外部 TAG 规则表核验" : gate.detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            Toggle(tr(gate.title), isOn: store.flag(gate.setting, fallback: gate.fallback))
                .toggleStyle(.switch)
                .controlSize(.small)
                .labelsHidden()
                .disabled(skippedInManaged)
        }
        .opacity(skippedInManaged ? 0.65 : 1.0)
        .padding(10)
        .background(
            isEnabled ? p.blue.opacity(0.05) : p.elevated.opacity(0.35),
            in: RoundedRectangle(cornerRadius: 9)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .strokeBorder(isEnabled ? p.blue.opacity(0.35) : p.border.opacity(0.6), lineWidth: 1)
        )
    }

    private func policyCell(_ criterion: PolicyCriterion, in policy: AIServicePolicy) -> some View {
        let selected = store.choice(policy.setting(criterion)).wrappedValue
        let actionTint: Color = selected == "force" ? p.red : selected == "close" ? p.amber : p.blue
        return HStack(spacing: 12) {
            Circle().fill(actionTint).frame(width: 6, height: 6)
            Text(tr(criterion.title)).font(WatchTypography.body)
            Spacer(minLength: 8)
            Picker(tr(criterion.title), selection: store.choice(policy.setting(criterion))) {
                ForEach(policy.actions) { Text(tr($0.title)).tag($0.id) }
            }
            .labelsHidden()
            .frame(width: 150)
            .disabled(policy.actions.count < 2)
            .help("选择此应用遇到该项风险时的处置")
        }
    }

    private var draftActions: some View {
        HStack(spacing: 10) {
            Button("保存设置") { Task { await store.save(); await store.refreshBackground() } }
                .buttonStyle(.borderedProminent).disabled(!store.hasUnsavedSettings || store.busy)
            if store.hasUnsavedSettings {
                Button("撤销未保存修改") { store.discardChanges() }.disabled(store.busy)
                Text("未保存").font(WatchTypography.small).foregroundStyle(p.amber)
            }
        }
    }

    private var globalInfrastructurePanel: some View {
        let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]
        let vpnMode = monitor?.managedVpn.mode ?? .external
        return Surface(p) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 10) {
                    Text("01 · 公用底座")
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                    SectionHeading(title: "后台守护与通道摘要", p: p)
                    Spacer(minLength: 8)
                    if let result = store.background {
                        Text(tr(result.evidenceSummary) + " · " + timeLabel(result.observed_at))
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                }

                if let result = store.background {
                    TimelineView(.explicit(evidenceDisplayDates(until: result.observed_at + 35))) { context in
                        let stale = !store.backgroundError.isEmpty || context.date.timeIntervalSince1970 - result.observed_at > 35
                        let coreServices = result.services.filter { $0.id != "original" }
                        VStack(alignment: .leading, spacing: 10) {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(coreServices) { service in
                                        let tint = stale ? p.secondary : service.healthy ? p.mint : service.state == "inactive" ? p.secondary : p.amber
                                        Badge(text: "\(service.title)：\(stale ? "上次状态" : service.statusLabel)", color: tint)
                                    }
                                }
                            }
                            DisclosureGroup("展开守护服务控制与原版保镖状态") {
                                LazyVGrid(columns: columns, spacing: 10) {
                                    ForEach(result.services) { service in
                                        serviceCard(service, stale: stale)
                                    }
                                }
                                .padding(.top, 8)
                            }
                            .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
                        }
                    }
                } else {
                    Text(store.busy ? "正在读取后台…" : "尚无后台状态，请刷新。")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary).padding(.vertical, 4)
                }

                Divider()

                HStack(spacing: 10) {
                    Image(systemName: vpnMode == .managed ? "lock.shield.fill" : "network.badge.shield.half.filled")
                        .foregroundStyle(vpnMode == .managed ? p.mint : p.blue)
                    Text("当前 VPN 模式：\(vpnMode == .managed ? "独立内置 VPN 隧道" : "复用本机外部 VPN")")
                        .font(WatchTypography.bodyStrong)
                    if vpnMode == .managed, let node = monitor?.managedVpn.selectedNode {
                        Text("· \(node.name)").font(WatchTypography.caption).foregroundStyle(p.secondary).lineLimit(1)
                    } else if vpnMode == .external {
                        Text("· \(tr(store.savedVpnExpectationSummary))").font(WatchTypography.caption).foregroundStyle(p.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    PageLink(title: "前往 VPN 与节点管理", p: p) {
                        monitor?.page = .vpn
                    }
                }
            }
        }
    }

    private func serviceCard(_ service: BackgroundServiceRow, stale: Bool) -> some View {
        let descriptor = BackgroundServiceCatalog.descriptor(service.id)
        let tint = stale ? p.secondary : service.healthy ? p.mint : service.state == "inactive" ? p.secondary : p.amber
        return DisclosureGroup {
            VStack(alignment: .leading, spacing: 7) {
                if let summary = service.evidenceSummary {
                    Text(tr(summary)).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                if let desired = service.desired {
                    Text(tr("保存设置：" + (desired ? "开启" : "关闭") + " · 实际状态见回读结果"))
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                if let successful = service.last_success_at {
                    Text(tr("最近有效巡检：") + timeLabel(successful)).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                if let checked = service.last_checked {
                    Text(tr("最近检查：") + timeLabel(checked)).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                HStack {
                    serviceControls(service, descriptor)
                }
                .controlSize(.small)
                .disabled(store.busy || store.hasUnsavedSettings)
                Text(tr("来源：") + tr(service.source)).font(WatchTypography.small).foregroundStyle(p.secondary)
            }
            .padding(.top, 8)
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Image(systemName: descriptor.symbol)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(p.blue)
                        .frame(width: 24, height: 24)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 6))
                    Text(tr(service.title)).font(WatchTypography.bodyStrong).lineLimit(1)
                    Spacer(minLength: 4)
                    Badge(text: stale ? "上次状态" : service.statusLabel, color: tint)
                }
                Text(tr(service.detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }
        }
        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        .padding(10)
        .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
    }

    private var protectionContent: some View {
        Group {
            if !store.backgroundError.isEmpty {
                InlineNotice(title: "后台状态读取未完成", detail: store.backgroundError, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }
            if let facts = store.background?.facts, facts.state == "fail" {
                InlineNotice(title: "当前保护风险", detail: facts.risks?.compactMap { $0.reason ?? $0.id }.joined(separator: "\n") ?? "后端已报告当前风险。",
                             symbol: "exclamationmark.shield", tint: p.red, p: p)
            }
            globalInfrastructurePanel
            protectionPolicyPanel
            Surface(p) {
                DisclosureGroup("底层发布源与公钥维护", isExpanded: $showSettings) {
                    VStack(alignment: .leading, spacing: 14) {
                        settingsPanel
                        Divider()
                        HStack(spacing: 8) {
                            Text("原版切换器 A–D 存档已升级为无损增量导入与四槽设备指纹去重自检。")
                                .font(WatchTypography.caption)
                                .foregroundStyle(p.secondary)
                            Spacer()
                            PageLink(title: "前往「启动与账号」管理导入", p: p) {
                                navigate(.accounts)
                            }
                        }
                    }
                    .padding(.top, 12)
                }
                .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
            }
        }
    }

    /// What a service offers is read from its descriptor — which setting its
    /// switch owns, how the action reads and what it requires first — instead
    /// of comparing the service id against a list of known names.
    @ViewBuilder
    private func serviceControls(_ service: BackgroundServiceRow,
                                 _ descriptor: BackgroundServiceCatalog.Descriptor) -> some View {
        if let toggle = descriptor.toggle {
            if descriptor.requiresSource && !store.updateSourceReady {
                Button("配置本项目发布源…") { showSettings = true; showSource = true }
                if service.desired == true { serviceButton("预览关闭更新设置", toggle, enable: false) }
            } else {
                let outOfSync = service.state == "mismatch"
                    || (descriptor.requiresEnabled && service.desired == true && !store.isOn(Setting.enabled))
                if outOfSync { serviceButton(descriptor.syncTitle, toggle, enable: service.desired ?? true) }
                serviceButton(service.desired == true ? descriptor.disableTitle : descriptor.enableTitle,
                              toggle, enable: service.desired != true)
            }
        } else {
            Label(tr(descriptor.note ?? "此服务由本工具单独管理。"), systemImage: "link")
                .font(WatchTypography.caption).foregroundStyle(p.secondary)
        }
    }
    private func serviceButton(_ title: String, _ setting: FlagSetting, enable: Bool) -> some View {
        Button(tr(title)) { Task { await store.previewProtection(setting.key, enable: enable); showReview = store.plan != nil } }
    }
    private func sessionGuardCard(_ evidence: SessionProtectionEvidence, product: MonitoredProduct = .claude) -> some View {
        let session = evidence.session
        let isLocked = session.state == "locked" || session.phase == "locked"
        let value = evidence.presentation(at: store.loginClock.timeIntervalSince1970)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                SessionProtectionStatusView(value: value, p: p)
                if isLocked {
                    Button {
                        Task {
                            _ = await store.confirmBaseline()
                            await store.refreshBackground()
                        }
                    } label: {
                        Label("核准当前出口并解锁会话", systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.amber)
                    .controlSize(.small)
                    .disabled(store.busy || store.hasUnsavedSettings)
                }
            }
            if session.baseline != nil || session.current != nil || (session.reason != nil && session.state != "idle") || session.locked_at != nil {
                Surface(p) {
                    VStack(alignment: .leading, spacing: 9) {
                        if let baseline = session.baseline {
                            Text(tr("会话基准：") + egressText(baseline)).font(WatchTypography.caption)
                        }
                        if let current = session.current {
                            Text(tr(session.state == "locked" ? "阻断时出口：" : "最近核验出口：") + egressText(current)).font(WatchTypography.caption)
                        }
                        if let reason = session.reason, session.state != "idle" {
                            Text(tr(session.state == "locked" ? "触发原因：" : "检测情况：") + tr(reason.detail)).font(WatchTypography.caption).foregroundStyle(sessionGuardTint(value))
                            if let observed = reason.observed_at {
                                Text(tr("原因时间：") + timeLabel(observed)).font(WatchTypography.small).foregroundStyle(p.secondary)
                            }
                        }
                        if let locked = session.locked_at {
                            Text(tr("锁存时间：") + timeLabel(locked)).font(WatchTypography.small).foregroundStyle(p.secondary)
                        }
                        Text("明确风险时按 \(product.title) 已配置策略立即处置；未知状态不会宣称已完成检测。").font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                }
            }
        }
    }
    private func egressText(_ value: EgressReference) -> String {
        [value.ip, value.country].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " / ")
    }
    private func sessionGuardTint(_ value: SessionProtectionPresentation) -> Color {
        value.tone == "danger" ? p.red : value.tone == "warning" ? p.amber : value.tone == "success" ? p.mint : p.secondary
    }
    private var settingsPanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(store.updateSourceIsBuiltin
                 ? "已内置官方 GitHub 发布源（anyun-hy/agent-watch），日常检查更新请直接使用左下角「检查更新」；下方仅在需要自定义测试源时使用。"
                 : "此处供本项目发布维护使用。未内置公钥且未手动填写发布源与固定公钥时，自动更新显示尚不可用。")
                .font(WatchTypography.caption).foregroundStyle(p.secondary)
            TextField("本项目 HTTPS 发布清单（留空则使用内置源）", text: store.text(Setting.updateURL)).textFieldStyle(.roundedBorder)
            Text("固定 RSA 公钥（PEM，留空则使用内置公钥）").font(WatchTypography.caption)
            TextEditor(text: store.text(Setting.updatePublicKey)).font(WatchTypography.mono).frame(height: 84)
            if store.hasUnsavedSettings {
                HStack(spacing: 10) {
                    Button("保存发布源设置") { Task { await store.save(); await store.refreshBackground() } }
                        .buttonStyle(.borderedProminent).disabled(store.busy)
                    Button("撤销修改") { store.discardChanges() }.disabled(store.busy)
                }
            }
        }
        .font(WatchTypography.caption)
        .disabled(store.busy || !store.loaded)
    }

    private func readinessColor(_ tone: ChannelReadinessTone) -> Color {
        switch tone {
        case .ready: return p.mint
        case .warning: return p.amber
        case .blocked: return p.red
        case .neutral: return p.secondary
        }
    }

    private var changeReview: some View {
        let isRegionUpdate = store.planCommand == "set-region"
        let actionCount = store.plan?.actions.count ?? 0
        let summary = store.plan?.target_summary
        let canConfirm: Bool = {
            if store.busy || store.hasUnsavedSettings || store.plan == nil { return false }
            if isRegionUpdate { return true }
            return actionCount > 0
        }()
        let confirmButtonTitle: String = {
            if isRegionUpdate {
                return actionCount > 0 ? "保存设置并执行 \(actionCount) 项本机对齐" : "保存环境设置"
            }
            return "应用 \(actionCount) 项变更"
        }()

        return VStack(alignment: .leading, spacing: 16) {
            Text(isRegionUpdate ? "确认保存环境设置" : "确认具体变更").font(WatchTypography.pageTitle)
            Text(isRegionUpdate
                 ? "核对即将生效的目标环境设置与需要同步的本机系统项。"
                 : "每项列出修改前后的值和权限范围。Agent Watch 与原版保镖独立管理。")
                .font(WatchTypography.caption).foregroundStyle(p.secondary)

            if let summary {
                VStack(alignment: .leading, spacing: 8) {
                    Text("新的目标环境设置").font(WatchTypography.captionStrong)
                    HStack(spacing: 12) {
                        Text("\(EnvironmentRegionCatalog.flag(for: summary.country)) 地区 \(summary.country)")
                        Text("时区 \(summary.timezone)").font(WatchTypography.monoSmall)
                        Text("格式 \(summary.locale)").font(WatchTypography.monoSmall)
                        if let ip = summary.ip, !ip.isEmpty {
                            Text("出口 IP \(ip)").font(WatchTypography.monoSmall)
                        }
                    }
                    .font(WatchTypography.caption)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(store.plan?.actions ?? []) { action in changeRow(action) }
                    if actionCount == 0 {
                        Text(isRegionUpdate
                             ? "本机 Mac 时区与地区格式已与目标设置一致，无需修改系统偏好，将直接保存目标环境设置。"
                             : "当前本机系统已对齐目标设置，无需修改。")
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }.frame(maxHeight: 300)

            if !store.message.isEmpty && store.failure {
                Text(tr(store.message)).font(WatchTypography.caption).foregroundStyle(p.amber).textSelection(.enabled)
            }
            HStack {
                Button("取消") { showReview = false }.disabled(store.busy)
                Spacer()
                Button(tr(confirmButtonTitle)) {
                    Task { await store.applyPreview(); if !store.failure { showReview = false } }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canConfirm)
            }
        }.padding(24).frame(width: 590).foregroundStyle(p.text).background(p.surface).interactiveDismissDisabled(store.busy)
    }
    private var gatewayBrokerAdminReady: Bool {
        FileManager.default.fileExists(atPath: "/Library/PrivilegedHelperTools/io.local.watchpanel.gateway/control.sock")
    }
    private func changeRow(_ action: SwitcherRepairAction) -> some View {
        let adminReady = gatewayBrokerAdminReady
        let badgeText: String = {
            if action.scope == "administrator" {
                return adminReady ? "已授权免密" : "管理员"
            }
            if action.scope == "preferences" { return "系统偏好" }
            if action.scope == "application" { return "应用" }
            return "本工具"
        }()
        let badgeColor: Color = {
            if action.scope == "administrator" {
                return adminReady ? p.mint : p.amber
            }
            return p.blue
        }()
        return VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text(tr(action.title)).font(WatchTypography.bodyStrong)
                Spacer()
                Badge(text: badgeText, color: badgeColor)
            }
            Text(tr(action.detail ?? "具体值未返回，请重新生成预览。")).font(WatchTypography.caption).foregroundStyle(p.secondary).textSelection(.enabled)
        }.padding(12).frame(maxWidth: .infinity, alignment: .leading).background(p.elevated, in: RoundedRectangle(cornerRadius: 9))
    }
    private func timeLabel(_ epoch: Double) -> String { Date(timeIntervalSince1970: epoch).formatted(date: .numeric, time: .shortened) }
}

struct EnvironmentCheckTile: View {
    let row: EnvironmentCheckRow
    let p: Palette
    var stale = false
    /// Same row from the previous detection receipt; when its value or state
    /// differs, the tile shows what this refresh actually changed.
    var previous: EnvironmentCheckRow?
    /// Recursive-resolver country codes for the DNS row; displayed as small
    /// flag chips under the value.
    var flags: [String]? = nil
    var onConfirmBaseline: (() -> Void)? = nil
    @State private var presentation = EnvironmentDetailPresentation()
    @State private var previewTask: Task<Void, Never>?
    @State private var closeTask: Task<Void, Never>?
    @State private var copiedBrowserGeoURL = false
    private var tint: Color {
        if stale || row.state == "info" || row.state == "cached" { return p.secondary }
        return row.state == "ok" ? p.mint : row.state == "fail" ? p.red : p.amber
    }
    private var value: String {
        guard let current = row.current, !current.isEmpty else { return row.detail }
        return current == "unknown" ? "尚未取得验证依据" : current
    }
    /// Only live, current samples carry the diff; a historical badge already
    /// tells the whole "not current" story without mixing in a change marker.
    private var changeNote: String? {
        guard row.id != "guard", !stale, let previous, previous.current != row.current || previous.state != row.state else { return nil }
        if let old = previous.current, !old.isEmpty, old != row.current { return "上一轮：" + old }
        return "上一轮：" + previous.statusLabel
    }
    private var showReference: Bool { row.id == "timezone" || row.id == "locale" || row.state == "fail" || row.state == "cached" }

    var body: some View {
        card
            .accessibilityLabel(row.name + "，" + row.statusLabel + "，" + value)
            .accessibilityHint("按空格键固定检测依据与来源，再次激活或按 Esc 关闭")
            .accessibilityValue(presentation.isPinned ? "详情已固定" : "")
            .onHover { inside in
                presentation.hoverCard(inside)
                updateHover()
            }
            .popover(isPresented: popoverBinding, arrowEdge: .trailing) { popoverDetails }
            .onExitCommand(perform: dismiss)
            .onDisappear(perform: dismiss)
    }
    private var popoverBinding: Binding<Bool> {
        Binding(get: { presentation.isPresented }, set: { if !$0 { dismiss() } })
    }
    private var popoverDetails: some View {
        EnvironmentCheckDetails(row: row, p: p, pinned: presentation.isPinned,
            togglePin: { presentation.togglePin(); updateHover() }, close: dismiss, stale: stale,
            onConfirmBaseline: onConfirmBaseline)
            .watchDisplayEnvironment()
            .onHover { inside in
                presentation.hoverDetails(inside)
                updateHover()
            }
            .onExitCommand(perform: dismiss)
    }
    private var card: some View {
        Button {
            cancelTasks()
            presentation.activate()
        } label: {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: row.categorySymbol).font(.system(size: 16, weight: .medium))
                        .foregroundStyle(tint).frame(width: 30, height: 30)
                        .background(tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 6) {
                            Text(tr(row.name)).font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                            Spacer(minLength: 0)
                            Label(tr(stale ? "历史样本" : row.statusLabel), systemImage: stale ? "clock" : row.statusSymbol)
                                .font(WatchTypography.small).foregroundStyle(tint)
                                .padding(.horizontal, 6).padding(.vertical, 3)
                                .background(tint.opacity(0.10), in: Capsule())
                            Image(systemName: presentation.isPinned ? "pin.fill" : "info.circle")
                                .font(.system(size: 11, weight: .medium)).foregroundStyle(p.secondary)
                                .accessibilityHidden(true)
                        }
                        Text(tr(value)).font(WatchTypography.caption).foregroundStyle(p.text)
                            .lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                        if let note = changeNote {
                            Label(tr(note), systemImage: "arrow.triangle.2.circlepath")
                                .font(WatchTypography.small).foregroundStyle(p.blue)
                                .lineLimit(1)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(p.blue.opacity(0.10), in: Capsule())
                                .accessibilityLabel(tr("与上一轮相比有变化，") + tr(note))
                        }
                        if !stale, let flags, !flags.isEmpty {
                            HStack(spacing: 6) {
                                Text("递归出口").font(WatchTypography.small).foregroundStyle(p.secondary)
                                ForEach(flags, id: \.self) { code in
                                    Text(countryFlag(code) + " " + code)
                                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                                        .monospacedDigit()
                                }
                            }.accessibilityElement(children: .combine)
                                .accessibilityLabel(tr("DNS 递归出口国家：") + flags.joined(separator: "、"))
                        }
                        if showReference, let reference = row.reference {
                            Text(tr("要求：") + tr(reference)).font(WatchTypography.small).foregroundStyle(p.secondary).lineLimit(2)
                        }
                        if row.id == "ip_history" && (row.state == "warn" || row.state == "fail") {
                            VStack(alignment: .leading, spacing: 4) {
                                if let changedAt = row.changed_detected_at {
                                    Label(tr("变更为当前 IP：") + environmentTimelineStamp(changedAt), systemImage: "clock.arrow.circlepath")
                                        .font(WatchTypography.small).foregroundStyle(p.amber)
                                } else {
                                    Label("与基准不一致，已拦截启动", systemImage: "hand.raised.fill")
                                        .font(WatchTypography.small).foregroundStyle(p.amber)
                                }
                                if let confirmedIP = row.confirmed_ip, !confirmedIP.isEmpty {
                                    let baselineNote: String = {
                                        if let lastSeen = row.last_baseline_seen_at {
                                            return tr("原基准 \(confirmedIP) · 最后在线 \(environmentTimelineStamp(lastSeen))")
                                        }
                                        if let confirmedAt = row.confirmed_at {
                                            return tr("原基准 \(confirmedIP) · 核准于 \(environmentTimelineStamp(confirmedAt))")
                                        }
                                        return tr("原基准 \(confirmedIP)")
                                    }()
                                    Text(baselineNote)
                                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }
                        if let sampled = row.sampled_at {
                            Text(tr(row.state == "cached" ? "上次有效采样：" : (row.sample_reused == true ? "复用采样：" : "采样时间：")) + environmentSummaryTime(sampled))
                                .font(WatchTypography.small).foregroundStyle(p.secondary)
                        }
                        if !stale, row.id == "ip_history", (row.state == "warn" || row.state == "fail"), let onConfirmBaseline {
                            HStack(spacing: 8) {
                                Button {
                                    onConfirmBaseline()
                                } label: {
                                    Label("核准为新基准", systemImage: "checkmark.seal.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                Text("点击卡片查看完整轨迹")
                                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                            }
                            .padding(.top, 2)
                        }
                        if !stale, row.id == "location", (row.state == "fail" || row.state == "warn") {
                            HStack(spacing: 8) {
                                Button {
                                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                                        NSWorkspace.shared.open(url)
                                    }
                                } label: {
                                    Label("前往关闭系统定位…", systemImage: "location.slash.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                Text("关闭后点击重新检查")
                                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                            }
                            .padding(.top, 2)
                        }
                        if !stale, row.id == "browser_location", (row.state == "fail" || row.state == "warn") {
                            let targetURL = row.settings_url ?? "chrome://settings/content/location"
                            HStack(spacing: 8) {
                                Button {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(targetURL, forType: .string)
                                    copiedBrowserGeoURL = true
                                } label: {
                                    Label(copiedBrowserGeoURL ? "已复制设置地址" : "复制定位设置地址", systemImage: copiedBrowserGeoURL ? "checkmark.circle.fill" : "doc.on.doc")
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                Text(targetURL)
                                    .font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                                    .lineLimit(1)
                            }
                            .padding(.top, 2)
                        }
                    }
                }.frame(maxWidth: .infinity, minHeight: 48, alignment: .topLeading)
            .padding(10)
            .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(
                !stale && row.state == "fail" ? p.red.opacity(0.4) : p.border.opacity(0.65), lineWidth: 1))
            .contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    private func dismiss() { cancelTasks(); presentation.dismiss() }
    private func cancelTasks() {
        previewTask?.cancel(); previewTask = nil
        closeTask?.cancel(); closeTask = nil
    }
    private func updateHover() {
        cancelTasks()
        if presentation.shouldPreview {
            previewTask = Task { @MainActor in
                try? await Task.sleep(nanoseconds: 350_000_000)
                guard !Task.isCancelled else { return }
                presentation.previewIfNeeded()
            }
        } else if presentation.shouldClose {
            closeTask = Task { @MainActor in
                try? await Task.sleep(nanoseconds: 200_000_000)
                guard !Task.isCancelled else { return }
                presentation.closeIfNeeded()
            }
        }
    }
}

/// Synthetic grid card (same pattern as the WebRTC tile): names the proxy
/// routing mode the audit actually observed — 全局 or 规则 — plus the exit
/// node and rule-table coverage. Evidence-only display; never gates.
private struct EnvironmentModeTile: View {
    let local: EnvironmentLocalFacts
    let p: Palette
    let stale: Bool
    private var api: EnvironmentTagAPI? { local.tag?.api }
    private var rules: EnvironmentRulesEvidence? { local.rules }
    private var mode: String { api?.mode ?? rules?.actual_mode ?? "" }
    private var status: (label: String, symbol: String, tint: Color, value: String) {
        if stale { return ("历史样本", "clock", p.secondary, "环境采样已过期；重新检测后显示当前模式。") }
        if mode.isEmpty {
            let reason = api?.reason ?? rules?.detail ?? ""
            return ("未取得", "questionmark.circle.fill", p.amber,
                    "未能读取代理路由模式" + (reason.isEmpty ? "；请确认代理客户端控制接口可用。" : "；" + reason))
        }
        if mode == "global" {
            let node = api?.global_node ?? api?.selected_node ?? ""
            return ("全局模式", "arrow.triangle.branch", p.mint,
                    "全部流量统一走单一出口节点，规则表不参与匹配。" + (node.isEmpty ? "" : "出口节点：" + node))
        }
        if mode == "rule" {
            let missing = rules?.missing_domains?.count ?? 0
            let covered = rules?.covered_domains?.count ?? 0
            let coverage = missing > 0 ? "规则表缺失 \(missing) 项域名覆盖。" : (covered > 0 ? "规则表覆盖 \(covered) 项域名。" : "")
            return ("规则模式", "list.bullet.rectangle", p.blue,
                    "流量按规则表逐条匹配，未覆盖的域名可能绕过代理直连。" + coverage)
        }
        return ("未识别模式", "questionmark.circle.fill", p.amber, "代理运行在 \(mode) 模式；实际流量走向见连接页。")
    }
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: status.symbol)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(status.tint).frame(width: 30, height: 30)
                .background(status.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text("代理模式").font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                    Spacer(minLength: 0)
                    Label(tr(status.label), systemImage: status.symbol).font(WatchTypography.small).foregroundStyle(status.tint)
                        .padding(.horizontal, 6).padding(.vertical, 3).background(status.tint.opacity(0.10), in: Capsule())
                }
                Text(tr(status.value)).font(WatchTypography.caption).foregroundStyle(p.text)
                    .lineLimit(3).frame(maxWidth: .infinity, alignment: .leading)
                if let detail = rules?.detail, !detail.isEmpty, !stale, !mode.isEmpty {
                    Text(tr(detail)).font(WatchTypography.small).foregroundStyle(p.secondary).lineLimit(2)
                }
            }
        }.frame(maxWidth: .infinity, minHeight: 48, alignment: .topLeading).padding(10)
            .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(
                !stale && mode == "rule" && (rules?.missing_domains?.count ?? 0) > 0 ? p.amber.opacity(0.4) : p.border.opacity(0.65), lineWidth: 1))
            .accessibilityElement(children: .combine)
            .accessibilityLabel("代理模式，" + status.label + "，" + status.value)
    }
}

private struct EnvironmentWebRTCTile: View {
    let state: LeakCheckState
    let p: Palette
    let stale: Bool
    let open: () -> Void
    private var status: (label: String, symbol: String, tint: Color, value: String) {
        if stale { return ("历史样本", "clock", p.secondary, "环境采样已过期；WebRTC 最近结果见详情") }
        if state.running { return ("更新中", "arrow.triangle.2.circlepath", p.blue, state.result == nil ? "正在采集当前 WebView 的 ICE/STUN 候选" : "正在更新；保留上次检测结果") }
        switch state.verdict.state {
        case .matched: return ("已核对", "checkmark.circle.fill", p.mint, state.verdict.title)
        case .difference: return ("出口差异", "exclamationmark.triangle", p.amber, state.verdict.title)
        case .incomplete, .unconfigured: return ("检测未完成", "exclamationmark.triangle.fill", p.amber, state.verdict.detail)
        case .cancelled: return ("已取消", "stop.circle", p.amber, state.verdict.detail)
        case .idle: return ("尚未检测", "clock", p.secondary, "等待自动检测或打开详情立即检测")
        case .running: return ("更新中", "arrow.triangle.2.circlepath", p.blue, "正在采集当前 WebView 的 ICE/STUN 候选")
        }
    }
    var body: some View {
        Button(action: open) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "antenna.radiowaves.left.and.right").font(.system(size: 16, weight: .medium))
                    .foregroundStyle(status.tint).frame(width: 30, height: 30)
                    .background(status.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        Text("WebRTC 泄漏检测").font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                        Spacer(minLength: 0)
                        Label(tr(status.label), systemImage: status.symbol).font(WatchTypography.small).foregroundStyle(status.tint)
                            .padding(.horizontal, 6).padding(.vertical, 3).background(status.tint.opacity(0.10), in: Capsule())
                    }
                    Text(tr(status.value)).font(WatchTypography.caption).foregroundStyle(p.text).lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                    if let result = state.result { Text(tr("采样于 ") + environmentSummaryTime(result.finishedAt)).font(WatchTypography.small).foregroundStyle(p.secondary) }
                }
            }.frame(maxWidth: .infinity, minHeight: 48, alignment: .topLeading).padding(10)
                .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(status.tint.opacity(0.35), lineWidth: 1))
        }.buttonStyle(.plain).accessibilityLabel("WebRTC 泄漏检测，" + status.label)
    }
}

private struct EnvironmentIPQualitySummary: View {
    @ObservedObject var store: IpIntelStore
    let environment: CurrentEnvironmentReceipt
    let p: Palette
    let openIPScore: (String) -> Void
    private var egressRow: EnvironmentCheckRow? {
        environment.rows.first(where: { $0.id == "egress" })
    }
    private var ip: String? {
        guard let raw = egressRow?.current else { return nil }
        return raw.components(separatedBy: " / ").first.flatMap { LeakIPAddress($0.trimmingCharacters(in: .whitespacesAndNewlines))?.canonical }
    }
    var body: some View {
        guard let ip else { return AnyView(EmptyView()) }
        let report = store.report(for: ip)
        let fresh = store.isFresh(ip)
        let effectiveCompany = report?.company_name ?? report?.asOrganization ?? egressRow?.company_name ?? egressRow?.as_org ?? ""
        let isResidential = report?.is_residential ?? egressRow?.is_residential
        let isDatacenter = report?.is_datacenter ?? egressRow?.is_datacenter
        let nativeLabel = report?.usage?.native_label ?? ""
        let typeBadge = report?.usage?.label ?? (isResidential == true ? "家庭住宅宽带 (ISP)" : (isDatacenter == true ? "机房 / 数据中心" : (egressRow?.nature ?? "")))
        let rdns = report?.rdns ?? egressRow?.rdns ?? ""
        let location = [report?.country, report?.region, report?.city].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")

        return AnyView(Surface(p, padding: 12) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("出口 IP 纯净度与运营商画像", systemImage: "shield.lefthalf.filled.badge.checkmark").font(WatchTypography.bodyStrong)
                    if !nativeLabel.isEmpty {
                        Badge(text: nativeLabel, color: report?.usage?.native_status == "native" ? p.mint : p.amber)
                    }
                    if !typeBadge.isEmpty {
                        Badge(text: typeBadge, color: isResidential == true ? p.mint : p.blue)
                    }
                    Spacer()
                    Text(store.isRunning ? "评估中…" : report == nil ? "待评估" : fresh ? "本轮实测" : "缓存资料")
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                    PageLink(title: "打开网络全景诊断", p: p) { openIPScore(ip) }
                }
                if let report, let score = report.score {
                    HStack(alignment: .top, spacing: 18) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(score.value)")
                                .font(.system(size: 26, weight: .bold, design: .monospaced))
                                .foregroundStyle(score.value >= 85 ? p.mint : score.value >= 65 ? p.blue : p.amber)
                            Text("纯净分 · \(score.label)").font(WatchTypography.small).foregroundStyle(p.secondary)
                        }.frame(minWidth: 92, alignment: .leading)

                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                Text("\(report.asn.map { "AS\($0)" } ?? "AS—") · \(effectiveCompany)")
                                    .font(WatchTypography.captionStrong)
                                    .lineLimit(1)
                                if let abuse = report.abuser?.company.raw, !abuse.isEmpty {
                                    Text("滥用度 \(abuse)")
                                        .font(WatchTypography.small.monospaced())
                                        .foregroundStyle(p.secondary)
                                }
                            }
                            HStack(spacing: 12) {
                                if !location.isEmpty {
                                    Label(location, systemImage: "mappin.and.ellipse")
                                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                                }
                                if !rdns.isEmpty {
                                    Text("PTR: \(rdns)")
                                        .font(WatchTypography.small.monospaced()).foregroundStyle(p.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if let ts = report.finishedAt {
                        Text("采样时间：" + environmentSummaryTime(ts) + " · 纯 Rust 权威多源聚合（ipapi.is + RIPEstat RPKI + DoH PTR）")
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                } else {
                    Text("正在通过纯 Rust 权威情报链评估本轮公网出口 IP 的纯净度、原生性与历史滥用率。")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
            }
        })
    }
}

func environmentSummaryTime(_ epoch: Double) -> String {
    Date(timeIntervalSince1970: epoch).formatted(date: .numeric, time: .shortened)
}

func environmentTimelineStamp(_ epoch: Double) -> String {
    Date(timeIntervalSince1970: epoch).formatted(
        .dateTime.month(.twoDigits).day(.twoDigits).hour(.twoDigits(amPM: .omitted)).minute(.twoDigits).second(.twoDigits)
    )
}

/// Any ISO 3166-1 alpha-2 code renders as its regional flag via Unicode
/// regional indicators (same mechanism the backend uses for egress cards).
/// Non-2-letter input degrades to the plain text instead of garbage.
func countryFlag(_ code: String) -> String {
    let upper = code.uppercased()
    guard upper.count == 2, upper.unicodeScalars.allSatisfy({ ("A"..."Z").contains(String($0)) }) else { return code }
    let scalars = upper.unicodeScalars.map { Unicode.Scalar(0x1F1E6 + ($0.value - 65)) }.compactMap { $0 }
    return scalars.count == 2 ? String(String.UnicodeScalarView(scalars)) : code
}


struct EnvironmentCheckDetails: View {
    let row: EnvironmentCheckRow
    let p: Palette
    let pinned: Bool
    let togglePin: () -> Void
    let close: () -> Void
    var stale = false
    var onConfirmBaseline: (() -> Void)? = nil
    @State private var contentHeight: CGFloat = 240

    private var tint: Color {
        if stale || row.state == "info" || row.state == "cached" { return p.secondary }
        return row.state == "ok" ? p.mint : row.state == "fail" ? p.red : p.amber
    }
    private var value: String {
        guard let current = row.current, !current.isEmpty, current != "unknown" else { return "尚未取得验证依据" }
        return current
    }
    private var copyText: String {
        let stamp = row.state == "cached" ? "上次有效采样：" : (row.sample_reused == true ? "复用采样：" : "采样时间：")
        var lines = [
            row.name + " · " + (stale ? "历史样本" : row.statusLabel),
            "实测：" + value,
            "判定依据：" + (row.reference ?? "无独立参考值"),
            "说明：" + row.detail
        ]
        if let asn = row.asn_num, !asn.isEmpty { lines.append("ASN: AS\(asn)") }
        if let isp = row.isp, !isp.isEmpty { lines.append("服务商/ISP: \(isp)") }
        if let company = row.company_name ?? row.as_org, !company.isEmpty { lines.append("企业/归属: \(company)") }
        if let rdns = row.rdns, !rdns.isEmpty { lines.append("反向DNS: \(rdns)") }
        if let loc = row.location, !loc.isEmpty { lines.append("定位: \(loc)") }
        lines.append("来源：" + (row.source ?? row.scope))
        if let sampled = row.sampled_at { lines.append(stamp + environmentSummaryTime(sampled)) }
        if let error = row.query_error, !error.isEmpty { lines.append("本次查询失败：" + error) }
        return lines.filter { !$0.isEmpty }.joined(separator: "\n")
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 9) {
                Image(systemName: row.categorySymbol).foregroundStyle(tint)
                Text(tr(row.name)).font(WatchTypography.bodyStrong)
                Spacer(minLength: 4)
                Button(action: togglePin) {
                    Image(systemName: pinned ? "pin.fill" : "pin")
                }.help(pinned ? "取消固定" : "固定详情，移开鼠标后保留")
                    .accessibilityLabel(pinned ? "取消固定详情" : "固定详情")
                Button(action: close) { Image(systemName: "xmark") }
                    .help("关闭详情（Esc）").accessibilityLabel("关闭详情")
            }.buttonStyle(.plain)
            Label(tr(stale ? "历史样本 · 请重新检测" : row.statusLabel), systemImage: stale ? "clock" : row.statusSymbol)
                .font(WatchTypography.caption).foregroundStyle(tint)
            ScrollView {
                details.background(GeometryReader { geometry in
                    Color.clear.preference(key: EnvironmentDetailHeight.self, value: geometry.size.height)
                })
            }.frame(height: min(320, max(60, contentHeight)))
                .onPreferenceChange(EnvironmentDetailHeight.self) { height in
                    if height > 0 { contentHeight = height }
                }
            Divider().overlay(p.border)
            HStack {
                Text(pinned ? "已固定 · 可选择并复制文字" : "点击卡片或图钉可固定")
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                Spacer()
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(copyText, forType: .string)
                } label: { Label("复制", systemImage: "doc.on.doc") }
                    .buttonStyle(.borderless).font(WatchTypography.caption)
                    .accessibilityLabel("复制本项完整检测依据")
            }
        }.padding(16).frame(width: 436, alignment: .leading)
            .foregroundStyle(p.text).background(p.surface)
            .environment(\.colorScheme, p.dark ? .dark : .light)
    }
    private var details: some View {
        VStack(alignment: .leading, spacing: 12) {
            detail("实测", value)
            if let reference = row.reference { detail("判定依据", reference) }
            detail("说明", row.detail)

            if row.id == "egress" || row.id == "asn" || row.isp != nil || row.as_org != nil || row.company_name != nil {
                asnAndOperatorSection
            }

            if row.id == "ip_history" || row.confirmed_ip != nil {
                ipHistorySection
                if let onConfirm = onConfirmBaseline, row.id == "ip_history", (row.state == "warn" || row.state == "fail") {
                    HStack(spacing: 8) {
                        Button {
                            onConfirm()
                            close()
                        } label: {
                            Label("核准实测 IP 为新基准", systemImage: "checkmark.seal.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        Text("核准后重新核验并解除拦截").font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                    .padding(8)
                    .background(p.elevated.opacity(0.85), in: RoundedRectangle(cornerRadius: 6))
                }
            }

            detail("来源", row.source ?? row.scope)
            if let sampled = row.sampled_at {
                detail(row.state == "cached" ? "上次有效采样" : (row.sample_reused == true ? "复用采样" : "采样时间"), environmentSummaryTime(sampled))
            }
            if let error = row.query_error, !error.isEmpty { detail("本次查询失败", error) }
        }.frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
    }

    @ViewBuilder
    private var asnAndOperatorSection: some View {
        let asn = row.asn_num ?? ""
        let isp = row.isp ?? ""
        let company = row.company_name ?? row.as_org ?? ""
        let kind = row.asn_kind ?? ""
        let rdns = row.rdns ?? ""
        let loc = row.location ?? ""
        let res = row.is_residential
        let nature = row.nature ?? ""

        if !asn.isEmpty || !isp.isEmpty || !company.isEmpty || !rdns.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("ASN / 运营商详细归属").font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
                VStack(alignment: .leading, spacing: 5) {
                    if !asn.isEmpty {
                        attributeRow("ASN", "AS\(asn)")
                    }
                    if !isp.isEmpty {
                        attributeRow("服务商 / ISP", isp)
                    }
                    if !company.isEmpty {
                        attributeRow("ASN 归属 / 企业", company)
                    }
                    if !nature.isEmpty {
                        attributeRow("使用场景 / 评估", nature)
                    } else if let res {
                        attributeRow("标记类型", res ? "家庭住宅 IP (原生)" : "数据中心 / 机房")
                    }
                    if !kind.isEmpty {
                        attributeRow("ASN 自报类型", kind == "backbone" ? "backbone (骨干网)" : kind)
                    }
                    if let count = row.asn_ipv4_count {
                        attributeRow("ASN IPv4 总量", String(count))
                    }
                    if let tbps = row.asn_tbps, !tbps.isEmpty {
                        attributeRow("预估带宽", tbps)
                    }
                    if let alloc = row.asn_allocated, !alloc.isEmpty {
                        attributeRow("ASN 注册日期", alloc)
                    }
                    if !rdns.isEmpty {
                        attributeRow("反向 DNS (rDNS)", rdns)
                    }
                    if !loc.isEmpty {
                        attributeRow("地区定位", loc)
                    }
                }
                .padding(8)
                .background(p.elevated.opacity(0.7), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    @ViewBuilder
    private var ipHistorySection: some View {
        if let entries = row.history_entries, !entries.isEmpty {
            VStack(alignment: .leading, spacing: 7) {
                Text("出口变迁时间轴与基准对比").font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
                if row.changed_detected_at != nil || row.last_baseline_seen_at != nil {
                    HStack(spacing: 12) {
                        if let lastSeen = row.last_baseline_seen_at {
                            Text(tr("原基准最后在线：") + environmentTimelineStamp(lastSeen))
                        }
                        if let changedAt = row.changed_detected_at {
                            Text(tr("新出口首次发现：") + environmentTimelineStamp(changedAt))
                                .foregroundStyle(p.amber)
                        }
                    }
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                }
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(entries) { entry in
                        let isCurrent = entry.role == "current"
                        let isBaseline = entry.role == "confirmed_baseline"
                        let roleColor: Color = isCurrent ? (row.state == "ok" ? p.mint : p.amber) : isBaseline ? p.blue : p.secondary
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(alignment: .center, spacing: 8) {
                                Text(tr(entry.label ?? entry.role ?? "记录"))
                                    .font(WatchTypography.small.weight(.medium))
                                    .foregroundStyle(roleColor)
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(roleColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
                                Text(entry.ip)
                                    .font(WatchTypography.captionStrong)
                                    .monospaced()
                                    .lineLimit(1)
                                    .fixedSize(horizontal: true, vertical: false)
                                Spacer(minLength: 4)
                                if let node = entry.node, !node.isEmpty {
                                    Text(node)
                                        .font(WatchTypography.small)
                                        .foregroundStyle(p.secondary)
                                        .lineLimit(1)
                                }
                            }
                            if let stampLine = historyEntryTimeSummary(entry) {
                                Text(tr(stampLine))
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.secondary)
                                    .monospacedDigit()
                            }
                        }
                        .padding(.horizontal, 8).padding(.vertical, 6)
                        .background(p.surface.opacity(0.65), in: RoundedRectangle(cornerRadius: 5))
                    }
                }
                .padding(8)
                .background(p.elevated.opacity(0.7), in: RoundedRectangle(cornerRadius: 6))
            }
        } else if let confirmed = row.confirmed_ip, !confirmed.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Text("已确认基准 IP").font(WatchTypography.small).foregroundStyle(p.secondary)
                Text(confirmed).font(WatchTypography.caption).monospaced().lineLimit(1)
            }
        }
    }

    private func historyEntryTimeSummary(_ entry: HistoryEntry) -> String? {
        var parts: [String] = []
        if let confirmed = entry.confirmed_at {
            parts.append("基准核准 " + environmentTimelineStamp(confirmed))
        }
        if let first = entry.first_seen, let last = entry.last_seen {
            if abs(last - first) < 5 {
                parts.append("观测于 " + environmentTimelineStamp(last))
            } else {
                parts.append("首次 " + environmentTimelineStamp(first) + " · 最后 " + environmentTimelineStamp(last))
            }
        } else if let last = entry.last_seen {
            parts.append("最后观测 " + environmentTimelineStamp(last))
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private func attributeRow(_ label: String, _ val: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(tr(label)).font(WatchTypography.small).foregroundStyle(p.secondary).frame(width: 110, alignment: .leading)
            Text(tr(val)).font(WatchTypography.caption).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }
    private func detail(_ title: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(tr(title)).font(WatchTypography.small).foregroundStyle(p.secondary)
            Text(tr(text)).font(WatchTypography.caption).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct EnvironmentDetailHeight: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = nextValue() }
}

private func evidenceDisplayDates(until timestamp: Double) -> [Date] {
    let now = Date()
    let expiry = Date(timeIntervalSince1970: timestamp.nextUp)
    return timestamp.isFinite && expiry > now ? [now, expiry] : [now]
}

/// Observes `monitor.panoramaFocus` so the unified home page keeps the default view
/// compact (hero + 4 KPI cards + system baseline) and swaps in deep diagnostic modules
/// on demand without stacking two full pages vertically.
private struct HomeUnifiedEnvironmentWorkbench: View {
    @ObservedObject var monitor: MonitorStore
    @ObservedObject var ipIntel: IpIntelStore
    let p: Palette
    let topNoticeAndHero: () -> AnyView
    let systemBaselinePanel: () -> AnyView

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            topNoticeAndHero()
            NetworkPanoramaPage(
                store: monitor,
                ipIntel: ipIntel,
                aiChecks: monitor.aiChecks,
                leakChecks: monitor.leakChecks,
                p: p,
                embedded: true
            )
            if monitor.panoramaFocus != .all {
                HStack(spacing: 10) {
                    Text(tr("当前已展开：\(monitor.panoramaFocus.rawValue) · 下方环境设置与 17 项系统检测明细保持常驻"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Spacer()
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            monitor.panoramaFocus = .all
                        }
                    } label: {
                        Label("收起详情 · 返回系统检测概览", systemImage: "xmark.circle.fill")
                            .font(WatchTypography.captionStrong)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.horizontal, 4)
            }
            systemBaselinePanel()
        }
    }
}

// MARK: - Environment Settings Region Catalog & Sheet

enum EnvironmentRegionCatalog {
    struct RegionOption: Identifiable, Hashable {
        let code: String
        let name: String
        let locale: String
        let timezones: [(id: String, label: String)]
        var id: String { code }
        var flag: String { EnvironmentRegionCatalog.flag(for: code) }
        static func == (lhs: Self, rhs: Self) -> Bool { lhs.code == rhs.code }
        func hash(into hasher: inout Hasher) { hasher.combine(code) }
    }

    static let presets: [RegionOption] = [
        .init(code: "JP", name: "日本", locale: "ja_JP", timezones: [("Asia/Tokyo", "东京 (Asia/Tokyo)")]),
        .init(code: "US", name: "美国", locale: "en_US", timezones: [
            ("America/Los_Angeles", "美西 · 洛杉矶 (America/Los_Angeles)"),
            ("America/New_York", "美东 · 纽约 (America/New_York)"),
            ("America/Chicago", "美中 · 芝加哥 (America/Chicago)"),
            ("America/Denver", "山地 · 丹佛 (America/Denver)")
        ]),
        .init(code: "GB", name: "英国", locale: "en_GB", timezones: [("Europe/London", "伦敦 (Europe/London)")]),
        .init(code: "SG", name: "新加坡", locale: "en_SG", timezones: [("Asia/Singapore", "新加坡 (Asia/Singapore)")]),
        .init(code: "HK", name: "香港", locale: "zh_HK", timezones: [("Asia/Hong_Kong", "香港 (Asia/Hong_Kong)")]),
        .init(code: "TW", name: "台湾", locale: "zh_TW", timezones: [("Asia/Taipei", "台北 (Asia/Taipei)")]),
        .init(code: "DE", name: "德国", locale: "de_DE", timezones: [("Europe/Berlin", "柏林 (Europe/Berlin)")]),
        .init(code: "KR", name: "韩国", locale: "ko_KR", timezones: [("Asia/Seoul", "首尔 (Asia/Seoul)")]),
        .init(code: "NL", name: "荷兰", locale: "en_NL", timezones: [("Europe/Amsterdam", "阿姆斯特丹 (Europe/Amsterdam)")]),
        .init(code: "FR", name: "法国", locale: "fr_FR", timezones: [("Europe/Paris", "巴黎 (Europe/Paris)")]),
        .init(code: "CA", name: "加拿大", locale: "en_CA", timezones: [
            ("America/Toronto", "多伦多 (America/Toronto)"),
            ("America/Vancouver", "温哥华 (America/Vancouver)")
        ]),
        .init(code: "AU", name: "澳大利亚", locale: "en_AU", timezones: [
            ("Australia/Sydney", "悉尼 (Australia/Sydney)"),
            ("Australia/Melbourne", "墨尔本 (Australia/Melbourne)")
        ])
    ]

    static func defaultLocale(for country: String) -> String {
        let cc = country.uppercased()
        if let found = presets.first(where: { $0.code == cc }) {
            return found.locale
        }
        return "en_\(cc)"
    }

    static func flag(for countryCode: String) -> String {
        let clean = countryCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard clean.count == 2 else { return "🌐" }
        var scalars = String.UnicodeScalarView()
        for scalar in clean.unicodeScalars {
            guard scalar.value >= 65 && scalar.value <= 90,
                  let flagScalar = UnicodeScalar(127397 + scalar.value) else {
                return "🌐"
            }
            scalars.append(flagScalar)
        }
        return String(scalars)
    }
}

private struct EnvironmentSettingsSheet: View {
    enum SelectionMode: String, CaseIterable, Identifiable {
        case followEgress = "跟随当前出口自动设置（推荐）"
        case manual = "手动选择目标地区与时区"
        var id: String { rawValue }
    }

    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore?
    let p: Palette
    let onClose: () -> Void

    @State private var mode: SelectionMode = .followEgress
    @State private var selectedCountry: String = "JP"
    @State private var selectedTimezone: String = "Asia/Tokyo"
    @State private var syncSystem: Bool = true
    @State private var initialized = false

    private var selectedOption: EnvironmentRegionCatalog.RegionOption {
        EnvironmentRegionCatalog.presets.first(where: { $0.code == selectedCountry })
            ?? EnvironmentRegionCatalog.presets[0]
    }

    private var activePlanMatchesSelection: Bool {
        guard let summary = store.plan?.target_summary, store.planCommand == "set-region" else { return false }
        if summary.sync_system != syncSystem { return false }
        switch mode {
        case .followEgress:
            return summary.mode == "egress"
        case .manual:
            return summary.mode == "manual"
                && summary.country.uppercased() == selectedCountry.uppercased()
                && summary.timezone == selectedTimezone
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("修改环境设置").font(WatchTypography.pageTitle)
                    Text("设定受控 AI 运行要求的目标地区与时区，并可同步对齐本机 Mac 系统设置。")
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }
                Spacer(minLength: 8)
                Button { onClose() } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(p.secondary)
                }
                .buttonStyle(.plain)
                .disabled(store.busy)
            }

            // Mode selector
            HStack(spacing: 4) {
                ForEach(SelectionMode.allCases) { item in
                    let active = mode == item
                    Button {
                        mode = item
                        Task { await requestPreview() }
                    } label: {
                        Text(tr(item.rawValue))
                            .font(active ? WatchTypography.captionStrong : WatchTypography.caption)
                            .foregroundStyle(active ? p.text : p.secondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .background(active ? p.surface : Color.clear, in: RoundedRectangle(cornerRadius: 7))
                            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(active ? p.border.opacity(0.85) : Color.clear, lineWidth: 1))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(3)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 9))
            .disabled(store.busy)

            if mode == .followEgress {
                followEgressCard
            } else {
                manualPickerCard
            }

            Toggle("同时将本机 Mac 时区、地区格式及所需 IPv6 对齐到此设置", isOn: $syncSystem)
                .font(WatchTypography.caption)
                .disabled(store.busy)
                .onChange(of: syncSystem) { _, _ in
                    Task { await requestPreview() }
                }

            previewSummaryBox

            if let receiptID = store.plan?.restorable_receipt_id, !receiptID.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.uturn.backward.circle")
                        .foregroundStyle(p.secondary)
                    Text("需要恢复上次修改前的 Mac 时区或地区格式？")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Spacer(minLength: 4)
                    Button("恢复上次系统设置") {
                        Task {
                            await store.restoreLastSystemSettings(receiptID: receiptID)
                            if !store.failure { onClose() }
                        }
                    }
                    .buttonStyle(.borderless)
                    .font(WatchTypography.caption)
                    .disabled(store.busy)
                }
            }

            if store.failure, !store.message.isEmpty {
                InlineNotice(title: "未能生成设置预览", detail: store.message, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            Divider()

            HStack {
                Button("取消") { onClose() }
                    .disabled(store.busy)
                Spacer()
                Button {
                    Task { await requestPreview() }
                } label: {
                    Label(store.busy ? "正在读取…" : "刷新预览", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .disabled(store.busy)

                let actionCount = store.plan?.actions.count ?? 0
                Button(actionCount > 0 ? "保存设置并对齐本机 (\(actionCount) 项)" : "保存环境设置") {
                    Task {
                        if !activePlanMatchesSelection {
                            await requestPreview()
                        }
                        guard activePlanMatchesSelection, !store.failure else { return }
                        await store.applyPreview()
                        if !store.failure {
                            onClose()
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.busy || store.failure || store.plan == nil)
            }
        }
        .padding(22)
        .frame(width: 620)
        .foregroundStyle(p.text)
        .background(p.surface)
        .interactiveDismissDisabled(store.busy)
        .task {
            guard !initialized else { return }
            initialized = true
            let savedCC = store.savedTargetCountry.uppercased()
            if EnvironmentRegionCatalog.presets.contains(where: { $0.code == savedCC }) {
                selectedCountry = savedCC
            }
            let savedTZ = store.savedTargetTimezone
            if selectedOption.timezones.contains(where: { $0.id == savedTZ }) {
                selectedTimezone = savedTZ
            } else if let first = selectedOption.timezones.first {
                selectedTimezone = first.id
            }
            await requestPreview()
        }
    }

    private var followEgressCard: some View {
        let isManaged = monitor?.managedVpn.mode == .managed
        let channelName = isManaged
            ? "独立内置 VPN 隧道（\(monitor?.managedVpn.selectedNode?.name ?? "当前节点")）"
            : "复用本机外部 VPN"
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: isManaged ? "lock.shield.fill" : "network.badge.shield.half.filled")
                    .foregroundStyle(isManaged ? p.mint : p.blue)
                Text("当前检测通道：\(channelName)")
                    .font(WatchTypography.captionStrong)
            }
            Text("自动探测当前生效通道的真实出口国家、对应标准时区与地区格式，并将其保存为新的环境设置。")
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
    }

    private var manualPickerCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text("目标地区")
                    .font(WatchTypography.captionStrong)
                    .frame(width: 70, alignment: .leading)
                Picker("目标地区", selection: $selectedCountry) {
                    ForEach(EnvironmentRegionCatalog.presets) { opt in
                        let locName = WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: opt.code) ?? tr(opt.name)
                        Text("\(opt.flag) \(locName) (\(opt.code))").tag(opt.code)
                    }
                }
                .labelsHidden()
                .onChange(of: selectedCountry) { _, _ in
                    if let first = selectedOption.timezones.first {
                        selectedTimezone = first.id
                    }
                    Task { await requestPreview() }
                }
            }
            HStack(spacing: 12) {
                Text("目标时区")
                    .font(WatchTypography.captionStrong)
                    .frame(width: 70, alignment: .leading)
                Picker("目标时区", selection: $selectedTimezone) {
                    ForEach(selectedOption.timezones, id: \.id) { tz in
                        Text(tr(tz.label)).tag(tz.id)
                    }
                }
                .labelsHidden()
                .onChange(of: selectedTimezone) { _, _ in
                    Task { await requestPreview() }
                }
            }
            HStack(spacing: 12) {
                Text("地区格式")
                    .font(WatchTypography.captionStrong)
                    .frame(width: 70, alignment: .leading)
                Text(selectedOption.locale)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
    }

    @ViewBuilder
    private var previewSummaryBox: some View {
        if store.busy {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(mode == .followEgress ? "正在核对当前通道出口与本机状态…" : "正在生成环境设置变更预览…")
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 9))
        } else if let plan = store.plan, store.planCommand == "set-region", let summary = plan.target_summary {
            let oldCC = store.savedTargetCountry.uppercased()
            let oldTZ = store.savedTargetTimezone
            let oldLocale = store.savedTargetLocale
            VStack(alignment: .leading, spacing: 10) {
                Text("变更对比预览").font(WatchTypography.captionStrong)
                VStack(spacing: 6) {
                    diffLine(title: "目标地区", before: oldCC.isEmpty ? "未配置" : oldCC, after: summary.country)
                    diffLine(title: "目标时区", before: oldTZ.isEmpty ? "未配置" : oldTZ, after: summary.timezone)
                    diffLine(title: "地区格式", before: oldLocale.isEmpty ? "未配置" : oldLocale, after: summary.locale)
                    if let ip = summary.ip, !ip.isEmpty {
                        diffLine(title: "出口 IP 记录", before: store.savedConfirmedExitIP ?? "未记录", after: ip)
                    }
                }
                if !plan.actions.isEmpty {
                    Divider()
                    Text("将同步执行的本机系统修改（\(plan.actions.count) 项）")
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                    let adminReady = FileManager.default.fileExists(
                        atPath: "/Library/PrivilegedHelperTools/io.local.watchpanel.gateway/control.sock"
                    )
                    ForEach(plan.actions) { action in
                        HStack {
                            Text("• \(tr(action.title))")
                                .font(WatchTypography.caption)
                            Spacer()
                            Badge(
                                text: action.scope == "administrator"
                                    ? (adminReady ? "已授权免密" : "需管理员授权")
                                    : (action.scope == "preferences" ? "系统偏好" : "本工具"),
                                color: action.scope == "administrator"
                                    ? (adminReady ? p.mint : p.amber)
                                    : p.blue
                            )
                        }
                    }
                } else {
                    Text(syncSystem
                         ? "✓ 本机 Mac 时区与地区格式已与上述设置一致，无需修改系统偏好。"
                         : "已关闭本机系统同步，仅保存更新 Agent Watch 环境设置。")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.mint)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
        }
    }

    private func diffLine(title: String, before: String, after: String) -> some View {
        let changed = before != after
        return HStack(spacing: 8) {
            Text(tr(title))
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
                .frame(width: 82, alignment: .leading)
            if changed {
                Text(tr(before))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                Image(systemName: "arrow.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(p.blue)
                Text(tr(after))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.blue)
                Spacer()
                Badge(text: "将更新", color: p.blue)
            } else {
                Text(tr(after))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                Spacer()
                Text("保持不变")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
        }
    }

    private func requestPreview() async {
        switch mode {
        case .followEgress:
            await store.previewEnvironmentSettingsUpdate(syncSystem: syncSystem)
        case .manual:
            await store.previewEnvironmentSettingsUpdate(
                manualCountry: selectedCountry,
                manualTimezone: selectedTimezone,
                syncSystem: syncSystem
            )
        }
    }
}

import AppKit
import CoreLocation
import SwiftUI

enum SwitcherSection: String, CaseIterable {
    case environment = "总控台", accounts = "账号与切号", protection = "策略与设置"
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
    let finished: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var policyTabNamespace
    @AppStorage("returnToOverviewAfterSwitch") private var returnToOverviewAfterSwitch = true
    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"
    @State private var compactHeroStack = false
    @State private var expandedServiceID: String? = nil
    @State private var showEnvironmentAdjustment = false
    @State private var showSettings = false
    @State private var policyProduct: MonitoredProduct = .claude
    @State private var showSource = false
    @State private var showReview = false
    @State private var showCurrentReview = false
    @State private var confirmation = false
    @State private var pendingTitle = ""
    @State private var pendingMessage = ""
    @State private var pendingAction = "确认"
    @State private var pendingDestructive = false
    @State private var pendingArguments: [String] = []
    @State private var applyingSetup = false
    @State private var showSourceNoticePopover = false
    @State private var coldStartIPCopied = false
    @State private var coldStartIPMasked = false
    @State private var autoSaveTask: Task<Void, Never>?
    @State private var autoSavingPolicy = false
    @State private var gatewayBrokerAdminReady = false

    nonisolated fileprivate static func probeGatewayBrokerAdminReady() -> Bool {
        FileManager.default.fileExists(atPath: "/Library/PrivilegedHelperTools/io.local.watchpanel.gateway/control.sock")
    }

    private func refreshGatewayBrokerAdminReady() async {
        let ready = await Task.detached(priority: .utility) {
            Self.probeGatewayBrokerAdminReady()
        }.value
        if gatewayBrokerAdminReady != ready {
            gatewayBrokerAdminReady = ready
        }
    }

    private func confirm(_ title: String, _ message: String, _ args: [String], action: String, destructive: Bool = false) {
        pendingTitle = title; pendingMessage = message; pendingArguments = args
        pendingAction = action; pendingDestructive = destructive; applyingSetup = false; confirmation = true
    }

    private func schedulePolicyAutoSave(immediate: Bool = true) {
        autoSaveTask?.cancel()
        autoSaveTask = Task { @MainActor in
            if !immediate {
                try? await Task.sleep(nanoseconds: 650_000_000)
            }
            guard !Task.isCancelled else { return }
            guard store.hasUnsavedSettings, !store.busy else { return }
            autoSavingPolicy = true
            await store.save()
            await store.refreshBackground()
            autoSavingPolicy = false
        }
    }

    private func autoSavingFlag(_ key: FlagSetting, fallback: FlagSetting? = nil) -> Binding<Bool> {
        let base = store.flag(key, fallback: fallback)
        return Binding(
            get: { base.wrappedValue },
            set: { newValue in
                base.wrappedValue = newValue
                schedulePolicyAutoSave(immediate: true)
            }
        )
    }

    private func autoSavingChoice(_ setting: ChoiceSetting) -> Binding<String> {
        let base = store.choice(setting)
        return Binding(
            get: { base.wrappedValue },
            set: { newValue in
                base.wrappedValue = newValue
                schedulePolicyAutoSave(immediate: true)
            }
        )
    }

    private func autoSavingText(_ key: TextSetting) -> Binding<String> {
        let base = store.text(key)
        return Binding(
            get: { base.wrappedValue },
            set: { newValue in
                base.wrappedValue = newValue
                schedulePolicyAutoSave(immediate: false)
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            header
            if store.failure, !store.message.isEmpty, !showReview {
                HStack(alignment: .top, spacing: 10) {
                    InlineNotice(title: "操作未完成", detail: store.message, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        .textSelection(.enabled)
                    if store.hasUnsavedSettings {
                        Button(tr("重试同步")) {
                            schedulePolicyAutoSave(immediate: true)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.busy)

                        Button(tr("撤销")) {
                            store.discardChanges()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.busy)
                    }
                    Button { store.dismissMessage() } label: { Image(systemName: "xmark") }
                        .buttonStyle(.borderless).accessibilityLabel(tr("关闭错误提示"))
                }
            }
            switch section {
            case .environment: environmentContent
            case .accounts: accountsContent
            case .protection: protectionContent
            }
        }
            .task(id: section) {
                await refreshGatewayBrokerAdminReady()
                if !store.loaded { await store.load() }
                if store.chatGPTAccounts == nil {
                    await store.refreshChatGPTAccounts(maxAge: 10.0)
                }
                if store.antigravityAccounts == nil {
                    await store.refreshAntigravityAccounts(maxAge: 10.0)
                }
            }
            .onChange(of: showReview) { _, isPresented in
                if isPresented {
                    Task { await refreshGatewayBrokerAdminReady() }
                }
            }
            .onChange(of: store.busy) { _, busy in
                if !busy && showReview {
                    Task { await refreshGatewayBrokerAdminReady() }
                }
                if section == .protection, !busy, store.hasUnsavedSettings, !store.failure {
                    schedulePolicyAutoSave(immediate: true)
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: .watchPageDidSwitch)) { note in
                guard section == .protection, (note.object as? Page) != .protection else { return }
                autoSaveTask?.cancel()
                autoSaveTask = nil
                if store.hasUnsavedSettings && !store.busy {
                    Task {
                        await store.save()
                        await store.refreshBackground()
                    }
                }
            }
            .onDisappear {
                autoSaveTask?.cancel()
                autoSaveTask = nil
                if store.hasUnsavedSettings && !store.busy {
                    Task {
                        await store.save()
                        await store.refreshBackground()
                    }
                }
            }
            .alert(tr(pendingTitle), isPresented: $confirmation) {
                Button(tr("取消"), role: .cancel) {}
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
            .sheet(isPresented: $showCurrentReview) {
                CurrentReviewSheet(p: p, onClose: { showCurrentReview = false })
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

    private struct EnvironmentHeaderQuickState {
        let lockedSession: Bool
        let baselineNeedsConfirm: Bool
        let vpnDrifted: Bool
        let regionSwitched: Bool
        let liveCC: String
        let repairableDriftRows: [EnvironmentCheckRow]
        let locationDriftRows: [EnvironmentCheckRow]

        var needsHostAlignment: Bool {
            regionSwitched || !repairableDriftRows.isEmpty || !locationDriftRows.isEmpty
        }
    }

    private var environmentQuickState: EnvironmentHeaderQuickState {
        let savedCC = store.savedTargetCountry.uppercased()
        let savedIP = store.savedConfirmedExitIP
        let env = store.currentEnvironment
        let liveMode = (monitor?.liveEgress?.vpn_mode ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let isDirect = monitor?.managedVpn.mode != .managed && liveMode == "direct"
        let liveCC = (monitor?.liveEgress?.country ?? env?.egress_reference?.country ?? env?.display_facts?.online?.geo?.country ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let liveIP = (effectiveHeroExitIP(env) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        let ipRow = env?.rows.first(where: { $0.id == "ip_history" })
        let ipDriftedFromSaved = !isDirect
            && liveCC != "CN"
            && !liveIP.isEmpty
            && ((ipRow?.state == "warn" || ipRow?.state == "fail")
                || (savedIP?.isEmpty == false && liveIP != savedIP))
        let vpnDrifted = monitor?.managedVpn.mode != .managed
            && !isDirect
            && liveCC != "CN"
            && (monitor?.vpnSupervision?.vpn_match?.state == "mismatched"
                || monitor?.vpnSupervision?.requires_migration == true)

        let repairIDs: Set<String> = ["timezone", "locale", "language", "ipv6"]
        let repairRows = (env?.rows ?? []).filter {
            repairIDs.contains($0.id) && ["fail", "warn", "unknown"].contains($0.state)
        }
        let locIDs: Set<String> = ["location", "browser_location"]
        let locRows = (env?.rows ?? []).filter {
            locIDs.contains($0.id) && ["fail", "warn"].contains($0.state)
        }
        let regionSwitched = !isDirect && liveCC != "CN" && !savedCC.isEmpty && liveCC.count == 2 && liveCC != savedCC

        return EnvironmentHeaderQuickState(
            lockedSession: hasLockedSession,
            baselineNeedsConfirm: ipDriftedFromSaved || vpnDrifted,
            vpnDrifted: vpnDrifted,
            regionSwitched: regionSwitched,
            liveCC: liveCC,
            repairableDriftRows: repairRows,
            locationDriftRows: locRows
        )
    }

    private func triggerQuickHostAlignment(_ qs: EnvironmentHeaderQuickState) {
        if qs.regionSwitched {
            Task {
                if store.hasUnsavedSettings && !store.busy { await store.save() }
                await store.previewEnvironmentSettingsUpdate(syncSystem: true)
                if store.plan != nil && !store.failure {
                    showReview = true
                }
            }
        } else if !qs.repairableDriftRows.isEmpty {
            Task {
                if store.hasUnsavedSettings && !store.busy { await store.save() }
                await store.preview("repair")
                if let plan = store.plan, !plan.actions.isEmpty, !store.failure {
                    showReview = true
                } else if !store.failure {
                    _ = await store.detectCurrentEnvironment()
                }
            }
        } else if qs.locationDriftRows.contains(where: { $0.id == "location" }) {
            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                NSWorkspace.shared.open(url)
            }
        } else if let browserRow = qs.locationDriftRows.first(where: { $0.id == "browser_location" }),
                  let targetURL = browserRow.settings_url {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(targetURL, forType: .string)
        }
    }

    private var header: some View {
        let qs = environmentQuickState
        return ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: 14) {
                headerTitleColumn
                Spacer(minLength: 8)
                headerTrailingControls(qs)
            }
            VStack(alignment: .leading, spacing: 10) {
                headerTitleColumn
                headerTrailingControls(qs)
            }
        }
    }

    private var headerTitleColumn: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                Text(tr(section.rawValue))
                    .font(WatchTypography.pageTitle)
                    .accessibilityAddTraits(.isHeader)
                if section == .environment && store.readingEnvironment {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.mini)
                        Text(tr(store.activity.isEmpty ? "正在取证…" : store.activity))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.blue)
                            .lineLimit(1)
                        Button(tr("取消")) {
                            store.cancelCurrentDetection()
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(p.blue.opacity(0.08), in: Capsule())
                } else if section != .environment && store.busy && !autoSavingPolicy {
                    Label(tr(store.activity.isEmpty ? "正在读取…" : store.activity), systemImage: "hourglass")
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.blue)
                }
            }
            Text(tr(section.caption))
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private func headerTrailingControls(_ qs: EnvironmentHeaderQuickState) -> some View {
        HStack(spacing: 8) {
            if section == .environment {
                if !store.sourceNotices.isEmpty {
                    sourceNoticePill
                }
                Button {
                    showCurrentReview = true
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "doc.text.magnifyingglass")
                            .font(.system(size: 11, weight: .semibold))
                        Text(tr("当前复盘"))
                            .font(WatchTypography.small.weight(.semibold))
                    }
                    .foregroundStyle(p.text)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(p.elevated, in: Capsule())
                    .overlay(Capsule().strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
                }
                .buttonStyle(WatchPressButtonStyle())
                .help(tr("汇总当前出口、环境基线、槽位指纹与近期事件生成当前复盘报告"))
                if monitor == nil {
                    EnvironmentDetectionControl(reading: store.readingEnvironment, disabled: store.busy && !store.readingEnvironment) {
                        if store.readingEnvironment { store.cancelCurrentDetection() }
                        else {
                            Task {
                                _ = await store.detectCurrentEnvironment(refreshStun: true)
                                leakChecks?.forceRefresh(.dns)
                                leakChecks?.forceRefresh(.webrtc)
                            }
                        }
                    }
                }
            } else if section == .protection {
                policyAutoSyncIndicator
            }
        }
    }

    private var sourceNoticePill: some View {
        let noticeTint = sourceNoticeTint(store.sourceNotices)
        return Button {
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
            .overlay(Capsule().strokeBorder(noticeTint.opacity(0.28), lineWidth: 0.5))
        }
        .buttonStyle(WatchPressButtonStyle())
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

    private var policyAutoSyncIndicator: some View {
        let isSaving = autoSavingPolicy || (store.busy && store.hasUnsavedSettings)
        let syncLabel = isSaving
            ? "正在保存…"
            : (store.hasUnsavedSettings ? "待自动同步…" : "已自动同步至守护策略")
        let tint: Color = isSaving ? p.blue : (store.hasUnsavedSettings ? p.amber : p.mint)
        return HStack(spacing: 5) {
            if isSaving {
                ProgressView().controlSize(.mini)
            } else {
                Image(systemName: store.hasUnsavedSettings ? "clock.arrow.circlepath" : "checkmark.circle.fill")
                    .font(.system(size: 11, weight: .semibold))
            }
            Text(tr(syncLabel))
                .font(WatchTypography.small.weight(.semibold))
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .background(tint.opacity(0.10), in: Capsule())
        .overlay(Capsule().strokeBorder(tint.opacity(0.24), lineWidth: 0.5))
    }

    private var environmentContent: some View {
        Group {
            if let monitor {
                HomeUnifiedEnvironmentWorkbench(
                    monitor: monitor,
                    ipIntel: monitor.ipIntel,
                    p: p,
                    topNoticeAndHero: { AnyView(homeHeroPanel) },
                    middleHeroSection: { AnyView(homeChannelsAndPathSection) },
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
                    let heroLayout = compactHeroStack
                        ? AnyLayout(VStackLayout(spacing: 12))
                        : AnyLayout(HStackLayout(alignment: .top, spacing: 12))
                    VStack(alignment: .leading, spacing: 10) {
                        heroLayout {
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
                                .frame(maxWidth: .infinity)
                            systemCheckRingCard(rows: result.rows, historical: historical)
                                .frame(minWidth: compactHeroStack ? nil : 230,
                                       maxWidth: compactHeroStack ? .infinity : 268)
                        }
                        .onGeometryChange(for: Bool.self) { proxy in
                            proxy.size.width > 1 && proxy.size.width < 820
                        } action: { shouldStack in
                            if compactHeroStack != shouldStack {
                                compactHeroStack = shouldStack
                            }
                        }
                        if historical && monitor?.liveEgress == nil {
                            Label(expired ? "历史样本 · 请重新检测" :
                                  store.detectionError.isEmpty ? "上下文已变化 · 上次样本仅供参考" : "本轮检测未完成 · 上次样本仅供参考",
                                  systemImage: "clock.badge.exclamationmark")
                                .font(WatchTypography.small).foregroundStyle(p.amber)
                        }
                        if !checks.attention.isEmpty, (monitor?.panoramaFocus ?? .all) != .all {
                            VStack(alignment: .leading, spacing: 6) {
                                AtlasCaption(text: "本轮待核对 · \(checks.attention.count) 项", tint: p.amber)
                                VStack(spacing: 6) {
                                    ForEach(checks.attention) { row in
                                        environmentTile(row, historical: false, previous: previousRows[row.id])
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                let heroLayout = compactHeroStack
                    ? AnyLayout(VStackLayout(spacing: 12))
                    : AnyLayout(HStackLayout(alignment: .top, spacing: 12))
                heroLayout {
                    coldStartEgressPlate
                        .frame(maxWidth: .infinity)
                    systemCheckRingCard(rows: [], historical: true)
                        .frame(minWidth: compactHeroStack ? nil : 230,
                               maxWidth: compactHeroStack ? .infinity : 268)
                }
                .onGeometryChange(for: Bool.self) { proxy in
                    proxy.size.width > 1 && proxy.size.width < 820
                } action: { shouldStack in
                    if compactHeroStack != shouldStack {
                        compactHeroStack = shouldStack
                    }
                }
            }
        }
    }

    private static func maskColdStartIP(_ ip: String) -> String {
        let v4 = ip.split(separator: ".")
        if v4.count == 4 { return "\(v4[0]).\(v4[1]).•••.•••" }
        if ip.contains(":") { return "\(ip.prefix(9)):••••" }
        return "•••.•••.•••.•••"
    }

    private var coldStartEgressPlate: some View {
        Surface(p, padding: 16) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    AtlasCaption(text: "当前实测出口", tint: p.mint)
                    Spacer(minLength: 4)
                    if monitor?.liveEgress != nil {
                        Badge(text: "实时事件直推", color: p.mint)
                    } else {
                        Badge(text: store.readingEnvironment ? "正在并发取证" : "等待首轮回执", color: p.blue)
                    }
                }
                if let live = monitor?.liveEgress, !live.ip.isEmpty {
                    HStack(alignment: .center, spacing: 8) {
                        Text(coldStartIPMasked ? Self.maskColdStartIP(live.ip) : live.ip)
                            .font(.system(size: 23, weight: .bold, design: .monospaced))
                            .foregroundStyle(p.text)
                            .textSelection(.enabled)
                        Button {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(live.ip, forType: .string)
                            coldStartIPCopied = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                coldStartIPCopied = false
                            }
                        } label: {
                            Image(systemName: coldStartIPCopied ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(coldStartIPCopied ? p.mint : p.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 4)
                                .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
                        }
                        .buttonStyle(WatchPressButtonStyle())

                        Button {
                            coldStartIPMasked.toggle()
                        } label: {
                            Image(systemName: coldStartIPMasked ? "eye.slash" : "eye")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(coldStartIPMasked ? p.blue : p.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 4)
                                .background(p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 6))
                        }
                        .buttonStyle(WatchPressButtonStyle())
                    }
                    let loc = [
                        live.country.isEmpty ? nil : "\(EnvironmentRegionCatalog.flag(for: live.country)) \(live.country)",
                        live.city
                    ].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                    HStack(spacing: 8) {
                        if !loc.isEmpty {
                            Text(loc).font(WatchTypography.bodyStrong)
                        }
                        if let asn = live.asn, !asn.isEmpty {
                            Text("· \(asn)")
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.secondary)
                        }
                    }
                }
                Divider()
                HStack(spacing: 8) {
                    if store.busy || store.readingEnvironment {
                        ProgressView().controlSize(.mini)
                        Text(tr("正在同步 18 项系统核验矩阵与多源风控画像…"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                    } else {
                        Image(systemName: "network")
                            .foregroundStyle(p.secondary)
                        Text(tr("尚无完整环境回执，可点击右上角工具栏刷新按钮（⌘R）立即探测。"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                    }
                }
            }
            .frame(maxWidth: .infinity, minHeight: 168, alignment: .topLeading)
        }
    }

    private var homeSystemBaselineSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            inlineEnvironmentBaselineBar
            if let result = store.currentEnvironment {
                let historical = store.currentEnvironmentIsHistorical
                let previousRows = Dictionary(store.previousEnvironment.map { $0.rows.map { ($0.id, $0) } } ?? [],
                                              uniquingKeysWith: { first, _ in first })
                let checks = AtlasCheckGroups(rows: result.rows, historical: historical)
                if !checks.attention.isEmpty {
                    Surface(p, padding: 12) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(p.amber)
                                AtlasCaption(text: "本轮待核对 / 阻断项 · \(checks.attention.count) 项", tint: p.amber)
                                Spacer()
                                Text(tr("悬停或点击任意行查看权威检测依据"))
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.secondary)
                            }
                            VStack(spacing: 6) {
                                ForEach(checks.attention) { row in
                                    environmentTile(row, historical: false, previous: previousRows[row.id])
                                }
                            }
                        }
                    }
                }
                ledger(result, checks: checks, historical: historical, previous: previousRows)
                HStack(spacing: 16) {
                    Label(tr("悬停任意行查看完整依据 · 点击固定 · Esc 关闭"), systemImage: "cursorarrow")
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                    Spacer(minLength: 8)
                    DisclosureGroup(tr("检测范围与数据来源说明")) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(tr(result.message)).padding(.top, 4)
                            Text(tr("本次检测并发核验出口、DNS、STUN 与服务响应，不携带账号凭据，也不篡改用户存档配置。"))
                            Text(tr("DNS 与 UDP/STUN 与受控启动门禁共享同一权威证据链；WebRTC 探针覆盖应用内 WebView 及原生 RFC5389 STUN。"))
                        }
                    }
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                }
            }
        }
    }

    private func environmentTile(_ row: EnvironmentCheckRow, historical: Bool, previous: EnvironmentCheckRow?) -> some View {
        EnvironmentCheckTile(row: row, p: p, stale: historical, previous: previous,
                             flags: row.id == "dns" ? dnsRecursiveFlags(leakChecks) : nil,
                             onConfirmBaseline: row.id == "ip_history" ? {
                                 Task {
                                     if store.hasUnsavedSettings && !store.busy { await store.save() }
                                     _ = await store.confirmBaseline()
                                     await store.refreshBackground()
                                 }
                             } : nil,
                             onNavigate: { target in
                                 monitor?.page = target
                             })
    }

    private func ledger(_ result: CurrentEnvironmentReceipt, checks: AtlasCheckGroups, historical: Bool, previous: [String: EnvironmentCheckRow]) -> some View {
        let subjects = AtlasSubject.allCases.filter { subject in
            checks.sections[subject] != nil ||
                (subject == .exit && result.display_facts?.local != nil) ||
                (subject == .leaks && leakChecks != nil)
        }
        return Surface(p, padding: 0) {
            VStack(alignment: .leading, spacing: 0) {
                // Engineer Matrix Column Header
                HStack(spacing: 10) {
                    Text(tr("核验项"))
                        .frame(width: 186, alignment: .leading)
                    Text(tr("实测核验依据"))
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text(tr("数据源"))
                        .frame(width: 132, alignment: .leading)
                    Text(tr("状态"))
                        .frame(width: 98, alignment: .trailing)
                }
                .font(WatchTypography.small.weight(.semibold))
                .foregroundStyle(p.secondary)
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .background(p.elevated.opacity(0.55))

                ForEach(Array(subjects.enumerated()), id: \.element.id) { subjectIdx, subject in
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

                    if subjectIdx > 0 {
                        Divider()
                    }

                    // Compact Group Divider Strip
                    HStack(spacing: 8) {
                        Text(subject.index)
                            .font(WatchTypography.monoSmall.weight(.semibold))
                            .foregroundStyle(p.blue)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(p.blue.opacity(0.10), in: RoundedRectangle(cornerRadius: 4))
                        Text(tr(subject.rawValue))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Spacer(minLength: 6)
                        Badge(text: badgeText, color: badgeColor)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 6)
                    .background(p.elevated.opacity(0.24))

                    VStack(spacing: 4) {
                        ForEach(rows) { row in
                            environmentTile(row, historical: historical, previous: previous[row.id])
                        }
                        if subject == .exit, let local = result.display_facts?.local {
                            EnvironmentModeTile(local: local, p: p, stale: historical)
                        }
                        if subject == .leaks, let leakChecks {
                            EnvironmentWebRTCTile(state: leakChecks.rtc, p: p, stale: historical, open: { openLeakCheck(.webrtc) })
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .foregroundStyle(p.text)
        }
    }

    // MARK: - Hero Right Card: Actionable Controlled Instances & Active Slot Launchpad

    private func heroAccountState(for product: MonitoredProduct) -> SwitcherAccountState? {
        switch product {
        case .claude: return store.accounts
        case .openAI: return store.chatGPTAccounts
        case .antigravity: return store.antigravityAccounts?.asSwitcherAccountState
        }
    }

    private func heroActiveSlotInfo(for product: MonitoredProduct) -> (slotID: String?, slot: SwitcherAccountSlot?) {
        guard let state = heroAccountState(for: product) else { return (nil, nil) }
        if state.active_unassigned != nil || state.legacy_conflict != nil {
            return (nil, nil)
        }
        if let cur = state.current, let found = state.accounts.first(where: { $0.id == cur }) {
            return (cur, found)
        }
        if let sel = state.selected, let found = state.accounts.first(where: { $0.id == sel }) {
            return (sel, found)
        }
        if let unarch = state.accounts.first(where: { $0.profile_state == "active_unarchived" }) {
            return (nil, unarch)
        }
        return (nil, nil)
    }

    private func heroIsDesktopRunning(for product: MonitoredProduct) -> Bool {
        let target = GraphLaunchTarget(product: product)
        if let pres = desktopPresence ?? monitor?.desktopPresence, target.hasRunningDesktop(in: pres) {
            return true
        }
        if let procs = monitor?.snapshot?.processes, target.hasRunningDesktop(in: procs) {
            return true
        }
        return false
    }

    private func heroHasUnmanagedProcesses(for product: MonitoredProduct) -> Bool {
        if let ch = channelState(product) {
            if ch.managedMemberCount > 0 && !ch.hasUnmanagedMembers { return false }
            if ch.reason_code == "unmanaged_existing_processes" || ch.hasUnmanagedMembers { return true }
        }
        if let sess = store.sessionEvidence(for: product)?.session,
           (sess.state == "unmanaged" || sess.reason?.code == "unmanaged_existing_processes") {
            return true
        }
        if let monitor {
            return !monitor.unmanagedPids(for: product).isEmpty
        }
        return false
    }

    private static func maskAccountIdentifier(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if let atIdx = trimmed.firstIndex(of: "@") {
            let local = String(trimmed[..<atIdx])
            let domain = String(trimmed[atIdx...])
            if local.count <= 2 {
                return "\(local.prefix(1))***\(domain)"
            }
            let keep = min(4, max(2, local.count / 2))
            return "\(local.prefix(keep))***\(domain)"
        }
        if trimmed.count > 12 {
            return "\(trimmed.prefix(6))***\(trimmed.suffix(3))"
        }
        return trimmed
    }

    private func heroVersionSummary(for product: MonitoredProduct) -> String? {
        let info = product == .claude ? store.aiVersions?.claude : store.aiVersions?.chatgpt
        let deskRaw = info?.desktop.selected_version ?? (product == .claude ? store.claudeVersion : store.chatgptVersion)
        let cliRaw: String = {
            guard let info else { return "" }
            if !info.standalone_cli.selected_version.isEmpty { return info.standalone_cli.selected_version }
            return info.embedded_cli.present ? info.embedded_cli.latest : ""
        }()
        var parts: [String] = []
        if !deskRaw.isEmpty {
            parts.append((product == .claude ? "App " : "App ") + deskRaw)
        }
        if !cliRaw.isEmpty {
            parts.append((product == .claude ? "CLI " : "Codex ") + cliRaw)
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private func realFlowCount(for product: MonitoredProduct) -> Int {
        guard let monitor, let flows = monitor.proxy?.flows, let procs = monitor.snapshot?.processes else {
            return 0
        }
        let pids = Set(procs.filter { $0.product == product }.map(\.pid))
        guard !pids.isEmpty else { return 0 }
        return flows.filter { pids.contains($0.pid) }.count
    }

    private var homeChannelsAndPathSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            controlledInstancesDeck
            realtimeConnectionPathStrip
        }
    }

    private func systemCheckRingCard(rows: [EnvironmentCheckRow], historical: Bool) -> some View {
        let countedRows = rows.filter { $0.state != "info" && $0.state != "cached" }
        let total = countedRows.count
        let passed = countedRows.filter { $0.state == "ok" }.count
        let failed = countedRows.filter { $0.state == "fail" }.count
        let warned = countedRows.filter { $0.state == "warn" }.count
        let unknown = max(0, total - passed - failed - warned)
        let ringColor: Color = total == 0 || historical ? p.secondary : (failed > 0 ? p.red : ((warned > 0 || unknown > 0) ? p.amber : p.mint))
        let segments = max(total, 1)
        return Surface(p, padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 14) {
                    ZStack {
                        Canvas { context, size in
                            let center = CGPoint(x: size.width / 2, y: size.height / 2)
                            let rInner = min(size.width, size.height) * 0.34
                            let rOuter = min(size.width, size.height) * 0.46
                            for idx in 0..<segments {
                                let angle = (-90.0 + (360.0 * Double(idx) / Double(segments))) * .pi / 180.0
                                let p1 = CGPoint(x: center.x + cos(angle) * rInner, y: center.y + sin(angle) * rInner)
                                let p2 = CGPoint(x: center.x + cos(angle) * rOuter, y: center.y + sin(angle) * rOuter)
                                var path = Path()
                                path.move(to: p1)
                                path.addLine(to: p2)
                                let segColor: Color
                                if total == 0 {
                                    segColor = p.border
                                } else if idx < passed {
                                    segColor = historical ? p.secondary.opacity(0.65) : p.mint
                                } else if idx < passed + failed {
                                    segColor = historical ? p.secondary.opacity(0.45) : p.red
                                } else if idx < passed + failed + warned {
                                    segColor = historical ? p.secondary.opacity(0.45) : p.amber
                                } else {
                                    segColor = historical ? p.border : p.secondary.opacity(0.5)
                                }
                                context.stroke(path, with: .color(segColor), style: StrokeStyle(lineWidth: 3.0, lineCap: .round))
                            }
                        }
                        .frame(width: 82, height: 82)
                        VStack(spacing: 0) {
                            HStack(alignment: .lastTextBaseline, spacing: 1) {
                                Text(total > 0 ? "\(passed)" : "—")
                                    .font(.system(size: 18, weight: .bold, design: .rounded))
                                    .monospacedDigit()
                                    .foregroundStyle(p.text)
                                if total > 0 {
                                    Text("/\(total)")
                                        .font(WatchTypography.small)
                                        .monospacedDigit()
                                        .foregroundStyle(p.secondary)
                                }
                            }
                            Text(tr(total == 0 ? "待采样" : (historical ? "历史样本" : (failed > 0 ? "待处理" : (warned > 0 ? "需留意" : (unknown > 0 ? "待核验" : "已通过"))))))
                                .font(WatchTypography.custom(10, weight: .medium))
                                .foregroundStyle(ringColor)
                        }
                    }

                    VStack(alignment: .leading, spacing: 5) {
                        Text(tr("环境核验"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        ringStatLine(label: "通过", value: total > 0 ? "\(passed)" : "—", color: p.mint)
                        ringStatLine(label: "异常", value: total > 0 ? "\(failed)" : "—", color: failed > 0 ? p.red : p.secondary)
                        ringStatLine(label: "警告", value: total > 0 ? "\(warned)" : "—", color: warned > 0 ? p.amber : p.secondary)
                        ringStatLine(label: "待核验", value: total > 0 ? "\(unknown)" : "—", color: unknown > 0 ? p.secondary : p.border)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Divider()

                let showingMatrix = (monitor?.panoramaFocus ?? .all) == .all
                Button {
                    monitor?.panoramaFocus = showingMatrix ? .ipIntel : .all
                } label: {
                    HStack(spacing: 4) {
                        Text(tr(showingMatrix ? "查看 IP 深度画像" : "查看核验矩阵"))
                            .font(WatchTypography.smallStrong)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9.5, weight: .semibold))
                        Spacer(minLength: 0)
                    }
                    .foregroundStyle(p.blue)
                }
                .buttonStyle(.borderless)
            }
            .frame(maxWidth: .infinity, minHeight: 168, alignment: .center)
        }
    }

    private func ringStatLine(label: String, value: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 5.5, height: 5.5)
            Text(tr(label))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Spacer(minLength: 4)
            Text(value)
                .font(WatchTypography.smallStrong)
                .monospacedDigit()
                .foregroundStyle(p.text)
        }
    }

    private var realtimeConnectionPathStrip: some View {
        let totalFlows = monitor?.proxy?.flows.count ?? 0
        let totalProcs = monitor?.snapshot?.processes.count ?? 0
        let isManaged = monitor?.managedVpn.mode == .managed
        let guardPaused = store.isSavedGuardPaused
        let pfArmed = monitor?.snapshot?.pfKernelStatus?.armed == true
        let bgFresh = store.backgroundError.isEmpty && (store.background.map { Date().timeIntervalSince1970 - $0.observed_at <= 35 } ?? false)
        let guardHealthy = pfArmed || (bgFresh && store.background?.services.first(where: { $0.id == "guard" })?.healthy == true)
        let pfLabel = guardPaused ? "已暂停解除" : (monitor?.live == true && guardHealthy ? "保护就绪" : "待核对")
        let pfTint: Color = guardPaused ? p.amber : (monitor?.live == true && guardHealthy ? p.mint : p.amber)
        let proxyLabel = isManaged
            ? (monitor?.managedVpn.selectedNode?.cleanDisplayName ?? "独立内置隧道")
            : (monitor?.proxy?.endpoint ?? "待取得")
        let exitLabel: String = {
            if let cc = monitor?.liveEgress?.country, !cc.isEmpty {
                let city = monitor?.liveEgress?.city ?? ""
                return city.isEmpty ? cc : "\(cc) · \(city)"
            }
            if let cc = store.currentEnvironment?.egress_reference?.country, !cc.isEmpty {
                return store.currentEnvironmentIsHistorical ? "\(cc) (\(tr("历史")))" : cc
            }
            return "待取得"
        }()
        let hostCount = Set((monitor?.proxy?.flows ?? []).map(\.host).filter { !$0.isEmpty }).count

        return Surface(p, padding: 11) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Text(tr("实时连接路径"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    Badge(text: isManaged ? "独立内置隧道" : "外部 VPN", color: isManaged ? p.mint : p.blue)
                    if let mode = monitor?.proxy?.mode, !mode.isEmpty, !isManaged {
                        Text(mode.uppercased())
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 6)
                    PageLink(title: "查看完整拓扑", p: p) {
                        monitor?.page = .network
                    }
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 6) {
                        homePathNode(title: "应用进程", detail: "\(totalProcs) 进程 · \(totalFlows) 流", accent: p.secondary)
                        Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(pfTint)
                        homePathNode(title: "PF 内核保护", detail: pfLabel, accent: pfTint)
                        Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(p.blue)
                        homePathNode(title: isManaged ? "内置隧道" : "代理入口", detail: proxyLabel, accent: p.blue)
                        Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(p.mint)
                        homePathNode(title: "实测出口", detail: exitLabel, accent: p.mint)
                        Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(p.secondary)
                        homePathNode(title: "远端目标", detail: "\(hostCount) 个域名", accent: p.secondary)
                    }
                    VStack(spacing: 6) {
                        HStack(spacing: 6) {
                            homePathNode(title: "应用进程", detail: "\(totalProcs) 进程 · \(totalFlows) 流", accent: p.secondary)
                            homePathNode(title: "PF 内核保护", detail: pfLabel, accent: pfTint)
                            homePathNode(title: isManaged ? "内置隧道" : "代理入口", detail: proxyLabel, accent: p.blue)
                        }
                        HStack(spacing: 6) {
                            homePathNode(title: "实测出口", detail: exitLabel, accent: p.mint)
                            homePathNode(title: "远端目标", detail: "\(hostCount) 个域名", accent: p.secondary)
                        }
                    }
                }
            }
        }
    }

    private func homePathNode(title: String, detail: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 1.5) {
            Text(tr(title))
                .font(WatchTypography.custom(11, weight: .semibold))
                .foregroundStyle(p.text)
                .lineLimit(1)
            Text(tr(detail))
                .font(WatchTypography.custom(10, weight: .medium))
                .foregroundStyle(accent == p.secondary ? p.secondary : accent)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 8)
        .padding(.vertical, 5.5)
        .background(p.elevated.opacity(p.dark ? 0.65 : 0.85), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(accent.opacity(0.24), lineWidth: 0.6))
    }

    private var controlledInstancesDeck: some View {
        let cols = [
            GridItem(.flexible(minimum: 195), spacing: 10),
            GridItem(.flexible(minimum: 195), spacing: 10),
            GridItem(.flexible(minimum: 195), spacing: 10)
        ]
        return VStack(alignment: .leading, spacing: 8) {
            LazyVGrid(columns: cols, spacing: 10) {
                ForEach(MonitoredProduct.allCases) { product in
                    heroProductSummaryRow(for: product)
                }
            }

            if hasLockedSession {
                HStack(spacing: 8) {
                    Image(systemName: "lock.trianglebadge.exclamationmark.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.amber)
                    Text(tr("会话因异常已安全锁定"))
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.text)
                    Spacer(minLength: 4)
                    Button {
                        Task {
                            if store.hasUnsavedSettings && !store.busy { await store.save() }
                            _ = await store.confirmBaseline()
                            await store.refreshBackground()
                        }
                    } label: {
                        Label(tr("核准当前出口并解锁"), systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.amberFill)
                    .controlSize(.small)
                    .disabled(store.busy)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(p.amber.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(p.amber.opacity(0.28), lineWidth: 0.7))
            }
        }
        .foregroundStyle(p.text)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func heroProductSummaryRow(for product: MonitoredProduct) -> some View {
        let session = store.sessionPresentation(for: product)
        let channel = channelState(product)
        let state = heroAccountState(for: product)
        let activeInfo = heroActiveSlotInfo(for: product)
        let activeSlotID = activeInfo.slotID
        let activeSlot = activeInfo.slot
        let capture = store.manualAccounts[product]
        let unassigned = state?.active_unassigned
        let rawEmail = capture?.label ?? unassigned?.account_label ?? activeSlot?.account_label
        let planType = capture?.plan_type ?? unassigned?.plan_type ?? activeSlot?.plan_type
        let devShort = capture?.device_id_short ?? unassigned?.device_id_short ?? activeSlot?.device_id_short
        let passport = activeSlot?.slot_passport

        let desktopRunning = heroIsDesktopRunning(for: product)
        let unmanagedRunning = heroHasUnmanagedProcesses(for: product)
        let controlledDesktopRunning = desktopRunning && !unmanagedRunning

        let isGlobalGuardPaused = session.title == "后台守护已暂停"
            || channel?.reason_code == "guard_disabled"

        let protectionBadge: (text: String, color: Color) = {
            if unmanagedRunning {
                return ("未受控运行", p.amber)
            }
            if controlledDesktopRunning {
                return (channel?.protectionScopeLabel ?? "PF 原生受控运行中", p.mint)
            }
            if isGlobalGuardPaused {
                return (channel?.protectionScopeLabel ?? "PF 内核守护待命", p.secondary)
            }
            return (channel?.protectionScopeLabel ?? session.title, sessionGuardTint(session))
        }()

        let slotPill: (text: String, color: Color) = {
            if product == .claude, state?.legacy_conflict != nil {
                return ("跨工具待同步", p.amber)
            }
            if unassigned != nil {
                return ("新号待归槽", p.amber)
            }
            if let slotID = activeSlotID {
                return ("槽位 \(slotID)", p.mint)
            }
            if activeSlot?.profile_state == "active_unarchived" {
                return ("待存槽", p.blue)
            }
            return ("槽位待命", p.secondary)
        }()

        let openProductAccounts: () -> Void = {
            UserDefaults.standard.set(product.workspaceTabRawValue, forKey: "accountsWorkspacePlatformTab")
            navigate(.accounts)
        }

        return VStack(alignment: .leading, spacing: 7) {
            Button(action: openProductAccounts) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        BrandLogo(brand: product.brand, size: 15)
                        Text(product.title)
                            .font(WatchTypography.bodyStrong)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                        if let planType, !planType.isEmpty {
                            PlanTierBadge(plan: planType, p: p)
                        }
                        Spacer(minLength: 4)
                        Badge(text: protectionBadge.text, color: protectionBadge.color)
                    }

                    HStack(spacing: 6) {
                        if let rawEmail, !rawEmail.isEmpty {
                            Text(Self.maskAccountIdentifier(rawEmail))
                                .font(WatchTypography.caption)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        } else {
                            Text(tr("点击前往绑定或受控启动"))
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                        }

                        Spacer(minLength: 4)

                        if let devShort, !devShort.isEmpty {
                            Text("fp:\(devShort)")
                                .font(WatchTypography.monoMicro)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                        }

                        if let passport, passport.enabled {
                            Text("· \(passport.bound_country)")
                                .font(WatchTypography.smallStrong)
                                .foregroundStyle(p.mint)
                                .lineLimit(1)
                        }
                    }

                    if session.tone == "danger" || (session.tone == "warning" && !isGlobalGuardPaused) {
                        Text(tr(session.detail))
                            .font(WatchTypography.small)
                            .foregroundStyle(session.tone == "danger" ? p.red : p.amber)
                            .lineLimit(1)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Divider().opacity(0.6)

            HStack(spacing: 8) {
                Button(action: openProductAccounts) {
                    HStack(spacing: 3) {
                        Text(tr(slotPill.text))
                        Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
                    }
                    .font(WatchTypography.smallStrong)
                    .monospacedDigit()
                    .foregroundStyle(slotPill.color == p.secondary ? p.blue : slotPill.color)
                }
                .buttonStyle(.borderless)
                .help(tr("前往「账号与切号」启动或切换 \(product.title)"))

                Spacer(minLength: 4)

                let flowCount = realFlowCount(for: product)
                Button {
                    openNetwork(product)
                } label: {
                    HStack(spacing: 3) {
                        Text(tr("\(flowCount) 条连接"))
                        Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
                    }
                    .font(WatchTypography.smallStrong)
                    .monospacedDigit()
                    .foregroundStyle(flowCount > 0 ? p.blue : p.secondary)
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .watchCardSurface(p, cornerRadius: 12)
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

    private var inlineEnvironmentBaselineBar: some View {
        environmentBaselineCard(panelCode: nil, panelTitle: "环境基准核对", compact: true)
    }

    private var environmentBaselinePanel: some View {
        environmentBaselineCard(panelCode: "02 · 环境基准", panelTitle: "环境目标基准与一键本机对齐", compact: false)
    }

    private func environmentBaselineCard(panelCode: String?, panelTitle: String, compact: Bool) -> some View {
        let savedCC = store.savedTargetCountry.uppercased()
        let savedTZ = store.savedTargetTimezone
        let savedLocale = store.savedTargetLocale
        let requireEN = store.savedRequireEnglish
        let savedIP = store.savedConfirmedExitIP

        let env = store.currentEnvironment
        let liveMode = (monitor?.liveEgress?.vpn_mode ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let isDirect = monitor?.managedVpn.mode != .managed && liveMode == "direct"
        let liveCC = (monitor?.liveEgress?.country ?? env?.egress_reference?.country ?? env?.display_facts?.online?.geo?.country ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let liveTZ = (env?.display_facts?.online?.geo?.timezone ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let liveIP = (effectiveHeroExitIP(env) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        let ipRow = env?.rows.first(where: { $0.id == "ip_history" })
        let ipNeedsConfirm = !isDirect && liveCC != "CN" && !liveIP.isEmpty
            && ((ipRow?.state == "warn" || ipRow?.state == "fail")
                || (savedIP?.isEmpty == false && liveIP != savedIP))
        let vpnDrifted = monitor?.managedVpn.mode != .managed
            && !isDirect
            && liveCC != "CN"
            && (monitor?.vpnSupervision?.vpn_match?.state == "mismatched"
                || monitor?.vpnSupervision?.requires_migration == true)
        let lockedSession = hasLockedSession

        let localDriftIDs: Set<String> = ["timezone", "locale", "language", "ipv6", "location", "browser_location"]
        let localDriftRows = (env?.rows ?? []).filter {
            localDriftIDs.contains($0.id) && ["fail", "warn"].contains($0.state)
        }
        let repairableRows = localDriftRows.filter { ["timezone", "locale", "language", "ipv6"].contains($0.id) }
        let regionSwitched = !isDirect && liveCC != "CN" && !savedCC.isEmpty && liveCC.count == 2 && liveCC != savedCC

        let statusBadge: (text: String, color: Color) = {
            if lockedSession { return ("会话已锁定 · 待解锁", p.red) }
            if savedCC.isEmpty { return ("尚未设置", p.amber) }
            if regionSwitched { return ("出口地区已切换", p.blue) }
            if !localDriftRows.isEmpty { return ("\(localDriftRows.count) 项本机待对齐", p.amber) }
            if ipNeedsConfirm || vpnDrifted { return ("出口基准待核准", p.amber) }
            return ("已对齐", p.mint)
        }()

        let countryDisplay: String = {
            guard !savedCC.isEmpty else { return tr("未配置") }
            let name = WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: savedCC) ?? savedCC
            return "\(EnvironmentRegionCatalog.flag(for: savedCC)) \(name) (\(savedCC))"
        }()

        return Surface(p, padding: compact ? 11 : 16) {
            VStack(alignment: .leading, spacing: compact ? 8 : 11) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: 8) {
                        if let panelCode {
                            Text(panelCode)
                                .font(WatchTypography.small.weight(.semibold))
                                .foregroundStyle(p.secondary)
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                            SectionHeading(title: panelTitle, p: p)
                        } else {
                            Text(tr(panelTitle))
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.secondary)
                        }
                        Badge(text: statusBadge.text, color: statusBadge.color)
                        if compact {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    settingChip(label: "目标地区", value: countryDisplay, mono: false)
                                    settingChip(label: "目标时区", value: savedTZ.isEmpty ? "—" : savedTZ, mono: true)
                                    settingChip(label: "地区格式", value: savedLocale.isEmpty ? "—" : savedLocale, mono: true)
                                    settingChip(label: "客户端语言", value: requireEN ? "English" : "不限", mono: false)
                                    if let savedIP, !savedIP.isEmpty {
                                        settingChip(label: "常用出口 IP", value: savedIP, mono: true)
                                    }
                                }
                            }
                        }
                        Spacer(minLength: 6)
                        baselineActionButtons(
                            lockedSession: lockedSession,
                            ipNeedsConfirm: ipNeedsConfirm,
                            vpnDrifted: vpnDrifted,
                            regionSwitched: regionSwitched,
                            liveCC: liveCC,
                            repairableRows: repairableRows,
                            localDriftRows: localDriftRows
                        )
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            if let panelCode {
                                Text(panelCode)
                                    .font(WatchTypography.small.weight(.semibold))
                                    .foregroundStyle(p.secondary)
                                    .padding(.horizontal, 8).padding(.vertical, 3)
                                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                            }
                            Text(tr(panelTitle)).font(compact ? WatchTypography.captionStrong : WatchTypography.section)
                            Badge(text: statusBadge.text, color: statusBadge.color)
                            Spacer()
                        }
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                settingChip(label: "目标地区", value: countryDisplay, mono: false)
                                settingChip(label: "目标时区", value: savedTZ.isEmpty ? "—" : savedTZ, mono: true)
                                settingChip(label: "地区格式", value: savedLocale.isEmpty ? "—" : savedLocale, mono: true)
                                settingChip(label: "客户端语言", value: requireEN ? "English" : "不限", mono: false)
                                if let savedIP, !savedIP.isEmpty {
                                    settingChip(label: "常用出口 IP", value: savedIP, mono: true)
                                }
                            }
                        }
                        baselineActionButtons(
                            lockedSession: lockedSession,
                            ipNeedsConfirm: ipNeedsConfirm,
                            vpnDrifted: vpnDrifted,
                            regionSwitched: regionSwitched,
                            liveCC: liveCC,
                            repairableRows: repairableRows,
                            localDriftRows: localDriftRows
                        )
                    }
                }

                if !compact {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 10) {
                            settingChip(label: "目标地区", value: countryDisplay, mono: false)
                            settingChip(label: "目标时区", value: savedTZ.isEmpty ? "—" : savedTZ, mono: true)
                            settingChip(label: "地区格式", value: savedLocale.isEmpty ? "—" : savedLocale, mono: true)
                            settingChip(label: "客户端语言", value: requireEN ? "English" : "不限", mono: false)
                            if let savedIP, !savedIP.isEmpty {
                                settingChip(label: "常用出口 IP", value: savedIP, mono: true)
                            }
                        }
                    }
                }

                if lockedSession {
                    HStack(spacing: 8) {
                        Image(systemName: "lock.shield.fill").foregroundStyle(p.red)
                        Text(tr("上次 AI 会话因网络波动进入安全锁存；确认当前出口安全后点击「核准当前出口并解锁会话」即可恢复受控启动。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                } else if regionSwitched {
                    let liveName = WatchDisplayPreferences.shared.activeLocale.localizedString(forRegionCode: liveCC) ?? liveCC
                    let targetLocale = EnvironmentRegionCatalog.defaultLocale(for: liveCC)
                    HStack(spacing: 8) {
                        Image(systemName: "arrow.right.circle.fill").foregroundStyle(p.blue)
                        Text(
                            liveTZ.isEmpty
                                ? tr("当前实测出口已变为 \(EnvironmentRegionCatalog.flag(for: liveCC)) \(liveName) (\(liveCC)) · 格式 \(savedLocale) → \(targetLocale)")
                                : tr("当前实测出口已变为 \(EnvironmentRegionCatalog.flag(for: liveCC)) \(liveName) (\(liveCC)) · 时区 \(savedTZ) → \(liveTZ) · 格式 \(savedLocale) → \(targetLocale)")
                        )
                            .font(WatchTypography.small)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                } else if !localDriftRows.isEmpty {
                    let summary = localDriftRows.map { "\(tr($0.name))：\(tr($0.current ?? $0.statusLabel))" }.joined(separator: " · ")
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(p.amber)
                        Text(tr("本机待对齐项：\(summary)"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
                } else if ipNeedsConfirm || vpnDrifted {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill").foregroundStyle(p.amber)
                        Text(
                            ipNeedsConfirm
                                ? (savedIP.map { tr("当前实测出口 IP 为 \(liveIP)（原基准 \($0)），设为常用出口基准后即更新确认记录。") }
                                    ?? tr("当前实测出口 IP 为 \(liveIP)，设为常用出口基准后即更新确认记录。"))
                                : tr("检测到外部 VPN 节点或分组与旧基准偏移，设为常用出口基准即可同步当前生效节点。")
                        )
                            .font(WatchTypography.small)
                            .foregroundStyle(p.text)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
                }
            }
        }
    }

    @ViewBuilder
    private func baselineActionButtons(
        lockedSession: Bool,
        ipNeedsConfirm: Bool,
        vpnDrifted: Bool,
        regionSwitched: Bool,
        liveCC: String,
        repairableRows: [EnvironmentCheckRow],
        localDriftRows: [EnvironmentCheckRow]
    ) -> some View {
        HStack(spacing: 6) {
            if lockedSession {
                Button {
                    Task {
                        if store.hasUnsavedSettings && !store.busy { await store.save() }
                        _ = await store.confirmBaseline()
                        await store.refreshBackground()
                    }
                } label: {
                    Label(tr("核准当前出口并解锁会话"), systemImage: "lock.open.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(p.amberFill)
                .controlSize(.small)
                .disabled(store.busy)
            } else if ipNeedsConfirm || vpnDrifted {
                Button {
                    Task {
                        if store.hasUnsavedSettings && !store.busy { await store.save() }
                        if vpnDrifted, monitor?.managedVpn.mode != .managed {
                            _ = await store.adoptCurrentLiveVpnExpectation()
                        }
                        _ = await store.confirmBaseline()
                        await store.refreshBackground()
                    }
                } label: {
                    Label(tr("设为常用出口基准"), systemImage: "checkmark.seal.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(store.busy)
            }

            if regionSwitched {
                Button {
                    Task {
                        if store.hasUnsavedSettings && !store.busy { await store.save() }
                        await store.previewEnvironmentSettingsUpdate(syncSystem: true)
                        if store.plan != nil && !store.failure {
                            showReview = true
                        }
                    }
                } label: {
                    Label(tr("同步为 \(liveCC)…"), systemImage: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(store.busy)
            } else if !repairableRows.isEmpty {
                Button {
                    Task {
                        if store.hasUnsavedSettings && !store.busy { await store.save() }
                        await store.preview("repair")
                        if let plan = store.plan, !plan.actions.isEmpty, !store.failure {
                            showReview = true
                        } else if !store.failure {
                            _ = await store.detectCurrentEnvironment()
                        }
                    }
                } label: {
                    Label(tr("一键对齐系统环境 (\(repairableRows.count))"), systemImage: "wrench.and.screwdriver")
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(store.busy)
            } else if localDriftRows.contains(where: { $0.id == "location" }) {
                Button {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                        NSWorkspace.shared.open(url)
                    }
                } label: {
                    Label(tr("关闭系统定位…"), systemImage: "location.slash.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            Button(tr("环境目标设置…")) {
                store.dismissMessage()
                showEnvironmentAdjustment = true
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(store.busy)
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
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(p.elevated.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
    }

    private var accountsContent: some View {
        Group {
            CockpitAccountWorkspaceView(
                store: store,
                monitor: monitor,
                presence: desktopPresence,
                p: p,
                onConfirmPruneClaude: { info in
                    confirm("清理 Claude 旧版 CLI",
                            "将删除 Watch 管理的 Claude 内置 CLI 与独立 CLI 旧版本目录（\(info.prunable_versions.joined(separator: "、"))，约 \(info.prunableMBText)），保留各来源当前最新版本。清理前需确保 Claude 桌面端与 CLI 已退出；不会触碰原版切换器目录。",
                            ["account", "prune-cli", "--product", "claude", "--apply"],
                            action: "清理旧版本",
                            destructive: true)
                },
                onConfirmPruneChatGPT: { info in
                    confirm("清理 ChatGPT / Codex 旧版 CLI",
                            "将删除已检测到的 Codex CLI 旧版本目录（\(info.prunable_versions.joined(separator: "、"))，约 \(info.prunableMBText)），保留当前最新版本。清理前需确保 ChatGPT 桌面端与 Codex CLI 已退出。",
                            ["account", "prune-cli", "--product", "chatgpt", "--apply"],
                            action: "清理旧版本",
                            destructive: true)
                },
                onOpenClaudeProtectionSettings: {
                    policyProduct = .claude
                    navigate(.protection)
                    monitor?.page = .protection
                },
                onOpenChatGPTProtectionSettings: {
                    policyProduct = .openAI
                    navigate(.protection)
                    monitor?.page = .protection
                },
                onOpenAntigravityProtectionSettings: {
                    policyProduct = .antigravity
                    navigate(.protection)
                    monitor?.page = .protection
                },
                onFinishedSwitch: {
                    if returnToOverviewAfterSwitch { finished() }
                }
            )
            HStack {
                Text(tr("点击启动或切号时强制弹出 5 项安全门禁确认（环境已核对时毫秒级秒开），命中阻断支持就地一键自愈。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                Spacer()
                Toggle(tr("切号后返回总控页"), isOn: $returnToOverviewAfterSwitch)
                    .font(WatchTypography.small)
                    .controlSize(.small)
            }
            .padding(.horizontal, 4)
        }
    }

    // MARK: - Page 4: Crisp 2-Panel Instant-Save Engineer Policy Workbench

    private var protectionPolicyPanel: some View {
        let policy = AIPolicyCatalog.service(for: policyProduct)
        let gates = PrelaunchGateDescriptor.descriptors(for: policyProduct)
        let columns = [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)]
        return Surface(p) {
            VStack(alignment: .leading, spacing: 14) {
                // Header: 02 · 双 AI 门禁与断流策略 + Segmented Brand Switcher + Live Channel Badge
                HStack(alignment: .center, spacing: 10) {
                    Text(tr("02 · 门禁与断流策略"))
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                    HStack(spacing: 4) {
                        ForEach(MonitoredProduct.allCases) { product in
                            let selected = policyProduct == product
                            Button {
                                guard policyProduct != product else { return }
                                if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
                                    withAnimation(anim) { policyProduct = product }
                                } else {
                                    policyProduct = product
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    BrandLogo(brand: product.brand, size: 14)
                                    Text(product.title)
                                        .font(selected ? WatchTypography.captionStrong : WatchTypography.caption)
                                }
                                .foregroundStyle(selected ? p.text : p.secondary)
                                .padding(.horizontal, 11).padding(.vertical, 5)
                                .background {
                                    if selected {
                                        if !reduceMotion {
                                            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                                .fill(p.surface)
                                                .shadow(color: Color.black.opacity(p.dark ? 0.28 : 0.08), radius: 2, x: 0, y: 1)
                                                .matchedGeometryEffect(id: "policyProductThumb", in: policyTabNamespace)
                                        } else {
                                            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                                .fill(p.surface)
                                                .shadow(color: Color.black.opacity(p.dark ? 0.28 : 0.08), radius: 2, x: 0, y: 1)
                                        }
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(WatchPressButtonStyle())
                        }
                    }
                    .padding(3)
                    .background(p.controlFill, in: RoundedRectangle(cornerRadius: 8.5, style: .continuous))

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

                // Sub-panel 1: 启动前门禁要求（拨动即时自动保存）
                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .firstTextBaseline) {
                        Label(tr("\(policyProduct.title) 启动前门禁要求"), systemImage: "checkmark.shield")
                            .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                        Spacer()
                        Text(tr("拨动即自动同步至守护策略 · 开启项未通过时拦截启动"))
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
                .disabled(!store.loaded)

                Divider()

                // Sub-panel 2: 运行中 0ms 断流与进程处置策略表（切换即时自动保存）
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .firstTextBaseline) {
                        Label(tr(policy.title), systemImage: "bolt.shield")
                            .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                        Spacer()
                        Text(tr(channelState(policyProduct)?.policy_sync_label_zh ?? "已自动同步至守护策略"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.mint)
                    }
                    Text(tr(policy.subtitle))
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Text(tr("阶段"))
                                .frame(width: 104, alignment: .leading)
                            Text(tr("监控判据与触发条件"))
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Text(tr("触发后处置档位"))
                                .frame(width: 160, alignment: .trailing)
                        }
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(p.elevated.opacity(0.6))

                        ForEach(Array(policy.criteria.enumerated()), id: \.element.id) { index, criterion in
                            Divider()
                            policyCell(criterion, in: policy)
                                .padding(.horizontal, 12).padding(.vertical, 8)
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 9))
                    .background(p.elevated.opacity(0.28), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
                }
                .disabled(!store.loaded)

                if let evidence = store.sessionEvidence(for: policyProduct) {
                    Divider()
                    DisclosureGroup("\(policyProduct.title) 当前会话基线证据") {
                        sessionGuardCard(evidence, product: policyProduct).padding(.top, 8)
                    }
                    .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
                }
            }
        }
    }

    private func prelaunchGateCard(_ gate: PrelaunchGateDescriptor) -> some View {
        let isManagedVpn = monitor?.managedVpn.mode == .managed
        let skippedInManaged = isManagedVpn && (gate.id == "claude_rules" || gate.id == "gpt_rules" || gate.id == "agy_rules")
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
                        Text(tr("内置 VPN 不适用"))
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
            Toggle(tr(gate.title), isOn: autoSavingFlag(gate.setting, fallback: gate.fallback))
                .toggleStyle(.switch)
                .controlSize(.small)
                .labelsHidden()
                .disabled(skippedInManaged || store.busy)
        }
        .opacity(skippedInManaged ? 0.65 : 1.0)
        .padding(10)
        .background(
            isEnabled ? p.blue.opacity(0.055) : p.elevated.opacity(0.65),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay {
            if isEnabled {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(p.blue.opacity(0.24), lineWidth: 0.5)
            }
        }
    }

    private func policyCell(_ criterion: PolicyCriterion, in policy: AIServicePolicy) -> some View {
        let binding = autoSavingChoice(policy.setting(criterion))
        let selected = binding.wrappedValue
        let actionTint: Color = selected == "force" ? p.red : selected == "close" ? p.amber : p.blue
        return HStack(spacing: 12) {
            Text(tr("运行中 0ms 断流"))
                .font(WatchTypography.monoSmall)
                .foregroundStyle(actionTint)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(actionTint.opacity(0.10), in: RoundedRectangle(cornerRadius: 4))
                .frame(width: 104, alignment: .leading)
            HStack(spacing: 7) {
                Circle().fill(actionTint).frame(width: 6, height: 6)
                Text(tr(criterion.title)).font(WatchTypography.body)
            }
            Spacer(minLength: 8)
            Picker(tr(criterion.title), selection: binding) {
                ForEach(policy.actions) { Text(tr($0.title)).tag($0.id) }
            }
            .labelsHidden()
            .frame(width: 160)
            .disabled(policy.actions.count < 2 || store.busy)
            .help(tr("切换后自动保存并同步至守护进程"))
        }
    }

    private var globalInfrastructurePanel: some View {
        let columns = [GridItem(.flexible(), spacing: 12, alignment: .top), GridItem(.flexible(), spacing: 12, alignment: .top)]
        let vpnMode = monitor?.managedVpn.mode ?? .external
        return Surface(p) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 10) {
                    Text(tr("01 · 守护与内核锁"))
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                    SectionHeading(
                        title: "后台守护、XNU PF 内核双死锁与原生无沙箱保护",
                        p: p
                    )
                    Spacer(minLength: 8)
                    if let result = store.background {
                        Text(tr(result.evidenceSummary) + " · " + timeLabel(result.observed_at))
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                }

                if let result = store.background {
                    TimelineView(.explicit(evidenceDisplayDates(until: result.observed_at + 35))) { context in
                        let stale = !store.backgroundError.isEmpty || context.date.timeIntervalSince1970 - result.observed_at > 35
                        let guardPaused = !store.isOn(Setting.enabled) || !store.isOn(Setting.guardEnabled)
                        let guardHealthy = !stale && result.services.first(where: { $0.id == "guard" })?.healthy == true
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 8) {
                                Badge(
                                    text: guardPaused ? "PF 内核锁已暂停解除" : (guardHealthy ? "PF 内核双死锁 (000.cutoff + 005.nic)" : "PF 内核状态待核验"),
                                    color: guardPaused ? p.secondary : (guardHealthy ? p.mint : p.amber)
                                )
                                Spacer(minLength: 0)
                            }
                            LazyVGrid(columns: columns, spacing: 10) {
                                ForEach(result.services) { service in
                                    let tint = stale ? p.secondary : service.healthy ? p.mint : service.state == "inactive" ? p.secondary : p.amber
                                    let isExpanded = expandedServiceID == service.id
                                    VStack(alignment: .leading, spacing: 8) {
                                        Button {
                                            withAnimation(.easeInOut(duration: 0.16)) {
                                                expandedServiceID = isExpanded ? nil : service.id
                                            }
                                        } label: {
                                            HStack(spacing: 10) {
                                                Image(systemName: service.id == "original" ? "shield.lefthalf.filled" : (service.healthy ? "checkmark.shield.fill" : "waveform.path.ecg"))
                                                    .font(.system(size: 14, weight: .semibold))
                                                    .foregroundStyle(tint)
                                                    .frame(width: 28, height: 28)
                                                    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text(tr(service.title))
                                                        .font(WatchTypography.captionStrong)
                                                        .foregroundStyle(p.text)
                                                        .lineLimit(1)
                                                    Text(tr(stale ? "上次状态" : service.statusLabel))
                                                        .font(WatchTypography.small)
                                                        .foregroundStyle(tint)
                                                        .lineLimit(1)
                                                }
                                                Spacer(minLength: 4)
                                                Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                                    .font(.system(size: 10, weight: .semibold))
                                                    .foregroundStyle(p.tertiary)
                                            }
                                            .padding(11)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                            .background(p.elevated.opacity(p.dark ? 0.6 : 0.85), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(isExpanded ? p.blue.opacity(0.45) : p.border, lineWidth: 0.75))
                                        }
                                        .buttonStyle(WatchPressButtonStyle())

                                        if isExpanded {
                                            serviceCard(service, stale: stale)
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Text(tr(store.busy ? "正在读取后台…" : "尚无后台状态，请刷新。"))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary).padding(.vertical, 4)
                }

                Divider()

                pfBackendModeControlSection()

                Divider()

                HStack(spacing: 10) {
                    Image(systemName: vpnMode == .managed ? "lock.shield.fill" : "network.badge.shield.half.filled")
                        .foregroundStyle(vpnMode == .managed ? p.mint : p.blue)
                    Text(tr("当前生效隧道：\(vpnMode == .managed ? "独立内置 VPN 隧道" : "复用本机外部 VPN")"))
                        .font(WatchTypography.bodyStrong)
                    if vpnMode == .managed, let node = monitor?.managedVpn.selectedNode {
                        Text("· \(node.name)").font(WatchTypography.caption).foregroundStyle(p.secondary).lineLimit(1)
                    } else if vpnMode == .external {
                        Text("· \(tr(store.savedVpnExpectationSummary))").font(WatchTypography.caption).foregroundStyle(p.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    PageLink(title: "前往隧道与节点管理", p: p) {
                        monitor?.page = .vpn
                    }
                }
            }
        }
    }

    private func pfBackendModeControlSection() -> some View {
        let lanPolicy = store.choice(Setting.pfLanPolicy).wrappedValue
        let guardPaused = !store.isOn(Setting.enabled) || !store.isOn(Setting.guardEnabled)
        let pfStatus = monitor?.snapshot?.pfKernelStatus
        return VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text(tr("底层网络防漏引擎"))
                        .font(WatchTypography.captionStrong)
                    Badge(
                        text: guardPaused
                            ? "XNU PF 内核引擎（已暂停）"
                            : (pfStatus?.route_to_active == true
                                ? "XNU PF 反向加固 · route-to 强制牵引"
                                : "XNU PF 内核原生双死锁 (v5.0)"),
                        color: guardPaused ? p.secondary : p.mint
                    )
                    if let utun = pfStatus?.designated_utun, !utun.isEmpty, !guardPaused {
                        let peerSuffix = (pfStatus?.designated_peer_v4).map { " (\($0))" } ?? ""
                        Badge(text: "钦定隧道 \(utun)\(peerSuffix)", color: p.blue)
                    }
                    if let foreign = pfStatus?.foreign_vpn_utuns, !foreign.isEmpty, !guardPaused {
                        Badge(text: "已牵引异己隧道 \(foreign.joined(separator: ","))", color: p.amber)
                    }
                }
                Text(tr("XNU 内核 PF 双锚点（000.cutoff + 005.nic）统一焊死物理网卡防回落、守护外部 Global+TUN 与内置 Root TUN 双隧道 1ms 瞬断；Claude、Codex 与 Antigravity 以 100% 原生无沙箱形态运行，直点 Dock 图标或任意终端启动均自动受控。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                let rootHelperTrusted = store.background?.admin_helper?.trusted == true || pfStatus?.armed == true
                HStack(spacing: 8) {
                    Image(systemName: rootHelperTrusted ? "checkmark.seal.fill" : "exclamationmark.shield.fill")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(rootHelperTrusted ? p.mint : p.amber)
                    Text(tr(rootHelperTrusted
                         ? "Root 特权守护 (UID 0)：已驻留核验（PF 开关经已授权 Root 守护进程直达内核，免重复弹窗输密码）"
                         : "Root 特权守护 (UID 0)：待授权校验（点击右侧弹出 macOS 管理员密码框完成 Root 组件签发）"))
                        .font(WatchTypography.small)
                        .foregroundStyle(rootHelperTrusted ? p.secondary : p.amber)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    Button {
                        Task {
                            _ = await store.refreshAdminHelperTrust()
                            monitor?.refresh(manual: true)
                        }
                    } label: {
                        Text(tr(rootHelperTrusted ? "重验 Root 授权" : "立即授权 Root"))
                            .font(WatchTypography.smallStrong)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(store.busy || store.releasingPfLock)
                    .help(tr("弹出 macOS 系统管理员密码授权框，重新校验 UID 0 Root 特权辅助组件与 PF 内核守护身份"))
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background((rootHelperTrusted ? p.mint : p.amber).opacity(0.07), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                if pfStatus?.external_pf_active == true {
                    let extLanOverride = pfStatus?.external_pf_allows_lan == true && lanPolicy != "subnet_dev"
                    HStack(spacing: 6) {
                        Image(systemName: extLanOverride ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(extLanOverride ? p.amber : p.mint)
                        Text(extLanOverride
                             ? "检测到外部 claude-switcher PF (000.claude-switcher) 同时在线且放行了局域网；公网防直连完全兼容，若需严格零局域网请同步关闭外部工具局域网放行。"
                             : "已检测到外部 claude-switcher PF (000.claude-switcher) 共存运行（内核引用计数独立，互不冲突）。")
                            .font(WatchTypography.small)
                            .foregroundStyle(extLanOverride ? p.amber : p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 6)
                    .background((extLanOverride ? p.amber : p.mint).opacity(0.08), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                let lanPolicyPicker = HStack(spacing: 4) {
                    ForEach(["ssh_only", "strict_closed", "subnet_dev"], id: \.self) { modeKey in
                        let modeTitle = modeKey == "strict_closed"
                            ? "全封闭零局域网"
                            : (modeKey == "subnet_dev" ? "本子网开发直连" : "仅局域网 SSH (:22)")
                        let active = lanPolicy == modeKey
                        Button {
                            guard !store.busy else { return }
                            store.choice(Setting.pfLanPolicy).wrappedValue = modeKey
                            schedulePolicyAutoSave(immediate: true)
                        } label: {
                            Text(tr(modeTitle))
                                .font(active ? WatchTypography.smallStrong : WatchTypography.small)
                                .foregroundStyle(active ? Color.white : p.secondary)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(
                                    active ? p.accentFill : Color.clear,
                                    in: Capsule()
                                )
                                .overlay(
                                    Capsule()
                                        .strokeBorder(active ? p.accentFill : Color.clear, lineWidth: 1)
                                )
                        }
                        .buttonStyle(WatchPressButtonStyle())
                    }
                }
                .padding(3)
                .background(p.controlFill, in: Capsule())
                .overlay(Capsule().strokeBorder(p.border, lineWidth: 0.8))
                let lanPolicyDesc: String = {
                    switch lanPolicy {
                    case "strict_closed":
                        return "当前：全封闭（最严）— 拦截所有局域网连接（含 SSH / NAS / 内网调试），仅走 VPN 隧道。"
                    case "subnet_dev":
                        return "当前：开发直连 — 放行同网段本地服务（NAS / 调试接口），公网流量仍全部走 VPN。"
                    default:
                        return "当前：仅放行 SSH（推荐）— 只允许连同网段 :22 端口，其余局域网端口全部拦截。"
                    }
                }()
                let lanPolicyHeading = VStack(alignment: .leading, spacing: 2) {
                    Text(tr("物理网卡局域网隔离档位"))
                        .font(WatchTypography.smallStrong)
                    Text(tr(lanPolicyDesc))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: 10) {
                        lanPolicyHeading
                        Spacer(minLength: 8)
                        lanPolicyPicker
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        lanPolicyHeading
                        lanPolicyPicker
                    }
                }

                Divider()

                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr("异常熔断时保留窗口与代码现场（推荐开启）"))
                            .font(WatchTypography.smallStrong)
                        Text(tr("开启 = 异常时只断网（1ms 防漏），保留 Claude / Codex / IDE 窗口与代码；关闭 = 断网并强关软件。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 8)
                    Toggle("", isOn: autoSavingFlag(Setting.pfKeepWindowsOnCutoff))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .disabled(store.busy)
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    let guardPaused = !store.isOn(Setting.enabled) || !store.isOn(Setting.guardEnabled)
                    HStack(alignment: .center, spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(tr(guardPaused ? "保护已暂停 · 一键恢复或离线命令" : "紧急退锁与离线恢复保险"))
                                .font(WatchTypography.smallStrong)
                            Text(tr(guardPaused
                                    ? "当前自动守护与 PF 内核锁已暂停，仅保留只读环境监测；点击右侧可重新开启内核级防漏保护。"
                                    : "需要临时停用代理或排查网络时，可一键暂停自动守护、清空 PF 内核双锚点、停止内置 Root TUN 并归还全部槽位目录权限。"))
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        if guardPaused {
                            Button {
                                Task {
                                    _ = await store.resumeGuardAndPfLock()
                                    await monitor?.managedVpn.refresh()
                                    monitor?.refresh(manual: true)
                                }
                            } label: {
                                HStack(spacing: 5) {
                                    if store.busy {
                                        ProgressView().controlSize(.mini)
                                    } else {
                                        Image(systemName: "lock.shield.fill")
                                            .font(.system(size: 11, weight: .semibold))
                                    }
                                    Text(tr(store.busy ? "正在开启保护…" : "开启自动守护与 PF 内核锁"))
                                        .font(WatchTypography.smallStrong)
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.accentFill)
                            .controlSize(.small)
                            .disabled(store.busy || store.releasingPfLock)
                        } else {
                            Button {
                                Task {
                                    _ = await store.emergencyReleasePfLock()
                                    await monitor?.managedVpn.refresh()
                                    monitor?.refresh(manual: true)
                                }
                            } label: {
                                HStack(spacing: 5) {
                                    if store.releasingPfLock {
                                        ProgressView().controlSize(.mini)
                                    } else {
                                        Image(systemName: "lock.open.trianglebadge.exclamationmark")
                                            .font(.system(size: 11, weight: .semibold))
                                    }
                                    Text(tr(store.releasingPfLock ? "正在解除 PF 网络锁…" : "暂停保护并解除 PF 网络锁"))
                                        .font(WatchTypography.smallStrong)
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.amberFill)
                            .controlSize(.small)
                            .disabled(store.releasingPfLock)
                        }
                    }

                    HStack(spacing: 6) {
                        Text(tr("终端离线应急命令："))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                        Text(SwitcherStore.emergencyPfUnlockCommand)
                            .font(WatchTypography.monoSmall)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Spacer(minLength: 4)
                        Button(tr("复制命令")) {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(SwitcherStore.emergencyPfUnlockCommand, forType: .string)
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.blue)
                    }
                    if let notice = store.pfReleaseNotice, !notice.isEmpty {
                        Text(notice)
                            .font(WatchTypography.small)
                            .foregroundStyle(store.failure ? p.amber : p.mint)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(10)
                .background(p.red.opacity(p.dark ? 0.09 : 0.045), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(p.red.opacity(0.28), lineWidth: 0.75)
                )
            }
            .padding(10)
            .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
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
                    Text(desired ? tr("保存设置：开启 · 实际状态见回读结果") : tr("保存设置：关闭 · 实际状态见回读结果"))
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
                .disabled(store.busy)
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
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
    }

    @ObservedObject private var themePrefs = WatchThemePreferences.shared
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared

    private var appearanceAndThemePanel: some View {
        let effLang = displayPrefs.effectiveLanguage
        return Surface(p) {
            HStack(alignment: .center, spacing: 10) {
                Text(tr("明暗外观"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Spacer(minLength: 8)
                HStack(spacing: 4) {
                    ForEach(WatchAppearanceMode.allCases) { mode in
                        let selected = themePrefs.appearanceMode == mode
                        Button {
                            themePrefs.appearanceMode = mode
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: mode.symbol)
                                    .font(.system(size: 11, weight: .medium))
                                Text(tr(mode.shortTitle))
                                    .font(selected ? WatchTypography.smallStrong : WatchTypography.small)
                            }
                            .foregroundStyle(selected ? p.text : p.secondary)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(selected ? p.surface : .clear, in: Capsule())
                            .shadow(color: selected ? Color.black.opacity(p.dark ? 0.3 : 0.08) : .clear, radius: 2, x: 0, y: 1)
                            .contentShape(Capsule())
                        }
                        .buttonStyle(WatchPressButtonStyle())
                    }
                }
                .padding(2.5)
                .background(p.controlFill, in: Capsule())

                Menu {
                    Picker(tr("界面语言"), selection: $displayPrefs.language) {
                        ForEach(WatchLanguage.allCases) { lang in
                            Text(lang.menuTitle(currentEffective: effLang)).tag(lang)
                        }
                    }
                    .labelsHidden()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "globe")
                            .font(.system(size: 11.5, weight: .medium))
                        Text(displayPrefs.selectorBadgeLabel)
                            .font(WatchTypography.smallStrong)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(p.controlFill, in: Capsule())
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
            }
        }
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
            appearanceAndThemePanel
            globalInfrastructurePanel
            protectionPolicyPanel
            Surface(p) {
                DisclosureGroup("底层发布源与公钥维护", isExpanded: $showSettings) {
                    VStack(alignment: .leading, spacing: 14) {
                        settingsPanel
                        Divider()
                        HStack(spacing: 8) {
                            Text(tr("原版切换器 A–D 存档已升级为无损增量导入与四槽设备指纹去重自检。"))
                                .font(WatchTypography.caption)
                                .foregroundStyle(p.secondary)
                            Spacer()
                            PageLink(title: "前往账号与切号", p: p) {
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
                Button(tr("配置本项目发布源…")) { showSettings = true; showSource = true }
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
        Button(tr(title)) {
            Task {
                if store.hasUnsavedSettings && !store.busy { await store.save() }
                await store.previewProtection(setting.key, enable: enable)
                showReview = store.plan != nil
            }
        }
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
                            if store.hasUnsavedSettings && !store.busy { await store.save() }
                            _ = await store.confirmBaseline()
                            await store.refreshBackground()
                        }
                    } label: {
                        Label(tr("核准当前出口并解锁会话"), systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.amber)
                    .controlSize(.small)
                    .disabled(store.busy)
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
                        Text(tr("明确风险时按 \(product.title) 已配置策略立即处置；未知状态不会宣称已完成检测。")).font(WatchTypography.small).foregroundStyle(p.secondary)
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
            TextField(tr("本项目 HTTPS 发布清单（留空则使用内置源）"), text: autoSavingText(Setting.updateURL)).textFieldStyle(.roundedBorder)
            Text(tr("固定 RSA 公钥（PEM，留空则使用内置公钥）")).font(WatchTypography.caption)
            TextEditor(text: autoSavingText(Setting.updatePublicKey)).font(WatchTypography.mono).frame(height: 84)
            if store.hasUnsavedSettings {
                HStack(spacing: 10) {
                    Button(tr("立即同步发布源设置")) { schedulePolicyAutoSave(immediate: true) }
                        .buttonStyle(.borderedProminent).disabled(store.busy)
                    Button(tr("撤销修改")) { store.discardChanges() }.disabled(store.busy)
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
            if store.busy || store.plan == nil { return false }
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
                    Text(tr("新的目标环境设置")).font(WatchTypography.captionStrong)
                    HStack(spacing: 12) {
                        Text(tr("\(EnvironmentRegionCatalog.flag(for: summary.country)) 地区 \(summary.country)"))
                        Text(tr("时区 \(summary.timezone)")).font(WatchTypography.monoSmall)
                        Text(tr("格式 \(summary.locale)")).font(WatchTypography.monoSmall)
                        if let ip = summary.ip, !ip.isEmpty {
                            Text(tr("出口 IP \(ip)")).font(WatchTypography.monoSmall)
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
                Button(tr("取消")) { showReview = false }.disabled(store.busy)
                Spacer()
                Button(tr(confirmButtonTitle)) {
                    Task { await store.applyPreview(); if !store.failure { showReview = false } }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canConfirm)
            }
        }.padding(24).frame(width: 590).foregroundStyle(p.text).background(p.surface).interactiveDismissDisabled(store.busy)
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
    var onNavigate: ((Page) -> Void)? = nil
    @State private var presentation = EnvironmentDetailPresentation()

    static func suggestedNavigation(for rowID: String) -> (page: Page, label: String, symbol: String)? {
        switch rowID {
        case "guard":
            return (.protection, "前往开启后台守护", "shield.lefthalf.filled")
        case "proxy", "tun", "routing":
            return (.vpn, "前往 VPN 与节点", "network")
        default:
            return nil
        }
    }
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
            .onReceive(NotificationCenter.default.publisher(for: .watchPageDidSwitch)) { _ in
                if presentation.isPresented || previewTask != nil || closeTask != nil {
                    dismiss()
                }
            }
            .onExitCommand(perform: dismiss)
            .onDisappear(perform: dismiss)
    }
    private var popoverBinding: Binding<Bool> {
        Binding(get: { presentation.isPresented }, set: { if !$0 { dismiss() } })
    }
    private var popoverDetails: some View {
        EnvironmentCheckDetails(row: row, p: p, pinned: presentation.isPinned,
            togglePin: { presentation.togglePin(); updateHover() }, close: dismiss, stale: stale,
            onConfirmBaseline: onConfirmBaseline,
            onNavigate: onNavigate)
            .watchDisplayEnvironment()
            .onHover { inside in
                presentation.hoverDetails(inside)
                updateHover()
            }
            .onExitCommand(perform: dismiss)
    }
    private var card: some View {
        let sourceLabel = (row.source ?? row.scope).trimmingCharacters(in: .whitespacesAndNewlines)
        return Button {
            cancelTasks()
            presentation.activate()
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 10) {
                    // Column 1: Check Name & Category Icon
                    HStack(spacing: 7) {
                        Image(systemName: row.categorySymbol)
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(tint)
                            .frame(width: 24, height: 24)
                            .background(tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
                        Text(tr(row.name))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                    }
                    .frame(width: 186, alignment: .leading)

                    // Column 2: Monospace Authoritative Evidence
                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr(value))
                            .font(WatchTypography.monoSmall)
                            .foregroundStyle(p.text)
                            .lineLimit(2)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if showReference, let reference = row.reference, row.state == "fail" || row.state == "warn" {
                            Text(tr("要求：") + tr(reference))
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    // Column 3: Data Source
                    Text(tr(sourceLabel.isEmpty ? "守护探针" : sourceLabel))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .frame(width: 132, alignment: .leading)

                    // Column 4: Status Pill + Pin
                    HStack(spacing: 5) {
                        Label(tr(stale ? "历史样本" : row.statusLabel), systemImage: stale ? "clock" : row.statusSymbol)
                            .font(WatchTypography.small.weight(.medium))
                            .foregroundStyle(tint)
                            .lineLimit(1)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2.5)
                            .background(tint.opacity(0.11), in: Capsule())
                        Image(systemName: presentation.isPinned ? "pin.fill" : "info.circle")
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundStyle(presentation.isPinned ? p.blue : p.secondary.opacity(0.75))
                            .accessibilityHidden(true)
                    }
                    .frame(width: 112, alignment: .trailing)
                }

                // Secondary Sub-row ONLY when diff / flags / inline self-heal exists
                let navHint = (!stale && (row.state == "fail" || row.state == "warn")) ? Self.suggestedNavigation(for: row.id) : nil
                if changeNote != nil || (!stale && (flags?.isEmpty == false))
                    || (row.id == "ip_history" && (row.state == "warn" || row.state == "fail"))
                    || (!stale && (row.id == "location" || row.id == "browser_location") && (row.state == "fail" || row.state == "warn"))
                    || (onNavigate != nil && navHint != nil) {
                    HStack(spacing: 10) {
                        if let note = changeNote {
                            Label(tr(note), systemImage: "arrow.triangle.2.circlepath")
                                .font(WatchTypography.small)
                                .foregroundStyle(p.blue)
                                .lineLimit(1)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(p.blue.opacity(0.10), in: Capsule())
                                .accessibilityLabel(tr("与上一轮相比有变化，") + tr(note))
                        }
                        if !stale, let flags, !flags.isEmpty {
                            HStack(spacing: 5) {
                                Text(tr("递归出口")).font(WatchTypography.small).foregroundStyle(p.secondary)
                                ForEach(flags, id: \.self) { code in
                                    Text(countryFlag(code) + " " + code)
                                        .font(WatchTypography.monoSmall)
                                        .foregroundStyle(p.secondary)
                                }
                            }
                            .accessibilityElement(children: .combine)
                            .accessibilityLabel(tr("DNS 递归出口国家：") + flags.joined(separator: "、"))
                        }
                        if row.id == "ip_history" && (row.state == "warn" || row.state == "fail") {
                            if let confirmedIP = row.confirmed_ip, !confirmedIP.isEmpty {
                                Text(tr("原基准 \(confirmedIP)"))
                                    .font(WatchTypography.monoSmall)
                                    .foregroundStyle(p.amber)
                            }
                            if !stale, let onConfirmBaseline {
                                Button {
                                    onConfirmBaseline()
                                } label: {
                                    Label(tr("核准为新基准"), systemImage: "checkmark.seal.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.mini)
                            }
                        }
                        if !stale, row.id == "location", (row.state == "fail" || row.state == "warn") {
                            Button {
                                if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                                    NSWorkspace.shared.open(url)
                                }
                            } label: {
                                Label(tr("前往关闭系统定位…"), systemImage: "location.slash.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                        }
                        if !stale, row.id == "browser_location", (row.state == "fail" || row.state == "warn"),
                           let targetURL = row.settings_url {
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(targetURL, forType: .string)
                                copiedBrowserGeoURL = true
                            } label: {
                                Label(copiedBrowserGeoURL ? "已复制设置地址" : "复制定位设置地址", systemImage: copiedBrowserGeoURL ? "checkmark.circle.fill" : "doc.on.doc")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            Text(targetURL)
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                        }
                        if let navHint, let onNavigate {
                            Button {
                                onNavigate(navHint.page)
                            } label: {
                                Label(tr(navHint.label), systemImage: navHint.symbol)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(.leading, 31)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                !stale && row.state == "fail"
                    ? p.red.opacity(0.07)
                    : (!stale && row.state == "warn" ? p.amber.opacity(0.065) : p.elevated.opacity(p.dark ? 0.65 : 0.88)),
                in: RoundedRectangle(cornerRadius: 9, style: .continuous)
            )
            .overlay {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(
                        !stale && row.state == "fail"
                            ? p.red.opacity(0.36)
                            : (!stale && row.state == "warn" ? p.amber.opacity(0.32) : p.border.opacity(0.65)),
                        lineWidth: !stale && (row.state == "fail" || row.state == "warn") ? 0.75 : 0.55
                    )
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(WatchPressButtonStyle())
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
        HStack(alignment: .center, spacing: 10) {
            HStack(spacing: 7) {
                Image(systemName: status.symbol)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(status.tint)
                    .frame(width: 24, height: 24)
                    .background(status.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
                Text(tr("代理模式"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
            }
            .frame(width: 186, alignment: .leading)

            VStack(alignment: .leading, spacing: 2) {
                Text(tr(status.value))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(2)
                if let detail = rules?.detail, !detail.isEmpty, !stale, !mode.isEmpty {
                    Text(tr(detail))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(tr("代理控制接口"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .frame(width: 132, alignment: .leading)

            Label(tr(status.label), systemImage: status.symbol)
                .font(WatchTypography.small.weight(.medium))
                .foregroundStyle(status.tint)
                .padding(.horizontal, 7)
                .padding(.vertical, 2.5)
                .background(status.tint.opacity(0.11), in: Capsule())
                .frame(width: 112, alignment: .trailing)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.62), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay {
            if !stale && mode == "rule" && (rules?.missing_domains?.count ?? 0) > 0 {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(p.amber.opacity(0.32), lineWidth: 0.5)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(tr("代理模式，") + status.label + "，" + status.value)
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
            HStack(alignment: .center, spacing: 10) {
                HStack(spacing: 7) {
                    Image(systemName: "antenna.radiowaves.left.and.right")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(status.tint)
                        .frame(width: 24, height: 24)
                        .background(status.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
                    Text(tr("WebRTC 泄漏检测"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                }
                .frame(width: 186, alignment: .leading)

                Text(tr(status.value))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading)

                Text(tr("WebView + STUN"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .frame(width: 132, alignment: .leading)

                HStack(spacing: 5) {
                    Label(tr(status.label), systemImage: status.symbol)
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(status.tint)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(status.tint.opacity(0.11), in: Capsule())
                    Image(systemName: "arrow.up.right.square")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(p.secondary.opacity(0.75))
                }
                .frame(width: 112, alignment: .trailing)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.elevated.opacity(0.42), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(status.tint.opacity(0.28), lineWidth: 0.5))
            .contentShape(Rectangle())
        }
        .buttonStyle(WatchPressButtonStyle())
        .accessibilityLabel(tr("WebRTC 泄漏检测，") + status.label)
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
                    Label(tr("出口 IP 纯净度与运营商画像"), systemImage: "shield.lefthalf.filled.badge.checkmark").font(WatchTypography.bodyStrong)
                    if !nativeLabel.isEmpty {
                        Badge(text: nativeLabel, color: report?.usage?.native_status == "native" ? p.mint : p.amber)
                    }
                    if !typeBadge.isEmpty {
                        Badge(text: typeBadge, color: isResidential == true ? p.mint : p.blue)
                    }
                    Spacer()
                    Text(tr(store.isRunning ? "评估中…" : report == nil ? "待评估" : fresh ? "本轮实测" : "缓存资料"))
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                    PageLink(title: "打开网络全景诊断", p: p) { openIPScore(ip) }
                }
                if let report, let score = report.score {
                    HStack(alignment: .top, spacing: 18) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(score.value)")
                                .font(.system(size: 26, weight: .bold, design: .monospaced))
                                .foregroundStyle(score.value >= 85 ? p.mint : score.value >= 65 ? p.blue : p.amber)
                            Text(tr("纯净分 · \(score.label)")).font(WatchTypography.small).foregroundStyle(p.secondary)
                        }.frame(minWidth: 92, alignment: .leading)

                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                Text("\(report.asn.map { "AS\($0)" } ?? "AS—") · \(effectiveCompany)")
                                    .font(WatchTypography.captionStrong)
                                    .lineLimit(1)
                                if let abuse = report.abuser?.company.raw, !abuse.isEmpty {
                                    Text(tr("滥用度 \(abuse)"))
                                        .font(WatchTypography.small.monospaced())
                                        .foregroundStyle(p.secondary)
                                }
                            }
                            HStack(spacing: 12) {
                                if !location.isEmpty {
                                    Label(tr("IP 归属地区：") + location, systemImage: "mappin.and.ellipse")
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
                        Text(tr("采样时间：") + environmentSummaryTime(ts) + " · 纯 Rust 权威多源聚合（ipapi.is + RIPEstat RPKI + DoH PTR）")
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                } else {
                    Text(tr("正在通过纯 Rust 权威情报链评估本轮公网出口 IP 的纯净度、原生性与历史滥用率。"))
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
    var onNavigate: ((Page) -> Void)? = nil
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
                    .help(tr("关闭详情（Esc）")).accessibilityLabel(tr("关闭详情"))
            }.buttonStyle(WatchPressButtonStyle())
            Label(tr(stale ? "历史样本 · 请重新检测" : row.statusLabel), systemImage: stale ? "clock" : row.statusSymbol)
                .font(WatchTypography.caption).foregroundStyle(tint)
            ScrollView {
                details.background(GeometryReader { geometry in
                    Color.clear.preference(key: EnvironmentDetailHeight.self, value: geometry.size.height)
                })
            }.frame(height: min(320, max(60, contentHeight)))
                .onPreferenceChange(EnvironmentDetailHeight.self) { height in
                    if height > 0, abs(contentHeight - height) > 0.5 {
                        DispatchQueue.main.async {
                            if abs(contentHeight - height) > 0.5 {
                                contentHeight = height
                            }
                        }
                    }
                }
            Divider().overlay(p.border)
            HStack {
                Text(pinned ? "已固定 · 可选择并复制文字" : "点击卡片或图钉可固定")
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                Spacer()
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(copyText, forType: .string)
                } label: { Label(tr("复制"), systemImage: "doc.on.doc") }
                    .buttonStyle(.borderless).font(WatchTypography.caption)
                    .accessibilityLabel(tr("复制本项完整检测依据"))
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
                            Label(tr("核准实测 IP 为新基准"), systemImage: "checkmark.seal.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        Text(tr("核准后重新核验并解除拦截")).font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                    .padding(8)
                    .background(p.elevated.opacity(0.85), in: RoundedRectangle(cornerRadius: 6))
                }
            }

            if !stale, (row.state == "warn" || row.state == "fail"),
               let onNavigate,
               let navHint = EnvironmentCheckTile.suggestedNavigation(for: row.id) {
                HStack(spacing: 8) {
                    Button {
                        close()
                        onNavigate(navHint.page)
                    } label: {
                        Label(tr(navHint.label), systemImage: navHint.symbol)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    Text(tr("点击直达对应设置页处理")).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                .padding(8)
                .background(p.elevated.opacity(0.85), in: RoundedRectangle(cornerRadius: 6))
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
                Text(tr("ASN / 运营商详细归属")).font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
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
                Text(tr("出口变迁时间轴与基准对比")).font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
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
                Text(tr("已确认基准 IP")).font(WatchTypography.small).foregroundStyle(p.secondary)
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
/// compact (hero 2-column command deck + 4 clickable KPI cards + unified 5-tab engineer
/// forensics workbench) without stacking two separate pages vertically.
private struct HomeUnifiedEnvironmentWorkbench: View {
    @ObservedObject var monitor: MonitorStore
    @ObservedObject var ipIntel: IpIntelStore
    let p: Palette
    let topNoticeAndHero: () -> AnyView
    var middleHeroSection: (() -> AnyView)? = nil
    let systemBaselinePanel: () -> AnyView

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            topNoticeAndHero()
            NetworkPanoramaPage(
                store: monitor,
                ipIntel: ipIntel,
                aiChecks: monitor.aiChecks,
                leakChecks: monitor.leakChecks,
                p: p,
                embedded: true,
                middleHeroSection: middleHeroSection,
                systemMatrixContent: systemBaselinePanel
            )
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
    @State private var gatewayBrokerAdminReady = false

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
                    Text(tr("修改环境设置")).font(WatchTypography.pageTitle)
                    Text(tr("设定受控 AI 运行要求的目标地区与时区，并可同步对齐本机 Mac 系统设置。"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }
                Spacer(minLength: 8)
                Button { onClose() } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(p.secondary)
                }
                .buttonStyle(WatchPressButtonStyle())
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
                            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(active ? p.border.opacity(0.65) : Color.clear, lineWidth: 0.5))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(WatchPressButtonStyle())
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

            Toggle(tr("同时将本机 Mac 时区、地区格式及所需 IPv6 对齐到此设置"), isOn: $syncSystem)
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
                    Text(tr("需要恢复上次修改前的 Mac 时区或地区格式？"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Spacer(minLength: 4)
                    Button(tr("恢复上次系统设置")) {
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
                Button(tr("取消")) { onClose() }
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
                Text(tr("当前检测通道：\(channelName)"))
                    .font(WatchTypography.captionStrong)
            }
            Text(tr("自动探测当前生效通道的真实出口国家、对应标准时区与地区格式，并将其保存为新的环境设置。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
    }

    private var manualPickerCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text(tr("目标地区"))
                    .font(WatchTypography.captionStrong)
                    .frame(width: 70, alignment: .leading)
                Picker(tr("目标地区"), selection: $selectedCountry) {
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
                Text(tr("目标时区"))
                    .font(WatchTypography.captionStrong)
                    .frame(width: 70, alignment: .leading)
                Picker(tr("目标时区"), selection: $selectedTimezone) {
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
                Text(tr("地区格式"))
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
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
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
                Text(tr("变更对比预览")).font(WatchTypography.captionStrong)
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
                    Text(tr("将同步执行的本机系统修改（\(plan.actions.count) 项）"))
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                    let adminReady = gatewayBrokerAdminReady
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
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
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
                Text(tr("保持不变"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
        }
    }

    private func requestPreview() async {
        let ready = await Task.detached(priority: .utility) {
            SwitcherPage.probeGatewayBrokerAdminReady()
        }.value
        if gatewayBrokerAdminReady != ready {
            gatewayBrokerAdminReady = ready
        }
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

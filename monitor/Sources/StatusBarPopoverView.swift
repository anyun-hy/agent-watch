import AppKit
import SwiftUI

/// Pure vector emblem for Agent Watch ("Prism Shield & AI Core"):
/// A symmetric faceted PF security shield housing a 4-point AI sentinel star.
struct AnyunApexMark: View {
    var size: CGFloat = 18
    var color: Color = .primary
    var ribbonColor: Color? = nil
    var lineWidth: CGFloat = 1.6

    var body: some View {
        Canvas { context, canvasSize in
            let s = min(canvasSize.width, canvasSize.height)
            let scale = s / 64.0
            let ox = (canvasSize.width - s) / 2.0
            let oy = (canvasSize.height - s) / 2.0
            let pt: (CGFloat, CGFloat) -> CGPoint = { x, y in
                CGPoint(x: ox + x * scale, y: oy + y * scale)
            }

            // 1. Symmetric PF shield silhouette
            var shield = Path()
            shield.move(to: pt(32.0, 6.0))
            shield.addCurve(
                to: pt(53.5, 14.5),
                control1: pt(39.0, 9.8),
                control2: pt(46.8, 12.6)
            )
            shield.addCurve(
                to: pt(32.0, 58.0),
                control1: pt(53.5, 36.5),
                control2: pt(45.2, 50.2)
            )
            shield.addCurve(
                to: pt(10.5, 14.5),
                control1: pt(18.8, 50.2),
                control2: pt(10.5, 36.5)
            )
            shield.addCurve(
                to: pt(32.0, 6.0),
                control1: pt(17.2, 12.6),
                control2: pt(25.0, 9.8)
            )
            shield.closeSubpath()

            // Outer shield stroke + subtle translucent shield fill
            context.fill(shield, with: .color(color.opacity(0.16)))
            context.stroke(
                shield,
                with: .color(color),
                style: StrokeStyle(lineWidth: 4.4 * scale, lineCap: .round, lineJoin: .round)
            )

            // 2. Central 4-point AI sentinel star prism
            let starColor = ribbonColor ?? color
            var star = Path()
            star.move(to: pt(32.0, 17.5))
            star.addQuadCurve(to: pt(45.5, 31.0), control: pt(34.6, 28.4))
            star.addQuadCurve(to: pt(32.0, 44.5), control: pt(34.6, 33.6))
            star.addQuadCurve(to: pt(18.5, 31.0), control: pt(29.4, 33.6))
            star.addQuadCurve(to: pt(32.0, 17.5), control: pt(29.4, 28.4))
            star.closeSubpath()
            context.fill(star, with: .color(starColor))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

typealias HexAgentCoreMark = AnyunApexMark

struct AnyunBrandBadge: View {
    var text: String = "Anyun"
    let tint: Color

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold, design: .rounded))
            .tracking(0.4)
            .foregroundStyle(tint)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(tint.opacity(0.11), in: RoundedRectangle(cornerRadius: 4.5))
            .overlay(
                RoundedRectangle(cornerRadius: 4.5)
                    .strokeBorder(tint.opacity(0.3), lineWidth: 0.5)
            )
    }
}

/// Full-bounds hit-testable card button style with hover and press feedback for `NSPopover`.
private struct PopoverCardButtonStyle: ButtonStyle {
    let p: Palette
    var cornerRadius: CGFloat = 7
    var baseFill: Color
    var hoverFill: Color
    var baseStroke: Color
    var hoverStroke: Color

    func makeBody(configuration: Configuration) -> some View {
        PopoverCardButtonBody(
            configuration: configuration,
            cornerRadius: cornerRadius,
            baseFill: baseFill,
            hoverFill: hoverFill,
            baseStroke: baseStroke,
            hoverStroke: hoverStroke
        )
    }

    private struct PopoverCardButtonBody: View {
        let configuration: Configuration
        let cornerRadius: CGFloat
        let baseFill: Color
        let hoverFill: Color
        let baseStroke: Color
        let hoverStroke: Color
        @State private var isHovered = false

        var body: some View {
            configuration.label
                .background(
                    (configuration.isPressed ? hoverFill.opacity(0.95) : (isHovered ? hoverFill : baseFill)),
                    in: RoundedRectangle(cornerRadius: cornerRadius)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius)
                        .strokeBorder(
                            configuration.isPressed || isHovered ? hoverStroke : baseStroke,
                            lineWidth: 1
                        )
                )
                .contentShape(Rectangle())
                .scaleEffect(configuration.isPressed ? 0.985 : 1.0)
                .opacity(configuration.isPressed ? 0.9 : 1.0)
                .animation(.easeOut(duration: 0.12), value: isHovered)
                .animation(.easeOut(duration: 0.08), value: configuration.isPressed)
                .onHover { isHovered = $0 }
        }
    }
}

/// Compact pill / row button style ensuring 100% rectangle hit-testing and tactile feedback.
private struct PopoverPillButtonStyle: ButtonStyle {
    var cornerRadius: CGFloat = 6
    var baseFill: Color = .clear
    var hoverFill: Color
    var activeStroke: Color = .clear

    func makeBody(configuration: Configuration) -> some View {
        PopoverPillButtonBody(
            configuration: configuration,
            cornerRadius: cornerRadius,
            baseFill: baseFill,
            hoverFill: hoverFill,
            activeStroke: activeStroke
        )
    }

    private struct PopoverPillButtonBody: View {
        let configuration: Configuration
        let cornerRadius: CGFloat
        let baseFill: Color
        let hoverFill: Color
        let activeStroke: Color
        @State private var isHovered = false

        var body: some View {
            configuration.label
                .background(
                    (configuration.isPressed || isHovered ? hoverFill : baseFill),
                    in: RoundedRectangle(cornerRadius: cornerRadius)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius)
                        .strokeBorder(isHovered ? activeStroke : Color.clear, lineWidth: 0.5)
                )
                .contentShape(Rectangle())
                .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
                .opacity(configuration.isPressed ? 0.88 : 1.0)
                .animation(.easeOut(duration: 0.12), value: isHovered)
                .animation(.easeOut(duration: 0.08), value: configuration.isPressed)
                .onHover { isHovered = $0 }
        }
    }
}

/// High-density Engineer menu bar popover projecting live authoritative protection,
/// egress, tunnel, PF dual-anchor, and 4-slot AI telemetry from `MonitorStore` and `SwitcherStore`.
/// Never introduces separate policy decisions or polling loops.
struct StatusBarPopoverView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject var switcher: SwitcherStore
    @ObservedObject var initialization: FirstRunInitialization
    @ObservedObject var popoverState: StatusBarPopoverState
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared
    @ObservedObject private var themePrefs = WatchThemePreferences.shared
    @Environment(\.openWindow) private var openWindow

    let onOpenPage: (Page) -> Void
    let onOpenEgress: (String?) -> Void
    let onCopyEgressIP: (String) -> Void
    let onOpenHeartbeat: () -> Void
    let onOpenProduct: (MonitoredProduct) -> Void
    let onOpenProductAccounts: (MonitoredProduct) -> Void
    let onOpenUpdateCenter: () -> Void
    let onToggleWindow: () -> Void
    let onRefresh: () -> Void
    let onQuit: () -> Void
    let onRegisterOpenWindow: ((@escaping () -> Void) -> Void)?

    @State private var hoveredEgressRow = false
    @State private var hoveredProduct: MonitoredProduct?
    @State private var showInlineUpdateNote = false

    init(
        store: MonitorStore,
        switcher: SwitcherStore,
        initialization: FirstRunInitialization,
        popoverState: StatusBarPopoverState,
        onOpenPage: @escaping (Page) -> Void,
        onOpenEgress: @escaping (String?) -> Void,
        onCopyEgressIP: @escaping (String) -> Void,
        onOpenHeartbeat: @escaping () -> Void,
        onOpenProduct: @escaping (MonitoredProduct) -> Void,
        onOpenProductAccounts: @escaping (MonitoredProduct) -> Void,
        onOpenUpdateCenter: @escaping () -> Void,
        onToggleWindow: @escaping () -> Void,
        onRefresh: @escaping () -> Void,
        onQuit: @escaping () -> Void,
        onRegisterOpenWindow: ((@escaping () -> Void) -> Void)? = nil
    ) {
        self.store = store
        self.switcher = switcher
        self.initialization = initialization
        self.popoverState = popoverState
        self.onOpenPage = onOpenPage
        self.onOpenEgress = onOpenEgress
        self.onCopyEgressIP = onCopyEgressIP
        self.onOpenHeartbeat = onOpenHeartbeat
        self.onOpenProduct = onOpenProduct
        self.onOpenProductAccounts = onOpenProductAccounts
        self.onOpenUpdateCenter = onOpenUpdateCenter
        self.onToggleWindow = onToggleWindow
        self.onRefresh = onRefresh
        self.onQuit = onQuit
        self.onRegisterOpenWindow = onRegisterOpenWindow
    }

    private var p: Palette { themePrefs.palette }

    private var appVersionLabel: String {
        let info = Bundle.main.infoDictionary
        let short = (info?["CFBundleShortVersionString"] as? String) ?? ""
        return short.isEmpty ? "" : "v\(short)"
    }

    private var session: SessionProtectionPresentation {
        switcher.sessionDisplay
    }

    private var sessionColor: Color {
        if session.tone == "danger" { return p.red }
        if session.tone == "warning" { return p.amber }
        if session.tone == "success" || session.title == SessionProtectionPresentation.idleTitle {
            return p.mint
        }
        return p.secondary
    }

    private var activeEgress: EgressReference? {
        StatusBarController.resolveActiveEgress(store: store)
    }

    private var isExternalVpnSupervisionMismatched: Bool {
        guard store.managedVpn.mode == .external else { return false }
        if let sup = store.vpnSupervision {
            let state = sup.vpn_match?.state ?? ""
            if state == "mismatched" || state == "mismatch" || !sup.differences.isEmpty {
                return true
            }
        }
        for prod in MonitoredProduct.allCases {
            let verdict = store.channelState(for: prod)?.vpn_match?.verdict
            if verdict == "mismatched" || verdict == "mismatch" {
                return true
            }
        }
        return false
    }

    private var isExternalVpnSupervisionPendingOrMigration: Bool {
        guard store.managedVpn.mode == .external, let sup = store.vpnSupervision else { return false }
        if sup.requires_migration == true { return true }
        let state = sup.vpn_match?.state ?? ""
        return state == "unknown" || state == "stale"
    }

    private var proxySummaryText: String {
        let managed = store.managedVpn
        if managed.mode == .managed || store.proxy?.entrySource == "managed-vpn" {
            let nodeName = managed.selectedNode?.cleanDisplayName
                ?? store.proxy?.selectedNode
                ?? managed.runtime?.node_name
                ?? tr("待选节点")
            if managed.runtime?.state == "running" {
                return tr("内置隧道 · \(nodeName)")
            }
            if managed.runtime?.state == "error" {
                return tr("内置隧道 · 异常（已阻断）")
            }
            return tr("内置隧道 · 未启动")
        }
        if store.liveEgress?.vpn_mode == "direct" {
            return tr("本机物理直连 · 未开启代理")
        }
        if isExternalVpnSupervisionMismatched {
            if let proxy = store.proxy {
                return tr("外部 VPN · \(modeName(proxy.mode)) · 偏离预期")
            }
            return tr("外部 VPN · 偏离预期（已闭锁）")
        }
        if store.vpnSupervision?.requires_migration == true {
            return tr("外部 VPN · 基准待核准")
        }
        if let live = store.liveEgress,
           let liveNode = live.selected_node?.trimmingCharacters(in: .whitespacesAndNewlines),
           !liveNode.isEmpty,
           store.proxy == nil {
            return tr("外部 VPN · \(liveNode)")
        }
        guard let proxy = store.proxy else {
            return tr(store.proxyError ?? "等待后台代理采样")
        }
        let mode = modeName(proxy.mode)
        let rawNode = proxy.mode == "global" ? proxy.globalNode : proxy.selectedNode
        let activeNode = rawNode.isEmpty ? nil : rawNode
        if store.vpnSupervision == nil,
           switcher.savedVpnExpectationModel.configured,
           !(switcher.savedVpnExpectationModel.expected_node ?? "").isEmpty,
           proxy.selectionDiffers {
            return tr("外部 VPN · \(mode) · 节点偏离")
        }
        if let activeNode {
            return tr("外部 VPN · \(mode) · \(activeNode)")
        }
        let endpoint = proxy.endpoint
            .replacingOccurrences(of: "http://", with: "")
            .replacingOccurrences(of: "https://", with: "")
        return tr("外部 VPN · \(endpoint) · \(mode)")
    }

    private var proxyStatusColor: Color {
        if store.managedVpn.mode == .managed || store.proxy?.entrySource == "managed-vpn" {
            if store.managedVpn.runtime?.state == "running" { return p.mint }
            if store.managedVpn.runtime?.state == "error" { return p.red }
            return p.amber
        }
        if store.liveEgress?.vpn_mode == "direct" || isExternalVpnSupervisionMismatched {
            return p.red
        }
        if isExternalVpnSupervisionPendingOrMigration {
            return p.amber
        }
        guard let proxy = store.proxy else {
            return store.liveEgress != nil ? p.mint : p.amber
        }
        if proxy.entryState == "mismatch" { return p.amber }
        return proxy.entryState == "verified" ? p.mint : p.secondary
    }

    private var isRefreshing: Bool {
        popoverState.manualRefreshInFlight || store.refreshing || switcher.refreshingBackground
    }

    private var updateCheckDisabled: Bool {
        if switcher.updateStatus?.isAvailable == true {
            return false
        }
        return store.checkingForUpdate || switcher.busy || switcher.isFixture
    }

    private var updateButtonHelpText: String {
        if switcher.updateStatus?.isAvailable == true {
            return tr("打开新版本升级说明与安装面板")
        }
        if switcher.busy || store.checkingForUpdate {
            return tr("正在执行后台检查，请稍候")
        }
        return tr("从已验签发布源检查 Agent Watch 新版本")
    }

    var body: some View {
        Group {
            if popoverState.isShown {
                popoverBodyContent
            } else {
                Color.clear.frame(width: 1, height: 1)
            }
        }
        .onAppear {
            let openMain = openWindow
            onRegisterOpenWindow? {
                openMain(id: "main")
            }
        }
    }

    private var popoverBodyContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            headerSection

            if let available = switcher.updateStatus, available.isAvailable {
                updateBanner(available)
            }

            if !initialization.entered {
                firstRunBanner
            } else {
                telemetrySummaryCard
                productsDeck
                quickPagesGrid
            }

            if showInlineUpdateNote,
               let note = store.updateCheckNote,
               switcher.updateStatus?.isAvailable != true {
                inlineUpdateNoteRow(note)
            }

            Divider().overlay(p.border.opacity(0.75))
            footerSection
        }
        .id(displayPrefs.revision)
        .padding(12)
        .frame(width: 382)
        .background(p.background)
        .foregroundStyle(p.text)
        .font(WatchTypography.caption)
        .environment(\.locale, displayPrefs.activeLocale)
        .environment(\.watchLanguageRevision, displayPrefs.revision)
        .preferredColorScheme(themePrefs.preferredColorScheme)
    }

    // MARK: - 1. Header

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 8) {
            AnyunApexMark(size: 19, color: p.text, ribbonColor: sessionColor)
            HStack(alignment: .firstTextBaseline, spacing: 5) {
                Text("Agent Watch")
                    .font(WatchTypography.section)
                    .lineLimit(1)
                if !appVersionLabel.isEmpty {
                    Text(appVersionLabel)
                        .font(WatchTypography.monoMicro)
                        .foregroundStyle(p.tertiary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 4)
            Button {
                if initialization.entered {
                    onOpenPage(.protection)
                } else {
                    onToggleWindow()
                }
            } label: {
                HStack(spacing: 4.5) {
                    Circle().fill(sessionColor).frame(width: 5.5, height: 5.5)
                    Text(tr(session.title))
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(sessionColor)
                        .lineLimit(1)
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
            }
            .buttonStyle(
                PopoverPillButtonStyle(
                    cornerRadius: 5,
                    baseFill: sessionColor.opacity(0.11),
                    hoverFill: sessionColor.opacity(0.20),
                    activeStroke: sessionColor.opacity(0.35)
                )
            )
            .help(tr("前往门禁与守护策略"))

            refreshButton
        }
    }

    private var refreshButton: some View {
        Button(action: onRefresh) {
            HStack(spacing: 4) {
                if popoverState.manualRefreshInFlight {
                    ProgressView()
                        .controlSize(.mini)
                        .frame(width: 12, height: 12)
                } else if popoverState.refreshJustCompleted {
                    Image(systemName: "checkmark")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(p.mint)
                } else {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11.5, weight: .medium))
                }
            }
            .frame(width: 26, height: 26)
        }
        .buttonStyle(
            PopoverCardButtonStyle(
                p: p,
                cornerRadius: 6,
                baseFill: p.elevated,
                hoverFill: p.hover,
                baseStroke: p.border,
                hoverStroke: p.borderStrong
            )
        )
        .disabled(popoverState.manualRefreshInFlight)
        .help(tr("立即刷新后台与网络状态"))
        .accessibilityLabel(tr("刷新状态"))
    }

    private func updateBanner(_ available: UpdateStatusReceipt) -> some View {
        Button {
            onOpenUpdateCenter()
        } label: {
            HStack(spacing: 7) {
                Image(systemName: store.isUpdateReadyToRestart ? "checkmark.seal.fill" : "arrow.down.circle.fill")
                    .font(.system(size: 12.5))
                    .foregroundStyle(store.isUpdateReadyToRestart ? p.mint : p.blue)
                Text(tr(store.isUpdateReadyToRestart
                        ? "新版本 \(available.versionLabel) 已就绪，点击重启升级"
                        : "发现新版本 \(available.versionLabel)，前往升级"))
                    .font(WatchTypography.small.weight(.medium))
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundStyle(p.secondary)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
        }
        .buttonStyle(
            PopoverCardButtonStyle(
                p: p,
                cornerRadius: 7,
                baseFill: p.blue.opacity(0.12),
                hoverFill: p.blue.opacity(0.20),
                baseStroke: p.blue.opacity(0.32),
                hoverStroke: p.blue.opacity(0.55)
            )
        )
    }

    private var isGuardPausedInConfig: Bool {
        switcher.isSavedGuardPaused
    }

    private var emergencyPfReleasePillButton: some View {
        Button {
            Task {
                _ = await switcher.emergencyReleasePfLock()
                await store.managedVpn.refresh()
                store.refresh(manual: true)
            }
        } label: {
            HStack(spacing: 3.5) {
                if switcher.releasingPfLock {
                    ProgressView()
                        .controlSize(.mini)
                        .frame(width: 9, height: 9)
                } else {
                    Image(systemName: "lock.open.fill")
                        .font(.system(size: 9, weight: .semibold))
                }
                Text(tr(switcher.releasingPfLock ? "解锁中…" : "解除 PF 锁"))
                    .font(WatchTypography.custom(11.0, weight: .semibold))
            }
            .foregroundStyle(p.amber)
            .padding(.horizontal, 6)
            .padding(.vertical, 2.5)
        }
        .buttonStyle(
            PopoverPillButtonStyle(
                cornerRadius: 4.5,
                baseFill: p.amber.opacity(0.11),
                hoverFill: p.amber.opacity(0.20),
                activeStroke: p.amber.opacity(0.36)
            )
        )
        .fixedSize()
        .disabled(switcher.releasingPfLock)
        .help(tr("一键暂停自动守护、清空 PF 内核双锚点并归还账号槽位权限"))
    }

    private var firstRunBanner: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Text(tr("首次初始化尚未完成"))
                    .font(WatchTypography.captionStrong)
                Spacer(minLength: 4)
                emergencyPfReleasePillButton
            }
            Text(tr("请打开主窗口完成环境与权限核对后启用完整守护。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                onToggleWindow()
            } label: {
                Text(tr("打开初始化向导"))
                    .font(WatchTypography.small.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5.5)
                    .foregroundStyle(p.blue)
            }
            .buttonStyle(
                PopoverCardButtonStyle(
                    p: p,
                    cornerRadius: 6,
                    baseFill: p.blue.opacity(0.14),
                    hoverFill: p.blue.opacity(0.22),
                    baseStroke: p.blue.opacity(0.30),
                    hoverStroke: p.blue.opacity(0.50)
                )
            )
        }
        .padding(10)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
    }

    // MARK: - 2. Compact 1-Card Live Egress + Active Tunnel + Heartbeat Summary

    private func egressAttributionBadge(for ip: String?) -> (text: String, color: Color)? {
        guard let ip, !ip.isEmpty else { return nil }
        if let report = store.ipIntel.currentReport, report.ip == ip, let score = report.score?.value {
            let kindLabel: String
            if report.is_residential == true {
                kindLabel = "家宽"
            } else if report.is_hosting == true || report.is_datacenter == true {
                kindLabel = "机房"
            } else {
                kindLabel = "ISP"
            }
            let color: Color = score >= 85 ? p.mint : (score >= 65 ? p.amber : p.red)
            return ("\(kindLabel) · \(score)分", color)
        }
        if let asn = store.liveEgress?.asn?.trimmingCharacters(in: .whitespacesAndNewlines), !asn.isEmpty {
            let short = asn.count > 14 ? String(asn.prefix(13)) + "…" : asn
            return (short, store.liveEgress?.is_hosting == true ? p.amber : p.secondary)
        }
        if let asnNum = switcher.currentEnvironment?.display_facts?.online?.asn?.number {
            return ("AS\(asnNum)", p.secondary)
        }
        return nil
    }

    private var telemetrySummaryCard: some View {
        let currentIP = activeEgress?.ip
        let isCopied = currentIP != nil && popoverState.copiedEgressIP == currentIP
        let cc = CountryIdentity.code(activeEgress?.country ?? store.liveEgress?.country, country: activeEgress?.country)
        let ipBadge = egressAttributionBadge(for: currentIP)
        let canQuickAdopt = store.managedVpn.mode == .external
            && (isExternalVpnSupervisionMismatched || store.vpnSupervision?.requires_migration == true)
        let hasHeartbeatIssue = store.error != nil || (!store.live && store.snapshot != nil)

        return VStack(alignment: .leading, spacing: 5) {
            // Top Hero Line: Flag + Monospace IP + Copy + Score/ASN tag
            HStack(spacing: 4) {
                Button {
                    onOpenEgress(currentIP)
                } label: {
                    HStack(spacing: 6) {
                        if let cc {
                            CountryFlag(code: cc, width: 15)
                        } else {
                            Image(systemName: "globe.asia.australia")
                                .font(.system(size: 12))
                                .foregroundStyle(p.secondary)
                        }
                        if let ip = currentIP, !ip.isEmpty {
                            Text(ip)
                                .font(WatchTypography.mono.weight(.bold))
                                .monospacedDigit()
                                .foregroundStyle(p.text)
                                .lineLimit(1)
                            if let cc {
                                Text(cc)
                                    .font(WatchTypography.monoMicro)
                                    .foregroundStyle(p.secondary)
                            }
                        } else {
                            Text(tr(isRefreshing ? "正在采样出口…" : "出口待采样"))
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.secondary)
                        }
                        Spacer(minLength: 4)
                        if let ipBadge {
                            Badge(text: ipBadge.text, color: ipBadge.color)
                        }
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3.5)
                    .contentShape(Rectangle())
                }
                .buttonStyle(WatchPressButtonStyle())
                .help(tr("查看出口 IP 深度画像与环境取证"))

                if let ip = currentIP, !ip.isEmpty {
                    Button {
                        onCopyEgressIP(ip)
                    } label: {
                        Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundStyle(isCopied ? p.mint : p.secondary)
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(
                        PopoverPillButtonStyle(
                            cornerRadius: 5,
                            baseFill: isCopied ? p.mint.opacity(0.12) : .clear,
                            hoverFill: p.hover,
                            activeStroke: p.borderStrong
                        )
                    )
                    .help(tr(isCopied ? "已复制出口 IP" : "复制当前出口 IP"))
                    .accessibilityLabel(tr("复制当前出口 IP"))
                }
            }
            .background(
                hoveredEgressRow ? p.hover : p.elevated,
                in: RoundedRectangle(cornerRadius: 6)
            )
            .onHover { hoveredEgressRow = $0 }

            // Sub-row A: Active Tunnel + Quick Adopt
            HStack(spacing: 4) {
                Button {
                    onOpenPage(.vpn)
                } label: {
                    HStack(spacing: 5.5) {
                        Circle().fill(proxyStatusColor).frame(width: 5.5, height: 5.5)
                        Text(proxySummaryText)
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(proxyStatusColor == p.red ? p.red : (proxyStatusColor == p.amber ? p.amber : p.secondary))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(p.tertiary)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                }
                .buttonStyle(
                    PopoverPillButtonStyle(
                        cornerRadius: 5,
                        baseFill: .clear,
                        hoverFill: p.hover
                    )
                )
                .help(tr("前往隧道与节点"))

                if canQuickAdopt {
                    Button {
                        Task {
                            _ = await switcher.adoptCurrentLiveVpnExpectation(
                                from: store.managedVpn.externalController
                            )
                        }
                    } label: {
                        Text(tr("核准基准"))
                            .font(WatchTypography.custom(11.0, weight: .semibold))
                            .foregroundStyle(p.blue)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2.5)
                    }
                    .buttonStyle(
                        PopoverPillButtonStyle(
                            cornerRadius: 4.5,
                            baseFill: p.blue.opacity(0.10),
                            hoverFill: p.blue.opacity(0.18),
                            activeStroke: p.blue.opacity(0.34)
                        )
                    )
                    .fixedSize()
                    .disabled(switcher.busy)
                    .help(tr("一键核准当前外部 VPN 节点状态为监督基准"))
                }
            }

            // Sub-row B: PF Dual-Anchor + Daemon Heartbeat + 1-Click Emergency PF Release
            HStack(spacing: 4) {
                Button {
                    onOpenHeartbeat()
                } label: {
                    HStack(spacing: 5.5) {
                        Image(systemName: isGuardPausedInConfig ? "pause.circle" : "waveform.path.ecg")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(isGuardPausedInConfig ? p.secondary : (store.live ? p.mint : p.amber))
                        Text(isGuardPausedInConfig ? tr("PF 守护已暂停") : (store.live ? "PF 000.cutoff + 005.nic" : tr("PF 状态待核对")))
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                        Text("·")
                            .foregroundStyle(p.tertiary)
                        HeartbeatSummaryLabel(
                            sampleClock: store.sampleClock,
                            hasError: store.error != nil,
                            fallbackCapturedAt: store.snapshot?.capturedAt,
                            live: store.live,
                            color: store.live ? p.secondary : p.amber
                        )
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(p.tertiary)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                }
                .buttonStyle(
                    PopoverPillButtonStyle(
                        cornerRadius: 5,
                        baseFill: .clear,
                        hoverFill: p.hover
                    )
                )
                .help(tr(hasHeartbeatIssue ? "查看事件记录与异常详情" : "查看实时连接拓扑与受控进程"))

                emergencyPfReleasePillButton
            }
        }
        .padding(7)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
    }

    private struct HeartbeatSummaryLabel: View {
        @ObservedObject var sampleClock: MonitorSampleClock
        let hasError: Bool
        let fallbackCapturedAt: Double?
        let live: Bool
        let color: Color

        var body: some View {
            let text: String = {
                if hasError { return "同步异常" }
                guard let capturedAt = sampleClock.snapshotCapturedAt ?? fallbackCapturedAt else {
                    return "等待首次采样"
                }
                let stamp = timeText(capturedAt)
                return live ? "心跳正常 \(stamp)" : "待核对 \(stamp)"
            }()
            Text(tr(text))
                .font(WatchTypography.monoMicro)
                .monospacedDigit()
                .foregroundStyle(color)
        }
    }

    // MARK: - 3. Read-Only 3-Platform Status Summary Rows (Click to Open Accounts / Topology — Zero Launch Buttons!)

    private var productsDeck: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(MonitoredProduct.allCases) { product in
                productCardRow(product)
            }
        }
    }

    private func activeSlotTag(for product: MonitoredProduct) -> String? {
        switch product {
        case .claude:
            if switcher.accounts?.legacy_conflict != nil || switcher.accounts?.active_unassigned != nil {
                return "待归槽"
            }
            if let cur = switcher.accounts?.effectiveCurrentSlot { return "槽位 \(cur)" }
            if switcher.accounts?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
                return "待存槽"
            }
            return nil
        case .openAI:
            if switcher.chatGPTAccounts?.active_unassigned != nil {
                return "待归槽"
            }
            if let cur = switcher.chatGPTAccounts?.effectiveCurrentSlot {
                return "槽位 \(cur)"
            }
            if switcher.chatGPTAccounts?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
                return "待存槽"
            }
            return nil
        case .antigravity:
            if switcher.antigravityAccounts?.active_unassigned != nil {
                return "待归槽"
            }
            if let cur = switcher.antigravityAccounts?.activeSlotLetter {
                return "槽位 \(cur)"
            }
            return nil
        }
    }

    private func isDesktopRunning(_ product: MonitoredProduct) -> Bool {
        let target = GraphLaunchTarget(product: product)
        if let presence = store.desktopPresence {
            return target.hasRunningDesktop(in: presence)
        }
        return store.snapshot.map { target.hasRunningDesktop(in: $0.processes) } ?? false
    }

    private func productCardRow(_ product: MonitoredProduct) -> some View {
        let processes = store.snapshot?.processes.filter { $0.product == product } ?? []
        let count = processes.count
        let channel = store.channelState(for: product)
        let status = productStatus(count: count, channel: channel)
        let slotTag = activeSlotTag(for: product)
        let running = isDesktopRunning(product) || count > 0
        let isHovered = hoveredProduct == product

        return Button {
            if running {
                onOpenProduct(product)
            } else {
                onOpenProductAccounts(product)
            }
        } label: {
            HStack(spacing: 8) {
                BrandLogo(brand: product.brand, size: 17)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(product.title)
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                        if let slotTag {
                            let isPendingSlot = (slotTag == "待归槽" || slotTag == "待存槽")
                            Text(tr(slotTag))
                                .font(WatchTypography.monoMicro)
                                .foregroundStyle(isPendingSlot ? p.amber : p.secondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(
                                    isPendingSlot ? p.amber.opacity(0.09) : p.elevated,
                                    in: RoundedRectangle(cornerRadius: 4)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 4)
                                        .strokeBorder(isPendingSlot ? p.amber.opacity(0.24) : p.border.opacity(0.55), lineWidth: 0.5)
                                )
                        }
                    }
                    HStack(spacing: 4.5) {
                        Circle().fill(status.color).frame(width: 5, height: 5)
                        Text(tr(status.label))
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(status.color)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 4)
                Text(tr(running ? "查看连接" : "前往账号页"))
                    .font(WatchTypography.monoMicro)
                    .foregroundStyle(p.secondary)
                Image(systemName: "chevron.right")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(p.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr(running ? "查看该应用实时连接拓扑与受控进程" : "前往「账号与切号」启动或切换账号"))
        .padding(.horizontal, 9)
        .padding(.vertical, 7)
        .background(isHovered ? p.elevated : p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(isHovered ? p.borderStrong : p.border.opacity(0.55), lineWidth: 0.5)
        )
        .onHover { hovering in
            if hovering {
                hoveredProduct = product
            } else if hoveredProduct == product {
                hoveredProduct = nil
            }
        }
    }

    private func productStatus(count: Int, channel: FamilyChannelMonitorState?) -> (label: String, color: Color) {
        if isGuardPausedInConfig || channel?.reason_code == "guard_disabled" {
            return count > 0
                ? ("守护已暂停 · \(count) 进程", p.amber)
                : ("守护已暂停 · 未挂载 PF 锁", p.secondary)
        }
        if let channel {
            let hasActiveSession = channel.session_id?.isEmpty == false
            if count == 0 && (!hasActiveSession || channel.reason_code == "idle_no_process") {
                if channel.vpn_match?.verdict == "mismatched" {
                    return ("PF 闭锁 · VPN 偏离", p.amber)
                }
                return ("PF 双死锁待命", p.secondary)
            }
            switch channel.display_state {
            case .forwarding:
                return (count > 0 ? "PF 守护 · \(count) 进程" : "通道获准转发", p.mint)
            case .blocked:
                return ("PF 已熔断断流", p.red)
            case .disconnecting:
                return ("正在断开连接", p.amber)
            case .failed:
                return ("执行异常", p.red)
            case .pendingVerification:
                if count > 0 { return ("待核验 · \(count) 进程", p.amber) }
            }
        }
        if count > 0 {
            return ("运行中 · \(count) 进程", p.blue)
        }
        return ("PF 双死锁待命", p.secondary)
    }

    // MARK: - 4. 5-Page Quick Jump Grid

    private var quickPagesGrid: some View {
        let flowCount = store.proxy?.flows.count ?? 0
        let procCount = store.snapshot?.processes.count ?? 0
        let runtimeSummary: String = {
            if flowCount > 0 { return "\(flowCount) 活动连接" }
            if procCount > 0 { return "\(procCount) 受控进程" }
            return "拓扑 · 事件"
        }()

        let gridPages: [Page] = [.environment, .switcher, .vpn, .protection]
        return VStack(spacing: 5) {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 5), GridItem(.flexible(), spacing: 5)], spacing: 5) {
                ForEach(gridPages, id: \.self) { destination in
                    quickPageButton(page: destination, trailingNote: nil)
                }
            }
            quickPageButton(page: .network, trailingNote: runtimeSummary)
        }
    }

    private func quickPageButton(page: Page, trailingNote: String?) -> some View {
        Button {
            onOpenPage(page)
        } label: {
            HStack(spacing: 6) {
                Image(systemName: page.symbol)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(p.secondary)
                    .frame(width: 14)
                Text(tr(page.sidebarTitle))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if let trailingNote {
                    Text(tr(trailingNote))
                        .font(WatchTypography.monoMicro)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(p.tertiary)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6.5)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .buttonStyle(
            PopoverCardButtonStyle(
                p: p,
                cornerRadius: 7,
                baseFill: p.surface,
                hoverFill: p.hover,
                baseStroke: p.border,
                hoverStroke: p.borderStrong
            )
        )
    }

    private func inlineUpdateNoteRow(_ note: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: store.updateCheckFailed ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .font(.system(size: 11))
                .foregroundStyle(store.updateCheckFailed ? p.amber : p.mint)
            Text(tr(note))
                .font(WatchTypography.small)
                .foregroundStyle(store.updateCheckFailed ? p.amber : p.secondary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            Button {
                showInlineUpdateNote = false
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(p.secondary)
                    .frame(width: 18, height: 18)
            }
            .buttonStyle(
                PopoverPillButtonStyle(
                    cornerRadius: 4,
                    baseFill: .clear,
                    hoverFill: p.elevated
                )
            )
            .accessibilityLabel(tr("关闭提示"))
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5.5)
        .background(
            (store.updateCheckFailed ? p.amber : p.mint).opacity(0.10),
            in: RoundedRectangle(cornerRadius: 6)
        )
    }

    // MARK: - 5. Bottom Bar

    private var footerSection: some View {
        HStack(spacing: 7) {
            Button(action: onToggleWindow) {
                HStack(spacing: 5) {
                    Image(systemName: popoverState.isMainWindowVisible ? "macwindow.badge.minus" : "macwindow")
                        .font(.system(size: 11))
                    Text(tr(popoverState.isMainWindowVisible ? "隐藏主窗口" : "打开主窗口"))
                        .font(WatchTypography.smallStrong)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
            }
            .buttonStyle(
                PopoverCardButtonStyle(
                    p: p,
                    cornerRadius: 6,
                    baseFill: p.elevated,
                    hoverFill: p.hover,
                    baseStroke: p.border,
                    hoverStroke: p.borderStrong
                )
            )

            Button {
                if switcher.updateStatus?.isAvailable == true {
                    onOpenUpdateCenter()
                } else {
                    showInlineUpdateNote = true
                    Task {
                        await store.checkForUpdates()
                        if switcher.updateStatus?.isAvailable == true {
                            showInlineUpdateNote = false
                            onOpenUpdateCenter()
                        }
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    if store.checkingForUpdate {
                        ProgressView()
                            .controlSize(.mini)
                            .frame(width: 11, height: 11)
                    } else {
                        Image(systemName: switcher.updateStatus?.isAvailable == true
                              ? "arrow.down.circle.fill" : "arrow.triangle.2.circlepath")
                            .font(.system(size: 10))
                    }
                    Text(tr(store.checkingForUpdate ? "检查中…"
                         : switcher.updateStatus?.isAvailable == true ? "有新版本" : "检查更新"))
                        .font(WatchTypography.small)
                }
                .foregroundStyle(switcher.updateStatus?.isAvailable == true ? p.blue : p.secondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
            }
            .buttonStyle(
                PopoverCardButtonStyle(
                    p: p,
                    cornerRadius: 6,
                    baseFill: switcher.updateStatus?.isAvailable == true ? p.blue.opacity(0.12) : p.elevated.opacity(0.75),
                    hoverFill: p.hover,
                    baseStroke: switcher.updateStatus?.isAvailable == true ? p.blue.opacity(0.35) : p.border,
                    hoverStroke: p.blue.opacity(0.40)
                )
            )
            .disabled(updateCheckDisabled)
            .opacity(updateCheckDisabled ? 0.45 : 1.0)
            .help(updateButtonHelpText)

            Spacer(minLength: 4)

            Button(action: onQuit) {
                HStack(spacing: 4) {
                    Image(systemName: "power")
                        .font(.system(size: 10))
                    Text(tr("退出"))
                        .font(WatchTypography.small)
                }
                .foregroundStyle(p.secondary)
                .padding(.horizontal, 8.5)
                .padding(.vertical, 5)
            }
            .buttonStyle(
                PopoverPillButtonStyle(
                    cornerRadius: 6,
                    baseFill: .clear,
                    hoverFill: p.red.opacity(0.13),
                    activeStroke: p.red.opacity(0.35)
                )
            )
            .help(tr("退出 Agent Watch 界面（后台守护按设置独立运行）"))
        }
    }
}

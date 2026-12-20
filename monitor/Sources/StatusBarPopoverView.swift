import AppKit
import SwiftUI

/// Pure vector emblem for Anyun · Agent Watch (Concept A: "Cloud-Apex A"):
/// A sharp geometric 'A' peak crossed by a flowing cloud-tunnel ribbon.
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

            // 1. Geometric 'A' dual-wing peak
            var apex = Path()
            apex.move(to: pt(32.0, 8.5))
            apex.addLine(to: pt(11.5, 53.5))
            apex.addLine(to: pt(21.2, 53.5))
            apex.addLine(to: pt(32.0, 28.0))
            apex.addLine(to: pt(42.8, 53.5))
            apex.addLine(to: pt(52.5, 53.5))
            apex.closeSubpath()
            context.fill(apex, with: .color(color))

            // 2. Subtle breathing cutout behind the cloud ribbon so the crossing stays crisp at 14-18pt
            var ribbon = Path()
            ribbon.move(to: pt(9.5, 40.0))
            ribbon.addCurve(
                to: pt(33.0, 38.4),
                control1: pt(17.5, 34.0),
                control2: pt(25.5, 34.5)
            )
            ribbon.addCurve(
                to: pt(54.5, 34.0),
                control1: pt(40.5, 42.2),
                control2: pt(48.0, 40.5)
            )

            var cutoutContext = context
            cutoutContext.blendMode = .destinationOut
            cutoutContext.stroke(
                ribbon,
                with: .color(.black),
                style: StrokeStyle(lineWidth: 8.4 * scale, lineCap: .round)
            )

            // Apex core spark cutout
            let dotRadius = 2.7 * scale
            let dotCenter = pt(32.0, 19.5)
            let dotRect = CGRect(x: dotCenter.x - dotRadius, y: dotCenter.y - dotRadius, width: dotRadius * 2, height: dotRadius * 2)
            cutoutContext.fill(Path(ellipseIn: dotRect), with: .color(.black))

            // 3. Cloud-tunnel ribbon stroke
            context.stroke(
                ribbon,
                with: .color(ribbonColor ?? color),
                style: StrokeStyle(lineWidth: 5.0 * scale, lineCap: .round)
            )
        }
        .compositingGroup()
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
                    .strokeBorder(tint.opacity(0.35), lineWidth: 0.8)
            )
    }
}

/// Full-bounds hit-testable card button style with hover and press feedback for `NSPopover`.
private struct PopoverCardButtonStyle: ButtonStyle {
    let p: Palette
    var cornerRadius: CGFloat = 8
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
    var cornerRadius: CGFloat = 7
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
                        .strokeBorder(isHovered ? activeStroke : Color.clear, lineWidth: 0.9)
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

/// Read-only menu bar popover summarizing authoritative protection, egress,
/// proxy, and AI client status from `MonitorStore` and `SwitcherStore`.
/// Never introduces separate policy decisions or polling loops.
struct StatusBarPopoverView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject var switcher: SwitcherStore
    @ObservedObject var initialization: FirstRunInitialization
    @ObservedObject var popoverState: StatusBarPopoverState
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared
    @AppStorage("darkAppearance") private var dark = false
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

    private var p: Palette { Palette(dark: dark) }

    private var appVersionLabel: String {
        let info = Bundle.main.infoDictionary
        let short = (info?["CFBundleShortVersionString"] as? String) ?? ""
        let build = (info?["CFBundleVersion"] as? String) ?? ""
        if !short.isEmpty && !build.isEmpty {
            return "v\(short) · #\(build)"
        }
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
            let nodeName = managed.selectedNode?.name
                ?? store.proxy?.selectedNode
                ?? managed.runtime?.node_name
                ?? tr("待选定节点")
            if managed.runtime?.state == "running" {
                return tr("内置 VPN · \(nodeName)")
            }
            if managed.runtime?.state == "error" {
                return tr("内置 VPN · 隧道异常（已阻断）")
            }
            return tr("内置 VPN · 未就绪")
        }
        if store.liveEgress?.vpn_mode == "direct" {
            return tr("本机物理直连 · 未开启 VPN")
        }
        if isExternalVpnSupervisionMismatched {
            if let proxy = store.proxy {
                return tr("外部 VPN · \(modeName(proxy.mode)) · 偏离预期")
            }
            return tr("外部 VPN · 监督偏离预期（已断流）")
        }
        if store.vpnSupervision?.requires_migration == true {
            return tr("外部 VPN · 基线待确认")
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
            return tr("外部 VPN · \(mode) · 节点偏离预期")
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
        if store.liveEgress?.vpn_mode == "direct" {
            return p.red
        }
        if isExternalVpnSupervisionMismatched {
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
        return store.checkingForUpdate || switcher.busy || switcher.hasUnsavedSettings || switcher.isFixture
    }

    private var updateButtonHelpText: String {
        if switcher.updateStatus?.isAvailable == true {
            return tr("打开新版本升级说明与安装面板")
        }
        if switcher.hasUnsavedSettings {
            return tr("存在未保存的设置草稿，请先在主窗口保存或撤销")
        }
        if switcher.busy || store.checkingForUpdate {
            return tr("正在执行后台检查，请稍候")
        }
        return tr("从已验签发布源检查 Agent Watch 新版本")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerSection
            if let available = switcher.updateStatus, available.isAvailable {
                updateBanner(available)
            }
            if !initialization.entered {
                firstRunBanner
            } else {
                networkCard
                productsCard
                quickActionsGrid
            }
            if showInlineUpdateNote,
               let note = store.updateCheckNote,
               switcher.updateStatus?.isAvailable != true {
                inlineUpdateNoteRow(note)
            }
            Divider().overlay(p.border.opacity(0.6))
            footerSection
        }
        .padding(14)
        .frame(width: 388)
        .background(p.background)
        .foregroundStyle(p.text)
        .font(WatchTypography.caption)
        .environment(\.locale, displayPrefs.activeLocale)
        .id(displayPrefs.effectiveLanguage.rawValue)
        .preferredColorScheme(dark ? .dark : .light)
        .onAppear {
            let openMain = openWindow
            onRegisterOpenWindow? {
                openMain(id: "main")
            }
        }
    }

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 10) {
            AnyunApexMark(size: 24, color: sessionColor, ribbonColor: p.blue)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("Agent Watch")
                        .font(WatchTypography.section)
                        .lineLimit(1)
                    if !appVersionLabel.isEmpty {
                        Text(appVersionLabel)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                    }
                }
                Button {
                    if initialization.entered {
                        onOpenPage(.protection)
                    } else {
                        onToggleWindow()
                    }
                } label: {
                    HStack(spacing: 5) {
                        Circle().fill(sessionColor).frame(width: 6, height: 6)
                        Text(tr(session.title))
                            .font(WatchTypography.small.weight(.medium))
                            .foregroundStyle(sessionColor)
                            .lineLimit(1)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(sessionColor.opacity(0.75))
                    }
                    .padding(.horizontal, 5)
                    .padding(.vertical, 2)
                }
                .buttonStyle(
                    PopoverPillButtonStyle(
                        cornerRadius: 5,
                        baseFill: .clear,
                        hoverFill: sessionColor.opacity(0.12)
                    )
                )
                .padding(.leading, -5)
                .help(tr("前往保护与设置"))
            }
            Spacer(minLength: 4)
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
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(p.mint)
                    Text(tr("已刷新"))
                        .font(WatchTypography.custom(11, weight: .medium))
                        .foregroundStyle(p.mint)
                        .lineLimit(1)
                } else {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .medium))
                }
            }
            .padding(.horizontal, popoverState.refreshJustCompleted ? 8 : 0)
            .frame(minWidth: 28, minHeight: 28)
        }
        .buttonStyle(
            PopoverCardButtonStyle(
                p: p,
                cornerRadius: 7,
                baseFill: p.elevated,
                hoverFill: p.blue.opacity(0.14),
                baseStroke: p.border.opacity(0.45),
                hoverStroke: p.blue.opacity(0.4)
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
            HStack(spacing: 8) {
                Image(systemName: "arrow.down.circle.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(p.blue)
                Text(tr("发现新版本 \(available.versionLabel)，前往安装"))
                    .font(WatchTypography.small.weight(.medium))
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(p.secondary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
        }
        .buttonStyle(
            PopoverCardButtonStyle(
                p: p,
                cornerRadius: 8,
                baseFill: p.blue.opacity(0.14),
                hoverFill: p.blue.opacity(0.22),
                baseStroke: p.blue.opacity(0.35),
                hoverStroke: p.blue.opacity(0.55)
            )
        )
    }

    private var firstRunBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(tr("首次初始化尚未完成"))
                .font(WatchTypography.captionStrong)
            Text(tr("请打开主窗口完成环境与权限核对后启用完整守护。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                onToggleWindow()
            } label: {
                Text(tr("打开初始化向导"))
                    .font(WatchTypography.small.weight(.medium))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .foregroundStyle(p.blue)
            }
            .buttonStyle(
                PopoverCardButtonStyle(
                    p: p,
                    cornerRadius: 7,
                    baseFill: p.blue.opacity(0.16),
                    hoverFill: p.blue.opacity(0.24),
                    baseStroke: p.blue.opacity(0.3),
                    hoverStroke: p.blue.opacity(0.5)
                )
            )
        }
        .padding(10)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
    }

    private var networkCard: some View {
        VStack(alignment: .leading, spacing: 3) {
            egressRow
            channelRow
            heartbeatRow
        }
        .padding(6)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
    }

    private var egressRow: some View {
        let currentIP = activeEgress?.ip
        let isCopied = currentIP != nil && popoverState.copiedEgressIP == currentIP

        return HStack(spacing: 2) {
            Button {
                onOpenEgress(currentIP)
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "globe.asia.australia")
                        .font(.system(size: 11))
                        .foregroundStyle(p.secondary)
                        .frame(width: 15)
                    Text(tr("当前出口"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Spacer(minLength: 6)
                    if let egress = activeEgress, let ip = egress.ip {
                        HStack(spacing: 5) {
                            if let code = CountryIdentity.code(egress.country, country: egress.country) {
                                CountryFlag(code: code, width: 14)
                                Text("\(ip) · \(code)")
                                    .font(WatchTypography.small.weight(.medium))
                                    .monospacedDigit()
                                    .lineLimit(1)
                            } else {
                                Text(ip)
                                    .font(WatchTypography.small.weight(.medium))
                                    .monospacedDigit()
                                    .lineLimit(1)
                            }
                        }
                        .fixedSize(horizontal: true, vertical: false)
                    } else {
                        Text(tr(isRefreshing ? "正在读取…" : "等待采样"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    Image(systemName: "chevron.right")
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundStyle(p.secondary.opacity(0.65))
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(tr("查看出口 IP 深度画像与环境诊断"))

            if let ip = currentIP, !ip.isEmpty {
                Button {
                    onCopyEgressIP(ip)
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 10, weight: .medium))
                        if isCopied {
                            Text(tr("已复制"))
                                .font(WatchTypography.custom(10.5, weight: .medium))
                                .lineLimit(1)
                        }
                    }
                    .foregroundStyle(isCopied ? p.mint : p.secondary)
                    .padding(.horizontal, isCopied ? 6 : 5)
                    .padding(.vertical, 4)
                }
                .buttonStyle(
                    PopoverPillButtonStyle(
                        cornerRadius: 5,
                        baseFill: isCopied ? p.mint.opacity(0.12) : .clear,
                        hoverFill: p.blue.opacity(0.14),
                        activeStroke: p.blue.opacity(0.32)
                    )
                )
                .fixedSize()
                .help(tr("复制当前出口 IP"))
                .accessibilityLabel(tr("复制当前出口 IP"))
            }
        }
        .background(
            hoveredEgressRow ? p.elevated.opacity(0.95) : Color.clear,
            in: RoundedRectangle(cornerRadius: 6)
        )
        .onHover { hoveredEgressRow = $0 }
    }

    private var channelRow: some View {
        let canQuickAdopt = store.managedVpn.mode == .external
            && (isExternalVpnSupervisionMismatched || store.vpnSupervision?.requires_migration == true)
        return HStack(spacing: 4) {
            Button {
                onOpenPage(.vpn)
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "cable.connector")
                        .font(.system(size: 11))
                        .foregroundStyle(proxyStatusColor)
                        .frame(width: 15)
                    Text(tr("生效通道"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Spacer(minLength: 6)
                    Text(proxySummaryText)
                        .font(WatchTypography.small)
                        .foregroundStyle(proxyStatusColor == p.red ? p.red : (proxyStatusColor == p.amber ? p.amber : p.text))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundStyle(p.secondary.opacity(0.65))
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
            }
            .buttonStyle(
                PopoverPillButtonStyle(
                    cornerRadius: 6,
                    baseFill: .clear,
                    hoverFill: p.elevated.opacity(0.95)
                )
            )
            .help(tr("前往 VPN 与节点管理生效通道"))

            if canQuickAdopt {
                Button {
                    Task {
                        _ = await switcher.adoptCurrentLiveVpnExpectation(
                            from: store.managedVpn.externalController
                        )
                    }
                } label: {
                    Text(tr("采纳"))
                        .font(WatchTypography.custom(10.5, weight: .semibold))
                        .foregroundStyle(p.mint)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 3)
                }
                .buttonStyle(
                    PopoverPillButtonStyle(
                        cornerRadius: 5,
                        baseFill: p.mint.opacity(0.14),
                        hoverFill: p.mint.opacity(0.24),
                        activeStroke: p.mint.opacity(0.45)
                    )
                )
                .fixedSize()
                .disabled(switcher.busy)
                .help(tr("一键采纳当前外部 VPN 状态为监督基线并解除阻断"))
            }
        }
    }

    private var heartbeatRow: some View {
        let hasIssue = store.error != nil || (!store.live && store.snapshot != nil)
        return Button {
            onOpenHeartbeat()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "waveform.path.ecg")
                    .font(.system(size: 11))
                    .foregroundStyle(store.live ? p.mint : p.amber)
                    .frame(width: 15)
                Text(tr("采集心跳"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                Spacer(minLength: 6)
                Text(tr(heartbeatSummaryText))
                    .font(WatchTypography.small)
                    .foregroundStyle(store.live ? p.secondary : p.amber)
                    .monospacedDigit()
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(p.secondary.opacity(0.65))
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
        }
        .buttonStyle(
            PopoverPillButtonStyle(
                cornerRadius: 6,
                baseFill: .clear,
                hoverFill: p.elevated.opacity(0.95)
            )
        )
        .help(tr(hasIssue ? "查看事件记录与异常详情" : "查看实时连接与后台进程状态"))
    }

    private var heartbeatSummaryText: String {
        if store.error != nil { return "读取异常" }
        if !store.automatic { return "已暂停自动刷新" }
        guard let snapshot = store.snapshot else { return "等待首次采样" }
        let stamp = timeText(snapshot.capturedAt)
        return store.live ? "正常 · \(stamp)" : "待核对 · \(stamp)"
    }

    private var productsCard: some View {
        VStack(alignment: .leading, spacing: 3) {
            ForEach(MonitoredProduct.allCases) { product in
                productRow(product)
            }
        }
        .padding(6)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
    }

    private func activeSlotTag(for product: MonitoredProduct) -> String? {
        if product == .claude {
            if switcher.accounts?.legacy_conflict != nil || switcher.accounts?.active_unassigned != nil {
                return "待归槽"
            }
            if let cur = switcher.accounts?.effectiveCurrentSlot { return "槽位 \(cur)" }
            if switcher.accounts?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
                return "待存槽"
            }
            return nil
        } else {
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
        }
    }

    private func productRow(_ product: MonitoredProduct) -> some View {
        let processes = store.snapshot?.processes.filter { $0.product == product } ?? []
        let count = processes.count
        let channel = store.channelState(for: product)
        let status = productStatus(count: count, channel: channel)
        let slotTag = activeSlotTag(for: product)
        let hasActiveSession = channel?.session_id?.isEmpty == false && channel?.reason_code != "idle_no_process"
        let opensConnections = count > 0
            || ((channel?.display_state == .blocked || channel?.display_state == .failed) && hasActiveSession)
        let rowHelp = tr(opensConnections ? "查看该应用实时连接与网关状态" : "前往启动与账号启动应用或切换槽位")
        let isRowHovered = hoveredProduct == product

        return HStack(spacing: 0) {
            Button {
                onOpenProduct(product)
            } label: {
                HStack(spacing: 8) {
                    BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 16)
                    Text(product.title)
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                }
                .padding(.leading, 6)
                .padding(.trailing, slotTag == nil ? 0 : 6)
                .padding(.vertical, 5)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(rowHelp)

            if let slotTag {
                Button {
                    onOpenProductAccounts(product)
                } label: {
                    Text(tr(slotTag))
                        .font(WatchTypography.custom(11.5, weight: .medium))
                        .foregroundStyle(p.blue)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                }
                .buttonStyle(
                    PopoverPillButtonStyle(
                        cornerRadius: 4.5,
                        baseFill: p.blue.opacity(0.11),
                        hoverFill: p.blue.opacity(0.22),
                        activeStroke: p.blue.opacity(0.45)
                    )
                )
                .help(tr("前往启动与账号管理槽位"))
            }

            Button {
                onOpenProduct(product)
            } label: {
                HStack(spacing: 5) {
                    Spacer(minLength: 6)
                    HStack(spacing: 5) {
                        Circle().fill(status.color).frame(width: 5, height: 5)
                        Text(tr(status.label))
                            .font(WatchTypography.small)
                            .foregroundStyle(status.color)
                            .lineLimit(1)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(isRowHovered ? p.blue : p.secondary.opacity(0.7))
                }
                .padding(.leading, 4)
                .padding(.trailing, 6)
                .padding(.vertical, 5)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(rowHelp)
        }
        .background(
            isRowHovered ? p.elevated.opacity(0.95) : Color.clear,
            in: RoundedRectangle(cornerRadius: 6)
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
        if let channel {
            let hasActiveSession = channel.session_id?.isEmpty == false
            if count == 0 && (!hasActiveSession || channel.reason_code == "idle_no_process") {
                return ("未运行 · 网关待命", p.secondary)
            }
            switch channel.display_state {
            case .forwarding:
                return (count > 0 ? "受控守护 · \(count) 进程" : "通道获准转发", p.mint)
            case .blocked:
                return ("已阻断断流", p.red)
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
        return ("未运行", p.secondary)
    }

    private var quickActionsGrid: some View {
        let items: [(String, String, Page)] = [
            ("环境与诊断", Page.environment.symbol, .environment),
            ("启动与账号", Page.switcher.symbol, .switcher),
            ("VPN 与节点", Page.vpn.symbol, .vpn),
            ("保护与设置", Page.protection.symbol, .protection),
        ]
        return LazyVGrid(columns: [GridItem(.flexible(), spacing: 6), GridItem(.flexible(), spacing: 6)], spacing: 6) {
            ForEach(items, id: \.0) { title, symbol, destination in
                Button {
                    onOpenPage(destination)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: symbol)
                            .font(.system(size: 11))
                            .foregroundStyle(p.blue)
                            .frame(width: 14)
                        Text(tr(title))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(p.secondary.opacity(0.55))
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7.5)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(
                    PopoverCardButtonStyle(
                        p: p,
                        cornerRadius: 8,
                        baseFill: p.surface,
                        hoverFill: p.elevated,
                        baseStroke: p.border.opacity(0.6),
                        hoverStroke: p.blue.opacity(0.45)
                    )
                )
            }
        }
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
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .background(
            (store.updateCheckFailed ? p.amber : p.mint).opacity(0.10),
            in: RoundedRectangle(cornerRadius: 7)
        )
    }

    private var footerSection: some View {
        HStack(spacing: 8) {
            Button(action: onToggleWindow) {
                HStack(spacing: 5) {
                    Image(systemName: popoverState.isMainWindowVisible ? "macwindow.badge.minus" : "macwindow")
                        .font(.system(size: 11))
                    Text(tr(popoverState.isMainWindowVisible ? "隐藏主窗口" : "打开主窗口"))
                        .font(WatchTypography.small.weight(.medium))
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 5.5)
            }
            .buttonStyle(
                PopoverCardButtonStyle(
                    p: p,
                    cornerRadius: 7,
                    baseFill: p.elevated,
                    hoverFill: p.blue.opacity(0.14),
                    baseStroke: p.border.opacity(0.45),
                    hoverStroke: p.blue.opacity(0.38)
                )
            )

            if switcher.updateSourceReady {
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
                    .padding(.vertical, 5.5)
                }
                .buttonStyle(
                    PopoverCardButtonStyle(
                        p: p,
                        cornerRadius: 7,
                        baseFill: switcher.updateStatus?.isAvailable == true ? p.blue.opacity(0.12) : p.elevated.opacity(0.65),
                        hoverFill: p.blue.opacity(0.16),
                        baseStroke: switcher.updateStatus?.isAvailable == true ? p.blue.opacity(0.35) : p.border.opacity(0.35),
                        hoverStroke: p.blue.opacity(0.4)
                    )
                )
                .disabled(updateCheckDisabled)
                .opacity(updateCheckDisabled ? 0.45 : 1.0)
                .help(updateButtonHelpText)
            }

            Spacer(minLength: 4)

            Button(action: onQuit) {
                HStack(spacing: 4) {
                    Image(systemName: "power")
                        .font(.system(size: 10))
                    Text(tr("退出"))
                        .font(WatchTypography.small)
                }
                .foregroundStyle(p.secondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 5.5)
            }
            .buttonStyle(
                PopoverPillButtonStyle(
                    cornerRadius: 7,
                    baseFill: .clear,
                    hoverFill: p.red.opacity(0.13),
                    activeStroke: p.red.opacity(0.35)
                )
            )
            .help(tr("退出 Agent Watch 界面（后台守护按设置独立运行）"))
        }
    }
}

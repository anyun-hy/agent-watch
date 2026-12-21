import AppKit
import SwiftUI
import UserNotifications

struct MonitorView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject private var switcher: SwitcherStore
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared
    let startMonitoring: Bool
    let restoresNavigation: Bool
    let refreshAction: (() -> Void)?
    @AppStorage("darkAppearance") private var dark = false
    @AppStorage("selectedPage") private var savedPage = Page.environment.rawValue
    @FocusState private var focusedPage: Page?
    @State private var sidebarVisibility: NavigationSplitViewVisibility = .all
    @State private var confirmRecoveryAction: GlobalRecoveryKind?

    private enum GlobalRecoveryKind: Identifiable {
        case setup, update, account
        var id: String {
            switch self {
            case .setup: return "setup"
            case .update: return "update"
            case .account: return "account"
            }
        }
    }

    init(store: MonitorStore, startMonitoring: Bool = true, restoresNavigation: Bool = true, refreshAction: (() -> Void)? = nil) {
        self.store = store
        self.switcher = store.switcher
        self.startMonitoring = startMonitoring
        self.restoresNavigation = restoresNavigation
        self.refreshAction = refreshAction
    }

    private var appVersionLabel: String {
        let info = Bundle.main.infoDictionary
        let short = (info?["CFBundleShortVersionString"] as? String) ?? ""
        return short.isEmpty ? "" : "v\(short)"
    }

    private var p: Palette { Palette(dark: dark) }

    var body: some View {
        NavigationSplitView(columnVisibility: $sidebarVisibility) {
            sidebar.navigationSplitViewColumnWidth(min: 188, ideal: 206, max: 242)
        } detail: {
            VStack(spacing: 0) {
                globalTelemetryStrip

                if !store.page.isManualCheck { pageHeader }

                if let mismatch = store.runtimeVersionMismatch {
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(p.blue)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("检测到新版本应用，需同步升级后台运行组件")
                                .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                            Text(store.runtimeSyncError ?? "\(mismatch.summary) 仅需一次管理员授权即可完成同步，原有账号与策略全部保留。")
                                .font(WatchTypography.caption)
                                .foregroundStyle(store.runtimeSyncError == nil ? p.secondary : p.amber)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        Button {
                            Task { await store.syncRuntimeFromBundle() }
                        } label: {
                            HStack(spacing: 6) {
                                if store.syncingRuntime {
                                    ProgressView().controlSize(.small)
                                }
                                Text(store.syncingRuntime ? "正在同步…" : "同步升级后台与网关")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.syncingRuntime)
                    }
                    .padding(10)
                    .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(p.blue.opacity(0.25), lineWidth: 1))
                    .padding(.horizontal, 18).padding(.top, 8)
                }

                if let available = switcher.updateStatus, available.isAvailable, !switcher.updateRecoveryRequired {
                    let readyToRestart = store.isUpdateReadyToRestart
                    let bannerTint = readyToRestart ? p.mint : p.blue
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: readyToRestart ? "checkmark.seal.fill" : "arrow.down.circle.fill")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(bannerTint)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(readyToRestart ? "新版本 \(available.versionLabel) 已下载校验完毕 · 等待重启生效" : "发现新版本 \(available.versionLabel)")
                                .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                            Text(
                                readyToRestart
                                    ? "更新包已完成 RSA 签名与全文件哈希校验，账号与配置将 100% 保留；点击右侧按钮立即重启完成升级。"
                                    : (available.message ?? "已完成签名校验，可原地升级并保留全部配置、账号与初始化状态（无需重新初始化）。")
                            )
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        if readyToRestart {
                            Button("查看更新内容") {
                                store.showUpdateSheet = true
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            Button("立即重启软件") {
                                Task { await store.restartToApplyStagedUpdate() }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .tint(p.mint)
                            .disabled(store.restartingForUpdate || switcher.busy || switcher.isFixture)
                        } else {
                            Button("查看更新说明与升级…") {
                                store.showUpdateSheet = true
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(switcher.busy || switcher.isFixture)
                        }
                    }
                    .padding(10)
                    .background(bannerTint.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(bannerTint.opacity(0.28), lineWidth: 1))
                    .padding(.horizontal, 18).padding(.top, 8)
                }

                let accountRecoveryRequired = switcher.accounts?.recovery_required == true
                    || switcher.chatGPTAccounts?.recovery_required == true
                if switcher.setupRecoveryRequired || switcher.updateRecoveryRequired || accountRecoveryRequired {
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(p.amber)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(
                                switcher.updateRecoveryRequired
                                    ? "检测到未完成的应用升级事务"
                                    : (switcher.setupRecoveryRequired
                                        ? "检测到未完成的环境或后台变更事务"
                                        : "检测到未完成的账号切换事务")
                            )
                            .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                            Text("新的写操作已暂停；点击右侧恢复按钮将按现有事务记录安全回滚或完成收敛，保留账号与外部修改。")
                                .font(WatchTypography.caption).foregroundStyle(p.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        if switcher.setupRecoveryRequired {
                            Button("恢复未完成变更…") { confirmRecoveryAction = .setup }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .tint(p.amber)
                                .disabled(switcher.busy)
                        }
                        if switcher.updateRecoveryRequired {
                            Button("恢复未完成升级…") { confirmRecoveryAction = .update }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .tint(p.amber)
                                .disabled(switcher.busy)
                        }
                        if accountRecoveryRequired {
                            Button("恢复未完成账号切换…") { confirmRecoveryAction = .account }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .tint(p.amber)
                                .disabled(switcher.busy)
                        }
                    }
                    .padding(10)
                    .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(p.amber.opacity(0.28), lineWidth: 1))
                    .padding(.horizontal, 18).padding(.top, 8)
                }

                if let error = store.error {
                    InlineNotice(title: "暂时无法同步检测数据", detail: error,
                                 symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        .padding(.horizontal, 18).padding(.top, 8)
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        switch store.page {
                        case .environment:
                            taskPage(.environment)
                        case .switcher:
                            taskPage(.accounts)
                        case .vpn:
                            VpnNodesPage(
                                store: store.managedVpn,
                                switcher: store.switcher,
                                p: p,
                                channelState: store.channelState(for:),
                                vpnSupervision: store.vpnSupervision,
                                openEnvironmentSettings: {
                                    store.panoramaFocus = .all
                                    store.page = .environment
                                }
                            )
                        case .protection:
                            taskPage(.protection)
                        case .network:
                            RuntimeConnectionsAndEventsPage(store: store, p: p, initialSubtab: .flowsAndProcesses)
                                .id("runtime-flows")
                        case .events:
                            RuntimeConnectionsAndEventsPage(store: store, p: p, initialSubtab: .events)
                                .id("runtime-events")
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 18)
                    .padding(.top, 12)
                    .padding(.bottom, 18)
                }
                footer
            }
            .background(p.background)
        }
        .navigationSplitViewStyle(.balanced)
        .navigationTitle("Agent Watch")
        .toolbar {
            MonitorRefreshToolbar(
                automatic: $store.automatic,
                refreshing: store.refreshing || store.switcher.readingEnvironment,
                p: p
            ) {
                triggerUnifiedRefresh()
            }
        }
        .foregroundStyle(p.text)
        .font(WatchTypography.body)
        .preferredColorScheme(dark ? .dark : .light)
        .onChange(of: dark) { _, value in
            // Keep window chrome, sheets and alerts in step with the palette;
            // preferredColorScheme alone leaves them on the system appearance.
            NSApp.appearance = NSAppearance(named: value ? .darkAqua : .aqua)
        }
        .frame(minWidth: 1000, minHeight: 680)
        .background(MainWindowLayoutNormalizer())
        .onAppear {
            if restoresNavigation { store.page = Page.restored(savedPage) }
            if startMonitoring { store.start() }
            Task { await store.refreshNotificationAccess() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.refreshRuntimeVersionSync()
            Task { await store.refreshNotificationAccess() }
        }
        .onReceive(NotificationCenter.default.publisher(for: .watchNotificationPermissionChanged)) { _ in
            Task { await store.refreshNotificationAccess() }
        }
        .onChange(of: store.page) { _, page in if restoresNavigation { savedPage = page.rawValue } }
        .sheet(isPresented: $store.showUpdateSheet) {
            AppUpdateCenterSheet(store: store, p: p)
                .watchDisplayEnvironment()
        }
        .alert(
            confirmRecoveryAction == .update
                ? "恢复整包更新"
                : (confirmRecoveryAction == .account ? "恢复未完成账号切换" : "恢复未完成变更"),
            isPresented: Binding(get: { confirmRecoveryAction != nil }, set: { if !$0 { confirmRecoveryAction = nil } }),
            presenting: confirmRecoveryAction
        ) { kind in
            Button("取消", role: .cancel) { confirmRecoveryAction = nil }
            Button(
                kind == .update
                    ? "恢复整包更新"
                    : (kind == .account ? "恢复账号切换" : "恢复记录中的变更")
            ) {
                confirmRecoveryAction = nil
                Task {
                    switch kind {
                    case .update:
                        await switcher.perform(["update", "--recover", "--apply"])
                    case .account:
                        await switcher.perform(["account", "recover", "--apply"])
                        await switcher.refreshChatGPTAccounts()
                    case .setup:
                        await switcher.perform(["setup", "recover", "--apply"])
                    }
                    await switcher.refreshBackground()
                }
            }
        } message: { kind in
            switch kind {
            case .update:
                Text("将依据升级事务记录恢复应用与后台组件。")
            case .account:
                Text("将依据账号事务记录安全回滚或完成未结束的槽位切换，保留本地已登录凭据。")
            case .setup:
                Text("将按现有事务记录恢复仍匹配的设置、原配置与基线。")
            }
        }
    }

    private func triggerUnifiedRefresh() {
        if let refreshAction {
            refreshAction()
        } else if store.page == .environment {
            store.triggerFullEnvironmentScan()
        } else {
            store.refresh(manual: true)
            if !switcher.readingEnvironment && !switcher.busy && !switcher.isFixture {
                Task { @MainActor in
                    await switcher.refreshBackground(maximumAge: 0)
                }
            }
        }
    }

    // MARK: - Persistent Global Engineer Telemetry Strip

    private var liveResolvedEgressIP: String? {
        if store.managedVpn.mode == .managed && store.managedVpn.runtime?.state != "running" {
            return nil
        }
        let liveIP = store.liveEgress?.ip.trimmingCharacters(in: .whitespacesAndNewlines)
        if let liveIP, !liveIP.isEmpty { return liveIP }
        if !switcher.currentEnvironmentIsHistorical,
           let envIP = switcher.currentEnvironment?.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines),
           !envIP.isEmpty {
            return envIP
        }
        return StatusBarController.resolveActiveEgress(store: store)?.ip
    }

    private var liveResolvedCountryCode: String? {
        let rawCC = store.liveEgress?.country
            ?? switcher.currentEnvironment?.egress_reference?.country
            ?? switcher.currentEnvironment?.display_facts?.online?.geo?.country
            ?? StatusBarController.resolveActiveEgress(store: store)?.country
        return CountryIdentity.code(rawCC, country: rawCC)
    }

    private var liveResolvedAsnSummary: String? {
        let ip = liveResolvedEgressIP
        if let rawAsn = store.liveEgress?.asn?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawAsn.isEmpty {
            return rawAsn
        }
        if let report = store.ipIntel.currentReport,
           (ip == nil || report.ip == ip) {
            let asnPart = report.asn.map { "AS\($0)" }
            let orgPart = (report.company_name ?? report.asOrganization)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if let asnPart, let orgPart, !orgPart.isEmpty {
                let shortOrg = orgPart.count > 16 ? String(orgPart.prefix(15)) + "…" : orgPart
                return "\(asnPart) \(shortOrg)"
            }
            if let asnPart { return asnPart }
        }
        if let asnFacts = switcher.currentEnvironment?.display_facts?.online?.asn {
            let asnPart = asnFacts.number.map { "AS\($0)" }
            let orgPart = asnFacts.organization?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let asnPart, let orgPart, !orgPart.isEmpty {
                let shortOrg = orgPart.count > 16 ? String(orgPart.prefix(15)) + "…" : orgPart
                return "\(asnPart) \(shortOrg)"
            }
            if let asnPart { return asnPart }
        }
        if let row = switcher.currentEnvironment?.rows.first(where: { $0.id == "asn" || $0.id == "egress" }) {
            if let asnNum = row.asn_num?.trimmingCharacters(in: .whitespacesAndNewlines), !asnNum.isEmpty {
                let normalized = asnNum.uppercased().hasPrefix("AS") ? asnNum : "AS\(asnNum)"
                if let isp = (row.isp ?? row.company_name ?? row.as_org)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !isp.isEmpty {
                    let shortIsp = isp.count > 14 ? String(isp.prefix(13)) + "…" : isp
                    return "\(normalized) \(shortIsp)"
                }
                return normalized
            }
        }
        return nil
    }

    private var egressPillColor: Color {
        guard let ip = liveResolvedEgressIP, !ip.isEmpty else { return p.amber }
        if liveResolvedCountryCode == "CN" || store.liveEgress?.vpn_mode == "direct" {
            return p.red
        }
        if store.liveEgress?.is_hosting == true {
            return p.amber
        }
        if let report = store.ipIntel.currentReport, report.ip == ip, report.is_hosting == true || report.is_datacenter == true {
            return p.amber
        }
        return p.mint
    }

    private var activeTunnelPillSummary: (modeLabel: String, nodeDetail: String, statusText: String, color: Color) {
        if store.managedVpn.mode == .managed {
            let node = store.managedVpn.selectedNode?.cleanDisplayName
                ?? store.managedVpn.runtime?.node_name
                ?? "未选节点"
            let shortNode = node.count > 18 ? String(node.prefix(17)) + "…" : node
            switch store.managedVpn.runtime?.state {
            case "running":
                return ("内置隧道", shortNode, "运行中", p.mint)
            case "error":
                return ("内置隧道", shortNode, "异常阻断", p.red)
            default:
                return ("内置隧道", shortNode, "待启动", p.amber)
            }
        } else {
            if store.liveEgress?.vpn_mode == "direct" {
                return ("外部 VPN", "物理直连", "未开代理", p.red)
            }
            let proxyNode: String? = {
                if let proxy = store.proxy {
                    let candidate = (proxy.mode == "global" ? proxy.globalNode : proxy.selectedNode)
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    if !candidate.isEmpty { return candidate }
                }
                if let liveNode = store.liveEgress?.selected_node?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !liveNode.isEmpty {
                    return liveNode
                }
                if let extNode = store.managedVpn.externalController?.active_node?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !extNode.isEmpty {
                    return extNode
                }
                return nil
            }()
            let shortNode = proxyNode.map { $0.count > 18 ? String($0.prefix(17)) + "…" : $0 }
                ?? (store.proxy.map { modeName($0.mode) } ?? "待采样")

            let supState = store.vpnSupervision?.vpn_match?.state
                ?? store.channelState(for: .claude)?.vpn_match?.verdict
                ?? store.channelState(for: .openAI)?.vpn_match?.verdict
            let hasDiffs = !(store.vpnSupervision?.differences.isEmpty ?? true)
            if supState == "mismatched" || supState == "mismatch" || hasDiffs {
                return ("外部 VPN", shortNode, "偏离基准", p.amber)
            }
            if store.vpnSupervision?.requires_migration == true {
                return ("外部 VPN", shortNode, "待核准", p.amber)
            }
            if supState == "matched" || store.proxy?.entryState == "verified" {
                return ("外部 VPN", shortNode, "已对齐", p.mint)
            }
            return ("外部 VPN", shortNode, "待核验", p.amber)
        }
    }

    private var gatewayPillSummary: (value: String, detail: String, color: Color) {
        let claudeCh = store.channelState(for: .claude)
        let openaiCh = store.channelState(for: .openAI)
        let port = claudeCh?.local_proxy_port ?? openaiCh?.local_proxy_port ?? 1023
        let session = switcher.sessionDisplay
        let totalManaged = (claudeCh?.managedMemberCount ?? 0) + (openaiCh?.managedMemberCount ?? 0)

        if session.tone == "danger"
            || store.isConfirmedFlowBlocked(for: .claude)
            || store.isConfirmedFlowBlocked(for: .openAI) {
            return ("Seatbelt :\(port)", "已熔断断流", p.red)
        }
        if totalManaged > 0,
           (claudeCh?.scopedDisplayState == .forwarding || openaiCh?.scopedDisplayState == .forwarding) {
            return ("Seatbelt :\(port)", "护航 \(totalManaged) 进程", p.mint)
        }
        if claudeCh?.headerGatewayBadge.tone == .blocked || openaiCh?.headerGatewayBadge.tone == .blocked {
            return ("Seatbelt :\(port)", "门禁闭锁", p.amber)
        }
        let guardServiceHealthy = switcher.background?.protection_ready == true
            || switcher.background?.services.first(where: { $0.id == "guard" })?.healthy == true
        if claudeCh?.local_proxy_ready == true || openaiCh?.local_proxy_ready == true || guardServiceHealthy {
            return ("Seatbelt :\(port)", "待命就绪", p.mint)
        }
        if store.live || switcher.background?.backend_alive == true {
            return ("Seatbelt :\(port)", "待核验", p.amber)
        }
        return ("Seatbelt :\(port)", "等待心跳", p.secondary)
    }

    private func shortSlotToken(for product: MonitoredProduct) -> String {
        if product == .claude {
            if switcher.accounts?.legacy_conflict != nil || switcher.accounts?.active_unassigned != nil {
                return "待归槽"
            }
            if let cur = switcher.accounts?.effectiveCurrentSlot { return "槽位 \(cur)" }
            if switcher.accounts?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
                return "待存槽"
            }
            return "—"
        } else {
            if switcher.chatGPTAccounts?.active_unassigned != nil {
                return "待归槽"
            }
            if let cur = switcher.chatGPTAccounts?.effectiveCurrentSlot { return "槽位 \(cur)" }
            if switcher.chatGPTAccounts?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
                return "待存槽"
            }
            return "—"
        }
    }

    private var globalTelemetryStrip: some View {
        let egressIP = liveResolvedEgressIP
        let cc = liveResolvedCountryCode
        let asnText = liveResolvedAsnSummary
        let tunnel = activeTunnelPillSummary
        let gateway = gatewayPillSummary
        let claudeSlot = shortSlotToken(for: .claude)
        let gptSlot = shortSlotToken(for: .openAI)
        let hasActiveProcesses = !(store.snapshot?.processes.isEmpty ?? true)

        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                // 1. Live Egress IP + Country + ASN/ISP (click -> .environment)
                Button {
                    store.panoramaFocus = .all
                    store.page = .environment
                } label: {
                    HStack(spacing: 5.5) {
                        Circle()
                            .fill(egressPillColor)
                            .frame(width: 6, height: 6)
                        if let cc {
                            CountryFlag(code: cc, width: 14)
                        } else {
                            Image(systemName: "globe.asia.australia")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(p.secondary)
                        }
                        Text(egressIP ?? tr("出口待采样"))
                            .font(WatchTypography.monoSmall.weight(.semibold))
                            .monospacedDigit()
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                        if let cc {
                            Text(cc)
                                .font(WatchTypography.monoMicro)
                                .foregroundStyle(p.secondary)
                        }
                        if let asnText, !asnText.isEmpty {
                            Text(asnText)
                                .font(WatchTypography.monoMicro)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(p.surface.opacity(p.dark ? 0.7 : 0.85), in: RoundedRectangle(cornerRadius: 4))
                        }
                        Image(systemName: "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(p.tertiary)
                    }
                    .padding(.horizontal, 8.5)
                    .padding(.vertical, 4.5)
                    .background(
                        (store.page == .environment ? p.blue.opacity(p.dark ? 0.16 : 0.10) : p.elevated),
                        in: RoundedRectangle(cornerRadius: 6)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .strokeBorder(store.page == .environment ? p.blue.opacity(0.55) : p.border, lineWidth: 0.9)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(tr("实时出口遥测 · 点击前往总控与环境取证"))

                // 2. Active Tunnel Mode + Node + Match Status (click -> .vpn)
                TelemetryPill(
                    label: tunnel.modeLabel,
                    value: tunnel.nodeDetail,
                    detail: tunnel.statusText,
                    symbol: store.managedVpn.mode == .managed ? "lock.shield" : "cable.connector",
                    statusColor: tunnel.color,
                    p: p,
                    isSelected: store.page == .vpn,
                    monospacedValue: false
                ) {
                    store.page = .vpn
                }
                .help(tr("当前承载通道与节点匹配状态 · 点击前往隧道与节点"))

                // 3. Seatbelt Controlled Gateway Readiness (:1023)
                TelemetryPill(
                    label: nil,
                    value: gateway.value,
                    detail: gateway.detail,
                    symbol: "shield.lefthalf.filled",
                    statusColor: gateway.color,
                    p: p,
                    isSelected: store.page == .protection || (hasActiveProcesses && store.page.matchesSidebarItem(.network)),
                    monospacedValue: true
                ) {
                    store.page = hasActiveProcesses ? .network : .protection
                }
                .help(tr("Seatbelt 内核受控网关就绪态 · 点击查看门禁与连接详情"))

                // 4. Active Dual-AI Slot Quick Indicator (click -> .switcher)
                TelemetryPill(
                    label: nil,
                    value: "Claude \(claudeSlot) · ChatGPT \(gptSlot)",
                    detail: nil,
                    symbol: "person.text.rectangle",
                    statusColor: (claudeSlot == "待归槽" || gptSlot == "待归槽") ? p.amber : p.blue,
                    p: p,
                    isSelected: store.page == .switcher,
                    monospacedValue: false
                ) {
                    store.page = .switcher
                }
                .help(tr("双 AI 当前生效隔离槽位 · 点击前往账号与四槽隔离"))
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 7)
        }
        .background(p.surface)
        .overlay(alignment: .bottom) {
            Rectangle().fill(p.border).frame(height: 1)
        }
    }

    private func taskPage(_ section: SwitcherSection) -> some View {
        SwitcherPage(store: store.switcher, p: p, monitor: store, desktopPresence: store.desktopPresence,
                     section: section, navigate: { target in
            store.page = target == .environment ? .environment : target == .accounts ? .switcher : .protection
        }, openLeakCheck: { _ in
            store.panoramaFocus = .leaks
            store.page = .environment
        }, openNetwork: store.showConnections, openIPScore: { ip in
            store.panoramaFocus = .ipIntel
            store.ipIntel.focusAndQuery(ip)
            store.page = .environment
        }, channelState: store.channelState(for:), leakChecks: store.leakChecks,
        ipIntel: store.ipIntel, managedEntryControl: store.managedEntryControl, finished: { store.page = .environment })
    }

    private func sidebarBadge(for page: Page) -> (text: String, color: Color)? {
        switch page {
        case .environment:
            if let cc = liveResolvedCountryCode {
                return (cc, egressPillColor)
            }
            return nil
        case .switcher:
            let c = switcher.accounts?.effectiveCurrentSlot ?? "—"
            let g = switcher.chatGPTAccounts?.effectiveCurrentSlot ?? "—"
            if c == "—" && g == "—" { return nil }
            return ("\(c)/\(g)", p.secondary)
        case .vpn:
            let tag = store.managedVpn.mode == .managed ? "内置" : "外部"
            return (tag, activeTunnelPillSummary.color)
        case .protection:
            let tone = switcher.sessionDisplay.tone
            if tone == "danger" { return ("锁定", p.red) }
            if tone == "warning" { return ("关注", p.amber) }
            return nil
        case .network, .events:
            let flows = store.proxy?.flows.count ?? 0
            let procs = store.snapshot?.processes.count ?? 0
            if flows > 0 { return ("\(flows)", p.mint) }
            if procs > 0 { return ("\(procs)P", p.blue) }
            return nil
        }
    }

    private func navRow(_ page: Page) -> some View {
        let selected = store.page.matchesSidebarItem(page)
        let badge = sidebarBadge(for: page)
        return Button { store.page = page } label: {
            HStack(spacing: 8) {
                Image(systemName: page.symbol)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(selected ? p.blue : p.secondary)
                    .frame(width: 17, height: 17)
                    .accessibilityHidden(true)
                Text(tr(page.sidebarTitle))
                    .font(selected ? WatchTypography.bodyStrong : WatchTypography.body)
                    .lineLimit(1)
                    .minimumScaleFactor(0.86)
                Spacer(minLength: 4)
                if let badge {
                    Text(badge.text)
                        .font(WatchTypography.monoMicro)
                        .monospacedDigit()
                        .foregroundStyle(badge.color)
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 1.5)
                        .background(badge.color.opacity(0.11), in: Capsule())
                }
            }
            .foregroundStyle(p.text)
            .padding(.horizontal, 7)
            .frame(maxWidth: .infinity, minHeight: 30, alignment: .leading)
            .background(selected ? p.active : .clear, in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .focused($focusedPage, equals: page)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .listRowInsets(EdgeInsets(top: 1, leading: 0, bottom: 1, trailing: 0))
    }

    private var sidebar: some View {
        let effLang = displayPrefs.effectiveLanguage
        return VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    AnyunApexMark(size: 21, color: p.mint, ribbonColor: p.blue)
                    Text("Agent Watch")
                        .font(WatchTypography.section)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                Text("Seatbelt :1023 · 4-Slot Isolation")
                    .font(WatchTypography.monoMicro)
                    .foregroundStyle(p.tertiary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 12)

            List {
                Section {
                    ForEach(Page.primaryPages, id: \.self) { page in navRow(page) }
                } header: {
                    Text(tr("核心工作区")).foregroundStyle(p.tertiary)
                }
                Section {
                    ForEach(Page.monitorPages, id: \.self) { page in navRow(page) }
                } header: {
                    Text(tr("运行可观测")).foregroundStyle(p.tertiary)
                }
            }
            .listStyle(.sidebar)
            .scrollContentBackground(.hidden)
            .onMoveCommand { direction in
                let pages = Page.sidebarPages
                guard direction == .up || direction == .down,
                      let index = pages.firstIndex(where: { (focusedPage ?? store.page).matchesSidebarItem($0) }) else { return }
                let next = index + (direction == .down ? 1 : -1)
                guard pages.indices.contains(next) else { return }
                focusedPage = pages[next]
                store.page = pages[next]
            }

            VStack(alignment: .leading, spacing: 8) {
                Divider()
                HStack(spacing: 6) {
                    Circle().fill(store.live ? p.mint : p.amber).frame(width: 6, height: 6)
                    Text(tr(store.live ? (store.automatic ? "守护心跳正常" : "上次心跳正常") : store.snapshot == nil ? "等待后台心跳" : "后台心跳待核对"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                    Spacer(minLength: 0)
                    if let pid = store.snapshot?.health.pid {
                        Text("PID \(pid)")
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(p.tertiary)
                    }
                }
                HStack(spacing: 6) {
                    Text(appVersionLabel.isEmpty ? "Agent Watch" : appVersionLabel)
                        .font(WatchTypography.monoMicro)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Button {
                        if switcher.updateStatus?.isAvailable == true {
                            store.showUpdateSheet = true
                        } else {
                            Task { await store.checkForUpdates() }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            if store.checkingForUpdate {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: switcher.updateStatus?.isAvailable == true
                                    ? "arrow.down.circle.fill" : "arrow.triangle.2.circlepath")
                                    .font(.system(size: 10.5, weight: .medium))
                            }
                            Text(tr(store.checkingForUpdate ? "检查中…"
                                 : switcher.updateStatus?.isAvailable == true ? "有新版本" : "检查更新"))
                                .font(WatchTypography.small)
                        }
                        .foregroundStyle(switcher.updateStatus?.isAvailable == true ? p.blue : p.text)
                    }
                    .buttonStyle(.borderless)
                    .disabled(store.checkingForUpdate || switcher.busy || switcher.isFixture)
                    .help(tr("从已验签发布源检查 Agent Watch 新版本"))
                }
                if let note = store.updateCheckNote, switcher.updateStatus?.isAvailable != true {
                    Text(tr(note))
                        .font(WatchTypography.small)
                        .foregroundStyle(store.updateCheckFailed ? p.amber : p.secondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 6) {
                    Menu {
                        ForEach(WatchLanguage.allCases) { lang in
                            Button {
                                displayPrefs.language = lang
                            } label: {
                                Label(
                                    lang.menuTitle(currentEffective: effLang),
                                    systemImage: displayPrefs.language == lang ? "checkmark" : "globe"
                                )
                            }
                        }
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "globe")
                                .font(.system(size: 11, weight: .medium))
                            Text(effLang.shortBadge)
                                .font(WatchTypography.small)
                                .lineLimit(1)
                        }
                        .foregroundStyle(p.secondary)
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .help(tr("切换界面显示语言（实时生效）"))

                    Spacer(minLength: 4)

                    Button { dark.toggle() } label: {
                        Image(systemName: dark ? "sun.max" : "moon")
                            .font(.system(size: 12.5))
                            .foregroundStyle(p.secondary)
                            .frame(width: 22, height: 20)
                    }
                    .buttonStyle(.borderless)
                    .help(tr("切换浅色与深色外观"))
                    .accessibilityLabel(tr("切换外观"))
                }
            }
            .padding(.horizontal, 14)
            .padding(.bottom, 12)
        }
        .background(p.sidebar)
    }

    private var pageHeader: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(tr(Page.network.sidebarTitle))
                .font(WatchTypography.pageTitle)
            Text(tr(store.page.caption))
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
                .lineLimit(1)
            Spacer(minLength: 8)
        }
        .padding(.horizontal, 18)
        .padding(.top, 12)
        .padding(.bottom, 2)
    }

    private var footer: some View {
        HStack(spacing: 10) {
            HStack(spacing: 5) {
                AnyunApexMark(size: 12, color: p.mint.opacity(0.88), ribbonColor: p.blue.opacity(0.88))
                Text("© 2026 Anyun")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            if store.error != nil {
                Text("·").foregroundStyle(p.border)
                Label(tr("本次同步未完成"), systemImage: "exclamationmark.triangle").foregroundStyle(p.amber)
            } else if !store.automatic {
                Text("·").foregroundStyle(p.border)
                Label(tr("自动监听已暂停（后台守护照常运行）"), systemImage: "pause.circle")
            }
            Spacer()
            pageSampleTime.monospacedDigit()
        }
        .font(WatchTypography.small)
        .foregroundStyle(p.secondary)
        .padding(.horizontal, 18)
        .frame(height: 28)
        .background(p.surface.opacity(0.65))
        .overlay(alignment: .top) { Rectangle().fill(p.border.opacity(0.75)).frame(height: 1) }
    }

    @ViewBuilder private var pageSampleTime: some View {
        switch store.page {
        case .environment:
            SampleTimestamp(source: store.switcher, label: "环境采样") { $0.currentEnvironment?.observed_at }
        case .switcher:
            SampleTimestamp(source: store.switcher, label: "门禁采样") { $0.currentPolicyEvaluation?.observed_at }
        case .vpn, .protection:
            SampleTimestamp(source: store.switcher, label: "守护状态") { $0.background?.observed_at }
        case .network:
            let display = store.graphDisplay(for: store.networkSelection.product)
            Text(display.sample.map { tr(display.isHistorical ? "历史连接采样 " : "实时连接采样 ") + timeText($0.observedAt) } ?? tr("等待连接采样"))
        case .events:
            Text(store.snapshot.map { tr("后台快照 ") + timeText($0.capturedAt) } ?? tr("等待后台快照"))
        }
    }
}

func modeName(_ mode: String) -> String {
    switch mode {
    case "global": return tr("全局模式")
    case "rule": return tr("规则模式")
    case "direct": return tr("直连模式")
    default: return tr("待确认")
    }
}

private struct SampleTimestamp<Source: ObservableObject>: View {
    @ObservedObject var source: Source
    let label: String
    let timestamp: (Source) -> Double?

    var body: some View {
        Text(timestamp(source).flatMap { $0.isFinite && $0 > 0 ? tr(label) + " " + timeText($0) : nil } ?? tr("等待" + label))
    }
}

func timeText(_ epoch: Double, date: Bool = false) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "zh_CN")
    formatter.dateFormat = date ? "MM-dd HH:mm:ss" : "HH:mm:ss"
    return formatter.string(from: Date(timeIntervalSince1970: epoch))
}

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate, ObservableObject {
    @Published var notificationTarget: String?
    private var statusBarController: StatusBarController?
    private weak var boundStore: MonitorStore?
    private weak var boundInitialization: FirstRunInitialization?
    private var boundOpenMainWindow: (() -> Void)?
    static func notificationPage(_ target: String?) -> Page? {
        let pages: [String: Page] = [
            "events": .events,
            "environment": .environment,
            "vpn": .vpn,
            "protection": .protection,
            "network": .network,
        ]
        guard let target else { return nil }
        return pages[target]
    }
    @MainActor func attachStatusBar(store: MonitorStore, initialization: FirstRunInitialization) {
        boundStore = store
        boundInitialization = initialization
        statusBarController?.bind(store: store, initialization: initialization)
    }
    @MainActor func registerOpenMainWindow(_ action: @escaping () -> Void) {
        boundOpenMainWindow = action
        statusBarController?.openMainWindowScene = action
    }
    @MainActor func openMainWindow() {
        statusBarController?.showMainWindow()
    }
    func applicationWillFinishLaunching(_ notification: Notification) {
        UNUserNotificationCenter.current().delegate = self
    }
    /// A fresh install starts light; a stored choice still wins. Setting the
    /// application appearance keeps the window chrome in step with the palette.
    private func applyAppearance() {
        let dark = UserDefaults.standard.object(forKey: "darkAppearance") as? Bool ?? false
        NSApp.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let icon = NSImage(contentsOf: url) {
            NSApp.applicationIconImage = icon
        }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        applyAppearance()
        let controller = StatusBarController()
        controller.openMainWindowScene = boundOpenMainWindow
        if let boundStore, let boundInitialization {
            controller.bind(store: boundStore, initialization: boundInitialization)
        }
        statusBarController = controller
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            if settings.authorizationStatus == .notDetermined {
                center.requestAuthorization(options: [.alert, .sound]) { _, _ in
                    DispatchQueue.main.async {
                        NotificationCenter.default.post(name: .watchNotificationPermissionChanged, object: nil)
                    }
                }
            }
        }
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier,
              let target = response.notification.request.content.userInfo["destination"] as? String,
              Self.notificationPage(target) != nil else {
            completionHandler(); return
        }
        DispatchQueue.main.async {
            self.notificationTarget = target
            if let controller = self.statusBarController {
                controller.showMainWindow()
            } else {
                NSApp.activate(ignoringOtherApps: true)
                NSApp.windows.first(where: { $0.canBecomeKey })?.makeKeyAndOrderFront(nil)
            }
            completionHandler()
        }
    }
    // The monitor lives in the menu bar: closing or miniaturizing the window
    // collapses it into the status item instead of terminating the app.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        statusBarController?.showMainWindow()
        return true
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        statusBarController?.prepareToQuit()
        return .terminateNow
    }
    func application(_ app: NSApplication, shouldSaveApplicationState coder: NSCoder) -> Bool { false }
    func application(_ app: NSApplication, shouldRestoreApplicationState coder: NSCoder) -> Bool { false }
}

private struct MainWindowLayoutNormalizer: NSViewRepresentable {
    func makeNSView(context: Context) -> WindowLayoutProbeView {
        WindowLayoutProbeView()
    }
    func updateNSView(_ nsView: WindowLayoutProbeView, context: Context) {}

    final class WindowLayoutProbeView: NSView {
        private var scheduledPassCount = 0

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            window.isRestorable = false
            window.tabbingMode = .disallowed
            scheduledPassCount = 0
            scheduleNormalize(for: window, delay: 0.0)
            scheduleNormalize(for: window, delay: 0.08)
        }

        private func scheduleNormalize(for window: NSWindow, delay: TimeInterval) {
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self, weak window] in
                guard let self, let window else { return }
                self.scheduledPassCount += 1
                self.normalize(window: window)
            }
        }

        private static func findSplitView(in root: NSView) -> NSSplitView? {
            if let split = root as? NSSplitView { return split }
            for sub in root.subviews {
                if let found = findSplitView(in: sub) { return found }
            }
            return nil
        }

        private func normalize(window: NSWindow) {
            window.isRestorable = false
            window.tabbingMode = .disallowed
            guard let contentView = window.contentView else { return }
            contentView.needsLayout = true
            contentView.layoutSubtreeIfNeeded()

            let winHeight = window.frame.height
            let contentSize = contentView.bounds.size
            if let split = Self.findSplitView(in: contentView) {
                let rectInWindow = split.convert(split.bounds, to: nil)
                let clippedTop = rectInWindow.maxY > winHeight + 2.0
                let clippedBottom = rectInWindow.minY < -2.0
                let heightDesync = contentSize.height > 100 && abs(rectInWindow.height - contentSize.height) > 80.0
                if (clippedTop || clippedBottom || heightDesync) && contentSize.width >= 900 && contentSize.height >= 640 {
                    // Force AppKit NSSplitViewController + unifiedCompact NSToolbar to recompute
                    // contentLayoutRect and hosting bounds after a root swap or external relaunch.
                    window.setContentSize(NSSize(width: contentSize.width, height: contentSize.height - 1.0))
                    window.setContentSize(contentSize)
                    contentView.needsLayout = true
                    contentView.layoutSubtreeIfNeeded()
                }
            }

            if let visible = window.screen?.visibleFrame {
                var f = window.frame
                var adjusted = false
                if f.width > visible.width { f.size.width = visible.width; adjusted = true }
                if f.height > visible.height { f.size.height = visible.height; adjusted = true }
                if f.maxY > visible.maxY { f.origin.y = visible.maxY - f.height; adjusted = true }
                if f.minY < visible.minY { f.origin.y = visible.minY; adjusted = true }
                if adjusted {
                    window.setFrame(f, display: true)
                }
            }
        }
    }
}

#if !UI_REVIEW
private struct MainWindowSceneRootView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject var initialization: FirstRunInitialization
    @ObservedObject var delegate: AppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        MonitorEntryView(store: store, initialization: initialization)
            .watchDisplayEnvironment()
            .onAppear {
                let openMain = openWindow
                delegate.registerOpenMainWindow {
                    openMain(id: "main")
                }
                delegate.attachStatusBar(store: store, initialization: initialization)
            }
            .onReceive(delegate.$notificationTarget) { target in
                guard let page = AppDelegate.notificationPage(target) else { return }
                UserDefaults.standard.set(page.rawValue, forKey: "selectedPage")
                store.page = page
            }
    }
}

struct AgentWatchApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var store: MonitorStore
    @StateObject private var initialization: FirstRunInitialization
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared
    @MainActor init() {
        let store = MonitorStore()
        let storage = InitializationStorage()
        _store = StateObject(wrappedValue: store)
        _initialization = StateObject(wrappedValue: FirstRunInitialization(checks: FirstRunChecks(store: store),
            completed: storage.isComplete(), diagnosticLog: BoundedDiagnosticLog(component: "initialization_flow"),
            saveCompletion: { try storage.complete() }))
    }
    var body: some Scene {
        Window("Agent Watch", id: "main") {
            MainWindowSceneRootView(store: store, initialization: initialization, delegate: delegate)
        }
            .defaultSize(width: 1280, height: 840)
            .windowStyle(.titleBar)
            .windowToolbarStyle(.unifiedCompact)
            .commands {
                CommandGroup(replacing: .appInfo) {
                    Button(tr("关于 Agent Watch")) {
                        let paragraph = NSMutableParagraphStyle()
                        paragraph.alignment = .center
                        paragraph.lineSpacing = 3
                        let credits = NSAttributedString(
                            string: tr("Claude · ChatGPT / Codex 专属护航"),
                            attributes: [
                                .font: NSFont.systemFont(ofSize: 12, weight: .medium),
                                .foregroundColor: NSColor.secondaryLabelColor,
                                .paragraphStyle: paragraph,
                            ]
                        )
                        NSApplication.shared.orderFrontStandardAboutPanel(options: [
                            .applicationName: "Agent Watch",
                            .credits: credits,
                            NSApplication.AboutPanelOptionKey(rawValue: "Copyright"): "Copyright © 2026 Anyun. All rights reserved.",
                        ])
                    }
                    Divider()
                    Button(tr("检查更新…")) {
                        Task { await store.checkForUpdates() }
                    }
                    .disabled(!initialization.entered || store.checkingForUpdate || store.switcher.busy)
                }
                CommandGroup(replacing: .appSettings) {
                    Button(tr("门禁与守护策略…")) {
                        UserDefaults.standard.set(Page.protection.rawValue, forKey: "selectedPage")
                        store.page = .protection
                        delegate.openMainWindow()
                    }
                    .keyboardShortcut(",", modifiers: .command)
                    .disabled(!initialization.entered)
                }
                CommandGroup(replacing: .newItem) {}
                CommandMenu(tr("页面")) {
                    ForEach(Array(Page.sidebarPages.enumerated()), id: \.element) { index, page in
                        Button(tr(page.sidebarTitle)) {
                            UserDefaults.standard.set(page.rawValue, forKey: "selectedPage")
                            store.page = page
                            delegate.openMainWindow()
                        }
                        .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                    }
                    Divider()
                    Button(tr("事件时间线")) {
                        UserDefaults.standard.set(Page.events.rawValue, forKey: "selectedPage")
                        store.page = .events
                        delegate.openMainWindow()
                    }
                    .keyboardShortcut("6", modifiers: .command)
                }
                CommandMenu(tr("显示与语言")) {
                    ForEach(WatchLanguage.allCases) { lang in
                        Button(lang.menuTitle(currentEffective: displayPrefs.effectiveLanguage)) {
                            displayPrefs.language = lang
                        }
                    }
                }
            }
    }
}

@main
enum AgentWatchMain {
    private static func migrateLegacyWatchDirectoryIfNeeded() {
        let fm = FileManager.default
        let support = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        let newDir = support.appendingPathComponent("AgentWatch", isDirectory: true)
        let legacyDir = support.appendingPathComponent("ClaudeWatch", isDirectory: true)
        guard !fm.fileExists(atPath: newDir.path) else { return }
        guard let attrs = try? fm.attributesOfItem(atPath: legacyDir.path),
              (attrs[.type] as? FileAttributeType) == .typeDirectory else { return }
        try? fm.moveItem(at: legacyDir, to: newDir)
    }

    private static func disableWindowStateRestoration() {
        UserDefaults.standard.register(defaults: ["NSQuitAlwaysKeepsWindows": false])
        UserDefaults.standard.set(false, forKey: "NSQuitAlwaysKeepsWindows")
        let fm = FileManager.default
        let savedState = fm.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Saved Application State/io.local.watchpanel.savedState", isDirectory: true)
        if fm.fileExists(atPath: savedState.path) {
            try? fm.removeItem(at: savedState)
        }
    }

    @MainActor static func main() {
        if CommandLine.arguments.dropFirst().first == "--notification-deliver" {
            WatchNotificationWorker.run(arguments: CommandLine.arguments)
        }
        migrateLegacyWatchDirectoryIfNeeded()
        disableWindowStateRestoration()
        WatchDisplayPreferences.syncLaunchLanguageDefaults()
        AgentWatchApp.main()
    }
}
#endif

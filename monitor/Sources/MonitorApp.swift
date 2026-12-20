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
    @State private var showProxyDetails = false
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
    private var statusTint: Color { store.error != nil ? p.amber : !store.automatic ? p.secondary : store.live ? p.mint : p.amber }
    private var statusTitle: String {
        if store.error != nil { return tr("本次同步未完成") }
        return !store.automatic && store.snapshot != nil ? tr("界面同步已暂停") : tr(store.heroTitle)
    }
    private var statusDetail: String {
        if store.error != nil { return tr("当前状态未能确认，可手动刷新重试。已有记录保留为上次采样。") }
        if !store.automatic { return tr("后台监控独立运行。手动刷新可更新当前显示。") }
        guard let snapshot = store.snapshot else { return tr("正在读取后台状态与网络快照。") }
        if !store.live { return tr(snapshot.health.detail) }
        return snapshot.health.mode == "ACTIVE"
            ? tr("正在观察当前会话及关联进程的活动。")
            : tr("正在观察 AI 应用进程、后台活动与代理入口。")
    }

    var body: some View {
        NavigationSplitView(columnVisibility: $sidebarVisibility) {
            sidebar.navigationSplitViewColumnWidth(min: 184, ideal: 204, max: 244)
        } detail: {
            VStack(spacing: 0) {
                if !store.page.isManualCheck { pageHeader }
                if let mismatch = store.runtimeVersionMismatch {
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(p.blue)
                        VStack(alignment: .leading, spacing: 3) {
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
                        .disabled(store.syncingRuntime)
                    }
                    .padding(12)
                    .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(p.blue.opacity(0.25), lineWidth: 1))
                    .padding(.horizontal, 20).padding(.bottom, 12)
                }
                if let available = switcher.updateStatus, available.isAvailable, !switcher.updateRecoveryRequired {
                    let readyToRestart = store.isUpdateReadyToRestart
                    let bannerTint = readyToRestart ? p.mint : p.blue
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: readyToRestart ? "checkmark.seal.fill" : "arrow.down.circle.fill")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(bannerTint)
                        VStack(alignment: .leading, spacing: 3) {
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
                            Button("立即重启软件") {
                                Task { await store.restartToApplyStagedUpdate() }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.mint)
                            .disabled(store.restartingForUpdate || switcher.busy || switcher.hasUnsavedSettings || switcher.isFixture)
                        } else {
                            Button("查看更新说明与升级…") {
                                store.showUpdateSheet = true
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(switcher.busy || switcher.hasUnsavedSettings || switcher.isFixture)
                        }
                    }
                    .padding(12)
                    .background(bannerTint.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(bannerTint.opacity(0.28), lineWidth: 1))
                    .padding(.horizontal, 20).padding(.bottom, 12)
                }
                let accountRecoveryRequired = switcher.accounts?.recovery_required == true
                    || switcher.chatGPTAccounts?.recovery_required == true
                if switcher.setupRecoveryRequired || switcher.updateRecoveryRequired || accountRecoveryRequired {
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(p.amber)
                        VStack(alignment: .leading, spacing: 3) {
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
                                .tint(p.amber)
                                .disabled(switcher.busy)
                        }
                        if switcher.updateRecoveryRequired {
                            Button("恢复未完成升级…") { confirmRecoveryAction = .update }
                                .buttonStyle(.borderedProminent)
                                .tint(p.amber)
                                .disabled(switcher.busy)
                        }
                        if accountRecoveryRequired {
                            Button("恢复未完成账号切换…") { confirmRecoveryAction = .account }
                                .buttonStyle(.borderedProminent)
                                .tint(p.amber)
                                .disabled(switcher.busy)
                        }
                    }
                    .padding(12)
                    .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 9))
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(p.amber.opacity(0.28), lineWidth: 1))
                    .padding(.horizontal, 20).padding(.bottom, 12)
                }
                if let error = store.error {
                    InlineNotice(title: "暂时无法同步检测数据", detail: error,
                                 symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        .padding(.horizontal, 20).padding(.bottom, 12)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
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
                            network
                        case .events:
                            EventTimelinePage(store: store, p: p)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 24).padding(.bottom, 20)
                }
                footer
            }.background(p.background)
        }
        .navigationSplitViewStyle(.balanced)
        .navigationTitle("Agent Watch")
        .toolbar {
            MonitorRefreshToolbar(
                automatic: $store.automatic,
                refreshing: store.refreshing || store.switcher.readingEnvironment,
                p: p
            ) {
                if let refreshAction {
                    refreshAction()
                } else if store.page == .environment {
                    store.triggerFullEnvironmentScan()
                } else {
                    store.refresh(manual: true)
                }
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

    private func navRow(_ page: Page) -> some View {
        let selected = store.page.matchesSidebarItem(page)
        return Button { store.page = page } label: {
            HStack(spacing: 8) {
                Image(systemName: page.symbol)
                    .font(.system(size: 14, weight: .medium)).foregroundStyle(p.blue)
                    .frame(width: 18, height: 18).accessibilityHidden(true)
                Text(tr(page.sidebarTitle)).font(selected ? WatchTypography.bodyStrong : WatchTypography.body)
                    .lineLimit(1).minimumScaleFactor(0.85)
            }
            .foregroundStyle(p.text)
            .padding(.horizontal, 6).frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
            .background(selected ? p.color(0x3D5164, 0xE8EFF5) : .clear, in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).focused($focusedPage, equals: page)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
    }

    private var sidebar: some View {
        let effLang = displayPrefs.effectiveLanguage
        return VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 7) {
                    AnyunApexMark(size: 22, color: p.mint, ribbonColor: p.blue)
                    Text("Agent Watch").font(WatchTypography.section).lineLimit(1)
                    Spacer(minLength: 0)
                }
                Text(tr("Claude · ChatGPT / Codex 专属护航"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.82)
            }.padding(.horizontal, 15).padding(.top, 16).padding(.bottom, 15)
            List {
                Section {
                    ForEach(Page.primaryPages, id: \.self) { page in navRow(page) }
                } header: {
                    Text(tr("日常使用")).foregroundStyle(p.secondary)
                }
                Section {
                    ForEach(Page.monitorPages, id: \.self) { page in navRow(page) }
                } header: {
                    Text(tr("运行监控")).foregroundStyle(p.secondary)
                }
            }.listStyle(.sidebar).scrollContentBackground(.hidden)
            .onMoveCommand { direction in
                let pages = Page.orderedPages
                guard direction == .up || direction == .down,
                      let index = pages.firstIndex(where: { (focusedPage ?? store.page).matchesSidebarItem($0) }) else { return }
                let next = index + (direction == .down ? 1 : -1)
                guard pages.indices.contains(next) else { return }
                focusedPage = pages[next]
                store.page = pages[next]
            }
            VStack(alignment: .leading, spacing: 9) {
                Divider()
                HStack(spacing: 7) {
                    Circle().fill(store.live ? p.mint : p.amber).frame(width: 6, height: 6)
                    Text(tr(store.live ? (store.automatic ? "采集后台心跳正常" : "上次后台心跳正常") : store.snapshot == nil ? "等待后台心跳" : "后台心跳待核对"))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                HStack(spacing: 6) {
                    Text(appVersionLabel.isEmpty ? "Agent Watch" : appVersionLabel)
                        .font(WatchTypography.small)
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
                                    .font(.system(size: 11, weight: .medium))
                            }
                            Text(tr(store.checkingForUpdate ? "检查中…"
                                 : switcher.updateStatus?.isAvailable == true ? "有新版本" : "检查更新"))
                                .font(WatchTypography.small)
                        }
                        .foregroundStyle(switcher.updateStatus?.isAvailable == true ? p.blue : p.text)
                    }
                    .buttonStyle(.borderless)
                    .disabled(store.checkingForUpdate || switcher.busy || switcher.hasUnsavedSettings || switcher.isFixture)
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
                            .font(.system(size: 13))
                            .foregroundStyle(p.secondary)
                            .frame(width: 24, height: 22)
                    }
                    .buttonStyle(.borderless)
                    .help(tr("切换浅色与深色外观"))
                    .accessibilityLabel(tr("切换外观"))
                }
            }.padding(.horizontal, 15).padding(.bottom, 14)
        }
        .background(p.sidebar)
    }

    private var pageHeader: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text(tr(store.page.rawValue)).font(WatchTypography.pageTitle)
                Text(tr(pageCaption)).font(WatchTypography.body).foregroundStyle(p.secondary)
            }
            Spacer(minLength: 12)
        }.padding(.horizontal, 22).padding(.top, 20).padding(.bottom, 18)
    }
    private var pageCaption: String {
        store.page.caption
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
                Label(tr("自动检测与刷新已暂停"), systemImage: "pause.circle")
            }
            Spacer()
            pageSampleTime.monospacedDigit()
        }.font(WatchTypography.small).foregroundStyle(p.secondary)
            .padding(.horizontal, 24).frame(height: 31)
            .background(p.surface.opacity(0.5))
            .overlay(alignment: .top) { Rectangle().fill(p.border.opacity(0.55)).frame(height: 1) }
    }
    @ViewBuilder private var pageSampleTime: some View {
        switch store.page {
        case .environment:
            SampleTimestamp(source: store.switcher, label: "环境采样") { $0.currentEnvironment?.observed_at }
        case .switcher:
            SampleTimestamp(source: store.switcher, label: "启动条件采样") { $0.currentPolicyEvaluation?.observed_at }
        case .vpn, .protection:
            SampleTimestamp(source: store.switcher, label: "后台状态读取") { $0.background?.observed_at }
        case .network:
            let display = store.graphDisplay(for: store.networkSelection.product)
            Text(display.sample.map { tr(display.isHistorical ? "历史连接采样于 " : "连接采样于 ") + timeText($0.observedAt) } ?? tr("等待连接采样"))
        case .events:
            Text(store.snapshot.map { tr("后台快照 ") + timeText($0.capturedAt) } ?? tr("等待后台快照"))
        }
    }

    private var network: some View {
        let hasActiveFlows = !(store.proxy?.flows.isEmpty ?? true)
        return Group {
            if store.managedVpn.mode == .managed {
                Surface(p, padding: 12) {
                    HStack(spacing: 10) {
                        Image(systemName: "lock.shield.fill")
                            .foregroundStyle(p.mint)
                        Text("当前受控 AI 通道正运行于「独立内置 VPN 隧道」"
                             + (store.managedVpn.selectedNode.map { " · 节点：\($0.name)" } ?? ""))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                        Spacer()
                        PageLink(title: "前往 VPN 与节点切换", p: p) {
                            store.page = .vpn
                        }
                    }
                }
            }
            ConnectionGraphView(store: store, p: p)
            if hasActiveFlows {
                ConnectionInventoryView(store: store, p: p)
            }
            ProcessActivityPage(store: store, p: p, embedded: true)
            Surface(p) {
                DisclosureGroup(isExpanded: $showProxyDetails) {
                    VStack(alignment: .leading, spacing: 0) {
                        if let proxy = store.proxy {
                            DetailRow(title: "本机入口", value: proxy.endpoint, p: p, monospaced: true)
                            DetailRow(title: "监听进程", value: proxy.listenerPID.map { "PID \($0)" } ?? "待确认", p: p, monospaced: true)
                            DetailRow(title: "程序路径", value: proxy.listenerPath, p: p, monospaced: true)
                            DetailRow(title: "核对结果", value: proxy.entryReason, p: p)
                            Divider().padding(.vertical, 8)
                            DetailRow(title: "采样控制器模式", value: modeName(proxy.mode), p: p)
                            DetailRow(title: "海外AI 分组配置", value: proxy.selectedNode, p: p)
                            DetailRow(title: "GLOBAL 配置", value: proxy.globalNode, p: p)
                            DetailRow(title: "参照节点", value: proxy.expectedNode, p: p)
                            DetailRow(title: "参照方式", value: proxy.pinned ? "已保存到环境基线" : "随分组选择，尚未固定", p: p)
                            DetailRow(title: "入口覆盖", value: proxy.coversProxy ? "控制器已关联此入口" : "尚未确认", p: p)
                            DetailRow(title: "网络采样", value: timeText(proxy.observedAt, date: true), p: p, monospaced: true)
                        } else {
                            Text(store.proxyError ?? "等待有效的后台代理快照。").font(WatchTypography.body)
                                .foregroundStyle(p.secondary).padding(.vertical, 12)
                        }
                    }.padding(.top, 12)
                } label: {
                    SectionHeading(title: "代理与隧道参数详情", caption: "查看监听进程、入口地址与配置参考", p: p)
                }.disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
            }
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
                    .disabled(!initialization.entered || store.checkingForUpdate || store.switcher.busy || store.switcher.hasUnsavedSettings)
                }
                CommandGroup(replacing: .appSettings) {
                    Button(tr("保护与设置…")) {
                        UserDefaults.standard.set(Page.protection.rawValue, forKey: "selectedPage")
                        store.page = .protection
                        delegate.openMainWindow()
                    }
                    .keyboardShortcut(",", modifiers: .command)
                    .disabled(!initialization.entered)
                }
                CommandGroup(replacing: .newItem) {}
                CommandMenu(tr("页面")) {
                    ForEach(Array(Page.orderedPages.enumerated()), id: \.element) { index, page in
                        if index < 9 {
                            Button(tr(page.rawValue)) {
                                UserDefaults.standard.set(page.rawValue, forKey: "selectedPage")
                                store.page = page
                                delegate.openMainWindow()
                            }
                            .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                        } else {
                            Button(tr(page.rawValue)) {
                                UserDefaults.standard.set(page.rawValue, forKey: "selectedPage")
                                store.page = page
                                delegate.openMainWindow()
                            }
                        }
                    }.disabled(!initialization.entered)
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

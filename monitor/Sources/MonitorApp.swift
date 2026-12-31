import AppKit
import SwiftUI
import UserNotifications

struct MonitorView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject private var switcher: SwitcherStore
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared
    @ObservedObject private var themePrefs = WatchThemePreferences.shared
    let startMonitoring: Bool
    let restoresNavigation: Bool
    let refreshAction: (() -> Void)?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var sidebarNamespace
    @FocusState private var focusedPage: Page?
    @State private var sidebarVisibility: NavigationSplitViewVisibility = .all
    @State private var confirmRecoveryAction: GlobalRecoveryKind?

    private func canonicalDeckPage(for page: Page) -> Page {
        page == .events ? .network : page
    }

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

    private var p: Palette { themePrefs.palette }

    var body: some View {
        NavigationSplitView(columnVisibility: $sidebarVisibility) {
            sidebar.navigationSplitViewColumnWidth(min: 222, ideal: 236, max: 268)
        } detail: {
            VStack(spacing: 0) {
                let activeSlot = canonicalDeckPage(for: store.page)
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        detailBanners
                        deckPageContent(for: activeSlot)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 22)
                            .padding(.top, 14)
                            .padding(.bottom, 20)
                    }
                }
                .ignoresSafeArea(.container, edges: .top)
                .watchScrollEdgeEffect()
                .overlay(alignment: .topTrailing) {
                    BackgroundRefreshControl(
                        refreshing: store.refreshing || store.switcher.readingEnvironment
                    ) {
                        triggerUnifiedRefresh()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .keyboardShortcut("r", modifiers: .command)
                    .help(tr("立即重测并刷新当前状态（⌘R）"))
                    .padding(.top, 12)
                    .padding(.trailing, 20)
                }
                .id(displayPrefs.revision)
                .animation(nil, value: activeSlot)
                footer
            }
            .background(p.background)
        }
        .navigationSplitViewStyle(.balanced)
        .toolbar(removing: .title)
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .foregroundStyle(p.text)
        .tint(p.accentFill)
        .font(WatchTypography.body)
        .preferredColorScheme(themePrefs.preferredColorScheme)
        .frame(minWidth: 1000, minHeight: 680)
        .background(MainWindowLayoutNormalizer())
        .onAppear {
            if restoresNavigation {
                let raw = UserDefaults.standard.string(forKey: "selectedPage") ?? Page.environment.rawValue
                let initial = Page.restored(raw)
                if store.page != initial {
                    DispatchQueue.main.async {
                        if store.page != initial {
                            store.page = initial
                        }
                    }
                }
            }
            if startMonitoring {
                DispatchQueue.main.async {
                    store.start()
                }
            }
            Task { await store.refreshNotificationAccess() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.refreshRuntimeMismatchIfNeeded()
            Task { await store.refreshNotificationAccess() }
        }
        .onReceive(NotificationCenter.default.publisher(for: .watchNotificationPermissionChanged)) { _ in
            Task { await store.refreshNotificationAccess() }
        }
        .onChange(of: store.page) { _, page in
            DispatchQueue.main.async {
                NSApp.keyWindow?.makeFirstResponder(nil)
                NotificationCenter.default.post(name: .watchPageDidSwitch, object: page)
                refreshMountedPageOnReentry(page)
                if restoresNavigation {
                    UserDefaults.standard.set(page.rawValue, forKey: "selectedPage")
                }
            }
        }
        .sheet(isPresented: $store.showUpdateSheet) {
            AppUpdateCenterSheet(store: store, p: p)
                .watchDisplayEnvironment()
        }
        .alert(
            tr(confirmRecoveryAction == .update
                ? "恢复整包更新"
                : (confirmRecoveryAction == .account ? "恢复未完成账号切换" : "恢复未完成变更")),
            isPresented: Binding(get: { confirmRecoveryAction != nil }, set: { if !$0 { confirmRecoveryAction = nil } }),
            presenting: confirmRecoveryAction
        ) { kind in
            Button(tr("取消"), role: .cancel) { confirmRecoveryAction = nil }
            Button(
                tr(kind == .update
                    ? "恢复整包更新"
                    : (kind == .account ? "恢复账号切换" : "恢复记录中的变更"))
            ) {
                confirmRecoveryAction = nil
                Task {
                    switch kind {
                    case .update:
                        await switcher.perform(["update", "--recover", "--apply"])
                    case .account:
                        await switcher.perform(["account", "recover", "--apply"])
                        await switcher.refreshChatGPTAccounts()
                        await switcher.refreshAntigravityAccounts()
                    case .setup:
                        await switcher.perform(["setup", "recover", "--apply"])
                    }
                    await switcher.refreshBackground()
                }
            }
        } message: { kind in
            switch kind {
            case .update:
                Text(tr("将依据升级事务记录恢复应用与后台组件。"))
            case .account:
                Text(tr("将依据账号事务记录安全回滚或完成未结束的槽位切换，保留本地已登录凭据。"))
            case .setup:
                Text(tr("将按现有事务记录恢复仍匹配的设置、原配置与基线。"))
            }
        }
    }

    @ViewBuilder
    private var detailBanners: some View {
        if let mismatch = store.runtimeVersionMismatch {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(p.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("检测到新版本应用，需同步升级后台运行组件"))
                        .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                    Text(tr(store.runtimeSyncError ?? "\(mismatch.summary) 仅需一次管理员授权即可完成同步，原有账号与策略全部保留。"))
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
                        Text(tr(store.syncingRuntime ? "正在同步…" : "同步升级后台与网关"))
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(store.syncingRuntime)
            }
            .padding(11)
            .background(p.blue.opacity(p.dark ? 0.12 : 0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .padding(.horizontal, 22).padding(.top, 8)
        }

        if let available = switcher.updateStatus, available.isAvailable, !switcher.updateRecoveryRequired {
            let readyToRestart = store.isUpdateReadyToRestart
            let bannerTint = readyToRestart ? p.mint : p.blue
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: readyToRestart ? "checkmark.seal.fill" : "arrow.down.circle.fill")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(bannerTint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr(readyToRestart ? "新版本 \(available.versionLabel) 已下载校验完毕 · 等待重启生效" : "发现新版本 \(available.versionLabel)"))
                        .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                    Text(
                        tr(readyToRestart
                            ? "更新包已完成 RSA 签名与全文件哈希校验，账号与配置将 100% 保留；点击右侧按钮立即重启完成升级。"
                            : (available.message ?? "已完成签名校验，可原地升级并保留全部配置、账号与初始化状态（无需重新初始化）。"))
                    )
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                if readyToRestart {
                    Button(tr("查看更新内容")) {
                        store.showUpdateSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Button(tr("立即重启软件")) {
                        Task { await store.restartToApplyStagedUpdate() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .tint(p.accentFill)
                    .disabled(store.restartingForUpdate || switcher.busy || switcher.isFixture)
                } else {
                    Button(tr("查看更新说明与升级…")) {
                        store.showUpdateSheet = true
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(switcher.busy || switcher.isFixture)
                }
            }
            .padding(11)
            .background(bannerTint.opacity(p.dark ? 0.12 : 0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .padding(.horizontal, 22).padding(.top, 8)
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
                        tr(switcher.updateRecoveryRequired
                            ? "检测到未完成的应用升级事务"
                            : (switcher.setupRecoveryRequired
                                ? "检测到未完成的环境或后台变更事务"
                                : "检测到未完成的账号切换事务"))
                    )
                    .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                    Text(tr("新的写操作已暂停；点击右侧恢复按钮将按现有事务记录安全回滚或完成收敛，保留账号与外部修改。"))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                if switcher.setupRecoveryRequired {
                    Button(tr("恢复未完成变更…")) { confirmRecoveryAction = .setup }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .tint(p.amberFill)
                        .disabled(switcher.busy)
                }
                if switcher.updateRecoveryRequired {
                    Button(tr("恢复未完成升级…")) { confirmRecoveryAction = .update }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .tint(p.amberFill)
                        .disabled(switcher.busy)
                }
                if accountRecoveryRequired {
                    Button(tr("恢复未完成账号切换…")) { confirmRecoveryAction = .account }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .tint(p.amberFill)
                        .disabled(switcher.busy)
                }
            }
            .padding(11)
            .background(p.amber.opacity(p.dark ? 0.13 : 0.09), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .padding(.horizontal, 22).padding(.top, 8)
        }

        if let error = store.error {
            InlineNotice(title: "暂时无法同步检测数据", detail: error,
                         symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                .padding(.horizontal, 22).padding(.top, 8)
        }
    }

    @MainActor
    static func performUnifiedRefresh(store: MonitorStore) {
        let switcher = store.switcher
        if store.page == .environment {
            store.triggerFullEnvironmentScan()
        } else if store.page == .switcher {
            store.refresh(manual: false)
            if !switcher.readingEnvironment && !switcher.busy && !switcher.isFixture {
                Task { @MainActor in
                    async let claude: Void = switcher.refreshClaudeAccounts(maxAge: 0)
                    async let antigravity: Void = switcher.refreshAntigravityAccounts(maxAge: 0)
                    _ = await (claude, antigravity)
                }
            }
        } else {
            store.refresh(manual: true)
            if !switcher.readingEnvironment && !switcher.busy && !switcher.isFixture {
                Task { @MainActor in
                    await switcher.refreshBackground(maximumAge: 0)
                }
            }
        }
    }

    private func triggerUnifiedRefresh() {
        if let refreshAction {
            refreshAction()
        } else {
            Self.performUnifiedRefresh(store: store)
        }
    }

    @ViewBuilder
    private func deckPageContent(for slot: Page) -> some View {
        switch slot {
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
                    selectPage(.environment)
                }
            )
        case .protection:
            taskPage(.protection)
        case .network, .events:
            VStack(alignment: .leading, spacing: 10) {
                pageHeader
                RuntimeConnectionsAndEventsPage(
                    store: store,
                    p: p
                )
            }
        }
    }

    private func refreshMountedPageOnReentry(_ page: Page) {
        switch page {
        case .vpn:
            guard !switcher.isFixture else { return }
            Task { @MainActor in
                await store.managedVpn.refreshIfNeeded(maxAge: 5.0, yieldForTransition: true)
            }
        case .switcher:
            guard !switcher.isFixture else { return }
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 120_000_000)
                guard !Task.isCancelled else { return }
                async let claude: Void = switcher.refreshClaudeAccounts(maxAge: 10.0)
                async let chatgpt: Void = switcher.refreshChatGPTAccounts(maxAge: 10.0)
                async let antigravity: Void = switcher.refreshAntigravityAccounts(maxAge: 10.0)
                _ = await (claude, chatgpt, antigravity)
            }
        case .network, .events:
            store.synchronizeNetworkSelection()
        case .environment, .protection:
            break
        }
    }

    private func selectPage(_ target: Page) {
        guard store.page != target else { return }
        if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
            withAnimation(anim) {
                store.page = target
            }
        } else {
            store.page = target
        }
    }

    private func taskPage(_ section: SwitcherSection) -> some View {
        SwitcherPage(store: store.switcher, p: p, monitor: store, desktopPresence: store.desktopPresence,
                     section: section, navigate: { target in
            selectPage(target == .environment ? .environment : target == .accounts ? .switcher : .protection)
        }, openLeakCheck: { _ in
            store.panoramaFocus = .leaks
            selectPage(.environment)
        }, openNetwork: { prod in
            if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
                withAnimation(anim) {
                    store.showConnections(prod)
                }
            } else {
                store.showConnections(prod)
            }
        }, openIPScore: { ip in
            store.panoramaFocus = .ipIntel
            store.ipIntel.focusAndQuery(ip)
            selectPage(.environment)
        }, channelState: store.channelState(for:), leakChecks: store.leakChecks,
        ipIntel: store.ipIntel, finished: { selectPage(.environment) })
    }

    private func sidebarPill(for page: Page) -> (text: String, alertTint: Color?)? {
        switch page {
        case .environment:
            if let rows = switcher.currentEnvironment?.rows, !rows.isEmpty {
                let fails = rows.filter { $0.state == "fail" }.count
                let warns = rows.filter { $0.state == "warn" }.count
                if fails > 0 { return ("\(fails)", p.red) }
                if warns > 0 { return ("\(warns)", p.amber) }
                return nil
            }
            return nil
        case .switcher:
            if switcher.accounts?.recovery_required == true
                || switcher.chatGPTAccounts?.recovery_required == true {
                return ("!", p.amber)
            }
            let cSlot = (switcher.accounts?.legacy_conflict == nil && switcher.accounts?.active_unassigned == nil)
                ? (switcher.accounts?.effectiveCurrentSlot ?? "–") : "!"
            let gSlot = (switcher.chatGPTAccounts?.active_unassigned == nil)
                ? (switcher.chatGPTAccounts?.effectiveCurrentSlot ?? "–") : "!"
            let aSlot = (switcher.antigravityAccounts?.active_unassigned == nil)
                ? (switcher.antigravityAccounts?.activeSlotLetter ?? "–") : "!"
            let hasIssue = cSlot == "!" || gSlot == "!" || aSlot == "!"
            return ("\(cSlot)/\(gSlot)/\(aSlot)", hasIssue ? p.amber : nil)
        case .vpn:
            if store.managedVpn.mode == .managed {
                return ("内置", store.managedVpn.runtime?.state == "error" ? p.red : nil)
            }
            let rawName = (store.managedVpn.externalController?.client_label
                ?? store.proxy?.listenerPath
                ?? "").lowercased()
            let label: String
            if rawName.contains("flclash") {
                label = "FlClash"
            } else if rawName.contains("tag") {
                label = "TAG"
            } else if rawName.contains("mihomo") || rawName.contains("clash") {
                label = "Mihomo"
            } else {
                label = "外部"
            }
            let drifted = (store.vpnSupervision?.vpn_match?.state == "mismatched")
            return (label, drifted ? p.amber : nil)
        case .protection:
            if switcher.sessionDisplay.tone == "danger" {
                return ("已锁定", p.red)
            }
            return nil
        case .network, .events:
            let flows = store.proxy?.flows.count ?? 0
            return flows > 0 ? ("\(flows)", nil) : nil
        }
    }

    private func sidebarIconColor(for page: Page) -> Color {
        p.blue
    }

    private func navRow(_ page: Page) -> some View {
        let selected = store.page.matchesSidebarItem(page)
        let pill = sidebarPill(for: page)
        return Button { selectPage(page) } label: {
            HStack(spacing: 8) {
                Image(systemName: page.symbol)
                    .font(.system(size: 13.5, weight: selected ? .semibold : .medium))
                    .foregroundStyle(selected ? p.onAccent : sidebarIconColor(for: page))
                    .frame(width: 18, height: 18)
                    .accessibilityHidden(true)
                Text(tr(page.sidebarTitle))
                    .font(selected ? WatchTypography.bodyStrong : WatchTypography.body)
                    .foregroundStyle(selected ? p.onAccent : p.text)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if let pill {
                    Text(tr(pill.text))
                        .font(pill.alertTint == nil ? WatchTypography.small : WatchTypography.smallStrong)
                        .monospacedDigit()
                        .contentTransition(.numericText())
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(selected ? p.onAccent.opacity(0.95) : (pill.alertTint ?? p.secondary))
                        .padding(.horizontal, pill.alertTint == nil ? 0 : 6.5)
                        .padding(.vertical, pill.alertTint == nil ? 0 : 2)
                        .background(
                            selected
                                ? (pill.alertTint == nil ? Color.clear : p.onAccent.opacity(0.22))
                                : (pill.alertTint.map { $0.opacity(0.15) } ?? Color.clear),
                            in: Capsule()
                        )
                }
            }
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
            .contentShape(Capsule())
        }
        .buttonStyle(WatchSidebarRowStyle(selected: selected, p: p, namespace: sidebarNamespace))
        .focused($focusedPage, equals: page)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var sidebar: some View {
        let effLang = displayPrefs.effectiveLanguage
        return VStack(spacing: 0) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [p.accentGradientStart, p.accentGradientEnd],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 29, height: 29)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(.white.opacity(0.28), lineWidth: 0.9)
                        )
                        .shadow(color: p.accentGradientStart.opacity(p.dark ? 0.35 : 0.22), radius: 4, x: 0, y: 2)
                    AnyunApexMark(size: 17, color: .white, ribbonColor: .white.opacity(0.95))
                }
                VStack(alignment: .leading, spacing: 1.5) {
                    Text("Agent Watch")
                        .font(WatchTypography.section)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                    Text("Claude · Codex · AGY")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 12)

            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr("工作区"))
                            .font(WatchTypography.smallStrong)
                            .foregroundStyle(p.tertiary)
                            .padding(.horizontal, 10)
                            .padding(.bottom, 2)
                        ForEach([Page.environment, .switcher, .vpn, .network], id: \.self) { page in
                            navRow(page)
                        }
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr("系统控制"))
                            .font(WatchTypography.smallStrong)
                            .foregroundStyle(p.tertiary)
                            .padding(.horizontal, 10)
                            .padding(.bottom, 2)
                        navRow(.protection)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
            }
            .onMoveCommand { direction in
                let pages: [Page] = [.environment, .switcher, .vpn, .network, .protection]
                guard direction == .up || direction == .down,
                      let index = pages.firstIndex(where: { (focusedPage ?? store.page).matchesSidebarItem($0) }) else { return }
                let next = index + (direction == .down ? 1 : -1)
                guard pages.indices.contains(next) else { return }
                focusedPage = pages[next]
                selectPage(pages[next])
            }

            VStack(alignment: .leading, spacing: 8) {
                Divider()
                let guardPaused = switcher.isSavedGuardPaused
                let pfArmed = store.snapshot?.pfKernelStatus?.armed == true
                let guardHealthy = switcher.background?.services.first(where: { $0.id == "guard" })?.healthy == true || pfArmed
                let statusTint: Color = !store.live ? p.amber : (guardPaused ? p.amber : (guardHealthy ? p.mintIndicator : p.amber))
                let statusText: String = !store.live
                    ? (store.snapshot == nil ? "等待后台心跳" : "后台心跳待核对")
                    : (guardPaused ? "服务在线 · 保护已暂停" : (guardHealthy ? "守护心跳正常" : "守护待核验"))
                let pfLabel = guardPaused ? "已暂停解除" : (store.live && (pfArmed || guardHealthy) ? "保护就绪" : "待核对")
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        Circle().fill(statusTint).frame(width: 6.5, height: 6.5)
                        Text(tr(statusText))
                            .font(WatchTypography.smallStrong)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                        Spacer(minLength: 0)
                    }
                    GeometryReader { geo in
                        let w = max(geo.size.width, 1)
                        let h = max(geo.size.height, 1)
                        let mid = h * 0.52
                        let amp = h * (store.live && !guardPaused ? 0.34 : 0.08)
                        Path { path in
                            path.move(to: CGPoint(x: 0, y: mid))
                            path.addLine(to: CGPoint(x: w * 0.14, y: mid))
                            path.addLine(to: CGPoint(x: w * 0.21, y: mid - amp * 0.55))
                            path.addLine(to: CGPoint(x: w * 0.27, y: mid + amp * 0.65))
                            path.addLine(to: CGPoint(x: w * 0.33, y: mid))
                            path.addLine(to: CGPoint(x: w * 0.46, y: mid))
                            path.addLine(to: CGPoint(x: w * 0.52, y: mid - amp))
                            path.addLine(to: CGPoint(x: w * 0.59, y: mid + amp))
                            path.addLine(to: CGPoint(x: w * 0.66, y: mid))
                            path.addLine(to: CGPoint(x: w * 0.78, y: mid))
                            path.addLine(to: CGPoint(x: w * 0.83, y: mid - amp * 0.42))
                            path.addLine(to: CGPoint(x: w * 0.89, y: mid + amp * 0.42))
                            path.addLine(to: CGPoint(x: w, y: mid))
                        }
                        .stroke(statusTint.opacity(store.live ? 0.9 : 0.6), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
                    }
                    .frame(height: 20)
                    HStack(spacing: 4) {
                        Text(tr("PF 双锚点"))
                            .font(WatchTypography.custom(10, weight: .medium))
                            .foregroundStyle(p.tertiary)
                        Spacer(minLength: 4)
                        Text(tr(pfLabel))
                            .font(WatchTypography.custom(10, weight: .semibold))
                            .foregroundStyle(statusTint)
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 8)
                .background(p.surface.opacity(p.dark ? 0.7 : 0.88), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(p.border, lineWidth: 0.7))
                HStack(spacing: 6) {
                    Text(appVersionLabel.isEmpty ? "Agent Watch" : appVersionLabel)
                        .font(WatchTypography.small)
                        .monospacedDigit()
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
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
                                .lineLimit(1)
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
                            Toggle(
                                isOn: Binding(
                                    get: { displayPrefs.language == lang },
                                    set: { _ in displayPrefs.language = lang }
                                )
                            ) {
                                Text(lang.menuTitle(currentEffective: effLang))
                            }
                        }
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "globe")
                                .font(.system(size: 11.5, weight: .medium))
                            Text(displayPrefs.selectorBadgeLabel)
                                .font(WatchTypography.small)
                                .lineLimit(1)
                        }
                        .foregroundStyle(p.secondary)
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .help(tr("切换界面显示语言（实时生效）"))

                    Spacer(minLength: 2)

                    Button { themePrefs.cycleAppearanceMode() } label: {
                        HStack(spacing: 4) {
                            Image(systemName: themePrefs.appearanceMode.symbol)
                                .font(.system(size: 11.5, weight: .medium))
                            Text(tr(themePrefs.appearanceMode.shortTitle))
                                .font(WatchTypography.small)
                                .lineLimit(1)
                        }
                        .foregroundStyle(p.secondary)
                    }
                    .buttonStyle(.borderless)
                    .help(tr(themePrefs.appearanceMode.title))
                    .accessibilityLabel(tr("切换外观"))
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 4)
            .padding(.bottom, 12)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var pageHeader: some View {
        let showingEvents = store.page == .events || store.networkSubtab == .events
        return VStack(alignment: .leading, spacing: 4) {
            Text(tr(Page.network.sidebarTitle))
                .font(WatchTypography.pageTitle)
                .accessibilityAddTraits(.isHeader)
            Text(tr(showingEvents ? Page.events.caption : Page.network.caption))
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var footer: some View {
        HStack(spacing: 10) {
            HStack(spacing: 5) {
                AnyunApexMark(size: 12, color: p.secondary.opacity(0.85), ribbonColor: p.secondary.opacity(0.55))
                Text("© 2026 Anyun")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            if store.error != nil {
                Text("·").foregroundStyle(p.border)
                Label(tr("本次同步未完成"), systemImage: "exclamationmark.triangle").foregroundStyle(p.amber)
            }
            Spacer()
            pageSampleTime.monospacedDigit()
        }
        .font(WatchTypography.small)
        .foregroundStyle(p.secondary)
        .padding(.horizontal, 18)
        .frame(height: 28)
        .background(p.background)
        .overlay(alignment: .top) { Rectangle().fill(p.border).frame(height: 0.5) }
    }

    @ViewBuilder private var pageSampleTime: some View {
        switch store.page {
        case .environment:
            SampleTimestamp(source: store.switcher, readyText: tr("环境采样"), waitingText: tr("等待环境采样")) { $0.currentEnvironment?.observed_at }
        case .switcher:
            SampleTimestamp(source: store.switcher, readyText: tr("门禁采样"), waitingText: tr("等待门禁采样")) { $0.currentPolicyEvaluation?.observed_at }
        case .vpn, .protection:
            SampleTimestamp(source: store.switcher, readyText: tr("守护状态"), waitingText: tr("等待守护状态")) { $0.background?.observed_at }
        case .network, .events:
            if store.page == .events || store.networkSubtab == .events {
                SampleTimestamp(source: store.sampleClock, readyText: tr("后台快照"), waitingText: tr("等待后台快照")) { $0.snapshotCapturedAt }
            } else {
                let display = store.graphDisplay(for: store.networkSelection.product)
                NetworkSampleTimestamp(
                    sampleClock: store.sampleClock,
                    fallbackObservedAt: display.sample?.observedAt,
                    historical: display.isHistorical
                )
            }
        }
    }
}

private struct NetworkSampleTimestamp: View {
    @ObservedObject var sampleClock: MonitorSampleClock
    let fallbackObservedAt: Double?
    let historical: Bool

    var body: some View {
        let stamp = historical ? fallbackObservedAt : (sampleClock.proxyObservedAt ?? fallbackObservedAt)
        Text(stamp.map { tr(historical ? "历史连接采样 " : "实时连接采样 ") + timeText($0) } ?? tr("等待连接采样"))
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
    let readyText: String
    let waitingText: String
    let timestamp: (Source) -> Double?

    var body: some View {
        Text(timestamp(source).flatMap { $0.isFinite && $0 > 0 ? readyText + " " + timeText($0) : nil } ?? waitingText)
    }
}

private enum WatchTimeFormatters {
    static let timeOnly: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    static let dateTime: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "MM-dd HH:mm:ss"
        return formatter
    }()
}

func timeText(_ epoch: Double, date: Bool = false) -> String {
    let formatter = date ? WatchTimeFormatters.dateTime : WatchTimeFormatters.timeOnly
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
        WatchThemePreferences.shared.applyToNSApp()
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

struct MainWindowLayoutNormalizer: NSViewRepresentable {
    func makeNSView(context: Context) -> WindowLayoutProbeView {
        WindowLayoutProbeView()
    }
    func updateNSView(_ nsView: WindowLayoutProbeView, context: Context) {}

    final class WindowLayoutProbeView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            scheduleNormalize(for: window, delay: 0.0)
            scheduleNormalize(for: window, delay: 0.08)
        }

        private static func applyBorderlessTitlebar(to window: NSWindow) {
            if window.isRestorable { window.isRestorable = false }
            if window.tabbingMode != .disallowed { window.tabbingMode = .disallowed }
            if window.titleVisibility != .hidden { window.titleVisibility = .hidden }
            if !window.titlebarAppearsTransparent { window.titlebarAppearsTransparent = true }
            if window.titlebarSeparatorStyle != .none { window.titlebarSeparatorStyle = .none }
        }

        private func scheduleNormalize(for window: NSWindow, delay: TimeInterval) {
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self, weak window] in
                guard let self, let window else { return }
                self.normalize(window: window)
            }
        }

        private func normalize(window: NSWindow) {
            guard !window.inLiveResize else { return }
            Self.applyBorderlessTitlebar(to: window)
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
            .watchDisplayEnvironment(resetIdentity: false)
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
                            string: tr("Claude · ChatGPT / Codex · Antigravity 专属护航"),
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
                    let orderedMenuPages: [Page] = [.environment, .switcher, .vpn, .network, .protection]
                    ForEach(Array(orderedMenuPages.enumerated()), id: \.element) { index, page in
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
                    Divider()
                    Button(tr("刷新状态")) {
                        MonitorView.performUnifiedRefresh(store: store)
                    }
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(!initialization.entered || store.refreshing || store.switcher.readingEnvironment)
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
        disableWindowStateRestoration()
        WatchDisplayPreferences.syncLaunchLanguageDefaults()
        AgentWatchApp.main()
    }
}
#endif

import AppKit
import Combine
import SwiftUI

/// Visual badge tone projected strictly from authoritative store state.
enum TrayIconStatus: Equatable {
    case idle
    case safe
    case warning
    case danger

    var dotColor: NSColor? {
        switch self {
        case .idle: return nil
        case .safe: return NSColor(srgbRed: 0.133, green: 0.773, blue: 0.369, alpha: 1.0)
        case .warning: return NSColor(srgbRed: 0.961, green: 0.620, blue: 0.043, alpha: 1.0)
        case .danger: return NSColor(srgbRed: 0.937, green: 0.267, blue: 0.267, alpha: 1.0)
        }
    }
}

/// CoreGraphics renderer for the custom "Hex Agent Core" macOS menu bar icon
/// (18x18 pt Retina vector: hexagonal Seatbelt boundary + four-point AI core,
/// with an optional status indicator dot cut cleanly into the bottom-right).
///
/// Relies on AppKit's native `NSImage(size:flipped:drawingHandler:)` appearance
/// resolution rather than KVO-observing `button.effectiveAppearance`, which
/// triggers an infinite `_updateReplicants` redraw loop on multi-display macOS.
enum StatusBarIconRenderer {
    static func render(status: TrayIconStatus) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size, flipped: true) { _ in
            let strokeColor: NSColor = (status == .idle) ? .black : .labelColor
            let hex = NSBezierPath()
            hex.move(to: NSPoint(x: 9.0, y: 1.8))
            hex.line(to: NSPoint(x: 15.2, y: 5.4))
            hex.line(to: NSPoint(x: 15.2, y: 12.6))
            hex.line(to: NSPoint(x: 9.0, y: 16.2))
            hex.line(to: NSPoint(x: 2.8, y: 12.6))
            hex.line(to: NSPoint(x: 2.8, y: 5.4))
            hex.close()
            hex.lineWidth = 1.65
            hex.lineJoinStyle = .round
            hex.lineCapStyle = .round
            strokeColor.setStroke()
            hex.stroke()

            let star = NSBezierPath()
            star.move(to: NSPoint(x: 9.0, y: 5.3))
            star.line(to: NSPoint(x: 10.0, y: 8.0))
            star.line(to: NSPoint(x: 12.7, y: 9.0))
            star.line(to: NSPoint(x: 10.0, y: 10.0))
            star.line(to: NSPoint(x: 9.0, y: 12.7))
            star.line(to: NSPoint(x: 8.0, y: 10.0))
            star.line(to: NSPoint(x: 5.3, y: 9.0))
            star.line(to: NSPoint(x: 8.0, y: 8.0))
            star.close()
            strokeColor.setFill()
            star.fill()

            if let dot = status.dotColor, let ctx = NSGraphicsContext.current?.cgContext {
                // Punch a crisp transparent halo so the status dot never muddies
                // against the hexagon corner on either light or dark menu bars.
                ctx.saveGState()
                ctx.setBlendMode(.clear)
                ctx.fillEllipse(in: CGRect(x: 11.7, y: 11.7, width: 6.2, height: 6.2))
                ctx.restoreGState()

                dot.setFill()
                NSBezierPath(ovalIn: NSRect(x: 12.6, y: 12.6, width: 4.4, height: 4.4)).fill()
            }
            return true
        }
        // Monochrome standby uses native macOS template tinting; colored badges
        // resolve `NSColor.labelColor` per-display inside `drawingHandler`.
        image.isTemplate = (status == .idle)
        image.accessibilityDescription = "Agent Watch"
        return image
    }
}

/// Live UI state owned by `StatusBarController` so the SwiftUI popover reacts
/// immediately to window visibility changes, manual refresh, and IP copy feedback.
@MainActor
final class StatusBarPopoverState: ObservableObject {
    @Published var isShown: Bool = false
    @Published var isMainWindowVisible: Bool = false
    @Published var manualRefreshInFlight: Bool = false
    @Published var refreshJustCompleted: Bool = false
    @Published var copiedEgressIP: String? = nil
}

private final class PopoverFirstMouseHostingController<Content: View>: NSHostingController<Content> {
    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeKey()
    }
}

/// Menu-bar presence for Agent Watch. Left-click opens a live SwiftUI status
/// popover; right-click opens a compact native menu. Closing the main window
/// folds it into the menu bar while background supervision continues.
@MainActor
final class StatusBarController: NSObject, NSWindowDelegate, NSPopoverDelegate {
    private let item: NSStatusItem
    private let popover = NSPopover()
    private let popoverState = StatusBarPopoverState()
    private var quitting = false
    private weak var store: MonitorStore?
    private weak var initialization: FirstRunInitialization?
    private var subscriptions = Set<AnyCancellable>()
    private var currentIconStatus: TrayIconStatus = .idle
    private var globalClickMonitor: Any?
    private var localEventMonitor: Any?
    private var refreshFeedbackResetTask: Task<Void, Never>?
    private var copyFeedbackResetTask: Task<Void, Never>?
    var openMainWindowScene: (() -> Void)?
    private var popoverOpenMainWindowFallback: (() -> Void)?

    override init() {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        super.init()
        popover.behavior = .transient
        popover.animates = true
        popover.delegate = self
        syncPopoverAppearance()
        if let button = item.button {
            button.image = StatusBarIconRenderer.render(status: .idle)
            button.toolTip = tr("Agent Watch · 正在读取后台状态（左键详情卡片，右键菜单）")
            button.target = self
            button.action = #selector(statusItemClicked)
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleWindowKey(_:)),
            name: NSWindow.didBecomeKeyNotification, object: nil)
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleWindowKey(_:)),
            name: NSWindow.didBecomeMainNotification, object: nil)
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleWindowVisibilityChanged(_:)),
            name: NSWindow.didMiniaturizeNotification, object: nil)
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleWindowVisibilityChanged(_:)),
            name: NSWindow.didDeminiaturizeNotification, object: nil)
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleWindowVisibilityChanged(_:)),
            name: NSWindow.didChangeOcclusionStateNotification, object: nil)
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleWindowWillClose(_:)),
            name: NSWindow.willCloseNotification, object: nil)
        NotificationCenter.default.addObserver(
            self, selector: #selector(handleAppResignActive(_:)),
            name: NSApplication.didResignActiveNotification, object: nil)
        adoptWindows()
        syncMainWindowVisibility()
    }

    deinit {
        if let globalClickMonitor { NSEvent.removeMonitor(globalClickMonitor) }
        if let localEventMonitor { NSEvent.removeMonitor(localEventMonitor) }
        NotificationCenter.default.removeObserver(self)
    }

    /// Connects the tray icon and popover to the single authoritative SwiftUI stores.
    func bind(store: MonitorStore, initialization: FirstRunInitialization) {
        self.store = store
        self.initialization = initialization
        subscriptions.removeAll()

        popoverState.isMainWindowVisible = Self.mainWindowVisible()
        let content = StatusBarPopoverView(
            store: store,
            switcher: store.switcher,
            initialization: initialization,
            popoverState: popoverState,
            onOpenPage: { [weak self] page in self?.openPage(page) },
            onOpenEgress: { [weak self] ip in self?.openEgressIPIntel(ip) },
            onCopyEgressIP: { [weak self] ip in self?.copyEgressIP(ip) },
            onOpenHeartbeat: { [weak self] in self?.openHeartbeatDestination() },
            onOpenProduct: { [weak self] product in self?.openProductSmart(product) },
            onOpenProductAccounts: { [weak self] product in
                UserDefaults.standard.set(product.workspaceTabRawValue, forKey: "accountsWorkspacePlatformTab")
                self?.openPage(.switcher)
            },
            onOpenUpdateCenter: { [weak self] in self?.openUpdateCenter() },
            onToggleWindow: { [weak self] in self?.toggleMainWindowFromPopover() },
            onRefresh: { [weak self] in self?.refreshNow() },
            onQuit: { [weak self] in self?.quitFromMenu() },
            onRegisterOpenWindow: { [weak self] action in
                self?.popoverOpenMainWindowFallback = action
            }
        )
        .watchDisplayEnvironment(resetIdentity: false)
        let hosting = PopoverFirstMouseHostingController(rootView: content)
        hosting.sizingOptions = .preferredContentSize
        popover.contentViewController = hosting

        // Re-evaluate tray badge & tooltip once per coalesced batch whenever authoritative store facts change.
        let statusTriggers: [AnyPublisher<Void, Never>] = [
            store.$snapshot.map { _ in () }.eraseToAnyPublisher(),
            store.$error.map { _ in () }.eraseToAnyPublisher(),
            store.switcher.$background.map { _ in () }.eraseToAnyPublisher(),
            store.switcher.$currentEnvironment.map { _ in () }.eraseToAnyPublisher(),
            store.switcher.$backgroundError.map { _ in () }.eraseToAnyPublisher(),
            store.switcher.$updateStatus.map { _ in () }.eraseToAnyPublisher(),
            store.$channelSubscription.map { _ in () }.eraseToAnyPublisher(),
            store.managedVpn.$mode.map { _ in () }.eraseToAnyPublisher(),
            store.managedVpn.$runtime.map { _ in () }.eraseToAnyPublisher(),
            WatchDisplayPreferences.shared.$revision.map { _ in () }.eraseToAnyPublisher()
        ]
        Publishers.MergeMany(statusTriggers)
            .debounce(for: .milliseconds(50), scheduler: DispatchQueue.main)
            .sink { [weak self] _ in self?.syncTrayStatus() }
            .store(in: &subscriptions)
        WatchThemePreferences.shared.$appearanceMode.sink { [weak self] _ in
            DispatchQueue.main.async { self?.syncPopoverAppearance() }
        }.store(in: &subscriptions)

        syncPopoverAppearance()
        syncTrayStatus()
    }

    static func resolveActiveEgress(store: MonitorStore) -> EgressReference? {
        if store.managedVpn.mode == .managed && store.managedVpn.runtime?.state != "running" {
            return nil
        }
        if let live = store.liveEgress {
            let ip = live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
            if !ip.isEmpty {
                return EgressReference(
                    ip: ip,
                    country: live.country,
                    timezone: nil,
                    checked_at: live.observed_at,
                    observed_at: live.observed_at,
                    context: live.context_id,
                    context_id: live.context_id
                )
            }
        }
        if !store.switcher.currentEnvironmentIsHistorical,
           let envRef = store.switcher.currentEnvironment?.egress_reference,
           let ip = envRef.ip, !ip.isEmpty {
            return envRef
        }
        if !store.live {
            return nil
        }
        return resolveActiveEgress(store.switcher)
    }

    static func resolveActiveEgress(_ switcher: SwitcherStore) -> EgressReference? {
        let candidates: [EgressReference?] = [
            switcher.currentEnvironment?.egress_reference,
            switcher.audit?.egress_reference,
            switcher.background?.session_guard?.current,
            switcher.background?.egress_reference,
        ]
        for candidate in candidates {
            if let ref = candidate, let ip = ref.ip, !ip.isEmpty {
                return ref
            }
        }
        return nil
    }

    private func computeIconStatus() -> (TrayIconStatus, String) {
        guard let store else {
            return (.idle, tr("Agent Watch（左键详情卡片，右键菜单）"))
        }
        let session = store.switcher.sessionDisplay
        let anyBlockedOrFailed = MonitoredProduct.allCases.contains { product in
            guard let channel = store.channelState(for: product) else { return false }
            let procCount = store.snapshot?.processes.filter { $0.product == product }.count ?? 0
            let hasActiveSession = channel.session_id?.isEmpty == false
            guard procCount > 0 || hasActiveSession else { return false }
            if channel.reason_code == "idle_no_process" { return false }
            return channel.display_state == .blocked || channel.display_state == .failed
        }
        let anyForwarding = MonitoredProduct.allCases.contains { product in
            let procCount = store.snapshot?.processes.filter { $0.product == product }.count ?? 0
            return procCount > 0 && store.channelState(for: product)?.display_state == .forwarding
        }
        let updateAvailable = store.switcher.updateStatus?.isAvailable == true

        let badge: TrayIconStatus
        if session.tone == "danger" || anyBlockedOrFailed {
            badge = .danger
        } else if session.tone == "warning"
            || store.error != nil
            || (!store.live && store.snapshot != nil)
            || store.proxy?.selectionDiffers == true
            || updateAvailable {
            badge = .warning
        } else if session.tone == "success" || (store.live && anyForwarding) {
            badge = .safe
        } else {
            badge = .idle
        }

        var parts = ["Agent Watch · \(tr(session.title))"]
        if let ip = Self.resolveActiveEgress(store: store)?.ip {
            parts.append("\(tr("出口")) \(ip)")
        }
        if updateAvailable, let label = store.switcher.updateStatus?.versionLabel, !label.isEmpty {
            parts.append("\(tr("有新版")) \(label)")
        }
        parts.append(tr("左键详情 / 右键菜单"))
        return (badge, parts.joined(separator: " · "))
    }

    private func syncTrayStatus() {
        let (status, tooltip) = computeIconStatus()
        item.button?.toolTip = tooltip
        if status != currentIconStatus {
            currentIconStatus = status
            redrawIcon()
        }
    }

    private func redrawIcon() {
        guard let button = item.button else { return }
        button.image = StatusBarIconRenderer.render(status: currentIconStatus)
    }

    // MARK: window adoption

    /// Identifies the single-instance SwiftUI `Window("Agent Watch", id: "main")`
    /// while remaining compatible with legacy titled main windows and filtering out
    /// panels, sheets, offscreen sampling hosts, and menu bar popover windows.
    static func isMainWindow(_ window: NSWindow) -> Bool {
        guard !(window is NSPanel), window.sheetParent == nil else { return false }
        if let rawID = window.identifier?.rawValue,
           (rawID == "main" || rawID.hasPrefix("main-AppWindow")) {
            return true
        }
        let typeName = NSStringFromClass(type(of: window))
        if typeName.contains("Popover") || typeName.contains("StatusBar") || typeName.contains("MenuBar") {
            return false
        }
        return window.canBecomeMain && window.frame.width > 100
    }

    static func mainWindowVisible() -> Bool {
        NSApp.windows.contains { Self.isMainWindow($0) && $0.isVisible && !$0.isMiniaturized }
    }

    @objc private func handleWindowKey(_ note: Notification) {
        if let window = note.object as? NSWindow {
            adopt(window)
        }
        syncMainWindowVisibility()
    }

    @objc private func handleWindowVisibilityChanged(_ note: Notification) {
        syncMainWindowVisibility()
    }

    @objc private func handleWindowWillClose(_ note: Notification) {
        DispatchQueue.main.async { [weak self] in
            self?.syncMainWindowVisibility()
        }
    }

    private func syncMainWindowVisibility() {
        let visible = Self.mainWindowVisible()
        if popoverState.isMainWindowVisible != visible {
            popoverState.isMainWindowVisible = visible
            store?.noteMainWindowVisibilityChanged(visible)
        }
    }

    private func adoptWindows() {
        for window in NSApp.windows { adopt(window) }
    }

    private func adopt(_ window: NSWindow) {
        guard Self.isMainWindow(window) else { return }
        if window.delegate == nil {
            window.delegate = self
        }
        window.isRestorable = false
        window.tabbingMode = .disallowed
        if let closeButton = window.standardWindowButton(.closeButton),
           closeButton.target !== self {
            closeButton.target = self
            closeButton.action = #selector(handleMainWindowCloseButton(_:))
        }
        if window.isMiniaturized {
            window.deminiaturize(nil)
            window.orderOut(nil)
        }
    }

    @objc private func handleMainWindowCloseButton(_ sender: NSButton) {
        guard let window = sender.window else { return }
        if quitting || !Self.isMainWindow(window) {
            window.close()
            return
        }
        if window.attachedSheet != nil {
            return
        }
        window.orderOut(nil)
        syncMainWindowVisibility()
    }

    // MARK: status item interactions

    @objc private func statusItemClicked() {
        guard let event = NSApp.currentEvent else { return }
        let isSecondary = event.type == .rightMouseUp
            || (event.type == .leftMouseUp && event.modifierFlags.contains(.control))
        if isSecondary {
            closePopover()
            buildMenu().popUp(positioning: nil, at: .zero, in: item.button)
        } else {
            togglePopover()
        }
    }

    private func togglePopover() {
        guard let button = item.button else { return }
        if popover.isShown {
            closePopover()
            return
        }
        guard popover.contentViewController != nil else {
            if Self.mainWindowVisible() { hideMainWindow() } else { showMainWindow() }
            return
        }
        syncMainWindowVisibility()
        if !NSApp.isActive {
            NSApp.activate(ignoringOtherApps: true)
        }
        syncPopoverAppearance()
        if !popoverState.isShown {
            popoverState.isShown = true
        }
        store?.setMenuBarPopoverShown(true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
        DispatchQueue.main.async { [weak self] in
            guard let self, self.popover.isShown else { return }
            self.popover.contentViewController?.view.window?.makeKey()
        }
        installDismissMonitors()
    }

    private func closePopover() {
        removeDismissMonitors()
        if popoverState.isShown {
            popoverState.isShown = false
        }
        store?.setMenuBarPopoverShown(false)
        if popover.isShown {
            popover.performClose(nil)
        }
    }

    func popoverDidClose(_ notification: Notification) {
        removeDismissMonitors()
        if popoverState.isShown {
            popoverState.isShown = false
        }
        store?.setMenuBarPopoverShown(false)
    }

    @objc private func handleAppResignActive(_ note: Notification) {
        closePopover()
    }

    private func syncPopoverAppearance() {
        switch WatchThemePreferences.shared.appearanceMode {
        case .system:
            popover.appearance = nil
        case .light:
            popover.appearance = NSAppearance(named: .aqua)
        case .dark:
            popover.appearance = NSAppearance(named: .darkAqua)
        }
    }

    private func installDismissMonitors() {
        removeDismissMonitors()
        globalClickMonitor = NSEvent.addGlobalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.closePopover()
            }
        }
        localEventMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown, .keyDown]
        ) { [weak self] event in
            guard let self, self.popover.isShown else { return event }
            if event.type == .keyDown, event.keyCode == 53 {
                self.closePopover()
                return nil
            }
            if event.type != .keyDown {
                let popoverWindow = self.popover.contentViewController?.view.window
                let statusButtonWindow = self.item.button?.window
                if event.window === popoverWindow, popoverWindow?.isKeyWindow == false {
                    popoverWindow?.makeKey()
                } else if event.window !== popoverWindow && event.window !== statusButtonWindow {
                    self.closePopover()
                }
            }
            return event
        }
    }

    private func removeDismissMonitors() {
        if let globalClickMonitor {
            NSEvent.removeMonitor(globalClickMonitor)
            self.globalClickMonitor = nil
        }
        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }
    }

    private func openPage(_ page: Page) {
        closePopover()
        if let store, initialization?.entered == true {
            if page == .environment {
                store.panoramaFocus = .all
            }
            UserDefaults.standard.set(page.rawValue, forKey: "selectedPage")
            store.page = page
        }
        showMainWindow()
    }

    private func openEgressIPIntel(_ ip: String?) {
        closePopover()
        if let store, initialization?.entered == true {
            if let ip, !ip.isEmpty {
                store.panoramaFocus = .ipIntel
                store.ipIntel.focusAndQuery(ip)
            } else {
                store.panoramaFocus = .all
            }
            UserDefaults.standard.set(Page.environment.rawValue, forKey: "selectedPage")
            store.page = .environment
        }
        showMainWindow()
    }

    private func copyEgressIP(_ ip: String) {
        guard !ip.isEmpty else { return }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(ip, forType: .string)
        popoverState.copiedEgressIP = ip
        copyFeedbackResetTask?.cancel()
        copyFeedbackResetTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            guard !Task.isCancelled else { return }
            if self?.popoverState.copiedEgressIP == ip {
                self?.popoverState.copiedEgressIP = nil
            }
        }
    }

    private func openHeartbeatDestination() {
        guard let store else {
            showMainWindow()
            return
        }
        let hasIssue = store.error != nil || (!store.live && store.snapshot != nil)
        openPage(hasIssue ? .events : .network)
    }

    private func openProductSmart(_ product: MonitoredProduct) {
        closePopover()
        if let store, initialization?.entered == true {
            let procCount = store.snapshot?.processes.filter { $0.product == product }.count ?? 0
            let channel = store.channelState(for: product)
            let hasActiveSession = channel?.session_id?.isEmpty == false && channel?.reason_code != "idle_no_process"
            let hasChannelAnomaly = (channel?.display_state == .blocked || channel?.display_state == .failed)
                && (procCount > 0 || hasActiveSession)
            if procCount > 0 || hasChannelAnomaly {
                UserDefaults.standard.set(Page.network.rawValue, forKey: "selectedPage")
                store.showConnections(product)
            } else {
                UserDefaults.standard.set(Page.switcher.rawValue, forKey: "selectedPage")
                store.page = .switcher
            }
        }
        showMainWindow()
    }

    private func openUpdateCenter() {
        closePopover()
        let wasVisible = Self.mainWindowVisible()
        showMainWindow()
        if let store, initialization?.entered == true {
            if store.switcher.updateStatus?.isAvailable == true {
                if wasVisible || Self.mainWindowVisible() {
                    store.showUpdateSheet = true
                } else {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
                        store.showUpdateSheet = true
                    }
                }
            } else {
                UserDefaults.standard.set(Page.protection.rawValue, forKey: "selectedPage")
                store.page = .protection
            }
        }
    }

    private func toggleMainWindowFromPopover() {
        closePopover()
        if Self.mainWindowVisible() { hideMainWindow() } else { showMainWindow() }
    }

    @objc private func refreshNow() {
        guard let store, !popoverState.manualRefreshInFlight else { return }
        refreshFeedbackResetTask?.cancel()
        popoverState.refreshJustCompleted = false
        popoverState.manualRefreshInFlight = true
        store.refresh(manual: true)
        Task { @MainActor [weak self] in
            async let minSpin: Void = {
                try? await Task.sleep(nanoseconds: 350_000_000)
            }()
            await store.switcher.refreshBackground(maximumAge: 0)
            _ = await minSpin
            guard let self else { return }
            self.popoverState.manualRefreshInFlight = false
            self.popoverState.refreshJustCompleted = ((store.error?.isEmpty ?? true) && store.switcher.backgroundError.isEmpty)
            self.syncTrayStatus()
            self.refreshFeedbackResetTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 1_800_000_000)
                guard !Task.isCancelled else { return }
                self?.popoverState.refreshJustCompleted = false
            }
        }
    }

    private func buildMenu() -> NSMenu {
        let menu = NSMenu()
        let titleText = store.map { "Agent Watch · \(tr($0.switcher.sessionDisplay.title))" }
            ?? tr("Agent Watch 正在后台守护")
        let status = NSMenuItem(title: titleText, action: nil, keyEquivalent: "")
        status.isEnabled = false
        menu.addItem(status)

        if let store, let ip = Self.resolveActiveEgress(store: store)?.ip {
            let egressItem = NSMenuItem(title: tr("当前出口：\(ip)"), action: nil, keyEquivalent: "")
            egressItem.isEnabled = false
            menu.addItem(egressItem)
        }

        menu.addItem(.separator())

        let refresh = NSMenuItem(title: tr("立即刷新状态"), action: #selector(refreshNow), keyEquivalent: "r")
        refresh.target = self
        menu.addItem(refresh)

        if Self.mainWindowVisible() {
            let hide = NSMenuItem(title: tr("隐藏主窗口"), action: #selector(hideMainWindow), keyEquivalent: "")
            hide.target = self
            menu.addItem(hide)
        } else {
            let show = NSMenuItem(title: tr("打开主窗口"), action: #selector(showMainWindow), keyEquivalent: "")
            show.target = self
            menu.addItem(show)
        }

        menu.addItem(.separator())
        let quit = NSMenuItem(title: tr("退出 Agent Watch"), action: #selector(quitFromMenu), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
        return menu
    }

    @objc func showMainWindow() {
        closePopover()
        NSApp.setActivationPolicy(.regular)
        NSRunningApplication.current.activate(options: [.activateAllWindows])
        NSApp.activate(ignoringOtherApps: true)
        adoptWindows()

        if let window = NSApp.windows.first(where: { Self.isMainWindow($0) }) {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
            window.orderFrontRegardless()
            adopt(window)
            syncMainWindowVisibility()
            if Self.mainWindowVisible() {
                return
            }
        }

        if let openScene = openMainWindowScene {
            openScene()
        } else {
            popoverOpenMainWindowFallback?()
        }
        activateReopenedMainWindow(remainingAttempts: 4)
    }

    private func activateReopenedMainWindow(remainingAttempts: Int) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.adoptWindows()
            if let window = NSApp.windows.first(where: { Self.isMainWindow($0) }) {
                NSApp.setActivationPolicy(.regular)
                NSRunningApplication.current.activate(options: [.activateAllWindows])
                NSApp.activate(ignoringOtherApps: true)
                if window.isMiniaturized { window.deminiaturize(nil) }
                window.makeKeyAndOrderFront(nil)
                window.orderFrontRegardless()
                self.adopt(window)
                self.syncMainWindowVisibility()
            } else if remainingAttempts > 1 {
                if remainingAttempts == 3, self.openMainWindowScene != nil {
                    self.popoverOpenMainWindowFallback?()
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.03) { [weak self] in
                    self?.activateReopenedMainWindow(remainingAttempts: remainingAttempts - 1)
                }
            } else {
                self.syncMainWindowVisibility()
            }
        }
    }

    @objc func hideMainWindow() {
        closePopover()
        for window in NSApp.windows where Self.isMainWindow(window) && !window.isMiniaturized {
            window.orderOut(nil)
        }
        syncMainWindowVisibility()
    }

    @objc private func quitFromMenu() {
        closePopover()
        prepareToQuit()
        NSApp.terminate(nil)
    }

    func prepareToQuit() {
        quitting = true
    }

    // MARK: NSWindowDelegate — close collapses to the menu bar

    func windowShouldClose(_ window: NSWindow) -> Bool {
        guard Self.isMainWindow(window), !quitting else { return true }
        window.orderOut(nil)
        syncMainWindowVisibility()
        return false
    }
}

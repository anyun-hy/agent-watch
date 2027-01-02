import Foundation
import Combine
import UserNotifications
import AppKit

@MainActor
final class MonitorSampleClock: ObservableObject {
    @Published var snapshotCapturedAt: Double?
    @Published var proxyObservedAt: Double?

    func update(capturedAt: Double?, proxyObservedAt: Double?) {
        if self.snapshotCapturedAt != capturedAt {
            self.snapshotCapturedAt = capturedAt
        }
        if self.proxyObservedAt != proxyObservedAt {
            self.proxyObservedAt = proxyObservedAt
        }
    }
}

@MainActor
final class MonitorStore: ObservableObject {
    private let connectionEvidenceUpdated = PassthroughSubject<Void, Never>()
    let historyUpdated = PassthroughSubject<Void, Never>()
    let sampleClock = MonitorSampleClock()
    let leakChecks: LeakCheckStore
    let aiChecks: AIProbeStore
    let ipIntel: IpIntelStore
    let processControl = AIProcessControl()
    let managedVpn: ManagedVpnStore
    let switcher: SwitcherStore
    /// First-run owns diagnostic/mutation sequencing; publication events request readback.
    @Published private(set) var initializing = false
    @Published var snapshot: MonitorSnapshot? {
        didSet {
            latestRawSnapshot = snapshot
            sampleClock.update(capturedAt: snapshot?.capturedAt, proxyObservedAt: snapshot?.proxy?.observedAt)
            if snapshot == nil {
                lastSnapshotClock = .distantPast
            }
        }
    }
    @Published var error: String?
    @Published var refreshing = false
    @Published private(set) var notificationAccess = WatchNotificationAccess.unknown
    @Published private(set) var desktopPresence: WorkspaceDesktopPresence?
    @Published var page: Page = .environment {
        didSet {
            if page == .events {
                networkSubtab = .events
            } else if oldValue == .events && page == .network {
                networkSubtab = .flowsAndProcesses
            }
        }
    }
    @Published var networkSubtab: RuntimeMonitorSubtab = .flowsAndProcesses
    @Published var panoramaFocus: PanoramaFocusSection = .all
    @Published var now = Date()
    @Published var networkSelection = NetworkGraphSelection()
    @Published private(set) var graphContinuity = GraphContinuityStore()
    @Published private(set) var serverReferences: [String: ServerReference] = [:]
    @Published private(set) var channelSubscription = ChannelMonitorSubscriptionStore()
    @Published private(set) var runtimeVersionMismatch: RuntimeVersionMismatch?
    @Published private(set) var syncingRuntime = false
    @Published private(set) var runtimeSyncError: String?
    @Published private(set) var checkingForUpdate = false
    @Published private(set) var updateCheckNote: String?
    @Published private(set) var updateCheckFailed = false
    @Published var showUpdateSheet = false
    @Published private(set) var installingUpdate = false {
        didSet { syncUpdateReadyState() }
    }
    @Published private(set) var restartingForUpdate = false {
        didSet { syncUpdateReadyState() }
    }
    @Published private(set) var quittingClientsForUpdate = false {
        didSet { syncUpdateReadyState() }
    }
    @Published private(set) var updateProgress: UpdateProgressModel? = nil {
        didSet { syncUpdateReadyState() }
    }
    @Published private(set) var isUpdateReadyToRestart = false
    private var updateProgressTask: Task<Void, Never>?

    var stagedUpdateDirectory: String? {
        updateProgress?.validStagedDir ?? switcher.updateStatus?.validStagedDir
    }

    var isUpdateBlockedByRunningClients: Bool {
        if updateProgress?.error_code == "running_ai_blocks_update"
            || updateProgress?.error_code == "process_inventory_incomplete" {
            return true
        }
        if updateProgress?.phase == "failed",
           let msg = updateProgress?.message ?? updateCheckNote,
           msg.contains("受控 AI 客户端") {
            return true
        }
        return false
    }

    private func syncUpdateReadyState() {
        let ready = stagedUpdateDirectory != nil
            && !installingUpdate
            && !restartingForUpdate
            && !quittingClientsForUpdate
        if isUpdateReadyToRestart != ready {
            isUpdateReadyToRestart = ready
        }
    }
    private var referenceQueryRunning = false
    private var referenceQueriesEnabled = false
    private var started = false
    private var publications: MonitorPublicationObserver?
    private var expiryTask: DispatchWorkItem?
    private var rereadExpiredSnapshot: Double?
    private var lastAcceptedFreshSnapshotAt: Double?
    private var wakeToken: NSObjectProtocol?
    private var timeZoneToken: NSObjectProtocol?
    private var localeToken: NSObjectProtocol?
    private var appActiveToken: NSObjectProtocol?
    private var occlusionToken: NSObjectProtocol?
    private var workspaceObserver: WorkspaceAppObserver?
    private var lastBackgroundRead: Date = .distantPast
    private var lastSnapshotRead: Date = .distantPast
    private var snapshotThrottleRetry: DispatchWorkItem?
    private var pendingHistoryBroadcast = false
    private var didLogScheduleContextMissing = false
    private var backgroundReadRunning = false
    private var pendingBackgroundRead = false
    private var backgroundRetry: DispatchWorkItem?
    private var switcherReady: AnyCancellable?
    private var updateStatusCancellable: AnyCancellable?
    private var languageRevisionCancellable: AnyCancellable?
    private var environmentRefreshScheduler = EnvironmentRefreshScheduler()
    private var diagnosticContext = DiagnosticContextTracker()
    private var refreshGate = MonitorRefreshGate()
    private var notificationRequestGeneration = 0
    private var lastObservedLiveExitIP: String?
    private var lastObservedLiveVpnMode: String?
    private var latestRawSnapshot: MonitorSnapshot?
    private var latestChannelStore = ChannelMonitorSubscriptionStore()
    private var lastSnapshotClock: Date = .distantPast
    private var isMenuBarPopoverShown = false
    private var wasForegroundUIVisible = false
    private var lastRuntimeMismatchCheckAt: Date = .distantPast
    private var runtimeMismatchCheckTask: Task<Void, Never>?

    private struct GraphDisplayCacheKey: Equatable {
        let snapshotCapturedAt: Double?
        let proxyObservedAt: Double?
        let continuityGeneration: UInt64
        let selection: NetworkGraphSelection
        let evaluationSecond: Int64
        let error: String?
        let egressIP: String?
        let egressObservedAt: Double?
        let safetyBlocked: Bool
    }
    private var cachedGraphDisplays: [MonitoredProduct: (key: GraphDisplayCacheKey, state: GraphDisplayState)] = [:]

    private var effectiveSnapshot: MonitorSnapshot? { latestRawSnapshot ?? snapshot }
    private var effectiveNow: Date { max(now, lastSnapshotClock) }
    var evaluationNow: Date { effectiveNow }
    init(leakChecks: LeakCheckStore? = nil, aiChecks: AIProbeStore? = nil, switcher: SwitcherStore? = nil) {
        self.leakChecks = leakChecks ?? LeakCheckStore()
        self.aiChecks = aiChecks ?? AIProbeStore()
        self.switcher = switcher ?? SwitcherStore()
        let fixtureMode = self.switcher.isFixture || self.leakChecks.isFixture || self.aiChecks.isFixture
        self.managedVpn = ManagedVpnStore(isFixture: fixtureMode)
        self.ipIntel = IpIntelStore(isFixture: fixtureMode)
        self.managedVpn.onConfigurationPersisted = { [weak self] in
            guard let self else { return }
            if self.switcher.isFixture {
                await self.switcher.reloadSavedConfig(fixturePatch: [
                    "vpn_source_mode": self.managedVpn.mode.rawValue,
                    "managed_vpn": ["relay_via_host_vpn": false]
                ])
            } else {
                await self.switcher.reloadSavedConfig()
                self.latestChannelStore.markReconnected()
                self.channelSubscription = self.latestChannelStore
                self.refresh(manual: true)
            }
        }
        switcherReady = self.switcher.$busy.combineLatest(self.switcher.$readingEnvironment)
            .filter { busy, _ in !busy }.receive(on: DispatchQueue.main)
            .sink { [weak self] _, readingEnvironment in
                guard let self else { return }
                self.drainPendingBackgroundRead()
                if !readingEnvironment && self.started && !self.initializing {
                    self.refreshEnvironmentIfNeeded()
                }
            }
        updateStatusCancellable = self.switcher.$updateStatus
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.syncUpdateReadyState()
            }
        self.syncUpdateReadyState()
        let bindingContext: () -> String? = { [weak self] in self?.retainedDiagnosticContext() }
        let currentContext: () -> String? = { [weak self] in self?.currentDiagnosticContext() }
        self.leakChecks.contextProvider = bindingContext
        self.leakChecks.automaticContextProvider = currentContext
        self.switcher.diagnosticContextProvider = bindingContext
        self.leakChecks.onEvidenceReceived = { [weak self] kind, reply, item in
            self?.switcher.acceptEvidence(kind, reply: reply, item: item)
            self?.scheduleEvidenceExpiry()
        }
        self.leakChecks.onEvidenceFailed = { [weak self] kind, detail in
            self?.switcher.acceptEvidenceFailure(kind, detail: detail)
        }
        self.switcher.onDNSReceiptRecorded = { [weak self] in
            self?.connectionEvidenceUpdated.send()
            self?.scheduleEvidenceExpiry()
        }
        self.switcher.onWebRTCRiskRecorded = { [weak self] in
            guard let self, !self.initializing else { return }
            self.refreshBackgroundIfNeeded(at: Date())
            self.connectionEvidenceUpdated.send()
            self.scheduleEvidenceExpiry()
        }
        self.switcher.onBackgroundUpdated = { [weak self] in
            self?.connectionEvidenceUpdated.send()
            self?.scheduleEvidenceExpiry()
        }
        self.switcher.onConfigUpdated = { [weak self] in
            guard let self else { return }
            self.latestChannelStore.markReconnected()
            self.channelSubscription = self.latestChannelStore
            self.refresh(manual: true)
        }
        self.aiChecks.contextProvider = bindingContext
        self.aiChecks.onResult = { [weak self] result in
            self?.scheduleEvidenceExpiry()
            let ip = result.exitIP
            guard !ip.isEmpty else { return }
            self?.ipIntel.noteEnvironmentExit(ip)
        }
        self.switcher.onCurrentEnvironment = { [weak self] result in
            self?.leakChecks.acceptEnvironment(result)
            self?.refreshEnvironmentQuality(result)
        }
        // Fixture snapshots have an explicit producer. Live daemon events
        // must not replace them with reads from a different runtime.
        guard !self.switcher.isFixture else { return }
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let name = "io.local.watchpanel.channel_update" as CFString
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let store = Unmanaged<MonitorStore>.fromOpaque(observer).takeUnretainedValue()
                DispatchQueue.main.async {
                    store.handleChannelUpdate()
                }
            },
            name,
            nil,
            .deliverImmediately
        )
    }
    deinit {
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterRemoveEveryObserver(center, observer)
        expiryTask?.cancel()
        snapshotThrottleRetry?.cancel()
        backgroundRetry?.cancel()
        if let wakeToken { NSWorkspace.shared.notificationCenter.removeObserver(wakeToken) }
        if let timeZoneToken { NotificationCenter.default.removeObserver(timeZoneToken) }
        if let localeToken { NotificationCenter.default.removeObserver(localeToken) }
        if let appActiveToken { NotificationCenter.default.removeObserver(appActiveToken) }
        if let occlusionToken { NotificationCenter.default.removeObserver(occlusionToken) }
    }
    func start() {
        guard !started else { return }
        started = true
        if !switcher.isFixture {
            observePublications()
            languageRevisionCancellable = WatchDisplayPreferences.shared.$revision
                .dropFirst()
                .debounce(for: .milliseconds(100), scheduler: DispatchQueue.main)
                .sink { [weak self] _ in
                    guard let self, !self.switcher.isFixture else { return }
                    self.ipIntel.queryCurrentExit(force: false)
                    self.refresh(manual: false)
                    Task { @MainActor in
                        await self.switcher.refreshLocalizedReceiptsAfterLanguageChange()
                    }
                }
            wakeToken = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification,
                object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.advanceClock(at: Date())
                    self.refreshBackgroundIfNeeded(at: Date(), force: true)
                    self.refresh()
                    self.historyUpdated.send()
                    if !self.initializing {
                        self.environmentRefreshScheduler.requestRefresh()
                        self.refreshEnvironmentIfNeeded()
                        self.ipIntel.refreshIfStaleOnWake()
                        self.leakChecks.autoLoadAllIfNeeded()
                    }
                }
            }
            timeZoneToken = NotificationCenter.default.addObserver(
                forName: .NSSystemTimeZoneDidChange,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    NSTimeZone.resetSystemTimeZone()
                    self.advanceClock(at: Date())
                    if !self.initializing {
                        self.environmentRefreshScheduler.requestRefresh()
                        self.refreshEnvironmentIfNeeded()
                        self.refresh()
                    }
                }
            }
            localeToken = NotificationCenter.default.addObserver(
                forName: NSLocale.currentLocaleDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.advanceClock(at: Date())
                    if !self.initializing {
                        self.environmentRefreshScheduler.requestRefresh()
                        self.refreshEnvironmentIfNeeded()
                        self.refresh()
                    }
                }
            }
            appActiveToken = NotificationCenter.default.addObserver(
                forName: NSApplication.didBecomeActiveNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    self?.reconcileForegroundVisibility()
                }
            }
            occlusionToken = NotificationCenter.default.addObserver(
                forName: NSWindow.didChangeOcclusionStateNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    self?.reconcileForegroundVisibility()
                }
            }
        }
        wasForegroundUIVisible = isForegroundUIVisible
        refreshRuntimeVersionSync()
        refreshBackgroundIfNeeded(at: Date())
        referenceQueriesEnabled = !initializing
        refresh()
        if workspaceObserver == nil && !switcher.isFixture {
            let observer = WorkspaceAppObserver { [weak self] presence in
                guard let self else { return }
                for product in MonitoredProduct.allCases where self.desktopPresence?.processIDs(for: product) != presence.processIDs(for: product) {
                    self.switcher.forgetManualAccount(product)
                }
                self.desktopPresence = presence
                self.refresh(manual: false)
            }
            workspaceObserver = observer
            desktopPresence = observer.start()
        }
        scheduleEvidenceExpiry()
    }
    private func observePublications() {
        guard publications == nil && !switcher.isFixture else { return }
        let root = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/AgentWatch")
        let observer = MonitorPublicationObserver(root: root, debounceInterval: 0.15) { [weak self] changes in self?.publicationsDidChange(changes) }
        if observer.start() { publications = observer }
    }
    func refreshNotificationAccess() async {
        guard !switcher.isFixture else { return }
        await readNotificationAccess {
            let settings = await UNUserNotificationCenter.current().notificationSettings()
            return .classify(settings.authorizationStatus, alert: settings.alertSetting, style: settings.alertStyle)
        }
    }
    func refreshRuntimeVersionSync() {
        refreshRuntimeMismatchIfNeeded(force: true)
    }
    func refreshRuntimeMismatchIfNeeded(force: Bool = false) {
        guard !switcher.isFixture else {
            runtimeVersionMismatch = nil
            return
        }
        let nowDate = Date()
        if !force {
            if runtimeMismatchCheckTask != nil { return }
            if nowDate.timeIntervalSince(lastRuntimeMismatchCheckAt) < 15.0 { return }
        }
        lastRuntimeMismatchCheckAt = nowDate
        runtimeMismatchCheckTask?.cancel()
        runtimeMismatchCheckTask = Task { @MainActor [weak self] in
            let mismatch = await Task.detached(priority: .utility) {
                RuntimeVersionSync.currentMismatch()
            }.value
            guard !Task.isCancelled, let self else { return }
            self.runtimeMismatchCheckTask = nil
            if self.runtimeVersionMismatch != mismatch {
                self.runtimeVersionMismatch = mismatch
            }
            if mismatch == nil && self.runtimeSyncError != nil {
                self.runtimeSyncError = nil
            }
        }
    }
    func syncRuntimeFromBundle() async {
        guard !switcher.isFixture, !syncingRuntime else { return }
        syncingRuntime = true
        runtimeSyncError = nil
        defer { syncingRuntime = false }
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SwitcherCommandRunner.run(["install-runtime", "--apply"])
            }.value
            let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            guard parsed?["status"] as? String == "ok" else {
                runtimeSyncError = (parsed?["error"] as? [String: Any])?["message"] as? String
                    ?? (parsed?["message"] as? String)
                    ?? "后台采集与 PF 内核特权守护同步升级未确认，请重试。"
                return
            }
            refreshRuntimeVersionSync()
            refresh(manual: true)
            await switcher.refreshBackground(maximumAge: 0)
        } catch {
            runtimeSyncError = error.localizedDescription
        }
    }
    func checkForUpdates() async {
        guard !switcher.isFixture, !checkingForUpdate else { return }
        checkingForUpdate = true
        updateCheckNote = nil
        updateCheckFailed = false
        defer { checkingForUpdate = false }
        await switcher.perform(["update"], refresh: false)
        if switcher.failure {
            updateCheckFailed = true
            updateCheckNote = switcher.message.isEmpty ? "检查更新失败，请稍后重试。" : switcher.message
        } else if let available = switcher.updateStatus, available.isAvailable {
            if let dir = available.validStagedDir {
                updateProgress = UpdateProgressModel(
                    phase: "ready_to_restart",
                    percent: 100,
                    downloaded_bytes: available.archive_size,
                    total_bytes: available.archive_size,
                    stage_dir: dir,
                    updated_at: Date().timeIntervalSince1970,
                    message: "更新包已下载并通过全部校验，点击「立即重启软件」即可完成更新。",
                    error_code: nil
                )
            } else {
                updateProgress = nil
            }
            updateCheckNote = "发现新版本 \(available.versionLabel)"
            showUpdateSheet = true
        } else {
            updateProgress = nil
            updateCheckNote = switcher.message.isEmpty ? "当前已是最新版本。" : switcher.message
        }
    }

    nonisolated private static func resolveUpdateProgressFileURL() -> URL {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let primary = home.appendingPathComponent("Library/Application Support/AgentWatch/state/update-progress.json")
        if FileManager.default.fileExists(atPath: primary.path) {
            return primary
        }
        let legacy = home.appendingPathComponent("Library/Application Support/ClaudeWatch/state/update-progress.json")
        return FileManager.default.fileExists(atPath: legacy.path) ? legacy : primary
    }

    nonisolated private static func readPersistedUpdateProgress(minUpdatedAt: Double) -> UpdateProgressModel? {
        let progressURL = resolveUpdateProgressFileURL()
        guard let data = try? Data(contentsOf: progressURL),
              let decoded = try? JSONDecoder().decode(UpdateProgressModel.self, from: data),
              (decoded.updated_at ?? 0) >= minUpdatedAt else {
            return nil
        }
        return decoded
    }

    /// Phase 1: Download & cryptographically verify the signed update archive into
    /// a private staging directory (`0% -> 100%`), keeping the running app untouched
    /// until the user explicitly clicks "立即重启软件".
    func stageAvailableUpdate() async {
        guard !switcher.isFixture, !installingUpdate, !restartingForUpdate, !quittingClientsForUpdate else { return }
        if let existingStage = stagedUpdateDirectory {
            let sz = switcher.updateStatus?.archive_size
            updateCheckFailed = false
            updateProgress = UpdateProgressModel(
                phase: "ready_to_restart",
                percent: 100,
                downloaded_bytes: sz,
                total_bytes: sz,
                stage_dir: existingStage,
                updated_at: Date().timeIntervalSince1970,
                message: "更新包已下载并通过全部签名与哈希校验，请点击「立即重启软件」完成升级。",
                error_code: nil
            )
            showUpdateSheet = true
            return
        }
        installingUpdate = true
        updateCheckFailed = false
        showUpdateSheet = true
        let startedAt = Date().timeIntervalSince1970
        updateProgress = UpdateProgressModel(
            phase: "checking",
            percent: 5,
            downloaded_bytes: 0,
            total_bytes: switcher.updateStatus?.archive_size,
            stage_dir: nil,
            updated_at: startedAt,
            message: "正在连接已验签发布源读取版本清单…",
            error_code: nil
        )
        updateProgressTask?.cancel()
        let minUpdatedAt = startedAt - 2.0
        updateProgressTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 140_000_000)
                guard !Task.isCancelled, let self else { break }
                let decoded = await Task.detached(priority: .utility) {
                    Self.readPersistedUpdateProgress(minUpdatedAt: minUpdatedAt)
                }.value
                guard !Task.isCancelled else { break }
                if let decoded, self.updateProgress != decoded {
                    self.updateProgress = decoded
                }
            }
        }

        await switcher.perform(["update", "--stage-only", "--apply"], refresh: false)
        updateProgressTask?.cancel()
        updateProgressTask = nil
        installingUpdate = false

        if switcher.failure {
            updateCheckFailed = true
            let errMsg = switcher.message.isEmpty ? "下载或核验更新包未完成，请重试。" : switcher.message
            updateCheckNote = errMsg
            updateProgress = UpdateProgressModel(
                phase: "failed",
                percent: updateProgress?.percent ?? 0,
                downloaded_bytes: updateProgress?.downloaded_bytes,
                total_bytes: updateProgress?.total_bytes,
                stage_dir: nil,
                updated_at: Date().timeIntervalSince1970,
                message: errMsg,
                error_code: "update_stage_failed"
            )
            return
        }

        // Read final persisted progress or synthesize 100% ready state from `switcher.updateStatus`.
        let finalDecoded = await Task.detached(priority: .utility) {
            Self.readPersistedUpdateProgress(minUpdatedAt: minUpdatedAt)
        }.value
        if let decoded = finalDecoded,
           decoded.phase == "ready_to_restart",
           decoded.validStagedDir != nil {
            updateProgress = decoded
        } else if let dir = switcher.updateStatus?.validStagedDir {
            let sz = switcher.updateStatus?.archive_size
            updateProgress = UpdateProgressModel(
                phase: "ready_to_restart",
                percent: 100,
                downloaded_bytes: sz,
                total_bytes: sz,
                stage_dir: dir,
                updated_at: Date().timeIntervalSince1970,
                message: "更新包已下载并通过全部签名与哈希校验，请点击「立即重启软件」完成升级。",
                error_code: nil
            )
        }
    }

    /// Phase 2: Executed ONLY when the user manually clicks "立即重启软件" after
    /// staging reaches 100%. Hands off to the verified staged installer in a detached
    /// session to quit this window, atomically swap the app bundle, and relaunch.
    func restartToApplyStagedUpdate() async {
        guard !switcher.isFixture, !restartingForUpdate, !installingUpdate, !quittingClientsForUpdate else { return }
        guard let stageDir = stagedUpdateDirectory else {
            await stageAvailableUpdate()
            return
        }
        restartingForUpdate = true
        updateCheckFailed = false
        showUpdateSheet = true
        let startedAt = Date().timeIntervalSince1970
        updateProgress = UpdateProgressModel(
            phase: "installing",
            percent: 100,
            downloaded_bytes: updateProgress?.downloaded_bytes ?? switcher.updateStatus?.archive_size,
            total_bytes: updateProgress?.total_bytes ?? switcher.updateStatus?.archive_size,
            stage_dir: stageDir,
            updated_at: startedAt,
            message: "正在关闭当前监控窗口、替换新版应用并自动重新启动…",
            error_code: nil
        )
        updateProgressTask?.cancel()
        let minUpdatedAt = startedAt - 2.0
        updateProgressTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 140_000_000)
                guard !Task.isCancelled, let self else { break }
                let decoded = await Task.detached(priority: .utility) {
                    Self.readPersistedUpdateProgress(minUpdatedAt: minUpdatedAt)
                }.value
                guard !Task.isCancelled else { break }
                if let decoded {
                    if self.updateProgress != decoded {
                        self.updateProgress = decoded
                    }
                    let hasErrorCode = !(decoded.error_code?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
                    if decoded.phase == "failed" || hasErrorCode {
                        self.restartingForUpdate = false
                        self.updateCheckFailed = true
                        self.updateCheckNote = decoded.message
                        self.showUpdateSheet = true
                        break
                    }
                }
            }
        }
        await switcher.perform(
            ["update", "--install-staged", stageDir, "--apply", "--detach", "--relaunch"],
            refresh: false
        )
        if switcher.failure {
            updateProgressTask?.cancel()
            updateProgressTask = nil
            let latestPersisted = await Task.detached(priority: .utility) {
                Self.readPersistedUpdateProgress(minUpdatedAt: minUpdatedAt)
            }.value
            restartingForUpdate = false
            updateCheckFailed = true
            let errMsg = switcher.message.isEmpty
                ? (latestPersisted?.message ?? "启动替换与重启流程失败，请重试。")
                : switcher.message
            updateCheckNote = errMsg
            let rawCode = latestPersisted?.error_code ?? updateProgress?.error_code
            let preservedCode = rawCode.flatMap {
                let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
                return t.isEmpty ? nil : t
            }
            let validRemainingStage = resolveValidStagedUpdateDirectory(latestPersisted?.stage_dir ?? stageDir)
            updateProgress = UpdateProgressModel(
                phase: "failed",
                percent: validRemainingStage != nil ? 100 : (latestPersisted?.percent ?? 92),
                downloaded_bytes: updateProgress?.downloaded_bytes ?? switcher.updateStatus?.archive_size,
                total_bytes: updateProgress?.total_bytes ?? switcher.updateStatus?.archive_size,
                stage_dir: validRemainingStage,
                updated_at: Date().timeIntervalSince1970,
                message: errMsg,
                error_code: preservedCode ?? "update_restart_failed"
            )
            return
        }
        if !updateCheckFailed {
            showUpdateSheet = false
        }
        for _ in 0..<60 {
            if updateCheckFailed || !restartingForUpdate { break }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
        updateProgressTask?.cancel()
        updateProgressTask = nil
        restartingForUpdate = false
    }

    /// Gracefully exits any running supervised AI clients via Rust `process-exit` (never escalating
    /// to SIGKILL) and immediately chains `restartToApplyStagedUpdate()` using the already-staged
    /// package with zero re-download.
    func quitRunningClientsAndRestartForUpdate() async {
        guard !switcher.isFixture,
              !quittingClientsForUpdate,
              !restartingForUpdate,
              !installingUpdate,
              let stageDir = stagedUpdateDirectory else {
            return
        }
        quittingClientsForUpdate = true
        updateCheckFailed = false
        showUpdateSheet = true
        updateProgress = UpdateProgressModel(
            phase: "installing",
            percent: 100,
            downloaded_bytes: updateProgress?.downloaded_bytes ?? switcher.updateStatus?.archive_size,
            total_bytes: updateProgress?.total_bytes ?? switcher.updateStatus?.archive_size,
            stage_dir: stageDir,
            updated_at: Date().timeIntervalSince1970,
            message: "正在优雅退出运行中的受控 AI 客户端，确认退出后立即重启完成升级…",
            error_code: nil
        )
        for product in [MonitoredProduct.claude, .openAI, .antigravity] {
            let outcome = await CockpitGracefulProcessTerminator.quitAll(
                product: product,
                store: switcher,
                monitor: self
            )
            if !outcome.isConfirmed {
                quittingClientsForUpdate = false
                updateCheckFailed = true
                let msg = outcome.failureMessage ?? "\(product.title) 尚未完全退出（可能存在未保存确认弹窗），请确认保存退出后再点击立即重启。"
                updateCheckNote = msg
                updateProgress = UpdateProgressModel(
                    phase: "failed",
                    percent: 100,
                    downloaded_bytes: updateProgress?.downloaded_bytes ?? switcher.updateStatus?.archive_size,
                    total_bytes: updateProgress?.total_bytes ?? switcher.updateStatus?.archive_size,
                    stage_dir: resolveValidStagedUpdateDirectory(stageDir),
                    updated_at: Date().timeIntervalSince1970,
                    message: msg,
                    error_code: "running_ai_blocks_update"
                )
                return
            }
        }
        quittingClientsForUpdate = false
        await restartToApplyStagedUpdate()
    }
    private func readNotificationAccess(_ reader: () async -> WatchNotificationAccess) async {
        notificationRequestGeneration += 1
        let generation = notificationRequestGeneration
        let value = await reader()
        guard generation == notificationRequestGeneration else { return }
        notificationAccess = value
    }
    #if UI_REVIEW
    func refreshNotificationAccessForFixture(_ reader: () async -> WatchNotificationAccess) async {
        guard switcher.isFixture else { return }
        await readNotificationAccess(reader)
    }

    func setUpdateProgressForFixture(_ progress: UpdateProgressModel?) {
        guard switcher.isFixture else { return }
        updateProgress = progress
    }
    #endif
    func advanceClock(at date: Date, force: Bool = false) {
        if force || abs(date.timeIntervalSince(now)) >= 1.0 {
            now = date
            leakChecks.now = date
            aiChecks.now = date
            switcher.advanceLoginClock(date)
        }
        connectionEvidenceUpdated.send()
        scheduleEvidenceExpiry()
    }

    private func scheduleEvidenceExpiry() {
        expiryTask?.cancel()
        expiryTask = nil
        guard started, isForegroundUIVisible || initializing else { return }
        let time = Date().timeIntervalSince1970
        var deadlines = leakChecks.evidenceDeadlines
        if !initializing, let due = environmentRefreshScheduler.nextCheck {
            deadlines.append(due.timeIntervalSince1970)
        }
        if let last = diagnosticContext.lastVerifiedAt {
            deadlines.append(last.timeIntervalSince1970 + DiagnosticContextTracker.grace)
        }
        if let value = effectiveSnapshot {
            if let age = value.health.heartbeatAge { deadlines.append(value.capturedAt + 30 - age) }
            deadlines.append(value.capturedAt + MonitorSnapshotTiming.snapshotMaximumAge)
            if let proxy = value.proxy { deadlines.append(proxy.observedAt + MonitorSnapshotTiming.proxyMaximumAge) }
            if let egress = latestChannelStore.liveEgress ?? value.channelSupervision?.live_egress,
               egress.observed_at.isFinite {
                deadlines.append(egress.observed_at + MonitorSnapshotTiming.liveEgressMaximumAge)
            }
            for state in value.channelSupervision?.families.values ?? [:].values {
                deadlines += [state.valid_until, state.blocked_evidence_valid_until,
                              state.process_disposition_receipt.map { $0.observed_at + 15 }].compactMap { $0 }
                deadlines += (state.previous_process_disposition_receipts ?? []).map { $0.observed_at + 15 }
            }
            deadlines += value.processes.compactMap { $0.protection?.valid_until }
        }
        if let background = switcher.background { deadlines += [background.observed_at + 30, background.observed_at + 35] }
        if let session = switcher.sessionDisplayEvidence {
            deadlines.append(session.observedAt + 35)
            if let until = session.session.valid_until { deadlines.append(until) }
        }
        deadlines += AIService.allCases.compactMap { aiChecks.state($0).result.map { $0.finishedAt + AIProbePolicy.maximumAge } }
        deadlines += serverReferences.values.map(\.expiresAt)
        // A failed watcher can recover on the next evidence check.
        if publications == nil && !switcher.isFixture { deadlines.append(time + MonitorSnapshotTiming.snapshotMaximumAge) }
        guard let next = deadlines.filter({ $0.isFinite && $0 > time }).min() else { return }
        let task = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let date = Date()
            self.observePublications()
            if let raw = self.latestRawSnapshot, self.snapshot?.capturedAt != raw.capturedAt {
                self.snapshot = raw
                self.channelSubscription = self.latestChannelStore
            }
            self.advanceClock(at: date)
            let expired = self.effectiveSnapshot.flatMap { value in
                value.health.state == "running" && value.capturedAt + MonitorSnapshotTiming.snapshotMaximumAge <= date.timeIntervalSince1970
                    ? value.capturedAt : nil
            }
            if self.publications == nil || (expired != nil && expired != self.rereadExpiredSnapshot) {
                self.rereadExpiredSnapshot = expired
                self.refresh()
            }
            if self.publications == nil || self.switcher.background.map({ date.timeIntervalSince1970 >= $0.observed_at + 30 }) == true {
                self.refreshBackgroundIfNeeded(at: date)
            }
            self.refreshServerReference()
            if !self.initializing, self.environmentRefreshScheduler.nextCheck.map({ $0 <= date }) == true {
                self.refreshEnvironmentIfNeeded()
            }
        }
        expiryTask = task
        DispatchQueue.main.asyncAfter(deadline: .now() + max(0, next - time), execute: task)
    }

    var isForegroundUIVisible: Bool {
        if switcher.isFixture { return true }
        if isMenuBarPopoverShown { return true }
        return NSApplication.shared.windows.contains { window in
            (StatusBarController.isMainWindow(window) || window.className.contains("Popover"))
                && window.isVisible
                && !window.isMiniaturized
                && window.occlusionState.contains(.visible)
        }
    }

    func setMenuBarPopoverShown(_ shown: Bool) {
        guard isMenuBarPopoverShown != shown else { return }
        isMenuBarPopoverShown = shown
        if shown {
            noteForegroundUIOpened()
        } else {
            reconcileForegroundVisibility()
        }
    }

    func noteMainWindowVisibilityChanged(_ visible: Bool) {
        if visible {
            noteForegroundUIOpened()
        } else {
            reconcileForegroundVisibility()
        }
    }

    private func noteForegroundUIOpened() {
        guard started, !switcher.isFixture else { return }
        wasForegroundUIVisible = true
        snapshotThrottleRetry?.cancel()
        snapshotThrottleRetry = nil
        if pendingHistoryBroadcast {
            pendingHistoryBroadcast = false
            historyUpdated.send()
        }
        refresh(manual: false)
        refreshBackgroundIfNeeded(at: Date())
        scheduleEvidenceExpiry()
    }

    private func reconcileForegroundVisibility() {
        guard started, !switcher.isFixture else { return }
        let visible = isForegroundUIVisible
        if visible {
            if !wasForegroundUIVisible {
                noteForegroundUIOpened()
            } else {
                resumeForegroundRefreshIfNeeded()
            }
        } else {
            wasForegroundUIVisible = false
            expiryTask?.cancel()
            expiryTask = nil
            backgroundRetry?.cancel()
            backgroundRetry = nil
        }
    }

    private func resumeForegroundRefreshIfNeeded() {
        guard started, isForegroundUIVisible else { return }
        wasForegroundUIVisible = true
        let hadThrottledSnapshot = (snapshotThrottleRetry != nil)
            || Date().timeIntervalSince(lastSnapshotRead) >= 2.5
        snapshotThrottleRetry?.cancel()
        snapshotThrottleRetry = nil
        if pendingHistoryBroadcast {
            pendingHistoryBroadcast = false
            historyUpdated.send()
        }
        if hadThrottledSnapshot {
            refresh()
        }
        if pendingBackgroundRead || Date().timeIntervalSince(lastBackgroundRead) >= 5.0 {
            refreshBackgroundIfNeeded(at: Date())
        }
        scheduleEvidenceExpiry()
    }

    private func requestAutomaticSnapshotRefresh(at date: Date = Date()) {
        if initializing {
            snapshotThrottleRetry?.cancel()
            snapshotThrottleRetry = nil
            refresh()
            return
        }
        let minInterval: TimeInterval = isForegroundUIVisible ? 3.0 : 15.0
        let remaining = lastSnapshotRead.addingTimeInterval(minInterval).timeIntervalSince(date)
        if remaining <= 0 {
            snapshotThrottleRetry?.cancel()
            snapshotThrottleRetry = nil
            refresh()
            return
        }
        guard snapshotThrottleRetry == nil else { return }
        let retry = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.snapshotThrottleRetry = nil
            self.refresh()
        }
        snapshotThrottleRetry = retry
        DispatchQueue.main.asyncAfter(deadline: .now() + remaining, execute: retry)
    }

    func publicationsDidChange(_ changes: MonitorPublications, at date: Date = Date()) {
        if changes.contains(.service) { refreshBackgroundIfNeeded(at: date) }
        if changes.contains(.snapshot) { requestAutomaticSnapshotRefresh(at: date) }
        if changes.contains(.history) {
            if isForegroundUIVisible || initializing {
                pendingHistoryBroadcast = false
                historyUpdated.send()
            } else {
                pendingHistoryBroadcast = true
            }
        }
    }

    func handleChannelUpdate() {
        requestAutomaticSnapshotRefresh()
        if switcher.policySyncPendingApply && !switcher.isFixture && !switcher.busy {
            Task { @MainActor [weak self] in
                await self?.switcher.reloadSavedConfig()
            }
        }
    }
    func triggerFullEnvironmentScan() {
        refresh(manual: true)
        guard !switcher.isFixture else { return }
        ipIntel.queryCurrentExit(force: true)
        if panoramaFocus == .bgpTopology || ipIntel.currentBgpReport != nil {
            ipIntel.queryBgpTopology(ip: nil, date: ipIntel.selectedBgpDate, force: true)
        }
        aiChecks.start(.all)
        leakChecks.forceRefreshAll()
        if !switcher.readingEnvironment && !switcher.busy {
            Task { @MainActor [weak self] in
                guard let self else { return }
                _ = await self.switcher.detectCurrentEnvironment(refreshStun: true)
            }
        }
    }

    func refresh(manual: Bool = false) {
        guard !switcher.isFixture else { return }
        if manual { refreshBackgroundIfNeeded(at: Date(), force: true) }
        let shouldRead = refreshGate.request(manual: manual)
        if refreshing != refreshGate.manualVisible { refreshing = refreshGate.manualVisible }
        guard shouldRead else { return }
        lastSnapshotRead = Date()
        Task {
            let result = await Task.detached(priority: .utility) {
                SnapshotRunner.run()
            }.value
            // Advance the display clock before deriving `live` through
            // `proxy` or starting any context-bound diagnostic.
            let completedAt = Date()
            switch result {
            case .success(let value):
                acceptSnapshot(value, receivedAt: completedAt)
            case .failure(let message):
                if case .rustCandidate? = BundledBackendVariant.current() { LeakDiagnosticTrace.shared.schedule(kind: "all", event: "snapshot_failed") }
                if error != message { error = message }
                latestChannelStore.markReconnected()
                channelSubscription = latestChannelStore
                advanceClock(at: completedAt)
            }
            synchronizeNetworkSelection()
            let followUp = refreshGate.complete()
            if refreshing != refreshGate.manualVisible { refreshing = refreshGate.manualVisible }
            if followUp { refresh(manual: refreshGate.manualVisible) }
        }
    }
    private func publishAcceptedSnapshot(
        _ value: MonitorSnapshot,
        at snapshotClock: Date,
        clockChanged: Bool,
        forceClockEvaluation: Bool
    ) {
        if clockChanged {
            now = snapshotClock
        }
        snapshot = value
        channelSubscription = latestChannelStore
        // Swift never fabricates or re-timestamps Rust environment check rows (§2.1, §5.2, §12.3).
        _ = value.pfKernelStatus?.armed
        advanceClock(at: snapshotClock, force: forceClockEvaluation)
    }
    func acceptSnapshot(_ value: MonitorSnapshot, receivedAt: Date) {
        if !managedVpn.isFixture,
           let prev = latestRawSnapshot,
           value.capturedAt.isFinite,
           prev.capturedAt.isFinite,
           value.capturedAt + 0.001 < prev.capturedAt {
            return
        }
        let hadLiveEgress = (liveEgress != nil)
        let previousSnapshot = effectiveSnapshot
        let previousLive = evaluateLive(
            snapshot: previousSnapshot,
            at: max(now.timeIntervalSince1970, previousSnapshot?.capturedAt ?? 0),
            errorPresent: error != nil
        )
        let snapshotClock = max(receivedAt, Date(timeIntervalSince1970: value.capturedAt))
        let hadError = error != nil
        if hadError {
            error = nil
        }
        let clockChanged = snapshot == nil || abs(snapshotClock.timeIntervalSince(now)) >= 1.0
        let evaluationNow = clockChanged ? snapshotClock : now
        if MonitorSnapshotTiming.isCurrent(capturedAt: value.capturedAt, now: evaluationNow.timeIntervalSince1970) {
            lastAcceptedFreshSnapshotAt = value.capturedAt
        } else {
            lastAcceptedFreshSnapshotAt = nil
        }
        let transition = observeDiagnosticContext(from: value, at: receivedAt)
        latestRawSnapshot = value
        lastSnapshotClock = snapshotClock
        sampleClock.update(capturedAt: value.capturedAt, proxyObservedAt: value.proxy?.observedAt)
        if let channel = value.channelSupervision {
            latestChannelStore.applySnapshot(channel)
            switcher.syncPolicyStateFromChannel(channel)
        } else {
            latestChannelStore.markReconnected()
        }
        let currentLive = live
        let evalTime = effectiveNow.timeIntervalSince1970
        let shouldPublishUI: Bool = {
            if initializing || hadError || transition != .stable || previousLive != currentLive {
                return true
            }
            guard let published = snapshot else { return true }
            return Self.hasMeaningfulSnapshotChange(from: published, to: value, at: evalTime)
        }()
        if shouldPublishUI {
            publishAcceptedSnapshot(
                value,
                at: snapshotClock,
                clockChanged: clockChanged,
                forceClockEvaluation: clockChanged || transition != .stable
            )
        } else {
            connectionEvidenceUpdated.send()
            scheduleEvidenceExpiry()
        }
        var liveExitChanged = false
        var liveModeChanged = false
        if let currentLive = liveEgress {
            let liveIP = currentLive.ip.trimmingCharacters(in: .whitespacesAndNewlines)
            let liveMode = currentLive.vpn_mode.trimmingCharacters(in: .whitespacesAndNewlines)
            if !liveMode.isEmpty {
                if let prevMode = lastObservedLiveVpnMode, prevMode != liveMode {
                    liveModeChanged = true
                }
                lastObservedLiveVpnMode = liveMode
            }
            if !liveIP.isEmpty {
                let previousLiveIP = lastObservedLiveExitIP
                lastObservedLiveExitIP = liveIP
                if let previousLiveIP, previousLiveIP != liveIP {
                    liveExitChanged = true
                }
                if !initializing {
                    ipIntel.noteLiveExit(liveIP)
                    if (liveExitChanged || liveModeChanged), !switcher.isFixture {
                        if aiChecks.all.running { aiChecks.cancel(.all) }
                        aiChecks.start(.all)
                    }
                }
                if liveExitChanged || liveModeChanged {
                    switcher.invalidateCurrentEnvironmentRequest()
                }
                if transition != .changed,
                   !liveExitChanged,
                   !liveModeChanged,
                   liveIP == currentEnvironmentExitIP(switcher.currentEnvironment),
                   let enriched = currentEnvironmentRefreshContext() {
                    if !hadLiveEgress {
                        environmentRefreshScheduler.adoptEquivalentContext(enriched)
                    }
                    if switcher.currentEnvironmentIsHistorical,
                       environmentRefreshScheduler.stableContext == enriched {
                        switcher.restoreCurrentEnvironmentFromHistoricalIfMatching()
                    }
                }
            }
        } else if hadLiveEgress {
            let confirmedLiveDrop = live && (
                hasExplicitProxyFailure
                || isConfirmedExternalDirectUnproxied
                || (managedVpn.mode == .managed && managedVpn.runtime?.state != "running")
            )
            if confirmedLiveDrop {
                lastObservedLiveExitIP = nil
                lastObservedLiveVpnMode = nil
                switcher.invalidateCurrentEnvironmentRequest()
            }
        }
        if transition == .changed { switcher.invalidateCurrentEnvironmentRequest() }
        if !initializing && !switcher.isFixture {
            if (transition == .changed || liveExitChanged) && currentDiagnosticContext() != nil {
                leakChecks.cancel(.dns)
                leakChecks.cancel(.webrtc)
                leakChecks.forceRefreshAll()
            } else if currentDiagnosticContext() != nil {
                leakChecks.autoLoadAllIfNeeded()
            }
        }
        if !initializing {
            refreshEnvironmentIfNeeded()
        }
    }
    /// A read completion is not itself new evidence. Observe the same main-actor
    /// store the check just evaluated, without requesting any reads from it.
    func waitForConnectionChange(until deadline: Date, changed: @escaping () -> Bool) async {
        guard !Task.isCancelled, !changed(), deadline.timeIntervalSinceNow > 0 else { return }
        let (stream, continuation) = AsyncStream<Void>.makeStream()
        let subscription = connectionEvidenceUpdated.first { changed() }.sink { continuation.finish() }
        // No periodic wake: expiry is the check's original evidence boundary.
        let expiry = DispatchWorkItem { continuation.finish() }
        DispatchQueue.main.asyncAfter(deadline: .now() + max(0, deadline.timeIntervalSinceNow), execute: expiry)
        defer { subscription.cancel(); expiry.cancel() }
        var iterator = stream.makeAsyncIterator()
        _ = await iterator.next()  // also returns immediately on task cancellation
    }
    func channelState(for product: MonitoredProduct) -> FamilyChannelMonitorState? {
        return latestChannelStore.effectiveState(
            for: product.familyID,
            now: effectiveNow.timeIntervalSince1970,
            live: live
        )
    }
    func unmanagedPids(for product: MonitoredProduct) -> [UInt32] {
        channelState(for: product)?.unmanagedPids ?? []
    }
    func isProcessUnmanaged(_ process: WatchedProcess) -> Bool {
        guard let state = channelState(for: process.product) else { return true }
        return state.isUnmanagedProcess(process)
    }
    func processEvidenceText(_ process: WatchedProcess) -> String {
        let resolved = effectiveSnapshot?.processes.first(where: {
            $0.id == process.id
                && $0.pid == process.pid
                && $0.startSeconds == process.startSeconds
                && $0.startMicroseconds == process.startMicroseconds
        }) ?? process
        return "发现依据：\(resolved.discoveryExplanation)\n" + resolved.protectionExplanation(
            state: channelState(for: resolved.product),
            executorBootId: effectiveSnapshot?.channelSupervision?.executor_boot_id,
            now: effectiveNow.timeIntervalSince1970,
            live: live
        )
    }
    var vpnSupervision: VpnSupervisionSnapshotModel? {
        guard live else { return nil }
        return effectiveSnapshot?.vpnSupervision
    }
    var liveEgress: LiveEgressModel? {
        guard live,
              let candidate = latestChannelStore.liveEgress ?? effectiveSnapshot?.channelSupervision?.live_egress else {
            return nil
        }
        let ip = candidate.ip.trimmingCharacters(in: .whitespacesAndNewlines)
        let age = effectiveNow.timeIntervalSince1970 - candidate.observed_at
        guard !ip.isEmpty,
              candidate.observed_at.isFinite,
              age >= -5,
              age <= MonitorSnapshotTiming.liveEgressMaximumAge else {
            return nil
        }
        let candMode = candidate.vpn_mode.trimmingCharacters(in: .whitespacesAndNewlines)
        if managedVpn.mode == .managed {
            guard candMode == "managed",
                  managedVpn.runtime?.state == "running" else {
                return nil
            }
        } else if candMode == "managed" {
            return nil
        }
        return candidate
    }
    func isEnvironmentReceiptStillLiveSupervised(_ result: CurrentEnvironmentReceipt) -> Bool {
        guard live, !switcher.currentEnvironmentIsHistorical else { return false }
        guard currentDiagnosticContext() != nil || liveEgress != nil else { return false }
        if let liveIP = liveEgress?.ip.trimmingCharacters(in: .whitespacesAndNewlines),
           !liveIP.isEmpty,
           let receiptIP = currentEnvironmentExitIP(result),
           receiptIP != liveIP {
            return false
        }
        guard let stable = environmentRefreshScheduler.stableContext else { return false }
        return stable == currentEnvironmentRefreshContext()
    }
    var vpnExpectationDifferences: [VpnFieldDiffModel] {
        vpnSupervision?.differences ?? []
    }
    var vpnUnknownOrStaleReasons: [String] {
        guard let sup = effectiveSnapshot?.vpnSupervision else {
            return live ? ["vpn_supervision_unavailable"] : ["monitor_snapshot_stale_or_offline"]
        }
        return sup.unknownOrStaleReasons
    }
    func isConfirmedFlowBlocked(for product: MonitoredProduct) -> Bool {
        guard let state = channelState(for: product) else { return false }
        return state.isConfirmedFlowBlocked(at: effectiveNow.timeIntervalSince1970)
    }
    private func refreshBackgroundIfNeeded(at date: Date, force: Bool = false) {
        pendingBackgroundRead = true
        if !force && !isForegroundUIVisible && !initializing {
            backgroundRetry?.cancel()
            backgroundRetry = nil
            return
        }
        guard !backgroundReadRunning, !switcher.busy else { return }
        backgroundRetry?.cancel()
        let minInterval: TimeInterval = 5.0
        let remaining = lastBackgroundRead.addingTimeInterval(minInterval).timeIntervalSince(date)
        if !force && remaining > 0 {
            let retry = DispatchWorkItem { [weak self] in self?.drainPendingBackgroundRead() }
            backgroundRetry = retry
            DispatchQueue.main.asyncAfter(deadline: .now() + remaining, execute: retry)
            return
        }
        pendingBackgroundRead = false
        backgroundReadRunning = true
        lastBackgroundRead = date
        Task { @MainActor in
            await switcher.refreshBackground()
            backgroundReadRunning = false
            drainPendingBackgroundRead()
            scheduleEvidenceExpiry()
        }
    }
    private func drainPendingBackgroundRead() {
        guard pendingBackgroundRead else { return }
        refreshBackgroundIfNeeded(at: Date())
    }
    private var isVpnHandshakeTransitioning: Bool {
        if managedVpn.busy && !managedVpn.batchProbing && managedVpn.probingNodeIDs.isEmpty {
            return true
        }
        let reasons = effectiveSnapshot?.vpnSupervision?.unknownOrStaleReasons ?? []
        return reasons.contains("managed_vpn_starting")
            || reasons.contains("managed_vpn_verifying")
            || reasons.contains("vpn_mode_switching")
    }
    private func refreshEnvironmentIfNeeded() {
        guard !initializing, !isVpnHandshakeTransitioning else { return }
        let usableContext = currentEnvironmentRefreshContext()
        if usableContext != nil {
            didLogScheduleContextMissing = false
        }
        let busy = switcher.readingEnvironment || switcher.busy
        guard let trigger = environmentRefreshScheduler.claim(
            context: usableContext,
            now: Date(),
            switcherBusy: busy,
            observedAt: effectiveSnapshot?.proxy.map { Date(timeIntervalSince1970: $0.observedAt) }
        ) else {
            if usableContext == nil,
               effectiveSnapshot != nil,
               !didLogScheduleContextMissing,
               case .rustCandidate? = BundledBackendVariant.current() {
                didLogScheduleContextMissing = true
                LeakDiagnosticTrace.shared.schedule(kind: "dns", event: "schedule_context_missing")
            }
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.scheduleEvidenceExpiry() }
            guard self.currentEnvironmentRefreshContext() == usableContext else {
                self.environmentRefreshScheduler.complete(context: usableContext, accepted: false, now: Date(), superseded: true)
                self.refreshEnvironmentIfNeeded()
                return
            }
            let previousEnvIP = self.currentEnvironmentExitIP(self.switcher.currentEnvironment)
            let accepted = await self.switcher.detectCurrentEnvironment()
            // Do not let a read begun on an older proxy/egress identity publish
            // a complete environment/launch-preview pair after a new identity
            // was confirmed while it was running.
            let latestContext = self.currentEnvironmentRefreshContext()
            let proxyPart = usableContext?.components(separatedBy: ";").first
            let latestProxyPart = latestContext?.components(separatedBy: ";").first
            if latestProxyPart != proxyPart || (self.liveEgress != nil && latestContext != usableContext) {
                self.environmentRefreshScheduler.complete(context: usableContext, accepted: false, now: Date(), superseded: true)
                self.refreshEnvironmentIfNeeded()
                return
            }
            let committedContext = self.currentEnvironmentRefreshContext() ?? usableContext
            self.environmentRefreshScheduler.complete(context: committedContext, accepted: accepted, now: Date())
            if accepted, !self.switcher.isFixture {
                let updatedEnvIP = self.currentEnvironmentExitIP(self.switcher.currentEnvironment)
                if (trigger == .changed || updatedEnvIP != previousEnvIP),
                   self.aiChecks.all.result != nil,
                   !self.aiChecks.all.running {
                    self.aiChecks.start(.all)
                }
            }
        }
    }
    private func currentVpnEpochKey() -> String? {
        if let epoch = liveEgress?.vpn_epoch_id?.trimmingCharacters(in: .whitespacesAndNewlines), !epoch.isEmpty {
            return epoch
        }
        for family in ["claude", "openai"] {
            if let state = effectiveSnapshot?.channelSupervision?.families[family], let epoch = state.vpn_epoch {
                return "\(epoch.observer_boot_id):\(epoch.change_generation)"
            }
        }
        return nil
    }
    private func currentEnvironmentExitIP(_ result: CurrentEnvironmentReceipt?) -> String? {
        guard let result else { return nil }
        if let ip = result.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
            return ip
        }
        guard let raw = result.rows.first(where: { $0.id == "egress" })?.current,
              let first = raw.components(separatedBy: " / ").first?.trimmingCharacters(in: .whitespacesAndNewlines),
              !first.isEmpty, first != "unknown" else {
            return nil
        }
        return first
    }
    private var isConfirmedExternalDirectUnproxied: Bool {
        guard live, managedVpn.mode != .managed, liveEgress == nil else { return false }
        guard retainedDiagnosticContext() == nil else { return false }
        guard let snap = effectiveSnapshot else { return false }
        if let rawProxy = snap.proxy {
            return rawProxy.entryState == "unavailable"
        }
        return snap.proxyError != nil
    }
    private func currentEnvironmentRefreshContext() -> String? {
        guard live else { return nil }
        return environmentEventContext(
            proxyContext: currentDiagnosticContext(),
            liveEgress: liveEgress,
            vpnEpochKey: currentVpnEpochKey(),
            fallbackExitIP: currentEnvironmentExitIP(switcher.currentEnvironment),
            vpnSourceMode: managedVpn.mode == .managed ? "managed" : "external",
            allowDirectFallback: isConfirmedExternalDirectUnproxied
        )
    }
    private func context(from value: ProxySnapshot?) -> String? {
        guard let value, value.entryState == "verified", value.apiState == "available",
              value.coversProxy else { return nil }
        // Must exactly match receipts::tag_signature: DNS/WebRTC receipts bind
        // themselves to both selected and global node values, not a collapsed
        // mode-dependent display node.
        return tagReceiptContext(endpoint: value.endpoint, mode: value.mode,
                                 selectedNode: value.selectedNode, globalNode: value.globalNode)
    }
    private func observeDiagnosticContext(from value: MonitorSnapshot, at date: Date) -> DiagnosticContextTracker.Transition {
        let proxy = freshProxy(in: value, at: date)
        let sourceTime = proxy.map { Date(timeIntervalSince1970: $0.observedAt) } ?? date
        return diagnosticContext.observe(context(from: proxy), observedAt: sourceTime)
    }
    private func managedRuntimeFallbackContext() -> String? {
        guard managedVpn.mode == .managed,
              managedVpn.runtime?.state == "running",
              let endpoint = managedVpn.runtime?.upstream_endpoint?.trimmingCharacters(in: .whitespacesAndNewlines),
              !endpoint.isEmpty else {
            return nil
        }
        let node = managedVpn.selectedNode?.name ?? managedVpn.runtime?.node_name ?? "未选定节点"
        return tagReceiptContext(endpoint: endpoint, mode: "global", selectedNode: node, globalNode: node)
    }
    /// Only a directly verified identity can start a new environment round.
    /// A short sampler gap can retain its predecessor for an in-flight probe,
    /// but cannot create a new green environment receipt.
    private func currentDiagnosticContext() -> String? {
        context(from: freshProxy(in: effectiveSnapshot, at: effectiveNow)) ?? managedRuntimeFallbackContext()
    }
    var initializationContext: String? {
        context(from: freshInitializationProxy(in: effectiveSnapshot, at: effectiveNow)) ?? managedRuntimeFallbackContext()
    }
    private func freshInitializationProxy(in snapshot: MonitorSnapshot?, at date: Date) -> ProxySnapshot? {
        guard error == nil, let snapshot, snapshot.proxyError == nil,
              lastAcceptedFreshSnapshotAt == snapshot.capturedAt,
              MonitorSnapshotTiming.isCurrent(capturedAt: snapshot.capturedAt, now: date.timeIntervalSince1970,
                                              maximumAge: MonitorSnapshotTiming.proxyMaximumAge),
              let value = snapshot.proxy else { return nil }
        let age = date.timeIntervalSince1970 - value.observedAt
        return (0...MonitorSnapshotTiming.proxyMaximumAge).contains(age) ? value : nil
    }
    func beginInitialization(startSnapshotPolling: Bool = true) {
        initializing = true
        switcher.allowAutomaticEvidenceEnvironmentRefresh = false
        if startSnapshotPolling { start() }
    }
    func finishInitialization() {
        // Preserve the exact receipts just checked; event-driven supervision adopts
        // them instead of clearing or immediately recollecting all page data.
        environmentRefreshScheduler.complete(context: currentEnvironmentRefreshContext(), accepted: true, now: Date())
        initializing = false
        switcher.allowAutomaticEvidenceEnvironmentRefresh = true
        referenceQueriesEnabled = true
        if !switcher.isFixture,
           let ip = liveEgress?.ip ?? currentEnvironmentExitIP(switcher.currentEnvironment) {
            ipIntel.noteLiveExit(ip)
        }
    }
    private func retainedDiagnosticContext() -> String? {
        guard !hasExplicitProxyFailure else { return nil }
        // A directly verified, still-current snapshot is stronger than the
        // short grace used only when an observation is unavailable. Do not
        // discard its identity merely because the producer's next sample has
        // not arrived within that grace window.
        return currentDiagnosticContext() ?? diagnosticContext.retained(at: now)
    }
    private var hasExplicitProxyFailure: Bool {
        guard let value = freshRawProxy(in: effectiveSnapshot, at: effectiveNow) else { return false }
        return value.entryState == "mismatch" || value.apiState == "mismatch" || value.selectionChanged
    }
    private func freshRawProxy(in snapshot: MonitorSnapshot?, at date: Date) -> ProxySnapshot? {
        guard error == nil, let snapshot,
              MonitorSnapshotTiming.isCurrent(capturedAt: snapshot.capturedAt, now: date.timeIntervalSince1970),
              let value = snapshot.proxy else { return nil }
        let age = date.timeIntervalSince1970 - value.observedAt
        return (0...MonitorSnapshotTiming.proxyMaximumAge).contains(age) ? value : nil
    }
    private func freshProxy(in snapshot: MonitorSnapshot?, at date: Date) -> ProxySnapshot? {
        guard snapshot?.proxyError == nil else { return nil }
        return freshRawProxy(in: snapshot, at: date)
    }
    private func refreshEnvironmentQuality(_ result: CurrentEnvironmentReceipt) {
        if let raw = result.rows.first(where: { $0.id == "egress" })?.current,
           let candidate = raw.components(separatedBy: " / ").first,
           let ip = LeakIPAddress(candidate.trimmingCharacters(in: .whitespacesAndNewlines)),
           ip.isPublic {
            ipIntel.noteEnvironmentExit(ip.canonical)
        }
    }
    func showConnections(_ product: MonitoredProduct) {
        networkSelection.product = product
        networkSubtab = .flowsAndProcesses
        page = .network
    }
    func synchronizeNetworkSelection() {
        var selection = networkSelection
        selection.reconcile(proxy: proxy, processes: effectiveSnapshot?.processes ?? [],
                            fresh: proxyFresh && proxy?.connectionObservationIsComplete == true)
        if selection != networkSelection { networkSelection = selection }
        rememberGraphPath()
        refreshServerReference()
    }
    func selectNetworkFlow(_ flow: Flow, product: MonitoredProduct) {
        networkSelection.select(flowID: flow.id, product: product)
        rememberGraphPath()
        refreshServerReference()
    }
    private var graphEgress: (ip: String?, time: Double?) {
        if let live = liveEgress {
            return (live.ip, live.observed_at)
        }
        guard let background = switcher.background,
              0 <= effectiveNow.timeIntervalSince1970 - background.observed_at,
              effectiveNow.timeIntervalSince1970 - background.observed_at <= 30,
              let reference = background.session_guard?.current,
              let at = reference.observed_at ?? reference.checked_at,
              0 <= effectiveNow.timeIntervalSince1970 - at, effectiveNow.timeIntervalSince1970 - at <= 30,
              let ip = reference.ip, !ip.isEmpty else { return (nil, nil) }
        return (ip, at)
    }
    private func rememberGraphPath() {
        graphContinuity.observe(snapshot: effectiveSnapshot, selection: networkSelection, now: effectiveNow.timeIntervalSince1970,
            error: error, automatic: true, claudeEgressIP: graphEgress.ip,
            egressObservedAt: graphEgress.time, blockedProducts: Set(MonitoredProduct.allCases.filter { isConfirmedFlowBlocked(for: $0) }),
            references: serverReferences)
    }
    func graphDisplay(for product: MonitoredProduct) -> GraphDisplayState {
        let snap = effectiveSnapshot
        let nowSec = effectiveNow.timeIntervalSince1970
        let egress = graphEgress
        let blocked = isConfirmedFlowBlocked(for: product)
        let cacheKey = GraphDisplayCacheKey(
            snapshotCapturedAt: snap?.capturedAt,
            proxyObservedAt: snap?.proxy?.observedAt,
            continuityGeneration: graphContinuity.mutationGeneration,
            selection: networkSelection,
            evaluationSecond: nowSec.isFinite ? Int64(nowSec) : 0,
            error: error,
            egressIP: product == .claude ? egress.ip : nil,
            egressObservedAt: product == .claude ? egress.time : nil,
            safetyBlocked: blocked
        )
        if let hit = cachedGraphDisplays[product], hit.key == cacheKey {
            return hit.state
        }
        let computed = graphContinuity.display(
            product: product,
            snapshot: snap,
            selection: networkSelection,
            now: nowSec,
            error: error,
            automatic: true,
            claudeEgressIP: egress.ip,
            egressObservedAt: egress.time,
            safetyBlocked: blocked
        )
        cachedGraphDisplays[product] = (cacheKey, computed)
        return computed
    }
    func reference(for flow: Flow?) -> ServerReference? {
        guard let request = ServerReferenceRequest(flow: flow), let value = serverReferences[request.key],
              value.applies(to: request, now: effectiveNow.timeIntervalSince1970) else { return nil }
        return value
    }
    func acceptServerReference(_ result: ServerReference?, for request: ServerReferenceRequest, at date: Date) {
        let epoch = date.timeIntervalSince1970
        let value = result.flatMap { $0.applies(to: request, now: epoch) ? $0 : nil }
            ?? ServerReference.unavailable(for: request, now: epoch)
        if serverReferences[request.key] == nil, serverReferences.count >= 64,
           let oldest = serverReferences.min(by: { $0.value.queriedAt < $1.value.queriedAt })?.key {
            serverReferences.removeValue(forKey: oldest)
        }
        serverReferences[request.key] = value
        scheduleEvidenceExpiry()
        // Only a still-current selected connection may capture this reference.
        // Late answers never mutate a historical path from an ended connection.
        rememberGraphPath()
    }
    private func refreshServerReference() {
        guard referenceQueriesEnabled, page == .network, !referenceQueryRunning,
              graphDisplay(for: networkSelection.product).phase == .live,
              let selectedID = networkSelection.selectedFlowID(for: networkSelection.product),
              let flow = proxy?.flows.first(where: { $0.id == selectedID }),
              let request = ServerReferenceRequest(flow: flow), reference(for: flow) == nil else { return }
        referenceQueryRunning = true
        Task {
            let result = await Task.detached(priority: .utility) { ServerReferenceRunner.run(request) }.value
            referenceQueryRunning = false
            acceptServerReference(result, for: request, at: Date())
        }
    }
    var proxy: ProxySnapshot? {
        guard live else { return nil }
        return freshProxy(in: effectiveSnapshot, at: effectiveNow)
    }
    var proxyError: String? {
        if let error { return error }
        if let message = effectiveSnapshot?.proxyError { return message }
        if let value = effectiveSnapshot?.proxy, effectiveNow.timeIntervalSince1970 - value.observedAt > 30 {
            return "网络样本已过期，等待后台更新"
        }
        return nil
    }
    private func evaluateLive(snapshot s: MonitorSnapshot?, at timestamp: Double, errorPresent: Bool) -> Bool {
        guard let s else { return false }
        let elapsed = timestamp - s.capturedAt
        return !errorPresent && s.health.state == "running" && MonitorSnapshotTiming.isCurrent(capturedAt: s.capturedAt, now: timestamp)
            && (s.health.heartbeatAge ?? 99) + elapsed <= 30
    }
    var live: Bool {
        evaluateLive(snapshot: effectiveSnapshot, at: effectiveNow.timeIntervalSince1970, errorPresent: error != nil)
    }
    var proxyFresh: Bool {
        proxy != nil
    }
    var heroTitle: String {
        guard effectiveSnapshot != nil else { return error == nil ? "正在连接监控" : "暂时无法读取" }
        guard live else { return "监控状态待检查" }
        switch effectiveSnapshot?.health.mode {
        case "ACTIVE": return "授权会话监控中"
        case "GUARD": return "后台警戒中"
        default: return "运行模式待确认"
        }
    }
    var entryTitle: String {
        guard let p = proxy else { return "等待采样" }
        guard proxyFresh else { return "待刷新" }
        switch p.entryState {
        case "verified": return "已确认"
        case "mismatch": return "身份不符"
        case "unavailable": return "不可用"
        default: return "待确认"
        }
    }
    var chainTitle: String {
        guard let p = proxy else { return "等待采样" }
        guard !p.flows.isEmpty else { return "暂无样本" }
        guard proxyFresh else { return "待刷新" }
        if p.flows.contains(where: { $0.policy == "mismatch" }) { return "发现差异" }
        if p.flows.allSatisfy({ $0.association == "correlated" && $0.policy == "match" }) { return "样本匹配" }
        return "部分待确认"
    }

    private static func hasMeaningfulSnapshotChange(from old: MonitorSnapshot, to new: MonitorSnapshot, at evalTime: Double) -> Bool {
        if old.health.state != new.health.state
            || old.health.mode != new.health.mode
            || old.health.pid != new.health.pid
            || old.health.started != new.health.started
            || old.health.detail != new.health.detail
            || old.health.alerts != new.health.alerts {
            return true
        }
        if old.installed != new.installed
            || old.autoStart != new.autoStart
            || old.keepAlive != new.keepAlive
            || old.hasBaseline != new.hasBaseline
            || old.stderrBytes != new.stderrBytes
            || old.logPath != new.logPath
            || old.backendVersion != new.backendVersion
            || old.monitoredApps != new.monitoredApps
            || old.proxyError != new.proxyError
            || old.eventError != new.eventError
            || old.targetDiscovery != new.targetDiscovery {
            return true
        }
        if !processesEqual(old.processes, new.processes, at: evalTime) { return true }
        if old.events != new.events { return true }
        if !proxyEqual(old.proxy, new.proxy) { return true }
        if !vpnSupervisionEqual(old.vpnSupervision, new.vpnSupervision) { return true }
        if !channelSupervisionEqual(old.channelSupervision, new.channelSupervision, at: evalTime) { return true }
        return false
    }

    private static func validityMatches(_ lhs: Double?, _ rhs: Double?, at now: Double) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            let aValid = a.isFinite && a > now
            let bValid = b.isFinite && b > now
            return aValid == bValid
        default: return false
        }
    }

    private static func processesEqual(_ lhs: [WatchedProcess], _ rhs: [WatchedProcess], at evalTime: Double) -> Bool {
        guard lhs.count == rhs.count else { return false }
        for (a, b) in zip(lhs, rhs) {
            if a.id != b.id || a.pid != b.pid || a.started != b.started || a.kind != b.kind
                || a.authorized != b.authorized || a.runtimeRole != b.runtimeRole
                || a.serviceName != b.serviceName || a.roleEvidence != b.roleEvidence
                || a.uid != b.uid || a.startSeconds != b.startSeconds
                || a.startMicroseconds != b.startMicroseconds || a.matchReason != b.matchReason
                || a.matchRootReason != b.matchRootReason || a.matchParent != b.matchParent
                || a.matchRoot != b.matchRoot {
                return false
            }
            if !protectionEqual(a.protection, b.protection, at: evalTime) { return false }
        }
        return true
    }

    private static func protectionEqual(_ lhs: ProcessProtectionModel?, _ rhs: ProcessProtectionModel?, at evalTime: Double) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            return a.state == b.state
                && a.reason_code == b.reason_code
                && a.producer_boot_id == b.producer_boot_id
                && a.executor_boot_id == b.executor_boot_id
                && a.policy_version == b.policy_version
                && validityMatches(a.valid_until, b.valid_until, at: evalTime)
                && a.audit_identity_digest == b.audit_identity_digest
                && a.command_seq == b.command_seq
                && a.permit_generation == b.permit_generation
                && a.vpn_epoch == b.vpn_epoch
        default: return false
        }
    }

    private static func proxyEqual(_ lhs: ProxySnapshot?, _ rhs: ProxySnapshot?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            return a.entryState == b.entryState
                && a.entryReason == b.entryReason
                && a.entrySource == b.entrySource
                && a.endpoint == b.endpoint
                && a.listenerPID == b.listenerPID
                && a.listenerPath == b.listenerPath
                && a.apiState == b.apiState
                && a.apiReason == b.apiReason
                && a.mode == b.mode
                && a.coversProxy == b.coversProxy
                && a.expectedGroup == b.expectedGroup
                && a.expectedNode == b.expectedNode
                && a.selectedNode == b.selectedNode
                && a.globalNode == b.globalNode
                && a.pinned == b.pinned
                && a.selectionChanged == b.selectionChanged
                && a.listenerStarted == b.listenerStarted
                && a.flows == b.flows
                && observationEqual(a.connectionObservation, b.connectionObservation)
        default: return false
        }
    }

    private static func observationEqual(_ lhs: ConnectionObservation?, _ rhs: ConnectionObservation?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            return a.schema == b.schema
                && a.complete == b.complete
                && a.collectorState == b.collectorState
                && a.targetCount == b.targetCount
                && a.parsedCount == b.parsedCount
                && a.acceptedCount == b.acceptedCount
                && a.correlatedCount == b.correlatedCount
                && a.unconfirmedCount == b.unconfirmedCount
                && a.dropped == b.dropped
                && a.detail == b.detail
                && a.uiFilteredCount == b.uiFilteredCount
                && a.uiDropped == b.uiDropped
        default: return false
        }
    }

    private static func vpnSupervisionEqual(_ lhs: VpnSupervisionSnapshotModel?, _ rhs: VpnSupervisionSnapshotModel?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            return a.network_backend == b.network_backend
                && a.requires_migration == b.requires_migration
                && a.expectation == b.expectation
                && a.unavailable_reason == b.unavailable_reason
                && a.vpn_match == b.vpn_match
        default: return false
        }
    }

    private static func liveEgressEqual(_ lhs: LiveEgressModel?, _ rhs: LiveEgressModel?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            return a.ip == b.ip
                && a.country == b.country
                && a.city == b.city
                && a.asn == b.asn
                && a.is_hosting == b.is_hosting
                && a.vpn_mode == b.vpn_mode
                && a.selected_node == b.selected_node
                && a.proxy_chain == b.proxy_chain
                && a.context_id == b.context_id
                && a.vpn_epoch_id == b.vpn_epoch_id
        default: return false
        }
    }

    private static func channelSupervisionEqual(_ lhs: ChannelMonitorSnapshot?, _ rhs: ChannelMonitorSnapshot?, at evalTime: Double) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case (let a?, let b?):
            guard a.producer_boot_id == b.producer_boot_id,
                  a.saved_policy_version == b.saved_policy_version,
                  a.executor_boot_id == b.executor_boot_id,
                  liveEgressEqual(a.live_egress, b.live_egress),
                  a.families.count == b.families.count else {
                return false
            }
            for (key, famA) in a.families {
                guard let famB = b.families[key], familyStateEqual(famA, famB, at: evalTime) else {
                    return false
                }
            }
            return true
        default: return false
        }
    }

    private static func familyStateEqual(_ a: FamilyChannelMonitorState, _ b: FamilyChannelMonitorState, at evalTime: Double) -> Bool {
        return a.producer_boot_id == b.producer_boot_id
            && a.family == b.family
            && a.session_id == b.session_id
            && a.saved_policy_version == b.saved_policy_version
            && a.applied_policy_version == b.applied_policy_version
            && a.policy_sync_state == b.policy_sync_state
            && a.policy_sync_label_zh == b.policy_sync_label_zh
            && a.permit_generation == b.permit_generation
            && a.command_seq == b.command_seq
            && a.permit_state == b.permit_state
            && a.display_state == b.display_state
            && a.display_label_zh == b.display_label_zh
            && a.reason_code == b.reason_code
            && a.process_preserved == b.process_preserved
            && a.process_execution_state == b.process_execution_state
            && a.process_disposition_action == b.process_disposition_action
            && a.process_disposition_receipt == b.process_disposition_receipt
            && a.previous_process_disposition_receipts == b.previous_process_disposition_receipts
            && a.active_member_pids == b.active_member_pids
            && a.active_members == b.active_members
            && a.local_proxy_ready == b.local_proxy_ready
            && a.system_extension_active == b.system_extension_active
            && a.active_flows_count == b.active_flows_count
            && a.terminated_flows_count == b.terminated_flows_count
            && a.blocked_new_connections == b.blocked_new_connections
            && a.local_proxy_port == b.local_proxy_port
            && validityMatches(a.valid_until, b.valid_until, at: evalTime)
            && validityMatches(a.blocked_evidence_valid_until, b.blocked_evidence_valid_until, at: evalTime)
            && a.backend == b.backend
            && a.vpn_epoch == b.vpn_epoch
            && a.coverage_scope == b.coverage_scope
            && a.unmanaged_member_pids == b.unmanaged_member_pids
            && a.sandbox_ready == b.sandbox_ready
            && a.vpn_match == b.vpn_match
    }
}


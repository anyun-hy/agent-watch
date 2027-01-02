import AppKit
import Darwin
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Settings Auto-Sync Helper (Zero `hasUnsavedSettings` Button Lockout!)

@MainActor
func ensureAccountSettingsReady(_ store: SwitcherStore) async {
    guard store.hasUnsavedSettings, !store.busy else { return }
    await store.save()
    if !store.failure && !store.hasUnsavedSettings {
        await store.refreshBackground()
    }
}

// MARK: - Graceful Process Termination & Unmanaged Detection Helpers

enum GracefulQuitOutcome: Equatable, Sendable {
    case confirmed
    case incomplete(String)

    var isConfirmed: Bool {
        if case .confirmed = self { return true }
        return false
    }

    var failureMessage: String? {
        if case .incomplete(let message) = self { return message }
        return nil
    }
}

@MainActor
enum CockpitGracefulProcessTerminator {
    /// Delegates target selection, kernel audit-token revalidation, AppKit quit dispatch, and exit
    /// verification strictly to Rust `process-exit` (`prepareGraceful` + `executeGraceful`).
    /// Never enumerates `NSWorkspace` bundles in Swift, never sends direct signals from UI Views,
    /// and never escalates a graceful quit request into a forced SIGKILL.
    static func quitAll(
        product: MonitoredProduct,
        store: SwitcherStore,
        monitor: MonitorStore?,
        scope: String? = nil,
        clientID: String? = nil
    ) async -> GracefulQuitOutcome {
        if store.isFixture || monitor?.processControl.isFixture == true {
            return .confirmed
        }
        let control = monitor?.processControl ?? AIProcessControl()
        let sampled = monitor?.snapshot?.processes ?? []
        let backendPID = monitor?.snapshot?.health.pid
        let outcome: GracefulQuitOutcome
        do {
            let plan = try await control.prepareGraceful(
                product,
                sampled: sampled,
                backendPID: backendPID,
                scope: scope,
                clientID: clientID
            )
            if plan.targets.isEmpty {
                outcome = .confirmed
            } else {
                let receipt = try await control.executeGraceful(plan)
                outcome = receipt.complete
                    ? .confirmed
                    : .incomplete(receipt.message.isEmpty ? "目标客户端尚未确认退出，已中止后续动作。" : receipt.message)
            }
        } catch is CancellationError {
            outcome = .incomplete("已有关闭操作正在进行，请稍候再试。")
        } catch {
            outcome = .incomplete(error.localizedDescription)
        }

        monitor?.refresh(manual: true)
        await store.refreshBackground()
        return outcome
    }
}

@MainActor
func cockpitHasUnmanagedProcesses(
    product: MonitoredProduct,
    store: SwitcherStore,
    monitor: MonitorStore?
) -> Bool {
    if store.isSavedGuardPaused {
        return false
    }
    if let channel = monitor?.channelState(for: product) {
        if channel.managedMemberCount > 0 && !channel.hasUnmanagedMembers {
            return false
        }
        if channel.reason_code == "unmanaged_existing_processes" || channel.hasUnmanagedMembers {
            return true
        }
    }
    if let sess = store.sessionEvidence(for: product)?.session,
       (sess.state == "unmanaged" || sess.reason?.code == "unmanaged_existing_processes") {
        return true
    }
    let procs = (monitor?.snapshot?.processes ?? []).filter { $0.product == product }
    return procs.contains {
        $0.protection?.state == "unprotected" || $0.protection?.reason_code == "external_unmanaged_process"
    }
}

// MARK: - Cockpit Launch Mode & Sheet Routing

enum AntigravityLaunchClient: String, Equatable {
    case desktop = "antigravity"
    case ide = "antigravity_ide"
    case cli = "cli"

    var displayName: String {
        switch self {
        case .desktop: return "Antigravity"
        case .ide: return "Antigravity IDE"
        case .cli: return "agy CLI"
        }
    }

    var brand: ServiceBrand {
        self == .ide ? .antigravityIDE : .antigravity
    }

    var checkTargetName: String {
        switch self {
        case .desktop: return "antigravity-desktop"
        case .ide: return "antigravity-ide"
        case .cli: return "antigravity-cli"
        }
    }
}

enum CockpitLaunchRequest: Identifiable, Equatable {
    case desktop(MonitoredProduct)
    case cli(MonitoredProduct)
    case switchAndLaunch(MonitoredProduct, slot: String, isFreshLogin: Bool)
    case antigravity(client: AntigravityLaunchClient, slot: String?, isFreshLogin: Bool)

    var id: String {
        switch self {
        case .desktop(let p): return "desktop-\(p.rawValue)"
        case .cli(let p): return "cli-\(p.rawValue)"
        case .switchAndLaunch(let p, let slot, let fresh): return "switch-\(p.rawValue)-\(slot)-\(fresh)"
        case .antigravity(let client, let slot, let fresh):
            return "agy-\(client.rawValue)-\(slot ?? "active")-\(fresh)"
        }
    }

    var product: MonitoredProduct {
        switch self {
        case .desktop(let p), .cli(let p), .switchAndLaunch(let p, _, _): return p
        case .antigravity: return .antigravity
        }
    }

    var brand: ServiceBrand {
        switch self {
        case .antigravity(let client, _, _): return client.brand
        default: return product.brand
        }
    }

    var productTitle: String {
        product.title
    }

    var modalTitle: String {
        switch self {
        case .desktop:
            return "受控启动安全预检 · \(product == .claude ? "Claude 桌面端" : "ChatGPT / Codex 桌面端")"
        case .cli:
            return "受控终端启动预检 · \(product == .claude ? "Claude CLI" : "Codex CLI")"
        case .switchAndLaunch(_, let slot, let isFresh):
            return isFresh
                ? "启动桌面端登新号安全预检 · \(productTitle) 槽位 \(slot)"
                : "切号并启动桌面端预检 · \(productTitle) 槽位 \(slot)"
        case .antigravity(let client, let slot, let isFresh):
            if let slot {
                if isFresh {
                    return "启动 \(client.displayName) 登新号安全预检 · 槽位 \(slot)"
                }
                return "切号并启动 \(client.displayName) 预检 · 槽位 \(slot)"
            }
            return client == .cli
                ? "受控终端启动预检 · Antigravity CLI (agy)"
                : "受控启动安全预检 · \(client.displayName)"
        }
    }

    var confirmButtonTitle: String {
        switch self {
        case .desktop:
            return "检查通过 · 立即启动\(product == .claude ? " Claude " : " ")桌面端"
        case .cli:
            return "检查通过 · 在终端启动 \(product == .claude ? "Claude CLI" : "Codex CLI")"
        case .switchAndLaunch(_, let slot, let isFresh):
            return isFresh ? "检查通过 · 打开槽位 \(slot) 桌面端登新号" : "检查通过 · 切至槽位 \(slot) 并启动桌面端"
        case .antigravity(let client, let slot, let isFresh):
            if let slot {
                if isFresh {
                    return "检查通过 · 打开槽位 \(slot) \(client.displayName) 登新号"
                }
                return client == .cli
                    ? "检查通过 · 切至槽位 \(slot) 并在终端启动 agy CLI"
                    : "检查通过 · 切至槽位 \(slot) 并启动 \(client.displayName)"
            }
            return client == .cli
                ? "检查通过 · 在终端启动 agy CLI"
                : "检查通过 · 立即启动 \(client.displayName)"
        }
    }
}

// MARK: - Unified Catalog-Driven Multi-Agent Slot Workspace (`AgentSlotWorkspaceView`)

typealias CockpitAccountWorkspaceView = AgentSlotWorkspaceView

struct AgentSlotWorkspaceView: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var presence: WorkspaceDesktopPresence? = nil
    let p: Palette
    var onConfirmPruneClaude: ((AIProductVersionsInfo) -> Void)? = nil
    var onConfirmPruneChatGPT: ((AIProductVersionsInfo) -> Void)? = nil
    var onConfirmPrune: ((MonitoredProduct, AIProductVersionsInfo) -> Void)? = nil
    var onOpenProtectionSettings: ((MonitoredProduct) -> Void)? = nil
    var onOpenClaudeProtectionSettings: (() -> Void)? = nil
    var onOpenChatGPTProtectionSettings: (() -> Void)? = nil
    var onOpenAntigravityProtectionSettings: (() -> Void)? = nil
    var onFinishedSwitch: (() -> Void)? = nil

    @AppStorage("accountsWorkspacePlatformTab") private var rawTab = "claude"
    @State private var showConversationSyncSheet = false

    private var activeTab: AccountsWorkspacePlatformTab {
        AccountsWorkspacePlatformTab.resolved(rawTab)
    }

    private var activeMonitoredProduct: MonitoredProduct {
        switch activeTab {
        case .claude: return .claude
        case .chatgpt: return .openAI
        case .antigravity: return .antigravity
        }
    }

    private var dynamicSelectedAgent: MatrixProjectedAgentMeta? {
        let key = rawTab.trimmingCharacters(in: .whitespacesAndNewlines)
        return store.policyMatrix.agents.first(where: {
            $0.monitoredProduct == nil && $0.agent_id == key
        })
    }

    private var activeAgentId: String {
        dynamicSelectedAgent?.agent_id ?? activeMonitoredProduct.accountProductArg
    }

    private var activeAgentTitle: String {
        dynamicSelectedAgent?.display_name ?? activeMonitoredProduct.title
    }

    private var accountCapableAgents: [MatrixProjectedAgentMeta] {
        store.policyMatrix.agents.filter(\.supports_accounts)
    }

    var body: some View {
        let currentTab = activeTab
        let currentAgentId = activeAgentId
        let currentTitle = activeAgentTitle
        let syncEnabled = store.matrixBoolValue(
            agentId: currentAgentId,
            policyId: "conversation_sync"
        )
        VStack(alignment: .leading, spacing: 11) {
            AccountsPlatformSwitcherBar(store: store, monitor: monitor, p: p)

            HStack(spacing: 10) {
                Image(systemName: "arrow.left.arrow.right.square")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(syncEnabled ? p.mint : p.secondary)
                Text(tr(syncEnabled
                     ? "\(currentTitle) 跨账号对话同步已授权开启：支持选择指定对话定向同步 (A → B) 或导出纯净 JSON 会话包"
                     : "\(currentTitle) 跨账号对话同步当前默认关闭：随时可独立导出会话文件，或开启同产品定向对话同步"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Button {
                    showConversationSyncSheet = true
                } label: {
                    Label(tr("跨账号对话同步 / 导出会话…"), systemImage: "bubble.left.and.bubble.right")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(p.border.opacity(0.55), lineWidth: 0.6)
            )

            Group {
                if let extra = dynamicSelectedAgent {
                    dynamicRegisteredAgentPanel(extra)
                } else {
                    platformPanel(for: currentTab)
                }
            }
            .animation(nil, value: rawTab)
        }
        .sheet(isPresented: $showConversationSyncSheet) {
            ConversationSyncWorkspaceSheet(
                agentId: activeAgentId,
                agentTitle: activeAgentTitle,
                store: store,
                p: p,
                onClose: { showConversationSyncSheet = false }
            )
        }
    }

    private func dynamicRegisteredAgentPanel(_ agent: MatrixProjectedAgentMeta) -> some View {
        DynamicAgentAccountWorkspaceView(
            agent: agent,
            store: store,
            monitor: monitor,
            p: p,
            onOpenConversationSync: { showConversationSyncSheet = true },
            onFinishedSwitch: onFinishedSwitch
        )
    }

    @ViewBuilder
    private func platformPanel(for tab: AccountsWorkspacePlatformTab) -> some View {
        switch tab {
        case .claude:
            claudePanel
        case .chatgpt:
            chatGPTPanel
        case .antigravity:
            AntigravityAccountPanel(
                store: store,
                monitor: monitor,
                presence: presence,
                p: p,
                onOpenProtectionSettings: {
                    if let onOpenAntigravityProtectionSettings {
                        onOpenAntigravityProtectionSettings()
                    } else {
                        onOpenProtectionSettings?(.antigravity)
                    }
                },
                onFinishedSwitch: onFinishedSwitch
            )
        }
    }

    private var claudePanel: some View {
        UnifiedProductAccountCard(
            product: .claude,
            store: store,
            monitor: monitor,
            presence: presence,
            p: p,
            onConfirmPrune: { info in
                if let onConfirmPruneClaude {
                    onConfirmPruneClaude(info)
                } else {
                    onConfirmPrune?(.claude, info)
                }
            },
            onOpenProtectionSettings: {
                if let onOpenClaudeProtectionSettings {
                    onOpenClaudeProtectionSettings()
                } else {
                    onOpenProtectionSettings?(.claude)
                }
            },
            onFinishedSwitch: onFinishedSwitch,
            embeddedInWorkspace: true
        )
    }

    private var chatGPTPanel: some View {
        ChatGPTAccountPanel(
            store: store,
            monitor: monitor,
            presence: presence,
            p: p,
            onConfirmPrune: { info in
                if let onConfirmPruneChatGPT {
                    onConfirmPruneChatGPT(info)
                } else {
                    onConfirmPrune?(.openAI, info)
                }
            },
            onOpenProtectionSettings: {
                if let onOpenChatGPTProtectionSettings {
                    onOpenChatGPTProtectionSettings()
                } else {
                    onOpenProtectionSettings?(.openAI)
                }
            },
            onFinishedSwitch: onFinishedSwitch,
            embeddedInWorkspace: true
        )
    }
}

// MARK: - Unified Product Account Card (100% Consistent & SwitcherPage-Compatible)

struct UnifiedProductAccountCard: View {
    let product: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var presence: WorkspaceDesktopPresence? = nil
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    var onOpenProtectionSettings: (() -> Void)? = nil
    var initialError: String? = nil
    var onFinishedSwitch: (() -> Void)? = nil
    var embeddedInWorkspace: Bool = false

    @AppStorage("accountsWorkspacePlatformTab") private var workspacePlatformTab = "claude"
    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"
    @State private var launchRequest: CockpitLaunchRequest?
    @State private var fastLaunchError: String?
    @State private var fastLaunching = false
    @State private var quittingProcesses = false
    @State private var bindingSlotID: String?
    @State private var confirmUnbindSlotID: String?
    @State private var confirmOverwriteSlotID: String?
    @State private var confirmUnbindPassportSlotID: String?
    @State private var confirmResetCLISlotID: String?
    @State private var confirmClearUnassignedLive = false
    @State private var unbindingSlotID: String?
    @State private var unbindingPassportSlotID: String?
    @State private var reconcilingSlotID: String?
    @State private var importingLegacySlots = false
    @State private var resettingCLISlotID: String?
    @State private var showHealthSheet = false
    @State private var showConfigSheet = false
    @State private var chatGPTImportPreferredSlot: String?
    @State private var openConfigAfterHealthDismiss = false
    @State private var savingSlotID: String?
    @State private var switchingSlotID: String?
    @State private var localNotice: String?
    @State private var activation = 0

    private var activeTab: AccountsWorkspacePlatformTab {
        AccountsWorkspacePlatformTab.resolved(workspacePlatformTab)
    }

    private var shouldRenderProductCard: Bool {
        if embeddedInWorkspace { return true }
        switch activeTab {
        case .claude:
            return product == .claude
        case .chatgpt:
            return product == .openAI
        case .antigravity:
            return false
        }
    }

    private var accountState: SwitcherAccountState? {
        product == .claude ? store.accounts : store.chatGPTAccounts
    }

    private var versionsInfo: AIProductVersionsInfo? {
        product == .claude ? store.aiVersions?.claude : store.aiVersions?.chatgpt
    }

    private var fallbackDesktopVersion: String? {
        if product == .claude {
            return store.accounts?.app_version
        }
        return store.chatGPTAccounts?.app_version ?? (store.chatgptVersion.isEmpty ? nil : store.chatgptVersion)
    }

    private var moduleTitle: String {
        product == .claude ? "Claude" : "ChatGPT / Codex"
    }

    private var desktopBrandName: String {
        if product == .claude {
            return "Claude"
        }
        let bid = (versionsInfo?.desktop.selected_bundle_id ?? "").lowercased()
        let path = (versionsInfo?.desktop.selected_path ?? "").lowercased()
        if bid.contains("codex") || path.contains("codex.app") {
            return "Codex"
        }
        if bid.contains("openai.chat") || path.contains("chatgpt.app") {
            return "ChatGPT"
        }
        return "Codex"
    }

    private var fingerprintKeyLabel: String {
        product == .claude ? "ant-did" : "inst"
    }

    private var isDesktopRunning: Bool {
        let target = GraphLaunchTarget(product: product)
        if let presence = presence ?? monitor?.desktopPresence {
            if target.hasRunningDesktop(in: presence) { return true }
        }
        if let procs = monitor?.snapshot?.processes {
            return target.hasRunningDesktop(in: procs)
        }
        return false
    }

    private var hasAnyRunningProcess: Bool {
        if isDesktopRunning { return true }
        return monitor?.snapshot?.processes.contains { $0.product == product } == true
    }

    private var hasUnmanagedRunningProcess: Bool {
        cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor)
    }

    private var isDesktopRunningUnprotected: Bool {
        isDesktopRunning && hasUnmanagedRunningProcess
    }

    private var isControlledDesktopRunning: Bool {
        isDesktopRunning && !isDesktopRunningUnprotected
    }

    private var activeSlotInfo: (slotID: String?, slot: SwitcherAccountSlot?) {
        guard let state = accountState else { return (nil, nil) }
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

    private var statusBadge: (text: String, color: Color) {
        if quittingProcesses {
            return ("正在优雅退出进程…", p.amber)
        }
        if fastLaunching {
            return ("正在受控启动…", p.mint)
        }
        if let rec = reconcilingSlotID {
            return ("正在同步至 \(rec)…", p.blue)
        }
        if let sw = switchingSlotID ?? (product == .openAI ? store.switchingChatGPTSlot : nil) {
            return ("正在切换至 \(sw)…", p.blue)
        }
        if isDesktopRunning && store.isSavedGuardPaused {
            return ("服务在线 · 保护已暂停", p.amber)
        }
        if isDesktopRunningUnprotected {
            return ("⚠ 未受控运行中", p.amber)
        }
        if product == .claude, store.accounts?.legacy_conflict != nil {
            return ("跨工具切换 · 待同步", p.amber)
        }
        if accountState?.active_unassigned != nil {
            return ("新号已登录 · 待归槽", p.amber)
        }
        if let id = accountState?.effectiveCurrentSlot {
            if accountState?.accounts.first(where: { $0.id == id })?.login_state == "token_expired" {
                return ("令牌已失效 · 槽位 \(id)", p.amber)
            }
            return (isControlledDesktopRunning ? "受控运行中 · 槽位 \(id)" : "当前生效 · 槽位 \(id)", p.mint)
        }
        return ("动态槽位待命", p.secondary)
    }

    // NOTE: Never block slot switching or controlled launch on `store.hasUnsavedSettings`!
    private var isCardBusy: Bool {
        store.busy || fastLaunching || quittingProcesses
            || savingSlotID != nil || switchingSlotID != nil
            || reconcilingSlotID != nil || importingLegacySlots || unbindingSlotID != nil || unbindingPassportSlotID != nil
            || (product == .openAI && store.switchingChatGPTSlot != nil)
            || store.accounts?.recovery_required == true
            || accountState?.recovery_required == true
            || (product == .claude && store.accounts?.legacy_conflict != nil)
    }

    @ViewBuilder
    var body: some View {
        if shouldRenderProductCard {
            productSurfaceCard
        }
    }

    private var productSurfaceCard: some View {
        Surface(p, padding: 14, fill: p.containerTray) {
            VStack(alignment: .leading, spacing: 11) {
                engineerHeaderBar
                reconcileOrConflictBanner
                importableLegacyBanner
                expiredTokenBanner

                if let state = accountState {
                    let occupiedSlots = state.accounts.filter {
                        $0.stored || $0.saved == true
                    }
                    let nextFreeSlotID: String? = SwitcherStore.nextFreeSlotID(occupied: occupiedSlots.map(\.id))
                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(), spacing: 12, alignment: .top),
                            GridItem(.flexible(), spacing: 12, alignment: .top)
                        ],
                        spacing: 12
                    ) {
                        ForEach(occupiedSlots) { slot in
                            CockpitSlotCard(
                                product: product,
                                desktopBrandName: desktopBrandName,
                                slot: slot,
                                state: state,
                                isDesktopRunning: isControlledDesktopRunning,
                                isDesktopRunningUnprotected: isDesktopRunningUnprotected,
                                isBusy: isCardBusy,
                                isLaunchBusy: store.busy || fastLaunching || quittingProcesses || (monitor?.processControl.busy == true),
                                isSavingThisSlot: savingSlotID == slot.id,
                                isSwitchingThisSlot: switchingSlotID == slot.id,
                                isUnbindingThisSlot: unbindingSlotID == slot.id,
                                isUnbindingPassportThisSlot: unbindingPassportSlotID == slot.id,
                                isResettingCLIThisSlot: resettingCLISlotID == slot.id,
                                isLaunchingBrowserThisSlot: store.isLaunchingBrowser(product, slot: slot.id),
                                p: p,
                                onLaunchActiveDesktop: {
                                    if isDesktopRunningUnprotected {
                                        Task { await quitUnmanagedAndTriggerLaunch(.desktop(product)) }
                                    } else {
                                        triggerLaunchRequest(.desktop(product))
                                    }
                                },
                                onLaunchActiveCLI: {
                                    triggerLaunchRequest(.cli(product))
                                },
                                onSaveQuietly: { targetSlot in
                                    Task {
                                        savingSlotID = targetSlot
                                        await ensureAccountSettingsReady(store)
                                        _ = await store.saveActiveAccountQuietly(product, to: targetSlot)
                                        savingSlotID = nil
                                    }
                                },
                                onSwitchQuietly: { targetSlot in
                                    Task {
                                        switchingSlotID = targetSlot
                                        await ensureAccountSettingsReady(store)
                                        let ok = await store.switchAccountQuietly(product, to: targetSlot)
                                        switchingSlotID = nil
                                        if ok { onFinishedSwitch?() }
                                    }
                                },
                                onSwitchAndLaunch: { targetSlot, isFresh in
                                    let req = CockpitLaunchRequest.switchAndLaunch(product, slot: targetSlot, isFreshLogin: isFresh)
                                    if isDesktopRunningUnprotected {
                                        Task { await quitUnmanagedAndTriggerLaunch(req) }
                                    } else {
                                        triggerLaunchRequest(req)
                                    }
                                },
                                onLaunchBrowser: { targetSlot in
                                    Task {
                                        await ensureAccountSettingsReady(store)
                                        await store.launchControlledBrowser(product: product, slot: targetSlot)
                                        monitor?.refresh(manual: true)
                                    }
                                },
                                onEditPassport: { targetSlot in
                                    bindingSlotID = targetSlot
                                },
                                onUnbindPassport: { targetSlot in
                                    confirmUnbindPassportSlotID = targetSlot
                                },
                                onRequestUnbindSlot: { targetSlot in
                                    confirmUnbindSlotID = targetSlot
                                },
                                onResetSlotCLI: { targetSlot in
                                    confirmResetCLISlotID = targetSlot
                                },
                                onExportSlotDiagnostic: { targetSlot in
                                    copySanitizedSlotDiagnostic(slotID: targetSlot)
                                },
                                onOpenHealthSheet: {
                                    showHealthSheet = true
                                }
                            )
                        }

                        // Compact "+" add-account card: strictly appends to a new empty slot, never overwrites existing ones.
                        addAccountSlotCard(nextFreeSlotID: nextFreeSlotID)
                    }
                } else {
                    Text(tr(product == .openAI
                         ? (store.chatGPTAccountsError ?? (store.loaded ? "尚未读取到 ChatGPT 槽位信息。" : "正在读取账号状态…"))
                         : (store.loaded ? "尚未读取到 Claude 槽位信息。" : "正在读取账号状态…")))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }

                if store.accounts?.recovery_required == true || accountState?.recovery_required == true {
                    HStack {
                        InlineNotice(title: "存在未完成的账号切换事务",
                                     detail: "上次切换中断，写操作已暂停；可按事务日志安全找回原资料。",
                                     symbol: "arrow.counterclockwise.circle", tint: p.amber, p: p)
                        Button(tr("恢复账号资料")) {
                            Task {
                                await ensureAccountSettingsReady(store)
                                await store.perform(["account", "recover", "--product", product.accountProductArg, "--apply"])
                                await store.refreshChatGPTAccounts()
                                await store.refreshAntigravityAccounts()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.busy)
                    }
                }
            }
        }
        .task(id: activation) {
            if product == .openAI {
                await store.refreshChatGPTAccounts(maxAge: 10.0)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            if product == .openAI { activation += 1 }
        }
        .sheet(item: $launchRequest) { req in
            MandatoryLaunchPreflightSheet(
                request: req,
                store: store,
                monitor: monitor,
                p: p,
                onCompleted: {
                    fastLaunchError = nil
                    launchRequest = nil
                    if case .switchAndLaunch = req {
                        onFinishedSwitch?()
                    }
                },
                onCancel: {
                    fastLaunchError = nil
                    launchRequest = nil
                },
                onOpenProtectionSettings: onOpenProtectionSettings,
                initialError: fastLaunchError
            )
            .watchDisplayEnvironment()
        }
        .sheet(isPresented: Binding(
            get: { bindingSlotID != nil },
            set: { if !$0 { bindingSlotID = nil } }
        )) {
            if let slotID = bindingSlotID {
                SlotPassportBindSheet(
                    product: product,
                    slotID: slotID,
                    existingPassport: accountState?.accounts.first(where: { $0.id == slotID })?.slot_passport,
                    siblingPassports: accountState?.accounts.filter({ $0.id != slotID }).compactMap(\.slot_passport) ?? [],
                    store: store,
                    monitor: monitor,
                    p: p,
                    onClose: { bindingSlotID = nil }
                )
                .watchDisplayEnvironment()
            }
        }
        .sheet(
            isPresented: $showHealthSheet,
            onDismiss: {
                if openConfigAfterHealthDismiss {
                    openConfigAfterHealthDismiss = false
                    showConfigSheet = true
                }
            }
        ) {
            ProductHealthCheckSheet(
                product: product,
                store: store,
                p: p,
                onOpenConfig: {
                    openConfigAfterHealthDismiss = true
                    showHealthSheet = false
                },
                onClose: { showHealthSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .sheet(isPresented: $showConfigSheet) {
            ProductLaunchConfigSheet(
                product: product,
                store: store,
                monitor: monitor,
                p: p,
                onConfirmPrune: onConfirmPrune,
                onOpenProtectionSettings: onOpenProtectionSettings,
                onClose: { showConfigSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .sheet(isPresented: Binding(
            get: { chatGPTImportPreferredSlot != nil },
            set: { if !$0 { chatGPTImportPreferredSlot = nil } }
        )) {
            if let slotID = chatGPTImportPreferredSlot {
                ChatGPTTokenImportSheet(
                    preferredSlot: slotID,
                    store: store,
                    p: p,
                    onClose: { chatGPTImportPreferredSlot = nil }
                )
                .watchDisplayEnvironment()
            }
        }
        .onChange(of: confirmUnbindSlotID) { _, slot in
            guard let slot else { return }
            store.beginDestructiveConfirmation(product, slot: slot, actions: [.unbindArchive, .unbindAndPurgeLive])
        }
        .onChange(of: confirmOverwriteSlotID) { _, slot in
            guard let slot else { return }
            store.beginDestructiveConfirmation(product, slot: slot, actions: [.overwriteArchive])
        }
        .onChange(of: confirmUnbindPassportSlotID) { _, slot in
            guard let slot else { return }
            store.beginDestructiveConfirmation(product, slot: slot, actions: [.cleanupEnvironment])
        }
        .onChange(of: confirmResetCLISlotID) { _, slot in
            guard let slot else { return }
            store.beginDestructiveConfirmation(.claude, slot: slot, actions: [.resetCLI])
        }
        .onChange(of: confirmClearUnassignedLive) { _, active in
            guard active else { return }
            store.beginDestructiveConfirmation(product, slot: nil, actions: [.clearUnassignedLive])
        }
        .alert(
            tr("删除 / 解绑 \(moduleTitle) 槽位 \(confirmUnbindSlotID ?? "")？"),
            isPresented: Binding(
                get: { confirmUnbindSlotID != nil },
                set: { if !$0 { confirmUnbindSlotID = nil } }
            )
        ) {
            let cancelledSlot = confirmUnbindSlotID
            Button(tr("取消"), role: .cancel) {
                if let cancelledSlot {
                    store.cancelDestructiveConfirmation(product, slot: cancelledSlot, actions: [.unbindArchive, .unbindAndPurgeLive])
                }
                confirmUnbindSlotID = nil
            }
            if let targetSlot = confirmUnbindSlotID {
                let isCur = accountState?.current == targetSlot
                    || (accountState?.current == nil && accountState?.selected == targetSlot)
                if isCur {
                    Button(tr("彻底移除并退出本机登录"), role: .destructive) {
                        confirmUnbindSlotID = nil
                        Task {
                            unbindingSlotID = targetSlot
                            await ensureAccountSettingsReady(store)
                            _ = await store.unbindAccountSlot(product, slot: targetSlot, purgeLiveLogin: true)
                            unbindingSlotID = nil
                        }
                    }
                    Button(tr("仅解绑槽位归档（保留本机登录）")) {
                        confirmUnbindSlotID = nil
                        Task {
                            unbindingSlotID = targetSlot
                            await ensureAccountSettingsReady(store)
                            _ = await store.unbindAccountSlot(product, slot: targetSlot, purgeLiveLogin: false)
                            unbindingSlotID = nil
                        }
                    }
                } else {
                    Button(tr("确认删除并清空槽位 \(targetSlot)"), role: .destructive) {
                        confirmUnbindSlotID = nil
                        Task {
                            unbindingSlotID = targetSlot
                            await ensureAccountSettingsReady(store)
                            _ = await store.unbindAccountSlot(product, slot: targetSlot, purgeLiveLogin: false)
                            unbindingSlotID = nil
                        }
                    }
                }
            }
        } message: {
            let targetSlot = confirmUnbindSlotID ?? ""
            let isCur = accountState?.current == targetSlot
                || (accountState?.current == nil && accountState?.selected == targetSlot)
            Text(tr(isCur
                ? "槽位 \(targetSlot) 是当前生效槽位（请先确认客户端已退出）：\n•「彻底移除并退出本机登录」：删除槽位存档并安全退出本机活动登录凭证（本地代码与会话历史完整保留），卡片彻底消失；\n•「仅解绑槽位归档」：删除槽位存档但保留本机当前已登录状态。"
                : "将清除槽位 \(targetSlot) 已保存的加密凭据快照、独立浏览器缓存与专属 IP/环境绑定，槽位卡片将立即从列表移除。"))
        }
        .alert(
            tr("用当前新账号覆盖 \(moduleTitle) 槽位 \(confirmOverwriteSlotID ?? "")？"),
            isPresented: Binding(
                get: { confirmOverwriteSlotID != nil },
                set: { if !$0 { confirmOverwriteSlotID = nil } }
            )
        ) {
            let cancelledSlot = confirmOverwriteSlotID
            Button(tr("取消"), role: .cancel) {
                if let cancelledSlot {
                    store.cancelDestructiveConfirmation(product, slot: cancelledSlot, actions: [.overwriteArchive])
                }
                confirmOverwriteSlotID = nil
            }
            if let targetSlot = confirmOverwriteSlotID {
                Button(tr("确认替换槽位 \(targetSlot)"), role: .destructive) {
                    confirmOverwriteSlotID = nil
                    Task {
                        reconcilingSlotID = targetSlot
                        await ensureAccountSettingsReady(store)
                        _ = await store.reconcileActiveAccount(
                            product,
                            to: targetSlot,
                            allowOverwrite: true,
                            syncLegacyBackup: false
                        )
                        reconcilingSlotID = nil
                    }
                }
            }
        } message: {
            let targetSlot = confirmOverwriteSlotID ?? ""
            let oldLabel = accountState?.accounts.first(where: { $0.id == targetSlot })?.account_label
            if let oldLabel, !oldLabel.isEmpty {
                Text(tr("槽位 \(targetSlot) 原存档账号（\(oldLabel)）将被当前本机已登录的新账号替换覆盖。若想同时保留两个账号，请取消并选择存入另一空槽。"))
            } else {
                Text(tr("槽位 \(targetSlot) 中原有的账号快照将被当前本机已登录的新账号替换覆盖。"))
            }
        }
        .alert(
            tr("解除 \(moduleTitle) 槽位 \(confirmUnbindPassportSlotID ?? "") 专属环境绑定？"),
            isPresented: Binding(
                get: { confirmUnbindPassportSlotID != nil },
                set: { if !$0 { confirmUnbindPassportSlotID = nil } }
            )
        ) {
            let cancelledSlot = confirmUnbindPassportSlotID
            Button(tr("取消"), role: .cancel) {
                if let cancelledSlot {
                    store.cancelDestructiveConfirmation(product, slot: cancelledSlot, actions: [.cleanupEnvironment])
                }
                confirmUnbindPassportSlotID = nil
            }
            if let targetSlot = confirmUnbindPassportSlotID {
                Button(tr("解除此槽位绑定"), role: .destructive) {
                    confirmUnbindPassportSlotID = nil
                    Task {
                        unbindingPassportSlotID = targetSlot
                        await ensureAccountSettingsReady(store)
                        _ = await store.unbindSlotPassport(product, slot: targetSlot)
                        unbindingPassportSlotID = nil
                    }
                }
            }
        } message: {
            Text(tr("解除专属环境绑定后，该槽位账号恢复跟随全局环境基准，已保存的账号凭据与会话历史不受影响。"))
        }
        .alert(
            tr("重置 Claude 槽位 \(confirmResetCLISlotID ?? "") 的独立 CLI 登录态？"),
            isPresented: Binding(
                get: { confirmResetCLISlotID != nil },
                set: { if !$0 { confirmResetCLISlotID = nil } }
            )
        ) {
            let cancelledSlot = confirmResetCLISlotID
            Button(tr("取消"), role: .cancel) {
                if let cancelledSlot {
                    store.cancelDestructiveConfirmation(.claude, slot: cancelledSlot, actions: [.resetCLI])
                }
                confirmResetCLISlotID = nil
            }
            if let targetSlot = confirmResetCLISlotID {
                Button(tr("重置本槽 CLI 登录"), role: .destructive) {
                    confirmResetCLISlotID = nil
                    Task {
                        resettingCLISlotID = targetSlot
                        await ensureAccountSettingsReady(store)
                        _ = await store.resetClaudeSlotCLI(slot: targetSlot)
                        resettingCLISlotID = nil
                    }
                }
            }
        } message: {
            Text(tr("仅清理指定槽位的独立 CLI 授权凭据，不影响桌面端登录、其他槽位及本地代码与会话历史。"))
        }
        .alert(
            tr("清空未归槽登录态？"),
            isPresented: Binding(
                get: { confirmClearUnassignedLive },
                set: { if !$0 { confirmClearUnassignedLive = false } }
            )
        ) {
            Button(tr("取消"), role: .cancel) {
                store.cancelDestructiveConfirmation(product, slot: nil, actions: [.clearUnassignedLive])
                confirmClearUnassignedLive = false
            }
            Button(tr("清空未归槽登录态"), role: .destructive) {
                confirmClearUnassignedLive = false
                Task {
                    await ensureAccountSettingsReady(store)
                    _ = await store.clearUnassignedLiveLogin(product)
                }
            }
        } message: {
            Text(tr("将退出当前本机尚未归入任何槽位的登录凭证；所有已归档槽位的存档与会话历史保持不变。"))
        }
    }

    private func addAccountSlotCard(nextFreeSlotID: String?) -> some View {
        let resolvedFreeSlot = nextFreeSlotID ?? "A"
        let headerTitle = tr("添加账号")
        let headerSubtitle = tr("仅新增至空闲槽位 \(resolvedFreeSlot)，按需自动扩展，不会覆盖已有账号")
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "plus.circle.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(p.blue)
                VStack(alignment: .leading, spacing: 1.5) {
                    Text(headerTitle)
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(p.text)
                    Text(headerSubtitle)
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(2)
                }
                Spacer(minLength: 0)
            }
            if let freeSlot = Optional(resolvedFreeSlot) {
                HStack(spacing: 6) {
                    Button {
                        let req = CockpitLaunchRequest.switchAndLaunch(product, slot: freeSlot, isFreshLogin: true)
                        if isDesktopRunningUnprotected {
                            Task { await quitUnmanagedAndTriggerLaunch(req) }
                        } else {
                            triggerLaunchRequest(req)
                        }
                    } label: {
                        Label(tr("登新号"), systemImage: "plus")
                            .font(WatchTypography.captionStrong)
                    }
                    .buttonStyle(WatchSoftAccentButtonStyle(p: p))
                    .disabled(isCardBusy || store.busy || fastLaunching)

                    Button {
                        Task {
                            await ensureAccountSettingsReady(store)
                            await store.launchControlledBrowser(product: product, slot: freeSlot)
                            monitor?.refresh(manual: true)
                        }
                    } label: {
                        Label(tr("隔离网页"), systemImage: "globe")
                            .font(WatchTypography.small.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isCardBusy || store.busy)

                    if product == .openAI {
                        Button {
                            chatGPTImportPreferredSlot = freeSlot
                        } label: {
                            Text(tr("导入 JSON…"))
                                .font(WatchTypography.small.weight(.medium))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(isCardBusy || store.busy)
                    }
                }
            }
        }
        .padding(13)
        .frame(maxWidth: .infinity, minHeight: 112, alignment: .leading)
        .background(p.elevated.opacity(p.dark ? 0.36 : 0.55), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(p.border, style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        )
    }

    // MARK: - Sanitized Slot Telemetry Export (`⋯` Menu)

    private func copySanitizedSlotDiagnostic(slotID: String) {
        let slot = accountState?.accounts.first(where: { $0.id == slotID })
        let isCur = accountState?.effectiveCurrentSlot == slotID
        let stateTag: String = {
            if isCur { return "active" }
            if slot?.stored == true || slot?.saved == true { return "archived" }
            if slot?.profile_state == "active_unarchived" { return "active_unarchived" }
            return "empty"
        }()
        let fp = slot?.device_id_short ?? "pending"
        let plan = slot?.plan_type ?? "none"
        let cliSync = product == .claude ? (slot?.cli_sync_state ?? "n/a") : ((slot?.stored == true || isCur) ? "codex_synced" : "empty")
        let passportInfo: String = {
            guard let pp = slot?.slot_passport, pp.enabled else { return "global_baseline(shared_node_ok)" }
            return "\(pp.bound_country)/\(pp.canonicalCityDisplay ?? "--")/\(pp.bound_asn ?? "--")/\(pp.ip_policy)"
        }()
        let summary = "[\(moduleTitle) Slot \(slotID)] state=\(stateTag) plan=\(plan) \(fingerprintKeyLabel)=fp:\(fp) cli=\(cliSync) passport=\(passportInfo)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(summary, forType: .string)
        localNotice = "已复制槽位 \(slotID) 脱敏隔离诊断摘要至剪贴板。"
    }

    // MARK: - Fast-Path Launch & Preflight Dispatch

    private func triggerLaunchRequest(_ req: CockpitLaunchRequest) {
        Task { @MainActor in
            fastLaunchError = nil
            await ensureAccountSettingsReady(store)
            launchRequest = req
        }
    }

    private func quitUnmanagedAndTriggerLaunch(_ req: CockpitLaunchRequest) async {
        guard !quittingProcesses else { return }
        quittingProcesses = true
        fastLaunchError = nil
        await ensureAccountSettingsReady(store)
        let outcome = await CockpitGracefulProcessTerminator.quitAll(
            product: product,
            store: store,
            monitor: monitor,
            scope: "unmanaged_only"
        )
        quittingProcesses = false
        guard outcome.isConfirmed else {
            let msg = outcome.failureMessage ?? "现有客户端实例尚未退出，已取消后续受控启动请求。"
            fastLaunchError = msg
            store.setAccountNotice(product, msg, isError: true)
            return
        }
        triggerLaunchRequest(req)
    }

    private func executeFastPathLaunch(_ req: CockpitLaunchRequest) async {
        guard !fastLaunching, !store.busy else { return }
        fastLaunching = true
        defer { fastLaunching = false }
        store.dismissMessage()

        switch req {
        case .desktop(let prod):
            let args = GraphLaunchTarget(product: prod).arguments
            await store.perform(args)
            if store.failure {
                let errMsg = store.message.trimmingCharacters(in: .whitespacesAndNewlines)
                if !errMsg.isEmpty {
                    fastLaunchError = errMsg
                    localNotice = errMsg
                }
                launchRequest = req
            } else {
                monitor?.refresh(manual: true)
            }

        case .cli(let prod):
            let targetArg = prod == .claude ? "claude-cli" : "codex-cli"
            await store.perform(["checkdetail", "--online", "--require-ready", "--target", targetArg], refresh: false)
            if store.failure {
                let errMsg = store.message.trimmingCharacters(in: .whitespacesAndNewlines)
                if !errMsg.isEmpty {
                    fastLaunchError = errMsg
                    localNotice = errMsg
                }
                launchRequest = req
                return
            }
            switch store.launchControlledCLIInTerminal(prod, preferredTerminal: preferredTerminal) {
            case .success:
                monitor?.refresh(manual: true)
            case .failure(let err):
                fastLaunchError = err.localizedDescription
                localNotice = err.localizedDescription
                launchRequest = req
            }

        case .switchAndLaunch(let prod, let slot, _):
            if prod == .openAI {
                await store.switchChatGPTAccount(to: slot, launchAfter: true)
            } else {
                await store.perform(["account", "switch", slot, "--product", prod.accountProductArg, "--apply", "--ack-unverified-version"])
            }
            await store.refreshBackground()
            if store.failure {
                let errMsg = store.message.trimmingCharacters(in: .whitespacesAndNewlines)
                if !errMsg.isEmpty {
                    fastLaunchError = errMsg
                    localNotice = errMsg
                }
                launchRequest = req
            } else {
                monitor?.refresh(manual: true)
                onFinishedSwitch?()
            }

        case .antigravity:
            launchRequest = req
        }
    }

    // MARK: - Consolidated Single-Row Engineer Toolbar (No Duplicate Launch Button or Identity Banner)

    private var engineerHeaderBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                if !embeddedInWorkspace {
                    AccountsPlatformSwitcherBar(store: store, monitor: monitor, p: p)
                }

                ProductVersionInlinePill(
                    product: product,
                    info: versionsInfo,
                    fallbackDesktopVersion: fallbackDesktopVersion,
                    pruneMessage: store.pruneCLIMessages[product] ?? "",
                    disabled: store.busy || fastLaunching || quittingProcesses,
                    p: p,
                    onConfirmPrune: onConfirmPrune
                )

                Badge(text: statusBadge.text, color: statusBadge.color)

                Spacer(minLength: 6)

                Button {
                    Task {
                        _ = await store.loadManualAccount(product)
                        if product == .claude { await store.load() }
                        else { await store.refreshChatGPTAccounts() }
                    }
                } label: {
                    HStack(spacing: 4) {
                        if store.readingAccount == product {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 11, weight: .medium))
                        }
                        Text(tr("刷新识别"))
                            .font(WatchTypography.captionStrong)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.busy)
                .help(tr("重新读取本机当前登录账号与独立设备指纹"))

                Button {
                    showHealthSheet = true
                } label: {
                    Label(tr("槽位体检"), systemImage: "checkmark.shield")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(tr("核验 \(moduleTitle) 已配置槽位凭据轮换回写、双端同步、设备指纹独立性与 PF 内核保护"))

                Button {
                    showConfigSheet = true
                } label: {
                    Label(tr("配置"), systemImage: "gearshape")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(tr("配置 \(moduleTitle) 客户端路径、受控 CLI 默认终端、Dock 原版图标接管与防漏策略"))

                if let monitor, hasAnyRunningProcess {
                    AIProcessCloseButton(
                        product: product,
                        store: monitor,
                        control: monitor.processControl,
                        switcher: store,
                        p: p
                    )
                    .fixedSize()
                }
            }

            if let feedback = localNotice ?? store.accountFeedback[product], !feedback.isEmpty {
                let isErr = (localNotice == nil && store.accountFeedbackIsError[product] == true)
                    || (fastLaunchError != nil && localNotice == fastLaunchError)
                let bannerTint = isErr ? p.red : p.blue
                HStack(spacing: 6) {
                    Image(systemName: isErr ? "exclamationmark.triangle.fill" : "info.circle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(bannerTint)
                    Text(tr(feedback))
                        .font(WatchTypography.small.weight(isErr ? .medium : .regular))
                        .foregroundStyle(isErr ? p.red : p.text)
                        .lineLimit(3)
                        .textSelection(.enabled)
                    Spacer()
                    if !isErr {
                        Button {
                            showHealthSheet = true
                        } label: {
                            Text(tr("多槽隔离体检"))
                                .font(WatchTypography.small.weight(.semibold))
                                .foregroundStyle(p.blue)
                        }
                        .buttonStyle(.borderless)
                    }
                    Button {
                        localNotice = nil
                        fastLaunchError = nil
                        store.forgetManualAccount(product)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10))
                            .foregroundStyle(p.secondary)
                    }
                    .buttonStyle(WatchPressButtonStyle())
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(bannerTint.opacity(isErr ? 0.11 : 0.08), in: RoundedRectangle(cornerRadius: 6))
                .overlay {
                    if isErr {
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(p.red.opacity(0.32), lineWidth: 0.6)
                    }
                }
            }
        }
    }

    // MARK: - Reconcile & Legacy Import Banners

    @ViewBuilder
    private var reconcileOrConflictBanner: some View {
        let conflict = product == .claude ? store.accounts?.legacy_conflict : nil
        let unassigned = accountState?.active_unassigned
        if conflict != nil || unassigned != nil {
            let isExternalLocked = conflict?.code == "external_switcher_locked"
            let signedIn = unassigned?.login_state == "logged_in"
            let emptySlot = unassigned?.empty_slot
                ?? accountState?.accounts.first(where: { !$0.stored && $0.saved != true })?.id
            let matchingExistingSlot = unassigned?.matching_existing_slot
            let recommendedSlot = unassigned?.recommended_slot ?? emptySlot ?? "B"
            let recommendedIsEmpty: Bool = {
                guard let found = accountState?.accounts.first(where: { $0.id == recommendedSlot }) else {
                    return emptySlot == recommendedSlot
                }
                return !found.stored && found.saved != true
            }()
            let primaryTargetSlot: String? = {
                if let match = matchingExistingSlot, !match.isEmpty {
                    return match
                }
                if recommendedIsEmpty {
                    return recommendedSlot
                }
                return emptySlot
            }()
            let hasLegacyBackup = product == .claude && (unassigned?.legacy_backup_slot != nil)
            let claudeRunningBlocked = product == .claude && hasAnyRunningProcess
            let actionDisabled = store.busy || reconcilingSlotID != nil || claudeRunningBlocked

            let bannerTitle: String = {
                if isExternalLocked { return tr("原版切换器正在操作") }
                if signedIn, let matchSlot = matchingExistingSlot, !matchSlot.isEmpty {
                    return tr("检测到当前登录账号属于已存槽位 \(matchSlot) · 待对齐")
                }
                if conflict != nil {
                    return signedIn ? tr("检测到外部切换的新账号 · 待同步归槽") : tr("检测到跨工具槽位变更 · 待对齐")
                }
                return tr("检测到本机已更换登录新账号 · 待归槽")
            }()

            let bannerDetail: String = {
                if isExternalLocked {
                    return tr("原版切换器当前持有操作锁，请等待其操作完成后点击「重新核对」。")
                }
                var lines: [String] = []
                if let conflict {
                    if let w = conflict.watch_current, let l = conflict.legacy_current {
                        lines.append(tr("Agent Watch 记录：槽位 \(w) · 原版切换器当前记录：槽位 \(l)"))
                    } else {
                        lines.append(tr(conflict.message))
                    }
                }
                if signedIn {
                    let newAcc = unassigned?.account_label ?? store.manualAccounts[product]?.label ?? tr("当前已登录新账号")
                    if let matchSlot = matchingExistingSlot, !matchSlot.isEmpty {
                        lines.append(tr("本机当前登录「\(newAcc)」与已存槽位 \(matchSlot) 为同一账号，可一键对齐并刷新槽位 \(matchSlot)（不会重复占用其他空槽）。"))
                    } else if let prevSlot = unassigned?.previous_slot {
                        lines.append(tr("本机当前登录「\(newAcc)」，原槽位 \(prevSlot) 已存档旧号完好保留（未被覆盖）。"))
                    } else {
                        lines.append(tr("本机当前已登录「\(newAcc)」，各已存档槽位均受保护未覆盖。"))
                    }
                    if hasLegacyBackup, let bSlot = unassigned?.legacy_backup_slot {
                        lines.append(tr("导入归槽时将同步读取外部切换器的槽位 \(bSlot) 备份、去重 5 类设备标识并自动执行四槽资料完整性自检。"))
                    }
                } else {
                    lines.append(tr("当前活动目录尚未登录账号，原已存档槽位完好保留；可一键对齐至槽位 \(recommendedSlot) 后受控启动登录。"))
                }
                if claudeRunningBlocked {
                    lines.append(tr("⚠️ 请先退出运行中的 Claude 进程，再执行一键同步归槽。"))
                }
                return lines.joined(separator: "\n")
            }()

            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(p.amber)
                        .padding(.top, 2)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(bannerTitle)
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Text(bannerDetail)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 4)
                }

                HStack(spacing: 8) {
                    if !isExternalLocked {
                        if let targetSlot = primaryTargetSlot {
                            let refOtherSlot = unassigned?.legacy_backup_slot ?? unassigned?.previous_slot
                            let isMatchingExisting = (matchingExistingSlot == targetSlot)
                            let primaryLabel: String = {
                                if reconcilingSlotID == targetSlot { return tr("正在导入并自检…") }
                                if signedIn {
                                    if isMatchingExisting {
                                        if hasLegacyBackup, let backupSlot = refOtherSlot, !backupSlot.isEmpty, backupSlot != targetSlot {
                                            return tr("对齐至已存槽位 \(targetSlot)（并导入 \(backupSlot) 备份）")
                                        }
                                        return tr("对齐并刷新已存槽位 \(targetSlot)")
                                    }
                                    if hasLegacyBackup, let backupSlot = refOtherSlot, !backupSlot.isEmpty {
                                        return tr("导入新号至槽位 \(targetSlot)（同步 \(backupSlot) 并自检）")
                                    }
                                    if let prevSlot = unassigned?.previous_slot, !prevSlot.isEmpty, prevSlot != targetSlot {
                                        return tr("导入空槽 \(targetSlot)（保留 \(prevSlot) 原存档并自检）")
                                    }
                                    return tr("导入空槽 \(targetSlot)（保留其余存档并自检）")
                                }
                                return tr("对齐至空槽 \(targetSlot)")
                            }()
                            Button {
                                Task {
                                    reconcilingSlotID = targetSlot
                                    await ensureAccountSettingsReady(store)
                                    _ = await store.reconcileActiveAccount(
                                        product,
                                        to: targetSlot,
                                        allowOverwrite: false,
                                        syncLegacyBackup: hasLegacyBackup
                                    )
                                    reconcilingSlotID = nil
                                }
                            } label: {
                                HStack(spacing: 5) {
                                    if reconcilingSlotID == targetSlot {
                                        ProgressView().controlSize(.mini)
                                    } else {
                                        Image(systemName: "checkmark.shield.fill")
                                            .font(.system(size: 11))
                                    }
                                    Text(primaryLabel)
                                        .font(WatchTypography.captionStrong)
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.accentFill)
                            .controlSize(.small)
                            .disabled(actionDisabled)

                            if signedIn && !isMatchingExisting {
                                let occupiedSlots = (accountState?.accounts ?? []).filter {
                                    $0.id != targetSlot && ($0.stored || $0.saved == true)
                                }
                                ForEach(occupiedSlots, id: \.id) { occupied in
                                    Button(tr("替换槽位 \(occupied.id) 存档…")) {
                                        confirmOverwriteSlotID = occupied.id
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .disabled(actionDisabled)
                                }
                            }
                        } else if signedIn {
                            let occupiedSlots = (accountState?.accounts ?? []).filter {
                                $0.stored || $0.saved == true
                            }
                            ForEach(occupiedSlots, id: \.id) { occupied in
                                Button(tr("替换槽位 \(occupied.id) 存档…")) {
                                    confirmOverwriteSlotID = occupied.id
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(actionDisabled)
                            }
                        } else {
                            Button(tr("对齐至槽位 \(recommendedSlot)")) {
                                Task {
                                    reconcilingSlotID = recommendedSlot
                                    await ensureAccountSettingsReady(store)
                                    _ = await store.reconcileActiveAccount(
                                        product,
                                        to: recommendedSlot,
                                        allowOverwrite: false,
                                        syncLegacyBackup: hasLegacyBackup
                                    )
                                    reconcilingSlotID = nil
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.accentFill)
                            .controlSize(.small)
                            .disabled(actionDisabled)
                        }
                    }

                    Spacer(minLength: 4)

                    if claudeRunningBlocked {
                        Button {
                            Task {
                                quittingProcesses = true
                                let outcome = await CockpitGracefulProcessTerminator.quitAll(
                                    product: product,
                                    store: store,
                                    monitor: monitor
                                )
                                quittingProcesses = false
                                if let msg = outcome.failureMessage {
                                    store.setAccountNotice(product, msg, isError: true)
                                }
                            }
                        } label: {
                            Label(quittingProcesses ? "正在退出进程…" : "退出运行中进程", systemImage: "power")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .controlSize(.small)
                        .disabled(quittingProcesses || store.busy || monitor?.processControl.busy == true)
                    }

                    if signedIn && !hasAnyRunningProcess && !isExternalLocked {
                        Button(role: .destructive) {
                            confirmClearUnassignedLive = true
                        } label: {
                            Text(tr("清空未归槽登录态"))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.busy || reconcilingSlotID != nil)
                    }

                    Button(tr("重新核对")) {
                        Task {
                            if product == .claude { await store.load() }
                            else { await store.refreshChatGPTAccounts() }
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.busy || reconcilingSlotID != nil)
                }
            }
            .padding(11)
            .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.amber.opacity(0.28), lineWidth: 0.5))
        }
    }

    @ViewBuilder
    private var importableLegacyBanner: some View {
        if product == .claude,
           store.accounts?.legacy_conflict == nil,
           accountState?.active_unassigned == nil,
           let items = accountState?.importable_legacy_slots,
           !items.isEmpty {
            let claudeRunningBlocked = hasAnyRunningProcess
            let disabled = store.busy || importingLegacySlots || claudeRunningBlocked
            let slotsPreview = items.map { item -> String in
                let lbl = item.account_label ?? item.email ?? tr("已登录账号")
                return "\(item.target_slot)（\(lbl)）"
            }.joined(separator: "、")

            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "square.and.arrow.down.on.square.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(p.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("检测到外部切换器还有 \(items.count) 个已登录账号可直接无损导入"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    Text(tr(claudeRunningBlocked
                         ? "待导入至空槽：\(slotsPreview)。⚠️ 请先退出运行中的 Claude 进程后再一键导入。"
                         : "待导入至空槽：\(slotsPreview) · 无损保留专属缓存桶、初始化同槽 CLI 隔离桶并执行四槽完整性自检。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(claudeRunningBlocked ? p.amber : p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                if claudeRunningBlocked {
                    Button {
                        Task {
                            quittingProcesses = true
                            let outcome = await CockpitGracefulProcessTerminator.quitAll(
                                product: product,
                                store: store,
                                monitor: monitor
                            )
                            quittingProcesses = false
                            if let msg = outcome.failureMessage {
                                store.setAccountNotice(product, msg, isError: true)
                            }
                        }
                    } label: {
                        Label(quittingProcesses ? "正在退出进程…" : "退出运行中进程", systemImage: "power")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.amber)
                    .controlSize(.small)
                    .disabled(quittingProcesses || store.busy || monitor?.processControl.busy == true)
                }
                Button {
                    Task {
                        importingLegacySlots = true
                        await ensureAccountSettingsReady(store)
                        _ = await store.syncLegacyClaudeSlots()
                        importingLegacySlots = false
                    }
                } label: {
                    HStack(spacing: 5) {
                        if importingLegacySlots {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "checkmark.shield.fill")
                                .font(.system(size: 11))
                        }
                        Text(importingLegacySlots ? "正在导入并自检…" : "一键导入并自检")
                            .font(WatchTypography.captionStrong)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(disabled)
            }
            .padding(10)
            .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.blue.opacity(0.24), lineWidth: 0.5))
        }
    }

    @ViewBuilder
    private var expiredTokenBanner: some View {
        if product == .openAI,
           let curSlot = activeSlotInfo.slot,
           curSlot.login_state == "token_expired" {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(p.amber)
                Text(tr("当前槽位 \(curSlot.id) 的 OpenAI Refresh Token 已过期失效（401），直接点击下方卡片的「启动桌面端重登」在窗口内完成登录即可自动刷新凭证。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.text)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 4)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.amber.opacity(0.28), lineWidth: 0.5))
        }
    }
}

// MARK: - High-Density 3-Row Engineer 4-Slot (`A–D`) Card

private struct CockpitSlotCard: View {
    let product: MonitoredProduct
    let desktopBrandName: String
    let slot: SwitcherAccountSlot
    let state: SwitcherAccountState
    let isDesktopRunning: Bool
    let isDesktopRunningUnprotected: Bool
    let isBusy: Bool
    let isLaunchBusy: Bool
    let isSavingThisSlot: Bool
    let isSwitchingThisSlot: Bool
    let isUnbindingThisSlot: Bool
    let isUnbindingPassportThisSlot: Bool
    let isResettingCLIThisSlot: Bool
    let isLaunchingBrowserThisSlot: Bool
    let p: Palette
    let onLaunchActiveDesktop: () -> Void
    let onLaunchActiveCLI: () -> Void
    let onSaveQuietly: (String) -> Void
    let onSwitchQuietly: (String) -> Void
    let onSwitchAndLaunch: (String, Bool) -> Void
    let onLaunchBrowser: (String) -> Void
    let onEditPassport: (String) -> Void
    let onUnbindPassport: (String) -> Void
    let onRequestUnbindSlot: (String) -> Void
    let onResetSlotCLI: (String) -> Void
    let onExportSlotDiagnostic: (String) -> Void
    let onOpenHealthSheet: () -> Void

    private var isUnarchivedActive: Bool {
        slot.profile_state == "active_unarchived" && !isArchived
    }

    private var isArchived: Bool {
        slot.stored || slot.saved == true
    }

    private var isCurrentActive: Bool {
        guard state.active_unassigned == nil, state.legacy_conflict == nil else {
            return false
        }
        return slot.current || (state.current == nil && state.selected == slot.id && isArchived)
    }

    private var hasAccountIdentity: Bool {
        isCurrentActive || isArchived || isUnarchivedActive || (slot.account_label?.isEmpty == false)
    }

    private var isTokenExpired: Bool {
        slot.login_state == "token_expired"
    }

    private var slotStatusTag: (text: String, color: Color) {
        if isCurrentActive {
            if isTokenExpired && !isDesktopRunning {
                return ("令牌失效 · 需重登", p.amber)
            }
            return (isDesktopRunning ? "受控运行中" : "当前生效", p.mint)
        }
        if isUnarchivedActive {
            return (isTokenExpired ? "令牌失效 · 需重登" : "本机已登录 · 待存槽", p.amber)
        }
        if isArchived {
            return ("已存档就绪", p.secondary)
        }
        return ("空槽待绑", p.secondary)
    }

    private var displayAccountIdentity: String {
        if let name = slot.account_label, !name.isEmpty {
            return name
        }
        if isCurrentActive {
            return tr("当前生效槽位 · 待识别账号")
        }
        if isUnarchivedActive {
            return tr("本机活动登录 · 待归档入槽")
        }
        if isArchived {
            return tr("\(product == .claude ? "Claude" : "ChatGPT") 已存档凭证包")
        }
        return tr("空槽位 · 待绑定新账号")
    }

    private var nativeIdDisplay: String {
        if let dev = slot.device_id_short, !dev.isEmpty {
            return "id:\(dev)"
        }
        if hasAccountIdentity {
            return tr("id:原生生成")
        }
        return tr("id:待生成")
    }

    private var cacheBucketStatus: (text: String, color: Color) {
        if isCurrentActive && isArchived {
            return ("独立桶已挂载", p.secondary)
        }
        if isCurrentActive || isUnarchivedActive {
            return ("活动桶待归档", p.amber)
        }
        if isArchived {
            return ("加密胶囊已存", p.secondary)
        }
        return ("空白隔离桶", p.secondary)
    }

    private var cliSyncDisplay: (text: String, color: Color, isMismatch: Bool) {
        if product == .claude {
            switch slot.cli_sync_state ?? "empty" {
            case "synced":
                return ("CLI:已同步", p.secondary, false)
            case "cli_token_missing":
                return ("CLI:待登令牌", p.amber, false)
            case "cli_unauthenticated":
                return ("CLI:待首次登录", p.secondary, false)
            case "desktop_unauthenticated":
                return ("CLI:仅CLI已登", p.secondary, false)
            case "mismatch":
                return ("CLI:⚠异号", p.red, true)
            default:
                return ("CLI:待分配", p.secondary, false)
            }
        } else {
            if isCurrentActive {
                if isTokenExpired {
                    return ("Codex:令牌失效(需重登)", p.amber, false)
                }
                return ("Codex:当前同步", p.secondary, false)
            }
            if isArchived {
                return ("Codex:随槽同步", p.secondary, false)
            }
            if isUnarchivedActive {
                return ("Codex:待存槽", p.amber, false)
            }
            return ("Codex:待分配", p.secondary, false)
        }
    }

    private func matchesLoggedInCLI(_ state: String?) -> Bool {
        state == "synced" || state == "cli_token_missing" || state == "mismatch" || state == "desktop_unauthenticated"
    }

    var body: some View {
        let statusTag = slotStatusTag
        VStack(alignment: .leading, spacing: 8) {
            // Layer 1: Slot Letter + Account Email/ID + Plan Tier + Status Pill
            HStack(alignment: .center, spacing: 8) {
                Text(verbatim: slot.id)
                    .font(WatchTypography.bodyStrong)
                    .foregroundStyle(isCurrentActive ? p.onAccent : (hasAccountIdentity ? p.text : p.secondary))
                    .frame(width: 25, height: 25)
                    .background(
                        isCurrentActive ? p.accentBadgeFill : p.elevated,
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
                    .overlay {
                        if !isCurrentActive {
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .strokeBorder(p.border, lineWidth: 0.65)
                        }
                    }

                Text(displayAccountIdentity)
                    .font(WatchTypography.bodyStrong)
                    .foregroundStyle(hasAccountIdentity ? p.text : p.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(slot.account_label ?? displayAccountIdentity)

                Spacer(minLength: 4)

                if let plan = slot.plan_type, !plan.isEmpty {
                    PlanTierBadge(plan: plan, p: p)
                }

                Badge(text: statusTag.text, color: statusTag.color)
            }

            // Layer 2: Engineer Telemetry Well (Device FP in SF Mono · Cache Bucket & CLI Sync in SF Pro + Slot Passport)
            VStack(alignment: .leading, spacing: 5) {
                let bucket = cacheBucketStatus
                let cliInfo = cliSyncDisplay
                HStack(spacing: 6) {
                    Text(nativeIdDisplay)
                        .font(WatchTypography.monoSmall.weight(.medium))
                        .foregroundStyle(hasAccountIdentity ? p.text : p.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .help(tr("官方客户端原生标识只读观测（不伪造修改：\(product == .claude ? "ant-did" : "installation_id")）"))

                    Text("·")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.tertiary)

                    Text(tr("缓存:\(bucket.text)"))
                        .font(WatchTypography.small)
                        .foregroundStyle(bucket.color)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(tr("缓存:\(bucket.text)"))

                    Text("·")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.tertiary)

                    Text(tr(cliInfo.text))
                        .font(WatchTypography.small.weight(cliInfo.isMismatch || cliInfo.color == p.amber ? .semibold : .regular))
                        .foregroundStyle(cliInfo.color)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(slot.cli_account_label ?? tr(cliInfo.text))

                    if cliInfo.isMismatch {
                        Button {
                            onResetSlotCLI(slot.id)
                        } label: {
                            Text(tr(isResettingCLIThisSlot ? "重置中…" : "重置 CLI"))
                                .font(WatchTypography.smallStrong)
                                .foregroundStyle(p.red)
                                .lineLimit(1)
                        }
                        .fixedSize(horizontal: true, vertical: false)
                        .buttonStyle(.borderless)
                        .disabled(isBusy)
                        .help(tr("仅清理本槽位独立桶的 CLI 登录令牌（桌面端登录与对话历史完整保留）"))
                    }

                    Spacer(minLength: 0)
                }

                passportRow
            }
            .padding(.horizontal, 9.5)
            .padding(.vertical, 7.5)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(p.border.opacity(0.75), lineWidth: 0.6)
            )

            // Layer 3: Crisp Horizontal Action Bar + `⋯` Overflow Menu
            HStack(alignment: .center, spacing: 6) {
                slotPrimaryActions
                Spacer(minLength: 4)
                overflowMenu
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background {
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .fill(hasAccountIdentity ? p.surface : p.elevated.opacity(p.dark ? 0.55 : 0.72))
                .overlay {
                    if isCurrentActive {
                        RoundedRectangle(cornerRadius: 13, style: .continuous)
                            .fill(p.blue.opacity(p.dark ? 0.08 : 0.025))
                    }
                }
        }
        .overlay {
            if hasAccountIdentity {
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder(
                        isCurrentActive ? p.blue : p.border,
                        lineWidth: isCurrentActive ? 1.5 : 0.85
                    )
            } else {
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .stroke(p.borderStrong.opacity(0.75), style: StrokeStyle(lineWidth: 0.85, dash: [5, 4]))
            }
        }
        .shadow(
            color: isCurrentActive
                ? p.blue.opacity(p.dark ? 0.22 : 0.12)
                : (hasAccountIdentity ? Color.black.opacity(p.dark ? 0.28 : 0.045) : .clear),
            radius: isCurrentActive ? 8 : 6,
            x: 0,
            y: 2
        )
    }

    @ViewBuilder
    private var passportRow: some View {
        if let pp = slot.slot_passport, pp.enabled {
            HStack(spacing: 6) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 10))
                    .foregroundStyle(p.mint)
                CountryFlag(code: pp.bound_country, width: 14)
                Text(pp.summaryBadgeText)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help("\(pp.summaryBadgeText) · \(tr(pp.policyShortLabel))")

                Spacer(minLength: 4)

                Button {
                    onEditPassport(slot.id)
                } label: {
                    Text(tr("修改"))
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.blue)
                }
                .buttonStyle(.borderless)
                .disabled(isBusy)

                Button {
                    onUnbindPassport(slot.id)
                } label: {
                    Text(tr(isUnbindingPassportThisSlot ? "解绑中…" : "解绑"))
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.amber)
                }
                .buttonStyle(.borderless)
                .disabled(isBusy)
                .help(tr("解除本槽位专属环境护照（恢复跟随全局目标基准）"))
            }
        } else {
            HStack(spacing: 6) {
                Image(systemName: "globe.asia.australia")
                    .font(.system(size: 10))
                    .foregroundStyle(p.secondary)
                Text(tr("环境护照：跟随全局基准（支持多槽同节点）"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Button {
                    onEditPassport(slot.id)
                } label: {
                    Text(tr("绑定专属环境"))
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.blue)
                }
                .buttonStyle(.borderless)
                .disabled(isBusy)
                .help(tr("将当前出口国家、城市与运营商 ASN 绑定为此槽位专属环境护照（允许多个槽位共用同一节点）"))
            }
        }
    }

    @ViewBuilder
    private var slotPrimaryActions: some View {
        if isUnarchivedActive {
            Button {
                onSaveQuietly(slot.id)
            } label: {
                HStack(spacing: 4) {
                    if isSavingThisSlot {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "tray.and.arrow.down.fill")
                            .font(.system(size: 10.5))
                    }
                    Text(tr(isSavingThisSlot ? "保存中…" : "保存至槽位 \(slot.id)"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(p.accentFill)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("将当前本机已登录账号静默归档至槽位 \(slot.id)，不打断正在运行的应用"))

            controlledBrowserButton
        } else if isCurrentActive {
            if !isArchived && slot.login_state == "logged_in" {
                Button {
                    onSaveQuietly(slot.id)
                } label: {
                    Text(tr(isSavingThisSlot ? "保存中…" : "保存至 \(slot.id)"))
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(isBusy)
            }

            Button {
                onLaunchActiveDesktop()
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: isDesktopRunningUnprotected ? "exclamationmark.triangle.fill" : (isDesktopRunning ? "checkmark.shield.fill" : (isTokenExpired ? "key.fill" : "play.fill")))
                        .font(.system(size: 10))
                    Text(tr(isDesktopRunningUnprotected ? "接管重启桌面端" : (isDesktopRunning ? "桌面端运行中" : (isTokenExpired ? "启动桌面端重登" : "启动 \(desktopBrandName) 桌面端"))))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(isDesktopRunningUnprotected || (isTokenExpired && !isDesktopRunning) ? p.amberFill : (isDesktopRunning ? p.secondary : p.accentFill))
            .controlSize(.small)
            .disabled(isDesktopRunning || isLaunchBusy)
            .help(tr("先核验出口与环境门禁，再挂载当前槽位凭据，最后在 PF 内核原生无沙箱保护下启动 \(desktopBrandName) 桌面端"))

            Button {
                onLaunchActiveCLI()
            } label: {
                Label(product == .claude ? "启动 Claude CLI" : "启动 Codex CLI", systemImage: "terminal")
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isLaunchBusy)
            .help(tr("先核验出口与环境门禁，再在默认终端中启动本槽位受控 \(product == .claude ? "Claude Code CLI" : "Codex CLI")"))

            controlledBrowserButton
        } else if isArchived {
            Button {
                onSwitchAndLaunch(slot.id, false)
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "play.fill")
                        .font(.system(size: 9.5, weight: .semibold))
                    Text(tr("切号并启动桌面端"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(WatchSoftAccentButtonStyle(p: p))
            .disabled(isBusy)
            .help(tr(isDesktopRunning
                  ? "先核验环境门禁，通过后安全退出当前桌面端、原子切换至槽位 \(slot.id) 凭据，最后启动 \(desktopBrandName) 桌面端"
                  : "先核验环境门禁，通过后原子切换至槽位 \(slot.id) 凭据，最后启动 \(desktopBrandName) 桌面端"))

            if !isDesktopRunning {
                Button {
                    onSwitchQuietly(slot.id)
                } label: {
                    HStack(spacing: 4) {
                        if isSwitchingThisSlot {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.left.arrow.right")
                                .font(.system(size: 10, weight: .medium))
                        }
                        Text(tr(isSwitchingThisSlot ? "切换中…" : "仅切号不启动"))
                            .font(WatchTypography.small.weight(.medium))
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isBusy)
                .help(tr("后台原子替换槽位 \(slot.id) 登录凭据与缓存桶并同步 CLI（不打开桌面端）"))
            }

            controlledBrowserButton
        } else {
            // Empty slot (A–D) — explicit target purpose action
            Button {
                onSwitchAndLaunch(slot.id, true)
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "plus")
                        .font(.system(size: 10.5, weight: .bold))
                    Text(tr("启动桌面端登新号"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("先核验环境门禁，自动归档保护原槽位资料、切换为空白独立指纹资料，最后启动 \(desktopBrandName) 桌面端登录新账号"))

            controlledBrowserButton
        }
    }

    private var controlledBrowserButton: some View {
        Button {
            onLaunchBrowser(slot.id)
        } label: {
            HStack(spacing: 4) {
                if isLaunchingBrowserThisSlot {
                    ProgressView().controlSize(.mini)
                } else {
                    Image(systemName: "globe")
                        .font(.system(size: 10.5, weight: .medium))
                }
                Text(tr(isLaunchingBrowserThisSlot ? "启动中…" : "启动隔离网页"))
                    .font(WatchTypography.small.weight(.medium))
            }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(isBusy)
        .help(tr("先核验环境门禁，再在 PF 内核保护与槽位 \(slot.id) 独立 Cookie 容器内启动隔离网页客户端（0 泄漏、零串号）"))
    }

    private var overflowMenu: some View {
        Menu {
            if !isCurrentActive && !isUnarchivedActive {
                Button {
                    onLaunchBrowser(slot.id)
                } label: {
                    Label(tr("打开槽位 \(slot.id) 隔离浏览器"), systemImage: "globe")
                }
                Divider()
            }

            if isCurrentActive || isUnarchivedActive {
                Button {
                    onSaveQuietly(slot.id)
                } label: {
                    Label(tr("更新保存当前登录至槽位 \(slot.id)"), systemImage: "tray.and.arrow.down")
                }
            }

            Button {
                onEditPassport(slot.id)
            } label: {
                Label(slot.slot_passport?.enabled == true ? "修改本槽专属环境护照…" : "绑定本槽专属环境护照…", systemImage: "mappin.and.ellipse")
            }

            if slot.slot_passport?.enabled == true {
                Button {
                    onUnbindPassport(slot.id)
                } label: {
                    Label(tr("解除本槽专属环境护照"), systemImage: "lock.open")
                }
            }

            if product == .claude, (matchesLoggedInCLI(slot.cli_sync_state) || isArchived || isCurrentActive) {
                Button {
                    onResetSlotCLI(slot.id)
                } label: {
                    Label(tr("重置本槽 CLI 登录态"), systemImage: "terminal")
                }
            }

            Divider()

            Button {
                onExportSlotDiagnostic(slot.id)
            } label: {
                Label(tr("导出复制本槽脱敏隔离摘要"), systemImage: "doc.on.doc")
            }

            Button {
                onOpenHealthSheet()
            } label: {
                Label(tr("查看动态多槽隔离体检报告…"), systemImage: "checkmark.shield")
            }

            if isArchived || isCurrentActive {
                Divider()
                Button(role: .destructive) {
                    onRequestUnbindSlot(slot.id)
                } label: {
                    Label(isUnbindingThisSlot ? "正在解绑…" : "解绑并清空槽位 \(slot.id) 存档…", systemImage: "trash")
                }
            }
        } label: {
            Image(systemName: "ellipsis")
                .font(.system(size: 11, weight: .bold))
                .foregroundStyle(p.secondary)
                .frame(width: 24, height: 22)
                .background(p.elevated.opacity(0.75), in: RoundedRectangle(cornerRadius: 5))
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .disabled(isBusy)
        .help(tr("更多槽位操作：护照绑定、重置 CLI 登录态、导出隔离摘要或解绑槽位"))
    }
}

// MARK: - Mandatory Real-Time Launch Preflight Modal with Inline 1-Click Self-Healing

typealias ControlledLaunchPreflightSheet = MandatoryLaunchPreflightSheet

struct MandatoryLaunchPreflightSheet: View {
    let request: CockpitLaunchRequest
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    let onCompleted: () -> Void
    let onCancel: () -> Void
    var onOpenProtectionSettings: (() -> Void)? = nil
    var initialError: String? = nil

    private static let egressGateIDs: Set<String> = [
        "egress", "ip_history", "timezone", "locale", "ipv6", "language", "location", "browser_location", "asn"
    ]
    private static let tunnelGateIDs: Set<String> = [
        "proxy", "tun", "routing", "reachability", "chatgpt_reachability"
    ]
    private static let leakGateIDs: Set<String> = [
        "dns", "stun", "webrtc"
    ]
    private static let sandboxExplicitIDs: Set<String> = [
        "guard", "desktop_compatibility", "cli_proxy"
    ]

    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"
    @State private var checking = false
    @State private var executing = false
    @State private var healingSystemEnv = false
    @State private var confirmingBaseline = false
    @State private var quittingConflict = false
    @State private var reconnectingManagedVpn = false
    @State private var updatingPassport = false
    @State private var resettingSlotCLI = false
    @State private var copiedBrowserLocationURL = false
    @State private var actionError: String?
    @State private var slotCheck: SlotPassportCheckResponse?

    private var product: MonitoredProduct { request.product }

    private var isSelfHealingBusy: Bool {
        checking || executing || healingSystemEnv || confirmingBaseline || quittingConflict || reconnectingManagedVpn || updatingPassport || resettingSlotCLI || store.readingEnvironment || store.busy
    }

    private var resolvedTargetSlotID: String? {
        switch request {
        case .switchAndLaunch(_, let s, _):
            return s
        case .antigravity(_, let s, _):
            return s ?? store.antigravityAccounts?.activeSlotLetter
        default:
            let state = product == .claude ? store.accounts : store.chatGPTAccounts
            return state?.current ?? state?.selected
        }
    }

    private var activeEvaluation: EnvironmentPolicyEvaluation? {
        guard let env = store.currentEnvironment, !store.currentEnvironmentIsHistorical else { return nil }
        let eval: EnvironmentPolicyEvaluation?
        switch product {
        case .claude:
            eval = store.currentPolicyEvaluation
        case .openAI:
            eval = env.chatgpt_policy_evaluation ?? store.currentPolicyEvaluation
        case .antigravity:
            eval = env.antigravity_policy_evaluation ?? store.currentPolicyEvaluation
        }
        guard let preview = eval,
              SwitcherStore.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: store.hasUnsavedSettings) else {
            return nil
        }
        let now = Date().timeIntervalSince1970
        guard preview.expires_at > now else { return nil }
        return preview
    }

    private var isSessionLocked: Bool {
        if let s = store.sessionEvidence(for: product)?.session,
           (s.state == "locked" || s.phase == "locked") {
            return true
        }
        if let s = activeEvaluation?.session_guard,
           (s.state == "locked" || s.phase == "locked") {
            return true
        }
        if let s = store.currentEnvironment?.session_guard,
           product == .claude,
           (s.state == "locked" || s.phase == "locked") {
            return true
        }
        return false
    }

    private var isExternalVpnDrifted: Bool {
        guard monitor?.managedVpn.mode != .managed else { return false }
        if monitor?.vpnSupervision?.vpn_match?.state == "mismatched" { return true }
        if monitor?.vpnSupervision?.requires_migration == true { return true }
        if monitor?.channelState(for: product)?.vpn_match?.verdict == "mismatched" { return true }
        return false
    }

    private var hasConflictingProcesses: Bool {
        if cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor) {
            return true
        }
        if case .switchAndLaunch = request {
            let procs = (monitor?.snapshot?.processes ?? []).filter { $0.product == product && $0.sourceRole == .cli }
            if !procs.isEmpty { return true }
        }
        if case .antigravity(_, let s, _) = request, s != nil {
            let procs = (monitor?.snapshot?.processes ?? []).filter { $0.product == product && $0.sourceRole == .cli }
            if !procs.isEmpty { return true }
        }
        return false
    }

    private var claudeHeartbeatPending: Bool {
        guard product == .claude else { return false }
        let now = Date().timeIntervalSince1970
        guard let evidence = store.sessionDisplayEvidence,
              evidence.backendReady, !evidence.isStale(at: now) else {
            return true
        }
        return false
    }

    private var activeRealBlockerCount: Int {
        var count = 0
        if let eval = activeEvaluation {
            if eval.blocked.contains(where: { Self.egressGateIDs.contains($0) }) { count += 1 }
            let otherMapped = Self.egressGateIDs.union(Self.tunnelGateIDs).union(Self.leakGateIDs)
            let sandboxBlocked = eval.blocked.contains(where: { Self.sandboxExplicitIDs.contains($0) || !otherMapped.contains($0) })
                || (eval.ready == false && eval.blocked.isEmpty)
                || isSessionLocked
                || cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor)
                || claudeHeartbeatPending
            if sandboxBlocked { count += 1 }
            if eval.blocked.contains(where: { Self.tunnelGateIDs.contains($0) }) || isExternalVpnDrifted { count += 1 }
            if eval.blocked.contains(where: { Self.leakGateIDs.contains($0) }) { count += 1 }
        } else {
            if isSessionLocked { count += 1 }
            if cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor) { count += 1 }
        }
        if let sc = slotCheck, sc.configured, (!sc.passed || ((sc.observation?.egress_ip ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !store.isFixture)) {
            count += 1
        }
        return count
    }

    private var activeBlockerCount: Int {
        max(activeRealBlockerCount, allGatesPassed ? 0 : 1)
    }

    private func openProtectionPage() {
        onCancel()
        if let onOpenProtectionSettings {
            onOpenProtectionSettings()
        } else {
            monitor?.page = .protection
        }
    }

    private func openVpnPage() {
        onCancel()
        monitor?.page = .vpn
    }

    private var targetBlockReason: String? {
        if !executing && (checking || store.readingEnvironment || store.busy || healingSystemEnv || confirmingBaseline) {
            return "正在实时核验网络出口、防漏探针与 PF 内核锚点…"
        }
        if store.hasUnsavedSettings {
            return "存在未保存的策略草稿，请点击上方按钮一键同步或放弃草稿。"
        }
        if isSessionLocked {
            return "上次会话因网络切换锁定，请点击下方「核准当前出口/节点为新基准并重检」一键解锁。"
        }
        if cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor) {
            return "检测到未纳入受控会话的冲突进程，请先点击「优雅退出冲突进程并重检」。"
        }
        guard let eval = activeEvaluation else {
            return store.detectionError.isEmpty
                ? "尚未取得有效的实时安全预检结果，请点击「重新检查」。"
                : "本轮环境核验未通过：\(store.detectionError)"
        }
        if !eval.ready || !eval.blocked.isEmpty {
            let names = eval.rows.filter { eval.blocked.contains($0.id) }.map(\.name)
            return names.isEmpty ? (eval.message ?? "当前启动安全门禁尚未全部满足。") : "阻断项待修复：\(names.joined(separator: "、"))"
        }
        if isExternalVpnDrifted {
            return "当前外部 VPN 节点或运行模式与已核准基准不同，请点击「核准当前出口/节点为新基准并重检」。"
        }
        let evalIP = eval.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if evalIP.isEmpty && !store.isFixture {
            return "尚未读取到当前实测出口公网 IP，请点击「重新检查」。"
        }
        if resolvedTargetSlotID != nil && slotCheck == nil && !store.isFixture {
            return "正在读取槽位专属通行证与当前实测出口环境…"
        }
        if let sc = slotCheck, sc.configured {
            if !sc.passed {
                return sc.verdict.summary
            }
            let obsIP = sc.observation?.egress_ip?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if obsIP.isEmpty && !store.isFixture {
                return "槽位专属核验尚未读取到当前实测公网 IP，请点击「重新检查」。"
            }
        }
        if claudeHeartbeatPending {
            return "守护后台心跳尚未确认，请点击「核准当前出口/节点为新基准并重检」或「重新检查」。"
        }
        return nil
    }

    private var allGatesPassed: Bool {
        targetBlockReason == nil && activeEvaluation?.ready == true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            // Modal Header
            HStack(alignment: .center, spacing: 10) {
                BrandLogo(brand: request.brand, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(tr(request.modalTitle))
                            .font(WatchTypography.section)
                        if executing {
                            Badge(text: "正在受控启动…", color: p.blue)
                        } else if checking || store.readingEnvironment || store.busy || healingSystemEnv || confirmingBaseline {
                            Badge(text: "实时核验中…", color: p.blue)
                        } else if allGatesPassed {
                            Badge(text: "✓ 全门禁通过", color: p.mint)
                        } else if let reason = targetBlockReason, activeRealBlockerCount == 0 {
                            Badge(text: reason, color: p.amber)
                        } else {
                            Badge(text: "检测到 \(activeBlockerCount) 项待就地修复", color: p.amber)
                        }
                    }
                    Text(tr("启动前强制核验 5 项安全门禁（环境已核对时毫秒级秒开）；命中阻断时可在下方卡片内一键自愈并自动重检。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button {
                    Task { await runLivePreflightCheck(forceLeakRefresh: true) }
                } label: {
                    HStack(spacing: 4) {
                        if checking || store.readingEnvironment {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text(tr(checking || store.readingEnvironment ? "核验中…" : "重新检查"))
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isSelfHealingBusy)
            }

            if store.hasUnsavedSettings {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: "pencil.circle.fill")
                        .font(.system(size: 14))
                        .foregroundStyle(p.amber)
                    Text(tr("存在未同步的设置草稿，点击右侧立即应用或放弃草稿并自动重检："))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.text)
                    Spacer(minLength: 6)
                    Button(tr("保存设置并重检")) {
                        Task {
                            actionError = nil
                            await store.save()
                            if store.failure {
                                actionError = store.message
                            } else {
                                await store.refreshBackground()
                                await runLivePreflightCheck(forceLeakRefresh: false)
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .disabled(isSelfHealingBusy)

                    Button(tr("放弃草稿并重检")) {
                        Task {
                            actionError = nil
                            store.discardChanges()
                            await runLivePreflightCheck(forceLeakRefresh: false)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(isSelfHealingBusy)
                }
                .padding(9)
                .background(p.amber.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.amber.opacity(0.38), lineWidth: 0.5))
            }

            if isSessionLocked {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 14))
                        .foregroundStyle(p.red)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr("上次会话处于安全断流锁定状态"))
                            .font(WatchTypography.captionStrong)
                        Text(tr("确认当前出口与节点安全后，点击右侧一键核准新基准即可解锁会话并自动重检。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 6)
                    Button {
                        Task { await confirmCurrentBaselineAndNodeAndRecheck() }
                    } label: {
                        HStack(spacing: 4) {
                            if confirmingBaseline { ProgressView().controlSize(.mini) }
                            Text(tr(confirmingBaseline ? "正在核准解锁…" : "核准当前出口/节点为新基准并重检"))
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.amberFill)
                    .controlSize(.small)
                    .disabled(isSelfHealingBusy)
                }
                .padding(10)
                .background(p.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.red.opacity(0.34), lineWidth: 0.5))
            }

            Divider()

            // 5 Structured Real-Time Gate Cards with Inline 1-Click Self-Healing
            VStack(spacing: 7) {
                gateRowEgress
                gateRowSandbox
                gateRowTunnelAndRules
                gateRowLeakGuard
                gateRowAccountAndDevice
            }

            if let targetSlot = resolvedTargetSlotID,
               SwitcherStore.isValidLetterSlot(targetSlot) {
                let isFreshLogin: Bool = {
                    switch request {
                    case .switchAndLaunch(_, _, let fresh): return fresh
                    case .antigravity(_, _, let fresh): return fresh
                    default: return false
                    }
                }()
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(tr("🌐 受控隔离浏览器通道 · 槽位 \(targetSlot)"))
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.text)
                            if isFreshLogin {
                                Badge(text: "新号登录推荐", color: p.mint)
                            }
                        }
                        Text(tr("OAuth 网页授权锁定在 PF 内核保护与槽位 \(targetSlot) 独立 Cookie 容器内，杜绝宿主机浏览器泄漏真实 IP 或多号串 Cookie。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Button {
                        Task { await executeApprovedBrowserLaunch(slot: targetSlot) }
                    } label: {
                        HStack(spacing: 5) {
                            if store.isLaunchingBrowser(product, slot: targetSlot) {
                                ProgressView().controlSize(.mini)
                            }
                            Text(tr(store.isLaunchingBrowser(product, slot: targetSlot)
                                 ? "正在启动浏览器…"
                                 : "🌐 启动受控隔离浏览器"))
                                .font(WatchTypography.captionStrong)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(allGatesPassed ? p.blue : p.secondary)
                    .controlSize(.small)
                    .disabled(!allGatesPassed || isSelfHealingBusy)
                }
                .padding(10)
                .background(p.elevated.opacity(0.55), in: RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(p.border.opacity(0.6), lineWidth: 0.5)
                )
            }

            if let err = actionError, !err.isEmpty {
                InlineNotice(title: "就地修复或启动未完成", detail: err, symbol: "exclamationmark.octagon", tint: p.red, p: p)
            } else if let reason = targetBlockReason, !isSelfHealingBusy {
                InlineNotice(title: "当前已拦截直通启动", detail: reason, symbol: "lock.shield", tint: p.amber, p: p)
            }

            Divider()

            // Footer Hard-Gated Action Bar
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(executing ? p.blue : (allGatesPassed ? p.mint : (isSelfHealingBusy ? p.blue : p.amber)))
                        .frame(width: 8, height: 8)
                    Text(tr(executing
                         ? "正在受控启动…"
                         : (allGatesPassed
                             ? "5 项安全门禁已实时核验全绿，可安全放行启动"
                             : (isSelfHealingBusy ? "正在执行实时核验或就地自愈，请稍候…" : "请点击上方阻断卡片内的一键自愈按钮就地修复"))))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(executing ? p.blue : (allGatesPassed ? p.mint : p.secondary))
                }

                Spacer()

                Button(tr("取消")) {
                    if let s = resolvedTargetSlotID {
                        store.cancelDestructiveConfirmation(product, slot: s, actions: [.cleanupEnvironment, .resetCLI])
                    }
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(executing)

                Button {
                    Task { await executeApprovedLaunch() }
                } label: {
                    HStack(spacing: 6) {
                        if executing {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: allGatesPassed ? "checkmark.shield.fill" : "lock.fill")
                        }
                        Text(executing ? tr("正在受控启动…") : tr(request.confirmButtonTitle))
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(allGatesPassed ? p.blue : p.secondary)
                .disabled(!allGatesPassed || executing)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 660)
        .background(p.background)
        .foregroundStyle(p.text)
        .task {
            if let initialError, !initialError.isEmpty, actionError == nil {
                actionError = initialError
            }
            let preserveErr = (initialError?.isEmpty == false)
            await ensureAccountSettingsReady(store)
            if store.isFixture {
                if let s = resolvedTargetSlotID {
                    slotCheck = await store.checkSlotPassport(product, slot: s, liveIntel: monitor?.ipIntel.currentReport)
                }
                if activeEvaluation == nil {
                    await runLivePreflightCheck(forceLeakRefresh: false, preserveInitialError: preserveErr)
                }
            } else {
                await runLivePreflightCheck(forceLeakRefresh: false, preserveInitialError: preserveErr)
            }
        }
    }

    // MARK: - Live Preflight Verification & 1-Click Self-Healing Actions

    private var canReuseFreshEnvironmentWithoutNetworkProbe: Bool {
        guard !store.isFixture,
              !store.hasUnsavedSettings,
              !store.isSavedGuardPaused,
              !isSessionLocked,
              !isExternalVpnDrifted,
              !cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor),
              !claudeHeartbeatPending,
              let env = store.currentEnvironment,
              !store.currentEnvironmentIsHistorical,
              env.context_transition?.state == "stable",
              let eval = activeEvaluation,
              eval.ready,
              eval.blocked.isEmpty else {
            return false
        }
        let now = Date().timeIntervalSince1970
        let age = now - env.observed_at
        let freshEnough = env.observed_at.isFinite
            && age >= -5.0
            && (age <= 300.0 || monitor?.isEnvironmentReceiptStillLiveSupervised(env) == true)
        guard freshEnough else { return false }
        let evalIP = (eval.egress_reference?.ip ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let evalCC = (eval.egress_reference?.country ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !evalIP.isEmpty, evalCC != "CN" else { return false }
        if let monitor, monitor.live {
            guard let live = monitor.liveEgress else { return false }
            let liveIP = live.ip.trimmingCharacters(in: .whitespacesAndNewlines)
            let liveCC = live.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            if liveIP.isEmpty || liveIP != evalIP || liveCC == "CN" {
                return false
            }
            if !liveCC.isEmpty && !evalCC.isEmpty && liveCC != evalCC {
                return false
            }
            if live.vpn_mode.trimmingCharacters(in: .whitespacesAndNewlines) == "direct"
                && monitor.managedVpn.mode != .managed {
                return false
            }
        } else if age > 60.0 {
            return false
        }
        return true
    }

    private func runLivePreflightCheck(forceLeakRefresh: Bool = false, preserveInitialError: Bool = false) async {
        guard !checking else { return }
        checking = true
        if !preserveInitialError {
            actionError = nil
        }
        await ensureAccountSettingsReady(store)
        monitor?.ipIntel.queryCurrentExit(force: forceLeakRefresh)
        if !forceLeakRefresh && canReuseFreshEnvironmentWithoutNetworkProbe {
            if let s = resolvedTargetSlotID {
                slotCheck = await store.checkSlotPassport(
                    product,
                    slot: s,
                    liveIntel: monitor?.ipIntel.currentReport
                )
                var preflightActions: [DestructiveAccountAction] = [.cleanupEnvironment]
                if product == .claude { preflightActions.append(.resetCLI) }
                store.beginDestructiveConfirmation(product, slot: s, actions: preflightActions)
            } else {
                slotCheck = nil
            }
            if allGatesPassed,
               let err = actionError,
               err.contains("已有切换、修复或升级操作正在进行") {
                actionError = nil
            }
            checking = false
            return
        }
        if let leakChecks = monitor?.leakChecks {
            async let dnsDone = leakChecks.ensureInitializationReceipt(.dns, forceNew: forceLeakRefresh)
            async let rtcDone = leakChecks.ensureInitializationReceipt(.webrtc, forceNew: forceLeakRefresh)
            _ = await (dnsDone, rtcDone)
        }
        _ = await store.detectCurrentEnvironment(refreshStun: forceLeakRefresh || (monitor?.managedVpn.mode == .managed))
        await store.refreshBackground()
        if let s = resolvedTargetSlotID {
            slotCheck = await store.checkSlotPassport(
                product,
                slot: s,
                liveIntel: monitor?.ipIntel.currentReport
            )
            var preflightActions: [DestructiveAccountAction] = [.cleanupEnvironment]
            if product == .claude { preflightActions.append(.resetCLI) }
            store.beginDestructiveConfirmation(product, slot: s, actions: preflightActions)
        } else {
            slotCheck = nil
        }
        if allGatesPassed,
           let err = actionError,
           err.contains("已有切换、修复或升级操作正在进行") {
            actionError = nil
        }
        checking = false
    }

    /// Inline 1-Click Self-Heal #1: `[一键对齐系统地区与时区并重检]`
    /// Aligns macOS timezone / locale (`en_JP` -> `ja_JP`) / IPv6 / target country to current measured exit,
    /// refreshes background status, and automatically re-runs live preflight.
    private func healSystemEnvironmentAndRecheck(syncTargetRegionToEgress: Bool = false) async {
        guard !healingSystemEnv else { return }
        healingSystemEnv = true
        actionError = nil
        await ensureAccountSettingsReady(store)

        if store.setupCanConfirm {
            await store.applyEnvironment(refreshDetection: false)
        } else if syncTargetRegionToEgress {
            await store.previewEnvironmentSettingsUpdate(syncSystem: true)
            if !store.failure, store.plan != nil {
                await store.applyPreview()
            }
        } else {
            await store.preview("repair")
            if !store.failure, let plan = store.plan, !plan.actions.isEmpty {
                await store.applyPreview()
            } else if store.failure {
                // Fallback when initial setup baseline has never been committed yet
                store.dismissMessage()
                await store.detectEnvironment()
                if !store.failure, store.candidate != nil {
                    await store.previewEnvironment()
                    if !store.failure, store.setupCanConfirm {
                        await store.applyEnvironment(refreshDetection: false)
                    }
                }
            }
        }

        if store.failure {
            actionError = store.message.isEmpty ? "系统地区与时区对齐未完成，请重试。" : store.message
        }
        await store.refreshBackground()
        healingSystemEnv = false
        await runLivePreflightCheck(forceLeakRefresh: false)
    }

    /// Inline 1-Click Self-Heal #2: `[核准当前出口/节点为新基准并重检]`
    /// Adopts current external VPN node/mode expectation (if drifted), confirms current exit IP as baseline
    /// (unlocking any locked session), refreshes daemon state, and automatically re-runs live preflight.
    private func confirmCurrentBaselineAndNodeAndRecheck() async {
        guard !confirmingBaseline else { return }
        confirmingBaseline = true
        actionError = nil
        await ensureAccountSettingsReady(store)

        if isExternalVpnDrifted {
            _ = await store.adoptCurrentLiveVpnExpectation(from: monitor?.managedVpn.externalController)
        }

        let liveIP = activeEvaluation?.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? store.currentEnvironment?.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? monitor?.liveEgress?.ip.trimmingCharacters(in: .whitespacesAndNewlines)
        let ok = await store.confirmBaseline(newIP: liveIP)
        if !ok && store.failure {
            actionError = store.message.isEmpty ? "核准当前出口与节点基准未完成，请重试。" : store.message
        }

        await store.refreshBackground()
        monitor?.refresh(manual: true)
        confirmingBaseline = false
        await runLivePreflightCheck(forceLeakRefresh: false)
    }

    private func quitConflictingProcessesAndRecheck() async {
        guard !quittingConflict else { return }
        quittingConflict = true
        actionError = nil
        let outcome = await CockpitGracefulProcessTerminator.quitAll(
            product: product,
            store: store,
            monitor: monitor
        )
        quittingConflict = false
        if let msg = outcome.failureMessage {
            actionError = msg
        }
        await runLivePreflightCheck(forceLeakRefresh: false)
    }

    private func reconnectManagedTunnelAndRecheck() async {
        guard let monitor, !reconnectingManagedVpn else { return }
        reconnectingManagedVpn = true
        actionError = nil
        await monitor.managedVpn.reconnectSelectedNode()
        await store.refreshBackground()
        reconnectingManagedVpn = false
        await runLivePreflightCheck(forceLeakRefresh: true)
    }

    private func executeApprovedLaunch() async {
        guard allGatesPassed, !executing else { return }
        executing = true
        actionError = nil
        store.dismissMessage()
        await ensureAccountSettingsReady(store)
        let storeRef = store
        let monitorRef = monitor

        switch request {
        case .desktop(let prod):
            let args = GraphLaunchTarget(product: prod).arguments
            await store.perform(args, refresh: false)
            if store.failure {
                actionError = store.message.isEmpty ? store.auditOperationMessage : store.message
                executing = false
            } else {
                executing = false
                onCompleted()
                Task { @MainActor in
                    monitorRef?.refresh(manual: true)
                    await storeRef.refreshBackground()
                }
            }

        case .cli(let prod):
            let targetArg = prod == .claude ? "claude-cli" : "codex-cli"
            await store.perform(["checkdetail", "--online", "--require-ready", "--target", targetArg], refresh: false)
            if store.failure {
                actionError = store.auditOperationMessage.isEmpty ? store.message : store.auditOperationMessage
                executing = false
                return
            }
            switch store.launchControlledCLIInTerminal(prod, preferredTerminal: preferredTerminal) {
            case .success:
                executing = false
                onCompleted()
                Task { @MainActor in
                    monitorRef?.refresh(manual: true)
                }
            case .failure(let err):
                actionError = err.localizedDescription
                executing = false
            }

        case .switchAndLaunch(let prod, let slot, _):
            if prod == .openAI {
                await store.switchChatGPTAccount(to: slot, launchAfter: true)
            } else {
                await store.perform(["account", "switch", slot, "--product", prod.accountProductArg, "--apply", "--ack-unverified-version"], refresh: false)
            }
            if store.failure {
                await store.refreshBackground()
                actionError = store.message.isEmpty ? "切换并启动未完成，请核对当前环境状态。" : store.message
                executing = false
            } else {
                executing = false
                onCompleted()
                Task { @MainActor in
                    monitorRef?.refresh(manual: true)
                    if prod == .claude {
                        await storeRef.refreshClaudeAccounts(maxAge: 0)
                    }
                    await storeRef.refreshBackground()
                }
            }

        case .antigravity(let client, let slot, _):
            if client == .cli {
                if let slot {
                    let termArg = preferredTerminal == "auto" ? nil : preferredTerminal
                    let switchRes = await store.switchOrLaunchAntigravity(
                        accountID: slot,
                        client: "cli",
                        launch: true,
                        hotReload: false,
                        isolatedCLI: false,
                        copyOnly: false,
                        workingDir: nil,
                        terminal: termArg,
                        customCommand: nil,
                        clientPath: nil
                    )
                    switch switchRes {
                    case .success:
                        executing = false
                        onCompleted()
                        Task { @MainActor in
                            monitorRef?.refresh(manual: true)
                            await storeRef.refreshBackground()
                        }
                    case .failure(let err):
                        actionError = err.localizedDescription
                        executing = false
                    }
                    return
                }
                await store.perform(["checkdetail", "--online", "--require-ready", "--target", "antigravity-cli"], refresh: false)
                if store.failure {
                    actionError = store.auditOperationMessage.isEmpty ? store.message : store.auditOperationMessage
                    executing = false
                    return
                }
                switch store.launchControlledCLIInTerminal(.antigravity, preferredTerminal: preferredTerminal) {
                case .success:
                    executing = false
                    onCompleted()
                    Task { @MainActor in
                        monitorRef?.refresh(manual: true)
                    }
                case .failure(let err):
                    actionError = err.localizedDescription
                    executing = false
                }
            } else if let slot {
                let res = await store.switchOrLaunchAntigravity(
                    accountID: slot,
                    client: client.rawValue,
                    launch: true,
                    hotReload: false,
                    isolatedCLI: false,
                    copyOnly: false,
                    workingDir: nil,
                    terminal: nil,
                    customCommand: nil,
                    clientPath: nil
                )
                switch res {
                case .success:
                    executing = false
                    onCompleted()
                    Task { @MainActor in
                        monitorRef?.refresh(manual: true)
                        await storeRef.refreshBackground()
                    }
                case .failure(let err):
                    actionError = err.localizedDescription
                    executing = false
                }
            } else {
                switch await store.launchControlledAntigravityDesktopClient(client.rawValue) {
                case .success:
                    executing = false
                    onCompleted()
                    Task { @MainActor in
                        monitorRef?.refresh(manual: true)
                        await storeRef.refreshBackground()
                    }
                case .failure(let err):
                    actionError = err.localizedDescription
                    executing = false
                }
            }
        }
    }

    private func executeApprovedBrowserLaunch(slot: String) async {
        guard allGatesPassed, !executing else { return }
        executing = true
        actionError = nil
        store.dismissMessage()
        await ensureAccountSettingsReady(store)
        await store.launchControlledBrowser(product: product, slot: slot)
        if store.failure {
            actionError = store.message.isEmpty ? "受控隔离浏览器启动未完成，请核对当前环境与浏览器安装状态。" : store.message
            executing = false
        } else {
            monitor?.refresh(manual: true)
            executing = false
            onCompleted()
        }
    }

    // MARK: - 5 Individual Gate Cards (Zero Dead-Ends · Inline 1-Click Self-Healing)

    private var gateRowEgress: some View {
        let eval = activeEvaluation
        let egressGateIDs = Self.egressGateIDs
        let egressRow = eval?.rows.first(where: { $0.id == "egress" })
        let ipHistoryRow = eval?.rows.first(where: { $0.id == "ip_history" })
        let blocked = eval?.blocked.contains(where: { egressGateIDs.contains($0) }) == true

        let localDriftIDs: Set<String> = ["timezone", "locale", "ipv6", "language"]
        let localDriftBlocked = eval?.blocked.contains(where: { localDriftIDs.contains($0) }) == true
        let egressBlocked = eval?.blocked.contains("egress") == true
        let ipDriftBlocked = eval?.blocked.contains("ip_history") == true
            || (blocked && (ipHistoryRow?.state == "warn" || ipHistoryRow?.state == "fail"))
        let locationBlocked = eval?.blocked.contains("location") == true
        let browserLocationRow = eval?.rows.first(where: { $0.id == "browser_location" })
        let browserLocationBlocked = eval?.blocked.contains("browser_location") == true
        let asnBlocked = eval?.blocked.contains("asn") == true

        let ipText = eval?.egress_reference?.ip ?? egressRow?.current ?? "待采样"
        let ccText = (eval?.egress_reference?.country ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let isDirectNoVpn = monitor?.liveEgress?.vpn_mode == "direct" && monitor?.managedVpn.mode != .managed
        let isCNOrOffline = ccText == "CN" || isDirectNoVpn || (egressBlocked && ccText.isEmpty)
        let canSyncSystemOrRegion = localDriftBlocked || (egressBlocked && !isCNOrOffline)
        let canConfirmBaseline = ipDriftBlocked || (egressBlocked && !isCNOrOffline)

        let summary = eval == nil
            ? "核验中…"
            : (blocked ? "待就地修复" : "✓ \(ipText)\(ccText.isEmpty ? "" : " · \(ccText)")")
        let detail: String = {
            if let eval {
                let failedRows = eval.rows.filter { eval.blocked.contains($0.id) && egressGateIDs.contains($0.id) }
                if !failedRows.isEmpty {
                    return failedRows.map { "\($0.name)：\($0.detail)" }.joined(separator: " · ")
                }
                return "出口地区合规 · 时区 / Locale 地区格式 / 定位防漏 / IPv6 / ASN 与目标策略一致"
            }
            return "正在探测当前代理出口公网 IP 与本机系统地区/时区对齐状态…"
        }()

        return HStack(alignment: .top, spacing: 10) {
            gateStatusIcon(eval == nil ? .loading : (blocked ? .blocked : .ok))
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(tr("① 实测出口与系统地区格式/时区对齐")).font(WatchTypography.captionStrong)
                    Spacer()
                    Text(tr(summary))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(blocked ? p.amber : (eval == nil ? p.secondary : p.mint))
                }
                Text(tr(detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)

                if blocked {
                    HStack(spacing: 6) {
                        if canSyncSystemOrRegion {
                            Button {
                                Task {
                                    await healSystemEnvironmentAndRecheck(
                                        syncTargetRegionToEgress: egressBlocked && !isCNOrOffline
                                    )
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    if healingSystemEnv { ProgressView().controlSize(.mini) }
                                    Text(tr(healingSystemEnv ? "正在对齐并重检…" : "一键对齐系统地区与时区并重检"))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.amberFill)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                        }

                        if canConfirmBaseline {
                            Button {
                                Task { await confirmCurrentBaselineAndNodeAndRecheck() }
                            } label: {
                                HStack(spacing: 4) {
                                    if confirmingBaseline { ProgressView().controlSize(.mini) }
                                    Text(tr(confirmingBaseline ? "正在核准…" : "核准当前出口/节点为新基准并重检"))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                        }

                        if isCNOrOffline || asnBlocked || (!canSyncSystemOrRegion && !canConfirmBaseline && !locationBlocked && !browserLocationBlocked) {
                            Button(tr("前往隧道与节点")) {
                                openVpnPage()
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                        }

                        if locationBlocked {
                            Button(tr("关闭系统定位…")) {
                                if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                                    NSWorkspace.shared.open(url)
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                        }

                        if browserLocationBlocked, let url = browserLocationRow?.settings_url {
                            Button(tr(copiedBrowserLocationURL ? "已复制定位地址" : "复制浏览器定位设置")) {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(url, forType: .string)
                                copiedBrowserLocationURL = true
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                        }

                        if locationBlocked || browserLocationBlocked || asnBlocked {
                            Button(tr("调整门禁策略")) {
                                openProtectionPage()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }
        }
        .padding(10)
        .background(blocked ? p.amber.opacity(0.06) : p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(blocked ? p.amber.opacity(0.55) : p.border.opacity(0.5), lineWidth: blocked ? 0.8 : 0.5))
    }

    private var gateRowSandbox: some View {
        let guardDisabled = !store.isOn(Setting.guardEnabled) || !store.isOn(Setting.enabled)
        let eval = activeEvaluation
        let otherMapped = Self.egressGateIDs.union(Self.tunnelGateIDs).union(Self.leakGateIDs)
        let sandboxBlockedIDs = (eval?.blocked ?? []).filter { Self.sandboxExplicitIDs.contains($0) || !otherMapped.contains($0) }
        let contextUnready = (eval != nil && eval?.ready == false && (eval?.blocked.isEmpty == true))
        let unmanagedConflict = cockpitHasUnmanagedProcesses(product: product, store: store, monitor: monitor)
        let blocked = !sandboxBlockedIDs.isEmpty
            || contextUnready
            || isSessionLocked
            || unmanagedConflict
            || (eval != nil && claudeHeartbeatPending)
        let ok = eval != nil && !blocked && !guardDisabled

        let detail: String = {
            if unmanagedConflict {
                return "检测到尚未纳入 PF 内核保护作用域的运行进程，请点击下方一键优雅退出冲突进程并自动重检。"
            }
            if isSessionLocked {
                return "上次会话因网络风险锁定，请点击下方一键核准当前出口基准以解锁会话。"
            }
            if let eval, !sandboxBlockedIDs.isEmpty {
                let rows = eval.rows.filter { sandboxBlockedIDs.contains($0.id) }
                if !rows.isEmpty {
                    return rows.map { "\($0.name)：\($0.detail)" }.joined(separator: " · ")
                }
                return "阻断项：\(sandboxBlockedIDs.joined(separator: "、"))"
            }
            if contextUnready {
                return eval?.message ?? "当前代理或网络上下文刚刚切换尚未稳定，请点击「立即重检」或核准新基准。"
            }
            if eval != nil && claudeHeartbeatPending {
                return "守护后台心跳尚未确认，可点击核准当前出口/节点基准或前往门禁与守护策略检查后台状态。"
            }
            if guardDisabled {
                return "自动守护与 PF 内核锁当前已暂停；若需内核级物理网卡防回落与断流保护，请前往开启。"
            }
            return "PF 内核双死锁 (000.cutoff + 005.nic) 就绪 · 物理网卡防回落已焊死 · 原生无沙箱与 Root 保险箱核验通过"
        }()

        let showQuitConflict = unmanagedConflict || hasConflictingProcesses
        let showConfirmBaseline = isSessionLocked || (blocked && (isExternalVpnDrifted || contextUnready || claudeHeartbeatPending))
        let showOpenProtection = (blocked && (guardDisabled || sandboxBlockedIDs.contains("guard") || claudeHeartbeatPending)) || (eval != nil && guardDisabled)

        return HStack(alignment: .top, spacing: 10) {
            gateStatusIcon(eval == nil ? .loading : (ok ? .ok : .blocked))
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(tr("② XNU 内核 PF 双锚点与 Root 凭据保险箱")).font(WatchTypography.captionStrong)
                    Spacer()
                    Text(tr(eval == nil ? "核验中…" : (ok ? "✓ 就绪" : (blocked ? "待就地修复" : "保护已暂停"))))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle((blocked || guardDisabled) ? p.amber : (ok ? p.mint : p.secondary))
                }
                Text(tr(detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)

                if blocked || (eval != nil && guardDisabled) {
                    HStack(spacing: 6) {
                        if showQuitConflict {
                            Button(tr(quittingConflict ? "正在退出…" : "优雅退出冲突进程并重检")) {
                                Task { await quitConflictingProcessesAndRecheck() }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.amberFill)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                        }

                        if showConfirmBaseline {
                            Button {
                                Task { await confirmCurrentBaselineAndNodeAndRecheck() }
                            } label: {
                                HStack(spacing: 4) {
                                    if confirmingBaseline { ProgressView().controlSize(.mini) }
                                    Text(tr(confirmingBaseline ? "正在核准…" : "核准当前出口/节点为新基准并重检"))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                        }

                        if showOpenProtection || (!showQuitConflict && !showConfirmBaseline) {
                            Button(tr(guardDisabled ? "前往开启后台守护" : "前往门禁与守护策略")) {
                                openProtectionPage()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }
        }
        .padding(10)
        .background(blocked ? p.amber.opacity(0.06) : p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(blocked ? p.amber.opacity(0.55) : p.border.opacity(0.5), lineWidth: blocked ? 0.8 : 0.5))
    }

    private var gateRowTunnelAndRules: some View {
        let eval = activeEvaluation
        let tunnelIDs = Self.tunnelGateIDs
        let evalTunnelBlocked = eval?.blocked.contains(where: { tunnelIDs.contains($0) }) == true
        let vpnDrifted = isExternalVpnDrifted
        let blocked = evalTunnelBlocked || (eval != nil && vpnDrifted)
        let proxyOffline = eval?.blocked.contains("proxy") == true || eval?.blocked.contains("reachability") == true || eval?.blocked.contains("chatgpt_reachability") == true
        let routingBlocked = eval?.blocked.contains("routing") == true
        let routingRow = eval?.rows.first(where: { $0.id == "routing" })
        let isManaged = monitor?.managedVpn.mode == .managed
        let canReconnectManaged = isManaged && monitor?.managedVpn.runtime?.state != "running" && monitor?.managedVpn.selectedNode != nil

        let summary: String = {
            if eval == nil { return "核验中…" }
            if blocked { return vpnDrifted && !proxyOffline ? "节点基线偏离" : "隧道待修复" }
            if isManaged { return "✓ 内置隧道就绪" }
            return "✓ \(routingRow?.current ?? "代理与分流通过")"
        }()
        let detail: String = {
            if let eval, evalTunnelBlocked {
                let rows = eval.rows.filter { eval.blocked.contains($0.id) && tunnelIDs.contains($0.id) }
                if !rows.isEmpty {
                    return rows.map { "\($0.name)：\($0.detail)" }.joined(separator: " · ")
                }
                return "VPN 隧道监听端口、AI 域名分流规则或服务端点连通未满足"
            }
            if vpnDrifted {
                return "外部 VPN 当前节点或路由模式与已存基准不同，可一键核准当前节点为新基准或前往切换节点。"
            }
            let domainScope: String = {
                switch product {
                case .claude: return "Anthropic 核心域名"
                case .openAI: return "OpenAI / ChatGPT 核心域名"
                case .antigravity: return "Google / Antigravity 核心域名"
                }
            }()
            return isManaged
                ? "流量经独立内置 sing-box Root TUN 隧道承载且 AI 端点连通已核验，PF 物理网卡锁防漏已生效"
                : "本地代理监听与 AI 端点连通核验通过 · \(domainScope)分流全覆盖"
        }()

        return HStack(alignment: .top, spacing: 10) {
            gateStatusIcon(eval == nil ? .loading : (blocked ? .blocked : .ok))
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(tr("③ VPN 隧道与 AI 域名分流覆盖")).font(WatchTypography.captionStrong)
                    Spacer()
                    Text(tr(summary))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(blocked ? p.amber : (eval == nil ? p.secondary : p.mint))
                }
                Text(tr(detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)

                if blocked {
                    HStack(spacing: 6) {
                        if vpnDrifted || (routingBlocked && !isManaged && !proxyOffline) {
                            Button {
                                Task { await confirmCurrentBaselineAndNodeAndRecheck() }
                            } label: {
                                HStack(spacing: 4) {
                                    if confirmingBaseline { ProgressView().controlSize(.mini) }
                                    Text(tr(confirmingBaseline ? "正在核准…" : "核准当前出口/节点为新基准并重检"))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.amberFill)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                        }

                        if canReconnectManaged {
                            Button {
                                Task { await reconnectManagedTunnelAndRecheck() }
                            } label: {
                                HStack(spacing: 4) {
                                    if reconnectingManagedVpn { ProgressView().controlSize(.mini) }
                                    Text(tr(reconnectingManagedVpn ? "正在重连…" : "⚡ 启动内置隧道并重检"))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                        }

                        if proxyOffline && !canReconnectManaged {
                            Button(tr("前往隧道与节点")) {
                                openVpnPage()
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                        } else {
                            Button(tr("前往隧道与节点")) {
                                openVpnPage()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }

                        if routingBlocked {
                            Button(tr("调整门禁策略")) {
                                openProtectionPage()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }
        }
        .padding(10)
        .background(blocked ? p.amber.opacity(0.06) : p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(blocked ? p.amber.opacity(0.55) : p.border.opacity(0.5), lineWidth: blocked ? 0.8 : 0.5))
    }

    private var gateRowLeakGuard: some View {
        let eval = activeEvaluation
        let leakIDs = Self.leakGateIDs
        let blocked = eval?.blocked.contains(where: { leakIDs.contains($0) }) == true
        let detail: String = {
            if let eval, blocked {
                let failed = eval.rows.filter { eval.blocked.contains($0.id) && leakIDs.contains($0.id) }
                if !failed.isEmpty {
                    return failed.map { "\($0.name)：\($0.detail)" }.joined(separator: " · ")
                }
            }
            return "DNS Fake-IP / 递归出口零国内泄漏 · UDP/STUN 与 WebRTC 防漏策略已生效"
        }()

        return HStack(alignment: .top, spacing: 10) {
            gateStatusIcon(eval == nil ? .loading : (blocked ? .blocked : .ok))
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(tr("④ DNS Fake-IP & UDP / STUN 零国内泄漏")).font(WatchTypography.captionStrong)
                    Spacer()
                    if !blocked {
                        Button {
                            Task { await runLivePreflightCheck(forceLeakRefresh: true) }
                        } label: {
                            Text(tr(checking ? "重测中…" : "重测防漏"))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .disabled(isSelfHealingBusy)
                    }
                    Text(tr(eval == nil ? "核验中…" : (blocked ? "发现泄漏风险" : "✓ 零泄漏")))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(blocked ? p.amber : (eval == nil ? p.secondary : p.mint))
                }
                Text(tr(detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)

                if blocked {
                    HStack(spacing: 6) {
                        Button {
                            Task { await runLivePreflightCheck(forceLeakRefresh: true) }
                        } label: {
                            Text(tr(checking ? "正在重测…" : "立即重测 DNS 与 WebRTC"))
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .controlSize(.mini)
                        .disabled(isSelfHealingBusy)

                        Button(tr("前往隧道与节点")) {
                            openVpnPage()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)

                        Button(tr("调整门禁策略")) {
                            openProtectionPage()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            }
        }
        .padding(10)
        .background(blocked ? p.amber.opacity(0.06) : p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(blocked ? p.amber.opacity(0.55) : p.border.opacity(0.5), lineWidth: blocked ? 0.8 : 0.5))
    }

    private var gateRowAccountAndDevice: some View {
        let state: SwitcherAccountState? = {
            switch product {
            case .claude: return store.accounts
            case .openAI: return store.chatGPTAccounts
            case .antigravity: return store.antigravityAccounts?.asSwitcherAccountState
            }
        }()
        let targetSlotID = resolvedTargetSlotID
        let isFresh: Bool = {
            switch request {
            case .switchAndLaunch(_, _, let f): return f
            case .antigravity(_, _, let f): return f
            default: return false
            }
        }()
        let slotObj = state?.accounts.first(where: { $0.id == targetSlotID })
            ?? state?.accounts.first(where: { $0.profile_state == "active_unarchived" })
        let label = isFresh ? "空白登录环境（新账号）" : (slotObj?.account_label ?? store.manualAccounts[product]?.label ?? "当前本机资料")
        let dev = isFresh ? "首启生成全新指纹" : (slotObj?.device_id_short.map { "fp:\($0)" } ?? "独立指纹隔离")
        let slotTag = targetSlotID.map { "槽位 \($0)" } ?? "本机原位"
        let hasCLIMismatch = product == .claude && !isFresh && slotObj?.cli_sync_state == "mismatch"

        if checking || store.readingEnvironment {
            return AnyView(
                preflightRow(
                    title: "⑤ 槽位环境护照与设备指纹硬隔离",
                    state: .loading,
                    summary: "实时读取中…",
                    detail: "正在核验槽位 \(slotTag) 专属环境护照、设备指纹与跨产品保险箱隔离状态…"
                )
            )
        }

        if let sc = slotCheck, sc.configured, let pp = sc.slot_passport {
            let effectiveSlot = targetSlotID ?? pp.slot
            let obsIP = sc.observation?.egress_ip?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let missingIP = obsIP.isEmpty && !store.isFixture
            let blocked = !sc.passed || missingIP
            let obsCC = (sc.observation?.egress_country ?? pp.bound_country).trimmingCharacters(in: .whitespacesAndNewlines)
            let obsCity = SlotPassportModel.canonicalDisplayCity(
                countryCode: obsCC,
                region: sc.observation?.egress_region ?? pp.bound_region,
                rawCity: sc.observation?.egress_city ?? pp.bound_city
            )
            let obsASN = sc.observation?.egress_asn ?? pp.bound_asn
            let verifiedBadge = "✓ " + [
                obsIP.isEmpty ? nil : obsIP,
                obsCC.isEmpty ? nil : obsCC,
                obsCity,
                obsASN
            ].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")

            let canAutoSwitchManagedNode = blocked
                && pp.vpn_mode == "managed"
                && (pp.bound_managed_node_id?.isEmpty == false)
                && monitor != nil
            let hasTimezoneBlocker = blocked && sc.verdict.blockers.contains(where: { $0.field == "timezone" || $0.code.contains("timezone") })
            let hasExternalNodeBlocker = blocked && pp.vpn_mode != "managed"
                && sc.verdict.blockers.contains(where: { $0.field == "node" || $0.code.contains("node") })

            return AnyView(
                HStack(alignment: .top, spacing: 10) {
                    gateStatusIcon(blocked ? .blocked : .ok)
                        .padding(.top, 1)
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Text(tr("⑤ 槽位环境护照与设备指纹硬隔离")).font(WatchTypography.captionStrong)
                            Spacer()
                            Text(blocked ? tr(missingIP ? "未读到出口 IP" : "专属护照不符") : verifiedBadge)
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(blocked ? p.amber : p.mint)
                        }
                        Text(tr(blocked
                             ? (missingIP ? "尚未读取到当前实测公网 IP，请点击右上角「重新检查」或前往隧道与节点检查连接。" : sc.verdict.summary)
                             : "目标账号：\(label) · \(slotTag) 实测匹配（\(sc.verdict.subnet_note ?? pp.policyShortLabel)）· \(dev)"))
                            .font(WatchTypography.small)
                            .foregroundStyle(blocked ? p.amber : p.secondary)
                            .lineLimit(2)

                        if blocked || hasCLIMismatch {
                            HStack(spacing: 6) {
                                if canAutoSwitchManagedNode, let nodeID = pp.bound_managed_node_id, let monitor {
                                    Button(tr("⚡ 切至绑定节点并重检")) {
                                        Task {
                                            await monitor.managedVpn.selectAndActivateNode(id: nodeID)
                                            await runLivePreflightCheck(forceLeakRefresh: true)
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.mini)
                                    .disabled(isSelfHealingBusy || monitor.managedVpn.busy)
                                }

                                if hasTimezoneBlocker {
                                    Button(tr(healingSystemEnv ? "正在对齐…" : "一键对齐系统地区与时区并重检")) {
                                        Task { await healSystemEnvironmentAndRecheck() }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(p.amber)
                                    .controlSize(.mini)
                                    .disabled(isSelfHealingBusy)
                                }

                                if blocked && !missingIP {
                                    Button(tr(updatingPassport ? "正在更新…" : "更新本槽护照为当前出口并重检")) {
                                        Task {
                                            updatingPassport = true
                                            actionError = nil
                                            await ensureAccountSettingsReady(store)
                                            let result = await store.bindSlotPassport(
                                                product,
                                                slot: effectiveSlot,
                                                ipPolicy: pp.ip_policy,
                                                ipIntelReport: monitor?.ipIntel.currentReport,
                                                liveObservation: sc.observation,
                                                expectation: sc.write_expectation
                                            )
                                            if case .failure(let err) = result {
                                                actionError = err.localizedDescription
                                            }
                                            updatingPassport = false
                                            await runLivePreflightCheck(forceLeakRefresh: false)
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.mini)
                                    .disabled(isSelfHealingBusy)

                                    Button(tr("解绑本槽护照并重检")) {
                                        Task {
                                            await ensureAccountSettingsReady(store)
                                            _ = await store.unbindSlotPassport(product, slot: effectiveSlot)
                                            await runLivePreflightCheck(forceLeakRefresh: false)
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .disabled(isSelfHealingBusy)
                                }

                                if hasExternalNodeBlocker || missingIP {
                                    if missingIP {
                                        Button(tr("前往隧道与节点")) {
                                            openVpnPage()
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.mini)
                                    } else {
                                        Button(tr("前往隧道与节点")) {
                                            openVpnPage()
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }

                                if hasCLIMismatch, let slotID = targetSlotID {
                                    Button(tr(resettingSlotCLI ? "重置中…" : "重置本槽 CLI 登录")) {
                                        Task {
                                            resettingSlotCLI = true
                                            await ensureAccountSettingsReady(store)
                                            _ = await store.resetClaudeSlotCLI(slot: slotID)
                                            resettingSlotCLI = false
                                            await runLivePreflightCheck(forceLeakRefresh: false)
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .disabled(isSelfHealingBusy)
                                }
                            }
                        }
                    }
                }
                .padding(10)
                .background(blocked ? p.amber.opacity(0.06) : p.surface, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(blocked ? p.amber.opacity(0.55) : p.border.opacity(0.5), lineWidth: blocked ? 0.8 : 0.5))
            )
        }

        let unconfiguredIP = (slotCheck?.observation?.egress_ip ?? activeEvaluation?.egress_reference?.ip ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if hasCLIMismatch, let slotID = targetSlotID {
            return AnyView(
                HStack(alignment: .top, spacing: 10) {
                    gateStatusIcon(.ok).padding(.top, 1)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(tr("⑤ 挂载账号槽位与设备指纹隔离")).font(WatchTypography.captionStrong)
                            Spacer()
                            Button(tr(resettingSlotCLI ? "重置中…" : "重置本槽 CLI 登录")) {
                                Task {
                                    resettingSlotCLI = true
                                    await ensureAccountSettingsReady(store)
                                    _ = await store.resetClaudeSlotCLI(slot: slotID)
                                    resettingSlotCLI = false
                                    await runLivePreflightCheck(forceLeakRefresh: false)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .disabled(isSelfHealingBusy)
                            Text(unconfiguredIP.isEmpty ? "✓ \(slotTag) · \(dev)" : "✓ \(unconfiguredIP) · \(slotTag) · \(dev)")
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.mint)
                        }
                        Text(tr("目标账号：\(label) · 检测到本槽 Desktop 与 CLI 登录异号，可一键重置 CLI 登录态"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.amber)
                            .lineLimit(2)
                    }
                }
                .padding(10)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
            )
        }

        return AnyView(
            preflightRow(
                title: "⑤ 挂载账号槽位与设备指纹隔离",
                state: .ok,
                summary: unconfiguredIP.isEmpty ? "✓ \(slotTag) · \(dev)" : "✓ \(unconfiguredIP) · \(slotTag) · \(dev)",
                detail: "目标账号：\(label) · Root 特权金库已内核级冻结非活动槽位并隔离跨产品凭据"
            )
        )
    }

    private enum GateVisualState { case loading, ok, blocked }

    @ViewBuilder
    private func gateStatusIcon(_ st: GateVisualState) -> some View {
        switch st {
        case .loading:
            ProgressView().controlSize(.small).frame(width: 18, height: 18)
        case .ok:
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 15))
                .foregroundStyle(p.mint)
                .frame(width: 18, height: 18)
        case .blocked:
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 15))
                .foregroundStyle(p.amber)
                .frame(width: 18, height: 18)
        }
    }

    private func preflightRow(title: String, state: GateVisualState, summary: String, detail: String) -> some View {
        HStack(spacing: 10) {
            gateStatusIcon(state)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(tr(title)).font(WatchTypography.captionStrong)
                    Spacer()
                    Text(tr(summary))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(state == .blocked ? p.amber : state == .ok ? p.mint : p.secondary)
                }
                Text(tr(detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)
            }
        }
        .padding(10)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(state == .blocked ? p.amber.opacity(0.55) : p.border.opacity(0.5), lineWidth: state == .blocked ? 0.8 : 0.5))
    }
}

// MARK: - One-Click 6-Dimension Health Check Sheet (`四槽隔离体检弹窗`)

struct ProductHealthCheckSheet: View {
    let product: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onOpenConfig: () -> Void
    let onClose: () -> Void

    @State private var report: ProductHealthReport?
    @State private var loading = true
    @State private var copiedReport = false

    private var productTitle: String { product.title }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                BrandLogo(brand: product.brand, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("\(productTitle) 槽位隔离与拦截防线体检"))
                        .font(WatchTypography.section)
                    Text(tr("离线核验凭据轮换回写、双端同步、设备指纹独立性、PF 内核双死锁与断流策略。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                if report != nil {
                    Button {
                        exportHealthSummary()
                    } label: {
                        Label(copiedReport ? "已复制摘要" : "复制体检摘要", systemImage: copiedReport ? "checkmark" : "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Button {
                    Task { await reload() }
                } label: {
                    Label(loading ? "核验中…" : "重新核验", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(loading)
            }

            Divider()

            if let report {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if let slotAudits = report.slot_audits, !slotAudits.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 8) {
                                    Image(systemName: "person.2.badge.key.fill")
                                        .font(.system(size: 12, weight: .semibold))
                                        .foregroundStyle(report.slot_audit_passed == false ? p.red : p.mint)
                                    Text(tr("动态多槽资料完整性与防关联深度自检"))
                                        .font(WatchTypography.captionStrong)
                                    Spacer()
                                    if let passed = report.slot_audit_passed {
                                        Badge(
                                            text: passed ? "逐槽核验通过" : "发现待修复项",
                                            color: passed ? p.mint : p.red
                                        )
                                    }
                                }
                                if let summary = report.slot_audit_summary, !summary.isEmpty {
                                    Text(tr(summary))
                                        .font(WatchTypography.small)
                                        .foregroundStyle(p.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }

                                LazyVGrid(
                                    columns: [
                                        GridItem(.flexible(), spacing: 10, alignment: .top),
                                        GridItem(.flexible(), spacing: 10, alignment: .top)
                                    ],
                                    spacing: 10
                                ) {
                                    ForEach(slotAudits) { audit in
                                        slotAuditCard(audit)
                                    }
                                }
                            }

                            Divider()
                        }

                        Text(tr("全局 6 维 PF 内核锁与拦截防线核验"))
                            .font(WatchTypography.captionStrong)

                        LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                            ForEach(report.checks) { item in
                                let color: Color = item.status == "ok" ? p.mint : item.status == "fail" ? p.red : item.status == "warn" ? p.amber : p.secondary
                                VStack(alignment: .leading, spacing: 5) {
                                    HStack(spacing: 6) {
                                        Circle().fill(color).frame(width: 7, height: 7)
                                        Text(tr(item.title))
                                            .font(WatchTypography.captionStrong)
                                            .lineLimit(1)
                                        Spacer(minLength: 4)
                                        Badge(text: item.summary, color: color)
                                    }
                                    Text(tr(item.detail))
                                        .font(WatchTypography.small)
                                        .foregroundStyle(p.secondary)
                                        .lineLimit(3)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                .padding(11)
                                .frame(maxWidth: .infinity, minHeight: 74, alignment: .topLeading)
                                .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
                                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }
                .frame(maxHeight: 540)
            } else if loading {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(tr("正在读取 \(productTitle) 6 维体检报告…"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }
                .frame(maxWidth: .infinity, minHeight: 140)
            } else {
                InlineNotice(title: "未能读取体检报告", detail: "请确认守护组件已就绪后点击右上角重试。", symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            Divider()

            HStack {
                Button {
                    onOpenConfig()
                } label: {
                    Label(tr("打开专属配置…"), systemImage: "gearshape")
                }
                .buttonStyle(.bordered)
                Spacer()
                Button(tr("完成")) { onClose() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 680)
        .background(p.background)
        .foregroundStyle(p.text)
        .task { await reload() }
    }

    private func exportHealthSummary() {
        guard let report else { return }
        var lines: [String] = ["[\(productTitle) 4-Slot Health Audit] status=\(report.status)"]
        if let audits = report.slot_audits {
            for a in audits {
                lines.append("Slot \(a.slot): status=\(a.status) current=\(a.is_current) occupied=\(a.occupied) plan=\(a.plan_type ?? "-") badge=\(a.summary_badge)")
            }
        }
        for c in report.checks {
            lines.append("Check[\(c.id)]: \(c.status) - \(c.summary)")
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
        copiedReport = true
    }

    @ViewBuilder
    private func slotAuditCard(_ audit: SlotProfileAuditEntry) -> some View {
        let accent: Color = {
            switch audit.status {
            case "ok": return p.mint
            case "warn": return p.amber
            case "fail": return p.red
            default: return p.secondary
            }
        }()
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Text(tr("槽位 \(audit.slot)"))
                    .font(WatchTypography.captionStrong)
                if audit.is_current {
                    Badge(text: "当前生效", color: p.mint)
                }
                if let plan = audit.plan_type, !plan.isEmpty {
                    Badge(text: plan, color: p.blue)
                }
                Spacer(minLength: 4)
                Badge(text: audit.summary_badge, color: accent)
            }

            if audit.occupied {
                if let lbl = audit.account_label, !lbl.isEmpty {
                    Text(lbl)
                        .font(WatchTypography.monoSmall.weight(.medium))
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(audit.items, id: \.self) { row in
                        let rowColor: Color = row.status == "ok" ? p.mint : row.status == "fail" ? p.red : p.amber
                        HStack(alignment: .top, spacing: 5) {
                            Circle()
                                .fill(rowColor)
                                .frame(width: 6, height: 6)
                                .padding(.top, 4)
                            Text("\(tr(row.label))：")
                                .font(WatchTypography.small.weight(.semibold))
                                .foregroundStyle(p.text)
                            Text(tr(row.value))
                                .font(WatchTypography.small)
                                .foregroundStyle(row.status == "fail" ? p.red : p.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            } else {
                Text(tr("尚未绑定存档账号，可直接切入登录新号或从外部切换器导入。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .strokeBorder(audit.status == "fail" ? p.red.opacity(0.55) : p.border.opacity(0.55), lineWidth: audit.status == "fail" ? 0.9 : 0.5)
        )
    }

    private func reload() async {
        loading = true
        copiedReport = false
        report = await store.checkProductHealth(product)
        loading = false
    }
}

// MARK: - Product Launch & Interception Config Sheet (`⚙ 专属配置弹窗`)

struct ProductLaunchConfigSheet: View {
    let product: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    var onOpenProtectionSettings: (() -> Void)? = nil
    var initialError: String? = nil
    var onOpenTokenImport: (() -> Void)? = nil
    let onClose: () -> Void

    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"
    @State private var savingClientKey: String? = nil

    private var productTitle: String { product.title }
    private var versionsInfo: AIProductVersionsInfo? {
        switch product {
        case .claude: return store.aiVersions?.claude
        case .openAI: return store.aiVersions?.chatgpt
        case .antigravity: return nil
        }
    }
    private var policy: AIServicePolicy {
        AIPolicyCatalog.service(for: product)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                BrandLogo(brand: product.brand, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("\(productTitle) 启动与入口配置"))
                        .font(WatchTypography.section)
                    Text(tr("管理桌面与 CLI 路径、默认终端启动器，并查看当前 PF 内核保护策略摘要。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button(tr("完成")) { onClose() }
                    .keyboardShortcut(.cancelAction)
            }

            Divider()

            // 1. Detected Paths & Optional Old CLI Prune
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(tr("客户端与 CLI 路径识别")).font(WatchTypography.captionStrong)
                    Spacer()
                    if let info = versionsInfo, !info.prunable_versions.isEmpty, let onConfirmPrune {
                        Button(tr("清理旧版 CLI (\(info.prunableMBText))…")) {
                            onClose()
                            onConfirmPrune(info)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .controlSize(.mini)
                        .disabled(store.busy)
                    }
                }
                if product == .antigravity {
                    antigravityClientPathRows
                } else if let info = versionsInfo {
                    pathRow(label: product == .claude ? "Desktop 应用" : "ChatGPT 应用",
                            path: info.desktop.selected_path.isEmpty ? "未检测到安装" : info.desktop.selected_path,
                            version: SwitcherStore.formattedVersion(info.desktop.selected_version, build: info.desktop.selected_build))
                    pathRow(label: product == .claude ? "Claude Code CLI" : "Codex CLI",
                            path: info.standalone_cli.selected_path.isEmpty
                                ? (info.embedded_cli.path.isEmpty ? "未检测到独立 CLI" : info.embedded_cli.path)
                                : info.standalone_cli.selected_path,
                            version: info.standalone_cli.selected_version.isEmpty ? info.embedded_cli.latest : info.standalone_cli.selected_version)
                } else {
                    Text(tr("正在读取路径信息…")).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            .padding(12)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))

            // 2. Controlled Terminal Launcher Picker
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("受控 CLI 默认终端应用")).font(WatchTypography.captionStrong)
                    Text(tr("从「受控启动 ▾ → 终端启动受控 CLI」或槽位卡片「>_ CLI」打开的目标终端。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Picker("", selection: $preferredTerminal) {
                    Text(tr("自动识别 (推荐)")).tag("auto")
                    Text("Ghostty").tag("ghostty")
                    Text("iTerm2").tag("iterm")
                    Text(tr("macOS 终端")).tag("terminal")
                }
                .pickerStyle(.menu)
                .frame(width: 175)
            }
            .padding(12)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))

            // 3. Interactive Per-Agent Privilege & Prelaunch Gate Checkboxes ("打对号 ✓")
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    AgentPrivilegeCheckboxPanel(
                        product: product,
                        store: store,
                        monitor: monitor,
                        p: p,
                        compact: true
                    )

                    HStack {
                        Text(tr("勾选即自动同步保存，仅作用于 \(productTitle)，绝不连坐影响其他 AI 软件。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                        Spacer(minLength: 8)
                        Button {
                            onClose()
                            if let onOpenProtectionSettings {
                                onOpenProtectionSettings()
                            } else {
                                monitor?.page = .protection
                            }
                        } label: {
                            Label(tr("前往策略总览页"), systemImage: "slider.horizontal.3")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .frame(maxHeight: 370)
        }
        .padding(20)
        .frame(width: 660)
        .background(p.background)
        .foregroundStyle(p.text)
    }

    @ViewBuilder
    private var antigravityClientPathRows: some View {
        let clients: [(key: String, label: String, brand: ServiceBrand)] = [
            ("antigravity", "Antigravity 桌面端", .antigravity),
            ("antigravity_ide", "Antigravity IDE", .antigravityIDE),
            ("cli", "agy CLI", .antigravity)
        ]
        VStack(alignment: .leading, spacing: 7) {
            ForEach(clients, id: \.key) { item in
                let info = store.antigravityAccounts?.clientInfo(item.key)
                let pathText = (info?.resolved_path.isEmpty == false)
                    ? info!.resolved_path
                    : (info?.default_path ?? "未检测到安装")
                HStack(spacing: 8) {
                    if item.key == "cli" {
                        Image(systemName: "terminal")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(p.blue)
                            .frame(width: 15)
                    } else {
                        BrandLogo(brand: item.brand, size: 15)
                    }
                    Text(tr(item.label))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .frame(width: 112, alignment: .leading)
                    Text(pathText)
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(info?.installed == true ? p.text : p.amber)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    Spacer(minLength: 4)
                    if let ver = info?.version, !ver.isEmpty {
                        Badge(text: ver, color: p.blue)
                    } else if info?.installed == false {
                        Badge(text: "未安装", color: p.amber)
                    }
                    Button(tr("选择…")) {
                        chooseAntigravityClientPath(clientKey: item.key, isCLI: item.key == "cli")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(savingClientKey != nil)
                    if info?.is_custom_path == true {
                        Button(tr("重置")) {
                            Task {
                                savingClientKey = item.key
                                _ = await store.saveAntigravityClientPath(client: item.key, path: nil)
                                savingClientKey = nil
                            }
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small)
                        .foregroundStyle(p.blue)
                        .disabled(savingClientKey != nil)
                    }
                }
            }
            if let onOpenTokenImport {
                Divider().padding(.vertical, 2)
                HStack {
                    Text(tr("支持粘贴导出的 JSON 或 Google 1// Refresh Token 离线导入账号至下一个空槽位。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Spacer()
                    Button {
                        onOpenTokenImport()
                    } label: {
                        Label(tr("导入 Token / JSON…"), systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }

    private func chooseAntigravityClientPath(clientKey: String, isCLI: Bool) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = !isCLI
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.directoryURL = URL(fileURLWithPath: isCLI ? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin").path : "/Applications")
        panel.prompt = tr("选择客户端")
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                savingClientKey = clientKey
                _ = await store.saveAntigravityClientPath(client: clientKey, path: url.path)
                savingClientKey = nil
            }
        }
    }

    private func pathRow(label: String, path: String, version: String) -> some View {
        HStack(spacing: 8) {
            Text(tr(label))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .frame(width: 105, alignment: .leading)
            Text(tr(path))
                .font(WatchTypography.monoSmall)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer()
            if !version.isEmpty {
                Badge(text: version, color: p.blue)
            }
        }
    }
}

// MARK: - Slot Environment Passport Binding Sheet (`槽位专属环境护照绑定单`)

struct SlotPassportBindSheet: View {
    let product: MonitoredProduct
    let slotID: String
    let existingPassport: SlotPassportModel?
    let siblingPassports: [SlotPassportModel]
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    let onClose: () -> Void

    @State private var ipPolicy: String = "same_isp_city"
    @State private var saving = false
    @State private var refreshing = false
    @State private var errorText: String?
    @State private var liveObservation: LiveSlotObservationModel?
    @State private var environmentExpectation: SlotEnvironmentWriteExpectation?

    private var productTitle: String { product.title }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    static func resolveDisplayCity(
        liveObservation: LiveSlotObservationModel?,
        environment: CurrentEnvironmentReceipt?,
        liveReport: IpIntelReport?
    ) -> String {
        let cc = nonEmpty(liveObservation?.egress_country)
            ?? nonEmpty(environment?.egress_reference?.country)
            ?? nonEmpty(environment?.display_facts?.online?.geo?.country)
            ?? nonEmpty(liveReport?.countryCode)
        let reg = nonEmpty(liveObservation?.egress_region)
            ?? nonEmpty(environment?.display_facts?.online?.geo?.region)
            ?? nonEmpty(liveReport?.region)
        let rawCity = nonEmpty(liveObservation?.egress_city)
            ?? nonEmpty(environment?.display_facts?.online?.geo?.city)
            ?? nonEmpty(liveReport?.city)
        return SlotPassportModel.canonicalDisplayCity(countryCode: cc, region: reg, rawCity: rawCity)
            ?? reg
            ?? "自动采集"
    }

    private var liveIP: String? {
        Self.nonEmpty(liveObservation?.egress_ip) ?? Self.nonEmpty(store.currentEnvironment?.egress_reference?.ip)
    }
    private var liveCountry: String? {
        Self.nonEmpty(liveObservation?.egress_country)
            ?? Self.nonEmpty(store.currentEnvironment?.egress_reference?.country)
            ?? Self.nonEmpty(store.currentEnvironment?.display_facts?.online?.geo?.country)
    }
    private var liveReport: IpIntelReport? {
        guard let r = monitor?.ipIntel.currentReport, r.isComplete else { return nil }
        if let ip = liveIP, r.ip != ip { return nil }
        return r
    }
    private var liveCity: String {
        Self.resolveDisplayCity(
            liveObservation: liveObservation,
            environment: store.currentEnvironment,
            liveReport: liveReport
        )
    }
    private var liveASN: String {
        if let obsASN = Self.nonEmpty(liveObservation?.egress_asn) { return obsASN }
        if let asn = liveReport?.asn { return "AS\(asn)" }
        return "自动采集"
    }
    private var liveNode: String {
        if let obsNode = Self.nonEmpty(liveObservation?.active_node_name) {
            return ManagedVpnNode.normalizeEscapedUnicode(obsNode)
        }
        if monitor?.managedVpn.mode == .managed {
            return monitor?.managedVpn.selectedNode?.cleanDisplayName ?? monitor?.managedVpn.runtime?.node_name ?? "内置 VPN 当前节点"
        }
        let api = store.currentEnvironment?.display_facts?.local?.tag?.api
        let raw = api?.mode == "global" ? api?.global_node : api?.selected_node
        return (raw?.isEmpty == false) ? raw! : "外部 VPN 当前节点"
    }
    private var liveTimezone: String {
        Self.nonEmpty(liveObservation?.system_timezone) ?? TimeZone.current.identifier
    }

    private func reloadLiveObservation() async {
        let resp = await store.checkSlotPassport(product, slot: slotID)
        liveObservation = resp?.observation
        if environmentExpectation == nil { environmentExpectation = resp?.write_expectation }
    }

    private var sharedNodeSibling: SlotPassportModel? {
        guard let curIP = liveIP, !curIP.isEmpty else { return nil }
        return siblingPassports.first(where: { $0.enabled && $0.bound_ip == curIP })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                BrandLogo(brand: product.brand, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("\(productTitle) 槽位 \(slotID) · 绑定专属环境护照"))
                        .font(WatchTypography.section)
                    Text(tr("绑定后，启动此槽位前自动核验出口国家、城市、运营商 ASN 与系统时区（支持多槽共用同一优质节点）。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button {
                    Task {
                        refreshing = true
                        errorText = nil
                        monitor?.ipIntel.queryCurrentExit(force: true)
                        _ = await store.detectCurrentEnvironment()
                        await reloadLiveObservation()
                        refreshing = false
                    }
                } label: {
                    Label(refreshing || store.readingEnvironment ? "采集中…" : "刷新当前出口", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(refreshing || saving || store.readingEnvironment)
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(tr("即将绑定的当前实测环境")).font(WatchTypography.captionStrong)
                    Spacer()
                    if let ex = existingPassport, ex.enabled {
                        Badge(text: "当前已绑：\(ex.summaryBadgeText)", color: p.mint)
                    }
                }
                HStack(spacing: 12) {
                    factPill(title: "出口公网 IP", value: liveIP ?? "请先点右上角刷新", mono: true)
                    factPill(title: "国家 / 城市", value: "\(liveCountry ?? "--") · \(liveCity)", mono: false)
                    factPill(title: "运营商 ASN", value: liveASN, mono: true)
                }
                HStack(spacing: 12) {
                    factPill(title: "当前 VPN 节点", value: liveNode, mono: false)
                    factPill(title: "本机系统时区", value: liveTimezone, mono: true)
                }
            }
            .padding(12)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))

            if let shared = sharedNodeSibling {
                InlineNotice(
                    title: "与槽位 \(shared.slot) 共用同一优质出口节点",
                    detail: "当前出口 IP（\(liveIP ?? "")）与槽位 \(shared.slot) 相同；A–D 各槽拥有独立设备指纹、缓存桶与受控 Cookie 容器，支持多个账号共用同一节点。",
                    symbol: "checkmark.circle.fill",
                    tint: p.mint,
                    p: p
                )
            }

            VStack(alignment: .leading, spacing: 8) {
                Text(tr("选择家宽 IP 校验策略")).font(WatchTypography.captionStrong)

                policyOptionCard(
                    id: "same_isp_city",
                    title: "真实动态家宽重拨模式（同国家 + 同城市 + 同运营商 ASN · 推荐日本/美国家宽）",
                    detail: "允许家庭光猫重拨后 IP 在同运营商同城池内变化（自动识别 /24、/16 网段）；一旦发生跨城瞬移或变更为异网机房 ASN，立即拦截保护。"
                )

                policyOptionCard(
                    id: "exact_ip",
                    title: "静态独享锁死单 IP 模式（固定静态家宽 / 独享专线）",
                    detail: "要求每次启动前实测公网 IP 与绑定 IP 完全一致，变动即拦截。"
                )
            }

            if let err = errorText, !err.isEmpty {
                InlineNotice(title: "绑定未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            Divider()

            HStack {
                if let ex = existingPassport, ex.enabled {
                    Button(tr("解除此槽位绑定"), role: .destructive) {
                        Task {
                            saving = true
                            await ensureAccountSettingsReady(store)
                            switch await store.unbindSlotPassport(product, slot: slotID) {
                            case .success:
                                saving = false
                                onClose()
                            case .failure(let err):
                                errorText = err.localizedDescription
                                saving = false
                            }
                        }
                    }
                    .disabled(saving)
                }
                Spacer()
                Button(tr("取消")) {
                    store.cancelDestructiveConfirmation(product, slot: slotID, actions: [.cleanupEnvironment])
                    onClose()
                }
                    .disabled(saving)
                Button {
                    Task {
                        saving = true
                        errorText = nil
                        await ensureAccountSettingsReady(store)
                        switch await store.bindSlotPassport(
                            product,
                            slot: slotID,
                            ipPolicy: ipPolicy,
                            ipIntelReport: liveReport,
                            liveObservation: liveObservation,
                            expectation: environmentExpectation
                        ) {
                        case .success:
                            saving = false
                            onClose()
                        case .failure(let err):
                            errorText = err.localizedDescription
                            saving = false
                        }
                    }
                } label: {
                    Text(saving ? "正在绑定…" : "绑定当前环境至槽位 \(slotID)")
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(saving || (liveIP?.isEmpty != false && !store.isFixture))
            }
        }
        .padding(20)
        .frame(width: 620)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            if let existing = existingPassport {
                ipPolicy = existing.ip_policy
                if existing.enabled {
                    store.beginDestructiveConfirmation(product, slot: slotID, actions: [.cleanupEnvironment])
                }
            }
            if liveReport == nil {
                monitor?.ipIntel.queryCurrentExit(force: false)
            }
        }
        .task {
            await reloadLiveObservation()
        }
    }

    private func factPill(title: String, value: String, mono: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(tr(title)).font(WatchTypography.small).foregroundStyle(p.secondary)
            Text(tr(value))
                .font(mono ? WatchTypography.monoSmall : WatchTypography.captionStrong)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 7))
    }

    private func policyOptionCard(id: String, title: String, detail: String) -> some View {
        let selected = ipPolicy == id
        return Button {
            ipPolicy = id
        } label: {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                    .font(.system(size: 14))
                    .foregroundStyle(selected ? p.blue : p.secondary)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr(title)).font(WatchTypography.captionStrong).foregroundStyle(p.text)
                    Text(tr(detail))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(10)
            .background(selected ? p.blue.opacity(0.08) : p.surface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(selected ? p.blue.opacity(0.65) : p.border.opacity(0.5), lineWidth: selected ? 1.0 : 0.5))
            .contentShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(WatchPressButtonStyle())
    }
}

// MARK: - ChatGPT / Codex JSON Credential Import Sheet (Empty-Slot Only · Zero Overwrite)

struct ChatGPTTokenImportSheet: View {
    let preferredSlot: String
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @State private var rawJSON = ""
    @State private var fallbackEmail = ""
    @State private var importing = false
    @State private var errorText: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                BrandLogo(brand: .chatgpt, size: 22)
                Text(tr("从 JSON 导入 ChatGPT / Codex 账号"))
                    .font(WatchTypography.section)
                Spacer()
                Button {
                    pickJSONFiles()
                } label: {
                    Label(tr("选择 .json 文件…"), systemImage: "doc.badge.plus")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(importing)
            }

            Text(tr("支持选择 auth.json 文件或直接粘贴标准 Codex auth.json / 扁平 OAuth JSON / 账号数组；仅加密存入空闲字母槽位（按需自动扩展），绝不覆盖已有存档。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)

            TextEditor(text: $rawJSON)
                .font(WatchTypography.monoSmall)
                .frame(height: 165)
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(p.border.opacity(0.6), lineWidth: 0.5)
                )

            TextField(tr("备用邮箱（仅无 JWT 的裸 refresh_token JSON 选填）"), text: $fallbackEmail)
                .textFieldStyle(.roundedBorder)

            if let err = errorText, !err.isEmpty {
                InlineNotice(
                    title: "导入失败",
                    detail: err,
                    symbol: "exclamationmark.triangle",
                    tint: p.amber,
                    p: p
                )
            }

            HStack {
                Spacer()
                Button(tr("取消")) {
                    onClose()
                }
                .buttonStyle(.bordered)
                .disabled(importing)

                Button {
                    Task {
                        importing = true
                        errorText = nil
                        await ensureAccountSettingsReady(store)
                        let res = await store.importChatGPTAuthJSON(
                            preferredSlot: preferredSlot,
                            rawJSON: rawJSON,
                            email: fallbackEmail
                        )
                        importing = false
                        switch res {
                        case .success:
                            onClose()
                        case .failure(let err):
                            errorText = err.localizedDescription
                        }
                    }
                } label: {
                    Text(tr(importing ? "正在导入…" : "加密导入空闲槽位"))
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(importing || rawJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(18)
        .frame(width: 560)
        .background(p.background)
        .foregroundStyle(p.text)
    }

    private func pickJSONFiles() {
        let panel = NSOpenPanel()
        panel.title = tr("选择要导入的 ChatGPT / Codex JSON 凭据文件")
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, !panel.urls.isEmpty else { return }

        errorText = nil
        if panel.urls.count == 1,
           let text = try? String(contentsOf: panel.urls[0], encoding: .utf8),
           (try? JSONSerialization.jsonObject(with: Data(text.utf8))) != nil {
            rawJSON = text
            return
        }

        var combined: [Any] = []
        for url in panel.urls {
            guard let data = try? Data(contentsOf: url),
                  let obj = try? JSONSerialization.jsonObject(with: data) else {
                errorText = tr("无法读取或解析所选 JSON 文件，请确认文件内容为合法 UTF-8 JSON。")
                return
            }
            if let arr = obj as? [Any] {
                combined.append(contentsOf: arr)
            } else {
                combined.append(obj)
            }
        }
        if let mergedData = try? JSONSerialization.data(withJSONObject: combined, options: [.prettyPrinted, .sortedKeys]),
           let mergedText = String(data: mergedData, encoding: .utf8) {
            rawJSON = mergedText
        } else {
            errorText = tr("无法读取或解析所选 JSON 文件，请确认文件内容为合法 UTF-8 JSON。")
        }
    }
}

// MARK: - Generic Dynamic Registered Agent Account Workspace (R89)

struct DynamicAgentAccountWorkspaceView: View {
    let agent: MatrixProjectedAgentMeta
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    var onOpenConversationSync: (() -> Void)? = nil
    var onFinishedSwitch: (() -> Void)? = nil

    @State private var loading = false
    @State private var activeSlotAction: String? = nil
    @State private var showSaveSheet = false
    @State private var bindPassportSlot: DynamicAgentStoredSlotItem? = nil
    @State private var confirmUnbindSlot: DynamicAgentStoredSlotItem? = nil
    @State private var confirmClearLive = false

    private var state: DynamicAgentAccountState? {
        store.dynamicAgentAccounts[agent.agent_id]
    }

    private var supportsConversationFeature: Bool {
        if let app = agent.feature_applicability["conversation_sync"] {
            return app.status != "unsupported" && app.status != "not_applicable"
        }
        return false
    }

    var body: some View {
        Surface(p) {
            VStack(alignment: .leading, spacing: 14) {
                headerRow

                if let feedback = store.dynamicAgentFeedback[agent.agent_id], !feedback.isEmpty {
                    let isErr = store.dynamicAgentFeedbackIsError[agent.agent_id] == true
                    HStack(spacing: 8) {
                        Image(systemName: isErr ? "exclamationmark.triangle.fill" : "info.circle.fill")
                            .foregroundStyle(isErr ? p.red : p.blue)
                        Text(feedback)
                            .font(WatchTypography.small)
                            .foregroundStyle(isErr ? p.red : p.text)
                            .textSelection(.enabled)
                        Spacer()
                        Button {
                            store.setDynamicAgentNotice(agent.agent_id, nil, isError: false)
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(p.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(10)
                    .background((isErr ? p.red : p.blue).opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                }

                Divider()

                if !agent.supports_accounts {
                    nonAccountCapabilityCard
                } else {
                    if state?.recovery_required == true {
                        recoveryBanner
                    }
                    if let unassigned = state?.unassignedLiveIdentity {
                        unassignedLiveBanner(identity: unassigned)
                    }
                    slotsGridSection
                }

                Divider()

                AgentPrivilegeCheckboxPanel(
                    agentId: agent.agent_id,
                    store: store,
                    monitor: monitor,
                    p: p,
                    compact: true,
                    includeRiskActions: false
                )
            }
        }
        .task(id: agent.agent_id) {
            guard agent.supports_accounts else { return }
            loading = true
            await store.refreshDynamicAgentAccounts(agentId: agent.agent_id)
            loading = false
        }
        .sheet(isPresented: $showSaveSheet) {
            DynamicAgentAccountSaveSheet(
                agent: agent,
                preferredSlot: state?.next_free_slot ?? "A",
                store: store,
                p: p,
                onClose: { showSaveSheet = false }
            )
        }
        .sheet(item: $bindPassportSlot) { slotItem in
            DynamicAgentSlotPassportSheet(
                agent: agent,
                slotItem: slotItem,
                siblingPassports: (state?.slots ?? []).compactMap { $0.slot_id == slotItem.slot_id ? nil : $0.slot_passport },
                store: store,
                monitor: monitor,
                p: p,
                onClose: { bindPassportSlot = nil }
            )
        }
        .confirmationDialog(
            "解绑账号归档",
            isPresented: Binding(
                get: { confirmUnbindSlot != nil },
                set: { if !$0 {
                    if let s = confirmUnbindSlot {
                        store.cancelDynamicAgentDestructiveConfirmation(
                            agentId: agent.agent_id,
                            slot: s.slot_id,
                            actions: [.unbindArchive, .unbindAndPurgeLive]
                        )
                    }
                    confirmUnbindSlot = nil
                } }
            ),
            presenting: confirmUnbindSlot
        ) { slotItem in
            Button("仅移除槽位 \(slotItem.slot_id) 归档", role: .destructive) {
                let targetSlot = slotItem.slot_id
                confirmUnbindSlot = nil
                Task {
                    activeSlotAction = "unbind:\(targetSlot)"
                    _ = await store.unbindDynamicAgentSlot(agentId: agent.agent_id, slot: targetSlot, purgeLiveLogin: false)
                    activeSlotAction = nil
                }
            }
            if state?.selected_slot == slotItem.slot_id {
                Button("移除槽位 \(slotItem.slot_id) 并清空本机登录", role: .destructive) {
                    let targetSlot = slotItem.slot_id
                    confirmUnbindSlot = nil
                    Task {
                        activeSlotAction = "unbind:\(targetSlot)"
                        _ = await store.unbindDynamicAgentSlot(agentId: agent.agent_id, slot: targetSlot, purgeLiveLogin: true)
                        activeSlotAction = nil
                    }
                }
            }
            Button(tr("取消"), role: .cancel) {
                store.cancelDynamicAgentDestructiveConfirmation(
                    agentId: agent.agent_id,
                    slot: slotItem.slot_id,
                    actions: [.unbindArchive, .unbindAndPurgeLive]
                )
                confirmUnbindSlot = nil
            }
        } message: { slotItem in
            Text("槽位 \(slotItem.slot_id) · \(slotItem.email ?? slotItem.archive_id)")
        }
        .confirmationDialog(
            "清空未归槽登录",
            isPresented: $confirmClearLive
        ) {
            Button("确认退出并清空未归槽登录", role: .destructive) {
                confirmClearLive = false
                Task {
                    activeSlotAction = "clear_live"
                    _ = await store.clearDynamicAgentLiveLogin(agentId: agent.agent_id)
                    activeSlotAction = nil
                }
            }
            Button(tr("取消"), role: .cancel) {
                store.cancelDynamicAgentDestructiveConfirmation(
                    agentId: agent.agent_id,
                    slot: nil,
                    actions: [.clearUnassignedLive]
                )
                confirmClearLive = false
            }
        }
    }

    private var headerRow: some View {
        HStack(spacing: 10) {
            Image(systemName: "terminal")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(p.blue)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(agent.display_name)
                        .font(WatchTypography.title)
                        .foregroundStyle(p.text)
                    Badge(text: agent.agent_id, color: p.secondary)
                    if let sel = state?.selected_slot {
                        Badge(text: "当前槽位 \(sel)", color: p.mint)
                    }
                }
                let clientSummary = agent.clients.map(\.role_label).joined(separator: " · ")
                if !clientSummary.isEmpty {
                    Text(clientSummary)
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
            }
            Spacer()
            if agent.supports_accounts {
                if supportsConversationFeature, let onOpenConversationSync {
                    Button {
                        onOpenConversationSync()
                    } label: {
                        Label("会话同步", systemImage: "bubble.left.and.bubble.right")
                            .font(WatchTypography.smallStrong)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Button {
                    showSaveSheet = true
                } label: {
                    Label("保存 / 导入账号…", systemImage: "plus.circle")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(state?.slot_capacity_reached == true || activeSlotAction != nil)

                Button {
                    Task {
                        loading = true
                        await store.refreshDynamicAgentAccounts(agentId: agent.agent_id)
                        loading = false
                    }
                } label: {
                    Label(tr("刷新"), systemImage: "arrow.clockwise")
                        .font(WatchTypography.smallStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(loading || activeSlotAction != nil)
            }
        }
    }

    private var nonAccountCapabilityCard: some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(p.blue)
            VStack(alignment: .leading, spacing: 3) {
                Text("\(agent.display_name) 未声明多账号归档能力")
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Text("此产品仅接入进程识别、网络出口与异常响应等适用公共功能，无需配置账号槽位。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            Spacer()
        }
        .padding(12)
        .background(p.elevated.opacity(0.55), in: RoundedRectangle(cornerRadius: 9))
    }

    private var recoveryBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "wrench.and.screwdriver.fill")
                .foregroundStyle(p.amber)
            VStack(alignment: .leading, spacing: 2) {
                Text("检测到未决账号事务待恢复")
                    .font(WatchTypography.captionStrong)
                Text("按持久化索引与实际登录核验收敛事务日志后再继续切换或解绑。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            Spacer()
            Button {
                Task {
                    activeSlotAction = "recover"
                    _ = await store.recoverDynamicAgentTransactions(agentId: agent.agent_id)
                    activeSlotAction = nil
                }
            } label: {
                Text(activeSlotAction == "recover" ? "恢复中…" : "立即核验恢复")
                    .font(WatchTypography.smallStrong)
            }
            .buttonStyle(.borderedProminent)
            .tint(p.amber)
            .controlSize(.small)
            .disabled(activeSlotAction != nil)
        }
        .padding(12)
        .background(p.amber.opacity(0.11), in: RoundedRectangle(cornerRadius: 9))
    }

    private func unassignedLiveBanner(identity: String) -> some View {
        let nextFree = state?.next_free_slot ?? "A"
        return HStack(spacing: 10) {
            Image(systemName: "person.crop.circle.badge.exclamationmark")
                .foregroundStyle(p.amber)
            VStack(alignment: .leading, spacing: 2) {
                Text("检测到本机未归槽登录：\(identity)")
                    .font(WatchTypography.captionStrong)
                Text("可一键归入空闲槽位 \(nextFree)，或在确认后清空未归槽登录。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            Spacer()
            Button("存入槽位 \(nextFree)") {
                Task {
                    activeSlotAction = "save:\(nextFree)"
                    _ = await store.saveDynamicAgentAccount(agentId: agent.agent_id, slot: nextFree)
                    activeSlotAction = nil
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(p.blue)
            .controlSize(.small)
            .disabled(activeSlotAction != nil)

            Button("清空登录", role: .destructive) {
                store.beginDynamicAgentDestructiveConfirmation(
                    agentId: agent.agent_id,
                    slot: nil,
                    actions: [.clearUnassignedLive]
                )
                confirmClearLive = true
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(activeSlotAction != nil)
        }
        .padding(12)
        .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 9))
    }

    @ViewBuilder
    private var slotsGridSection: some View {
        let slots = state?.slots ?? []
        if slots.isEmpty {
            HStack(spacing: 10) {
                Image(systemName: "tray")
                    .foregroundStyle(p.secondary)
                Text(loading ? "正在读取账号归档索引…" : "当前尚未保存任何账号归档。点击右上角「保存 / 导入账号…」创建首个槽位。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                Spacer()
            }
            .padding(14)
            .background(p.elevated.opacity(0.4), in: RoundedRectangle(cornerRadius: 9))
        } else {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                ForEach(slots) { item in
                    slotCard(item)
                }
            }
        }
    }

    private func slotCard(_ item: DynamicAgentStoredSlotItem) -> some View {
        let isCurrent = state?.selected_slot == item.slot_id
        let switchableClients = agent.clients.filter { $0.role != "web" }
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Badge(text: item.slot_id, color: isCurrent ? p.blue : p.secondary)
                Text(item.email ?? item.archive_id)
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                Spacer()
                if let plan = item.plan_type, !plan.isEmpty {
                    Badge(text: plan.uppercased(), color: p.blue)
                }
                Badge(text: isCurrent ? "当前生效" : "已存档", color: isCurrent ? p.mint : p.secondary)
            }

            HStack(spacing: 8) {
                Image(systemName: "globe")
                    .font(.system(size: 11))
                    .foregroundStyle(item.slot_passport?.enabled == true ? p.mint : p.secondary)
                if let pp = item.slot_passport, pp.enabled {
                    Text("专属环境：\(pp.summaryBadgeText)")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.mint)
                        .lineLimit(1)
                } else {
                    Text("环境护照：跟随全局基准")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button(item.slot_passport?.enabled == true ? "编辑环境" : "绑定专属环境") {
                    bindPassportSlot = item
                }
                .buttonStyle(.borderless)
                .font(WatchTypography.smallStrong)
                .foregroundStyle(p.blue)
                .disabled(activeSlotAction != nil)
            }

            HStack(spacing: 6) {
                if switchableClients.count <= 1 {
                    let onlyClient = switchableClients.first?.client_id
                    Button {
                        Task {
                            activeSlotAction = "switch:\(item.slot_id)"
                            if case .success = await store.switchDynamicAgentAccount(
                                agentId: agent.agent_id,
                                slot: item.slot_id,
                                clientId: onlyClient,
                                launchAfter: false
                            ) {
                                onFinishedSwitch?()
                            }
                            activeSlotAction = nil
                        }
                    } label: {
                        Text(activeSlotAction == "switch:\(item.slot_id)" ? "切换中…" : "切换至槽位 \(item.slot_id)")
                            .font(WatchTypography.smallStrong)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(activeSlotAction != nil)
                } else {
                    ForEach(switchableClients) { cl in
                        Button {
                            Task {
                                activeSlotAction = "switch:\(item.slot_id):\(cl.client_id)"
                                if case .success = await store.switchDynamicAgentAccount(
                                    agentId: agent.agent_id,
                                    slot: item.slot_id,
                                    clientId: cl.client_id,
                                    launchAfter: false
                                ) {
                                    onFinishedSwitch?()
                                }
                                activeSlotAction = nil
                            }
                        } label: {
                            Text("切号 · \(cl.role_label)")
                                .font(WatchTypography.smallStrong)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(activeSlotAction != nil)
                    }
                }

                Spacer()

                Button(role: .destructive) {
                    var actions: [DestructiveAccountAction] = [.unbindArchive]
                    if isCurrent {
                        actions.append(.unbindAndPurgeLive)
                    }
                    store.beginDynamicAgentDestructiveConfirmation(
                        agentId: agent.agent_id,
                        slot: item.slot_id,
                        actions: actions
                    )
                    confirmUnbindSlot = item
                } label: {
                    Image(systemName: "trash")
                        .font(.system(size: 11))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(activeSlotAction != nil)
            }
        }
        .padding(12)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(isCurrent ? p.blue.opacity(0.65) : p.border.opacity(0.55), lineWidth: isCurrent ? 1.1 : 0.6)
        )
    }
}

struct DynamicAgentAccountSaveSheet: View {
    let agent: MatrixProjectedAgentMeta
    let preferredSlot: String
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @State private var targetSlot: String = ""
    @State private var rawPayloadJSON: String = ""
    @State private var saving = false
    @State private var errorText: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("保存 / 导入 \(agent.display_name) 账号归档")
                    .font(WatchTypography.section)
                Spacer()
                Badge(text: agent.agent_id, color: p.secondary)
            }

            HStack(spacing: 10) {
                Text("目标字母槽位")
                    .font(WatchTypography.captionStrong)
                TextField(preferredSlot, text: $targetSlot)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 90)
                Text("留空则自动存入空闲槽位 \(preferredSlot)")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }

            Text("可选凭据载荷 JSON（留空则直接采集本机当前登录态归档）")
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)

            TextEditor(text: $rawPayloadJSON)
                .font(WatchTypography.monoSmall)
                .frame(height: 140)
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(p.border.opacity(0.6), lineWidth: 0.5)
                )

            if let err = errorText, !err.isEmpty {
                InlineNotice(title: "保存未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            HStack {
                Spacer()
                Button(tr("取消")) {
                    onClose()
                }
                .buttonStyle(.bordered)
                .disabled(saving)

                Button {
                    Task {
                        saving = true
                        errorText = nil
                        await ensureAccountSettingsReady(store)
                        let chosen = targetSlot.trimmingCharacters(in: .whitespacesAndNewlines)
                        let res = await store.saveDynamicAgentAccount(
                            agentId: agent.agent_id,
                            slot: chosen.isEmpty ? preferredSlot : chosen,
                            rawPayloadJSON: rawPayloadJSON
                        )
                        saving = false
                        switch res {
                        case .success:
                            onClose()
                        case .failure(let err):
                            errorText = err.localizedDescription
                        }
                    }
                } label: {
                    Text(saving ? "正在保存…" : "加密保存归档")
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(saving)
            }
        }
        .padding(18)
        .frame(width: 520)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            if targetSlot.isEmpty {
                targetSlot = preferredSlot
            }
        }
    }
}

struct DynamicAgentSlotPassportSheet: View {
    let agent: MatrixProjectedAgentMeta
    let slotItem: DynamicAgentStoredSlotItem
    let siblingPassports: [SlotPassportModel]
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    let onClose: () -> Void

    @State private var ipPolicy: String = "same_isp_city"
    @State private var saving = false
    @State private var refreshing = false
    @State private var errorText: String? = nil
    @State private var liveObservation: LiveSlotObservationModel? = nil
    @State private var environmentExpectation: SlotEnvironmentWriteExpectation? = nil

    private var liveIP: String? {
        let ip = (liveObservation?.egress_ip ?? store.currentEnvironment?.egress_reference?.ip)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return ip?.isEmpty == false ? ip : nil
    }

    private var liveReport: IpIntelReport? {
        guard let r = monitor?.ipIntel.currentReport, r.isComplete else { return nil }
        if let ip = liveIP, r.ip != ip { return nil }
        return r
    }

    private func reloadLiveObservation() async {
        let resp = await store.checkDynamicAgentSlotPassport(
            agentId: agent.agent_id,
            slot: slotItem.slot_id,
            liveIntel: monitor?.ipIntel.currentReport
        )
        liveObservation = resp?.observation
        if environmentExpectation == nil {
            environmentExpectation = resp?.write_expectation ?? SlotEnvironmentWriteExpectation(
                expected_archive_id: slotItem.archive_id,
                expected_archive_revision: slotItem.revision,
                expected_environment_revision: slotItem.slot_passport?.environment_revision ?? 0
            )
        }
    }

    var body: some View {
        let existingPassport = slotItem.slot_passport
        let city = SlotPassportBindSheet.resolveDisplayCity(
            liveObservation: liveObservation,
            environment: store.currentEnvironment,
            liveReport: liveReport
        )
        let cc = liveObservation?.egress_country ?? store.currentEnvironment?.egress_reference?.country ?? "--"
        let asn = liveObservation?.egress_asn ?? liveReport?.asn.map { "AS\($0)" } ?? "--"

        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(agent.display_name) 槽位 \(slotItem.slot_id) · 专属环境护照")
                        .font(WatchTypography.section)
                    Text("绑定至归档 \(slotItem.archive_id)（修订 v\(slotItem.revision)）")
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button {
                    Task {
                        refreshing = true
                        errorText = nil
                        monitor?.ipIntel.queryCurrentExit(force: true)
                        _ = await store.detectCurrentEnvironment()
                        await reloadLiveObservation()
                        refreshing = false
                    }
                } label: {
                    Label(refreshing ? "采集中…" : "刷新出口", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(refreshing || saving)
            }

            HStack(spacing: 10) {
                Text("当前出口：\(liveIP ?? "待刷新") · \(cc) · \(city) · \(asn)")
                    .font(WatchTypography.monoSmall)
                Spacer()
                if let ex = existingPassport, ex.enabled {
                    Badge(text: "已绑 v\(ex.environment_revision ?? 0)", color: p.mint)
                }
            }
            .padding(10)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 8))

            Picker("IP 校验策略", selection: $ipPolicy) {
                Text("动态家宽同城同运营商 (same_isp_city)").tag("same_isp_city")
                Text("静态独享精确 IP (exact_ip)").tag("exact_ip")
            }
            .pickerStyle(.radioGroup)

            if let curIP = liveIP,
               let sib = siblingPassports.first(where: { $0.enabled && $0.bound_ip == curIP }) {
                Text("与同产品槽位 \(sib.slot) 共用节点 \(curIP)，归档身份独立隔离。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.mint)
            }

            if let err = errorText, !err.isEmpty {
                InlineNotice(title: "环境操作未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            Divider()

            HStack {
                if let ex = existingPassport, ex.enabled {
                    Button("解除专属环境", role: .destructive) {
                        Task {
                            saving = true
                            await ensureAccountSettingsReady(store)
                            let res = await store.unbindDynamicAgentSlotPassport(
                                agentId: agent.agent_id,
                                slot: slotItem.slot_id
                            )
                            saving = false
                            switch res {
                            case .success:
                                onClose()
                            case .failure(let err):
                                errorText = err.localizedDescription
                            }
                        }
                    }
                    .disabled(saving)
                }
                Spacer()
                Button(tr("取消")) {
                    store.cancelDynamicAgentDestructiveConfirmation(
                        agentId: agent.agent_id,
                        slot: slotItem.slot_id,
                        actions: [.cleanupEnvironment]
                    )
                    onClose()
                }
                .disabled(saving)

                Button {
                    Task {
                        saving = true
                        errorText = nil
                        await ensureAccountSettingsReady(store)
                        let res = await store.bindDynamicAgentSlotPassport(
                            agentId: agent.agent_id,
                            slot: slotItem.slot_id,
                            ipPolicy: ipPolicy,
                            ipIntelReport: liveReport,
                            liveObservation: liveObservation,
                            expectation: environmentExpectation
                        )
                        saving = false
                        switch res {
                        case .success:
                            onClose()
                        case .failure(let err):
                            errorText = err.localizedDescription
                        }
                    }
                } label: {
                    Text(saving ? "正在保存…" : "绑定至槽位 \(slotItem.slot_id)")
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(saving || (liveIP == nil && !store.isFixture))
            }
        }
        .padding(18)
        .frame(width: 560)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            if let ex = existingPassport {
                ipPolicy = ex.ip_policy
                if ex.enabled {
                    store.beginDynamicAgentDestructiveConfirmation(
                        agentId: agent.agent_id,
                        slot: slotItem.slot_id,
                        actions: [.cleanupEnvironment]
                    )
                }
            }
        }
        .task {
            await reloadLiveObservation()
        }
    }
}

import AppKit
import SwiftUI

// MARK: - Native Unified Antigravity Letter-Slot Workspace Panel (100% Agent Watch Architecture)

struct AntigravityAccountPanel: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var presence: WorkspaceDesktopPresence? = nil
    let p: Palette
    var onOpenProtectionSettings: (() -> Void)? = nil
    var onFinishedSwitch: (() -> Void)? = nil

    @AppStorage("dismissedCockpitAntigravityImportBanner") private var dismissedCockpitBanner = false
    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"

    @State private var launchRequest: CockpitLaunchRequest?
    @State private var fastLaunchError: String?
    @State private var fastLaunching = false
    @State private var quittingProcesses = false
    @State private var refreshing = false
    @State private var savingCurrent = false
    @State private var importingCockpit = false
    @State private var switchingSlotID: String?
    @State private var bindingSlotID: String?
    @State private var unbindingPassportSlotID: String?
    @State private var confirmUnbindSlot: AntigravitySlotCardItem?
    @State private var confirmUnbindPassportSlotID: String?
    @State private var confirmClearUnassignedLive = false
    @State private var unbindingSlotID: String?
    @State private var noteEditSlot: AntigravitySlotCardItem?
    @State private var oauthLoginSlot: AntigravitySlotCardItem?
    private enum DeferredSheet {
        case config
        case tokenImport
    }

    @State private var showTokenImportSheet = false
    @State private var showHealthSheet = false
    @State private var showConfigSheet = false
    @State private var deferredSheet: DeferredSheet?
    @State private var localNotice: String?

    private var state: AntigravityAccountState? {
        store.antigravityAccounts
    }

    private var resolvedSlots: [AntigravitySlotCardItem] {
        state?.resolvedSlots ?? (0..<1).map { idx in
            let letter = AntigravityAccountItem.indexToLetter(idx)
            return AntigravitySlotCardItem(
                slot: letter,
                accountID: letter,
                stored: false,
                current: false,
                email: "",
                name: nil,
                notes: nil,
                plan_type: nil,
                unified_oauth: false,
                missing_desktop_scope: false,
                project_id: nil,
                is_gcp_tos: nil,
                device_id_short: "",
                source: "",
                created_at: 0,
                last_switched_at: nil,
                slot_passport: nil
            )
        }
    }

    private var occupiedSlots: [AntigravitySlotCardItem] {
        resolvedSlots.filter(\.stored)
    }

    private var nextAddSlot: AntigravitySlotCardItem {
        if let existing = resolvedSlots.first(where: { !$0.stored }) {
            return existing
        }
        let used = Set(occupiedSlots.map { $0.slot.uppercased() })
        var idx = 0
        var letter = AntigravityAccountItem.indexToLetter(idx)
        while used.contains(letter.uppercased()) {
            idx += 1
            letter = AntigravityAccountItem.indexToLetter(idx)
        }
        return AntigravitySlotCardItem(
            slot: letter,
            accountID: letter,
            stored: false,
            current: false,
            email: "",
            name: nil,
            notes: nil,
            plan_type: nil,
            unified_oauth: false,
            missing_desktop_scope: false,
            project_id: nil,
            is_gcp_tos: nil,
            device_id_short: "",
            source: "",
            created_at: 0,
            last_switched_at: nil,
            slot_passport: nil
        )
    }

    private var isAntigravityAppRunning: Bool {
        if let pres = presence ?? monitor?.desktopPresence,
           pres.contains(bundle: "com.google.antigravity") {
            return true
        }
        if monitor?.snapshot?.processes.contains(where: { $0.kind.hasPrefix("antigravity-desktop") }) == true {
            return true
        }
        return state?.clientInfo("antigravity")?.running == true
    }

    private var isAntigravityIDERunning: Bool {
        if let pres = presence ?? monitor?.desktopPresence,
           pres.contains(bundle: "com.google.antigravity-ide") {
            return true
        }
        if monitor?.snapshot?.processes.contains(where: { $0.kind.hasPrefix("antigravity-ide") }) == true {
            return true
        }
        return state?.clientInfo("antigravity_ide")?.running == true
    }

    private var isAnyDesktopRunning: Bool {
        isAntigravityAppRunning || isAntigravityIDERunning
    }

    private var hasAnyRunningProcess: Bool {
        if isAnyDesktopRunning { return true }
        if monitor?.snapshot?.processes.contains(where: { $0.product == .antigravity }) == true { return true }
        return state?.clients.contains(where: \.running) == true
    }

    private func isClientUnmanaged(kindPrefix: String, isRunning: Bool) -> Bool {
        guard isRunning, !store.isSavedGuardPaused else { return false }
        let matching = (monitor?.snapshot?.processes ?? []).filter { $0.kind.hasPrefix(kindPrefix) }
        if !matching.isEmpty {
            return matching.contains {
                $0.protection?.state == "unprotected" || $0.protection?.reason_code == "external_unmanaged_process"
            }
        }
        if let channel = monitor?.channelState(for: .antigravity) {
            if channel.managedMemberCount > 0 && !channel.hasUnmanagedMembers {
                return false
            }
            if channel.reason_code == "unmanaged_existing_processes" {
                return true
            }
        }
        return false
    }

    private var isDesktopUnmanaged: Bool {
        isClientUnmanaged(kindPrefix: "antigravity-desktop", isRunning: isAntigravityAppRunning)
    }

    private var isIdeUnmanaged: Bool {
        isClientUnmanaged(kindPrefix: "antigravity-ide", isRunning: isAntigravityIDERunning)
    }

    private var isCliRunning: Bool {
        if monitor?.snapshot?.processes.contains(where: { $0.kind.hasPrefix("antigravity-cli") }) == true {
            return true
        }
        return state?.clientInfo("cli")?.running == true
    }

    private var isCliUnmanaged: Bool {
        isClientUnmanaged(kindPrefix: "antigravity-cli", isRunning: isCliRunning)
    }

    private var isAnyDesktopUnmanaged: Bool {
        isDesktopUnmanaged || isIdeUnmanaged
    }

    private var isAnyFamilyUnmanaged: Bool {
        isAnyDesktopUnmanaged || isCliUnmanaged
    }

    private var isControlledDesktopRunning: Bool {
        (isAntigravityAppRunning && !isDesktopUnmanaged) || (isAntigravityIDERunning && !isIdeUnmanaged)
    }

    private var statusBadge: (text: String, color: Color) {
        if quittingProcesses {
            return ("正在优雅退出进程…", p.amber)
        }
        if fastLaunching {
            return ("正在受控启动…", p.mint)
        }
        if savingCurrent {
            return ("正在归档当前账号…", p.blue)
        }
        if let sw = switchingSlotID ?? store.switchingAntigravityAccountID {
            return ("正在切换至槽位 \(sw)…", p.blue)
        }
        if hasAnyRunningProcess && store.isSavedGuardPaused {
            return ("服务在线 · 保护已暂停", p.amber)
        }
        if isAnyFamilyUnmanaged {
            return ("⚠ 未受控运行中", p.amber)
        }
        if state?.active_unassigned != nil {
            return ("新号已登录 · 待归槽", p.amber)
        }
        if let slotLetter = state?.activeSlotLetter {
            return (isControlledDesktopRunning ? "受控运行中 · 槽位 \(slotLetter)" : "当前生效 · 槽位 \(slotLetter)", p.mint)
        }
        let cap = max(4, resolvedSlots.count)
        return ("A–\(AntigravityAccountItem.indexToLetter(cap - 1)) 槽位待命", p.secondary)
    }

    private var shouldShowCockpitImportBanner: Bool {
        guard !dismissedCockpitBanner, let info = state?.cockpit_import, info.available else {
            return false
        }
        let existingCount = state?.accounts.count ?? 0
        return existingCount < info.count
    }

    private var isCardBusy: Bool {
        store.busy || fastLaunching || quittingProcesses || savingCurrent || importingCockpit
            || switchingSlotID != nil || store.switchingAntigravityAccountID != nil
            || unbindingSlotID != nil || unbindingPassportSlotID != nil
    }

    private var feedbackText: String? {
        if let localNotice, !localNotice.isEmpty { return localNotice }
        if let fb = store.accountFeedback[.antigravity], !fb.isEmpty { return fb }
        if !store.antigravityFeedback.isEmpty { return store.antigravityFeedback }
        return nil
    }

    var body: some View {
        Surface(p, padding: 14, fill: p.containerTray) {
            VStack(alignment: .leading, spacing: 11) {
                engineerHeaderBar
                unassignedLiveBanner
                cockpitImportBanner

                LazyVGrid(
                    columns: [
                        GridItem(.flexible(), spacing: 12, alignment: .top),
                        GridItem(.flexible(), spacing: 12, alignment: .top)
                    ],
                    spacing: 12
                ) {
                    ForEach(occupiedSlots) { item in
                        AntigravitySlotCard(
                            slot: item,
                            activeSlotLetter: state?.activeSlotLetter,
                            hasUnassignedLiveAccount: state?.active_unassigned != nil,
                            isAntigravityAppRunning: isAntigravityAppRunning,
                            isAntigravityIDERunning: isAntigravityIDERunning,
                            isDesktopUnmanaged: isDesktopUnmanaged,
                            isIdeUnmanaged: isIdeUnmanaged,
                            isBusy: isCardBusy,
                            isLaunchBusy: store.busy || fastLaunching || quittingProcesses || (monitor?.processControl.busy == true),
                            isSwitchingThisSlot: switchingSlotID == item.slot || store.switchingAntigravityAccountID == item.slot,
                            isUnbindingThisSlot: unbindingSlotID == item.slot,
                            isUnbindingPassportThisSlot: unbindingPassportSlotID == item.slot,
                            isLaunchingBrowserThisSlot: store.isLaunchingBrowser(.antigravity, slot: item.slot),
                            p: p,
                            onLaunchActiveClient: { client in
                                let syncSlot: String? = (state?.active_unassigned == nil) ? state?.activeSlotLetter : nil
                                let req = CockpitLaunchRequest.antigravity(client: client, slot: syncSlot, isFreshLogin: false)
                                let targetRunningUnmanaged = (client == .desktop && isDesktopUnmanaged)
                                    || (client == .ide && isIdeUnmanaged)
                                    || (client == .cli && isCliUnmanaged)
                                let cid: String = {
                                    switch client {
                                    case .desktop: return "desktop"
                                    case .ide: return "ide"
                                    case .cli: return "cli"
                                    }
                                }()
                                if targetRunningUnmanaged {
                                    Task { await quitUnmanagedAndTriggerLaunch(req, clientFilter: cid) }
                                } else {
                                    triggerLaunchRequest(req)
                                }
                            },
                            onSwitchAndLaunchClient: { targetSlot, client, isFresh in
                                let req = CockpitLaunchRequest.antigravity(client: client, slot: targetSlot, isFreshLogin: isFresh)
                                if isAnyFamilyUnmanaged {
                                    Task { await quitUnmanagedAndTriggerLaunch(req, clientFilter: nil) }
                                } else {
                                    triggerLaunchRequest(req)
                                }
                            },
                            onSwitchQuietly: { targetSlot, hotReload in
                                Task {
                                    switchingSlotID = targetSlot
                                    await ensureAccountSettingsReady(store)
                                    if isAnyFamilyUnmanaged {
                                        let outcome = await CockpitGracefulProcessTerminator.quitAll(
                                            product: .antigravity,
                                            store: store,
                                            monitor: monitor,
                                            scope: "unmanaged_only",
                                            clientID: nil
                                        )
                                        guard outcome.isConfirmed else {
                                            let msg = outcome.failureMessage ?? "未受管 Antigravity 实例尚未确认退出，已中止静默切号。"
                                            store.setAccountNotice(.antigravity, msg, isError: true)
                                            switchingSlotID = nil
                                            return
                                        }
                                    }
                                    let res = await store.switchOrLaunchAntigravity(
                                        accountID: targetSlot,
                                        client: "antigravity",
                                        launch: false,
                                        hotReload: hotReload && !isAnyFamilyUnmanaged,
                                        isolatedCLI: false,
                                        copyOnly: false,
                                        workingDir: nil,
                                        terminal: nil,
                                        customCommand: nil,
                                        clientPath: nil
                                    )
                                    switchingSlotID = nil
                                    if case .success = res {
                                        monitor?.refresh(manual: true)
                                        onFinishedSwitch?()
                                    }
                                }
                            },
                            onSaveActiveToCurrent: {
                                Task {
                                    savingCurrent = true
                                    await ensureAccountSettingsReady(store)
                                    _ = await store.saveCurrentAntigravityAccount()
                                    savingCurrent = false
                                }
                            },
                            onLaunchIsolatedContainerCLI: { targetSlot, copyOnly in
                                Task {
                                    switchingSlotID = targetSlot
                                    await ensureAccountSettingsReady(store)
                                    let termArg = preferredTerminal == "auto" ? nil : preferredTerminal
                                    let res = await store.switchOrLaunchAntigravity(
                                        accountID: targetSlot,
                                        client: "cli",
                                        launch: !copyOnly,
                                        hotReload: false,
                                        isolatedCLI: true,
                                        copyOnly: copyOnly,
                                        workingDir: nil,
                                        terminal: termArg,
                                        customCommand: nil,
                                        clientPath: nil
                                    )
                                    switchingSlotID = nil
                                    if case .success(let out) = res, copyOnly, let cmd = out.copiedCommand {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(cmd, forType: .string)
                                        localNotice = "已复制槽位 \(targetSlot) 独立 0700 容器 agy 命令至剪贴板。"
                                    }
                                }
                            },
                            onOpenTokenImport: {
                                showTokenImportSheet = true
                            },
                            onStartOAuthLogin: { slotItem in
                                Task {
                                    await ensureAccountSettingsReady(store)
                                    oauthLoginSlot = slotItem
                                }
                            },
                            onLaunchBrowser: { targetSlot in
                                Task {
                                    await ensureAccountSettingsReady(store)
                                    await store.launchControlledBrowser(product: .antigravity, slot: targetSlot)
                                    monitor?.refresh(manual: true)
                                }
                            },
                            onEditNotes: { slotItem in
                                noteEditSlot = slotItem
                            },
                            onEditPassport: { targetSlot in
                                bindingSlotID = targetSlot
                            },
                            onUnbindPassport: { targetSlot in
                                confirmUnbindPassportSlotID = targetSlot
                            },
                            onRequestUnbindSlot: { slotItem in
                                confirmUnbindSlot = slotItem
                            },
                            onExportSlotDiagnostic: { slotItem in
                                copySanitizedSlotDiagnostic(slotItem)
                            },
                            onOpenHealthSheet: {
                                showHealthSheet = true
                            }
                        )
                    }

                    // Compact "+" add-account card: strictly appends to a new empty slot, never overwrites existing ones.
                    let addSlot = nextAddSlot
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Image(systemName: "plus.circle.fill")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(p.blue)
                            VStack(alignment: .leading, spacing: 1.5) {
                                Text(tr("添加账号"))
                                    .font(WatchTypography.bodyStrong)
                                    .foregroundStyle(p.text)
                                Text(tr("仅新增至空闲槽位 \(addSlot.slot)，不会覆盖已有账号"))
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.secondary)
                                    .lineLimit(2)
                            }
                            Spacer(minLength: 0)
                        }
                        HStack(spacing: 6) {
                            Button {
                                Task {
                                    await ensureAccountSettingsReady(store)
                                    oauthLoginSlot = addSlot
                                }
                            } label: {
                                Label(tr("授权登录"), systemImage: "person.badge.key")
                                    .font(WatchTypography.captionStrong)
                            }
                            .buttonStyle(WatchSoftAccentButtonStyle(p: p))
                            .disabled(isCardBusy)

                            Button {
                                let req = CockpitLaunchRequest.antigravity(client: .desktop, slot: addSlot.slot, isFreshLogin: true)
                                if isAnyFamilyUnmanaged {
                                    Task { await quitUnmanagedAndTriggerLaunch(req, clientFilter: nil) }
                                } else {
                                    triggerLaunchRequest(req)
                                }
                            } label: {
                                Label(tr("登新号"), systemImage: "plus")
                                    .font(WatchTypography.small.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(isCardBusy)

                            Button {
                                showTokenImportSheet = true
                            } label: {
                                Text(tr("导入 Token…"))
                                    .font(WatchTypography.small.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(isCardBusy)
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
            }
        }
        .task {
            await store.refreshAntigravityAccounts(maxAge: 10.0)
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
                    monitor?.refresh(manual: true)
                    if case .antigravity(_, let s, _) = req, s != nil {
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
                    product: .antigravity,
                    slotID: slotID,
                    existingPassport: resolvedSlots.first(where: { $0.slot == slotID })?.slot_passport,
                    siblingPassports: resolvedSlots.filter({ $0.slot != slotID }).compactMap(\.slot_passport),
                    store: store,
                    monitor: monitor,
                    p: p,
                    onClose: { bindingSlotID = nil }
                )
                .watchDisplayEnvironment()
            }
        }
        .sheet(item: $noteEditSlot) { slotItem in
            AntigravityNoteEditSheet(
                slot: slotItem,
                store: store,
                p: p,
                onClose: { noteEditSlot = nil }
            )
            .watchDisplayEnvironment()
        }
        .sheet(item: $oauthLoginSlot) { slotItem in
            AntigravityOAuthSheet(
                slot: slotItem,
                store: store,
                p: p,
                onClose: {
                    oauthLoginSlot = nil
                    monitor?.refresh(manual: true)
                    Task { await store.refreshAntigravityAccounts() }
                }
            )
            .watchDisplayEnvironment()
        }
        .sheet(isPresented: $showTokenImportSheet) {
            AntigravityTokenImportSheet(
                store: store,
                p: p,
                onClose: { showTokenImportSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .sheet(
            isPresented: $showHealthSheet,
            onDismiss: {
                if deferredSheet == .config {
                    deferredSheet = nil
                    showConfigSheet = true
                }
            }
        ) {
            ProductHealthCheckSheet(
                product: .antigravity,
                store: store,
                p: p,
                onOpenConfig: {
                    deferredSheet = .config
                    showHealthSheet = false
                },
                onClose: { showHealthSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .sheet(
            isPresented: $showConfigSheet,
            onDismiss: {
                if deferredSheet == .tokenImport {
                    deferredSheet = nil
                    showTokenImportSheet = true
                }
            }
        ) {
            ProductLaunchConfigSheet(
                product: .antigravity,
                store: store,
                monitor: monitor,
                p: p,
                onConfirmPrune: nil,
                onOpenProtectionSettings: onOpenProtectionSettings,
                onOpenTokenImport: {
                    deferredSheet = .tokenImport
                    showConfigSheet = false
                },
                onClose: { showConfigSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .onChange(of: confirmUnbindSlot?.slot) { _, slot in
            guard let slot else { return }
            store.beginDestructiveConfirmation(.antigravity, slot: slot, actions: [.unbindArchive, .unbindAndPurgeLive])
        }
        .onChange(of: confirmUnbindPassportSlotID) { _, slot in
            guard let slot else { return }
            store.beginDestructiveConfirmation(.antigravity, slot: slot, actions: [.cleanupEnvironment])
        }
        .onChange(of: confirmClearUnassignedLive) { _, active in
            guard active else { return }
            store.beginDestructiveConfirmation(.antigravity, slot: nil, actions: [.clearUnassignedLive])
        }
        .alert(
            tr("删除 / 解绑 Antigravity 槽位 \(confirmUnbindSlot?.slot ?? "")？"),
            isPresented: Binding(
                get: { confirmUnbindSlot != nil },
                set: { if !$0 { confirmUnbindSlot = nil } }
            )
        ) {
            let cancelledSlot = confirmUnbindSlot?.slot
            Button(tr("取消"), role: .cancel) {
                if let cancelledSlot {
                    store.cancelDestructiveConfirmation(.antigravity, slot: cancelledSlot, actions: [.unbindArchive, .unbindAndPurgeLive])
                }
                confirmUnbindSlot = nil
            }
            if let target = confirmUnbindSlot {
                if target.current {
                    Button(tr("彻底移除并退出本机登录"), role: .destructive) {
                        confirmUnbindSlot = nil
                        Task {
                            unbindingSlotID = target.slot
                            await ensureAccountSettingsReady(store)
                            _ = await store.unbindAccountSlot(.antigravity, slot: target.slot, purgeLiveLogin: true)
                            unbindingSlotID = nil
                        }
                    }
                    Button(tr("仅解绑槽位存档（保留本机登录）")) {
                        confirmUnbindSlot = nil
                        Task {
                            unbindingSlotID = target.slot
                            await ensureAccountSettingsReady(store)
                            _ = await store.unbindAccountSlot(.antigravity, slot: target.slot, purgeLiveLogin: false)
                            unbindingSlotID = nil
                        }
                    }
                } else {
                    Button(tr("确认删除并清空槽位 \(target.slot)"), role: .destructive) {
                        confirmUnbindSlot = nil
                        Task {
                            unbindingSlotID = target.slot
                            await ensureAccountSettingsReady(store)
                            _ = await store.unbindAccountSlot(.antigravity, slot: target.slot, purgeLiveLogin: false)
                            unbindingSlotID = nil
                        }
                    }
                }
            }
        } message: {
            let target = confirmUnbindSlot
            let label = (target?.email.isEmpty == false) ? "（\(target!.email)）" : ""
            let isCur = target?.current == true
            Text(tr(isCur
                ? "槽位 \(target?.slot ?? "")\(label) 是当前生效槽位：\n•「彻底移除并退出本机登录」：删除保险箱存档并同步退出本机当前登录凭证；\n•「仅解绑槽位存档」：从列表移除该槽位卡片，但保留本机客户端当前登录态。"
                : "将清除槽位 \(target?.slot ?? "")\(label) 在 Agent Watch 保险箱内的加密凭据存档、独立 CLI 容器令牌及专属环境护照绑定，槽位卡片将立即从列表移除。"))
        }
        .alert(
            tr("解除 Antigravity 槽位 \(confirmUnbindPassportSlotID ?? "") 专属环境绑定？"),
            isPresented: Binding(
                get: { confirmUnbindPassportSlotID != nil },
                set: { if !$0 { confirmUnbindPassportSlotID = nil } }
            )
        ) {
            let cancelledSlot = confirmUnbindPassportSlotID
            Button(tr("取消"), role: .cancel) {
                if let cancelledSlot {
                    store.cancelDestructiveConfirmation(.antigravity, slot: cancelledSlot, actions: [.cleanupEnvironment])
                }
                confirmUnbindPassportSlotID = nil
            }
            if let targetSlot = confirmUnbindPassportSlotID {
                Button(tr("解除此槽位绑定"), role: .destructive) {
                    confirmUnbindPassportSlotID = nil
                    Task {
                        unbindingPassportSlotID = targetSlot
                        await ensureAccountSettingsReady(store)
                        _ = await store.unbindSlotPassport(.antigravity, slot: targetSlot)
                        unbindingPassportSlotID = nil
                    }
                }
            }
        } message: {
            Text(tr("解除专属环境绑定后，该槽位账号恢复跟随全局环境基准，已保存的账号凭据保持不变。"))
        }
        .alert(
            tr("清空未归槽登录态？"),
            isPresented: Binding(
                get: { confirmClearUnassignedLive },
                set: { if !$0 { confirmClearUnassignedLive = false } }
            )
        ) {
            Button(tr("取消"), role: .cancel) {
                store.cancelDestructiveConfirmation(.antigravity, slot: nil, actions: [.clearUnassignedLive])
                confirmClearUnassignedLive = false
            }
            Button(tr("清空未归槽登录态"), role: .destructive) {
                confirmClearUnassignedLive = false
                Task {
                    await ensureAccountSettingsReady(store)
                    _ = await store.clearUnassignedLiveLogin(.antigravity)
                }
            }
        } message: {
            Text(tr("将退出当前本机尚未归入任何槽位的 Antigravity 登录凭证；所有已归档槽位存档保持不变。"))
        }
    }

    // MARK: - Unified Single-Row Engineer Toolbar (100% Matching `UnifiedProductAccountCard`)

    private var engineerHeaderBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                AntigravityVersionInlinePill(state: state, p: p)

                Badge(text: statusBadge.text, color: statusBadge.color)

                Spacer(minLength: 6)

                Button {
                    Task {
                        refreshing = true
                        await store.readAntigravityAccounts(online: true)
                        refreshing = false
                    }
                } label: {
                    HStack(spacing: 4) {
                        if refreshing {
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
                .disabled(refreshing || store.busy)
                .help(tr("静默核对本机当前登录账号、Antigravity / Antigravity IDE state.vscdb 与 agy 同步状态（零钥匙串弹窗）"))

                Button {
                    showHealthSheet = true
                } label: {
                    Label(tr("槽位体检"), systemImage: "checkmark.shield")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(tr("核验 Antigravity、Antigravity IDE、agy CLI、设备指纹独立性与 PF 内核双死锁"))

                Button {
                    showConfigSheet = true
                } label: {
                    Label(tr("配置"), systemImage: "gearshape")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(tr("配置 Antigravity / Antigravity IDE / agy CLI 启动路径、受控默认终端、Dock 原版图标接管、Token 导入与防漏策略"))

                if let monitor, hasAnyRunningProcess {
                    let agProcessCount = monitor.snapshot?.processes.filter { $0.product == .antigravity }.count ?? 0
                    let closeLabel: String? = {
                        guard !isAnyDesktopRunning else { return nil }
                        if agProcessCount > 0 {
                            return "强制结束后台进程 (\(agProcessCount))"
                        }
                        return isCliRunning ? "强制结束 agy CLI" : "强制结束后台进程"
                    }()
                    let closeHelp: String? = {
                        guard !isAnyDesktopRunning else { return nil }
                        return "桌面端主应用未运行，但检测到 \(agProcessCount > 0 ? "\(agProcessCount) 个 " : "")agy CLI 或关联后台进程；点击可核对并强制结束"
                    }()
                    AIProcessCloseButton(
                        product: .antigravity,
                        store: monitor,
                        control: monitor.processControl,
                        switcher: store,
                        p: p,
                        buttonLabel: closeLabel,
                        buttonHelp: closeHelp
                    )
                    .fixedSize()
                }
            }

            if let feedback = feedbackText, !feedback.isEmpty {
                let isErr = localNotice == nil && store.accountFeedbackIsError[.antigravity] == true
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
                        store.antigravityFeedback = ""
                        store.forgetManualAccount(.antigravity)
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

    // MARK: - Native Reconcile & Cockpit Import Banners (100% Matching Claude / ChatGPT Banner Styling)

    @ViewBuilder
    private var unassignedLiveBanner: some View {
        if let unassigned = state?.active_unassigned {
            let targetSlot = state?.recommendedEmptySlot ?? "A"
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(p.amber)
                        .padding(.top, 2)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr("检测到本机已登录新账号 · 待归槽"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Text(tr("本机当前登录「\(unassigned.email)」（来源：\(unassigned.source)），各已存档字母槽位均受保护未覆盖；可一键加密归入槽位 \(targetSlot)。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 4)
                }

                HStack(spacing: 8) {
                    Button {
                        Task {
                            savingCurrent = true
                            await ensureAccountSettingsReady(store)
                            _ = await store.saveCurrentAntigravityAccount()
                            savingCurrent = false
                        }
                    } label: {
                        HStack(spacing: 5) {
                            if savingCurrent {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.system(size: 11))
                            }
                            Text(tr(savingCurrent ? "正在归档入槽…" : "导入空槽 \(targetSlot)"))
                                .font(WatchTypography.captionStrong)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.accentFill)
                    .controlSize(.small)
                    .disabled(savingCurrent || store.busy)

                    Spacer(minLength: 4)

                    if !hasAnyRunningProcess {
                        Button(role: .destructive) {
                            confirmClearUnassignedLive = true
                        } label: {
                            Text(tr("清空未归槽登录态"))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(refreshing || savingCurrent || store.busy)
                    }

                    Button(tr("重新核对")) {
                        Task {
                            refreshing = true
                            await store.readAntigravityAccounts()
                            refreshing = false
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(refreshing || savingCurrent || store.busy)
                }
            }
            .padding(11)
            .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.amber.opacity(0.28), lineWidth: 0.5))
        }
    }

    @ViewBuilder
    private var cockpitImportBanner: some View {
        if shouldShowCockpitImportBanner, let info = state?.cockpit_import {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "square.and.arrow.down.on.square.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(p.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("检测到 Cockpit Tools 存有 \(info.count) 个账号可直接无损导入"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    Text(tr("自动按序分配大写字母槽位（A、B、C…）并按邮箱无损去重合并令牌，原工具目录保持只读零改动。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                Button {
                    Task {
                        importingCockpit = true
                        await ensureAccountSettingsReady(store)
                        _ = await store.importAntigravityFromCockpit()
                        importingCockpit = false
                    }
                } label: {
                    HStack(spacing: 5) {
                        if importingCockpit {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "checkmark.shield.fill")
                                .font(.system(size: 11))
                        }
                        Text(tr(importingCockpit ? "正在导入…" : "一键无损导入"))
                            .font(WatchTypography.captionStrong)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(importingCockpit || store.busy)

                Button {
                    dismissedCockpitBanner = true
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(p.secondary)
                }
                .buttonStyle(WatchPressButtonStyle())
                .help(tr("隐藏此导入提示"))
            }
            .padding(10)
            .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.blue.opacity(0.24), lineWidth: 0.5))
        }
    }

    // MARK: - 3-Stage Fast-Path & Preflight Controlled Launch Dispatch

    private func triggerLaunchRequest(_ req: CockpitLaunchRequest) {
        Task { @MainActor in
            fastLaunchError = nil
            await ensureAccountSettingsReady(store)
            launchRequest = req
        }
    }

    private func quitUnmanagedAndTriggerLaunch(_ req: CockpitLaunchRequest, clientFilter: String?) async {
        guard !quittingProcesses else { return }
        quittingProcesses = true
        fastLaunchError = nil
        await ensureAccountSettingsReady(store)
        let outcome = await CockpitGracefulProcessTerminator.quitAll(
            product: .antigravity,
            store: store,
            monitor: monitor,
            scope: "unmanaged_only",
            clientID: clientFilter
        )
        quittingProcesses = false
        guard outcome.isConfirmed else {
            let msg = outcome.failureMessage ?? "现有客户端实例尚未退出，已取消后续受控启动请求。"
            fastLaunchError = msg
            store.setAccountNotice(.antigravity, msg, isError: true)
            return
        }
        triggerLaunchRequest(req)
    }

    private func executeFastPathLaunch(_ req: CockpitLaunchRequest) async {
        guard case .antigravity(let client, let slot, _) = req else { return }
        guard !fastLaunching, !store.busy else { return }
        fastLaunching = true
        defer { fastLaunching = false }
        store.dismissMessage()

        if client == .cli {
            if let slot {
                let termArg = preferredTerminal == "auto" ? nil : preferredTerminal
                let res = await store.switchOrLaunchAntigravity(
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
                switch res {
                case .success(let out):
                    localNotice = out.message
                    await store.refreshBackground()
                    monitor?.refresh(manual: true)
                    if slot != state?.activeSlotLetter {
                        onFinishedSwitch?()
                    }
                case .failure(let err):
                    let errMsg = store.message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        ? err.localizedDescription
                        : store.message
                    fastLaunchError = errMsg
                    localNotice = errMsg
                    launchRequest = req
                }
                return
            }
            await store.perform(["checkdetail", "--online", "--require-ready", "--target", "antigravity-cli"], refresh: false)
            if store.failure {
                let errMsg = store.message.trimmingCharacters(in: .whitespacesAndNewlines)
                if !errMsg.isEmpty {
                    fastLaunchError = errMsg
                    localNotice = errMsg
                }
                launchRequest = req
                return
            }
            switch store.launchControlledCLIInTerminal(.antigravity, preferredTerminal: preferredTerminal) {
            case .success:
                monitor?.refresh(manual: true)
                if slot != nil { onFinishedSwitch?() }
            case .failure(let err):
                fastLaunchError = err.localizedDescription
                localNotice = err.localizedDescription
                launchRequest = req
            }
        } else if let slot {
            // Single atomic transaction: Stage 1 gates -> quit running client & orphan Hubs ->
            // swap & readback-verify credentials -> Stage 3 launch inside Seatbelt :1023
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
            case .success(let out):
                localNotice = out.message
                await store.refreshBackground()
                monitor?.refresh(manual: true)
                onFinishedSwitch?()
            case .failure(let err):
                let errMsg = err.localizedDescription
                fastLaunchError = errMsg
                localNotice = errMsg
                launchRequest = req
            }
        } else {
            switch await store.launchControlledAntigravityDesktopClient(client.rawValue) {
            case .success(let okMsg):
                localNotice = okMsg
                await store.refreshBackground()
                monitor?.refresh(manual: true)
            case .failure(let err):
                let errMsg = store.message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? err.localizedDescription
                    : store.message
                fastLaunchError = errMsg
                localNotice = errMsg
                launchRequest = req
            }
        }
    }

    private func copySanitizedSlotDiagnostic(_ slot: AntigravitySlotCardItem) {
        let isCur = (state?.active_unassigned == nil) && (slot.current || state?.activeSlotLetter == slot.slot)
        let stateTag = isCur ? "active" : (slot.stored ? "archived" : "empty")
        let fp = slot.device_id_short.isEmpty ? "pending" : slot.device_id_short
        let plan = slot.plan_type ?? "none"
        let oauthMode = slot.stored
            ? ((slot.unified_oauth && !slot.missing_desktop_scope) ? "unified_vscdb_agy" : "legacy_vscdb")
            : "empty"
        let passportInfo: String = {
            guard let pp = slot.slot_passport, pp.enabled else { return "global_baseline(shared_node_ok)" }
            return "\(pp.bound_country)/\(pp.canonicalCityDisplay ?? "--")/\(pp.bound_asn ?? "--")/\(pp.ip_policy)"
        }()
        let summary = "[Antigravity Slot \(slot.slot)] state=\(stateTag) plan=\(plan) machineId=fp:\(fp) oauth=\(oauthMode) passport=\(passportInfo)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(summary, forType: .string)
        localNotice = "已复制槽位 \(slot.slot) 脱敏隔离诊断摘要至剪贴板。"
    }
}

// MARK: - Compact Inline Monospace Version Pill (`Antigravity x.y · IDE z.w · agy`)

private struct AntigravityVersionInlinePill: View {
    let state: AntigravityAccountState?
    let p: Palette

    @State private var showPopover = false

    private var desktopShort: String {
        guard let info = state?.clientInfo("antigravity") else { return "--" }
        if !info.installed { return tr("未装") }
        let v = (info.version ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return v.isEmpty ? tr("已装") : v
    }

    private var ideShort: String {
        guard let info = state?.clientInfo("antigravity_ide") else { return "--" }
        if !info.installed { return tr("未装") }
        let v = (info.version ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return v.isEmpty ? tr("已装") : v
    }

    private var cliShort: String {
        guard let info = state?.clientInfo("cli") else { return "--" }
        return info.installed ? tr("已就绪") : tr("未装")
    }

    var body: some View {
        Button {
            if state != nil { showPopover.toggle() }
        } label: {
            HStack(spacing: 5) {
                Text("Antigravity \(desktopShort) · IDE \(ideShort) · agy \(cliShort)")
                    .font(WatchTypography.small)
                    .monospacedDigit()
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Image(systemName: "info.circle")
                    .font(.system(size: 10.5))
                    .foregroundStyle(p.secondary.opacity(0.85))
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 6.5, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 6.5, style: .continuous).strokeBorder(p.border, lineWidth: 0.7))
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr("点击查看 Antigravity、Antigravity IDE 与 agy CLI 的安装路径与运行状态"))
        .popover(isPresented: $showPopover, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(tr("Antigravity 三端版本与安装路径"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    Spacer()
                    Badge(text: "三端联动", color: p.mint)
                }
                Divider()
                clientDetailRow(kind: "antigravity", title: "Antigravity 桌面端", brand: .antigravity, isCLI: false)
                clientDetailRow(kind: "antigravity_ide", title: "Antigravity IDE", brand: .antigravityIDE, isCLI: false)
                clientDetailRow(kind: "cli", title: "Antigravity CLI (agy)", brand: .antigravity, isCLI: true)
            }
            .padding(14)
            .frame(width: 450, alignment: .leading)
            .watchDisplayEnvironment()
        }
    }

    @ViewBuilder
    private func clientDetailRow(kind: String, title: String, brand: ServiceBrand, isCLI: Bool) -> some View {
        let info = state?.clientInfo(kind)
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 7) {
                if isCLI {
                    Image(systemName: "terminal")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(p.blue)
                        .frame(width: 15)
                } else {
                    BrandLogo(brand: brand, size: 15)
                }
                Text(tr(title)).font(WatchTypography.bodyStrong)
                if let ver = info?.version, !ver.isEmpty {
                    Text(ver).font(WatchTypography.mono).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if info?.running == true {
                    Badge(text: "运行中 (\(info?.running_pids.count ?? 1))", color: p.mint)
                } else if info?.installed == true {
                    Badge(text: "已安装", color: p.blue)
                } else {
                    Badge(text: "未检测到", color: p.amber)
                }
            }
            Text(info?.resolved_path.isEmpty == false ? info!.resolved_path : (info?.default_path ?? "--"))
                .font(WatchTypography.monoSmall)
                .foregroundStyle(p.secondary)
                .textSelection(.enabled)
        }
    }
}

// MARK: - Unified 3-Layer Engineer Letter-Slot Card (`A, B, C, D...` — Pixel-Aligned with `CockpitSlotCard`)

private struct AntigravitySlotCard: View {
    let slot: AntigravitySlotCardItem
    let activeSlotLetter: String?
    let hasUnassignedLiveAccount: Bool
    let isAntigravityAppRunning: Bool
    let isAntigravityIDERunning: Bool
    let isDesktopUnmanaged: Bool
    let isIdeUnmanaged: Bool
    let isBusy: Bool
    let isLaunchBusy: Bool
    let isSwitchingThisSlot: Bool
    let isUnbindingThisSlot: Bool
    let isUnbindingPassportThisSlot: Bool
    let isLaunchingBrowserThisSlot: Bool
    let p: Palette
    let onLaunchActiveClient: (AntigravityLaunchClient) -> Void
    let onSwitchAndLaunchClient: (String, AntigravityLaunchClient, Bool) -> Void
    let onSwitchQuietly: (String, Bool) -> Void
    let onSaveActiveToCurrent: () -> Void
    let onLaunchIsolatedContainerCLI: (String, Bool) -> Void
    let onOpenTokenImport: () -> Void
    let onStartOAuthLogin: (AntigravitySlotCardItem) -> Void
    let onLaunchBrowser: (String) -> Void
    let onEditNotes: (AntigravitySlotCardItem) -> Void
    let onEditPassport: (String) -> Void
    let onUnbindPassport: (String) -> Void
    let onRequestUnbindSlot: (AntigravitySlotCardItem) -> Void
    let onExportSlotDiagnostic: (AntigravitySlotCardItem) -> Void
    let onOpenHealthSheet: () -> Void

    private var isCurrentActive: Bool {
        guard !hasUnassignedLiveAccount else { return false }
        return slot.stored && (slot.current || activeSlotLetter == slot.slot)
    }

    private var hasAccountIdentity: Bool {
        slot.stored
    }

    private var isControlledAnyDesktopRunning: Bool {
        let anyUnmanaged = isDesktopUnmanaged || isIdeUnmanaged
        return !anyUnmanaged && (isAntigravityAppRunning || isAntigravityIDERunning)
    }

    private var slotStatusTag: (text: String, color: Color) {
        if isCurrentActive {
            return (isControlledAnyDesktopRunning ? "受控运行中" : "当前生效", p.mint)
        }
        if slot.stored {
            return ("已存档就绪", p.secondary)
        }
        return ("空槽待绑", p.secondary)
    }

    private var displayAccountIdentity: String {
        if slot.stored && !slot.email.isEmpty {
            return slot.email
        }
        if slot.stored {
            return tr("Antigravity 已存档凭证包")
        }
        return tr("空槽位 · 待绑定新账号")
    }

    private var authScopeDisplay: String {
        if slot.stored {
            return slot.unified_oauth ? tr("统一授权") : tr("传统令牌")
        }
        return tr("待授权")
    }

    private var credentialBucketStatus: (text: String, color: Color) {
        if isCurrentActive {
            return ("双端已挂载", p.secondary)
        }
        if slot.stored {
            return ("加密胶囊已存", p.secondary)
        }
        return ("空白隔离桶", p.secondary)
    }

    private var agySyncStatus: (text: String, color: Color) {
        let fullUnified = slot.unified_oauth && !slot.missing_desktop_scope
        if isCurrentActive {
            return fullUnified ? ("agy:当前同步", p.secondary) : ("agy:仅IDE凭证", p.amber)
        }
        if slot.stored {
            return fullUnified ? ("agy:随槽同步", p.secondary) : ("agy:仅IDE凭证", p.amber)
        }
        return ("agy:待分配", p.secondary)
    }

    var body: some View {
        let statusTag = slotStatusTag
        VStack(alignment: .leading, spacing: 8) {
            // Layer 1: Uppercase Letter Slot Badge + Email + Note/Plan Pills + Status Badge
            HStack(alignment: .center, spacing: 8) {
                Text(verbatim: slot.slot)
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
                    .help(slot.stored ? slot.email : displayAccountIdentity)

                if let notes = slot.notes?.trimmingCharacters(in: .whitespacesAndNewlines), !notes.isEmpty {
                    Text(notes)
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(p.elevated, in: RoundedRectangle(cornerRadius: 4.5, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 4.5, style: .continuous).strokeBorder(p.border, lineWidth: 0.6))
                }

                Spacer(minLength: 4)

                if let plan = slot.plan_type, !plan.isEmpty {
                    PlanTierBadge(plan: plan, p: p)
                }

                Badge(text: statusTag.text, color: statusTag.color)
            }

            // Layer 2: Engineer Telemetry Well (Device FP in SF Mono · Credential & agy Status in SF Pro + Slot Passport)
            VStack(alignment: .leading, spacing: 5) {
                let bucket = credentialBucketStatus
                let cliInfo = agySyncStatus
                HStack(spacing: 6) {
                    Text(authScopeDisplay)
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(hasAccountIdentity ? p.text : p.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .help(tr("本槽位授权模式（统一授权支持桌面端、IDE 与 agy CLI 三端同号；原生设备标识保持只读不变）"))

                    Text("·")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.tertiary)

                    Text(tr("凭据:\(bucket.text)"))
                        .font(WatchTypography.small)
                        .foregroundStyle(bucket.color)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(tr("凭据:\(bucket.text)"))

                    Text("·")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.tertiary)

                    Text(tr(cliInfo.text))
                        .font(WatchTypography.small.weight(cliInfo.color == p.amber ? .semibold : .regular))
                        .foregroundStyle(cliInfo.color)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(tr(cliInfo.text))

                    if slot.stored && (!slot.unified_oauth || slot.missing_desktop_scope) {
                        Spacer(minLength: 4)
                        Button {
                            onStartOAuthLogin(slot)
                        } label: {
                            HStack(spacing: 3) {
                                Image(systemName: slot.missing_desktop_scope ? "exclamationmark.triangle.fill" : "person.badge.key")
                                    .font(.system(size: 9.5))
                                Text(tr("升级统一授权"))
                                    .font(WatchTypography.smallStrong)
                                    .lineLimit(1)
                            }
                            .fixedSize(horizontal: true, vertical: false)
                            .foregroundStyle(p.amber)
                        }
                        .buttonStyle(.borderless)
                        .disabled(isBusy)
                        .help(tr("旧版个人令牌会在 Antigravity 2.43.0 运行 3 分钟后被强制下线；点击在隔离浏览器中升级为 Unified OAuth 统一授权"))
                    } else {
                        Spacer(minLength: 0)
                    }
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

            // Layer 3: Direct Purpose-Named Action Bar + `⋯` Overflow Menu (Zero Secondary Client-Picker Modal!)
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
                    onEditPassport(slot.slot)
                } label: {
                    Text(tr("修改"))
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.blue)
                }
                .buttonStyle(.borderless)
                .disabled(isBusy)

                Button {
                    onUnbindPassport(slot.slot)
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
                    onEditPassport(slot.slot)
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
        if isCurrentActive {
            let desktopUnmanaged = isAntigravityAppRunning && isDesktopUnmanaged
            let desktopControlled = isAntigravityAppRunning && !isDesktopUnmanaged
            Button {
                onLaunchActiveClient(.desktop)
            } label: {
                HStack(spacing: 4) {
                    if desktopUnmanaged {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 10))
                    } else if desktopControlled {
                        Image(systemName: "checkmark.shield.fill")
                            .font(.system(size: 10))
                    } else {
                        Image(systemName: "play.fill")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    Text(tr(desktopUnmanaged ? "受控重启 Antigravity" : (desktopControlled ? "Antigravity 运行中" : "启动 Antigravity")))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(desktopUnmanaged ? p.amberFill : (desktopControlled ? p.secondary : p.accentFill))
            .controlSize(.small)
            .disabled(desktopControlled || isLaunchBusy)
            .help(tr("先核验出口与环境门禁，再在 PF 内核原生无沙箱保护下启动 Antigravity 桌面端"))

            let ideUnmanaged = isAntigravityIDERunning && isIdeUnmanaged
            let ideControlled = isAntigravityIDERunning && !isIdeUnmanaged
            Button {
                onLaunchActiveClient(.ide)
            } label: {
                HStack(spacing: 4) {
                    BrandLogo(brand: .antigravityIDE, size: 12)
                    Text(tr(ideUnmanaged ? "受控重启 IDE" : (ideControlled ? "IDE 运行中" : "启动 IDE")))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .tint(ideUnmanaged ? p.amber : nil)
            .controlSize(.small)
            .disabled(ideControlled || isLaunchBusy)
            .help(tr("先核验出口与环境门禁，再在 PF 内核原生无沙箱保护下启动 Antigravity IDE"))

            Button {
                onLaunchActiveClient(.cli)
            } label: {
                Label(tr("启动 agy CLI"), systemImage: "terminal")
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isLaunchBusy)
            .help(tr("先核验出口与环境门禁，再在默认终端中启动受控 agy CLI"))
        } else if slot.stored {
            Button {
                onSwitchAndLaunchClient(slot.slot, .desktop, false)
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "play.fill")
                        .font(.system(size: 9.5, weight: .semibold))
                    Text(tr("切号启动 Antigravity"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(WatchSoftAccentButtonStyle(p: p))
            .disabled(isBusy)
            .help(tr("先核验环境门禁，通过后原子替换槽位 \(slot.slot) 三端凭据并受控启动 Antigravity"))

            Button {
                onSwitchAndLaunchClient(slot.slot, .ide, false)
            } label: {
                HStack(spacing: 4) {
                    BrandLogo(brand: .antigravityIDE, size: 12)
                    Text(tr("切号启动 IDE"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("先核验环境门禁，通过后原子替换槽位 \(slot.slot) 三端凭据并受控启动 Antigravity IDE"))

            Button {
                onSwitchQuietly(slot.slot, false)
            } label: {
                HStack(spacing: 4) {
                    if isSwitchingThisSlot {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "arrow.left.arrow.right")
                            .font(.system(size: 10, weight: .medium))
                    }
                    Text(tr(isSwitchingThisSlot ? "切换中…" : "仅切号"))
                        .font(WatchTypography.small.weight(.medium))
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("后台原子替换槽位 \(slot.slot) 登录凭据、state.vscdb 与 agy 令牌（不重启客户端）"))
        } else {
            Button {
                onStartOAuthLogin(slot)
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "person.badge.key")
                        .font(.system(size: 10.5, weight: .semibold))
                    Text(tr("授权登录"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(WatchSoftAccentButtonStyle(p: p))
            .disabled(isBusy)
            .help(tr("通过受控门禁启动隔离 agy 登录并在本槽位独立隔离浏览器打开 Google 授权页"))

            Button {
                onSwitchAndLaunchClient(slot.slot, .desktop, true)
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "plus")
                        .font(.system(size: 10.5, weight: .bold))
                    Text(tr("启动 Antigravity 登新号"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("先核验环境门禁，自动归档保护原槽位登录、重置为空白凭证状态，最后受控启动 Antigravity 登录新账号并归入槽位 \(slot.slot)"))

            Button {
                onSwitchAndLaunchClient(slot.slot, .ide, true)
            } label: {
                HStack(spacing: 4) {
                    BrandLogo(brand: .antigravityIDE, size: 12)
                    Text(tr("启动 IDE 登新号"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("先核验环境门禁，自动归档保护原槽位登录、重置为空白凭证状态，最后受控启动 Antigravity IDE 登录新账号并归入槽位 \(slot.slot)"))

            Button {
                onOpenTokenImport()
            } label: {
                Text(tr("导入 Token…"))
                    .font(WatchTypography.small.weight(.medium))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help(tr("粘贴 JSON 或 Google 1// Refresh Token 离线导入新账号"))
        }
    }

    private var overflowMenu: some View {
        Menu {
            if slot.stored && !isCurrentActive {
                Button {
                    onSwitchAndLaunchClient(slot.slot, .cli, false)
                } label: {
                    Label(tr("切号并在终端启动受控 agy CLI"), systemImage: "terminal")
                }

                Button {
                    onLaunchIsolatedContainerCLI(slot.slot, false)
                } label: {
                    Label(tr("启动本槽独立 0700 容器 agy CLI（不切桌面端）"), systemImage: "terminal.fill")
                }

                Button {
                    onSwitchQuietly(slot.slot, true)
                } label: {
                    Label(tr("热重载切至槽位 \(slot.slot)（保留已开窗口）"), systemImage: "bolt.horizontal")
                }

                Divider()
            }

            if slot.stored {
                Button {
                    onLaunchIsolatedContainerCLI(slot.slot, true)
                } label: {
                    Label(tr("复制本槽独立容器 agy 启动命令"), systemImage: "doc.on.clipboard")
                }
            }

            Button {
                onStartOAuthLogin(slot)
            } label: {
                Label(tr(slot.stored ? "重新授权（隔离浏览器）" : "授权登录（隔离浏览器）"), systemImage: "person.badge.key")
            }

            Button {
                onLaunchBrowser(slot.slot)
            } label: {
                Label(tr(isLaunchingBrowserThisSlot ? "正在启动隔离浏览器…" : "打开槽位 \(slot.slot) 隔离浏览器"), systemImage: "globe")
            }

            if isCurrentActive {
                Button {
                    onSaveActiveToCurrent()
                } label: {
                    Label(tr("更新保存本机当前登录至槽位 \(slot.slot)"), systemImage: "tray.and.arrow.down")
                }
            }

            if slot.stored {
                Button {
                    onEditNotes(slot)
                } label: {
                    Label(tr("编辑槽位 \(slot.slot) 备注…"), systemImage: "pencil")
                }
            }

            Divider()

            Button {
                onEditPassport(slot.slot)
            } label: {
                Label(tr(slot.slot_passport?.enabled == true ? "修改本槽专属环境护照…" : "绑定本槽专属环境护照…"), systemImage: "mappin.and.ellipse")
            }

            if slot.slot_passport?.enabled == true {
                Button {
                    onUnbindPassport(slot.slot)
                } label: {
                    Label(tr("解除本槽专属环境护照"), systemImage: "lock.open")
                }
            }

            Divider()

            Button {
                onExportSlotDiagnostic(slot)
            } label: {
                Label(tr("导出复制本槽脱敏隔离摘要"), systemImage: "doc.on.doc")
            }

            Button {
                onOpenHealthSheet()
            } label: {
                Label(tr("查看槽位隔离体检报告…"), systemImage: "checkmark.shield")
            }

            if slot.stored {
                Divider()
                Button(role: .destructive) {
                    onRequestUnbindSlot(slot)
                } label: {
                    Label(tr(isUnbindingThisSlot ? "正在解绑…" : "解绑并清空槽位 \(slot.slot) 存档…"), systemImage: "trash")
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
        .help(tr("更多槽位操作：受控 agy CLI、隔离浏览器、备注、专属环境护照、导出隔离摘要或解绑槽位"))
    }
}

// MARK: - Antigravity Token / JSON Import Sheet & Slot Note Edit Sheet

struct AntigravityTokenImportSheet: View {
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @State private var rawJSON = ""
    @State private var fallbackEmail = ""
    @State private var notes = ""
    @State private var importing = false
    @State private var errorText: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                BrandLogo(brand: .antigravity, size: 22)
                Text(tr("粘贴 JSON 或 Refresh Token 导入 Antigravity 账号"))
                    .font(WatchTypography.section)
                Spacer()
            }
            Text(tr("支持粘贴单条/数组导出的账号 JSON（含 email 与 refresh_token），或直接粘贴 1// 开头的 Google OAuth Refresh Token；自动分配至下一个空闲大写字母槽位。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)

            TextEditor(text: $rawJSON)
                .font(WatchTypography.monoSmall)
                .frame(height: 150)
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))

            HStack(spacing: 10) {
                TextField(tr("邮箱（仅粘贴裸 1// Token 时必填）"), text: $fallbackEmail)
                    .textFieldStyle(.roundedBorder)
                TextField(tr("槽位备注（可选）"), text: $notes)
                    .textFieldStyle(.roundedBorder)
            }

            if let err = errorText, !err.isEmpty {
                InlineNotice(title: "导入失败", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            HStack {
                Spacer()
                Button(tr("取消")) { onClose() }
                    .buttonStyle(.bordered)
                    .disabled(importing)
                Button {
                    Task {
                        importing = true
                        errorText = nil
                        let res = await store.importAntigravityTokenJSON(
                            rawJSON: rawJSON,
                            email: fallbackEmail,
                            notes: notes
                        )
                        importing = false
                        switch res {
                        case .success: onClose()
                        case .failure(let err): errorText = err.localizedDescription
                        }
                    }
                } label: {
                    Text(tr(importing ? "正在导入…" : "加密导入字母槽位"))
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(importing || rawJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(18)
        .frame(width: 540)
        .background(p.background)
        .foregroundStyle(p.text)
    }
}

struct AntigravityNoteEditSheet: View {
    let slot: AntigravitySlotCardItem
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @State private var notes = ""
    @State private var planType = ""
    @State private var saving = false

    private let planChoices: [(value: String, label: String)] = [
        ("", "不显示标签"),
        ("FREE", "FREE"),
        ("STANDARD", "STANDARD"),
        ("STARTER", "STARTER"),
        ("PRO", "PRO"),
        ("ULTRA", "ULTRA"),
        ("ULTRA 5X", "ULTRA 5X"),
        ("GCP", "GCP"),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                BrandLogo(brand: .antigravity, size: 20)
                Text(tr("编辑槽位 \(slot.slot) 备注与套餐 · \(slot.email)"))
                    .font(WatchTypography.section)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            TextField(tr("输入用途备注（例如：主力开发号 / 企业 GCP 号）"), text: $notes)
                .textFieldStyle(.roundedBorder)
            HStack(spacing: 10) {
                Text(tr("套餐标签"))
                    .font(WatchTypography.smallStrong)
                    .foregroundStyle(p.secondary)
                Picker("", selection: $planType) {
                    ForEach(planChoices, id: \.value) { choice in
                        Text(tr(choice.label)).tag(choice.value)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                Spacer()
            }
            HStack {
                Spacer()
                Button(tr("取消")) { onClose() }
                    .buttonStyle(.bordered)
                Button(tr(saving ? "保存中…" : "保存")) {
                    Task {
                        saving = true
                        _ = await store.updateAntigravityAccountNotes(
                            accountID: slot.accountID ?? slot.slot,
                            notes: notes,
                            planType: planType
                        )
                        saving = false
                        onClose()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(saving)
            }
        }
        .padding(18)
        .frame(width: 440)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            notes = slot.notes ?? ""
            planType = slot.plan_type ?? ""
        }
    }
}

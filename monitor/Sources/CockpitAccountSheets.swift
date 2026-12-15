import AppKit
import SwiftUI

// MARK: - Cockpit Launch Mode & Sheet Routing

enum CockpitLaunchRequest: Identifiable, Equatable {
    case desktop(MonitoredProduct)
    case cli(MonitoredProduct)
    case switchAndLaunch(MonitoredProduct, slot: String, isFreshLogin: Bool)

    var id: String {
        switch self {
        case .desktop(let p): return "desktop-\(p.rawValue)"
        case .cli(let p): return "cli-\(p.rawValue)"
        case .switchAndLaunch(let p, let slot, let fresh): return "switch-\(p.rawValue)-\(slot)-\(fresh)"
        }
    }

    var product: MonitoredProduct {
        switch self {
        case .desktop(let p), .cli(let p), .switchAndLaunch(let p, _, _): return p
        }
    }

    var productTitle: String {
        product == .claude ? "Claude" : "ChatGPT / Codex"
    }

    var modalTitle: String {
        switch self {
        case .desktop:
            return "受控启动安全预检 · \(product == .claude ? "Claude Desktop" : "ChatGPT Desktop")"
        case .cli:
            return "受控终端启动预检 · \(product == .claude ? "Claude Code CLI" : "Codex CLI")"
        case .switchAndLaunch(_, let slot, let isFresh):
            return isFresh
                ? "登录新账号安全预检 · \(productTitle) 槽位 \(slot)"
                : "切换并受控重开预检 · \(productTitle) 槽位 \(slot)"
        }
    }

    var confirmButtonTitle: String {
        switch self {
        case .desktop:
            return "检查通过 · 立即受控启动"
        case .cli:
            return "检查通过 · 在终端打开受控 CLI"
        case .switchAndLaunch(_, let slot, let isFresh):
            return isFresh ? "检查通过 · 打开槽位 \(slot) 登录新号" : "检查通过 · 切换至槽位 \(slot) 并启动"
        }
    }
}

// MARK: - Unified Product Account Card (100% Consistent for Claude & ChatGPT / Codex)

struct UnifiedProductAccountCard: View {
    let product: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var presence: WorkspaceDesktopPresence? = nil
    var managedEntryControl: ManagedEntryControl? = nil
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    var onFinishedSwitch: (() -> Void)? = nil

    @State private var launchRequest: CockpitLaunchRequest?
    @State private var bindingSlotID: String?
    @State private var confirmUnbindSlotID: String?
    @State private var confirmOverwriteSlotID: String?
    @State private var unbindingSlotID: String?
    @State private var unbindingPassportSlotID: String?
    @State private var reconcilingSlotID: String?
    @State private var importingLegacySlots = false
    @State private var resettingCLISlotID: String?
    @State private var showHealthSheet = false
    @State private var showConfigSheet = false
    @State private var savingSlotID: String?
    @State private var switchingSlotID: String?
    @State private var activation = 0

    private var accountState: SwitcherAccountState? {
        product == .claude ? store.accounts : store.chatGPTAccounts
    }

    private var versionsInfo: AIProductVersionsInfo? {
        product == .claude ? store.aiVersions?.claude : store.aiVersions?.chatgpt
    }

    private var moduleTitle: String {
        product == .claude ? "Claude" : "ChatGPT / Codex"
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
        monitor?.snapshot?.processes.contains { $0.product == product } == true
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
        if let rec = reconcilingSlotID {
            return ("正在同步至 \(rec)…", p.blue)
        }
        if let sw = switchingSlotID ?? (product == .openAI ? store.switchingChatGPTSlot : nil) {
            return ("正在切换至 \(sw)…", p.blue)
        }
        if product == .claude, store.accounts?.legacy_conflict != nil {
            return ("跨工具切换 · 待同步", p.amber)
        }
        if accountState?.active_unassigned != nil {
            return ("新号已登录 · 待归槽", p.amber)
        }
        if let id = accountState?.effectiveCurrentSlot {
            return (isDesktopRunning ? "运行中 · 槽位 \(id)" : "当前生效 · 槽位 \(id)", p.mint)
        }
        if accountState?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
            return ("本机已登录 · 待存槽", p.blue)
        }
        return ("四槽位待命", p.secondary)
    }

    private var cardSubtitle: String {
        product == .claude
            ? "零串号指纹级隔离 · 独立 IndexedDB / ant-did / CLI userID · 各槽专属缓存桶零丢失随切"
            : "零串号指纹级隔离 · 自动回写旋转令牌 · 独立 IndexedDB / installation_id · 各槽专属缓存桶零丢失随切"
    }

    var body: some View {
        Surface(p) {
            VStack(alignment: .leading, spacing: 14) {
                headerRow
                recognizedAccountBar
                reconcileOrConflictBanner
                importableLegacyBanner

                if let state = accountState, !state.accounts.isEmpty {
                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(), spacing: 12, alignment: .top),
                            GridItem(.flexible(), spacing: 12, alignment: .top)
                        ],
                        spacing: 12
                    ) {
                        ForEach(state.accounts) { slot in
                            CockpitSlotCard(
                                product: product,
                                slot: slot,
                                state: state,
                                isDesktopRunning: isDesktopRunning,
                                isBusy: isCardBusy,
                                isSavingThisSlot: savingSlotID == slot.id,
                                isSwitchingThisSlot: switchingSlotID == slot.id,
                                isUnbindingThisSlot: unbindingSlotID == slot.id,
                                isUnbindingPassportThisSlot: unbindingPassportSlotID == slot.id,
                                isResettingCLIThisSlot: resettingCLISlotID == slot.id,
                                isLaunchingBrowserThisSlot: store.isLaunchingBrowser(product, slot: slot.id),
                                p: p,
                                onSaveQuietly: { targetSlot in
                                    Task {
                                        savingSlotID = targetSlot
                                        _ = await store.saveActiveAccountQuietly(product, to: targetSlot)
                                        savingSlotID = nil
                                    }
                                },
                                onSwitchQuietly: { targetSlot in
                                    Task {
                                        switchingSlotID = targetSlot
                                        let ok = await store.switchAccountQuietly(product, to: targetSlot)
                                        switchingSlotID = nil
                                        if ok { onFinishedSwitch?() }
                                    }
                                },
                                onSwitchAndLaunch: { targetSlot, isFresh in
                                    launchRequest = .switchAndLaunch(product, slot: targetSlot, isFreshLogin: isFresh)
                                },
                                onLaunchBrowser: { targetSlot in
                                    Task {
                                        await store.launchControlledBrowser(product: product, slot: targetSlot)
                                        monitor?.refresh(manual: true)
                                    }
                                },
                                onEditPassport: { targetSlot in
                                    bindingSlotID = targetSlot
                                },
                                onUnbindPassport: { targetSlot in
                                    Task {
                                        unbindingPassportSlotID = targetSlot
                                        _ = await store.unbindSlotPassport(product, slot: targetSlot)
                                        unbindingPassportSlotID = nil
                                    }
                                },
                                onRequestUnbindSlot: { targetSlot in
                                    confirmUnbindSlotID = targetSlot
                                },
                                onResetSlotCLI: { targetSlot in
                                    Task {
                                        resettingCLISlotID = targetSlot
                                        _ = await store.resetClaudeSlotCLI(slot: targetSlot)
                                        resettingCLISlotID = nil
                                    }
                                }
                            )
                        }
                    }
                } else {
                    Text(tr(product == .openAI
                         ? (store.chatGPTAccountsError ?? (store.loaded ? "尚未读取到 ChatGPT 槽位信息。" : "正在读取账号状态…"))
                         : (store.loaded ? "尚未读取到 Claude 槽位信息。" : "正在读取账号状态…")))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }

                if product == .claude, store.accounts?.recovery_required == true {
                    HStack {
                        InlineNotice(title: "存在未完成的账号切换事务",
                                     detail: "上次切换中断，可按事务日志安全找回原资料。",
                                     symbol: "arrow.counterclockwise.circle", tint: p.amber, p: p)
                        Button("恢复账号资料") {
                            Task { await store.perform(["account", "recover", "--apply"]) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.busy)
                    }
                }

                if let info = versionsInfo {
                    ProductVersionsSection(
                        product: product,
                        info: info,
                        pruneMessage: store.pruneCLIMessages[product] ?? "",
                        disabled: isCardBusy,
                        p: p,
                        onConfirmPrune: onConfirmPrune
                    )
                }
            }
        }
        .task(id: activation) {
            if product == .openAI {
                await store.refreshChatGPTAccounts()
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
                    launchRequest = nil
                    if case .switchAndLaunch = req {
                        onFinishedSwitch?()
                    }
                },
                onCancel: { launchRequest = nil }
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
        .sheet(isPresented: $showHealthSheet) {
            ProductHealthCheckSheet(
                product: product,
                store: store,
                p: p,
                onOpenConfig: {
                    showHealthSheet = false
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                        showConfigSheet = true
                    }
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
                managedEntryControl: managedEntryControl,
                p: p,
                onConfirmPrune: onConfirmPrune,
                onClose: { showConfigSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .alert(
            tr("解绑 \(moduleTitle) 槽位 \(confirmUnbindSlotID ?? "")？"),
            isPresented: Binding(
                get: { confirmUnbindSlotID != nil },
                set: { if !$0 { confirmUnbindSlotID = nil } }
            )
        ) {
            Button("取消", role: .cancel) {
                confirmUnbindSlotID = nil
            }
            if let targetSlot = confirmUnbindSlotID {
                Button(tr("确认解绑槽位 \(targetSlot)"), role: .destructive) {
                    confirmUnbindSlotID = nil
                    Task {
                        unbindingSlotID = targetSlot
                        _ = await store.unbindAccountSlot(product, slot: targetSlot)
                        unbindingSlotID = nil
                    }
                }
            }
        } message: {
            let targetSlot = confirmUnbindSlotID ?? ""
            let isCur = accountState?.current == targetSlot
                || (accountState?.current == nil && accountState?.selected == targetSlot)
            Text(tr(isCur
                ? "将解除槽位 \(targetSlot) 的加密归档快照与专属 IP/环境绑定，回退为「本机已登录 · 待存槽」。不会退出或删除您本机当前已登录的账号与聊天记录。"
                : "将清除槽位 \(targetSlot) 已保存的加密凭据快照、独立浏览器缓存与专属 IP/环境绑定，使槽位 \(targetSlot) 恢复为空槽以便重新绑定新账号。"))
        }
        .alert(
            tr("用当前新账号覆盖 \(moduleTitle) 槽位 \(confirmOverwriteSlotID ?? "")？"),
            isPresented: Binding(
                get: { confirmOverwriteSlotID != nil },
                set: { if !$0 { confirmOverwriteSlotID = nil } }
            )
        ) {
            Button("取消", role: .cancel) {
                confirmOverwriteSlotID = nil
            }
            if let targetSlot = confirmOverwriteSlotID {
                Button(tr("确认替换槽位 \(targetSlot)"), role: .destructive) {
                    confirmOverwriteSlotID = nil
                    Task {
                        reconcilingSlotID = targetSlot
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
    }

    private var isCardBusy: Bool {
        store.busy || store.hasUnsavedSettings || savingSlotID != nil || switchingSlotID != nil
            || reconcilingSlotID != nil || importingLegacySlots || unbindingSlotID != nil || unbindingPassportSlotID != nil
            || (product == .openAI && store.switchingChatGPTSlot != nil)
            || accountState?.active_unassigned != nil
            || (product == .claude && (store.accounts?.recovery_required == true || store.accounts?.legacy_conflict != nil))
    }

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
            let actionDisabled = store.busy || store.hasUnsavedSettings || reconcilingSlotID != nil || claudeRunningBlocked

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
                    return "原版切换器当前持有操作锁，请等待其操作完成后点击「重新核对」。"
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
                    lines.append(tr("⚠️ 请先点击右上角关闭运行中的 Claude 进程，再执行一键同步归槽。"))
                }
                return lines.joined(separator: "\n")
            }()

            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(p.amber)
                        .padding(.top, 2)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(bannerTitle)
                            .font(WatchTypography.bodyStrong)
                            .foregroundStyle(p.text)
                        Text(bannerDetail)
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 4)
                }

                HStack(spacing: 8) {
                    if !isExternalLocked {
                        if let targetSlot = primaryTargetSlot {
                            let refOtherSlot = unassigned?.legacy_backup_slot
                                ?? unassigned?.previous_slot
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
                            .tint(p.blue)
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
                            ForEach(SwitcherStore.validAccountSlots, id: \.self) { slotID in
                                Button(tr("替换槽位 \(slotID) 存档…")) {
                                    confirmOverwriteSlotID = slotID
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(actionDisabled)
                            }
                        } else {
                            Button(tr("对齐至槽位 \(recommendedSlot)")) {
                                Task {
                                    reconcilingSlotID = recommendedSlot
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
                            .tint(p.blue)
                            .controlSize(.small)
                            .disabled(actionDisabled)
                        }
                    }

                    Spacer(minLength: 4)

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
            .padding(12)
            .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.amber.opacity(0.32), lineWidth: 1))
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
            let disabled = store.busy || store.hasUnsavedSettings || importingLegacySlots || claudeRunningBlocked
            let slotsPreview = items.map { item -> String in
                let lbl = item.account_label ?? item.email ?? tr("已登录账号")
                return "\(item.target_slot)（\(lbl)）"
            }.joined(separator: "、")

            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "square.and.arrow.down.on.square.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(p.blue)
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr("检测到外部切换器还有 \(items.count) 个已登录账号可直接无损导入"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    Text(tr(claudeRunningBlocked
                         ? "待导入至空槽：\(slotsPreview)。⚠️ 请先点击右上角关闭运行中的 Claude 进程后再一键导入。"
                         : "待导入至空槽：\(slotsPreview) · 无损保留专属缓存桶、去重 5 类设备标识并执行四槽完整性自检。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(claudeRunningBlocked ? p.amber : p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                Button {
                    Task {
                        importingLegacySlots = true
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
                .tint(p.blue)
                .controlSize(.small)
                .disabled(disabled)
            }
            .padding(11)
            .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.blue.opacity(0.28), lineWidth: 1))
        }
    }

    private var headerRow: some View {
        HStack(alignment: .center, spacing: 10) {
            BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 20)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(moduleTitle).font(WatchTypography.section)
                    Badge(text: statusBadge.text, color: statusBadge.color)
                }
                Text(tr(cardSubtitle))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)

            Button {
                showHealthSheet = true
            } label: {
                Label("体检", systemImage: "checkmark.shield")
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)
            .help("一键检查 \(moduleTitle) 凭据轮换、双端同步、设备指纹隔离与沙箱网关")

            Button {
                showConfigSheet = true
            } label: {
                Label("配置", systemImage: "gearshape")
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)
            .help("配置 \(moduleTitle) 路径、受控终端启动器、Dock 自动接管与断流强杀策略")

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

            splitLaunchControl
        }
    }

    private var splitLaunchControl: some View {
        let desktopRunning = isDesktopRunning
        let primaryDisabled = desktopRunning || store.busy || store.hasUnsavedSettings || (monitor?.processControl.busy == true)
        let cliTitle = product == .claude ? "终端启动受控 Claude CLI…" : "终端启动受控 Codex CLI…"

        return HStack(spacing: 1) {
            Button {
                launchRequest = .desktop(product)
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: desktopRunning ? "checkmark.circle.fill" : "play.fill")
                        .font(.system(size: 11, weight: .semibold))
                    Text(desktopRunning ? "桌面端运行中" : "受控启动")
                        .font(WatchTypography.captionStrong)
                }
                .padding(.horizontal, 12)
                .frame(height: 30)
                .foregroundStyle(primaryDisabled ? p.secondary : (p.dark ? Color.black : Color.white))
                .background(primaryDisabled ? p.elevated : p.mint)
            }
            .buttonStyle(.plain)
            .disabled(primaryDisabled)
            .help(desktopRunning
                  ? "\(moduleTitle) 桌面端已在运行；如需终端启动 CLI 请点右侧菜单。"
                  : "必须先通过 5 项实时安全预检后才会受控启动 \(moduleTitle) 桌面端")

            Menu {
                Button {
                    launchRequest = .desktop(product)
                } label: {
                    Label("受控启动 \(product == .claude ? "Claude Desktop" : "ChatGPT Desktop")…", systemImage: "macwindow")
                }
                .disabled(desktopRunning || store.busy || store.hasUnsavedSettings)

                Button {
                    launchRequest = .cli(product)
                } label: {
                    Label(tr(cliTitle), systemImage: "terminal")
                }
                .disabled(store.busy || store.hasUnsavedSettings)

                let browserSlot = activeSlotInfo.slotID ?? "A"
                Button {
                    Task {
                        await store.launchControlledBrowser(product: product, slot: browserSlot)
                        monitor?.refresh(manual: true)
                    }
                } label: {
                    Label("🌐 启动槽位 \(browserSlot) 受控隔离浏览器", systemImage: "globe")
                }
                .disabled(store.busy || store.hasUnsavedSettings)

                Divider()

                Button {
                    Task {
                        _ = await store.loadManualAccount(product)
                        if product == .claude { await store.load() }
                        else { await store.refreshChatGPTAccounts() }
                    }
                } label: {
                    Label("重新扫描本机登录凭证", systemImage: "arrow.clockwise")
                }
                .disabled(store.busy)
            } label: {
                Image(systemName: "chevron.down")
                    .font(.system(size: 10, weight: .bold))
                    .frame(width: 24, height: 30)
                    .foregroundStyle(store.busy ? p.secondary : (desktopRunning ? p.text : (p.dark ? Color.black : Color.white)))
                    .background(desktopRunning ? p.elevated : (store.busy ? p.elevated : p.mint.opacity(0.9)))
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
        }
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(desktopRunning ? p.border : Color.clear, lineWidth: 1)
        )
    }

    private var recognizedAccountBar: some View {
        let capture = store.manualAccounts[product]
        let unassigned = accountState?.active_unassigned
        let active = activeSlotInfo.slot
        let displayLabel = capture?.label ?? unassigned?.account_label ?? active?.account_label
        let planType = capture?.plan_type ?? unassigned?.plan_type ?? active?.plan_type
        let devID = capture?.device_id_short ?? unassigned?.device_id_short ?? active?.device_id_short

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "person.crop.circle.badge.checkmark")
                    .font(.system(size: 13))
                    .foregroundStyle(displayLabel != nil ? p.mint : p.secondary)
                Text("本机当前登录：")
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)

                if let displayLabel, !displayLabel.isEmpty {
                    Text(displayLabel)
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                        .textSelection(.enabled)
                } else {
                    Text("尚未识别到已登录账号（登录桌面端或 CLI 后自动识别）")
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }

                if let planType, !planType.isEmpty {
                    Badge(text: planType, color: p.blue)
                }

                if let devID, !devID.isEmpty {
                    HStack(spacing: 4) {
                        Image(systemName: "cpu")
                            .font(.system(size: 10))
                        Text(tr("设备指纹 \(devID)"))
                            .font(WatchTypography.monoSmall)
                    }
                    .foregroundStyle(p.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 4))
                    .help(tr("本槽位专属隔离设备指纹（切号时与另一槽位完全独立，防止多号同机关联）"))
                }

                Spacer(minLength: 4)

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
                                .font(.system(size: 11))
                        }
                        Text("刷新识别")
                            .font(WatchTypography.small)
                    }
                }
                .buttonStyle(.borderless)
                .disabled(store.busy)
                .help("离线重新读取本机登录邮箱、套餐与设备标识")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(p.elevated.opacity(0.42), in: RoundedRectangle(cornerRadius: 8))

            if let feedback = store.accountFeedback[product], !feedback.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "info.circle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(p.blue)
                    Text(tr(feedback))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.text)
                        .textSelection(.enabled)
                    Spacer()
                    Button {
                        showHealthSheet = true
                    } label: {
                        Text("查看四槽自检报告")
                            .font(WatchTypography.small.weight(.semibold))
                            .foregroundStyle(p.blue)
                    }
                    .buttonStyle(.borderless)
                    Button {
                        store.forgetManualAccount(product)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10))
                            .foregroundStyle(p.secondary)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
            }
        }
    }
}

// MARK: - Unified Slot Card (`保存至 A` / `切换至此号` / `＋ 登录新号` — Zero Ambiguity!)

private struct CockpitSlotCard: View {
    let product: MonitoredProduct
    let slot: SwitcherAccountSlot
    let state: SwitcherAccountState
    let isDesktopRunning: Bool
    let isBusy: Bool
    let isSavingThisSlot: Bool
    let isSwitchingThisSlot: Bool
    let isUnbindingThisSlot: Bool
    let isUnbindingPassportThisSlot: Bool
    let isResettingCLIThisSlot: Bool
    let isLaunchingBrowserThisSlot: Bool
    let p: Palette
    let onSaveQuietly: (String) -> Void
    let onSwitchQuietly: (String) -> Void
    let onSwitchAndLaunch: (String, Bool) -> Void
    let onLaunchBrowser: (String) -> Void
    let onEditPassport: (String) -> Void
    let onUnbindPassport: (String) -> Void
    let onRequestUnbindSlot: (String) -> Void
    let onResetSlotCLI: (String) -> Void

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

    private var slotBadge: (text: String, color: Color) {
        if isCurrentActive {
            return ("当前生效", p.mint)
        }
        if isUnarchivedActive {
            return ("本机已登录 · 待存槽", p.blue)
        }
        if isArchived {
            return ("已存档就绪", p.blue)
        }
        return ("空槽待绑定", p.secondary)
    }

    private var subtitleText: String {
        if isUnarchivedActive {
            return "仅后台保存凭据包（< 0.1s），不重开或打断当前应用"
        }
        if isCurrentActive {
            if !isArchived && slot.login_state == "logged_in" {
                return "当前槽位已登录新号 · 点击右侧保存固定到此槽位"
            }
            return isDesktopRunning ? "桌面端与 CLI 当前正在使用此槽位" : "桌面端与 CLI 已绑定此槽位 · 可受控启动"
        }
        if isArchived {
            return isDesktopRunning
                ? "自动回写当前槽位后切换并受控重开"
                : "可静默秒切凭据（不启动），或预检后受控启动"
        }
        return "自动回写保护原槽位 · 分配全新独立设备指纹登录新账号"
    }

    var body: some View {
        let badge = slotBadge
        HStack(alignment: .center, spacing: 12) {
            // Slot Letter Emblem
            Text(verbatim: slot.id)
                .font(WatchTypography.title)
                .foregroundStyle(isCurrentActive ? .white : hasAccountIdentity ? p.blue : p.secondary.opacity(0.75))
                .frame(width: 36, height: 40)
                .background(
                    isCurrentActive ? p.mint : hasAccountIdentity ? p.blue.opacity(0.12) : p.elevated.opacity(0.5),
                    in: RoundedRectangle(cornerRadius: 9)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder(
                            isCurrentActive ? Color.clear : hasAccountIdentity ? p.blue.opacity(0.32) : p.border.opacity(0.55),
                            lineWidth: 1
                        )
                )

            // Middle Info
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text("槽位 \(slot.id)")
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(hasAccountIdentity ? p.text : p.secondary)
                    Badge(text: badge.text, color: badge.color)
                    if let plan = slot.plan_type, !plan.isEmpty {
                        Badge(text: plan, color: p.blue)
                    }
                    if let dev = slot.device_id_short, !dev.isEmpty {
                        Text(tr("设备指纹 \(dev)"))
                            .font(WatchTypography.monoSmall)
                            .foregroundStyle(p.secondary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(p.elevated.opacity(0.85), in: RoundedRectangle(cornerRadius: 4))
                            .help(tr("本槽位专属隔离设备指纹（切号时与其余槽位完全独立，防止多号同机关联）"))
                    }
                }

                if let name = slot.account_label, !name.isEmpty {
                    Text(name)
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(name)
                }

                Text(tr(subtitleText))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)

                cliSyncStrip
                passportStrip
            }

            Spacer(minLength: 6)

            // Explicit Action Area (NEVER mixes Save and Launch!)
            actionArea
        }
        .frame(maxWidth: .infinity, minHeight: 68, alignment: .leading)
        .padding(12)
        .background(
            isCurrentActive ? p.mint.opacity(0.08) : hasAccountIdentity ? p.surface : p.background.opacity(0.55),
            in: RoundedRectangle(cornerRadius: 10)
        )
        .overlay {
            if hasAccountIdentity {
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(isCurrentActive ? p.mint.opacity(0.55) : p.blue.opacity(0.35), lineWidth: isCurrentActive ? 1.5 : 1)
            } else {
                RoundedRectangle(cornerRadius: 10)
                    .stroke(p.border.opacity(0.85), style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
            }
        }
    }

    private func matchesLoggedInCLI(_ state: String?) -> Bool {
        state == "synced" || state == "cli_token_missing" || state == "mismatch" || state == "desktop_unauthenticated"
    }

    @ViewBuilder
    private var cliSyncStrip: some View {
        if product == .claude, let syncState = slot.cli_sync_state, syncState != "empty" {
            HStack(spacing: 6) {
                switch syncState {
                case "synced":
                    Badge(text: "桌面 + CLI 同号", color: p.mint)
                    if let cliLbl = slot.cli_account_label, !cliLbl.isEmpty {
                        Text(cliLbl)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                case "cli_token_missing":
                    Badge(text: "CLI 身份已迁 · 待登令牌", color: p.amber)
                case "cli_unauthenticated":
                    Badge(text: "CLI 待首次登录", color: p.secondary)
                case "desktop_unauthenticated":
                    Badge(text: "仅 CLI 已登录", color: p.blue)
                    if let cliLbl = slot.cli_account_label, !cliLbl.isEmpty {
                        Text(cliLbl)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                case "mismatch":
                    Badge(text: "⚠️ 桌面与 CLI 异号", color: p.red)
                    Button {
                        onResetSlotCLI(slot.id)
                    } label: {
                        Text(isResettingCLIThisSlot ? "重置中…" : "重置本槽 CLI 登录")
                            .font(WatchTypography.small.weight(.semibold))
                            .foregroundStyle(p.red)
                    }
                    .buttonStyle(.borderless)
                    .disabled(isBusy)
                    .help(tr("仅清理本槽位独立桶的 CLI 登录令牌（桌面端登录与对话历史完整保留），便于重新登录同号"))
                default:
                    EmptyView()
                }
            }
            .padding(.top, 1)
        }
    }

    @ViewBuilder
    private var passportStrip: some View {
        if let pp = slot.slot_passport, pp.enabled {
            HStack(spacing: 6) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 10))
                    .foregroundStyle(p.mint)
                Text(pp.summaryBadgeText)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text("· \(tr(pp.policyShortLabel))")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Button("修改") {
                    onEditPassport(slot.id)
                }
                .buttonStyle(.borderless)
                .font(WatchTypography.small)
                .foregroundStyle(p.blue)
                .disabled(isBusy)

                Button {
                    onUnbindPassport(slot.id)
                } label: {
                    Text(isUnbindingPassportThisSlot ? "解绑中…" : "解绑")
                }
                .buttonStyle(.borderless)
                .font(WatchTypography.small)
                .foregroundStyle(p.amber)
                .disabled(isBusy)
                .help("一键解除本槽位的专属 IP 与环境绑定（恢复沿用全局环境设置）")
            }
            .padding(.top, 2)
        } else {
            HStack(spacing: 6) {
                Image(systemName: "mappin.and.ellipse")
                    .font(.system(size: 10))
                    .foregroundStyle(p.secondary)
                Button {
                    onEditPassport(slot.id)
                } label: {
                    Text("绑定专属 IP 与同城环境…")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.blue)
                }
                .buttonStyle(.plain)
                .disabled(isBusy)
            }
            .padding(.top, 2)
        }
    }

    private var controlledBrowserButton: some View {
        Button {
            onLaunchBrowser(slot.id)
        } label: {
            HStack(spacing: 4) {
                if isLaunchingBrowserThisSlot {
                    ProgressView().controlSize(.mini)
                }
                Text(isLaunchingBrowserThisSlot ? "启动中…" : "🌐 受控浏览器")
                    .font(WatchTypography.small.weight(.medium))
            }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(isBusy)
        .help("在 Seatbelt 受控网关与本槽位专属隔离容器中启动原版浏览器完成登录或网页对话（0 泄漏、防多号串 Cookie）")
    }

    @ViewBuilder
    private var actionArea: some View {
        VStack(alignment: .trailing, spacing: 6) {
            primaryActionButton
            controlledBrowserButton
        }
    }

    @ViewBuilder
    private var primaryActionButton: some View {
        if isUnarchivedActive {
            Button {
                onSaveQuietly(slot.id)
            } label: {
                HStack(spacing: 4) {
                    if isSavingThisSlot {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "tray.and.arrow.down.fill")
                            .font(.system(size: 11))
                    }
                    Text(isSavingThisSlot ? "保存中…" : "保存至 \(slot.id)")
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(p.blue)
            .controlSize(.small)
            .disabled(isBusy)
            .help("将当前本机已登录账号静默保存至槽位 \(slot.id)，不会重启或打开桌面应用")
        } else if isCurrentActive {
            if !isArchived && slot.login_state == "logged_in" {
                Button {
                    onSaveQuietly(slot.id)
                } label: {
                    Text(isSavingThisSlot ? "保存中…" : "保存至 \(slot.id)")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.borderedProminent)
                .tint(p.blue)
                .controlSize(.small)
                .disabled(isBusy)
            } else {
                HStack(spacing: 6) {
                    HStack(spacing: 4) {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 14))
                        Text("生效中")
                            .font(WatchTypography.captionStrong)
                    }
                    .foregroundStyle(p.mint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(p.mint.opacity(0.12), in: Capsule())

                    Menu {
                        Button {
                            onSaveQuietly(slot.id)
                        } label: {
                            Label("更新保存当前登录至此槽", systemImage: "tray.and.arrow.down")
                        }
                        if product == .claude,
                           matchesLoggedInCLI(slot.cli_sync_state) {
                            Button {
                                onResetSlotCLI(slot.id)
                            } label: {
                                Label("重置本槽 CLI 登录态", systemImage: "terminal")
                            }
                        }
                        Divider()
                        Button(role: .destructive) {
                            onRequestUnbindSlot(slot.id)
                        } label: {
                            Label("解绑此槽位存档…", systemImage: "link.badge.plus")
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.system(size: 14))
                            .foregroundStyle(p.secondary)
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .disabled(isBusy)
                    .help("更新保存当前登录凭据，或解绑此槽位存档（不影响本机当前登录状态）")
                }
            }
        } else if isArchived {
            if isDesktopRunning {
                VStack(alignment: .trailing, spacing: 5) {
                    Button {
                        onSwitchAndLaunch(slot.id, false)
                    } label: {
                        Label("切换并重开", systemImage: "arrow.triangle.2.circlepath")
                            .font(WatchTypography.captionStrong)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.blue)
                    .controlSize(.small)
                    .disabled(isBusy)
                    .help("预检通过后安全退出当前桌面端、自动回写令牌并切换至槽位 \(slot.id)")

                    Button {
                        onRequestUnbindSlot(slot.id)
                    } label: {
                        Text(isUnbindingThisSlot ? "解绑中…" : "解绑槽位…")
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(isBusy)
                }
            } else {
                VStack(alignment: .trailing, spacing: 5) {
                    Button {
                        onSwitchQuietly(slot.id)
                    } label: {
                        HStack(spacing: 4) {
                            if isSwitchingThisSlot {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "arrow.left.arrow.right")
                                    .font(.system(size: 10, weight: .semibold))
                            }
                            Text(isSwitchingThisSlot ? "切换中…" : "切换至此号")
                                .font(WatchTypography.captionStrong)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.blue)
                    .controlSize(.small)
                    .disabled(isBusy)
                    .help("后台静默替换凭据包并同步 CLI（不打开桌面窗口）")

                    HStack(spacing: 8) {
                        Button {
                            onSwitchAndLaunch(slot.id, false)
                        } label: {
                            Text("切换并启动…")
                                .font(WatchTypography.small)
                                .foregroundStyle(p.blue)
                        }
                        .buttonStyle(.plain)
                        .disabled(isBusy)

                        Button {
                            onRequestUnbindSlot(slot.id)
                        } label: {
                            Text(isUnbindingThisSlot ? "解绑中…" : "解绑槽位…")
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                        }
                        .buttonStyle(.plain)
                        .disabled(isBusy)
                    }
                }
            }
        } else {
            // Empty slot -> Sign in a second account with isolated device ID!
            Button {
                onSwitchAndLaunch(slot.id, true)
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "plus.circle.fill")
                        .font(.system(size: 11))
                    Text("登录新号")
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isBusy)
            .help("自动保护原槽位凭证，生成独立设备标识并通过安全预检打开空白登录窗口")
        }
    }
}

// MARK: - Mandatory Real-Time Launch Preflight Modal (`强制受控启动安全预检单`)
// Zero skip/bypass! Must run real-time check and pass all required gates before unlocking launch.

struct MandatoryLaunchPreflightSheet: View {
    let request: CockpitLaunchRequest
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    let onCompleted: () -> Void
    let onCancel: () -> Void

    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"
    @State private var checking = false
    @State private var executing = false
    @State private var actionError: String?
    @State private var slotCheck: SlotPassportCheckResponse?

    private var product: MonitoredProduct { request.product }

    private var resolvedTargetSlotID: String? {
        if case .switchAndLaunch(_, let s, _) = request { return s }
        let state = product == .claude ? store.accounts : store.chatGPTAccounts
        return state?.current ?? state?.selected
    }

    private var activeEvaluation: EnvironmentPolicyEvaluation? {
        guard let env = store.currentEnvironment, !store.currentEnvironmentIsHistorical else { return nil }
        let eval = product == .claude ? store.currentPolicyEvaluation : env.chatgpt_policy_evaluation
        guard let preview = eval,
              SwitcherStore.acceptsDisplayPolicy(preview, for: env, hasUnsavedSettings: store.hasUnsavedSettings) else {
            return nil
        }
        let now = Date().timeIntervalSince1970
        guard preview.expires_at > now else { return nil }
        return preview
    }

    private var targetBlockReason: String? {
        if checking || store.readingEnvironment || store.busy {
            return "正在实时核验网络出口、防漏探针与沙箱网关…"
        }
        if store.hasUnsavedSettings {
            return "存在未保存的策略草稿，请先保存或撤销后再启动。"
        }
        guard let eval = activeEvaluation else {
            return store.detectionError.isEmpty
                ? "尚未取得有效的实时安全预检结果，请点击「重新检查」。"
                : "本轮环境核验未通过：\(store.detectionError)"
        }
        if !eval.ready || !eval.blocked.isEmpty {
            let names = eval.rows.filter { eval.blocked.contains($0.id) }.map(\.name)
            return names.isEmpty ? "当前启动安全门禁尚未全部满足。" : "阻断项待修复：\(names.joined(separator: "、"))"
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
        if product == .claude {
            let now = Date().timeIntervalSince1970
            guard let evidence = store.sessionDisplayEvidence,
                  evidence.backendReady, !evidence.isStale(at: now) else {
                return "守护后台心跳尚未确认，请稍候或点击「重新检查」。"
            }
            if evidence.session.phase == "locked" {
                return "上次会话因网络风险锁定，请确认当前出口安全并核准基准后再启动。"
            }
        }
        return nil
    }

    private var allGatesPassed: Bool {
        targetBlockReason == nil && activeEvaluation?.ready == true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Modal Header
            HStack(alignment: .top, spacing: 10) {
                BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 22)
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr(request.modalTitle))
                        .font(WatchTypography.section)
                    Text("强制安全门禁：必须实时核验出口纯净度、隧道规则、DNS/UDP 防漏与 Seatbelt 沙箱全部通过后才解锁启动。")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button {
                    Task { await runLivePreflightCheck() }
                } label: {
                    HStack(spacing: 4) {
                        if checking || store.readingEnvironment {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text(checking || store.readingEnvironment ? "核验中…" : "重新检查")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(checking || executing || store.readingEnvironment)
            }

            Divider()

            // 5 Structured Real-Time Gate Rows
            VStack(spacing: 8) {
                gateRowEgress
                gateRowSandbox
                gateRowTunnelAndRules
                gateRowLeakGuard
                gateRowAccountAndDevice
            }

            if let targetSlot = resolvedTargetSlotID, SwitcherStore.validAccountSlots.contains(targetSlot) {
                let isFreshLogin: Bool = {
                    if case .switchAndLaunch(_, _, let fresh) = request { return fresh }
                    return false
                }()
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text("🌐 受控隔离浏览器登录通道 · 槽位 \(targetSlot)")
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.text)
                            if isFreshLogin {
                                Badge(text: "登录新号强烈推荐", color: p.mint)
                            }
                        }
                        Text("OAuth 网页授权全程锁定在 Seatbelt 受控网关与槽位 \(targetSlot) 独立 Cookie 容器内，杜绝唤起宿主机外部浏览器导致真实 IP 泄漏或多号串 Cookie。")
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
                            Text(store.isLaunchingBrowser(product, slot: targetSlot)
                                 ? "正在启动浏览器…"
                                 : "🌐 启动本槽位受控隔离浏览器登录（推荐）")
                                .font(WatchTypography.captionStrong)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(allGatesPassed ? p.blue : p.secondary)
                    .controlSize(.small)
                    .disabled(!allGatesPassed || executing || store.busy)
                    .help("在 Seatbelt 受控网关与本槽位专属隔离容器中启动原版浏览器完成登录或网页对话（0 泄漏、防多号串 Cookie）")
                }
                .padding(11)
                .background((isFreshLogin ? p.mint : p.blue).opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
                .overlay(
                    RoundedRectangle(cornerRadius: 9)
                        .strokeBorder((isFreshLogin ? p.mint : p.blue).opacity(0.42), lineWidth: 1)
                )
            }

            if let err = actionError, !err.isEmpty {
                InlineNotice(title: "启动未完成", detail: err, symbol: "exclamationmark.octagon", tint: p.red, p: p)
            } else if let reason = targetBlockReason, !(checking || store.readingEnvironment) {
                InlineNotice(title: "当前已阻断启动", detail: reason, symbol: "lock.shield", tint: p.amber, p: p)
            }

            Divider()

            // Footer Hard-Gated Action Bar
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(allGatesPassed ? p.mint : (checking || store.readingEnvironment ? p.blue : p.amber))
                        .frame(width: 8, height: 8)
                    Text(allGatesPassed
                         ? "5 项安全门禁已实时核验通过，可安全启动"
                         : (checking || store.readingEnvironment ? "正在实时核验安全条件，请稍候…" : "安全预检未通过，启动按钮已锁定"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(allGatesPassed ? p.mint : p.secondary)
                }

                Spacer()

                Button("取消") {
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
                .tint(allGatesPassed ? p.mint : p.secondary)
                .disabled(!allGatesPassed || executing)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 620)
        .background(p.background)
        .foregroundStyle(p.text)
        .task {
            if store.isFixture {
                if let s = resolvedTargetSlotID {
                    slotCheck = await store.checkSlotPassport(product, slot: s, liveIntel: monitor?.ipIntel.currentReport)
                }
                if activeEvaluation == nil {
                    await runLivePreflightCheck()
                }
            } else {
                // Always run a real-time live preflight probe when opening the launch safety modal!
                await runLivePreflightCheck()
            }
        }
    }

    private func runLivePreflightCheck() async {
        guard !checking else { return }
        checking = true
        actionError = nil
        monitor?.leakChecks.forceRefresh(.dns)
        monitor?.leakChecks.forceRefresh(.webrtc)
        monitor?.ipIntel.queryCurrentExit(force: true)
        _ = await store.detectCurrentEnvironment()
        await store.refreshBackground()
        if let s = resolvedTargetSlotID {
            slotCheck = await store.checkSlotPassport(
                product,
                slot: s,
                liveIntel: monitor?.ipIntel.currentReport
            )
        } else {
            slotCheck = nil
        }
        checking = false
    }

    private func executeApprovedLaunch() async {
        guard allGatesPassed, !executing else { return }
        executing = true
        actionError = nil
        store.dismissMessage()

        switch request {
        case .desktop(let prod):
            let args = GraphLaunchTarget(product: prod).arguments
            await store.perform(args)
            if store.failure {
                actionError = store.message.isEmpty ? store.auditOperationMessage : store.message
                executing = false
            } else {
                monitor?.refresh(manual: true)
                executing = false
                onCompleted()
            }

        case .cli(let prod):
            // Run fresh engine preflight check right before opening terminal so session permit is current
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
            case .failure(let err):
                actionError = err.localizedDescription
                executing = false
            }

        case .switchAndLaunch(let prod, let slot, _):
            if prod == .openAI {
                await store.switchChatGPTAccount(to: slot, launchAfter: true)
            } else {
                await store.perform(["account", "switch", slot, "--apply", "--ack-unverified-version"])
            }
            await store.refreshBackground()
            if store.failure {
                actionError = store.message.isEmpty ? "切换并启动未完成，请核对当前环境状态。" : store.message
                executing = false
            } else {
                monitor?.refresh(manual: true)
                executing = false
                onCompleted()
            }
        }
    }

    private func executeApprovedBrowserLaunch(slot: String) async {
        guard allGatesPassed, !executing else { return }
        executing = true
        actionError = nil
        store.dismissMessage()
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

    // MARK: - 5 Individual Gate Cards

    private var gateRowEgress: some View {
        let eval = activeEvaluation
        let egressGateIDs: Set<String> = ["egress", "ip_history", "timezone", "locale", "ipv6", "language", "location", "browser_location"]
        let egressRow = eval?.rows.first(where: { $0.id == "egress" })
        let blocked = eval?.blocked.contains(where: { egressGateIDs.contains($0) }) == true
        let ipDriftBlocked = eval?.blocked.contains("ip_history") == true
        let locationBlocked = eval?.blocked.contains("location") == true
        let browserLocationRow = eval?.rows.first(where: { $0.id == "browser_location" })
        let browserLocationBlocked = eval?.blocked.contains("browser_location") == true
        let ipText = eval?.egress_reference?.ip ?? egressRow?.current ?? "待采样"
        let ccText = eval?.egress_reference?.country ?? ""
        let summary = eval == nil ? "核验中…" : (blocked ? "存在阻断" : "\(ipText)\(ccText.isEmpty ? "" : " · \(ccText)")")
        let detail: String = {
            if let eval {
                let failedRows = eval.rows.filter { eval.blocked.contains($0.id) && egressGateIDs.contains($0.id) }
                if let first = failedRows.first {
                    return "\(first.name)：\(first.detail)"
                }
                return "出口地区非高危区 · 时区/地区格式/定位关闭/IPv6 与环境设置一致"
            }
            return "正在探测当前代理出口 IP 与本机系统环境对齐状态…"
        }()

        return HStack(spacing: 10) {
            gateStatusIcon(eval == nil ? .loading : (blocked ? .blocked : .ok))
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("① 实测出口 IP 与系统环境对齐").font(WatchTypography.captionStrong)
                    Spacer()
                    if locationBlocked {
                        Button("前往关闭定位…") {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                                NSWorkspace.shared.open(url)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.mini)
                    } else if browserLocationBlocked {
                        Button("复制浏览器定位设置") {
                            let url = browserLocationRow?.settings_url ?? "chrome://settings/content/location"
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(url, forType: .string)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.mini)
                    } else if ipDriftBlocked {
                        Button("核准此新 IP") {
                            Task {
                                _ = await store.confirmBaseline()
                                await store.refreshBackground()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.mini)
                        .disabled(store.busy)
                    }
                    Text(tr(summary))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(blocked ? p.amber : p.mint)
                }
                Text(tr(detail))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(2)
            }
        }
        .padding(10)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(blocked ? p.amber.opacity(0.6) : p.border.opacity(0.6), lineWidth: 1))
    }

    private var gateRowSandbox: some View {
        let eval = activeEvaluation
        let guardBlocked = eval?.blocked.contains("guard") == true
        let guardRow = eval?.rows.first(where: { $0.id == "guard" })
        let ok = eval != nil && !guardBlocked
        return preflightRow(
            title: "② Seatbelt 内核沙箱与受控网关",
            state: eval == nil ? .loading : (ok ? .ok : .blocked),
            summary: eval == nil ? "核验中…" : (ok ? "127.0.0.1:1023 就绪" : "待就绪"),
            detail: guardBlocked
                ? (guardRow?.detail ?? "守护进程或本地受控网关未就绪")
                : "强制代理网关就绪 · 已封死 QUIC/UDP 直连旁路 · 子进程白名单生效"
        )
    }

    private var gateRowTunnelAndRules: some View {
        let eval = activeEvaluation
        let blocked = eval?.blocked.contains(where: { ["proxy", "tun", "routing"].contains($0) }) == true
        let routingRow = eval?.rows.first(where: { $0.id == "routing" })
        let isManaged = monitor?.managedVpn.mode == .managed
        let summary: String = {
            if eval == nil { return "核验中…" }
            if blocked { return "未满足" }
            if isManaged { return "独立内置 VPN 隧道" }
            return routingRow?.current ?? "代理与分流正常"
        }()
        let detail: String = {
            if let eval, blocked {
                let first = eval.rows.first(where: { eval.blocked.contains($0.id) && ["proxy", "tun", "routing"].contains($0.id) })
                return first?.detail ?? "VPN 监听端口或专属分流规则未覆盖"
            }
            return isManaged
                ? "流量经独立内置 VPN 隧道转发，不影响本机其他软件"
                : "代理监听核验通过 · \(product == .claude ? "Anthropic 13 域名" : "OpenAI / ChatGPT 9 域名")分流覆盖"
        }()
        return preflightRow(
            title: "③ VPN 隧道与专属分流规则",
            state: eval == nil ? .loading : (blocked ? .blocked : .ok),
            summary: summary,
            detail: detail
        )
    }

    private var gateRowLeakGuard: some View {
        let eval = activeEvaluation
        let blocked = eval?.blocked.contains(where: { ["dns", "stun"].contains($0) }) == true
        let dnsRow = eval?.rows.first(where: { $0.id == "dns" })
        let stunRow = eval?.rows.first(where: { $0.id == "stun" })
        let detail: String = {
            if blocked {
                return [dnsRow, stunRow].compactMap { r in
                    guard let r, eval?.blocked.contains(r.id) == true else { return nil }
                    return "\(r.name)：\(r.detail)"
                }.joined(separator: " · ")
            }
            return "DNS 递归出口无国内泄漏 · UDP/STUN 与 WebRTC 防漏策略已生效"
        }()
        return preflightRow(
            title: "④ DNS 递归与 WebRTC / STUN 防漏",
            state: eval == nil ? .loading : (blocked ? .blocked : .ok),
            summary: eval == nil ? "核验中…" : (blocked ? "发现风险" : "无泄漏"),
            detail: detail
        )
    }

    private var gateRowAccountAndDevice: some View {
        let state = product == .claude ? store.accounts : store.chatGPTAccounts
        let targetSlotID = resolvedTargetSlotID
        let isFresh: Bool = {
            if case .switchAndLaunch(_, _, let f) = request { return f }
            return false
        }()
        let slotObj = state?.accounts.first(where: { $0.id == targetSlotID })
            ?? state?.accounts.first(where: { $0.profile_state == "active_unarchived" })
        let label = isFresh ? "空白登录环境（新账号）" : (slotObj?.account_label ?? store.manualAccounts[product]?.label ?? "当前本机资料")
        let dev = isFresh ? "启动时生成全新 ID" : (slotObj?.device_id_short.map { "#\($0)" } ?? "独立隔离")
        let slotTag = targetSlotID.map { "槽位 \($0)" } ?? "本机原位"

        if checking || store.readingEnvironment {
            return AnyView(
                preflightRow(
                    title: "⑤ 槽位专属通行证与设备指纹硬隔离",
                    state: .loading,
                    summary: "实时读取中…",
                    detail: "正在实时读取当前出口公网 IP、所属城市与运营商 ASN 并逐项核验槽位 \(slotTag)…"
                )
            )
        }

        if let sc = slotCheck, sc.configured, let pp = sc.slot_passport {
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
            let verifiedBadge = [
                obsIP.isEmpty ? nil : obsIP,
                obsCC.isEmpty ? nil : obsCC,
                obsCity,
                obsASN
            ].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")

            let canAutoSwitchManagedNode = blocked
                && pp.vpn_mode == "managed"
                && (pp.bound_managed_node_id?.isEmpty == false)
                && monitor != nil
            return AnyView(
                HStack(spacing: 10) {
                    gateStatusIcon(blocked ? .blocked : .ok)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text("⑤ 槽位专属通行证与设备指纹硬隔离").font(WatchTypography.captionStrong)
                            Spacer()
                            if canAutoSwitchManagedNode, let nodeID = pp.bound_managed_node_id, let monitor {
                                Button("⚡ 切至绑定节点") {
                                    Task {
                                        await monitor.managedVpn.selectAndActivateNode(id: nodeID)
                                        await runLivePreflightCheck()
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.mini)
                                .disabled(checking || monitor.managedVpn.busy)
                            }
                            if blocked && !missingIP {
                                Button(tr("解除槽位 \(pp.slot) 环境绑定")) {
                                    Task {
                                        _ = await store.unbindSlotPassport(product, slot: pp.slot)
                                        await runLivePreflightCheck()
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                                .disabled(checking || executing || store.busy)
                            }
                            Text(blocked ? tr(missingIP ? "未读到出口 IP" : "专属环境不符") : verifiedBadge)
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(blocked ? p.amber : p.mint)
                        }
                        Text(tr(blocked
                             ? (missingIP ? "尚未读取到当前实测公网 IP，请点击右上角「重新检查」后再启动。" : sc.verdict.summary)
                             : "目标账号：\(label) · \(slotTag) 实测匹配（\(sc.verdict.subnet_note ?? pp.policyShortLabel)）· \(dev) 保险箱已禁读"))
                            .font(WatchTypography.small)
                            .foregroundStyle(blocked ? p.amber : p.secondary)
                            .lineLimit(2)
                    }
                }
                .padding(10)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(blocked ? p.amber.opacity(0.6) : p.border.opacity(0.6), lineWidth: 1))
            )
        }

        let unconfiguredIP = (slotCheck?.observation?.egress_ip ?? activeEvaluation?.egress_reference?.ip ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return AnyView(
            preflightRow(
                title: "⑤ 挂载账号槽位与设备指纹隔离",
                state: .ok,
                summary: unconfiguredIP.isEmpty ? "\(slotTag) · \(dev)" : "\(unconfiguredIP) · \(slotTag) · \(dev)",
                detail: "目标账号：\(label) · Seatbelt 已内核级封锁保险箱与跨产品凭据"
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
                .font(.system(size: 16))
                .foregroundStyle(p.mint)
                .frame(width: 18, height: 18)
        case .blocked:
            Image(systemName: "xmark.octagon.fill")
                .font(.system(size: 16))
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
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(state == .blocked ? p.amber.opacity(0.6) : p.border.opacity(0.6), lineWidth: 1))
    }
}

// MARK: - One-Click 6-Dimension Health Check Sheet (`体检弹窗`)

struct ProductHealthCheckSheet: View {
    let product: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onOpenConfig: () -> Void
    let onClose: () -> Void

    @State private var report: ProductHealthReport?
    @State private var loading = true

    private var productTitle: String { product == .claude ? "Claude" : "ChatGPT / Codex" }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(productTitle) 切号与拦截防线体检")
                        .font(WatchTypography.section)
                    Text("离线核验凭据轮换回写、双端同步、设备指纹隔离、Seatbelt 沙箱网关与断流策略。")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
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
                                    Text("A–D 四卡槽资料完整性与防关联深度自检")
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

                        Text("全局 6 维沙箱网关与拦截防线核验")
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
                                .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }
                .frame(maxHeight: 540)
            } else if loading {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在读取 \(productTitle) 6 维体检报告…")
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
                    Label("打开专属配置…", systemImage: "gearshape")
                }
                .buttonStyle(.bordered)
                Spacer()
                Button("完成") { onClose() }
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
                        .font(WatchTypography.small.weight(.medium))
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
                Text("尚未绑定存档账号，可直接切入登录新号或从外部切换器导入。")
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
                .strokeBorder(audit.status == "fail" ? p.red.opacity(0.55) : p.border.opacity(0.65), lineWidth: 1)
        )
    }

    private func reload() async {
        loading = true
        report = await store.checkProductHealth(product)
        loading = false
    }
}

// MARK: - Product Launch & Interception Config Sheet (`⚙ 专属配置弹窗`)

struct ProductLaunchConfigSheet: View {
    let product: MonitoredProduct
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var managedEntryControl: ManagedEntryControl? = nil
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    let onClose: () -> Void

    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"

    private var productTitle: String { product == .claude ? "Claude" : "ChatGPT / Codex" }
    private var versionsInfo: AIProductVersionsInfo? {
        product == .claude ? store.aiVersions?.claude : store.aiVersions?.chatgpt
    }
    private var policy: AIServicePolicy {
        AIPolicyCatalog.service(for: product)
    }

    private var isStrictForceMode: Bool {
        guard let ipCrit = policy.criteria.first(where: { $0.id == "ip" }),
              let cnCrit = policy.criteria.first(where: { $0.id == "cn" }) else { return false }
        return store.choice(policy.setting(ipCrit)).wrappedValue == "force"
            && store.choice(policy.setting(cnCrit)).wrappedValue == "force"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(productTitle) 启动与防漏专属配置")
                        .font(WatchTypography.section)
                    Text("管理桌面与 CLI 路径、受控终端启动器、Dock 原版图标沙箱自动接管与异常断流策略。")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button("完成") { onClose() }
                    .keyboardShortcut(.cancelAction)
            }

            Divider()

            // 1. Detected Paths
            VStack(alignment: .leading, spacing: 6) {
                Text("客户端与 CLI 路径识别").font(WatchTypography.captionStrong)
                if let info = versionsInfo {
                    pathRow(label: product == .claude ? "Desktop 应用" : "ChatGPT 应用",
                            path: info.desktop.selected_path.isEmpty ? "未检测到安装" : info.desktop.selected_path,
                            version: SwitcherStore.formattedVersion(info.desktop.selected_version, build: info.desktop.selected_build))
                    pathRow(label: product == .claude ? "Claude Code CLI" : "Codex CLI",
                            path: info.standalone_cli.selected_path.isEmpty
                                ? (info.embedded_cli.path.isEmpty ? "未检测到独立 CLI" : info.embedded_cli.path)
                                : info.standalone_cli.selected_path,
                            version: info.standalone_cli.selected_version.isEmpty ? info.embedded_cli.latest : info.standalone_cli.selected_version)
                } else {
                    Text("正在读取路径信息…").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            .padding(12)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))

            // 2. Controlled Terminal Launcher Picker
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("受控 CLI 默认终端应用").font(WatchTypography.captionStrong)
                    Text("从「受控启动 ▾ → 终端启动受控 CLI」通过预检后打开的目标终端。")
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
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))

            // 3. Dock Native Icon Sandbox Auto-Adopt
            if let entryControl = managedEntryControl {
                DockAutoAdoptConfigRow(control: entryControl, product: product, p: p)
            }

            // 4. External Browser & Virtualization Bypass Hard Block (Recommend Reject)
            ExternalBypassProtectionRow(store: store, autoSave: true, p: p)

            // 5. Risk Cutoff Disposition Policy
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("出口跳变 / 中国出口 异常断流处置强度").font(WatchTypography.captionStrong)
                        Text("Seatbelt 网关始终先毫秒级切断 TCP 连接；此处决定是否同时瞬杀客户端进程。")
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                    Spacer()
                    Picker("", selection: Binding(
                        get: { isStrictForceMode ? "force" : "close" },
                        set: { mode in
                            Task {
                                for id in ["ip", "cn", "dns", "webrtc"] {
                                    if let crit = policy.criteria.first(where: { $0.id == id }) {
                                        store.choice(policy.setting(crit)).wrappedValue = mode
                                    }
                                }
                                await store.save()
                                await store.refreshBackground()
                            }
                        }
                    )) {
                        Text(tr("立即强杀 (SIGKILL · 最严)")).tag("force")
                        Text(tr("正常退出 (SIGTERM · 保草稿)")).tag("close")
                    }
                    .pickerStyle(.menu)
                    .frame(width: 205)
                    .disabled(store.busy)
                }
            }
            .padding(12)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
        }
        .padding(20)
        .frame(width: 600)
        .background(p.background)
        .foregroundStyle(p.text)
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

private struct DockAutoAdoptConfigRow: View {
    @ObservedObject var control: ManagedEntryControl
    let product: MonitoredProduct
    let p: Palette

    var body: some View {
        let state = control.state(for: product)
        let configured = state.report?.activation_configured == true
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("Dock 原版图标点击自动进 Seatbelt 沙箱").font(WatchTypography.captionStrong)
                    Badge(text: configured ? "全模式已开启" : "建议开启", color: configured ? p.mint : p.amber)
                }
                Text("开启后，无论外部 VPN 还是内置 VPN，直接点 Dock 原版图标都会在 1s 内自动转入受控网关（127.0.0.1:1023）。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let err = state.errorMessage, !err.isEmpty {
                    Text(tr(err)).font(WatchTypography.small).foregroundStyle(p.amber)
                }
            }
            Spacer()
            if state.busy {
                ProgressView().controlSize(.small)
            }
            Toggle("", isOn: Binding(
                get: { configured },
                set: { want in Task { _ = await control.setEnabled(want, for: product) } }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .disabled(state.busy || state.report == nil)
        }
        .padding(12)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
        .task { await control.refresh(for: product) }
    }
}

struct ExternalBypassProtectionRow: View {
    @ObservedObject var store: SwitcherStore
    var autoSave: Bool = false
    let p: Palette

    @State private var showDisableBypassAlert = false

    private var isBlockingEnabled: Bool {
        store.isOn(Setting.blockExternalBypasses)
    }

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("沙箱外浏览器与虚拟化旁路拦截（推荐拒绝）")
                        .font(WatchTypography.captionStrong)
                    Badge(
                        text: isBlockingEnabled ? "已拦截（安全默认）" : "已放行（高风险）",
                        color: isBlockingEnabled ? p.mint : p.red
                    )
                }
                Text("内核级封禁 lsopen、AppleScript 及 Docker/虚拟机旁路调用，防止受控 AI 唤醒宿主机外部浏览器绕开受控网关暴露真实 IP；网页登录请使用槽位卡片上的「🌐 受控浏览器」。")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle("", isOn: Binding(
                get: { isBlockingEnabled },
                set: { want in
                    if want {
                        store.flag(Setting.blockExternalBypasses).wrappedValue = true
                        if autoSave {
                            Task {
                                await store.save()
                                await store.refreshBackground()
                            }
                        }
                    } else {
                        showDisableBypassAlert = true
                    }
                }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .disabled(store.busy || !store.loaded)
        }
        .padding(12)
        .background(
            isBlockingEnabled ? p.surface : p.red.opacity(0.06),
            in: RoundedRectangle(cornerRadius: 9)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .strokeBorder(isBlockingEnabled ? p.border.opacity(0.6) : p.red.opacity(0.45), lineWidth: 1)
        )
        .alert("风险警告：强烈建议拒绝沙箱外旁路", isPresented: $showDisableBypassAlert) {
            Button("保持拒绝（推荐）", role: .cancel) {}
            Button("知悉风险，仍要允许", role: .destructive) {
                store.flag(Setting.blockExternalBypasses).wrappedValue = false
                if autoSave {
                    Task {
                        await store.save()
                        await store.refreshBackground()
                    }
                }
            }
        } message: {
            Text("关闭后，受控 AI 或内部脚本可唤起宿主机外部浏览器、AppleScript 或外部容器，这些请求将绕开受控网关（尤其在仅开启内置独立 VPN 时会直接暴露本机真实 IP）。建议保持拒绝，并使用槽位卡片上的「🌐 受控浏览器」完成网页登录。")
        }
    }
}

// MARK: - Slot Environment Passport Binding Sheet (`槽位专属 IP 与同城防瞬移绑定单`)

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

    private var productTitle: String { product == .claude ? "Claude" : "ChatGPT / Codex" }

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
    }

    private var collidingSibling: SlotPassportModel? {
        guard let curIP = liveIP, !curIP.isEmpty else { return nil }
        return siblingPassports.first(where: { $0.enabled && $0.bound_ip == curIP })
    }

    private var collidesWithSibling: Bool { collidingSibling != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                BrandLogo(brand: product == .claude ? .claude : .chatgpt, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(productTitle) 槽位 \(slotID) · 绑定专属 IP 与同城环境")
                        .font(WatchTypography.section)
                    Text("绑定后，每次启动此槽位前将强制核验出口 IP、城市、运营商 ASN、VPN 节点与系统时区。")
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

            // Live Current Environment Snapshot Card
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("即将绑定的当前实测环境").font(WatchTypography.captionStrong)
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
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))

            if let colliding = collidingSibling {
                InlineNotice(
                    title: "防串号撞车拦截：与槽位 \(colliding.slot) 出口 IP 重复！",
                    detail: "当前出口 IP（\(liveIP ?? "")）已绑定给槽位 \(colliding.slot)。为杜绝两号共用同一 IP 连坐封号，请先在 VPN 中切换至另一条独立节点，点击右上角「刷新当前出口」后再绑定槽位 \(slotID)。",
                    symbol: "exclamationmark.octagon.fill",
                    tint: p.red,
                    p: p
                )
            }

            // IP Policy Selector (2 Strict Residential Anti-Ban Modes)
            VStack(alignment: .leading, spacing: 8) {
                Text("选择家宽 IP 校验策略").font(WatchTypography.captionStrong)

                policyOptionCard(
                    id: "same_isp_city",
                    title: "真实动态家宽重拨模式（同国家 + 同城市 + 同运营商 ASN · 推荐日本/美国家宽）",
                    detail: "允许家庭光猫重拨后 IP 在同运营商同城池内变化（自动识别 /24、/16 网段）；一旦发生跨城瞬移（如东京跳大阪）或跨运营商/变机房 ASN，立即红牌锁死启动。"
                )

                policyOptionCard(
                    id: "exact_ip",
                    title: "静态独享锁死单 IP 模式（固定静态家宽 / 独享专线）",
                    detail: "要求每次启动前实测公网 IP 与绑定 IP 一字不差，变一位即拦截。"
                )
            }

            if let err = errorText, !err.isEmpty {
                InlineNotice(title: "绑定未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            Divider()

            HStack {
                if let ex = existingPassport, ex.enabled {
                    Button("解除此槽位绑定", role: .destructive) {
                        Task {
                            saving = true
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
                Button("取消") { onClose() }
                    .disabled(saving)
                Button {
                    Task {
                        saving = true
                        errorText = nil
                        switch await store.bindSlotPassport(
                            product,
                            slot: slotID,
                            ipPolicy: ipPolicy,
                            ipIntelReport: liveReport,
                            liveObservation: liveObservation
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
                    Text(saving ? "正在绑定…" : "绑定当前 IP 与环境至槽位 \(slotID)")
                }
                .buttonStyle(.borderedProminent)
                .tint(collidesWithSibling ? p.secondary : p.mint)
                .disabled(saving || collidesWithSibling || (liveIP?.isEmpty != false && !store.isFixture))
            }
        }
        .padding(20)
        .frame(width: 620)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            if let existing = existingPassport {
                ipPolicy = existing.ip_policy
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
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(selected ? p.blue.opacity(0.55) : p.border.opacity(0.6), lineWidth: 1))
            .contentShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
    }
}

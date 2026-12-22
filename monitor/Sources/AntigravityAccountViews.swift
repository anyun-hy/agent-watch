import AppKit
import SwiftUI

// MARK: - Antigravity Vector Brand Mark

struct AntigravityBrandMark: View {
    var size: CGFloat = 20

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size >= 22 ? 6 : 4.5, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.15, green: 0.39, blue: 0.92),
                            Color(red: 0.49, green: 0.23, blue: 0.93)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            Canvas { context, canvasSize in
                let w = canvasSize.width
                let h = canvasSize.height
                var apex = Path()
                apex.move(to: CGPoint(x: w * 0.50, y: h * 0.20))
                apex.addLine(to: CGPoint(x: w * 0.22, y: h * 0.78))
                apex.addLine(to: CGPoint(x: w * 0.36, y: h * 0.78))
                apex.addLine(to: CGPoint(x: w * 0.50, y: h * 0.47))
                apex.addLine(to: CGPoint(x: w * 0.64, y: h * 0.78))
                apex.addLine(to: CGPoint(x: w * 0.78, y: h * 0.78))
                apex.closeSubpath()
                context.fill(apex, with: .color(.white))
            }
        }
        .frame(width: size, height: size)
        .accessibilityLabel(tr("Antigravity 标识"))
    }
}

// MARK: - Antigravity Workspace Panel (Dynamic Multi-Account Grid + Three-Client Launch Dialog)

struct AntigravityAccountPanel: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    var onFinishedSwitch: (() -> Void)? = nil

    @AppStorage("dismissedCockpitAntigravityImportBanner") private var dismissedCockpitBanner = false
    @State private var searchQuery = ""
    @State private var savingCurrent = false
    @State private var importingCockpit = false
    @State private var refreshing = false
    @State private var launchDialogAccount: AntigravityAccountItem?
    @State private var passportBindAccount: AntigravityAccountItem?
    @State private var noteEditAccount: AntigravityAccountItem?
    @State private var confirmDeleteAccount: AntigravityAccountItem?
    @State private var showTokenImportSheet = false
    @State private var showHealthSheet = false
    @State private var localNotice: String?

    private var state: AntigravityAccountState? {
        store.antigravityAccounts
    }

    private var filteredAccounts: [AntigravityAccountItem] {
        guard let all = state?.accounts else { return [] }
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return all }
        return all.filter { item in
            item.email.lowercased().contains(q)
                || (item.name?.lowercased().contains(q) == true)
                || (item.notes?.lowercased().contains(q) == true)
                || item.plan_type.lowercased().contains(q)
                || item.device_id_short.lowercased().contains(q)
        }
    }

    private var shouldShowCockpitImportBanner: Bool {
        guard !dismissedCockpitBanner, let info = state?.cockpit_import, info.available else {
            return false
        }
        let existingCount = state?.accounts.count ?? 0
        return existingCount < info.count
    }

    var body: some View {
        Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 11) {
                contextToolbar

                if let feedback = localNotice ?? (store.antigravityFeedback.isEmpty ? nil : store.antigravityFeedback) {
                    HStack(spacing: 7) {
                        Image(systemName: "info.circle.fill")
                            .font(.system(size: 11.5))
                            .foregroundStyle(p.blue)
                        Text(tr(feedback))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.text)
                            .lineLimit(2)
                            .textSelection(.enabled)
                        Spacer()
                        Button {
                            localNotice = nil
                            store.antigravityFeedback = ""
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(p.secondary)
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                }

                if shouldShowCockpitImportBanner, let info = state?.cockpit_import {
                    cockpitImportBanner(info)
                }

                if let unassigned = state?.active_unassigned {
                    unassignedLiveBanner(unassigned)
                }

                cardsGrid
            }
        }
        .task {
            await store.refreshAntigravityAccounts()
        }
        .sheet(item: $launchDialogAccount) { account in
            AntigravityClientLaunchSheet(
                account: account,
                store: store,
                monitor: monitor,
                p: p,
                onCompleted: { switched in
                    launchDialogAccount = nil
                    if switched { onFinishedSwitch?() }
                },
                onClose: { launchDialogAccount = nil }
            )
            .watchDisplayEnvironment()
        }
        .sheet(item: $passportBindAccount) { account in
            AntigravityPassportBindSheet(
                account: account,
                store: store,
                monitor: monitor,
                p: p,
                onClose: { passportBindAccount = nil }
            )
            .watchDisplayEnvironment()
        }
        .sheet(item: $noteEditAccount) { account in
            AntigravityNoteEditSheet(
                account: account,
                store: store,
                p: p,
                onClose: { noteEditAccount = nil }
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
        .sheet(isPresented: $showHealthSheet) {
            AntigravityHealthSheet(
                store: store,
                p: p,
                onClose: { showHealthSheet = false }
            )
            .watchDisplayEnvironment()
        }
        .alert(
            tr("从保险箱移除 \(confirmDeleteAccount?.email ?? "")？"),
            isPresented: Binding(
                get: { confirmDeleteAccount != nil },
                set: { if !$0 { confirmDeleteAccount = nil } }
            )
        ) {
            Button("取消", role: .cancel) { confirmDeleteAccount = nil }
            if let target = confirmDeleteAccount {
                Button("移除账号", role: .destructive) {
                    confirmDeleteAccount = nil
                    Task {
                        _ = await store.unbindAntigravityAccount(accountID: target.id)
                    }
                }
            }
        } message: {
            Text(tr("将删除该账号在 Agent Watch 保险箱内的加密存档、独立 CLI 容器令牌及专属环境护照绑定；不会强制关闭正在运行的客户端。"))
        }
    }

    // MARK: - Tier 2 Dedicated Toolbar (Shows Real Detected Status of All 3 Clients)

    private var contextToolbar: some View {
        HStack(alignment: .center, spacing: 7) {
            clientStatusCapsule(kind: "antigravity", fallback: "Antigravity")
            clientStatusCapsule(kind: "antigravity_ide", fallback: "Antigravity IDE")
            clientStatusCapsule(kind: "cli", fallback: "agy CLI")

            Spacer(minLength: 6)

            HStack(spacing: 5) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11))
                    .foregroundStyle(p.secondary)
                TextField(tr("搜索邮箱 / 备注…"), text: $searchQuery)
                    .textFieldStyle(.plain)
                    .font(WatchTypography.small)
                    .frame(width: 132)
                if !searchQuery.isEmpty {
                    Button {
                        searchQuery = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 10.5))
                            .foregroundStyle(p.tertiary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(p.border.opacity(0.65), lineWidth: 1))

            Button {
                Task {
                    savingCurrent = true
                    _ = await store.saveCurrentAntigravityAccount()
                    savingCurrent = false
                }
            } label: {
                HStack(spacing: 4) {
                    if savingCurrent {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "plus.circle")
                            .font(.system(size: 11, weight: .medium))
                    }
                    Text(tr("保存当前登录"))
                        .font(WatchTypography.captionStrong)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(savingCurrent || store.busy)
            .help(tr("读取并加密归档本机当前已登录的 Google / Antigravity 凭据与设备指纹"))

            Button {
                Task {
                    refreshing = true
                    await store.readAntigravityAccounts()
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
            .disabled(refreshing)
            .help(tr("静默核对 ~/.gemini 与 Antigravity IDE state.vscdb（零钥匙串弹窗）"))

            Button {
                showHealthSheet = true
            } label: {
                Label("体检", systemImage: "checkmark.shield")
                    .font(WatchTypography.captionStrong)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help(tr("核验 Antigravity、Antigravity IDE、agy CLI 与账号级独立设备指纹状态"))
        }
    }

    private func clientStatusCapsule(kind: String, fallback: String) -> some View {
        let info = state?.clientInfo(kind)
        let installed = info?.installed == true
        let ver = info?.version?.trimmingCharacters(in: .whitespacesAndNewlines)
        let text: String = {
            if installed {
                if let ver, !ver.isEmpty { return "\(fallback) \(ver)" }
                return "\(fallback) 已装"
            }
            return "\(fallback) 未装"
        }()
        let tint: Color = (info?.running == true) ? p.mint : (installed ? p.secondary : p.tertiary)
        return HStack(spacing: 4.5) {
            Circle()
                .fill(info?.running == true ? p.mint : (installed ? p.blue.opacity(0.75) : p.tertiary.opacity(0.5)))
                .frame(width: 5.5, height: 5.5)
            Text(tr(text))
                .font(WatchTypography.monoMicro)
                .foregroundStyle(tint)
                .lineLimit(1)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3.5)
        .background(p.elevated.opacity(0.75), in: RoundedRectangle(cornerRadius: 6))
        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(p.border.opacity(0.55), lineWidth: 1))
        .help(info?.resolved_path ?? fallback)
    }

    private func cockpitImportBanner(_ info: AntigravityCockpitImportInfo) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "tray.and.arrow.down.fill")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(p.blue)
            VStack(alignment: .leading, spacing: 2) {
                Text(tr("检测到本机 Cockpit Tools 存有 \(info.count) 个已加密 Antigravity 账号"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Text(tr("本地只读解密迁入 Agent Watch 保险箱，原样保留各账号已绑定的 serviceMachineId / machineId 设备指纹与 OAuth 权限范围，不修改原软件目录。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 6)
            Button {
                Task {
                    importingCockpit = true
                    let res = await store.importAntigravityFromCockpit()
                    importingCockpit = false
                    if case .success = res {
                        dismissedCockpitBanner = true
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    if importingCockpit { ProgressView().controlSize(.mini) }
                    Text(tr(importingCockpit ? "导入中…" : "一键无损导入全部账号"))
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(p.blue)
            .controlSize(.small)
            .disabled(importingCockpit)

            Button {
                dismissedCockpitBanner = true
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10.5))
                    .foregroundStyle(p.secondary)
            }
            .buttonStyle(.borderless)
        }
        .padding(10)
        .background(p.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.blue.opacity(0.28), lineWidth: 1))
    }

    private func unassignedLiveBanner(_ unassigned: AntigravityUnassignedInfo) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "person.crop.circle.badge.exclamationmark")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(p.amber)
            VStack(alignment: .leading, spacing: 2) {
                Text(tr("检测到本机已登录尚未归档的 Antigravity 账号：\(unassigned.email)"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Text(tr("建议先点击右侧按钮将其归档入库，切往其他账号时即可随时无损切回且不丢设备指纹。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            Spacer(minLength: 6)
            Button {
                Task {
                    savingCurrent = true
                    _ = await store.saveCurrentAntigravityAccount()
                    savingCurrent = false
                }
            } label: {
                Text(tr(savingCurrent ? "保存中…" : "归档当前账号"))
            }
            .buttonStyle(.borderedProminent)
            .tint(p.amber)
            .controlSize(.small)
            .disabled(savingCurrent)
        }
        .padding(10)
        .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.amber.opacity(0.32), lineWidth: 1))
    }

    // MARK: - Dynamic 2-Column Account Cards + Trailing Add Card

    private var cardsGrid: some View {
        LazyVGrid(
            columns: [
                GridItem(.flexible(), spacing: 10, alignment: .top),
                GridItem(.flexible(), spacing: 10, alignment: .top)
            ],
            spacing: 10
        ) {
            ForEach(filteredAccounts) { account in
                accountCard(account)
            }
            addNewAccountCard
        }
    }

    private func accountCard(_ account: AntigravityAccountItem) -> some View {
        let isCurrent = account.current
        let isSwitching = store.switchingAntigravityAccountID == account.id
        let planColor: Color = {
            let u = account.plan_type.uppercased()
            if u == "PRO" || u == "ULTRA" { return p.blue }
            if u == "GCP" { return p.amber }
            return p.secondary
        }()

        return VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 7) {
                Text("#\(account.index)")
                    .font(WatchTypography.monoSmall.weight(.bold))
                    .foregroundStyle(isCurrent ? Color.white : p.text)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(isCurrent ? p.mint : p.elevated, in: RoundedRectangle(cornerRadius: 5))

                Text(account.email)
                    .font(WatchTypography.monoSmall.weight(.bold))
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Text(account.plan_type)
                    .font(WatchTypography.monoMicro.weight(.semibold))
                    .foregroundStyle(planColor)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(planColor.opacity(0.12), in: Capsule())

                Spacer(minLength: 4)

                if account.missing_desktop_scope {
                    Badge(text: "桌面端需重授权", color: p.amber)
                }
                Badge(
                    text: isCurrent ? "当前生效" : "已存档",
                    color: isCurrent ? p.mint : p.secondary
                )
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text("machineId: \(account.device_id_short)")
                        .font(WatchTypography.monoMicro)
                        .foregroundStyle(p.secondary)
                    if let proj = account.project_id, !proj.isEmpty {
                        Text("· project: \(proj)")
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                    } else if let notes = account.notes, !notes.isEmpty {
                        Text("· \(notes)")
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                    } else {
                        Text("· \(account.unified_oauth ? "Unified OAuth" : "Personal OAuth")")
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 0)
                }

                HStack(spacing: 6) {
                    if let pp = account.slot_passport, pp.enabled {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 10.5))
                            .foregroundStyle(p.mint)
                        Text(pp.summaryBadgeText)
                            .font(WatchTypography.monoMicro)
                            .foregroundStyle(p.text)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Button(tr("修改")) {
                            passportBindAccount = account
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.blue)

                        Button(tr("解绑")) {
                            Task { _ = await store.unbindAntigravityPassport(accountID: account.id) }
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small)
                        .foregroundStyle(p.amber)
                    } else {
                        Image(systemName: "globe.asia.australia")
                            .font(.system(size: 10.5))
                            .foregroundStyle(p.secondary)
                        Text(tr("环境护照：跟随全局基准（支持多号同节点）"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Button(tr("绑定专属环境")) {
                            passportBindAccount = account
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.blue)
                    }
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .background(isCurrent ? p.surface : p.elevated.opacity(0.65), in: RoundedRectangle(cornerRadius: 7))

            HStack(spacing: 7) {
                Button {
                    launchDialogAccount = account
                } label: {
                    HStack(spacing: 5) {
                        if isSwitching {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: isCurrent ? "play.fill" : "arrow.left.arrow.right")
                                .font(.system(size: 10, weight: .semibold))
                        }
                        Text(tr(isCurrent ? "选择客户端启动…" : "切换 / 选择客户端启动…"))
                            .font(WatchTypography.captionStrong)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(isCurrent ? p.mint : p.blue)
                .controlSize(.small)
                .disabled(isSwitching)

                Spacer(minLength: 4)

                Menu {
                    Button {
                        launchDialogAccount = account
                    } label: {
                        Label(tr("打开「选择客户端」窗口…"), systemImage: "macwindow")
                    }
                    if isCurrent {
                        Button {
                            Task { _ = await store.saveCurrentAntigravityAccount() }
                        } label: {
                            Label(tr("刷新回写本机当前最新 Token"), systemImage: "arrow.triangle.2.circlepath")
                        }
                    }
                    Button {
                        passportBindAccount = account
                    } label: {
                        Label(tr("配置专属防封环境护照…"), systemImage: "lock.shield")
                    }
                    Button {
                        noteEditAccount = account
                    } label: {
                        Label(tr("编辑账号备注…"), systemImage: "square.and.pencil")
                    }
                    Button {
                        copySanitizedDiagnostic(account)
                    } label: {
                        Label(tr("复制脱敏诊断摘要"), systemImage: "doc.on.doc")
                    }
                    Divider()
                    Button(role: .destructive) {
                        confirmDeleteAccount = account
                    } label: {
                        Label(tr("从保险箱移除此账号…"), systemImage: "trash")
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 24, height: 22)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
            }
        }
        .padding(11)
        .background(
            isCurrent ? p.mint.opacity(0.08) : p.surface,
            in: RoundedRectangle(cornerRadius: 10)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(isCurrent ? p.mint.opacity(0.42) : p.border.opacity(0.75), lineWidth: isCurrent ? 1.5 : 1)
        )
    }

    private var addNewAccountCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 7) {
                Text("+")
                    .font(WatchTypography.monoSmall.weight(.bold))
                    .foregroundStyle(p.secondary)
                    .frame(width: 22, height: 22)
                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 5))
                Text(tr("添加或导入 Antigravity 账号"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.secondary)
                Spacer()
                Badge(text: "不限数量", color: p.secondary)
            }

            Text(tr("支持：① 保存本机当前已登录的 Google 账号；② 从本机 Cockpit Tools 一键无损解密导入；③ 粘贴 JSON 或 Refresh Token 批量导入。每个账号自动隔离独立设备指纹。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 9)
                .padding(.vertical, 7)
                .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 7))

            HStack(spacing: 7) {
                Button {
                    Task {
                        savingCurrent = true
                        _ = await store.saveCurrentAntigravityAccount()
                        savingCurrent = false
                    }
                } label: {
                    Label(tr("保存当前登录"), systemImage: "plus")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(savingCurrent)

                Button {
                    showTokenImportSheet = true
                } label: {
                    Label(tr("JSON / Token 导入…"), systemImage: "key.horizontal")
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if state?.cockpit_import.available == true {
                    Button {
                        Task {
                            importingCockpit = true
                            _ = await store.importAntigravityFromCockpit()
                            importingCockpit = false
                        }
                    } label: {
                        Text(tr("导入 Cockpit"))
                            .font(WatchTypography.captionStrong)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(importingCockpit)
                }
            }
        }
        .padding(11)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(p.borderStrong.opacity(0.75), style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        )
    }

    private func copySanitizedDiagnostic(_ account: AntigravityAccountItem) {
        let passportText = account.slot_passport.map { $0.enabled ? $0.summaryBadgeText : "global_baseline" } ?? "global_baseline"
        let text = "[Antigravity #\(account.index)] current=\(account.current) plan=\(account.plan_type) unified=\(account.unified_oauth) missing_desktop_scope=\(account.missing_desktop_scope) fp=\(account.device_id_short) passport=\(passportText)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        localNotice = "已复制账号 #\(account.index) 脱敏诊断摘要至剪贴板。"
    }
}

// MARK: - `选择客户端` Modal (`Antigravity` | `Antigravity IDE` | `Antigravity CLI (agy)`)

struct AntigravityClientLaunchSheet: View {
    let account: AntigravityAccountItem
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    let onCompleted: (Bool) -> Void
    let onClose: () -> Void

    @AppStorage("antigravityPreferredLaunchClient") private var preferredClient = "antigravity_ide"
    @AppStorage("antigravityCliWorkingDir") private var rememberedWorkingDir = ""
    @AppStorage("antigravityCliTerminal") private var rememberedTerminal = "auto"

    @State private var selectedClient: String = "antigravity_ide"
    @State private var ideHotReload = true
    @State private var isolateCli = false
    @State private var workingDir = ""
    @State private var customCommand = ""
    @State private var pathDraft = ""
    @State private var busyAction: String? = nil
    @State private var copiedOnce = false
    @State private var errorMessage: String? = nil
    @State private var passportCheck: SlotPassportCheckResponse? = nil

    private var clientInfo: AntigravityClientInfo? {
        store.antigravityAccounts?.clientInfo(selectedClient)
    }

    private var isCli: Bool { selectedClient == "cli" }
    private var isIsolatedCli: Bool { isCli && isolateCli }

    private var clientDisplayName: String {
        switch selectedClient {
        case "antigravity": return "Antigravity"
        case "antigravity_ide": return "Antigravity IDE"
        default: return "Antigravity CLI (agy)"
        }
    }

    private var stage1GateBadge: (text: String, color: Color) {
        if let pc = passportCheck, pc.configured, !pc.passed {
            return ("专属护照未通过：\(pc.verdict.summary)", p.amber)
        }
        let cc = (monitor?.liveEgress?.country ?? store.currentEnvironment?.egress_reference?.country ?? "").uppercased()
        let ip = monitor?.liveEgress?.ip ?? store.currentEnvironment?.egress_reference?.ip ?? ""
        if cc == "CN" {
            return ("Stage 1 拦截：当前为中国大陆 (CN) 出口", p.red)
        }
        if !ip.isEmpty && !cc.isEmpty {
            return ("✓ Stage 1 环境已核验 (\(cc) · \(ip))", p.mint)
        }
        return ("Stage 1 环境门禁待切号时实时复核", p.secondary)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Header: 选择客户端
            HStack(spacing: 10) {
                AntigravityBrandMark(size: 26)
                Text(tr("选择客户端"))
                    .font(WatchTypography.section)
                    .foregroundStyle(p.text)
                Spacer()
                Button {
                    if busyAction == nil { onClose() }
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 24, height: 24)
                }
                .buttonStyle(.borderless)
                .disabled(busyAction != nil)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 14)

            Divider()

            VStack(alignment: .leading, spacing: 13) {
                // Account + Stage-1 Environment Gate Summary Bar
                HStack(spacing: 8) {
                    Text(tr("账号"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                    Text(account.email)
                        .font(WatchTypography.monoSmall.weight(.bold))
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                    Text(account.plan_type)
                        .font(WatchTypography.monoMicro.weight(.semibold))
                        .foregroundStyle(p.blue)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(p.blue.opacity(0.12), in: Capsule())
                    Spacer(minLength: 4)
                    Text(tr(stage1GateBadge.text))
                        .font(WatchTypography.monoMicro.weight(.semibold))
                        .foregroundStyle(stage1GateBadge.color)
                        .lineLimit(1)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(p.elevated.opacity(0.75), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.7), lineWidth: 1))

                // 3 Distinct Client Tabs: Antigravity | Antigravity IDE | Antigravity CLI (agy)
                HStack(spacing: 6) {
                    clientTabButton(id: "antigravity", title: "Antigravity", symbol: "sparkles")
                    clientTabButton(id: "antigravity_ide", title: "Antigravity IDE", symbol: "curlybraces.square")
                    clientTabButton(id: "cli", title: "Antigravity CLI (agy)", symbol: "terminal")
                }
                .padding(4)
                .background(p.elevated, in: RoundedRectangle(cornerRadius: 9))
                .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.7), lineWidth: 1))

                // Client-Specific Hint & Warnings (Faithful to cockpit-tools AntigravityLaunchDialog.tsx)
                if selectedClient == "antigravity" {
                    Text(tr("仅切号会更新登录凭据，不会重启。已打开的客户端可能仍使用原账号。切换并启动会重新打开客户端。若项目列表为空，请重新打开文件夹。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    if account.missing_desktop_scope {
                        InlineNotice(
                            title: "缺少新版 Antigravity 桌面端 OAuth 权限",
                            detail: "此账号保存的 Google 授权缺少新版 Antigravity 桌面端所需的权限（aicode / flexible-api）。如果客户端自动退出登录，请用 Google 重新授权此账号。",
                            symbol: "exclamationmark.triangle.fill",
                            tint: p.amber,
                            p: p
                        )
                    }
                } else if selectedClient == "antigravity_ide" {
                    Text(tr("Antigravity IDE 2.6 及以上版本的所有实例共用 Google 登录。在这里切号也会同步写入 state.vscdb 与独立 serviceMachineId，并影响其他已打开的实例。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                // Launch Path Selector for the Chosen Client
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text(tr("\(clientDisplayName) 启动路径"))
                            .font(WatchTypography.captionStrong)
                        Spacer()
                        if clientInfo?.is_custom_path == true {
                            Button(tr("恢复自动检测")) {
                                Task {
                                    _ = await store.saveAntigravityClientPath(client: selectedClient, path: nil)
                                    syncPathDraftFromStore()
                                }
                            }
                            .buttonStyle(.borderless)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.blue)
                        }
                    }

                    HStack(spacing: 8) {
                        TextField("", text: $pathDraft)
                            .textFieldStyle(.roundedBorder)
                            .font(WatchTypography.monoSmall)
                            .disabled(busyAction != nil)

                        Button {
                            chooseClientExecutable()
                        } label: {
                            Label(tr("选择"), systemImage: "folder")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.regular)
                        .disabled(busyAction != nil)
                    }

                    Text(tr(clientPathCaption))
                        .font(WatchTypography.small)
                        .foregroundStyle(clientInfo?.installed == false ? p.amber : p.secondary)
                }

                if selectedClient == "antigravity_ide" {
                    Toggle(isOn: $ideHotReload) {
                        Text(tr("「仅切号」时联动重载后台 agy --hub 子服务（免关 IDE 窗口）"))
                            .font(WatchTypography.small)
                    }
                    .controlSize(.small)
                    .disabled(busyAction != nil)
                }

                if isCli {
                    cliOptionsSection
                }

                if let err = errorMessage, !err.isEmpty {
                    InlineNotice(
                        title: "操作未完成",
                        detail: err,
                        symbol: "exclamationmark.triangle.fill",
                        tint: p.amber,
                        p: p
                    )
                }
            }
            .padding(18)

            Divider()

            // Footer Actions
            HStack(spacing: 8) {
                Spacer()
                Button(tr("取消")) {
                    onClose()
                }
                .buttonStyle(.bordered)
                .disabled(busyAction != nil)

                if isCli && !isIsolatedCli {
                    Button {
                        Task { await runDialogAction("copy") }
                    } label: {
                        HStack(spacing: 4) {
                            if busyAction == "copy" {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: copiedOnce ? "checkmark" : "doc.on.doc")
                            }
                            Text(tr(copiedOnce ? "已复制命令" : (account.current ? "复制启动命令" : "切换并复制")))
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(busyAction != nil)
                }

                if !isIsolatedCli && !account.current {
                    Button {
                        Task { await runDialogAction("switch") }
                    } label: {
                        HStack(spacing: 4) {
                            if busyAction == "switch" {
                                ProgressView().controlSize(.mini)
                            }
                            Text(tr("仅切号"))
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(busyAction != nil)
                }

                Button {
                    Task { await runDialogAction("launch") }
                } label: {
                    HStack(spacing: 5) {
                        if busyAction == "launch" {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: isCli ? "terminal" : "play.fill")
                        }
                        Text(tr(primaryButtonLabel))
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(p.blue)
                .disabled(busyAction != nil)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 13)
            .background(p.elevated.opacity(0.5))
        }
        .frame(width: 600)
        .onAppear {
            let initClient = ["antigravity", "antigravity_ide", "cli"].contains(preferredClient)
                ? preferredClient
                : "antigravity_ide"
            selectedClient = initClient
            workingDir = rememberedWorkingDir.isEmpty
                ? FileManager.default.homeDirectoryForCurrentUser.path
                : rememberedWorkingDir
            syncPathDraftFromStore()
            Task {
                passportCheck = await store.checkAntigravityPassport(accountID: account.id)
            }
        }
    }

    private var primaryButtonLabel: String {
        if isIsolatedCli {
            return "启动独立 CLI"
        }
        if account.current {
            return isCli ? "在终端启动 agy" : "启动 \(clientDisplayName)"
        }
        return "切换并启动"
    }

    private var clientPathCaption: String {
        guard let info = clientInfo else { return "自动检测" }
        var parts: [String] = [info.is_custom_path ? "自定义路径" : "自动检测"]
        if !info.installed {
            parts.append("未找到可执行文件，请点击右侧「选择」指定路径")
            return parts.joined(separator: " · ")
        }
        if let v = info.version, !v.isEmpty {
            parts.append("版本 \(v)")
        }
        if selectedClient == "antigravity_ide" {
            parts.append(info.initialized ? "state.vscdb 已初始化" : "首次使用建议先启动一次完成初始化")
        }
        if info.running {
            parts.append("当前运行中")
        }
        return parts.joined(separator: " · ")
    }

    private func clientTabButton(id: String, title: String, symbol: String) -> some View {
        let active = selectedClient == id
        return Button {
            guard selectedClient != id, busyAction == nil else { return }
            selectedClient = id
            preferredClient = id
            errorMessage = nil
            copiedOnce = false
            syncPathDraftFromStore()
        } label: {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.system(size: 11.5, weight: .semibold))
                Text(tr(title))
                    .font(active ? WatchTypography.captionStrong : WatchTypography.caption)
                    .lineLimit(1)
            }
            .foregroundStyle(active ? p.blue : p.secondary)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 7)
            .background(active ? p.surface : Color.clear, in: RoundedRectangle(cornerRadius: 7))
            .overlay(
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(active ? p.borderStrong.opacity(0.8) : Color.clear, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
    }

    private var cliOptionsSection: some View {
        VStack(alignment: .leading, spacing: 9) {
            Toggle(isOn: $isolateCli) {
                Text(tr("为 CLI 使用独立登录（不改变 Antigravity / Antigravity IDE 当前账号）"))
                    .font(WatchTypography.captionStrong)
            }
            .controlSize(.small)
            .disabled(busyAction != nil)

            Text(tr(isolateCli
                 ? "独立模式：在 0700 独立 HOME / GEMINI_HOME 隔离容器启动此账号的 agy 终端，不会覆盖桌面端与 IDE 当前正在使用的账号。"
                 : "共享模式：切换本机共享 CLI 与桌面凭据后，在所选终端运行 agy。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("工作目录"))
                        .font(WatchTypography.small.weight(.semibold))
                    HStack(spacing: 6) {
                        TextField("~/...", text: $workingDir)
                            .textFieldStyle(.roundedBorder)
                            .font(WatchTypography.monoSmall)
                        Button {
                            chooseWorkingDirectory()
                        } label: {
                            Image(systemName: "folder")
                        }
                        .buttonStyle(.bordered)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("启动终端"))
                        .font(WatchTypography.small.weight(.semibold))
                    Picker("", selection: $rememberedTerminal) {
                        Text(tr("自动 (Terminal.app)")).tag("auto")
                        Text("iTerm2").tag("iterm2")
                        Text("Ghostty").tag("ghostty")
                    }
                    .labelsHidden()
                    .frame(width: 155)
                }
            }

            if !isolateCli {
                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("自定义启动命令（可选）"))
                        .font(WatchTypography.small.weight(.semibold))
                    TextField("agy", text: $customCommand)
                        .textFieldStyle(.roundedBorder)
                        .font(WatchTypography.monoSmall)
                }
            }
        }
        .padding(11)
        .background(p.elevated.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
    }

    private func syncPathDraftFromStore() {
        pathDraft = store.antigravityAccounts?.clientInfo(selectedClient)?.resolved_path ?? ""
    }

    private func chooseClientExecutable() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        if panel.runModal() == .OK, let url = panel.url {
            pathDraft = url.path
            Task {
                _ = await store.saveAntigravityClientPath(client: selectedClient, path: url.path)
                syncPathDraftFromStore()
            }
        }
    }

    private func chooseWorkingDirectory() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if !workingDir.isEmpty {
            panel.directoryURL = URL(fileURLWithPath: workingDir)
        }
        if panel.runModal() == .OK, let url = panel.url {
            workingDir = url.path
            rememberedWorkingDir = url.path
        }
    }

    private func runDialogAction(_ action: String) async {
        guard busyAction == nil else { return }
        busyAction = action
        errorMessage = nil
        copiedOnce = false
        defer { busyAction = nil }

        if isCli && !workingDir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            rememberedWorkingDir = workingDir.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        let trimmedPath = pathDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let customOverride: String? = {
            let currentResolved = clientInfo?.resolved_path ?? ""
            if !trimmedPath.isEmpty && trimmedPath != currentResolved {
                return trimmedPath
            }
            return nil
        }()

        let res = await store.switchOrLaunchAntigravity(
            accountID: account.id,
            client: selectedClient,
            launch: action == "launch",
            hotReload: selectedClient == "antigravity_ide" && ideHotReload,
            isolatedCLI: isIsolatedCli,
            copyOnly: action == "copy",
            workingDir: isCli ? workingDir : nil,
            terminal: isCli ? rememberedTerminal : nil,
            customCommand: (isCli && !isIsolatedCli) ? customCommand : nil,
            clientPath: customOverride
        )

        switch res {
        case .success(let (_, copied)):
            if action == "copy", let cmd = copied {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(cmd, forType: .string)
                copiedOnce = true
                return
            }
            onCompleted(!isIsolatedCli)
        case .failure(let err):
            errorMessage = err.localizedDescription
        }
    }
}

// MARK: - Antigravity Dedicated Environment Passport Sheet

struct AntigravityPassportBindSheet: View {
    let account: AntigravityAccountItem
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette
    let onClose: () -> Void

    @State private var ipPolicy: String = "same_isp_city"
    @State private var saving = false
    @State private var refreshing = false
    @State private var errorText: String?
    @State private var liveObservation: LiveSlotObservationModel?

    private var liveIP: String? {
        liveObservation?.egress_ip ?? store.currentEnvironment?.egress_reference?.ip
    }
    private var liveCountry: String? {
        liveObservation?.egress_country
            ?? store.currentEnvironment?.egress_reference?.country
            ?? store.currentEnvironment?.display_facts?.online?.geo?.country
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                AntigravityBrandMark(size: 24)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("Antigravity #\(account.index) (\(account.email)) · 绑定专属环境护照"))
                        .font(WatchTypography.section)
                    Text(tr("绑定后，切换或启动此账号前强制核验出口国家、城市、运营商 ASN 与系统时区（支持多个账号共用同一优质节点）。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
                Button {
                    Task {
                        refreshing = true
                        errorText = nil
                        _ = await store.detectCurrentEnvironment()
                        let resp = await store.checkAntigravityPassport(accountID: account.id)
                        liveObservation = resp?.observation
                        refreshing = false
                    }
                } label: {
                    Label(tr(refreshing ? "采集中…" : "刷新当前出口"), systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(refreshing || saving)
            }

            Divider()

            HStack(spacing: 12) {
                passportFact(title: "当前出口公网 IP", value: liveIP ?? "自动读取")
                passportFact(title: "国家 / 地区", value: liveCountry ?? "--")
                passportFact(title: "运营商 ASN", value: liveObservation?.egress_asn ?? "自动读取")
                passportFact(title: "系统时区", value: TimeZone.current.identifier)
            }
            .padding(11)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.65), lineWidth: 1))

            Picker(tr("IP 校验策略"), selection: $ipPolicy) {
                Text(tr("真实动态家宽重拨（同国家 + 同城市 + 同运营商 ASN · 推荐）")).tag("same_isp_city")
                Text(tr("静态独享锁死单 IP（要求公网 IP 完全不变）")).tag("exact_ip")
            }
            .pickerStyle(.radioGroup)

            if let err = errorText, !err.isEmpty {
                InlineNotice(title: "绑定未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            Divider()

            HStack {
                if account.slot_passport?.enabled == true {
                    Button(tr("解除专属环境绑定"), role: .destructive) {
                        Task {
                            saving = true
                            _ = await store.unbindAntigravityPassport(accountID: account.id)
                            saving = false
                            onClose()
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(saving)
                }
                Spacer()
                Button(tr("取消")) { onClose() }
                    .buttonStyle(.bordered)
                    .disabled(saving)
                Button {
                    Task {
                        saving = true
                        errorText = nil
                        let res = await store.bindAntigravityPassport(
                            accountID: account.id,
                            ipPolicy: ipPolicy,
                            ipIntelReport: monitor?.ipIntel.currentReport,
                            liveObservation: liveObservation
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
                    Text(tr(saving ? "保存中…" : "绑定当前出口为此号专属护照"))
                }
                .buttonStyle(.borderedProminent)
                .tint(p.blue)
                .disabled(saving)
            }
        }
        .padding(18)
        .frame(width: 560)
        .onAppear {
            if let ex = account.slot_passport, ex.enabled {
                ipPolicy = ex.ip_policy
            }
            Task {
                let resp = await store.checkAntigravityPassport(accountID: account.id)
                liveObservation = resp?.observation
            }
        }
    }

    private func passportFact(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(tr(title))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Text(value)
                .font(WatchTypography.monoSmall.weight(.semibold))
                .foregroundStyle(p.text)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Antigravity Token / JSON Import Sheet, Note Edit Sheet & Health Sheet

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
            HStack {
                AntigravityBrandMark(size: 22)
                Text(tr("粘贴 JSON 或 Refresh Token 导入 Antigravity 账号"))
                    .font(WatchTypography.section)
                Spacer()
            }
            Text(tr("支持粘贴单条/数组导出的账号 JSON（含 email 与 refresh_token），或直接粘贴 1// 开头的 Google OAuth Refresh Token。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)

            TextEditor(text: $rawJSON)
                .font(WatchTypography.monoSmall)
                .frame(height: 150)
                .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(p.border, lineWidth: 1))

            HStack(spacing: 10) {
                TextField(tr("邮箱（仅粘贴裸 1// Token 时必填）"), text: $fallbackEmail)
                    .textFieldStyle(.roundedBorder)
                TextField(tr("账号备注（可选）"), text: $notes)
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
                    Text(tr(importing ? "正在导入…" : "加密导入保险箱"))
                }
                .buttonStyle(.borderedProminent)
                .tint(p.blue)
                .disabled(importing || rawJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(18)
        .frame(width: 540)
    }
}

struct AntigravityNoteEditSheet: View {
    let account: AntigravityAccountItem
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @State private var notes = ""
    @State private var saving = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("编辑账号备注 · \(account.email)"))
                .font(WatchTypography.section)
            TextField(tr("输入用途备注（例如：主力开发号 / 企业 GCP 号）"), text: $notes)
                .textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button(tr("取消")) { onClose() }
                    .buttonStyle(.bordered)
                Button(tr(saving ? "保存中…" : "保存")) {
                    Task {
                        saving = true
                        _ = await store.updateAntigravityAccountNotes(accountID: account.id, notes: notes)
                        saving = false
                        onClose()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(saving)
            }
        }
        .padding(18)
        .frame(width: 420)
        .onAppear { notes = account.notes ?? "" }
    }
}

struct AntigravityHealthSheet: View {
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @State private var report: ProductHealthReport?
    @State private var loading = true

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                AntigravityBrandMark(size: 22)
                Text(tr("Antigravity 三端凭据与独立指纹六维体检"))
                    .font(WatchTypography.section)
                Spacer()
                Button(tr("关闭")) { onClose() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
            Divider()
            if loading {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(tr("正在核验三端安装路径、state.vscdb 与独立指纹隔离状态…"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                .padding(.vertical, 20)
            } else if let report {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(report.checks) { item in
                        HStack(alignment: .top, spacing: 9) {
                            Image(systemName: item.status == "ok" ? "checkmark.circle.fill" : "info.circle.fill")
                                .foregroundStyle(item.status == "ok" ? p.mint : p.blue)
                                .padding(.top, 2)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(tr(item.title))
                                        .font(WatchTypography.captionStrong)
                                    Spacer()
                                    Text(tr(item.summary))
                                        .font(WatchTypography.monoMicro)
                                        .foregroundStyle(item.status == "ok" ? p.mint : p.secondary)
                                }
                                Text(tr(item.detail))
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(9)
                        .background(p.elevated.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
        }
        .padding(18)
        .frame(width: 540)
        .task {
            report = await store.checkAntigravityHealth()
            loading = false
        }
    }
}

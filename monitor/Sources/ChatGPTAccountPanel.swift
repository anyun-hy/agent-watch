import AppKit
import SwiftUI

// MARK: - Engineer Platform Switcher State & Top Segmented Bar

enum AccountsWorkspacePlatformTab: String, CaseIterable, Identifiable {
    case claude = "claude"
    case chatgpt = "chatgpt"
    case antigravity = "antigravity"

    var id: String { rawValue }

    static func resolved(_ raw: String) -> AccountsWorkspacePlatformTab {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "chatgpt", "gpt", "openai":
            return .chatgpt
        case "antigravity", "agy":
            return .antigravity
        default:
            return .claude
        }
    }
}

struct AccountsPlatformSwitcherBar: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var platformRailNamespace
    @AppStorage("accountsWorkspacePlatformTab") private var rawTab = "claude"
    @State private var activation = 0

    private var activeTab: AccountsWorkspacePlatformTab {
        AccountsWorkspacePlatformTab.resolved(rawTab)
    }

    private func slotMetaAndBadge(for product: MonitoredProduct) -> (meta: String, badgeText: String, badgeColor: Color) {
        let state = product == .claude ? store.accounts : store.chatGPTAccounts
        let storedCount = state?.accounts.filter {
            $0.stored == true || $0.saved == true
        }.count ?? 0
        let countText = "\(storedCount) 个账号"
        if product == .claude, state?.legacy_conflict != nil {
            return ("跨工具切换 · 待同步", "待同步", p.amber)
        }
        if let unassigned = state?.active_unassigned {
            return (unassigned.account_label ?? "新号待归槽", "待归槽", p.amber)
        }
        if let slot = state?.effectiveCurrentSlot {
            let slotObj = state?.accounts.first(where: { $0.id == slot })
            let label = slotObj?.account_label ?? "已绑定"
            if slotObj?.login_state == "token_expired" {
                return ("槽位 \(slot) · 需重登", "需重登", p.amber)
            }
            return ("槽位 \(slot) · \(label)", countText, p.secondary)
        }
        if let unarch = state?.accounts.first(where: { $0.profile_state == "active_unarchived" }) {
            return (unarch.account_label ?? "本机已登录 · 待存槽", "待存槽", p.amber)
        }
        return ("槽位待命", countText, p.secondary)
    }

    private var antigravityMetaAndBadge: (meta: String, badgeText: String, badgeColor: Color) {
        let state = store.antigravityAccounts
        let count = state?.accounts.count ?? 0
        let countText = "\(count) 个账号"
        if let un = state?.active_unassigned {
            return ("新号待归槽 · \(un.email)", "待归槽", p.amber)
        }
        if let active = state?.activeAccount {
            return ("槽位 \(active.slotLetter) · \(active.email)", countText, p.secondary)
        }
        if let importInfo = state?.cockpit_import, importInfo.available, count == 0 {
            return ("可导入 Cockpit \(importInfo.count) 个账号", "可导入", p.secondary)
        }
        return ("槽位待命", countText, p.secondary)
    }

    var body: some View {
        let claudeInfo = slotMetaAndBadge(for: .claude)
        let codexInfo = slotMetaAndBadge(for: .openAI)
        let agyInfo = antigravityMetaAndBadge
        let extraAgents = store.policyMatrix.agents.filter {
            $0.monitoredProduct == nil
        }

        HStack(spacing: 8) {
            platformRailCard(
                tabId: AccountsWorkspacePlatformTab.claude.rawValue,
                title: "Claude",
                meta: claudeInfo.meta,
                badgeText: claudeInfo.badgeText,
                badgeColor: claudeInfo.badgeColor
            ) {
                BrandLogo(brand: .claude, size: 18)
            }

            platformRailCard(
                tabId: AccountsWorkspacePlatformTab.chatgpt.rawValue,
                title: "ChatGPT / Codex",
                meta: codexInfo.meta,
                badgeText: codexInfo.badgeText,
                badgeColor: codexInfo.badgeColor
            ) {
                BrandLogo(brand: .chatgpt, size: 18)
            }

            platformRailCard(
                tabId: AccountsWorkspacePlatformTab.antigravity.rawValue,
                title: "Antigravity",
                meta: agyInfo.meta,
                badgeText: agyInfo.badgeText,
                badgeColor: agyInfo.badgeColor
            ) {
                BrandLogo(brand: .antigravity, size: 18)
            }

            ForEach(extraAgents) { extra in
                let dynState = store.dynamicAgentAccounts[extra.agent_id]
                let storedCount = dynState?.slots.count ?? 0
                let dynMeta: String = {
                    if !extra.supports_accounts {
                        return extra.agent_id
                    }
                    if dynState?.recovery_required == true {
                        return "事务待恢复"
                    }
                    if let sel = dynState?.selected_slot {
                        let email = dynState?.slots.first(where: { $0.slot_id == sel })?.email ?? sel
                        return "槽位 \(sel) · \(email)"
                    }
                    return "槽位待命"
                }()
                let dynBadge: String = extra.supports_accounts ? "\(storedCount) 个账号" : extra.agent_id
                let dynColor: Color = dynState?.recovery_required == true ? p.amber : p.secondary
                platformRailCard(
                    tabId: extra.agent_id,
                    title: extra.display_name,
                    meta: dynMeta,
                    badgeText: dynBadge,
                    badgeColor: dynColor
                ) {
                    Image(systemName: "terminal")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(p.secondary)
                }
            }
        }
        .padding(5)
        .background(p.elevated, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(p.border, lineWidth: 0.6)
        )
        .task(id: activation) {
            if store.chatGPTAccounts != nil && store.antigravityAccounts != nil {
                try? await Task.sleep(nanoseconds: 200_000_000)
                guard !Task.isCancelled else { return }
            }
            async let chatgpt: Void = store.refreshChatGPTAccounts(maxAge: 10.0)
            async let antigravity: Void = store.refreshAntigravityAccounts(maxAge: 10.0)
            _ = await (chatgpt, antigravity)
        }
        .onChange(of: store.loaded) { _, isLoaded in
            if isLoaded {
                Task {
                    async let chatgpt: Void = store.refreshChatGPTAccounts(maxAge: 10.0)
                    async let antigravity: Void = store.refreshAntigravityAccounts(maxAge: 10.0)
                    _ = await (chatgpt, antigravity)
                }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            activation += 1
        }
    }

    private func platformRailCard<Icon: View>(
        tabId: String,
        title: String,
        meta: String,
        badgeText: String,
        badgeColor: Color,
        @ViewBuilder icon: () -> Icon
    ) -> some View {
        let normalizedRaw = rawTab.trimmingCharacters(in: .whitespacesAndNewlines)
        let selected: Bool = {
            if let builtin = AccountsWorkspacePlatformTab(rawValue: tabId) {
                let isExtraSelected = store.policyMatrix.agents.contains(where: {
                    $0.supports_accounts && $0.monitoredProduct == nil && $0.agent_id == normalizedRaw
                })
                return !isExtraSelected && activeTab == builtin
            }
            return normalizedRaw == tabId
        }()
        return Button {
            guard !selected else { return }
            if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
                withAnimation(anim) {
                    rawTab = tabId
                }
            } else {
                rawTab = tabId
            }
        } label: {
            HStack(spacing: 9) {
                icon()
                VStack(alignment: .leading, spacing: 1.5) {
                    Text(tr(title))
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(selected ? p.text : p.secondary)
                        .lineLimit(1)
                    Text(tr(meta))
                        .font(WatchTypography.small)
                        .monospacedDigit()
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer(minLength: 4)
                Text(tr(badgeText))
                    .font(WatchTypography.smallStrong)
                    .monospacedDigit()
                    .contentTransition(.numericText())
                    .foregroundStyle(badgeColor)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2.5)
                    .background(
                        badgeColor == p.secondary
                            ? (selected ? p.elevated : p.surface.opacity(p.dark ? 0.45 : 0.85))
                            : badgeColor.opacity(0.16),
                        in: Capsule()
                    )
                    .overlay(
                        Capsule()
                            .strokeBorder(
                                badgeColor == p.secondary ? p.border : badgeColor.opacity(0.34),
                                lineWidth: 0.7
                            )
                    )
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                if selected {
                    if !reduceMotion {
                        RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                            .fill(p.surface)
                            .overlay(
                                RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                                    .strokeBorder(p.border, lineWidth: 0.75)
                            )
                            .shadow(color: Color.black.opacity(p.dark ? 0.34 : 0.08), radius: 3, x: 0, y: 1)
                            .matchedGeometryEffect(id: "accountsPlatformRailThumb", in: platformRailNamespace)
                    } else {
                        RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                            .fill(p.surface)
                            .overlay(
                                RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                                    .strokeBorder(p.border, lineWidth: 0.75)
                            )
                            .shadow(color: Color.black.opacity(p.dark ? 0.34 : 0.08), radius: 3, x: 0, y: 1)
                    }
                }
            }
            .contentShape(RoundedRectangle(cornerRadius: 8.5, style: .continuous))
        }
        .buttonStyle(WatchPressButtonStyle())
    }
}

// MARK: - Dedicated ChatGPT / Codex 4-Slot Panel (100% SwitcherPage-Compatible)

struct ChatGPTAccountPanel: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var presence: WorkspaceDesktopPresence? = nil
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    var onOpenProtectionSettings: (() -> Void)? = nil
    var onFinishedSwitch: (() -> Void)? = nil
    var embeddedInWorkspace: Bool = true

    var body: some View {
        UnifiedProductAccountCard(
            product: .openAI,
            store: store,
            monitor: monitor,
            presence: presence,
            p: p,
            onConfirmPrune: onConfirmPrune,
            onOpenProtectionSettings: onOpenProtectionSettings,
            onFinishedSwitch: onFinishedSwitch,
            embeddedInWorkspace: embeddedInWorkspace
        )
    }
}

// MARK: - Compact Inline Monospace Version Pill (`Desktop x.y · CLI z.w`)

struct ProductVersionInlinePill: View {
    let product: MonitoredProduct
    let info: AIProductVersionsInfo?
    var fallbackDesktopVersion: String? = nil
    let pruneMessage: String
    let disabled: Bool
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil

    @State private var showPopover = false

    private var desktopShort: String {
        if let info {
            let v = info.desktop.selected_version.trimmingCharacters(in: .whitespacesAndNewlines)
            if !v.isEmpty { return v }
            if info.desktop.installs.isEmpty { return tr("未装") }
        }
        if let fb = fallbackDesktopVersion?.trimmingCharacters(in: .whitespacesAndNewlines), !fb.isEmpty {
            return fb
        }
        return "--"
    }

    private var cliShort: String {
        guard let info else { return "--" }
        let standalone = info.standalone_cli.selected_version.trimmingCharacters(in: .whitespacesAndNewlines)
        if !standalone.isEmpty { return standalone }
        let embedded = info.embedded_cli.latest.trimmingCharacters(in: .whitespacesAndNewlines)
        if info.embedded_cli.present {
            return embedded.isEmpty ? tr("内置") : embedded
        }
        if !info.standalone_cli.installs.isEmpty {
            return tr("已装")
        }
        return tr("未装")
    }

    private var needsAttention: Bool {
        guard let info else { return false }
        return info.has_warnings || !info.prunable_versions.isEmpty
    }

    var body: some View {
        Button {
            if info != nil { showPopover.toggle() }
        } label: {
            HStack(spacing: 5) {
                if needsAttention {
                    Circle()
                        .fill(p.amber)
                        .frame(width: 6, height: 6)
                }
                Text("Desktop \(desktopShort) · CLI \(cliShort)")
                    .font(WatchTypography.small)
                    .monospacedDigit()
                    .foregroundStyle(needsAttention ? p.amber : p.secondary)
                    .lineLimit(1)
                if info != nil {
                    Image(systemName: "info.circle")
                        .font(.system(size: 10.5))
                        .foregroundStyle(needsAttention ? p.amber : p.secondary.opacity(0.85))
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(needsAttention ? p.amber.opacity(0.14) : p.elevated, in: RoundedRectangle(cornerRadius: 6.5, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                    .strokeBorder(needsAttention ? p.amber.opacity(0.45) : p.border, lineWidth: needsAttention ? 0.9 : 0.7)
            )
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(needsAttention
              ? tr("检测到多版本副本或可清理的旧版 CLI，点击查看详情并清理")
              : tr("点击查看客户端与 CLI 详细版本与安装路径"))
        .popover(isPresented: $showPopover, arrowEdge: .bottom) {
            if let info {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text(tr(product == .claude ? "Claude 客户端与 CLI 版本详情" : "ChatGPT / Codex 版本详情"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Spacer()
                        Badge(
                            text: needsAttention ? "发现多版本 / 旧版" : "版本正常",
                            color: needsAttention ? p.amber : p.mint
                        )
                    }
                    Divider()
                    ProductVersionsDetailBody(
                        product: product,
                        info: info,
                        pruneMessage: pruneMessage,
                        disabled: disabled,
                        p: p,
                        onConfirmPrune: { targetInfo in
                            showPopover = false
                            onConfirmPrune?(targetInfo)
                        }
                    )
                }
                .padding(14)
                .frame(width: 440, alignment: .leading)
                .watchDisplayEnvironment()
            }
        }
    }
}

// MARK: - Preserved ProductVersionsSection (Backward-Compatible Disclosure & Detail View)

struct ProductVersionsSection: View {
    let product: MonitoredProduct
    let info: AIProductVersionsInfo
    let pruneMessage: String
    let disabled: Bool
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    @State private var expanded = false

    private var needsAttention: Bool { info.has_warnings || !info.prunable_versions.isEmpty }

    var body: some View {
        let desktopVer = SwitcherStore.formattedVersion(info.desktop.selected_version, build: info.desktop.selected_build)
        return VStack(alignment: .leading, spacing: 8) {
            Divider()
            DisclosureGroup(isExpanded: Binding(get: { needsAttention || expanded }, set: { expanded = $0 })) {
                ProductVersionsDetailBody(
                    product: product,
                    info: info,
                    pruneMessage: pruneMessage,
                    disabled: disabled,
                    p: p,
                    onConfirmPrune: onConfirmPrune
                )
                .padding(.top, 8)
            } label: {
                HStack(spacing: 8) {
                    Text(tr("桌面端与 CLI 版本")).font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
                    if !desktopVer.isEmpty {
                        Text("Desktop \(desktopVer)").font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 4)
                    Badge(text: needsAttention ? "发现多版本 / 旧版" : "版本正常",
                          color: needsAttention ? p.amber : p.mint)
                }
            }
            .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        }
    }
}

private struct ProductVersionsDetailBody: View {
    let product: MonitoredProduct
    let info: AIProductVersionsInfo
    let pruneMessage: String
    let disabled: Bool
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil

    private var desktopTitle: String { product == .claude ? "Claude Desktop" : "ChatGPT Desktop" }
    private var embeddedTitle: String { product == .claude ? "Claude 内置 CLI" : "ChatGPT 随包 CLI" }
    private var standaloneTitle: String { product == .claude ? "Claude Code CLI（独立安装）" : "Codex CLI（独立安装）" }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            desktopRow
            embeddedCLIRow
            standaloneCLIRow
            if !info.prunable_versions.isEmpty {
                HStack(alignment: .center, spacing: 10) {
                    Text(tr("可清理旧版本：\(info.prunable_versions.joined(separator: "、"))（约 \(info.prunableMBText)）"))
                        .font(WatchTypography.small).foregroundStyle(p.amber)
                    Spacer(minLength: 4)
                    if let onConfirmPrune {
                        Button(tr("清理旧版本…")) {
                            onConfirmPrune(info)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .controlSize(.small)
                        .disabled(disabled)
                    }
                }
            }
            if !pruneMessage.isEmpty {
                Text(tr(pruneMessage)).font(WatchTypography.caption).foregroundStyle(p.secondary)
                    .textSelection(.enabled)
            }
        }
    }

    private var desktopRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(tr(desktopTitle)).font(WatchTypography.bodyStrong)
                let versionText = SwitcherStore.formattedVersion(info.desktop.selected_version, build: info.desktop.selected_build)
                Text(versionText.isEmpty ? tr(info.desktop.installs.isEmpty ? "未检测到安装" : "版本未确认") : versionText)
                    .font(WatchTypography.mono).foregroundStyle(p.secondary)
                Spacer(minLength: 4)
                if info.desktop.multiple_versions {
                    Badge(text: "\(info.desktop.installs.count) 个副本", color: p.amber)
                } else if !info.desktop.installs.isEmpty {
                    Text(tr("单版本")).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if info.desktop.multiple_versions {
                ForEach(info.desktop.installs) { install in
                    let ver = SwitcherStore.formattedVersion(install.version, build: install.build_version)
                    Text(tr("\(tr(install.selected ? "当前" : "副本")) · \(ver.isEmpty ? tr("版本未知") : ver) · \(install.path)"))
                        .font(WatchTypography.small).foregroundStyle(p.amber).textSelection(.enabled)
                }
            } else if !info.desktop.selected_path.isEmpty {
                Text(info.desktop.selected_path).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).textSelection(.enabled)
            }
            if info.desktop.sandbox_compat_mode {
                Text(tr("已启用受控网络沙盒兼容保护（钥匙串放行 + 高敏目录隔离）。"))
                    .font(WatchTypography.small).foregroundStyle(p.blue)
            }
        }
    }

    private var embeddedCLIRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(tr(embeddedTitle)).font(WatchTypography.bodyStrong)
                if info.embedded_cli.present {
                    Text(info.embedded_cli.latest.isEmpty ? tr("已内置") : info.embedded_cli.latest)
                        .font(WatchTypography.mono).foregroundStyle(p.secondary)
                    if !info.embedded_cli.source_label.isEmpty {
                        Text("· " + tr(info.embedded_cli.source_label))
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                } else {
                    Text(tr("未检测到")).font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if !info.embedded_cli.redundant_versions.isEmpty {
                    Badge(text: "\(info.embedded_cli.redundant_versions.count) 个旧版 · \(info.embedded_cli.redundantMBText)", color: p.amber)
                } else if info.embedded_cli.bundled_in_app && info.embedded_cli.present {
                    Text(tr("随应用包")).font(WatchTypography.small).foregroundStyle(p.secondary)
                } else if info.embedded_cli.present {
                    Text(tr("无冗余旧版")).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if !info.embedded_cli.path.isEmpty {
                Text(info.embedded_cli.path).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).textSelection(.enabled)
            }
            if !info.embedded_cli.legacy_redundant_versions.isEmpty {
                Text(tr("原版切换器目录另检测到旧版：\(info.embedded_cli.legacy_redundant_versions.joined(separator: "、"))（只读提示，本工具不修改原版目录）"))
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
            }
        }
    }

    private var standaloneCLIRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(tr(standaloneTitle)).font(WatchTypography.bodyStrong)
                if !info.standalone_cli.selected_version.isEmpty {
                    Text(info.standalone_cli.selected_version).font(WatchTypography.mono).foregroundStyle(p.secondary)
                    if !info.standalone_cli.selected_source_label.isEmpty {
                        Text("· " + tr(info.standalone_cli.selected_source_label))
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                } else if info.standalone_cli.installs.isEmpty {
                    Text(tr("未检测到独立安装")).font(WatchTypography.caption).foregroundStyle(p.secondary)
                } else {
                    Text(tr("已安装")).font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if info.standalone_cli.multiple_versions {
                    Badge(text: "\(info.standalone_cli.installs.count) 个安装来源", color: p.amber)
                } else if !info.standalone_cli.installs.isEmpty {
                    Text(tr("单来源")).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if info.standalone_cli.multiple_versions {
                ForEach(info.standalone_cli.installs) { install in
                    let label = tr(install.source_label.isEmpty ? install.source_kind : install.source_label)
                    let ver = install.version.isEmpty ? label : "\(install.version)（\(label)）"
                    Text(tr("\(tr(install.selected ? "当前" : "其他来源")) · \(ver) · \(install.path)"))
                        .font(WatchTypography.small).foregroundStyle(p.amber).textSelection(.enabled)
                }
            } else if !info.standalone_cli.selected_path.isEmpty {
                Text(info.standalone_cli.selected_path).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).textSelection(.enabled)
            }
        }
    }
}

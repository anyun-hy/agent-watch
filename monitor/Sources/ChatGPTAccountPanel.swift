import AppKit
import SwiftUI

// MARK: - Engineer Platform Switcher State & Top Segmented Bar

enum AccountsWorkspacePlatformTab: String, CaseIterable, Identifiable {
    case claude = "claude"
    case chatgpt = "chatgpt"
    case both = "both"

    var id: String { rawValue }

    static func resolved(_ raw: String) -> AccountsWorkspacePlatformTab {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "chatgpt", "gpt", "openai":
            return .chatgpt
        case "both", "dual", "all":
            return .both
        default:
            return .claude
        }
    }
}

struct AccountsPlatformSwitcherBar: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    let p: Palette

    @AppStorage("accountsWorkspacePlatformTab") private var rawTab = "claude"
    @AppStorage("preferredControlledTerminal") private var preferredTerminal = "auto"
    @State private var activation = 0

    private var activeTab: AccountsWorkspacePlatformTab {
        AccountsWorkspacePlatformTab.resolved(rawTab)
    }

    private func slotPill(for product: MonitoredProduct) -> (text: String, color: Color) {
        let state = product == .claude ? store.accounts : store.chatGPTAccounts
        if product == .claude, state?.legacy_conflict != nil {
            return ("待同步", p.amber)
        }
        if state?.active_unassigned != nil {
            return ("待归槽", p.amber)
        }
        if let slot = state?.effectiveCurrentSlot {
            let target = GraphLaunchTarget(product: product)
            let running: Bool = {
                if let pres = monitor?.desktopPresence, target.hasRunningDesktop(in: pres) { return true }
                if let procs = monitor?.snapshot?.processes, target.hasRunningDesktop(in: procs) { return true }
                return false
            }()
            return (running ? "● 槽位 \(slot)" : "槽位 \(slot)", p.mint)
        }
        if state?.accounts.contains(where: { $0.profile_state == "active_unarchived" }) == true {
            return ("待存槽", p.blue)
        }
        return ("待命", p.secondary)
    }

    private var terminalShortTitle: String {
        switch preferredTerminal {
        case "ghostty": return "Ghostty"
        case "iterm": return "iTerm2"
        case "terminal": return "Terminal"
        default: return "自动识别"
        }
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            // Segmented Platform Bar
            HStack(spacing: 3) {
                platformTabButton(
                    tab: .claude,
                    symbol: "✴",
                    title: "Claude 四槽隔离 (A–D)",
                    badge: slotPill(for: .claude)
                )
                platformTabButton(
                    tab: .chatgpt,
                    symbol: "⚙",
                    title: "ChatGPT / Codex 四槽隔离 (A–D)",
                    badge: slotPill(for: .openAI)
                )
                dualTabButton
            }
            .padding(3)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))

            Spacer(minLength: 8)

            Text(tr("同节点可绑多槽 · 独立指纹与缓存桶"))
                .font(WatchTypography.monoSmall)
                .foregroundStyle(p.secondary)
                .lineLimit(1)
                .help(tr("A–D 各槽拥有独立设备指纹、IndexedDB 与受控 Cookie 容器，多个账号可安全共用同一优质 VPN 节点"))

            Menu {
                Button {
                    preferredTerminal = "auto"
                } label: {
                    HStack {
                        Text(tr("自动识别 (Ghostty / iTerm2 / Terminal)"))
                        if preferredTerminal == "auto" { Image(systemName: "checkmark") }
                    }
                }
                Button {
                    preferredTerminal = "ghostty"
                } label: {
                    HStack {
                        Text("Ghostty")
                        if preferredTerminal == "ghostty" { Image(systemName: "checkmark") }
                    }
                }
                Button {
                    preferredTerminal = "iterm"
                } label: {
                    HStack {
                        Text("iTerm2")
                        if preferredTerminal == "iterm" { Image(systemName: "checkmark") }
                    }
                }
                Button {
                    preferredTerminal = "terminal"
                } label: {
                    HStack {
                        Text(tr("macOS 终端 (Terminal.app)"))
                        if preferredTerminal == "terminal" { Image(systemName: "checkmark") }
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "terminal")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(p.secondary)
                    Text(tr("CLI 终端: \(terminalShortTitle)"))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.text)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(p.secondary)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 7))
                .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help(tr("选择从「受控启动 → CLI」唤起的默认终端应用"))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
        .task(id: activation) {
            await store.refreshChatGPTAccounts()
        }
        .onChange(of: store.loaded) { _, isLoaded in
            if isLoaded {
                Task { await store.refreshChatGPTAccounts() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            activation += 1
        }
    }

    private func platformTabButton(
        tab: AccountsWorkspacePlatformTab,
        symbol: String,
        title: String,
        badge: (text: String, color: Color)
    ) -> some View {
        let selected = activeTab == tab
        return Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                rawTab = tab.rawValue
            }
        } label: {
            HStack(spacing: 6) {
                Text(verbatim: symbol)
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(selected ? (tab == .claude ? p.amber : p.mint) : p.secondary)
                Text(tr(title))
                    .font(selected ? WatchTypography.captionStrong : WatchTypography.caption)
                    .foregroundStyle(selected ? p.text : p.secondary)
                    .lineLimit(1)
                Text(tr(badge.text))
                    .font(WatchTypography.monoSmall.weight(.medium))
                    .foregroundStyle(badge.color)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(badge.color.opacity(selected ? 0.14 : 0.08), in: Capsule())
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(selected ? p.surface : Color.clear, in: RoundedRectangle(cornerRadius: 7))
            .overlay(
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(selected ? p.border.opacity(0.75) : Color.clear, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
    }

    private var dualTabButton: some View {
        let selected = activeTab == .both
        return Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                rawTab = AccountsWorkspacePlatformTab.both.rawValue
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "rectangle.split.2x1")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(selected ? p.blue : p.secondary)
                Text(tr("双端同屏"))
                    .font(selected ? WatchTypography.captionStrong : WatchTypography.caption)
                    .foregroundStyle(selected ? p.text : p.secondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(selected ? p.surface : Color.clear, in: RoundedRectangle(cornerRadius: 7))
            .overlay(
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(selected ? p.border.opacity(0.75) : Color.clear, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
        .help(tr("在同一屏幕同时展开 Claude 与 ChatGPT / Codex 四槽隔离矩阵"))
    }
}

// MARK: - Dedicated ChatGPT / Codex 4-Slot Panel (100% SwitcherPage-Compatible)

struct ChatGPTAccountPanel: View {
    @ObservedObject var store: SwitcherStore
    var monitor: MonitorStore? = nil
    var presence: WorkspaceDesktopPresence? = nil
    var managedEntryControl: ManagedEntryControl? = nil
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
            managedEntryControl: managedEntryControl,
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
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(needsAttention ? p.amber : p.secondary)
                    .lineLimit(1)
                if info != nil {
                    Image(systemName: "info.circle")
                        .font(.system(size: 10))
                        .foregroundStyle(needsAttention ? p.amber : p.secondary.opacity(0.8))
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3.5)
            .background((needsAttention ? p.amber : p.elevated).opacity(needsAttention ? 0.12 : 0.75), in: RoundedRectangle(cornerRadius: 6))
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .strokeBorder((needsAttention ? p.amber : p.border).opacity(needsAttention ? 0.45 : 0.55), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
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
                    Text("桌面端与 CLI 版本").font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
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
                    Text("可清理旧版本：\(info.prunable_versions.joined(separator: "、"))（约 \(info.prunableMBText)）")
                        .font(WatchTypography.small).foregroundStyle(p.amber)
                    Spacer(minLength: 4)
                    if let onConfirmPrune {
                        Button("清理旧版本…") {
                            onConfirmPrune(info)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amber)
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
                    Text("单版本").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if info.desktop.multiple_versions {
                ForEach(info.desktop.installs) { install in
                    let ver = SwitcherStore.formattedVersion(install.version, build: install.build_version)
                    Text("\(tr(install.selected ? "当前" : "副本")) · \(ver.isEmpty ? tr("版本未知") : ver) · \(install.path)")
                        .font(WatchTypography.small).foregroundStyle(p.amber).textSelection(.enabled)
                }
            } else if !info.desktop.selected_path.isEmpty {
                Text(info.desktop.selected_path).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).textSelection(.enabled)
            }
            if info.desktop.sandbox_compat_mode {
                Text("已启用受控网络沙盒兼容保护（钥匙串放行 + 高敏目录隔离）。")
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
                    Text("未检测到").font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if !info.embedded_cli.redundant_versions.isEmpty {
                    Badge(text: "\(info.embedded_cli.redundant_versions.count) 个旧版 · \(info.embedded_cli.redundantMBText)", color: p.amber)
                } else if info.embedded_cli.bundled_in_app && info.embedded_cli.present {
                    Text("随应用包").font(WatchTypography.small).foregroundStyle(p.secondary)
                } else if info.embedded_cli.present {
                    Text("无冗余旧版").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if !info.embedded_cli.path.isEmpty {
                Text(info.embedded_cli.path).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).textSelection(.enabled)
            }
            if !info.embedded_cli.legacy_redundant_versions.isEmpty {
                Text("原版切换器目录另检测到旧版：\(info.embedded_cli.legacy_redundant_versions.joined(separator: "、"))（只读提示，本工具不修改原版目录）")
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
                    Text("未检测到独立安装").font(WatchTypography.caption).foregroundStyle(p.secondary)
                } else {
                    Text("已安装").font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if info.standalone_cli.multiple_versions {
                    Badge(text: "\(info.standalone_cli.installs.count) 个安装来源", color: p.amber)
                } else if !info.standalone_cli.installs.isEmpty {
                    Text("单来源").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if info.standalone_cli.multiple_versions {
                ForEach(info.standalone_cli.installs) { install in
                    let label = tr(install.source_label.isEmpty ? install.source_kind : install.source_label)
                    let ver = install.version.isEmpty ? label : "\(install.version)（\(label)）"
                    Text("\(tr(install.selected ? "当前" : "其他来源")) · \(ver) · \(install.path)")
                        .font(WatchTypography.small).foregroundStyle(p.amber).textSelection(.enabled)
                }
            } else if !info.standalone_cli.selected_path.isEmpty {
                Text(info.standalone_cli.selected_path).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).textSelection(.enabled)
            }
        }
    }
}

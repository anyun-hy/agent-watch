import SwiftUI

/// Dedicated `VPN 与节点` dual-workspace workbench:
/// - Decouples workspace tab navigation (`复用本机外部 VPN` vs `独立内置 VPN 隧道`) from live traffic mode mutation.
/// - External workspace: 4-tile read-only TAG/Mihomo live status + 3-column linked `Picker` supervision baseline.
/// - Managed workspace: compact tunnel console + single-row subscription bar + multi-column clickable node card grid.
struct VpnNodesPage: View {
    @ObservedObject var store: ManagedVpnStore
    @ObservedObject var switcher: SwitcherStore
    let p: Palette
    var channelState: (MonitoredProduct) -> FamilyChannelMonitorState?
    var vpnSupervision: VpnSupervisionSnapshotModel? = nil
    var openEnvironmentSettings: (() -> Void)? = nil

    @State private var workspaceTab: ManagedVpnMode = .external
    @State private var didInitializeTab = false
    @State private var regionFilter: String = "ALL"
    @State private var searchQuery: String = ""
    @State private var sortByLatency: Bool = false
    @State private var showImportSheet = false
    @State private var confirmEnableManaged = false
    @State private var pendingActivateNode: ManagedVpnNode?
    @State private var pendingDeleteNode: ManagedVpnNode?
    @State private var pendingDeleteSubscription: ManagedVpnSubscription?

    private struct PickerOption: Identifiable, Equatable {
        var id: String { value }
        let value: String
        let label: String
    }

    private var availableRegions: [(code: String, count: Int)] {
        var counts: [String: Int] = [:]
        for node in store.nodes {
            counts[node.regionCode, default: 0] += 1
        }
        let preferredOrder = ["JP", "US", "SG", "HK", "TW", "KR", "GB", "DE"]
        var ordered: [(code: String, count: Int)] = preferredOrder.compactMap { code in
            counts[code].map { (code: code, count: $0) }
        }
        let seen = Set(preferredOrder + ["OTHER"])
        for code in counts.keys.sorted() where !seen.contains(code) {
            if let c = counts[code] {
                ordered.append((code: code, count: c))
            }
        }
        if let otherCount = counts["OTHER"] {
            ordered.append((code: "OTHER", count: otherCount))
        }
        return ordered
    }

    private var filteredNodes: [ManagedVpnNode] {
        let base = store.nodes.filter { node in
            let matchesRegion = regionFilter == "ALL" || node.regionCode == regionFilter
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            let matchesQuery = q.isEmpty
                || node.name.localizedCaseInsensitiveContains(q)
                || node.cleanDisplayName.localizedCaseInsensitiveContains(q)
                || node.server_masked.localizedCaseInsensitiveContains(q)
                || (node.probe?.egress_ip?.localizedCaseInsensitiveContains(q) ?? false)
            return matchesRegion && matchesQuery
        }
        guard sortByLatency else { return base }
        return base.sorted { a, b in
            let la = a.probe?.latency_ms ?? UInt64.max
            let lb = b.probe?.latency_ms ?? UInt64.max
            if la != lb { return la < lb }
            return a.name < b.name
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            pageHeader

            if !store.message.isEmpty {
                HStack(alignment: .center, spacing: 10) {
                    InlineNotice(
                        title: store.messageIsWarning ? "通道核验待完成" : "操作完成",
                        detail: store.message,
                        symbol: store.messageIsWarning ? "exclamationmark.triangle" : "checkmark.circle",
                        tint: store.messageIsWarning ? p.amber : p.mint,
                        p: p
                    )
                    Button { store.dismissMessage() } label: {
                        Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("关闭提示")
                }
            }
            if let err = store.errorMessage, !err.isEmpty {
                InlineNotice(title: "VPN 操作未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }
            if workspaceTab == .external, switcher.failure, !switcher.message.isEmpty {
                InlineNotice(title: "监督基线保存未完成", detail: switcher.message, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            regionMismatchBanner

            if workspaceTab == .external {
                externalWorkspace
            } else {
                managedWorkspace
            }
        }
        .padding(.top, 24)
        .onAppear {
            if !didInitializeTab {
                workspaceTab = store.mode
                didInitializeTab = true
            }
        }
        .onChange(of: store.mode) { _, newMode in
            workspaceTab = newMode
        }
        .task {
            await store.refresh()
        }
        .sheet(isPresented: $showImportSheet) {
            ManagedVpnImportSheet(store: store, p: p) { showImportSheet = false }
                .watchDisplayEnvironment()
        }
        .confirmationDialog(
            "确认启用独立内置 VPN 隧道",
            isPresented: $confirmEnableManaged,
            titleVisibility: .visible
        ) {
            Button("核验并启用独立内置 VPN") {
                Task {
                    await store.setMode(.managed)
                    if store.errorMessage == nil {
                        workspaceTab = store.mode
                    }
                }
            }
            Button("保持复用本机外部 VPN", role: .cancel) {}
        } message: {
            if let node = store.selectedNode {
                Text("将启动 Watch 私有 VPN 内核校验节点「\(node.cleanDisplayName)」（\(node.protocol_label)），确认远端公网出口连通后再切入受控 AI 流量。仅影响 Watch 受控 AI，不改变本机其他应用网络。")
            } else {
                Text("将启动 Watch 私有 VPN 内核并校验所选节点连通性。仅影响 Watch 受控 AI，不改变本机其他应用网络。")
            }
        }
        .confirmationDialog(
            "确认切换并启用独立内置 VPN",
            isPresented: Binding(get: { pendingActivateNode != nil }, set: { if !$0 { pendingActivateNode = nil } }),
            presenting: pendingActivateNode
        ) { node in
            Button("核验并启用「\(node.cleanDisplayName)」") {
                Task {
                    await store.selectAndActivateNode(id: node.id)
                    if store.errorMessage == nil {
                        workspaceTab = store.mode
                    }
                }
            }
            Button("仅设为候选（保持外部 VPN）") {
                Task { await store.selectNode(id: node.id) }
            }
            Button("取消", role: .cancel) {}
        } message: { node in
            Text("当前处于「复用本机外部 VPN」模式。选择“核验并启用”将校验「\(node.cleanDisplayName)」端到端连通后把受控 AI 切换至独立内置隧道。")
        }
        .alert(
            "删除节点",
            isPresented: Binding(get: { pendingDeleteNode != nil }, set: { if !$0 { pendingDeleteNode = nil } }),
            presenting: pendingDeleteNode
        ) { node in
            Button("删除节点", role: .destructive) {
                Task { await store.deleteNode(id: node.id) }
            }
            Button("取消", role: .cancel) {}
        } message: { node in
            Text("将从本机私密凭据库移除「\(node.cleanDisplayName)」及关联密钥，不影响其他节点。")
        }
        .alert(
            "删除订阅源",
            isPresented: Binding(get: { pendingDeleteSubscription != nil }, set: { if !$0 { pendingDeleteSubscription = nil } }),
            presenting: pendingDeleteSubscription
        ) { sub in
            Button("删除订阅及关联节点", role: .destructive) {
                Task { await store.deleteSubscription(id: sub.id) }
            }
            Button("取消", role: .cancel) {}
        } message: { sub in
            Text("将删除订阅「\(sub.label.isEmpty ? sub.host : sub.label)」（\(sub.host)）及其同步的 \(sub.node_count) 个节点与私密订阅地址。")
        }
    }

    // MARK: - Decoupled Page Header & Workspace Tab Bar

    private var activeModeHeaderBadge: (text: String, color: Color) {
        if store.mode == .managed {
            let rawName = store.selectedNode?.cleanDisplayName ?? store.runtime?.node_name ?? "未选节点"
            let ready = store.runtime?.state == "running"
            return ("当前生效：独立内置隧道（\(rawName)）", ready ? p.mint : p.amber)
        } else {
            let verdict = channelState(.claude)?.vpn_match?.verdict ?? channelState(.openAI)?.vpn_match?.verdict
            let syncApplied = switcher.policySyncState == nil || switcher.policySyncState == .applied
            let ready = syncApplied && (verdict == "matched" || (verdict == nil && store.externalController?.available == true))
            return ("当前生效：复用外部 VPN", ready ? p.mint : p.amber)
        }
    }

    private var pageHeader: some View {
        let badge = activeModeHeaderBadge
        return HStack(alignment: .center, spacing: 14) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 10) {
                    Text(tr(Page.vpn.rawValue)).font(WatchTypography.pageTitle)
                    Badge(text: badge.text, color: badge.color)
                }
                Text(tr("按通道模式独立展示工作区：外部模式专注 TAG 联动监督，内置模式采用多列卡片网格与单行配额条。"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            Spacer(minLength: 12)
            HStack(spacing: 4) {
                workspaceTabButton(title: tr("复用本机外部 VPN"), active: workspaceTab == .external) {
                    workspaceTab = .external
                }
                workspaceTabButton(title: tr("独立内置 VPN 隧道"), active: workspaceTab == .managed) {
                    workspaceTab = .managed
                }
            }
            .padding(3)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(p.border.opacity(0.65), lineWidth: 1))
        }
    }

    private func workspaceTabButton(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(active ? WatchTypography.captionStrong : WatchTypography.caption)
                .foregroundStyle(active ? p.text : p.secondary)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(active ? p.surface : Color.clear, in: RoundedRectangle(cornerRadius: 7))
                .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(active ? p.border.opacity(0.85) : Color.clear, lineWidth: 1))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private var regionMismatchBanner: some View {
        let savedCC = switcher.savedTargetCountry.uppercased()
        let activeCC: String = {
            if store.mode == .managed {
                return (store.selectedNode?.probe?.country ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            }
            return (switcher.currentEnvironment?.egress_reference?.country ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        }()
        if !savedCC.isEmpty, activeCC.count == 2, activeCC != savedCC {
            Surface(p, padding: 12) {
                HStack(spacing: 10) {
                    Image(systemName: "globe.americas.fill")
                        .foregroundStyle(p.blue)
                    Text("当前通道出口地区为 \(activeCC)，与已保存的「环境设置」（\(savedCC) · \(switcher.savedTargetTimezone)）不一致。")
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.text)
                    Spacer(minLength: 8)
                    if let openEnvironmentSettings {
                        Button("前往同步环境设置 →") {
                            openEnvironmentSettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }
        }
    }

    // MARK: - Workspace 1: External VPN Workbench (Zero Managed Node List Clutter)

    private var externalWorkspace: some View {
        VStack(alignment: .leading, spacing: 14) {
            externalLiveStatusCard
            externalExpectationBaselineCard
            externalQuietManagedFooter
        }
    }

    private var externalLiveStatusCard: some View {
        let ext = store.externalController
        let tagAPI = switcher.currentEnvironment?.display_facts?.local?.tag?.api
        let tunRow = switcher.currentEnvironment?.rows.first(where: { $0.id == "tun" })

        let clientValue: String = {
            if let ext {
                if let label = ext.client_label, !label.isEmpty { return label }
                return ext.available ? "TAG / Mihomo" : "外部客户端未就绪"
            }
            if tagAPI?.state == "available" || (tagAPI?.mode?.isEmpty == false) {
                return "TAG / Clash 控制接口"
            }
            return "待读取外部客户端"
        }()

        let rawMode = ext?.current_mode
            ?? tagAPI?.mode
            ?? switcher.currentEnvironment?.display_facts?.local?.rules?.actual_mode
        let modeDisplay: (text: String, tint: Color) = {
            switch rawMode?.lowercased() {
            case "global":
                return ("全局模式 (global)", p.text)
            case "rule":
                return ("规则分流 (rule)", p.text)
            case "direct":
                return ("直连模式 (direct)", p.red)
            case .some(let other) where !other.isEmpty:
                return (other, p.text)
            default:
                return ("待确认", p.secondary)
            }
        }()

        let activeNodeText: String = {
            if let n = ext?.active_node, !n.isEmpty {
                return ManagedVpnNode.normalizeEscapedUnicode(n)
            }
            let fallback = tagAPI?.mode == "global" ? tagAPI?.global_node : tagAPI?.selected_node
            if let fallback, !fallback.isEmpty {
                return ManagedVpnNode.normalizeEscapedUnicode(fallback)
            }
            return "待确认"
        }()

        let tunDisplay: (text: String, tint: Color) = {
            if let tun = ext?.tun_enabled {
                return tun ? ("utun 已接管全局路由", p.mint) : ("TUN 未开启", p.amber)
            }
            if let tunRow {
                if tunRow.state == "ok" {
                    let cur = (tunRow.current?.isEmpty == false) ? "\(tunRow.current!) 已接管路由" : "utun 已开启"
                    return (cur, p.mint)
                }
                return ("TUN 待核验", p.amber)
            }
            return ("待检测", p.secondary)
        }()

        return Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 8) {
                    Text("本机外部客户端实时状态（TAG / Mihomo）")
                        .font(WatchTypography.section)
                        .foregroundStyle(p.text)

                    if let syncState = switcher.policySyncState {
                        let badge = vpnExpectationSyncBadge(syncState: syncState)
                        Badge(text: badge.text, color: badge.color)
                    } else if ext?.available == true {
                        Badge(text: "实时读取就绪", color: p.mint)
                    } else {
                        Badge(text: "外部客户端待核验", color: p.amber)
                    }

                    Spacer(minLength: 8)

                    Text("只读事件监听 · 零修改客户端")
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)

                    if store.mode != .external {
                        Button("切回复用本机外部 VPN") {
                            Task {
                                await store.setMode(.external)
                                if store.errorMessage == nil {
                                    workspaceTab = .external
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.busy)
                    }
                }

                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(minimum: 150), spacing: 10), count: 4),
                    spacing: 10
                ) {
                    externalKpiTile(
                        title: "运行客户端",
                        value: clientValue,
                        tint: ext?.available == false ? p.amber : p.text,
                        monospaced: false
                    )
                    externalKpiTile(
                        title: "实测转发模式",
                        value: modeDisplay.text,
                        tint: modeDisplay.tint,
                        monospaced: true
                    )
                    externalKpiTile(
                        title: "实测生效节点",
                        value: activeNodeText,
                        tint: activeNodeText == "待确认" ? p.secondary : p.text,
                        monospaced: false,
                        tooltip: ext?.active_group.map { "\($0) → \(activeNodeText)" } ?? activeNodeText
                    )
                    externalKpiTile(
                        title: "虚拟网卡门禁",
                        value: tunDisplay.text,
                        tint: tunDisplay.tint,
                        monospaced: false
                    )
                }
            }
        }
    }

    private func externalKpiTile(
        title: String,
        value: String,
        tint: Color,
        monospaced: Bool,
        tooltip: String? = nil
    ) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .lineLimit(1)
            Text(value)
                .font(monospaced ? WatchTypography.monoSmall.weight(.semibold) : WatchTypography.captionStrong)
                .foregroundStyle(tint)
                .lineLimit(1)
                .truncationMode(.tail)
                .help(tooltip ?? value)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.6), lineWidth: 1))
    }

    // MARK: - External Card 2: Three-Column Linked Supervision Baseline Pickers

    private var selectedRunningMode: String {
        let raw = (switcher.vpnExpectationDraft.running_mode ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if raw == "global" || raw == "rule" {
            return raw
        }
        if let live = store.externalController?.current_mode?.lowercased(),
           live == "global" || live == "rule" {
            return live
        }
        return "rule"
    }

    private var selectedProxyGroup: String {
        let raw = switcher.vpnExpectationDraft.proxy_group.trimmingCharacters(in: .whitespacesAndNewlines)
        if !raw.isEmpty { return raw }
        if selectedRunningMode == "global" { return "GLOBAL" }
        if let active = store.externalController?.active_group, !active.isEmpty { return active }
        return "GLOBAL"
    }

    private var groupPickerOptions: [PickerOption] {
        var result: [PickerOption] = []
        var seen = Set<String>()

        func appendUnique(value: String, label: String) {
            guard !value.isEmpty, seen.insert(value).inserted else { return }
            result.append(PickerOption(value: value, label: label))
        }

        if let groups = store.externalController?.groups {
            for g in groups {
                let title = g.name == "GLOBAL"
                    ? "GLOBAL（全局主组 · \(g.nodes.count)）"
                    : "\(ManagedVpnNode.normalizeEscapedUnicode(g.name))（\(g.nodes.count) 节点）"
                appendUnique(value: g.name, label: title)
            }
        }
        for fallbackGroup in switcher.proxyGroups {
            let trimmed = fallbackGroup.trimmingCharacters(in: .whitespacesAndNewlines)
            appendUnique(value: trimmed, label: trimmed)
        }
        appendUnique(value: "GLOBAL", label: "GLOBAL（全局主组）")

        let cur = selectedProxyGroup
        if !seen.contains(cur) {
            result.insert(
                PickerOption(value: cur, label: "\(ManagedVpnNode.normalizeEscapedUnicode(cur))（已保存基线）"),
                at: 0
            )
        }
        return result
    }

    private var nodePickerOptions: [PickerOption] {
        var result: [PickerOption] = [
            PickerOption(value: "", label: "不锁定具体节点（仅核验策略组）")
        ]
        var seen: Set<String> = [""]

        let curGroup = selectedProxyGroup
        let matchedGroup = store.externalController?.groups.first(where: { $0.name == curGroup })
            ?? store.externalController?.groups.first(where: { $0.name == "GLOBAL" })
        let liveLeaf = matchedGroup?.resolved_leaf ?? store.externalController?.active_node

        let curExpected = switcher.vpnExpectationDraft.expected_node ?? ""
        if !curExpected.isEmpty,
           !(matchedGroup?.nodes.contains(curExpected) ?? false),
           seen.insert(curExpected).inserted {
            result.append(
                PickerOption(
                    value: curExpected,
                    label: "\(ManagedVpnNode.normalizeEscapedUnicode(curExpected))（已保存预期）"
                )
            )
        }

        if let nodes = matchedGroup?.nodes {
            for rawNode in nodes where !rawNode.isEmpty && seen.insert(rawNode).inserted {
                let clean = ManagedVpnNode.normalizeEscapedUnicode(rawNode)
                let suffix = (rawNode == liveLeaf) ? " · 当前生效" : ""
                result.append(PickerOption(value: rawNode, label: "\(clean)\(suffix)"))
            }
        } else if let api = switcher.currentEnvironment?.display_facts?.local?.tag?.api {
            for candidate in [api.global_node, api.selected_node].compactMap({ $0 })
                where !candidate.isEmpty && seen.insert(candidate).inserted {
                result.append(
                    PickerOption(
                        value: candidate,
                        label: "\(ManagedVpnNode.normalizeEscapedUnicode(candidate)) · 最近实测"
                    )
                )
            }
        }
        return result
    }

    private var canSyncFromLiveExternal: Bool {
        if store.externalController?.available == true { return true }
        let api = switcher.currentEnvironment?.display_facts?.local?.tag?.api
        return (api?.mode?.isEmpty == false)
    }

    private var isExternalVpnSupervisionBlocking: Bool {
        guard store.mode == .external else { return false }
        if let sup = vpnSupervision {
            let state = sup.vpn_match?.state ?? ""
            if state == "mismatched" || state == "mismatch" || !sup.differences.isEmpty || sup.requires_migration == true {
                return true
            }
        }
        let verdict = channelState(.claude)?.vpn_match?.verdict ?? channelState(.openAI)?.vpn_match?.verdict
        return verdict == "mismatched" || verdict == "mismatch"
    }

    private var externalSupervisionBlockSummary: String {
        if let sup = vpnSupervision {
            if !sup.differences.isEmpty {
                let items = sup.differences.map { "\($0.field)（预期 \($0.expected) ≠ 实测 \($0.observed)）" }
                return "当前外部 VPN 状态与守护基线不一致：" + items.joined(separator: "；")
            }
            if sup.requires_migration == true {
                return "当前 VPN 监督配置需迁移确认后方可放行受控网关。"
            }
        }
        let saved = switcher.savedVpnExpectationModel
        if !saved.expected_chain.isEmpty || saved.expected_rules_digest != nil {
            return "已保存基线包含旧版代理链或规则摘要约束，与当前 TAG 运行态不一致；点击右侧按钮即可一键采纳当前实测状态并解除阻断。"
        }
        return "外部 VPN 实时状态偏离已保存基线，受控网关已断流保护；点击右侧按钮可一键采纳当前状态。"
    }

    private func syncDraftFromLiveExternal() {
        if let ext = store.externalController, ext.available {
            let mode = (ext.current_mode?.lowercased() == "global") ? "global" : "rule"
            let group: String = {
                if mode == "global" { return "GLOBAL" }
                if let active = ext.active_group, !active.isEmpty { return active }
                return ext.groups.first(where: { $0.name != "GLOBAL" })?.name ?? "GLOBAL"
            }()
            let matchedGroup = ext.groups.first(where: { $0.name == group })
            let node = matchedGroup?.resolved_leaf ?? ext.active_node ?? matchedGroup?.nodes.first ?? ""
            let tun = ext.tun_enabled ?? true
            switcher.updateVpnExpectationDraft(
                proxyGroup: group,
                runningMode: mode,
                expectedNode: node,
                requireTun: .some(tun)
            )
            return
        }
        if let api = switcher.currentEnvironment?.display_facts?.local?.tag?.api,
           let rawMode = api.mode, !rawMode.isEmpty {
            let mode = rawMode.lowercased() == "global" ? "global" : "rule"
            let group = mode == "global" ? "GLOBAL" : selectedProxyGroup
            let node = (mode == "global" ? api.global_node : api.selected_node) ?? ""
            let tunOk = switcher.currentEnvironment?.rows.first(where: { $0.id == "tun" })?.state == "ok"
            switcher.updateVpnExpectationDraft(
                proxyGroup: group,
                runningMode: mode,
                expectedNode: node,
                requireTun: .some(tunOk)
            )
        }
    }

    private func handleRunningModeSelection(_ newMode: String) {
        if newMode == "global" {
            let globalGroup = store.externalController?.groups.first(where: { $0.name == "GLOBAL" })
            let curNode = switcher.vpnExpectationDraft.expected_node ?? ""
            let nextNode: String?
            if let globalGroup, !globalGroup.nodes.isEmpty, !globalGroup.nodes.contains(curNode) {
                nextNode = globalGroup.resolved_leaf ?? store.externalController?.active_node ?? globalGroup.nodes.first
            } else {
                nextNode = nil
            }
            switcher.updateVpnExpectationDraft(
                proxyGroup: "GLOBAL",
                runningMode: "global",
                expectedNode: nextNode
            )
        } else {
            let curGroup = switcher.vpnExpectationDraft.proxy_group.trimmingCharacters(in: .whitespacesAndNewlines)
            let nextGroup: String
            if curGroup.isEmpty || curGroup == "GLOBAL" {
                if let ext = store.externalController,
                   let preferred = (ext.active_group != nil && ext.active_group != "GLOBAL" ? ext.active_group : nil)
                       ?? ext.groups.first(where: { $0.name != "GLOBAL" })?.name {
                    nextGroup = preferred
                } else {
                    nextGroup = curGroup.isEmpty ? "GLOBAL" : curGroup
                }
            } else {
                nextGroup = curGroup
            }
            let grpObj = store.externalController?.groups.first(where: { $0.name == nextGroup })
            let curNode = switcher.vpnExpectationDraft.expected_node ?? ""
            let nextNode: String?
            if let grpObj, !grpObj.nodes.isEmpty, !grpObj.nodes.contains(curNode) {
                nextNode = grpObj.resolved_leaf ?? grpObj.nodes.first
            } else {
                nextNode = nil
            }
            switcher.updateVpnExpectationDraft(
                proxyGroup: nextGroup,
                runningMode: "rule",
                expectedNode: nextNode
            )
        }
    }

    private func handleProxyGroupSelection(_ newGroup: String) {
        let grpObj = store.externalController?.groups.first(where: { $0.name == newGroup })
        let curNode = switcher.vpnExpectationDraft.expected_node ?? ""
        let nextNode: String?
        if let grpObj, !grpObj.nodes.isEmpty, !grpObj.nodes.contains(curNode) {
            nextNode = grpObj.resolved_leaf ?? grpObj.nodes.first
        } else {
            nextNode = nil
        }
        let nextMode: String? = (newGroup != "GLOBAL" && selectedRunningMode == "global") ? "rule" : nil
        switcher.updateVpnExpectationDraft(
            proxyGroup: newGroup,
            runningMode: nextMode,
            expectedNode: nextNode
        )
    }

    private var externalExpectationBaselineCard: some View {
        Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 10) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("受控守护监督基线")
                            .font(WatchTypography.section)
                            .foregroundStyle(p.text)
                        Text("当外部 TAG 的模式、策略组或生效节点偏离下方锁定选项时，受控网关在 0 字节发包前立即断流保护。")
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 8)
                    Button {
                        syncDraftFromLiveExternal()
                    } label: {
                        Text("⟳ 一键填入当前 TAG 实测状态")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(switcher.busy || !canSyncFromLiveExternal)
                }

                if isExternalVpnSupervisionBlocking {
                    HStack(alignment: .center, spacing: 10) {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .foregroundStyle(p.red)
                        Text(tr(externalSupervisionBlockSummary))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 8)
                        Button("⟳ 一键采纳当前状态并解除阻断") {
                            Task {
                                _ = await switcher.adoptCurrentLiveVpnExpectation(from: store.externalController)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.mint)
                        .controlSize(.small)
                        .disabled(switcher.busy)
                    }
                    .padding(10)
                    .background(p.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.red.opacity(0.32), lineWidth: 1))
                }

                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(minimum: 180), spacing: 12), count: 3),
                    spacing: 12
                ) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("1. 预期运行模式")
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.secondary)
                        Picker("", selection: Binding(
                            get: { selectedRunningMode },
                            set: { handleRunningModeSelection($0) }
                        )) {
                            Text(tr("全局模式 (global)")).tag("global")
                            Text(tr("规则分流模式 (rule)")).tag("rule")
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    VStack(alignment: .leading, spacing: 5) {
                        Text("2. 预期策略组")
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.secondary)
                        Picker("", selection: Binding(
                            get: { selectedProxyGroup },
                            set: { handleProxyGroupSelection($0) }
                        )) {
                            ForEach(groupPickerOptions) { opt in
                                Text(opt.label).tag(opt.value)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    VStack(alignment: .leading, spacing: 5) {
                        Text("3. 锁定预期节点")
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.secondary)
                        Picker("", selection: Binding(
                            get: { switcher.vpnExpectationDraft.expected_node ?? "" },
                            set: { switcher.updateVpnExpectationDraft(expectedNode: $0) }
                        )) {
                            ForEach(nodePickerOptions) { opt in
                                Text(opt.label).tag(opt.value)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                Divider()

                HStack(alignment: .center, spacing: 12) {
                    Toggle(isOn: Binding(
                        get: { switcher.vpnExpectationDraft.require_tun == true },
                        set: { switcher.updateVpnExpectationDraft(requireTun: .some($0)) }
                    )) {
                        HStack(spacing: 6) {
                            Text("强制要求虚拟网卡 (TUN) 处于开启状态")
                                .font(WatchTypography.caption)
                                .foregroundStyle(p.text)
                            Text("（仅写入本地只读基线，绝不修改外部 TAG 配置）")
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)

                    Spacer(minLength: 8)

                    Text(
                        switcher.hasUnsavedVpnExpectationChanges
                            ? "有未保存的基线变更"
                            : (switcher.savedVpnExpectationModel.configured ? "✓ 与已保存基线一致" : "尚未保存监督基线")
                    )
                    .font(WatchTypography.caption)
                    .foregroundStyle(switcher.hasUnsavedVpnExpectationChanges ? p.amber : p.secondary)

                    if switcher.hasUnsavedVpnExpectationChanges {
                        Button("撤销修改") {
                            switcher.discardVpnExpectationChanges()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(switcher.busy)
                    }

                    Button("保存监督基线") {
                        Task { await switcher.confirmAndSaveVpnExpectation() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!switcher.hasUnsavedVpnExpectationChanges || switcher.busy)
                }
            }
        }
    }

    private var externalQuietManagedFooter: some View {
        HStack(spacing: 10) {
            Image(systemName: "shippingbox")
                .font(.system(size: 12))
                .foregroundStyle(p.secondary)
            Text("本地私密库已备有 \(store.subscriptions.count) 个订阅（\(store.nodes.count) 个可用节点）· 当前界面已自动收起防干扰")
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
            Spacer(minLength: 8)
            Button("前往管理或启用独立内置 VPN →") {
                workspaceTab = .managed
            }
            .buttonStyle(.borderless)
            .font(WatchTypography.captionStrong)
            .foregroundStyle(p.blue)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.surface.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(p.border.opacity(0.8), style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        )
    }

    // MARK: - Workspace 2: Built-in Managed Tunnel Workbench

    private var managedWorkspace: some View {
        VStack(alignment: .leading, spacing: 12) {
            managedConsoleCard
            compactSubscriptionsBar
            managedNodeGridSection
        }
        .task(id: store.selectedNodeID) {
            guard !store.isFixture, store.selectedNodeID != nil else { return }
            await store.refreshSelectedNodeLatency(silent: true)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 20_000_000_000)
                guard !Task.isCancelled else { break }
                await store.refreshSelectedNodeLatency(silent: true)
            }
        }
    }

    private func outboundRouteMenuPill(physIface: String?) -> some View {
        let missingHostVpn = store.relayViaHostVpn && store.activeHostRelay == nil
        let tint: Color = missingHostVpn ? p.amber : (store.relayViaHostVpn ? p.blue : p.mint)
        let title: String = {
            if store.relayViaHostVpn {
                if let relay = store.activeHostRelay, !relay.isEmpty {
                    return "借道前置 · \(relay)"
                }
                return "借道前置隧道 · 外部 VPN 未启动"
            }
            return "单跳直出\(physIface.map { " (\($0))" } ?? "")"
        }()

        return Menu {
            Button {
                Task { await store.setRelayViaHostVpn(false) }
            } label: {
                Label(
                    "硬件网卡单跳直出（推荐 · 零二次中转）",
                    systemImage: store.relayViaHostVpn ? "circle" : "checkmark.circle.fill"
                )
            }
            Button {
                Task { await store.setRelayViaHostVpn(true) }
            } label: {
                Label(
                    "借道本机前置隧道（自动对接外部 VPN 隧道或 TUN · 仅纯海外裸家宽使用）",
                    systemImage: store.relayViaHostVpn ? "checkmark.circle.fill" : "circle"
                )
            }
        } label: {
            HStack(spacing: 5) {
                Circle()
                    .fill(tint)
                    .frame(width: 6, height: 6)
                Text(title)
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(tint)
                Image(systemName: "chevron.down")
                    .font(.system(size: 8.5, weight: .bold))
                    .foregroundStyle(tint.opacity(0.85))
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(tint.opacity(0.12), in: Capsule())
            .overlay(Capsule().strokeBorder(tint.opacity(0.35), lineWidth: 1))
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .disabled(store.busy)
        .help("点击切换内置 VPN 出口发包路径")
    }

    private var managedConsoleCard: some View {
        let isManagedActive = store.mode == .managed
        let running = store.runtime?.state == "running"
        let node = store.selectedNode
        let physIface = store.runtime?.outbound_interface ?? store.activePhysicalInterface
        let selectedProbing = node.map { store.probingNodeIDs.contains($0.id) } ?? false
        let dotColor: Color = {
            if isManagedActive {
                return running ? p.mint : p.amber
            }
            return node != nil ? p.blue : p.secondary
        }()

        return Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            Circle()
                                .fill(dotColor)
                                .frame(width: 8, height: 8)
                            Text(node?.cleanDisplayName ?? store.runtime?.node_name ?? "未选定节点")
                                .font(WatchTypography.bodyStrong)
                                .foregroundStyle(p.text)
                                .lineLimit(1)

                            outboundRouteMenuPill(physIface: physIface)

                            if let ms = node?.probe?.latency_ms {
                                let c = latencyColor(ms)
                                Text("\(ms) ms")
                                    .font(WatchTypography.monoSmall.weight(.semibold))
                                    .foregroundStyle(c)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(c.opacity(0.12), in: Capsule())
                            } else if selectedProbing {
                                ProgressView()
                                    .controlSize(.mini)
                            }
                        }

                        HStack(spacing: 10) {
                            if let ip = node?.probe?.egress_ip, !ip.isEmpty {
                                Text("出口 \(ip)" + (node?.probe?.country.map { " [\($0)]" } ?? ""))
                                    .font(WatchTypography.monoSmall)
                                    .foregroundStyle(p.mint)
                            } else if let masked = node?.server_masked, !masked.isEmpty {
                                Text("入口 \(masked)")
                                    .font(WatchTypography.monoSmall)
                            } else {
                                Text("请先在下方导入并选定节点")
                                    .font(WatchTypography.small)
                            }

                            if node?.probe?.latency_ms == nil, let err = node?.probe?.error, !err.isEmpty {
                                Text("测速：\(err)")
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.amber)
                                    .lineLimit(1)
                                    .help(err)
                            }

                            if let proto = node?.protocol_label ?? store.runtime?.protocol_label, !proto.isEmpty {
                                Text(proto)
                                    .font(WatchTypography.monoSmall)
                            }
                        }
                        .foregroundStyle(p.secondary)
                    }

                    Spacer(minLength: 8)

                    HStack(spacing: 8) {
                        Button {
                            Task { await store.refreshSelectedNodeLatency(silent: false) }
                        } label: {
                            HStack(spacing: 4) {
                                if selectedProbing {
                                    ProgressView().controlSize(.mini)
                                } else {
                                    Image(systemName: "bolt.fill")
                                        .font(.system(size: 10, weight: .semibold))
                                }
                                Text(selectedProbing ? "测速中…" : "刷新延迟")
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(node == nil || selectedProbing || store.batchProbing)
                        .help("立即复测当前选定节点的毫秒级转发延迟与出口 IP（停留本页每 20 秒自动刷新）")

                        if store.mode != .managed {
                            Button("启用独立内置隧道") {
                                confirmEnableManaged = true
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(store.busy || store.nodes.isEmpty)
                        } else {
                            let rtState = store.runtime?.state ?? "inactive"
                            let isTransitioning = ["starting", "verifying"].contains(rtState)
                            let badgeText: String = {
                                if running { return "独立隧道运行中" }
                                if rtState == "error" { return "隧道异常（已阻断）" }
                                if isTransitioning { return "核验连接中" }
                                return "隧道未运行（已阻断）"
                            }()
                            let badgeColor: Color = running ? p.mint : (rtState == "error" ? p.red : p.amber)
                            Badge(text: badgeText, color: badgeColor)
                            if !running && !isTransitioning {
                                Button("⟳ 重连当前节点") {
                                    Task { await store.reconnectSelectedNode() }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(store.busy || store.nodes.isEmpty)
                            }
                            Button("切回外部 VPN") {
                                Task {
                                    await store.setMode(.external)
                                    if store.errorMessage == nil {
                                        workspaceTab = .external
                                    }
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(store.busy)
                        }
                    }
                }

                if isManagedActive, let err = store.runtime?.error_message, !err.isEmpty, !running {
                    Text(tr(err))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.amber)
                } else if store.relayViaHostVpn && store.activeHostRelay == nil {
                    Text(tr("已开启「借道本机前置隧道」，但未检测到外部 VPN 运行（无外部代理隧道或 TUN 网卡）。请先启动外部前置 VPN，或切换回「单跳直出」；已阻断本机网卡直连以保护裸家宽节点。"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.amber)
                }
            }
        }
    }

    // MARK: - Compact Single-Row Subscription Bar

    private var compactSubscriptionsBar: some View {
        Surface(p, padding: 12) {
            if store.subscriptions.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: "link.badge.plus")
                        .font(.system(size: 13))
                        .foregroundStyle(p.secondary)
                    Text("尚未保存远程订阅源；支持导入 HTTPS 订阅链接、Clash YAML 节点或单节点分享链接。")
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 8)
                    Button("＋ 导入订阅 / 节点…") {
                        showImportSheet = true
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.busy)
                }
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(store.subscriptions.enumerated()), id: \.element.id) { index, sub in
                        if index > 0 {
                            Divider()
                        }
                        compactSubscriptionRow(sub, showImportButton: index == 0)
                    }
                }
            }
        }
    }

    private func compactSubscriptionRow(_ sub: ManagedVpnSubscription, showImportButton: Bool) -> some View {
        let used = (sub.upload_bytes ?? 0) + (sub.download_bytes ?? 0)
        let total = sub.total_bytes ?? 0
        let ratio = total > 0 ? min(1.0, Double(used) / Double(total)) : nil
        let quotaDetails: String = {
            var parts: [String] = []
            if total > 0 {
                parts.append("已用 \(formatBytes(used)) / \(formatBytes(total))")
            }
            if let exp = sub.expire_at, exp > 0 {
                parts.append("到期 \(formatUnixDate(exp))")
            } else if let synced = sub.last_synced_at, synced > 0 {
                parts.append("同步于 \(formatUnixTime(synced))")
            }
            return parts.joined(separator: " · ")
        }()

        return HStack(spacing: 10) {
            Text(sub.label.isEmpty ? sub.host : sub.label)
                .font(WatchTypography.captionStrong)
                .foregroundStyle(p.text)
                .lineLimit(1)

            if !sub.host.isEmpty && !sub.label.isEmpty && sub.host != sub.label {
                Text(sub.host)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }

            Badge(text: "\(sub.node_count) 节点", color: p.blue)

            if let ratio {
                ProgressView(value: ratio)
                    .progressViewStyle(.linear)
                    .tint(ratio > 0.9 ? p.amber : p.mint)
                    .frame(width: 96)
            }

            if !quotaDetails.isEmpty {
                Text(quotaDetails)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }

            if let err = sub.last_error, !err.isEmpty {
                Text("同步失败")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.amber)
                    .help(err)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                Button("↻ 更新订阅") {
                    Task { await store.syncSubscription(id: sub.id) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.busy)

                if showImportButton {
                    Button("＋ 导入节点") {
                        showImportSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.busy)
                }

                Menu {
                    Button("删除订阅及关联节点…", role: .destructive) {
                        pendingDeleteSubscription = sub
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 22, height: 22)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(store.busy)
            }
        }
    }

    // MARK: - Multi-Column Clickable Node Card Grid

    private var managedNodeGridSection: some View {
        Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 11) {
                HStack(spacing: 8) {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                regionPill(code: "ALL", title: "\(tr("全部")) (\(store.nodes.count))")
                                ForEach(availableRegions, id: \.code) { item in
                                    regionPill(
                                        code: item.code,
                                        title: "\(tr(ManagedVpnNode.regionLabel(item.code))) (\(item.count))"
                                    )
                                }
                            }
                        }

                    Spacer(minLength: 8)

                    Button {
                        let targetIds = filteredNodes.map(\.id)
                        Task { await store.probeBatch(ids: targetIds) }
                    } label: {
                        HStack(spacing: 5) {
                            if store.batchProbing {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "bolt.fill")
                                    .font(.system(size: 10.5, weight: .bold))
                            }
                            Text(
                                tr(store.batchProbing
                                    ? "正在测速…"
                                    : (filteredNodes.count == store.nodes.count
                                        ? "一键测速 (\(filteredNodes.count))"
                                        : "测速当前 (\(filteredNodes.count))"))
                            )
                            .font(WatchTypography.captionStrong)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.blue)
                    .controlSize(.small)
                    .disabled(store.busy || store.batchProbing || filteredNodes.isEmpty)
                    .help("并发实测列表内节点的热连接转发延迟与真实出口 IP")

                    Toggle("按延迟排序", isOn: $sortByLatency)
                        .toggleStyle(.checkbox)
                        .controlSize(.small)
                        .font(WatchTypography.caption)
                        .fixedSize()

                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11))
                            .foregroundStyle(p.secondary)
                        TextField("搜索节点或出口 IP…", text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(WatchTypography.caption)
                        if !searchQuery.isEmpty {
                            Button { searchQuery = "" } label: {
                                Image(systemName: "xmark.circle.fill").foregroundStyle(p.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 9)
                    .frame(width: 190, height: 27)
                    .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 7))
                    .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(p.border.opacity(0.7), lineWidth: 1))
                }

                if filteredNodes.isEmpty {
                    EmptyState(
                        symbol: "globe",
                        title: store.nodes.isEmpty ? "暂无独立节点" : "无匹配节点",
                        detail: store.nodes.isEmpty ? "请先在上方导入订阅链接或单个节点配置。" : "可清除地区筛选或搜索关键词。",
                        p: p
                    )
                } else {
                    Text("点击任意节点卡片即可切换候选或启用节点；当前选定节点延迟会自动短周期刷新，也可点上方「一键测速」并发实测全部节点。")
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)

                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: 285, maximum: 400), spacing: 10)],
                        spacing: 10
                    ) {
                        ForEach(filteredNodes) { node in
                            nodeCard(node)
                        }
                    }
                }
            }
        }
    }

    private func regionPill(code: String, title: String) -> some View {
        let active = regionFilter == code
        return Button {
            regionFilter = code
        } label: {
            Text(title)
                .font(active ? WatchTypography.captionStrong : WatchTypography.caption)
                .foregroundStyle(active ? p.text : p.secondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(active ? p.blue.opacity(0.16) : p.elevated.opacity(0.45), in: Capsule())
                .overlay(Capsule().strokeBorder(active ? p.blue.opacity(0.55) : p.border.opacity(0.6), lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private func handleNodeCardTap(_ node: ManagedVpnNode) {
        guard !store.busy else { return }
        if store.mode == .managed {
            let isAlreadyLive = store.selectedNodeID == node.id && store.runtime?.state == "running"
            guard !isAlreadyLive else { return }
            Task { await store.selectAndActivateNode(id: node.id) }
        } else {
            pendingActivateNode = node
        }
    }

    private func nodeCard(_ node: ManagedVpnNode) -> some View {
        let isSelected = store.selectedNodeID == node.id
        let isLive = store.mode == .managed && isSelected && store.runtime?.state == "running"
        let probing = store.probingNodeIDs.contains(node.id)
        let cardBg: Color = isLive
            ? p.mint.opacity(0.09)
            : (isSelected ? p.blue.opacity(0.08) : p.elevated.opacity(0.28))
        let cardBorder: Color = isLive
            ? p.mint.opacity(0.65)
            : (isSelected ? p.blue.opacity(0.55) : p.border.opacity(0.6))

        return VStack(alignment: .leading, spacing: 7) {
            // Line 1: status dot/checkmark + clean node name + right latency readout
            HStack(spacing: 6) {
                if isLive {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.mint)
                } else {
                    Circle()
                        .fill(isSelected ? p.blue : p.secondary.opacity(0.45))
                        .frame(width: 8, height: 8)
                }

                Text(node.cleanDisplayName)
                    .font(WatchTypography.bodyStrong)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .help(node.cleanDisplayName)

                Spacer(minLength: 4)

                if probing {
                    ProgressView().controlSize(.mini)
                } else if let ms = node.probe?.latency_ms {
                    Text("\(ms)ms")
                        .font(WatchTypography.monoSmall.weight(.semibold))
                        .foregroundStyle(latencyColor(ms))
                } else if let err = node.probe?.error, !err.isEmpty {
                    let shortTag = (err.contains("超时") || err.localizedCaseInsensitiveContains("timeout")) ? "超时" : "异常"
                    Text(tr(shortTag))
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.amber)
                        .help(tr(err))
                } else {
                    Text("--")
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary.opacity(0.6))
                }
            }

            // Line 2: compact protocol + egress IP / server_masked / short error + ⚡ probe + ⋯ menu
            HStack(spacing: 6) {
                Text(node.compactProtocolLabel)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)

                Text("·")
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.border)

                if let ip = node.probe?.egress_ip, !ip.isEmpty {
                    Text(ip + (node.probe?.country.map { " [\($0)]" } ?? ""))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.mint)
                        .lineLimit(1)
                } else if let err = node.probe?.error, !err.isEmpty {
                    Text(tr(err))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.amber)
                        .lineLimit(1)
                        .help(tr(err))
                } else {
                    Text(node.server_masked)
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Spacer(minLength: 4)

                Button {
                    Task { await store.probeNode(id: node.id) }
                } label: {
                    Image(systemName: "bolt.fill")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(probing ? p.secondary.opacity(0.4) : p.secondary)
                        .frame(width: 20, height: 18)
                }
                .buttonStyle(.borderless)
                .disabled(probing)
                .help("测速")

                Menu {
                    Button("测速") {
                        Task { await store.probeNode(id: node.id) }
                    }
                    .disabled(probing)

                    if store.mode == .managed {
                        Button(isLive ? "当前生效中" : (isSelected ? "重连此节点" : "切换至此节点")) {
                            Task { await store.selectAndActivateNode(id: node.id) }
                        }
                        .disabled(isLive || store.busy)
                    } else {
                        Button("核验并启用…") {
                            pendingActivateNode = node
                        }
                        .disabled(store.busy)

                        Button("仅设为候选（保持外部 VPN）") {
                            Task { await store.selectNode(id: node.id) }
                        }
                        .disabled(isSelected || store.busy)
                    }

                    if !node.isBuiltinService {
                        Divider()
                        Button("删除节点", role: .destructive) {
                            pendingDeleteNode = node
                        }
                        .disabled(store.busy)
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 20, height: 18)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
            }
        }
        .padding(11)
        .background(cardBg, in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(cardBorder, lineWidth: isLive || isSelected ? 1.5 : 1)
        )
        .contentShape(RoundedRectangle(cornerRadius: 10))
        .onTapGesture {
            handleNodeCardTap(node)
        }
    }

    // MARK: - Formatting & Helpers

    private func latencyColor(_ ms: UInt64) -> Color {
        if ms < 140 { return p.mint }
        if ms < 300 { return p.blue }
        return p.amber
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        let gb = Double(bytes) / 1_073_741_824.0
        if gb >= 1.0 { return String(format: "%.1f GB", gb) }
        let mb = Double(bytes) / 1_048_576.0
        return String(format: "%.0f MB", mb)
    }

    private func formatUnixDate(_ epoch: UInt64) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(epoch)))
    }

    private func formatUnixTime(_ epoch: UInt64) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(epoch)))
    }

    private func vpnExpectationSyncBadge(syncState: PolicySyncState) -> (text: String, color: Color) {
        switch syncState {
        case .applyFailed:
            return ("同步失败", p.red)
        case .pendingApply:
            return ("核验同步中…", p.amber)
        case .applied:
            let match = channelState(.claude)?.vpn_match ?? channelState(.openAI)?.vpn_match
            switch match?.verdict {
            case "matched":
                return ("已核验匹配", p.mint)
            case "mismatched":
                return ("偏离预期 · 已阻断", p.red)
            case "unknown", "stale":
                return ("VPN 未启用/待核验 · 已阻断", p.amber)
            default:
                return ("执行器已同步 · 待核验", p.secondary)
            }
        }
    }
}

private struct ManagedVpnImportSheet: View {
    @ObservedObject var store: ManagedVpnStore
    let p: Palette
    let onDismiss: () -> Void

    @State private var subscriptionLabel = ""
    @State private var rawText = ""
    @State private var previewPayload: ManagedVpnImportPreviewPayload?
    @State private var previewError: String?
    @State private var previewing = false

    private var isRemoteURL: Bool {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.hasPrefix("https://") && !trimmed.contains("\n") && !trimmed.contains(" ")
    }

    private func quotaText(_ q: ManagedVpnQuotaPreview) -> String? {
        var parts: [String] = []
        if let total = q.total_bytes, total > 0 {
            let used = (q.upload_bytes ?? 0) + (q.download_bytes ?? 0)
            let usedGB = Double(used) / 1_073_741_824.0
            let totalGB = Double(total) / 1_073_741_824.0
            parts.append(String(format: "流量 %.1f / %.1f GB", usedGB, totalGB))
        }
        if let exp = q.expire_at, exp > 0 {
            let f = DateFormatter()
            f.dateFormat = "yyyy-MM-dd"
            parts.append("到期 \(f.string(from: Date(timeIntervalSince1970: TimeInterval(exp))))")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("导入独立 VPN 节点或订阅").font(WatchTypography.pageTitle)
                    Text("粘贴 HTTPS 订阅链接（支持先拉取预览再导入）、Clash YAML 节点或分享链接。")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer()
                Button("取消", action: onDismiss)
            }

            if isRemoteURL {
                TextField("订阅备注名称（可选，例如：TAG 主力线路）", text: $subscriptionLabel)
                    .textFieldStyle(.roundedBorder)
            }

            TextEditor(text: $rawText)
                .font(WatchTypography.mono)
                .frame(height: 155)
                .padding(6)
                .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border, lineWidth: 1))

            HStack(spacing: 10) {
                Button(previewing ? (isRemoteURL ? "拉取解析中…" : "解析中…") : (isRemoteURL ? "拉取并预览订阅" : "预览解析结果")) {
                    Task {
                        previewing = true
                        previewError = nil
                        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
                        let result = await store.previewImport(
                            text: isRemoteURL ? nil : trimmed,
                            url: isRemoteURL ? trimmed : nil,
                            label: isRemoteURL ? subscriptionLabel : nil,
                            provider: "custom"
                        )
                        previewing = false
                        switch result {
                        case .success(let payload):
                            previewPayload = payload
                        case .failure(let error):
                            previewPayload = nil
                            previewError = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(.bordered)
                .disabled(previewing || rawText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Text("自动解码 Unicode 国旗并过滤流量/到期伪节点；支持 Shadowsocks Obfs 与 Reality 自动解析。")
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                Spacer()
            }

            if let err = previewError {
                InlineNotice(title: "解析失败", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            } else if let payload = previewPayload, !payload.nodes.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text("解析预览（共 \(payload.nodes.count) 个可用节点，密钥已脱敏）")
                            .font(WatchTypography.captionStrong)
                        if let label = payload.subscription_label, !label.isEmpty {
                            Badge(text: label, color: p.blue)
                        }
                        if let q = payload.quota, let qText = quotaText(q) {
                            Text(qText).font(WatchTypography.small).foregroundStyle(p.mint)
                        }
                        Spacer()
                    }
                    ScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(payload.nodes) { node in
                                HStack(spacing: 8) {
                                    Badge(text: node.protocol_label, color: p.blue)
                                    Text(node.cleanDisplayName).font(WatchTypography.captionStrong)
                                    Text(node.server_masked).font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                                    Spacer()
                                }
                                .padding(7)
                                .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }
                    .frame(maxHeight: 135)
                }
            }

            HStack {
                Text("订阅地址与节点密钥仅存于本机 0600 私密库。")
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                Spacer()
                Button("取消", action: onDismiss)
                Button(store.busy ? "导入中…" : "确认安全导入") {
                    Task {
                        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
                        let ok = await store.commitImport(
                            text: isRemoteURL ? nil : trimmed,
                            url: isRemoteURL ? trimmed : nil,
                            label: isRemoteURL ? subscriptionLabel : nil,
                            provider: "custom"
                        )
                        if ok { onDismiss() }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.busy || rawText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 660)
        .foregroundStyle(p.text)
        .background(p.surface)
    }
}

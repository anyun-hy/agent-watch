import SwiftUI

/// High-density engineer workbench for Page 3 (`VPN 与节点` / `隧道与节点`):
/// - Explicitly separates tab preview (`预览中`) from live active runtime mode (`● 当前生效`) with 1-click mode activation.
/// - External VPN workspace: 6-cell monospace telemetry matrix + inline 1-click `[核准当前节点为新基准]` drift self-heal + compact supervision gate controls.
/// - Built-in `sing-box` workspace: compact runtime/quota bars + high-density multi-column node grid (12+ nodes per screen) with protocol/obfuscation badges, monospace RTT badges (`<80ms` mint, `80-200ms` amber, `>200ms / timeout` red), and 1-click node activation.
struct VpnNodesPage: View {
    @ObservedObject var store: ManagedVpnStore
    @ObservedObject var switcher: SwitcherStore
    let p: Palette
    var channelState: (MonitoredProduct) -> FamilyChannelMonitorState?
    var vpnSupervision: VpnSupervisionSnapshotModel? = nil
    var openEnvironmentSettings: (() -> Void)? = nil
    var preferredInitialTab: ManagedVpnMode? = nil

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var vpnModeNamespace
    @State private var workspaceTab: ManagedVpnMode = .external
    @State private var didInitializeTab = false
    @State private var regionFilter: String = "ALL"
    @State private var searchQuery: String = ""
    @State private var sortByLatency: Bool = false
    @State private var showImportSheet = false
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
            let protoBadge = engineerProtocolBadge(for: node).label
            let matchesQuery = q.isEmpty
                || node.name.localizedCaseInsensitiveContains(q)
                || node.cleanDisplayName.localizedCaseInsensitiveContains(q)
                || node.protocol_label.localizedCaseInsensitiveContains(q)
                || protoBadge.localizedCaseInsensitiveContains(q)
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
        VStack(alignment: .leading, spacing: 12) {
            pageHeader
            inactiveModePreviewStrip
            vpnForwardPathStrip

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
                    .accessibilityLabel(tr("关闭提示"))
                }
            }
            if let err = store.errorMessage, !err.isEmpty {
                InlineNotice(title: "VPN 操作未完成", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }
            if workspaceTab == .external, switcher.failure, !switcher.message.isEmpty {
                InlineNotice(title: "监督基线保存未完成", detail: switcher.message, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            }

            regionMismatchBanner

            Group {
                if workspaceTab == .external {
                    externalWorkspace
                } else {
                    managedWorkspace
                }
            }
            .animation(nil, value: workspaceTab)
        }
        .onAppear {
            if !didInitializeTab {
                workspaceTab = preferredInitialTab ?? store.mode
                didInitializeTab = true
            }
        }
        .onChange(of: store.mode) { _, newMode in
            if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
                withAnimation(anim) { workspaceTab = newMode }
            } else {
                workspaceTab = newMode
            }
        }
        .task {
            await store.refreshIfNeeded(maxAge: 5.0, yieldForTransition: true)
        }
        .sheet(isPresented: $showImportSheet) {
            ManagedVpnImportSheet(store: store, p: p) { showImportSheet = false }
                .watchDisplayEnvironment()
        }
        .alert(
            tr("删除节点"),
            isPresented: Binding(get: { pendingDeleteNode != nil }, set: { if !$0 { pendingDeleteNode = nil } }),
            presenting: pendingDeleteNode
        ) { node in
            Button(tr("删除节点"), role: .destructive) {
                Task { await store.deleteNode(id: node.id) }
            }
            Button(tr("取消"), role: .cancel) {}
        } message: { node in
            Text(tr("将从本机私密凭据库移除「\(node.cleanDisplayName)」及关联密钥，不影响其他节点。"))
        }
        .alert(
            tr("删除订阅源"),
            isPresented: Binding(get: { pendingDeleteSubscription != nil }, set: { if !$0 { pendingDeleteSubscription = nil } }),
            presenting: pendingDeleteSubscription
        ) { sub in
            Button(tr("删除订阅及关联节点"), role: .destructive) {
                Task { await store.deleteSubscription(id: sub.id) }
            }
            Button(tr("取消"), role: .cancel) {}
        } message: { sub in
            Text(tr("将删除订阅「\(sub.label.isEmpty ? sub.host : sub.label)」（\(sub.host)）及其同步的 \(sub.node_count) 个节点与私密订阅地址。"))
        }
    }

    // MARK: - Clean Engineer Header & Explicit Mode Selector Bar

    private var activeModeHeaderBadge: (text: String, color: Color) {
        if store.mode == .managed {
            let rawName = store.selectedNode?.cleanDisplayName ?? store.runtime?.node_name ?? "未选节点"
            let ready = store.runtime?.state == "running"
            return ("当前生效：独立内置隧道（\(rawName)）", ready ? p.mint : p.amber)
        } else {
            let verdict = channelState(.claude)?.vpn_match?.verdict ?? channelState(.openAI)?.vpn_match?.verdict
            let syncApplied = switcher.policySyncState == nil || switcher.policySyncState == .applied
            if switcher.isSavedGuardPaused && store.externalController?.available == true {
                return ("当前生效：复用外部 VPN", p.mint)
            }
            let ready = syncApplied
                && !isExternalVpnSupervisionBlocking
                && (verdict == "matched" || (verdict == nil && store.externalController?.available == true))
            return ("当前生效：复用外部 VPN", ready ? p.mint : p.amber)
        }
    }

    private var pageHeader: some View {
        let badge = activeModeHeaderBadge
        return ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 10) {
                        Text(tr(Page.vpn.sidebarTitle))
                            .font(WatchTypography.pageTitle)
                            .accessibilityAddTraits(.isHeader)
                        Badge(text: badge.text, color: badge.color)
                    }
                    Text(tr("切换复用本机外部 VPN 或独立内置 sing-box 隧道，管理多节点订阅与实时测速。"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 10)
                modeSegmentedControl
            }
            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 10) {
                        Text(tr(Page.vpn.sidebarTitle))
                            .font(WatchTypography.pageTitle)
                            .accessibilityAddTraits(.isHeader)
                        Badge(text: badge.text, color: badge.color)
                    }
                    Text(tr("切换复用本机外部 VPN 或独立内置 sing-box 隧道，管理多节点订阅与实时测速。"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                modeSegmentedControl
            }
        }
    }

    private var vpnForwardPathStrip: some View {
        let isManaged = store.mode == .managed
        let managedRunning = store.runtime?.state == "running"
        let guardPaused = switcher.isSavedGuardPaused
        let bgFresh = switcher.backgroundError.isEmpty && (switcher.background.map { Date().timeIntervalSince1970 - $0.observed_at <= 35 } ?? false)
        let guardHealthy = bgFresh && switcher.background?.services.first(where: { $0.id == "guard" })?.healthy == true
        let pfActive = !guardPaused && guardHealthy
        let pfLabel = guardPaused ? "已暂停解除" : (guardHealthy ? "保护就绪" : "待核对")
        let tunnelTitle = isManaged ? "内置隧道" : (store.externalController?.client_label?.isEmpty == false ? (store.externalController?.client_label ?? "外部代理") : "外部代理")
        let tunnelDetail: String = {
            if isManaged {
                let name = store.selectedNode?.cleanDisplayName ?? store.runtime?.node_name ?? "未选节点"
                return managedRunning ? name : "\(name) (\(tr("未启动")))"
            }
            if let portMode = store.externalController?.current_mode, !portMode.isEmpty {
                return portMode.uppercased()
            }
            return switcher.currentEnvironment?.display_facts?.local?.tag?.api?.mode?.uppercased() ?? "等待采样"
        }()
        let envHistorical = switcher.currentEnvironmentIsHistorical
        let rawExitIP: String? = isManaged && !managedRunning
            ? nil
            : switcher.currentEnvironment?.egress_reference?.ip
        let exitIP: String = {
            if isManaged && !managedRunning { return "隧道未运行" }
            guard let rawExitIP, !rawExitIP.isEmpty else { return "待取得" }
            return envHistorical ? "\(rawExitIP) (\(tr("历史")))" : rawExitIP
        }()
        let exitNode: String = {
            if isManaged {
                return store.selectedNode?.cleanDisplayName ?? "独立节点"
            }
            return liveExternalActiveNode ?? "外部节点"
        }()
        let bgColors: [Color] = p.dark
            ? [Color(red: 0.08, green: 0.13, blue: 0.21), Color(red: 0.10, green: 0.16, blue: 0.24)]
            : [p.blue.opacity(0.06), p.elevated.opacity(0.85)]

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text(tr("当前转发路径"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Badge(text: isManaged ? "独立内置隧道" : "外部 VPN", color: isManaged ? (managedRunning ? p.mint : p.amber) : p.blue)
                Spacer(minLength: 6)
                Text(tr(guardPaused ? "保护已暂停" : (pfActive ? "PF 双锚点保护中" : "PF 状态待核对")))
                    .font(WatchTypography.small)
                    .foregroundStyle(pfActive ? p.mint : p.amber)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    vpnPathNode(title: "本机接口", detail: isManaged ? (managedRunning ? "Root TUN" : "隧道未运行") : (store.externalController?.tun_enabled == true ? "TUN 已开启" : "系统接口"), accent: p.secondary)
                    Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(pfActive ? p.mint : p.amber)
                    vpnPathNode(title: "PF 双锚点", detail: pfLabel, accent: pfActive ? p.mint : p.amber)
                    Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(p.blue)
                    vpnPathNode(title: tunnelTitle, detail: tunnelDetail, accent: p.blue)
                    Image(systemName: "arrow.right").font(.system(size: 10, weight: .bold)).foregroundStyle(envHistorical ? p.amber : p.mint)
                    vpnPathNode(title: exitNode, detail: exitIP, accent: envHistorical ? p.amber : p.mint)
                }
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        vpnPathNode(title: "本机接口", detail: isManaged ? (managedRunning ? "Root TUN" : "隧道未运行") : (store.externalController?.tun_enabled == true ? "TUN 已开启" : "系统接口"), accent: p.secondary)
                        vpnPathNode(title: "PF 双锚点", detail: pfLabel, accent: pfActive ? p.mint : p.amber)
                    }
                    HStack(spacing: 6) {
                        vpnPathNode(title: tunnelTitle, detail: tunnelDetail, accent: p.blue)
                        vpnPathNode(title: exitNode, detail: exitIP, accent: envHistorical ? p.amber : p.mint)
                    }
                }
            }
        }
        .padding(12)
        .background(
            LinearGradient(colors: bgColors, startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(p.border, lineWidth: 0.75)
        )
    }

    private func vpnPathNode(title: String, detail: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(tr(title))
                .font(WatchTypography.smallStrong)
                .foregroundStyle(p.text)
                .lineLimit(1)
            Text(tr(detail))
                .font(WatchTypography.monoMicro)
                .foregroundStyle(accent == p.secondary ? p.secondary : accent)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .background(p.surface.opacity(p.dark ? 0.65 : 0.90), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(accent.opacity(0.26), lineWidth: 0.6))
    }

    private var modeSegmentedControl: some View {
        HStack(spacing: 3) {
            modeTabPill(mode: .external, title: "复用本机外部 VPN")
            modeTabPill(mode: .managed, title: "独立内置 VPN 隧道")
        }
        .padding(3)
        .background(p.elevated, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(p.border, lineWidth: 0.6)
        )
    }

    @ViewBuilder
    private var inactiveModePreviewStrip: some View {
        if workspaceTab != store.mode {
            HStack(spacing: 10) {
                Image(systemName: "eye")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(p.amber)
                Text(tr(workspaceTab == .managed
                        ? "当前正在预览「独立内置 VPN 隧道」，尚未接管实时受控流量。"
                        : "当前正在预览「复用本机外部 VPN」，实时流量仍由独立内置隧道承载。"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.text)
                Spacer(minLength: 8)
                Button {
                    activateMode(workspaceTab)
                } label: {
                    Text(tr("切换并启用此模式"))
                        .font(WatchTypography.captionStrong)
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .controlSize(.small)
                .disabled(store.busy)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(p.amber.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.amber.opacity(0.3), lineWidth: 0.5))
        }
    }

    private func modeTabPill(mode: ManagedVpnMode, title: String) -> some View {
        let isViewing = workspaceTab == mode
        let isRuntimeActive = store.mode == mode
        return Button {
            guard workspaceTab != mode else { return }
            if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
                withAnimation(anim) { workspaceTab = mode }
            } else {
                workspaceTab = mode
            }
        } label: {
            HStack(spacing: 6) {
                if isRuntimeActive {
                    Circle()
                        .fill(p.mint)
                        .frame(width: 6, height: 6)
                }
                Text(tr(title))
                    .font(isViewing ? WatchTypography.captionStrong : WatchTypography.caption)
                    .foregroundStyle(isViewing ? p.text : p.secondary)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 5)
            .background {
                if isViewing {
                    if !reduceMotion {
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(p.surface)
                            .shadow(color: Color.black.opacity(p.dark ? 0.30 : 0.08), radius: 2, x: 0, y: 1)
                            .matchedGeometryEffect(id: "vpnModeThumb", in: vpnModeNamespace)
                    } else {
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(p.surface)
                            .shadow(color: Color.black.opacity(p.dark ? 0.30 : 0.08), radius: 2, x: 0, y: 1)
                    }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(WatchPressButtonStyle())
    }

    private func activateMode(_ target: ManagedVpnMode) {
        guard !store.busy else { return }
        if target == .external {
            Task {
                await store.setMode(.external)
                if store.errorMessage == nil {
                    workspaceTab = store.mode
                }
            }
        } else {
            if store.nodes.isEmpty && !store.isFixture {
                showImportSheet = true
                return
            }
            Task {
                if !store.isFixture, let id = store.selectedNodeID ?? store.nodes.first?.id {
                    await store.selectAndActivateNode(id: id)
                } else {
                    await store.setMode(.managed)
                }
                if store.errorMessage == nil {
                    workspaceTab = store.mode
                }
            }
        }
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
            Surface(p, padding: 10) {
                HStack(spacing: 10) {
                    Image(systemName: "globe.americas.fill")
                        .foregroundStyle(p.blue)
                    Text(tr("当前通道出口地区为 \(activeCC)，与已保存的「环境设置」（\(savedCC) · \(switcher.savedTargetTimezone)）不一致。"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.text)
                    Spacer(minLength: 8)
                    if let openEnvironmentSettings {
                        Button(tr("前往同步环境设置 →")) {
                            openEnvironmentSettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }
        }
    }

    // MARK: - Workspace 1: High-Density Engineer External VPN Supervision

    private var externalWorkspace: some View {
        VStack(alignment: .leading, spacing: 10) {
            externalSupervisionCard
            externalQuietManagedFooter
        }
    }

    private var liveExternalActiveNode: String? {
        if let n = store.externalController?.active_node?.trimmingCharacters(in: .whitespacesAndNewlines),
           !n.isEmpty {
            return ManagedVpnNode.normalizeEscapedUnicode(n)
        }
        let tagAPI = switcher.currentEnvironment?.display_facts?.local?.tag?.api
        let fallback = (tagAPI?.mode?.lowercased() == "global" ? tagAPI?.global_node : tagAPI?.selected_node)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let fallback, !fallback.isEmpty {
            return ManagedVpnNode.normalizeEscapedUnicode(fallback)
        }
        if let diff = vpnSupervision?.differences.first(where: { $0.field == "expected_node" }),
           !diff.observed.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return ManagedVpnNode.normalizeEscapedUnicode(diff.observed)
        }
        return nil
    }

    private var savedApprovedBaselineNode: String? {
        let raw = (vpnSupervision?.expectation?.expected_node ?? switcher.savedVpnExpectationModel.expected_node ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        return ManagedVpnNode.normalizeEscapedUnicode(raw)
    }

    private var hasExternalNodeOrChainDrift: Bool {
        let driftFields: Set<String> = ["expected_node", "expected_chain", "node_mismatch", "proxy_group"]
        if let sup = vpnSupervision {
            if sup.differences.contains(where: { driftFields.contains($0.field) }) {
                return true
            }
            if (sup.vpn_match?.reasons ?? []).contains(where: {
                $0.contains("node_mismatch") || $0.contains("expected_node") || $0.contains("expected_chain")
            }) {
                return true
            }
        }
        for prod in [MonitoredProduct.claude, MonitoredProduct.openAI] {
            if let reasons = channelState(prod)?.vpn_match?.reasons,
               reasons.contains(where: {
                   $0.contains("node_mismatch") || $0.contains("expected_node") || $0.contains("expected_chain")
               }) {
                return true
            }
        }
        if let expected = savedApprovedBaselineNode,
           let actual = liveExternalActiveNode,
           expected != actual {
            return true
        }
        if isExternalVpnSupervisionBlocking {
            let saved = switcher.savedVpnExpectationModel
            if !saved.expected_chain.isEmpty || !(vpnSupervision?.expectation?.expected_chain ?? []).isEmpty {
                return true
            }
        }
        return false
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

    private var externalDriftHeadline: String {
        if let nodeDiff = vpnSupervision?.differences.first(where: { $0.field == "expected_node" }) {
            let exp = ManagedVpnNode.normalizeEscapedUnicode(nodeDiff.expected)
            let obs = ManagedVpnNode.normalizeEscapedUnicode(nodeDiff.observed)
            return "检测到外部节点漂移：当前实际节点「\(obs)」≠ 已核准基准「\(exp)」，PF 内核双死锁已 1ms 瞬断挂起防漏。"
        }
        if let chainDiff = vpnSupervision?.differences.first(where: { $0.field == "expected_chain" }) {
            let obs = ManagedVpnNode.normalizeEscapedUnicode(chainDiff.observed)
            let exp = ManagedVpnNode.normalizeEscapedUnicode(chainDiff.expected)
            return "检测到代理链路漂移：实测链「\(obs)」≠ 已核准基准链「\(exp)」，PF 内核守护已断流挂起保护。"
        }
        if let expected = savedApprovedBaselineNode,
           let actual = liveExternalActiveNode,
           expected != actual {
            return "检测到外部节点切换：当前实际节点「\(actual)」≠ 已核准基准「\(expected)」，点击右侧一键核准为新基准。"
        }
        if let sup = vpnSupervision {
            if !sup.differences.isEmpty {
                let items = sup.differences.map { diff in
                    "\(diff.field): 预期 \(ManagedVpnNode.normalizeEscapedUnicode(diff.expected)) ≠ 实测 \(ManagedVpnNode.normalizeEscapedUnicode(diff.observed))"
                }
                return "外部 VPN 运行态偏离监督基准（" + items.joined(separator: "；") + "），PF 内核守护已断流保护。"
            }
            if sup.requires_migration == true {
                return "外部 VPN 监督基准待迁移核准，确认后立即放行 PF 内核隧道通道。"
            }
        }
        let saved = switcher.savedVpnExpectationModel
        if !saved.expected_chain.isEmpty || saved.expected_rules_digest != nil {
            return "已保存基线包含旧版代理链或规则摘要约束，与当前客户端运行态不一致。"
        }
        return "外部 VPN 实时状态偏离已核准监督基准，PF 内核双死锁已 1ms 瞬断挂起保护。"
    }

    private func approveCurrentNodeAsNewBaseline() {
        Task {
            _ = await switcher.adoptCurrentLiveVpnExpectation(from: store.externalController)
            _ = await switcher.confirmBaseline()
            await switcher.refreshBackground()
            await store.refresh()
        }
    }

    private var resolvedMixedProxyEndpoint: (endpoint: String, verified: Bool) {
        let proxyRow = switcher.currentEnvironment?.rows.first(where: { $0.id == "proxy" })
        let candidates: [String] = [
            proxyRow?.current ?? "",
            vpnSupervision?.expectation?.proxy_url ?? "",
            switcher.savedVpnExpectationModel.proxy_url,
            switcher.vpnExpectationDraft.proxy_url
        ]
        for raw in candidates {
            for token in raw.components(separatedBy: CharacterSet(charactersIn: " ·\t\n")) {
                let cleaned = token
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .replacingOccurrences(of: "http://", with: "")
                    .replacingOccurrences(of: "https://", with: "")
                if cleaned.hasPrefix("127.0.0.1:") || cleaned.hasPrefix("[::1]:") || cleaned.hasPrefix("localhost:") {
                    let ok = (proxyRow?.state == "ok") || (store.externalController?.available == true)
                    return (cleaned, ok)
                }
            }
        }
        let ok = store.externalController?.available == true
        return (ok ? "127.0.0.1:7890" : "127.0.0.1:--", ok)
    }

    private var externalSupervisionCard: some View {
        let ext = store.externalController
        let tagAPI = switcher.currentEnvironment?.display_facts?.local?.tag?.api
        let rules = switcher.currentEnvironment?.display_facts?.local?.rules
        let proxyRow = switcher.currentEnvironment?.rows.first(where: { $0.id == "proxy" })
        let tunRow = switcher.currentEnvironment?.rows.first(where: { $0.id == "tun" })
        let routingRow = switcher.currentEnvironment?.rows.first(where: { $0.id == "routing" })

        // Cell 1: 控制器内核与 API 端口
        let controllerDisplay: (value: String, tint: Color) = {
            let sourcePort: String? = {
                for src in [proxyRow?.source, tagAPI?.reason] {
                    guard let s = src?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { continue }
                    if s.contains("127.0.0.1:") || s.contains(".sock") || s.contains("ipc") || s.contains("909") {
                        return s
                    }
                }
                return nil
            }()
            if let ext {
                let kernel = (ext.client_label?.isEmpty == false) ? ext.client_label! : (ext.available ? "TAG / Mihomo" : "未连接控制器")
                if ext.available {
                    let suffix = sourcePort ?? "IPC/REST 已连接"
                    return ("\(kernel) · \(suffix)", p.mint)
                }
                return ("\(kernel) · API 离线", p.amber)
            }
            if tagAPI?.state == "available" || (tagAPI?.mode?.isEmpty == false) {
                return ("TAG / Mihomo · \(sourcePort ?? "API 就绪")", p.mint)
            }
            return ("未检测到外部控制器 API", p.amber)
        }()

        // Cell 2: 混合代理监听 127.0.0.1:PORT
        let mixedProxy = resolvedMixedProxyEndpoint
        let proxyListenDisplay: (value: String, tint: Color) = (
            mixedProxy.verified ? "\(mixedProxy.endpoint) · CONNECT ✓" : "\(mixedProxy.endpoint) · 待核验",
            mixedProxy.verified ? p.mint : p.amber
        )

        // Cell 3: TUN 网卡状态
        let tunDisplay: (value: String, tint: Color) = {
            let ifaceName: String? = {
                guard let cur = tunRow?.current?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !cur.isEmpty, cur != "未知", cur != "关闭" else { return nil }
                return cur
            }()
            if let tun = ext?.tun_enabled {
                if tun {
                    return ("\(ifaceName ?? "utun") · 全局路由已开启", p.mint)
                }
                return ("OFF · TUN 未开启", switcher.savedVpnExpectationModel.require_tun == true ? p.red : p.amber)
            }
            if let tunRow {
                if tunRow.state == "ok" {
                    return ("\(ifaceName ?? "utun") · 已开启", p.mint)
                }
                return ("OFF / 待核验", p.amber)
            }
            return ("UNKNOWN · 待采样", p.secondary)
        }()

        // Cell 4: 路由模式 GLOBAL / RULE
        let rawMode = ext?.current_mode ?? tagAPI?.mode ?? rules?.actual_mode
        let routeModeDisplay: (value: String, tint: Color) = {
            switch rawMode?.lowercased() {
            case "global":
                return ("GLOBAL · 全局单出口", p.mint)
            case "rule":
                let grp = ext?.active_group.map(ManagedVpnNode.normalizeEscapedUnicode) ?? selectedProxyGroup
                return ("RULE · 组 \(grp)", p.blue)
            case "direct":
                return ("DIRECT · 直连暴露 (已阻断)", p.red)
            case .some(let other) where !other.isEmpty:
                return (other.uppercased(), p.text)
            default:
                return ("UNKNOWN · 待确认", p.secondary)
            }
        }()

        // Cell 5: 当前实际节点 vs 已核准基准节点
        let actualNode = liveExternalActiveNode ?? "待读取"
        let baselineNode = savedApprovedBaselineNode
        let nodeCompareDisplay: (value: String, tint: Color, tooltip: String) = {
            if let base = baselineNode {
                if liveExternalActiveNode == nil {
                    return ("实测 待读取 | 基准 \(base)", p.amber, "实测: 待读取\n已核准基准: \(base)")
                }
                if actualNode == base && !hasExternalNodeOrChainDrift {
                    return ("\(actualNode) == 基准 ✓", p.mint, "实测与已核准基准一致：\(actualNode)")
                }
                return ("实测 \(actualNode) ≠ 基准 \(base)", p.red, "当前实际节点: \(actualNode)\n已核准基准节点: \(base)")
            } else if hasExternalNodeOrChainDrift {
                return ("实测 \(actualNode) · 链路/组漂移", p.amber, "当前实际节点: \(actualNode)（与已保存代理链或策略组不一致）")
            } else if switcher.savedVpnExpectationModel.configured {
                let grp = switcher.savedVpnExpectationModel.proxy_group.isEmpty ? "GLOBAL" : ManagedVpnNode.normalizeEscapedUnicode(switcher.savedVpnExpectationModel.proxy_group)
                return ("实测 \(actualNode) | 基准 同组宽松(\(grp))", p.text, "当前实际节点: \(actualNode)\n未锁定单节点，仅核验策略组 \(grp)")
            } else {
                return ("实测 \(actualNode) | 基准 未初始化", p.amber, "当前实际节点: \(actualNode)\n尚未核准保存外部监督基准")
            }
        }()

        // Cell 6: Anthropic / OpenAI 分流覆盖核验
        let aiRoutingDisplay: (value: String, tint: Color, tooltip: String) = {
            if rawMode?.lowercased() == "global" {
                return (
                    "GLOBAL 100% 穿透 · Claude/OpenAI 全覆盖",
                    p.mint,
                    "全局模式 (GLOBAL) 下所有 Anthropic / OpenAI / Codex 域名均强制走单一隧道出口，零规则表漏配风险。"
                )
            }
            if let rules {
                let missing = rules.missing_domains ?? []
                let bypass = rules.bypass_domains ?? []
                let disabled = rules.disabled_domains ?? []
                let coveredCount = rules.covered_domains?.count ?? 0
                if missing.isEmpty && bypass.isEmpty && disabled.isEmpty {
                    let detailTag = routingRow?.detail ?? (coveredCount > 0 ? "\(coveredCount) 核心域名命中" : "全部命中")
                    return (
                        "Anthropic + OpenAI 全命中 (\(detailTag))",
                        p.mint,
                        "规则表已完整覆盖 Anthropic 与 OpenAI / Codex 受保护域名。"
                    )
                }
                var tipParts: [String] = []
                if !missing.isEmpty { tipParts.append("未覆盖: " + missing.joined(separator: ", ")) }
                if !bypass.isEmpty { tipParts.append("DIRECT 绕行: " + bypass.joined(separator: ", ")) }
                if !disabled.isEmpty { tipParts.append("已禁用规则: " + disabled.joined(separator: ", ")) }
                return (
                    "缺漏 \(missing.count) · 绕行 \(bypass.count) · 禁用 \(disabled.count)",
                    (!bypass.isEmpty || !missing.isEmpty) ? p.red : p.amber,
                    tipParts.joined(separator: "\n")
                )
            }
            if let routingRow {
                let ok = routingRow.state == "ok"
                return (
                    routingRow.detail.isEmpty ? routingRow.statusLabel : routingRow.detail,
                    ok ? p.mint : p.amber,
                    routingRow.detail
                )
            }
            return (
                "待扫描规则表 (Claude / OpenAI)",
                p.secondary,
                "运行环境检测后展示 Anthropic / OpenAI 分流规则命中详情。"
            )
        }()

        let showDriftSelfHeal = hasExternalNodeOrChainDrift || isExternalVpnSupervisionBlocking

        return Surface(p, padding: 12) {
            VStack(alignment: .leading, spacing: 10) {
                // Header
                HStack(alignment: .center, spacing: 8) {
                    Text(tr("外部代理实时遥测与守护监督矩阵"))
                        .font(WatchTypography.section)
                        .foregroundStyle(p.text)

                    if let syncState = switcher.policySyncState {
                        let badge = vpnExpectationSyncBadge(syncState: syncState)
                        Badge(text: badge.text, color: badge.color)
                    } else if showDriftSelfHeal {
                        Badge(text: "节点/基线漂移 · 待核准", color: p.red)
                    } else if ext?.available == true {
                        Badge(text: "遥测就绪", color: p.mint)
                    } else {
                        Badge(text: "外部客户端待连接", color: p.amber)
                    }

                    Spacer(minLength: 8)

                    Text(tr("只读 IPC/REST 监听 · 绝不篡改客户端配置"))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                }

                // Prominent 1-Click Drift Self-Heal Banner
                if showDriftSelfHeal {
                    HStack(alignment: .center, spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(p.red)

                        Text(tr(externalDriftHeadline))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.text)
                            .fixedSize(horizontal: false, vertical: true)

                        Spacer(minLength: 8)

                        Button {
                            approveCurrentNodeAsNewBaseline()
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.system(size: 11, weight: .semibold))
                                Text(tr("核准当前节点为新基准"))
                                    .font(WatchTypography.captionStrong)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.blue)
                        .controlSize(.small)
                        .disabled(switcher.busy)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(p.red.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.red.opacity(0.34), lineWidth: 0.5))
                }

                // 6-Cell Monospace Telemetry Matrix (3x2)
                LazyVGrid(
                    columns: Array(repeating: GridItem(.flexible(minimum: 200), spacing: 8), count: 3),
                    spacing: 8
                ) {
                    telemetryCell(
                        label: "控制器内核与 API 端口",
                        value: controllerDisplay.value,
                        tint: controllerDisplay.tint
                    )
                    telemetryCell(
                        label: "上游代理监听",
                        value: proxyListenDisplay.value,
                        tint: proxyListenDisplay.tint,
                        tooltip: "用于通道出口核验与代理连通探测，不篡改外部 VPN 配置"
                    )
                    telemetryCell(
                        label: "TUN 网卡状态",
                        value: tunDisplay.value,
                        tint: tunDisplay.tint
                    )
                    telemetryCell(
                        label: "路由模式 GLOBAL / RULE",
                        value: routeModeDisplay.value,
                        tint: routeModeDisplay.tint
                    )
                    telemetryNodeComparisonCell(
                        value: nodeCompareDisplay.value,
                        tint: nodeCompareDisplay.tint,
                        tooltip: nodeCompareDisplay.tooltip,
                        showQuickApprove: hasExternalNodeOrChainDrift || (!switcher.savedVpnExpectationModel.configured && liveExternalActiveNode != nil)
                    )
                    telemetryCell(
                        label: "Anthropic / OpenAI 分流覆盖核验",
                        value: aiRoutingDisplay.value,
                        tint: aiRoutingDisplay.tint,
                        tooltip: aiRoutingDisplay.tooltip
                    )
                }

                Divider()

                // Compact Supervision Gate Controls
                externalGateControlsSection
            }
        }
    }

    private func telemetryCell(
        label: String,
        value: String,
        tint: Color,
        tooltip: String? = nil
    ) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(tr(label))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .lineLimit(1)
            Text(value)
                .font(WatchTypography.monoSmall.weight(.semibold))
                .foregroundStyle(tint)
                .lineLimit(1)
                .truncationMode(.tail)
                .textSelection(.enabled)
                .help(tooltip ?? value)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 7))
        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
    }

    private func telemetryNodeComparisonCell(
        value: String,
        tint: Color,
        tooltip: String,
        showQuickApprove: Bool
    ) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(tr("当前实际节点 vs 已核准基准节点"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if showQuickApprove {
                    Button {
                        approveCurrentNodeAsNewBaseline()
                    } label: {
                        Text(tr("核准当前节点为新基准"))
                            .font(WatchTypography.custom(10.5, weight: .semibold))
                            .foregroundStyle(p.blue)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(p.blue.opacity(0.11), in: Capsule())
                            .overlay(Capsule().strokeBorder(p.blue.opacity(0.28), lineWidth: 0.5))
                    }
                    .buttonStyle(WatchPressButtonStyle())
                    .disabled(switcher.busy)
                    .help(tr("一键将当前实际节点与出口 IP 核准为最新监督基准"))
                }
            }
            Text(value)
                .font(WatchTypography.monoSmall.weight(.semibold))
                .foregroundStyle(tint)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(tooltip)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 7.5)
        .background(
            (hasExternalNodeOrChainDrift ? p.red.opacity(0.075) : p.elevated.opacity(0.68)),
            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
        )
        .overlay {
            if hasExternalNodeOrChainDrift {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(p.red.opacity(0.38), lineWidth: 0.5)
            }
        }
    }

    // MARK: - External Supervision Gate Pickers & Baseline Controls

    private var selectedRunningMode: String {
        "global"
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

    private func syncDraftFromLiveExternal() {
        if let ext = store.externalController, ext.available {
            let group = "GLOBAL"
            let matchedGroup = ext.groups.first(where: { $0.name == group })
            let node = matchedGroup?.resolved_leaf ?? ext.active_node ?? matchedGroup?.nodes.first ?? ""
            switcher.updateVpnExpectationDraft(
                proxyGroup: group,
                runningMode: "global",
                expectedNode: node,
                requireTun: .some(true)
            )
            return
        }
        if let api = switcher.currentEnvironment?.display_facts?.local?.tag?.api {
            let node = (api.global_node ?? api.selected_node) ?? ""
            switcher.updateVpnExpectationDraft(
                proxyGroup: "GLOBAL",
                runningMode: "global",
                expectedNode: node,
                requireTun: .some(true)
            )
        }
    }

    private func handleRunningModeSelection(_: String) {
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
            expectedNode: nextNode,
            requireTun: .some(true)
        )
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
        switcher.updateVpnExpectationDraft(
            proxyGroup: newGroup,
            runningMode: "global",
            expectedNode: nextNode,
            requireTun: .some(true)
        )
    }

    private var externalGateControlsSection: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .center, spacing: 8) {
                Text(tr("PF 内核监督门禁基线"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Text(tr("· 外部代理偏离以下门禁时，PF 内核双死锁 (000.cutoff) 自动 1ms 瞬断防漏"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)

                Spacer(minLength: 8)

                Button {
                    syncDraftFromLiveExternal()
                } label: {
                    Text(tr("⟳ 填入实测状态"))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(switcher.busy || !canSyncFromLiveExternal)

                Button {
                    approveCurrentNodeAsNewBaseline()
                } label: {
                    Text(tr("核准当前节点为新基准"))
                }
                .buttonStyle(.borderedProminent)
                .tint(hasExternalNodeOrChainDrift ? p.mintFill : p.accentFill)
                .controlSize(.small)
                .disabled(switcher.busy || !canSyncFromLiveExternal)
                .help(tr("一键将当前外部客户端模式、策略组、生效节点及出口 IP 同步核准为最新守护基准"))
            }

            LazyVGrid(
                columns: Array(repeating: GridItem(.flexible(minimum: 180), spacing: 10), count: 3),
                spacing: 10
            ) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("1. 预期路由模式"))
                        .font(WatchTypography.small.weight(.medium))
                        .foregroundStyle(p.secondary)
                    Picker("", selection: Binding(
                        get: { selectedRunningMode },
                        set: { handleRunningModeSelection($0) }
                    )) {
                        Text(tr("GLOBAL（全局单出口）")).tag("global")
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .disabled(true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("2. 预期策略组"))
                        .font(WatchTypography.small.weight(.medium))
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

                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("3. 锁定基准节点"))
                        .font(WatchTypography.small.weight(.medium))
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

            HStack(alignment: .center, spacing: 10) {
                Toggle(isOn: .constant(true)) {
                    Text(tr("强制要求外部 TUN 虚拟网卡处于开启状态（防止子进程非 HTTP / DNS 流量旁路）"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.text)
                }
                .toggleStyle(.switch)
                .controlSize(.mini)
                .disabled(true)

                Spacer(minLength: 8)

                Text(
                    switcher.hasUnsavedVpnExpectationChanges
                        ? tr("草稿待保存")
                        : (switcher.savedVpnExpectationModel.configured ? tr("✓ 基线已同步") : tr("基线未配置"))
                )
                .font(WatchTypography.monoSmall)
                .foregroundStyle(switcher.hasUnsavedVpnExpectationChanges ? p.amber : p.secondary)

                if switcher.hasUnsavedVpnExpectationChanges {
                    Button(tr("撤销")) {
                        switcher.discardVpnExpectationChanges()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(switcher.busy)
                }

                Button(tr("保存监督基线")) {
                    Task { await switcher.confirmAndSaveVpnExpectation() }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(!switcher.hasUnsavedVpnExpectationChanges || switcher.busy)
            }
        }
    }

    private var externalQuietManagedFooter: some View {
        HStack(spacing: 10) {
            Image(systemName: "shippingbox")
                .font(.system(size: 11))
                .foregroundStyle(p.secondary)
            Text(tr("内置 sing-box 私密凭据库：\(store.subscriptions.count) 个订阅源 · \(store.nodes.count) 个节点就绪（Root TUN 独立接管全局路由）"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Spacer(minLength: 8)
            Button(tr("查看内置 sing-box 节点库 →")) {
                workspaceTab = .managed
            }
            .buttonStyle(.borderless)
            .font(WatchTypography.captionStrong)
            .foregroundStyle(p.blue)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.surface.opacity(0.45), in: RoundedRectangle(cornerRadius: 9))
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .strokeBorder(p.border.opacity(0.6), style: StrokeStyle(lineWidth: 0.75, dash: [4, 4]))
        )
    }

    // MARK: - Workspace 2: High-Density Built-in sing-box Tunnel Workbench

    private var managedWorkspace: some View {
        VStack(alignment: .leading, spacing: 8) {
            managedConsoleCard
            compactSubscriptionsBar
            managedNodeGridSection
        }
        .task(id: store.selectedNodeID) {
            guard !store.isFixture, store.selectedNodeID != nil else { return }
            await store.refreshSelectedNodeLatency(silent: true)
        }
    }

    private func outboundRouteMenuPill(physIface: String?) -> some View {
        let tint: Color = p.mint
        let utunSuffix = store.runtime?.utun_interface.flatMap { $0.isEmpty ? nil : " → \($0)" } ?? ""
        let title = "单跳直出\(physIface.map { " (\($0))" } ?? "")\(utunSuffix)"

        return HStack(spacing: 4) {
            Circle()
                .fill(tint)
                .frame(width: 5.5, height: 5.5)
            Text(title)
                .font(WatchTypography.monoSmall.weight(.medium))
                .foregroundStyle(tint)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 2.5)
        .background(tint.opacity(0.12), in: Capsule())
        .overlay(Capsule().strokeBorder(tint.opacity(0.3), lineWidth: 0.5))
        .fixedSize()
        .help(tr("物理网卡单跳直出（推荐 · 零二次中转）"))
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

        return Surface(p, padding: 10) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 10) {
                    HStack(spacing: 7) {
                        Circle()
                            .fill(dotColor)
                            .frame(width: 7.5, height: 7.5)

                        Text(node?.cleanDisplayName ?? store.runtime?.node_name ?? "未选定内置节点")
                            .font(WatchTypography.bodyStrong)
                            .foregroundStyle(p.text)
                            .lineLimit(1)

                        if let node {
                            protocolPillView(for: node)
                        } else if let proto = store.runtime?.protocol_label, !proto.isEmpty {
                            Text(proto)
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.blue)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1.5)
                                .background(p.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
                        }

                        outboundRouteMenuPill(physIface: physIface)

                        if let node {
                            rttBadgeView(probe: node.probe, probing: selectedProbing)
                        }

                        if let ip = (store.runtime?.verified_egress_ip ?? node?.probe?.egress_ip), !ip.isEmpty {
                            let cc = store.runtime?.verified_country ?? node?.probe?.country
                            Text(tr("出口 \(ip)") + (cc.map { " [\($0)]" } ?? ""))
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.mint)
                                .lineLimit(1)
                        } else if let masked = node?.server_masked, !masked.isEmpty {
                            Text(masked)
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 8)

                    HStack(spacing: 6) {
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
                                Text(selectedProbing ? "测速中…" : "单点测速")
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(node == nil || selectedProbing || store.batchProbing)
                        .help(tr("立即复测当前节点的 TCP/TLS 转发 RTT 与真实出口 IP"))

                        Button(tr("＋ 导入订阅/节点")) {
                            showImportSheet = true
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.busy)

                        if !isManagedActive {
                            Button(tr("切换并启用此模式")) {
                                activateMode(.managed)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(p.blue)
                            .controlSize(.small)
                            .disabled(store.busy || (store.nodes.isEmpty && !store.isFixture))
                        } else {
                            let rtState = store.runtime?.state ?? "inactive"
                            let isTransitioning = ["starting", "verifying"].contains(rtState)
                            let badgeText: String = {
                                if running { return "sing-box 运行中" }
                                if rtState == "error" { return "隧道异常（已阻断）" }
                                if isTransitioning { return "连通核验中" }
                                return "隧道未运行（已阻断）"
                            }()
                            let badgeColor: Color = running ? p.mint : (rtState == "error" ? p.red : p.amber)
                            Badge(text: badgeText, color: badgeColor)
                            if !running && !isTransitioning {
                                Button(tr("⟳ 重连")) {
                                    Task { await store.reconnectSelectedNode() }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(store.busy || store.nodes.isEmpty)
                            }
                        }
                    }
                }

                if isManagedActive, let err = store.runtime?.error_message, !err.isEmpty, !running {
                    Text(tr(err))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.red)
                }
            }
        }
    }

    // MARK: - Compact Subscription & Quota Bar

    private var compactSubscriptionsBar: some View {
        Surface(p, padding: 9) {
            if store.subscriptions.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "link.badge.plus")
                        .font(.system(size: 12))
                        .foregroundStyle(p.secondary)
                    Text(tr("尚未添加远程订阅源；支持 VLESS-Reality / Trojan / Hysteria2 / VMess / Shadowsocks / TUIC 订阅链接与 Clash YAML。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 8)
                    Button(tr("＋ 导入订阅 / 单节点…")) {
                        showImportSheet = true
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.busy)
                }
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(Array(store.subscriptions.enumerated()), id: \.element.id) { index, sub in
                        if index > 0 {
                            Divider()
                        }
                        compactSubscriptionRow(sub)
                    }
                }
            }
        }
    }

    private func compactSubscriptionRow(_ sub: ManagedVpnSubscription) -> some View {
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
                parts.append("同步 \(formatUnixTime(synced))")
            }
            return parts.joined(separator: " · ")
        }()

        return HStack(spacing: 8) {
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

            Text(tr("\(sub.node_count) 节点"))
                .font(WatchTypography.monoSmall.weight(.medium))
                .foregroundStyle(p.blue)
                .padding(.horizontal, 6)
                .padding(.vertical, 1.5)
                .background(p.blue.opacity(0.12), in: Capsule())

            if let ratio {
                ProgressView(value: ratio)
                    .progressViewStyle(.linear)
                    .tint(ratio > 0.9 ? p.amber : p.mint)
                    .frame(width: 84)
            }

            if !quotaDetails.isEmpty {
                Text(quotaDetails)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }

            if let err = sub.last_error, !err.isEmpty {
                Text(tr("同步异常"))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.red)
                    .help(err)
            }

            Spacer(minLength: 6)

            HStack(spacing: 6) {
                Button(tr("↻ 刷新订阅")) {
                    Task { await store.syncSubscription(id: sub.id) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.busy)

                Menu {
                    Button(tr("删除订阅及关联节点…"), role: .destructive) {
                        pendingDeleteSubscription = sub
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 20, height: 20)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(store.busy)
            }
        }
    }

    // MARK: - High-Density Multi-Column Node Grid (12+ Nodes / Screen)

    private var managedNodeGridSection: some View {
        Surface(p, padding: 10) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 7) {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 5) {
                            regionPill(code: "ALL", title: "\(tr("全部")) (\(store.nodes.count))")
                            ForEach(availableRegions, id: \.code) { item in
                                regionPill(
                                    code: item.code,
                                    title: "\(tr(ManagedVpnNode.regionLabel(item.code))) (\(item.count))"
                                )
                            }
                        }
                    }

                    Spacer(minLength: 6)

                    Button {
                        let targetIds = filteredNodes.map(\.id)
                        Task { await store.probeBatch(ids: targetIds) }
                    } label: {
                        HStack(spacing: 4) {
                            if store.batchProbing {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "bolt.fill")
                                    .font(.system(size: 10, weight: .bold))
                            }
                            Text(
                                tr(store.batchProbing
                                    ? "并发测速中…"
                                    : (filteredNodes.count == store.nodes.count
                                        ? "并发测速 (\(filteredNodes.count))"
                                        : "测速筛选 (\(filteredNodes.count))"))
                            )
                            .font(WatchTypography.captionStrong)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.blue)
                    .controlSize(.small)
                    .disabled(store.busy || store.batchProbing || filteredNodes.isEmpty)
                    .help(tr("并发执行 TCP/TLS 真连接延迟与远端公网出口 IP 实测"))

                    Toggle(tr("按 RTT 排序"), isOn: $sortByLatency)
                        .toggleStyle(.checkbox)
                        .controlSize(.small)
                        .font(WatchTypography.small)
                        .fixedSize()

                    HStack(spacing: 5) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 10.5))
                            .foregroundStyle(p.secondary)
                        TextField(tr("搜索节点 / 协议 / IP…"), text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(WatchTypography.small)
                        if !searchQuery.isEmpty {
                            Button { searchQuery = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(p.secondary)
                            }
                            .buttonStyle(WatchPressButtonStyle())
                        }
                    }
                    .padding(.horizontal, 8)
                    .frame(width: 175, height: 24)
                    .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
                }

                if filteredNodes.isEmpty {
                    EmptyState(
                        symbol: "globe",
                        title: store.nodes.isEmpty ? "暂无独立内置节点" : "无匹配节点",
                        detail: store.nodes.isEmpty ? "点击上方「导入订阅/节点」添加 VLESS-Reality / Trojan / Hysteria2 / VMess / Shadowsocks / TUIC 节点。" : "请调整地区筛选或清空搜索关键词。",
                        p: p
                    )
                } else {
                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: 235, maximum: 345), spacing: 7)],
                        spacing: 7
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
                .font(active ? WatchTypography.small.weight(.semibold) : WatchTypography.small)
                .foregroundStyle(active ? p.text : p.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(active ? p.blue.opacity(0.16) : p.elevated.opacity(0.45), in: Capsule())
                .overlay(Capsule().strokeBorder(active ? p.blue.opacity(0.5) : p.border.opacity(0.5), lineWidth: active ? 0.8 : 0.5))
        }
        .buttonStyle(WatchPressButtonStyle())
    }

    private func handleNodeCardTap(_ node: ManagedVpnNode) {
        guard !store.busy else { return }
        let isAlreadyLive = store.mode == .managed
            && store.selectedNodeID == node.id
            && store.runtime?.state == "running"
        guard !isAlreadyLive else { return }
        Task {
            if store.isFixture {
                await store.setMode(.managed)
            } else {
                await store.selectAndActivateNode(id: node.id)
            }
            if store.errorMessage == nil {
                workspaceTab = store.mode
            }
        }
    }

    private func nodeCard(_ node: ManagedVpnNode) -> some View {
        let isSelected = store.selectedNodeID == node.id
        let isLive = store.mode == .managed && isSelected && store.runtime?.state == "running"
        let probing = store.probingNodeIDs.contains(node.id)
        let cardBg: Color = isLive
            ? p.active
            : (isSelected ? p.elevated.opacity(0.65) : p.elevated.opacity(0.28))
        let cardBorder: Color = isLive
            ? p.borderStrong
            : (isSelected ? p.blue.opacity(0.50) : p.border.opacity(0.65))

        return VStack(alignment: .leading, spacing: 4) {
            // Line 1: Active/selected indicator + Node Name + Monospace RTT ms badge
            HStack(spacing: 5) {
                if isLive {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(p.mint)
                } else {
                    Circle()
                        .fill(isSelected ? p.blue : p.secondary.opacity(0.4))
                        .frame(width: 6.5, height: 6.5)
                }

                Text(node.cleanDisplayName)
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .help(tr("点击一键启用节点：\(node.cleanDisplayName)"))

                Spacer(minLength: 4)

                rttBadgeView(probe: node.probe, probing: probing)
            }

            // Line 2: Protocol/Obfuscation badge + Egress IP / Masked Server + Quick Probe & Menu
            HStack(spacing: 5) {
                protocolPillView(for: node)

                if let ip = node.probe?.egress_ip, !ip.isEmpty {
                    Text(ip + (node.probe?.country.map { " [\($0)]" } ?? ""))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.mint)
                        .lineLimit(1)
                        .truncationMode(.middle)
                } else {
                    Text("\(node.server_masked):\(node.port)")
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Spacer(minLength: 2)

                Button {
                    Task { await store.probeNode(id: node.id) }
                } label: {
                    Image(systemName: "bolt.fill")
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundStyle(probing ? p.secondary.opacity(0.35) : p.secondary)
                        .frame(width: 17, height: 16)
                }
                .buttonStyle(.borderless)
                .disabled(probing)
                .help(tr("单点 TCP/TLS 测速"))

                Menu {
                    Button(isLive ? "当前生效中" : "一键启用此节点") {
                        handleNodeCardTap(node)
                    }
                    .disabled(isLive || store.busy)

                    if store.mode == .external {
                        Button(tr("仅设为候选（保持外部 VPN）")) {
                            Task { await store.selectNode(id: node.id) }
                        }
                        .disabled(isSelected || store.busy)
                    }

                    Button(tr("复测 TCP/TLS 延迟")) {
                        Task { await store.probeNode(id: node.id) }
                    }
                    .disabled(probing)

                    if !node.isBuiltinService {
                        Divider()
                        Button(tr("删除节点…"), role: .destructive) {
                            pendingDeleteNode = node
                        }
                        .disabled(store.busy)
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 17, height: 16)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 7.5)
        .background(cardBg, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(cardBorder, lineWidth: isLive || isSelected ? 1.15 : 0.5)
        )
        .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        .onTapGesture {
            handleNodeCardTap(node)
        }
    }

    // MARK: - Protocol/Obfuscation Badges & Monospace RTT Badges

    private func engineerProtocolBadge(for node: ManagedVpnNode) -> (label: String, obfs: String?, tint: Color) {
        let protoLower = node.protocol.lowercased()
        let rawLabel = node.protocol_label
        let tokens = rawLabel
            .components(separatedBy: "·")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        let extras = tokens.dropFirst().filter { tok in
            let low = tok.lowercased()
            return low != "reality" && low != "tls"
        }

        if protoLower == "vless" || rawLabel.localizedCaseInsensitiveContains("vless") {
            let isReality = node.reality || rawLabel.localizedCaseInsensitiveContains("reality")
            let base = isReality ? "VLESS-Reality" : "VLESS"
            let obfs = extras.isEmpty ? nil : extras.joined(separator: "+")
            return (base, obfs, isReality ? p.mint : p.blue)
        }
        if protoLower == "trojan" || rawLabel.localizedCaseInsensitiveContains("trojan") {
            let obfs = extras.isEmpty ? nil : extras.joined(separator: "+")
            return ("Trojan", obfs, p.blue)
        }
        if protoLower == "hysteria2" || protoLower == "hy2" || rawLabel.localizedCaseInsensitiveContains("hysteria2") {
            let obfs = extras.isEmpty ? (node.protocol_note?.isEmpty == false ? "Obfs" : nil) : extras.joined(separator: "+")
            return ("Hysteria2", obfs, p.mint)
        }
        if protoLower == "vmess" || rawLabel.localizedCaseInsensitiveContains("vmess") {
            let obfs = extras.isEmpty ? nil : extras.joined(separator: "+")
            return ("VMess", obfs, p.blue)
        }
        if protoLower == "shadowsocks" || protoLower == "ss" || rawLabel.localizedCaseInsensitiveContains("shadowsocks") {
            let obfs = extras.isEmpty ? nil : extras.joined(separator: "+")
            return ("Shadowsocks", obfs, p.secondary)
        }
        if protoLower == "tuic" || rawLabel.localizedCaseInsensitiveContains("tuic") {
            let obfs = extras.isEmpty ? nil : extras.joined(separator: "+")
            return ("TUIC", obfs, p.mint)
        }
        return (rawLabel.isEmpty ? node.protocol.uppercased() : rawLabel, nil, p.secondary)
    }

    private func protocolPillView(for node: ManagedVpnNode) -> some View {
        let spec = engineerProtocolBadge(for: node)
        let fullText = spec.obfs.map { "\(spec.label)·\($0)" } ?? spec.label
        return Text(fullText)
            .font(WatchTypography.custom(10.5, weight: .semibold, design: .monospaced))
            .foregroundStyle(spec.tint)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 1.5)
            .background(spec.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(spec.tint.opacity(0.28), lineWidth: 0.5))
            .help(node.sni.map { "\(node.protocol_label) · SNI: \($0)" } ?? node.protocol_label)
    }

    @ViewBuilder
    private func rttBadgeView(probe: ManagedVpnNodeProbe?, probing: Bool) -> some View {
        if probing {
            ProgressView()
                .controlSize(.mini)
                .frame(height: 15)
        } else if let ms = probe?.latency_ms {
            let c = latencyColor(ms)
            Text("\(ms) ms")
                .font(WatchTypography.custom(11, weight: .bold, design: .monospaced))
                .foregroundStyle(c)
                .padding(.horizontal, 6)
                .padding(.vertical, 1.5)
                .background(c.opacity(0.13), in: RoundedRectangle(cornerRadius: 4))
                .fixedSize()
        } else if let err = probe?.error, !err.isEmpty {
            let isTimeout = err.contains("超时") || err.localizedCaseInsensitiveContains("timeout")
            Text(tr(isTimeout ? "TIMEOUT" : "ERR"))
                .font(WatchTypography.custom(10.5, weight: .bold, design: .monospaced))
                .foregroundStyle(p.red)
                .padding(.horizontal, 5.5)
                .padding(.vertical, 1.5)
                .background(p.red.opacity(0.13), in: RoundedRectangle(cornerRadius: 4))
                .fixedSize()
                .help(tr(err))
        } else {
            Text("-- ms")
                .font(WatchTypography.custom(10.5, weight: .regular, design: .monospaced))
                .foregroundStyle(p.secondary.opacity(0.6))
                .fixedSize()
        }
    }

    // MARK: - Formatting & Helpers

    /// Engineer RTT thresholds: `<80ms` mint, `80-200ms` amber, `>200ms` red.
    private func latencyColor(_ ms: UInt64) -> Color {
        if ms < 80 { return p.mint }
        if ms <= 200 { return p.amber }
        return p.red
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
        if switcher.isSavedGuardPaused && syncState == .pendingApply {
            let extReady = store.externalController?.available == true
            return (extReady ? "保护已暂停 · 遥测就绪" : "保护已暂停", extReady ? p.secondary : p.amber)
        }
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
                return ("偏离基准 · 已阻断", p.red)
            case "unknown", "stale":
                return ("VPN 待核验 · 已阻断", p.amber)
            default:
                return ("执行器已同步", p.secondary)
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
                    Text(tr("导入独立 VPN 节点或订阅")).font(WatchTypography.pageTitle)
                    Text(tr("粘贴 HTTPS 订阅链接（支持先拉取预览再导入）、Clash YAML 节点或分享链接。"))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer()
                Button(tr("取消"), action: onDismiss)
            }

            if isRemoteURL {
                TextField(tr("订阅备注名称（可选，例如：TAG 主力线路）"), text: $subscriptionLabel)
                    .textFieldStyle(.roundedBorder)
            }

            TextEditor(text: $rawText)
                .font(WatchTypography.mono)
                .frame(height: 155)
                .padding(6)
                .background(p.elevated.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))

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

                Text(tr("自动解码 Unicode 国旗并过滤流量/到期伪节点；支持 Shadowsocks Obfs 与 Reality 自动解析。"))
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                Spacer()
            }

            if let err = previewError {
                InlineNotice(title: "解析失败", detail: err, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
            } else if let payload = previewPayload, !payload.nodes.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(tr("解析预览（共 \(payload.nodes.count) 个可用节点，密钥已脱敏）"))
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
                Text(tr("订阅地址与节点密钥仅存于本机 0600 私密库。"))
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                Spacer()
                Button(tr("取消"), action: onDismiss)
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

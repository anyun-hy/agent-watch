import SwiftUI

/// Dedicated `VPN 与节点` page for Plan B:
/// - Clean two-mode selector (`复用本机外部 VPN` vs `独立内置 VPN`) with confirmation gate.
/// - TAG / Clash multi-node subscription cards (traffic quota, expiry, sync, delete).
/// - Region filter pills, search, warm-connection latency sorting & concurrent batch probe.
struct VpnNodesPage: View {
    @ObservedObject var store: ManagedVpnStore
    @ObservedObject var switcher: SwitcherStore
    let p: Palette
    var channelState: (MonitoredProduct) -> FamilyChannelMonitorState?
    var openEnvironmentSettings: (() -> Void)? = nil

    @State private var regionFilter: String = "ALL"
    @State private var searchQuery: String = ""
    @State private var sortByLatency: Bool = false
    @State private var showImportSheet = false
    @State private var showVpnEditor = false
    @State private var confirmEnableManaged = false
    @State private var pendingActivateNode: ManagedVpnNode?
    @State private var pendingDeleteNode: ManagedVpnNode?
    @State private var pendingDeleteSubscription: ManagedVpnSubscription?

    private var availableRegions: [(code: String, count: Int)] {
        var counts: [String: Int] = [:]
        for node in store.nodes {
            counts[node.regionCode, default: 0] += 1
        }
        let preferredOrder = ["GB", "US", "JP", "SG", "HK", "TW", "DE", "KR", "OTHER"]
        return preferredOrder.compactMap { code in
            counts[code].map { (code: code, count: $0) }
        }
    }

    private var filteredNodes: [ManagedVpnNode] {
        let base = store.nodes.filter { node in
            let matchesRegion = regionFilter == "ALL" || node.regionCode == regionFilter
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            let matchesQuery = q.isEmpty
                || node.name.localizedCaseInsensitiveContains(q)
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
        VStack(alignment: .leading, spacing: 16) {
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

            activeModeSummaryCard
            regionMismatchBanner
            subscriptionsSection
            nodesSection
        }
        .padding(.top, 24)
        .task { await store.refresh() }
        .sheet(isPresented: $showImportSheet) {
            ManagedVpnImportSheet(store: store, p: p) { showImportSheet = false }
        }
        .confirmationDialog(
            "确认启用独立内置 VPN 隧道",
            isPresented: $confirmEnableManaged,
            titleVisibility: .visible
        ) {
            Button("核验并启用独立内置 VPN") {
                Task { await store.setMode(.managed) }
            }
            Button("保持复用本机外部 VPN", role: .cancel) {}
        } message: {
            if let node = store.selectedNode {
                Text("将启动 Watch 私有 VPN 内核校验节点「\(node.name)」（\(node.protocol_label)），确认远端公网出口连通后再切入受控 AI 流量。仅影响 Watch 受控 AI，不改变本机其他应用网络。")
            } else {
                Text("将启动 Watch 私有 VPN 内核并校验所选节点连通性。仅影响 Watch 受控 AI，不改变本机其他应用网络。")
            }
        }
        .confirmationDialog(
            "确认切换并启用独立内置 VPN",
            isPresented: Binding(get: { pendingActivateNode != nil }, set: { if !$0 { pendingActivateNode = nil } }),
            presenting: pendingActivateNode
        ) { node in
            Button("核验并启用「\(node.name)」") {
                Task { await store.selectAndActivateNode(id: node.id) }
            }
            Button("仅设为候选（保持外部 VPN）") {
                Task { await store.selectNode(id: node.id) }
            }
            Button("取消", role: .cancel) {}
        } message: { node in
            Text("当前处于「复用本机外部 VPN」模式。选择“核验并启用”将校验「\(node.name)」端到端连通后把受控 AI 切换至独立内置隧道。")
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
            Text("将从本机私密凭据库移除「\(node.name)」及关联密钥，不影响其他节点。")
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
            Text("将删除订阅「\(sub.label)」（\(sub.host)）及其同步的 \(sub.node_count) 个节点与私密订阅地址。")
        }
    }

    // MARK: - Header & Mode Toggle

    private var pageHeader: some View {
        HStack(alignment: .center, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text(Page.vpn.rawValue).font(WatchTypography.pageTitle)
                Text(Page.vpn.caption).font(WatchTypography.body).foregroundStyle(p.secondary)
            }
            Spacer(minLength: 12)
            HStack(spacing: 4) {
                modeTabButton(title: "复用本机外部 VPN", active: store.mode == .external) {
                    guard store.mode != .external else { return }
                    Task { await store.setMode(.external) }
                }
                modeTabButton(title: "独立内置 VPN 隧道", active: store.mode == .managed) {
                    guard store.mode != .managed else { return }
                    confirmEnableManaged = true
                }
            }
            .padding(3)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 8))
            .disabled(store.busy)
        }
    }

    private func modeTabButton(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(active ? WatchTypography.captionStrong : WatchTypography.caption)
                .foregroundStyle(active ? p.text : p.secondary)
                .padding(.horizontal, 12).padding(.vertical, 6)
                .background(active ? p.surface : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(active ? p.border.opacity(0.85) : Color.clear, lineWidth: 1))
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

    // MARK: - Active Channel Summary

    @ViewBuilder
    private var activeModeSummaryCard: some View {
        Surface(p, padding: 14) {
            if store.mode == .external {
                externalExpectationContent
            } else {
                managedTunnelSummaryContent
            }
        }
    }

    private var managedTunnelSummaryContent: some View {
        let running = store.runtime?.state == "running"
        let node = store.selectedNode
        let physIface = store.runtime?.outbound_interface ?? store.activePhysicalInterface
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 16))
                    .foregroundStyle(running ? p.mint : p.amber)
                    .frame(width: 28, height: 28)
                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 7))
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(node?.cleanDisplayName ?? store.runtime?.node_name ?? "未选定节点")
                            .font(WatchTypography.bodyStrong)
                        Badge(
                            text: running ? "独立隧道运行中" : (store.runtime?.state == "error" ? "隧道异常（已阻断）" : "核验连接中"),
                            color: running ? p.mint : p.amber
                        )
                        if store.relayViaHostVpn {
                            Badge(text: "链式借道前置隧道", color: p.blue)
                        } else {
                            Badge(
                                text: "单跳直出\(physIface.map { " (\($0))" } ?? "") · 绕开外置 TUN",
                                color: p.mint
                            )
                        }
                    }
                    HStack(spacing: 8) {
                        if let ip = node?.probe?.egress_ip {
                            Text("出口 \(ip)" + (node?.probe?.country.map { " [\($0)]" } ?? ""))
                                .font(WatchTypography.monoSmall)
                        }
                        if let ms = node?.probe?.latency_ms {
                            Text("转发延迟 \(ms)ms")
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(latencyColor(ms))
                        }
                        if let proto = node?.protocol_label ?? store.runtime?.protocol_label {
                            Text(proto).font(WatchTypography.small)
                        }
                    }
                    .foregroundStyle(p.secondary)
                }
                Spacer(minLength: 8)
                Menu {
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
                            "借道本机前置隧道（仅纯海外裸家宽使用）",
                            systemImage: store.relayViaHostVpn ? "checkmark.circle.fill" : "circle"
                        )
                    }
                } label: {
                    Label("出站路径", systemImage: "point.topleft.down.curvedto.point.bottomright.up")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .disabled(store.busy)

                if let node {
                    let probing = store.probingNodeIDs.contains(node.id)
                    Button {
                        Task { await store.probeNode(id: node.id) }
                    } label: {
                        Label(probing ? "测速中…" : "复测当前出口", systemImage: "speedometer")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(probing || store.busy)
                }
            }
            if let err = store.runtime?.error_message, !err.isEmpty, store.runtime?.state != "running" {
                Text(err).font(WatchTypography.caption).foregroundStyle(p.amber)
            }
        }
    }

    private var externalExpectationContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "network.badge.shield.half.filled")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(p.blue)
                    .frame(width: 28, height: 28)
                    .background(p.elevated, in: RoundedRectangle(cornerRadius: 7))
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("正在复用本机外部 VPN（TAG / Clash）").font(WatchTypography.bodyStrong)
                        if let syncState = switcher.policySyncState {
                            let badge = vpnExpectationSyncBadge(syncState: syncState)
                            Badge(text: badge.text, color: badge.color)
                        }
                    }
                    Text(switcher.savedVpnExpectationSummary)
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 8)
                Button(showVpnEditor ? "收起修改" : "修改监督预期…") {
                    withAnimation(.easeInOut(duration: 0.15)) { showVpnEditor.toggle() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            if showVpnEditor {
                Divider()
                HStack(spacing: 8) {
                    TextField("预期运行模式（rule / global）", text: Binding(
                        get: { switcher.vpnExpectationDraft.running_mode ?? "" },
                        set: { switcher.updateVpnExpectationDraft(runningMode: $0) }
                    )).textFieldStyle(.roundedBorder)
                    TextField("预期代理组", text: Binding(
                        get: { switcher.vpnExpectationDraft.proxy_group },
                        set: { switcher.updateVpnExpectationDraft(proxyGroup: $0) }
                    )).textFieldStyle(.roundedBorder)
                    TextField("预期节点", text: Binding(
                        get: { switcher.vpnExpectationDraft.expected_node ?? "" },
                        set: { switcher.updateVpnExpectationDraft(expectedNode: $0) }
                    )).textFieldStyle(.roundedBorder)
                    Button("确认保存") {
                        Task {
                            await switcher.confirmAndSaveVpnExpectation()
                            showVpnEditor = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(switcher.busy)
                }
                Toggle("要求虚拟网卡 (TUN) 已启用", isOn: Binding(
                    get: { switcher.vpnExpectationDraft.require_tun == true },
                    set: { switcher.updateVpnExpectationDraft(requireTun: .some($0)) }
                ))
                .toggleStyle(.switch)
                .controlSize(.small)
                Text("仅写入本地只读比对基线，绝不修改外部 TAG / Clash 客户端设置。")
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
            }
        }
    }

    // MARK: - Subscriptions Section

    private var subscriptionsSection: some View {
        Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    SectionHeading(title: "订阅源管理", caption: "保存 HTTPS 订阅并解析流量配额，自动过滤到期/流量公告伪节点", p: p)
                    Spacer()
                    Button { showImportSheet = true } label: {
                        Label("导入订阅 / 节点…", systemImage: "plus.circle.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.busy)
                }

                if store.subscriptions.isEmpty {
                    Text("尚未保存远程订阅源；点击右上角「导入订阅 / 节点…」粘贴 TAG 订阅链接或节点配置即可。")
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                } else {
                    VStack(spacing: 8) {
                        ForEach(store.subscriptions) { sub in
                            subscriptionCard(sub)
                        }
                    }
                }
            }
        }
    }

    private func subscriptionCard(_ sub: ManagedVpnSubscription) -> some View {
        let used = (sub.upload_bytes ?? 0) + (sub.download_bytes ?? 0)
        let total = sub.total_bytes ?? 0
        let ratio = total > 0 ? min(1.0, Double(used) / Double(total)) : nil

        return VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 8) {
                Text(sub.label.isEmpty ? sub.host : sub.label)
                    .font(WatchTypography.bodyStrong)
                if !sub.host.isEmpty && sub.host != sub.label {
                    Text(sub.host).font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                }
                Badge(text: "\(sub.node_count) 节点", color: p.blue)
                Spacer(minLength: 8)
                Button {
                    Task { await store.syncSubscription(id: sub.id) }
                } label: {
                    Label("更新订阅", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.busy)

                Button {
                    pendingDeleteSubscription = sub
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .foregroundStyle(p.secondary)
                .help("删除订阅及关联节点")
                .disabled(store.busy)
            }

            HStack(spacing: 12) {
                if total > 0 {
                    Text("已用 \(formatBytes(used)) / \(formatBytes(total))")
                        .font(WatchTypography.monoSmall)
                }
                if let exp = sub.expire_at, exp > 0 {
                    Text("到期 \(formatUnixDate(exp))")
                        .font(WatchTypography.monoSmall)
                }
                if let synced = sub.last_synced_at, synced > 0 {
                    Text("同步于 \(formatUnixTime(synced))")
                        .font(WatchTypography.monoSmall)
                }
            }
            .foregroundStyle(p.secondary)

            if let ratio {
                ProgressView(value: ratio)
                    .progressViewStyle(.linear)
                    .tint(ratio > 0.9 ? p.amber : p.mint)
            }

            if let err = sub.last_error, !err.isEmpty {
                Text("上次同步失败：\(err)")
                    .font(WatchTypography.small)
                    .foregroundStyle(p.amber)
            }
        }
        .padding(11)
        .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border.opacity(0.55), lineWidth: 1))
    }

    // MARK: - Nodes & Batch Probe Section

    private var nodesSection: some View {
        Surface(p, padding: 14) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    SectionHeading(title: "独立 VPN 节点列表（\(store.nodes.count)）", p: p)
                    Spacer()
                    Toggle("按延迟排序", isOn: $sortByLatency)
                        .toggleStyle(.checkbox)
                        .controlSize(.small)
                        .font(WatchTypography.caption)
                    Button {
                        let ids = filteredNodes.map(\.id)
                        Task { await store.probeBatch(ids: ids) }
                    } label: {
                        if store.batchProbing {
                            Label("测速中…", systemImage: "hourglass")
                        } else {
                            Label("并发测速", systemImage: "bolt.fill")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.batchProbing || filteredNodes.isEmpty)
                }

                // Region pills + search bar
                HStack(spacing: 8) {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            regionPill(code: "ALL", title: "全部 (\(store.nodes.count))")
                            ForEach(availableRegions, id: \.code) { item in
                                regionPill(
                                    code: item.code,
                                    title: "\(ManagedVpnNode.regionLabel(item.code)) (\(item.count))"
                                )
                            }
                        }
                    }
                    Spacer(minLength: 6)
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundStyle(p.secondary)
                        TextField("搜索节点名或 IP", text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(WatchTypography.caption)
                        if !searchQuery.isEmpty {
                            Button { searchQuery = "" } label: {
                                Image(systemName: "xmark.circle.fill").foregroundStyle(p.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 9).frame(width: 210, height: 28)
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
                    LazyVStack(spacing: 6) {
                        ForEach(filteredNodes) { node in
                            nodeRow(node)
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
                .padding(.horizontal, 9).padding(.vertical, 4)
                .background(active ? p.blue.opacity(0.16) : p.elevated.opacity(0.45), in: Capsule())
                .overlay(Capsule().strokeBorder(active ? p.blue.opacity(0.55) : p.border.opacity(0.6), lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private func nodeRow(_ node: ManagedVpnNode) -> some View {
        let isSelected = store.selectedNodeID == node.id
        let isLive = store.mode == .managed && isSelected
        let probing = store.probingNodeIDs.contains(node.id)
        return HStack(spacing: 10) {
            Image(systemName: isLive ? "checkmark.circle.fill" : isSelected ? "circle.inset.filled" : "circle")
                .font(.system(size: 13))
                .foregroundStyle(isLive ? p.mint : isSelected ? p.blue : p.secondary.opacity(0.6))

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(node.cleanDisplayName).font(WatchTypography.bodyStrong).lineLimit(1)
                    Badge(text: node.protocol_label, color: node.reality ? p.blue : p.secondary)
                    if isLive {
                        Badge(text: "使用中", color: p.mint)
                    } else if isSelected {
                        Badge(text: "已选候选", color: p.secondary)
                    }
                }
                HStack(spacing: 8) {
                    Text(node.server_masked).font(WatchTypography.monoSmall)
                    if let sni = node.sni, !sni.isEmpty {
                        Text("SNI \(sni)").font(WatchTypography.small)
                    }
                    if let probe = node.probe {
                        if let ip = probe.egress_ip {
                            let country = probe.country ?? "--"
                            Text("出口 \(ip) · \(country)")
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.mint)
                        } else if let err = probe.error, !err.isEmpty {
                            Text("测速失败：\(err)")
                                .font(WatchTypography.small)
                                .foregroundStyle(p.amber)
                                .lineLimit(1)
                        }
                    }
                }
                .foregroundStyle(p.secondary)
            }

            Spacer(minLength: 8)

            if let ms = node.probe?.latency_ms {
                Text("\(ms)ms")
                    .font(WatchTypography.monoSmall.weight(.semibold))
                    .foregroundStyle(latencyColor(ms))
                    .frame(minWidth: 52, alignment: .trailing)
            }

            Button {
                Task { await store.probeNode(id: node.id) }
            } label: {
                if probing {
                    ProgressView().controlSize(.small)
                } else {
                    Text("测速")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(probing)

            Button(isLive ? "生效中" : (store.mode == .managed ? "切换节点" : "启用节点")) {
                if store.mode == .managed {
                    Task { await store.selectNode(id: node.id) }
                } else {
                    pendingActivateNode = node
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(isLive ? p.mint : p.blue)
            .controlSize(.small)
            .disabled(isLive || store.busy)

            if !node.isBuiltinService {
                Button {
                    pendingDeleteNode = node
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .foregroundStyle(p.secondary)
                .help("删除节点")
                .disabled(store.busy)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background((isLive ? p.mint.opacity(0.08) : p.elevated.opacity(0.28)), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(isLive ? p.mint.opacity(0.35) : p.border.opacity(0.55), lineWidth: 1))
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
                return ("已启用 · 核验就绪", p.mint)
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

                Text("自动解码 Unicode 国旗并过滤流量/到期伪节点；支持 Clash vmess/Reality 自动纠偏。")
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

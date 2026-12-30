import SwiftUI

enum TopologyNodeFilterMatcher {
    static func label(for key: String, product: MonitoredProduct) -> String {
        switch key {
        case "cli": return product.graphCLITitle
        case "desktop": return product.graphDesktopTitle
        case "gateway": return "受控门禁 / PF 内核锁"
        case "proxy": return "代理与隧道分流"
        case "node": return "落地代理节点"
        case "service": return product.serverTitle
        default: return key
        }
    }

    static func matchesProcess(_ process: WatchedProcess, filter: String?) -> Bool {
        guard let filter else { return true }
        switch filter {
        case "cli":
            return process.sourceRole == .cli
        case "desktop":
            return process.sourceRole != .cli
        case "gateway":
            return process.authorized == true || process.protection?.state == "protected"
        default:
            return true
        }
    }

    static func matchesFlow(
        _ flow: Flow,
        owner: WatchedProcess?,
        filter: String?,
        proxyEndpoint: String
    ) -> Bool {
        guard let filter else { return true }
        switch filter {
        case "cli":
            return owner?.sourceRole == .cli
        case "desktop":
            return owner?.sourceRole != .cli
        case "gateway":
            let route = flow.routePath?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            return route == "controlled_gateway"
                || ConnectionInventory.loopback(flow.peer)
                || owner?.authorized == true
        case "proxy":
            let route = flow.routePath?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let peerPort = URLComponents(string: "http://" + flow.peer)?.port
            let proxyPort = URLComponents(string: proxyEndpoint.contains("://") ? proxyEndpoint : "http://" + proxyEndpoint)?.port
            let exactProxyMatch = peerPort != nil && proxyPort != nil
                && ConnectionInventory.host(flow.peer) == ConnectionInventory.host(proxyEndpoint)
                && peerPort == proxyPort
            return ["controlled_gateway", "local_proxy", "tun"].contains(route)
                || !flow.chains.isEmpty
                || exactProxyMatch
        case "node":
            return !flow.chains.isEmpty || flow.association == "correlated"
        case "service":
            return ConnectionInventory.purpose(flow, process: owner, proxyEndpoint: proxyEndpoint) == .platform
        default:
            return true
        }
    }

    static func matchesEvent(_ event: Event, filter: String?, product: MonitoredProduct) -> Bool {
        guard let filter else { return false }
        let haystack = (event.title + " " + event.detail + " " + (event.rawDetail ?? "") + " " + event.category).lowercased()
        switch filter {
        case "cli":
            let tokens: [String]
            switch product {
            case .claude: tokens = ["claude code", "kind=code", "cli"]
            case .openAI: tokens = ["codex", "cli"]
            case .antigravity: tokens = ["agy", "antigravity-cli", "cli"]
            }
            return event.category == "process" || tokens.contains(where: { haystack.contains($0) })
        case "desktop":
            let tokens: [String]
            switch product {
            case .claude: tokens = ["claude desktop", "desktop", "helper"]
            case .openAI: tokens = ["chatgpt", "desktop", "helper"]
            case .antigravity: tokens = ["antigravity", "ide", "language_server", "desktop", "helper"]
            }
            return tokens.contains(where: { haystack.contains($0) })
        case "gateway":
            return ["网关", "seatbelt", "pf", "utun", "anchor", "1023", "permit", "audit_token", "断流", "阻断", "channel", "转发"].contains(where: { haystack.contains($0) })
        case "proxy":
            return ["7890", "代理", "tag", "tun", "sing-box", "内置", "分流", "listener", "proxy"].contains(where: { haystack.contains($0) })
        case "node":
            return ["节点", "出口", "egress", "node", "基准", "基线", "exit"].contains(where: { haystack.contains($0) })
        case "service":
            let hosts: [String]
            switch product {
            case .claude: hosts = ["anthropic", "claude.ai"]
            case .openAI: hosts = ["openai", "chatgpt.com"]
            case .antigravity: hosts = ["googleapis", "antigravity.google", "accounts.google.com"]
            }
            return hosts.contains(where: { haystack.contains($0) }) || event.category == "network"
        default:
            return false
        }
    }
}

struct ConnectionInventoryView: View {
    @ObservedObject var store: MonitorStore
    let p: Palette
    var nodeFilter: String?
    var searchQuery: String
    var embedded: Bool

    @State private var expanded: Set<ConnectionPurpose> = [.platform]
    @State private var showPurposeGrouping = false

    init(
        store: MonitorStore,
        p: Palette,
        nodeFilter: String? = nil,
        searchQuery: String = "",
        embedded: Bool = false
    ) {
        self._store = ObservedObject(wrappedValue: store)
        self.p = p
        self.nodeFilter = nodeFilter
        self.searchQuery = searchQuery
        self.embedded = embedded
    }

    private var product: MonitoredProduct { store.networkSelection.product }
    private var display: GraphDisplayState { store.graphDisplay(for: product) }
    private var proxyEndpoint: String {
        store.proxy?.endpoint ?? display.currentProxy?.endpoint ?? "127.0.0.1:7890"
    }
    private var processesByPID: [Int: WatchedProcess] {
        Dictionary(display.currentProcesses.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })
    }
    private static func purposeRank(_ purpose: ConnectionPurpose) -> Int {
        switch purpose {
        case .platform: return 0
        case .mcp: return 1
        case .component: return 2
        case .unidentified: return 3
        case .local: return 4
        }
    }

    private var filteredFlows: [Flow] {
        guard display.countsAvailable else { return [] }
        let ownedPIDs = Set(display.currentProcesses.map(\.pid))
        let term = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let matched = display.currentFlows.filter { flow in
            guard ownedPIDs.contains(flow.pid) else { return false }
            let owner = processesByPID[flow.pid]
            guard TopologyNodeFilterMatcher.matchesFlow(flow, owner: owner, filter: nodeFilter, proxyEndpoint: proxyEndpoint) else {
                return false
            }
            guard !term.isEmpty else { return true }
            let text = "\(flow.pid) \(owner?.name ?? "") \(flow.host) \(flow.peer) \(flow.local) \(flow.transport) \(flow.chains.joined(separator: " "))"
            return text.localizedCaseInsensitiveContains(term)
        }
        return matched.sorted { lhs, rhs in
            let lp = Self.purposeRank(ConnectionInventory.purpose(lhs, process: processesByPID[lhs.pid], proxyEndpoint: proxyEndpoint))
            let rp = Self.purposeRank(ConnectionInventory.purpose(rhs, process: processesByPID[rhs.pid], proxyEndpoint: proxyEndpoint))
            if lp != rp { return lp < rp }
            return lhs.pid < rhs.pid
        }
    }
    private var groups: [ConnectionServiceGroup] {
        guard display.countsAvailable else { return [] }
        return ConnectionInventory.groups(
            product: product,
            processes: display.currentProcesses,
            flows: filteredFlows,
            proxyEndpoint: proxyEndpoint
        )
    }

    var body: some View {
        if embedded {
            inventoryContent
        } else {
            Surface(p) {
                inventoryContent
            }
        }
    }

    @ViewBuilder
    private var inventoryContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(tr("活跃连接流 (\(display.countsAvailable ? "\(filteredFlows.count)" : "—"))"))
                    .font(WatchTypography.section)
                    .foregroundStyle(p.text)
                Text(tr(display.countsAvailable
                        ? "仅展示本轮完整采样实测 socket，点击平台连接可在上方拓扑图高亮该路径"
                        : "本轮连接统计暂不可确认（—）"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                if display.countsAvailable && !filteredFlows.isEmpty {
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            showPurposeGrouping.toggle()
                        }
                    } label: {
                        Text(tr(showPurposeGrouping ? "收起用途分类" : "按用途归类 (\(groups.count))"))
                            .font(WatchTypography.small.weight(.medium))
                            .foregroundStyle(p.blue)
                    }
                    .buttonStyle(.borderless)
                }
            }

            if !display.countsAvailable {
                HStack(spacing: 8) {
                    Image(systemName: "clock.badge.questionmark")
                        .font(.system(size: 13))
                        .foregroundStyle(p.amber)
                    Text(tr("连接采样尚未完成完整性核验：\(display.detail)"))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(p.elevated.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
            } else if filteredFlows.isEmpty {
                HStack(spacing: 8) {
                    Circle().fill(p.secondary.opacity(0.5)).frame(width: 6, height: 6)
                    Text(tr(nodeFilter != nil || !searchQuery.isEmpty
                            ? "当前筛选条件下暂无匹配的活跃 TCP/UDP 连接流。"
                            : "本轮采样暂无活跃 TCP/UDP 连接流（AI 应用空闲时不保持长连接属正常现象）。"))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(p.elevated.opacity(0.28), in: RoundedRectangle(cornerRadius: 8))
            } else {
                flowTable
                if showPurposeGrouping {
                    purposeGroupsSection
                        .padding(.top, 4)
                }
            }
        }
    }

    fileprivate enum FlowTableColumns {
        static let pid: CGFloat = 144
        static let verification: CGFloat = 104
        static let endpoint: CGFloat = 142
        static let targetMin: CGFloat = 132
        static let chain: CGFloat = 112
        static let status: CGFloat = 64
        static let spacing: CGFloat = 8
        static let horizontalPadding: CGFloat = 8
    }

    private var flowTable: some View {
        VStack(spacing: 0) {
            HStack(spacing: FlowTableColumns.spacing) {
                Text(tr("PID / 进程角色"))
                    .lineLimit(1)
                    .frame(width: FlowTableColumns.pid, alignment: .leading)
                Text(tr("内核身份核验"))
                    .lineLimit(1)
                    .frame(width: FlowTableColumns.verification, alignment: .leading)
                Text(tr("接入与上游端点"))
                    .lineLimit(1)
                    .frame(width: FlowTableColumns.endpoint, alignment: .leading)
                Text(tr("远端目标 (SNI / Host)"))
                    .lineLimit(1)
                    .frame(minWidth: FlowTableColumns.targetMin, maxWidth: .infinity, alignment: .leading)
                Text(tr("分流链路"))
                    .lineLimit(1)
                    .frame(width: FlowTableColumns.chain, alignment: .leading)
                Text(tr("状态"))
                    .lineLimit(1)
                    .frame(width: FlowTableColumns.status, alignment: .trailing)
            }
            .font(WatchTypography.small.weight(.semibold))
            .foregroundStyle(p.secondary)
            .padding(.horizontal, FlowTableColumns.horizontalPadding)
            .padding(.vertical, 7)
            .background(p.elevated)

            Rectangle().fill(p.border).frame(height: 0.5)

            ForEach(filteredFlows) { flow in
                let owner = processesByPID[flow.pid]
                let purpose = ConnectionInventory.purpose(flow, process: owner, proxyEndpoint: proxyEndpoint)
                let isSelected = store.networkSelection.selectedFlowID(for: product) == flow.id
                FlowRecordRow(
                    flow: flow,
                    owner: owner,
                    purpose: purpose,
                    isSelected: isSelected,
                    isUnmanaged: owner.map { store.isProcessUnmanaged($0) } ?? false,
                    p: p,
                    onSelect: {
                        if purpose == .platform {
                            store.selectNetworkFlow(flow, product: product)
                        }
                    }
                )
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(p.border, lineWidth: 0.5))
    }

    private var purposeGroupsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(ConnectionPurpose.allCases) { purpose in
                let items = groups.filter { $0.purpose == purpose }
                if !items.isEmpty || !embedded {
                    DisclosureGroup(isExpanded: Binding(
                        get: { expanded.contains(purpose) },
                        set: { if $0 { expanded.insert(purpose) } else { expanded.remove(purpose) } }
                    )) {
                        VStack(spacing: 0) {
                            if items.isEmpty {
                                Text(tr("本轮暂无")).font(WatchTypography.small).foregroundStyle(p.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 6)
                            } else {
                                ForEach(items) { group in
                                    ConnectionServiceRow(group: group, store: store, p: p)
                                }
                            }
                        }
                        .padding(.top, 4)
                    } label: {
                        HStack(spacing: 8) {
                            InspectorIcon(name: purpose.symbol, color: tint(purpose)).frame(width: 16)
                            Text(tr(purpose.title)).font(WatchTypography.captionStrong).foregroundStyle(p.text)
                            Spacer()
                            Text(tr("\(items.count) 项 · \(items.reduce(0) { $0 + $1.flows.count }) 条连接"))
                                .font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                    .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
                }
            }
        }
        .padding(10)
        .background(p.elevated.opacity(0.22), in: RoundedRectangle(cornerRadius: 8))
    }

    private func tint(_ purpose: ConnectionPurpose) -> Color {
        switch purpose {
        case .platform: return p.blue
        case .mcp: return InspectorStyle(p: p).location
        case .local: return p.secondary
        case .component: return InspectorStyle(p: p).transport
        case .unidentified: return p.secondary
        }
    }
}

private struct FlowRecordRow: View {
    let flow: Flow
    let owner: WatchedProcess?
    let purpose: ConnectionPurpose
    let isSelected: Bool
    let isUnmanaged: Bool
    let p: Palette
    let onSelect: () -> Void

    private var verificationTag: (text: String, color: Color) {
        if purpose == .local {
            return ("本机回环", p.secondary)
        }
        if isUnmanaged {
            return ("未受控进程", p.amber)
        }
        if owner?.authorized == true {
            return ("PF 内核受控 ✓", p.mint)
        }
        return ("身份待对齐", p.secondary)
    }

    private var statusTag: (text: String, color: Color) {
        if purpose == .local { return ("LOCAL", p.secondary) }
        if flow.policy == "mismatch" { return ("MISMATCH", p.amber) }
        if flow.association == "correlated" && flow.policy == "match" { return ("VERIFIED", p.mint) }
        return ("PENDING", p.secondary)
    }

    private var targetText: String {
        let host = flow.host.isEmpty ? flow.peer : flow.host
        if let port = flow.destinationPort, !host.contains(":") {
            return "\(host):\(port)"
        }
        return host
    }

    private var chainText: String {
        if !flow.chains.isEmpty {
            return flow.chains.joined(separator: " → ")
        }
        if let route = flow.routePath, !route.isEmpty {
            return route
        }
        return purpose == .local ? "loopback" : "待关联"
    }

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: ConnectionInventoryView.FlowTableColumns.spacing) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: "\(flow.pid) · \(owner?.componentName ?? "未知进程")")
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                }
                .frame(width: ConnectionInventoryView.FlowTableColumns.pid, alignment: .leading)

                HStack(spacing: 4) {
                    Circle().fill(verificationTag.color).frame(width: 5, height: 5)
                    Text(tr(verificationTag.text))
                        .font(WatchTypography.small)
                        .foregroundStyle(verificationTag.color)
                        .lineLimit(1)
                }
                .frame(width: ConnectionInventoryView.FlowTableColumns.verification, alignment: .leading)

                Text(verbatim: "\(flow.transport.uppercased()) \(flow.peer)")
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(width: ConnectionInventoryView.FlowTableColumns.endpoint, alignment: .leading)

                Text(verbatim: targetText)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(minWidth: ConnectionInventoryView.FlowTableColumns.targetMin, maxWidth: .infinity, alignment: .leading)

                Text(tr(chainText))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(width: ConnectionInventoryView.FlowTableColumns.chain, alignment: .leading)

                Text(statusTag.text)
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(statusTag.color)
                    .lineLimit(1)
                    .frame(width: ConnectionInventoryView.FlowTableColumns.status, alignment: .trailing)
            }
            .padding(.horizontal, ConnectionInventoryView.FlowTableColumns.horizontalPadding)
            .padding(.vertical, 6.5)
            .background(isSelected ? p.blue.opacity(p.dark ? 0.16 : 0.08) : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(WatchPressButtonStyle())
        .overlay(alignment: .bottom) {
            Rectangle().fill(p.border.opacity(0.45)).frame(height: 0.5)
        }
        .help(tr(flow.reason.isEmpty ? "本地 \(flow.local) → \(flow.peer)" : "\(flow.local) → \(flow.peer)\n\(flow.reason)"))
    }
}

private struct ConnectionServiceRow: View {
    let group: ConnectionServiceGroup
    @ObservedObject var store: MonitorStore
    let p: Palette
    @State private var expanded = false
    @State private var rawExpanded = false

    private var tint: Color {
        if group.purpose == .local { return p.secondary }
        if group.flows.contains(where: { $0.policy == "mismatch" }) { return p.amber }
        return group.purpose == .platform && group.status == "样本匹配" ? p.mint : p.secondary
    }

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 8) {
                Text(tr(group.note)).font(WatchTypography.small).foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(group.routes, id: \.self) { route in
                    Label(tr(route), systemImage: "point.3.connected.trianglepath.dotted")
                        .font(WatchTypography.monoSmall).foregroundStyle(p.blue).textSelection(.enabled)
                }
                if group.routes.isEmpty && group.purpose != .local {
                    Text(tr("代理链尚未关联；不会据此认定直连或安全。")).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                ForEach(group.endpoints, id: \.self) { endpoint in
                    Text(endpoint).font(WatchTypography.monoSmall).textSelection(.enabled)
                }
                if group.purpose == .platform {
                    Button(tr("在连接图查看此服务")) {
                        if let rep = group.representative {
                            store.selectNetworkFlow(rep, product: store.networkSelection.product)
                        }
                    }
                    .buttonStyle(.link).font(WatchTypography.small)
                }
                DisclosureGroup(isExpanded: $rawExpanded) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(group.flows) { flow in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: "PID \(flow.pid) · \(flow.transport) · \(flow.local) → \(flow.peer)")
                                Text(tr(flow.reason))
                            }
                            .font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.top, 6)
                } label: {
                    Text(tr("原始 socket 记录（\(group.flows.count)）"))
                        .font(WatchTypography.small).foregroundStyle(p.secondary)
                }
                .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
            }
            .padding(.top, 6).padding(.bottom, 4)
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr(group.name)).font(WatchTypography.captionStrong).foregroundStyle(p.text)
                    Text(
                        group.routes.count > 1
                            ? tr("\(group.flows.count) 条连接 · \(group.routes.count) 条代理链")
                            : tr("\(group.flows.count) 条连接")
                    )
                        .font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 10)
                Text(tr(group.status)).font(WatchTypography.small.weight(.semibold)).foregroundStyle(tint)
            }
            .padding(.vertical, 7)
        }
        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.45)).frame(height: 0.5) }
    }
}

import AppKit
import SwiftUI

private enum GraphNodeID: String {
    case code, desktop, managed, gateway, tag, node, service

    var filterKey: String {
        switch self {
        case .code: return "cli"
        case .desktop, .managed: return "desktop"
        case .gateway: return "gateway"
        case .tag: return "proxy"
        case .node: return "node"
        case .service: return "service"
        }
    }

    static func fromFilterKey(_ key: String?) -> GraphNodeID? {
        switch key {
        case "cli": return .code
        case "desktop": return .desktop
        case "gateway": return .gateway
        case "proxy": return .tag
        case "node": return .node
        case "service": return .service
        default: return nil
        }
    }
}

private enum TopologyVisualTone: Equatable {
    case litConfirmed
    case standbyBlue
    case warningAmber
    case cutoffRed
    case historicalBlue
    case idleDashed
}

/// Read-only entry status footer for the monitoring graph; configuration lives solely in Background Protection.
struct ManagedEntryReadonlyStrip: View {
    @ObservedObject var control: ManagedEntryControl
    let product: MonitoredProduct
    var hasUnmanagedRunning: Bool = false
    let p: Palette
    let onOpenProtection: () -> Void
    private var state: ManagedEntryControl.State { control.state(for: product) }

    var body: some View {
        HStack(spacing: 8) {
            let active = state.report?.activation_configured == true || state.report?.entry_generated == true
            Image(systemName: active ? "shield.checkered" : "shield")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(hasUnmanagedRunning ? p.amber : (active ? p.mint : p.secondary))
            Text(tr("受控桌面入口")).font(WatchTypography.small.weight(.medium))
            if let report = state.report {
                Badge(text: report.activation_configured ? "官方图标已接管" : (report.entry_generated ? "已生成" : "未生成"),
                      color: (report.activation_configured || report.entry_generated) ? p.mint : p.secondary)
                if hasUnmanagedRunning {
                    Badge(text: "检测到未受控实例", color: p.amber)
                }
                Text("· " + tr(report.status_label))
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                    .lineLimit(1)
            } else {
                Badge(text: state.busy ? "读取中" : "状态待读取", color: p.secondary)
            }
            Spacer(minLength: 8)
            PageLink(title: hasUnmanagedRunning ? "核对并重新同步入口" : "前往保护与设置", p: p, action: onOpenProtection)
        }
        .padding(.horizontal, 14).padding(.vertical, 7)
        .background(p.surface)
        .task(id: product) { await control.refresh(for: product) }
    }
}

/// Observe the entry controller itself: MonitorStore does not forward its changes.
struct ManagedEntryPanel: View {
    @ObservedObject var control: ManagedEntryControl
    let product: MonitoredProduct
    let p: Palette
    @State private var showingConfirmation = false
    @State private var refreshID = UUID()
    @State private var mutation: Task<Void, Never>?

    private var state: ManagedEntryControl.State { control.state(for: product) }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: state.report?.activation_configured == true ? "shield.checkered" : "shield")
                    .foregroundStyle(state.report?.activation_configured == true ? p.mint : p.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(tr("自动接管官方图标启动 (Opt-in)")).font(WatchTypography.caption.weight(.medium))
                        if let report = state.report {
                            Badge(text: report.activation_configured ? "已开启" : "默认关闭",
                                  color: report.activation_configured ? p.mint : p.secondary)
                        } else {
                            Badge(text: state.busy ? "等待回执" : "状态未知", color: p.secondary)
                        }
                    }
                    Text(tr(state.errorMessage ?? state.report?.status_label ?? "关闭时不生成额外图标；开启后直接点击官方原版图标即可自动纳入保护（自动清理旧版 Controlled 入口）。"))
                        .font(WatchTypography.small).foregroundStyle(state.errorMessage == nil ? p.secondary : p.amber)
                }
                Spacer(minLength: 12)
                if state.busy {
                    ProgressView().controlSize(.small)
                } else if let report = state.report {
                    Toggle(tr("自动接管官方图标启动"), isOn: Binding(
                        get: { report.activation_configured },
                        set: { enable in
                            if enable { showingConfirmation = true } else { apply(false) }
                        }
                    )).toggleStyle(.switch).controlSize(.small).labelsHidden()
                } else {
                    Button(tr("重新读取")) { refreshID = UUID() }.controlSize(.small)
                }
            }
            .padding(.horizontal, 23).padding(.vertical, 6)
            .background(p.elevated.opacity(0.25))
            if state.candidateSources.count > 1 { multipleSourcesBanner }
        }
        .task(id: refreshID) { await control.refresh(for: product) }
        .onDisappear { mutation?.cancel() }
        .confirmationDialog(tr("开启 \(product.graphDesktopTitle) 官方图标自动接管？"),
                            isPresented: $showingConfirmation, titleVisibility: .visible) {
            Button(tr("确认开启")) { apply(true) }
            Button(tr("取消"), role: .cancel) {}
        } message: {
            Text(tr("不再生成第二个 Controlled 应用图标。开启后从 Dock 或 Spotlight 直接点击官方原版图标启动时，后台将自动按当前底座模式纳入会话保护（并自动移除旧版遗留包装入口）。"))
        }
    }

    private func apply(_ enable: Bool) {
        mutation = Task { _ = await control.setEnabled(enable, for: product) }
    }

    private var multipleSourcesBanner: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(p.amber)
                .font(.system(size: 14))
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(tr("检测到系统中存在多个 \(product.graphDesktopTitle) 安装来源"))
                        .font(WatchTypography.caption.weight(.semibold))
                        .foregroundStyle(p.amber)
                    Badge(text: "共 \(state.candidateSources.count) 个安装", color: p.amber)
                }
                Text(tr("以下为发现的候选路径，不代表已选用。实际启动来源由后台核验。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(state.candidateSources, id: \.self) { path in
                        HStack(spacing: 6) {
                            Text("•")
                                .font(WatchTypography.small.weight(.medium))
                                .foregroundStyle(p.secondary)
                            Text(path)
                                .font(WatchTypography.small)
                                .foregroundStyle(p.text)
                                .textSelection(.enabled)
                        }
                    }
                }
                .padding(.top, 2)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(p.amber.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(p.amber.opacity(0.28), lineWidth: 0.5))
        .padding(.horizontal, 23)
        .padding(.vertical, 4)
    }
}

/// Compact Always-Lit 2D Interactive Connection Topology Graph with click-to-filter linkage.
struct ConnectionGraphView: View {
    @ObservedObject var store: MonitorStore
    let p: Palette
    @Binding var selectedFilterNode: String?
    var showsEntryStrip: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage("topologyGraphCollapsed") private var topologyGraphCollapsed = false
    @State private var selectedNode: GraphNodeID = .gateway
    @State private var compactToolbar = false

    init(
        store: MonitorStore,
        p: Palette,
        selectedFilterNode: Binding<String?> = .constant(nil),
        showsEntryStrip: Bool = true
    ) {
        self._store = ObservedObject(wrappedValue: store)
        self.p = p
        self._selectedFilterNode = selectedFilterNode
        self.showsEntryStrip = showsEntryStrip
    }

    private var selectedProduct: MonitoredProduct { store.networkSelection.product }
    private var display: GraphDisplayState { store.graphDisplay(for: selectedProduct) }
    private var sample: GraphPathSample? { display.sample }
    private var processes: [WatchedProcess] { sample?.processes ?? display.currentProcesses }
    private var liveProcesses: [WatchedProcess] { display.currentProcesses }
    private var currentScope: ConnectionGraphScope {
        ConnectionGraphScope(product: selectedProduct, processes: display.currentProcesses, flows: display.currentFlows)
    }
    private var flows: [Flow] { currentScope.platformFlows }
    private var allProductFlows: [Flow] { currentScope.flows }
    private var serviceGroups: [ConnectionServiceGroup] {
        ConnectionInventory.groups(
            product: selectedProduct,
            processes: display.currentProcesses,
            flows: display.currentFlows,
            proxyEndpoint: liveProxy?.endpoint ?? "127.0.0.1:7890"
        )
    }
    private var backendCoversSelectedProduct: Bool {
        guard let apps = store.snapshot?.monitoredApps else { return false }
        return selectedProduct.covered(by: apps)
    }
    private var backendCoverageKnown: Bool { store.snapshot?.monitoredApps?.isEmpty == false }
    private var proxy: ProxySnapshot? { sample?.proxy }
    private var liveProxy: ProxySnapshot? { store.proxy ?? (store.live ? display.verifiedLiveProxy : nil) }
    private var channelState: FamilyChannelMonitorState? { store.channelState(for: selectedProduct) }
    private var graph: ConnectionGraphProjection { display.projection }
    private var codeGraph: ConnectionGraphProjection? { display.sourceProjection(.cli) }
    private var desktopGraph: ConnectionGraphProjection? { display.sourceProjection(.desktop) }
    private var managedGraph: ConnectionGraphProjection? { display.sourceProjection(.managed) }

    private var cliProcesses: [WatchedProcess] { processes.filter { $0.sourceRole == .cli } }
    private var desktopProcesses: [WatchedProcess] {
        processes.filter { $0.sourceRole == .desktop || $0.sourceRole == .child }
    }
    private var managedProcess: WatchedProcess? { processes.first(where: { $0.sourceRole == .managed }) }
    private var hasManaged: Bool { selectedProduct == .openAI && managedProcess != nil }
    private var codeProcess: WatchedProcess? { cliProcesses.first }
    private var desktopProcess: WatchedProcess? {
        if selectedProduct == .openAI || selectedProduct == .antigravity {
            return processes.first(where: { $0.kind.hasSuffix("desktop-main") })
                ?? processes.first(where: { $0.sourceRole == .desktop })
                ?? processes.first(where: { $0.sourceRole == .child })
        }
        return processes.first(where: { $0.kind == "desktop-main" })
            ?? processes.first(where: { $0.sourceRole == .desktop })
            ?? processes.first(where: { $0.sourceRole == .child })
    }

    private var codeTitle: String { selectedProduct.graphCLITitle }
    private var desktopNodeTitle: String {
        guard selectedProduct == .antigravity else { return selectedProduct.graphDesktopTitle }
        let hasDesktop = desktopProcesses.contains(where: { $0.kind == "antigravity-desktop-main" })
        let hasIDE = desktopProcesses.contains(where: { $0.kind == "antigravity-ide-desktop-main" })
        if hasDesktop && hasIDE { return "Antigravity + IDE" }
        if hasIDE { return "Antigravity IDE" }
        if hasDesktop { return "Antigravity" }
        return selectedProduct.graphDesktopTitle
    }
    private var gatewayNodeTitle: String { "Seatbelt 受控网关" }
    private var targetServiceIdleTitle: String { selectedProduct.serverTitle }
    private var targetServiceIdleHost: String {
        switch selectedProduct {
        case .claude: return "api.anthropic.com:443"
        case .openAI: return "api.openai.com:443"
        case .antigravity: return "cloudaicompanion.googleapis.com:443"
        }
    }
    private var targetServiceDisplayTitle: String {
        if graph.flow == nil { return targetServiceIdleTitle }
        if selectedProduct == .openAI && serverTarget.title == "ChatGPT 服务器" {
            return "OpenAI 服务器"
        }
        return serverTarget.title
    }
    private var shouldAnimate: Bool {
        store.page == .network && display.canAnimate && !reduceMotion && !isGatewayBlocked
    }
    private var serverTarget: ServerTargetPresentation {
        ServerTargetPresentation(
            product: selectedProduct,
            flow: graph.flow,
            reference: display.isHistorical ? sample?.reference : store.reference(for: graph.flow),
            now: display.isHistorical ? (sample?.referenceCapturedAt ?? sample?.observedAt ?? 0) : store.evaluationNow.timeIntervalSince1970,
            historical: display.isHistorical
        )
    }

    // MARK: - Live Always-Lit Infrastructure State ("底座链路常亮")

    private var isManagedVpnActive: Bool {
        if display.isHistorical { return proxy?.entrySource == "managed-vpn" }
        return liveProxy?.entrySource == "managed-vpn" || store.managedVpn.mode == .managed
    }

    private var seatbeltPort: String {
        if let port = channelState?.local_proxy_port, port > 0 { return String(port) }
        return "1023"
    }

    private var isGatewayBlocked: Bool {
        if display.isHistorical { return false }
        if display.safetyBlocked || store.isConfirmedFlowBlocked(for: selectedProduct) { return true }
        if let cs = channelState {
            if cs.scopedDisplayState == .blocked || cs.scopedDisplayState == .failed { return true }
            if cs.headerGatewayBadge.tone == .blocked { return true }
        }
        if selectedProduct == .claude,
           let ev = store.switcher.sessionDisplayEvidence,
           !ev.isStale(at: store.evaluationNow.timeIntervalSince1970),
           ev.session.phase == "locked" {
            return true
        }
        return false
    }

    private var seatbeltInfraReady: Bool {
        if display.isHistorical { return false }
        if channelState?.sandbox_ready == false { return false }
        if let cs = channelState {
            if cs.local_proxy_ready || cs.backend == "seatbelt" || cs.managedMemberCount > 0 {
                return store.live
            }
        }
        return store.live
    }

    private var isGatewayForwarding: Bool {
        guard !display.isHistorical, !isGatewayBlocked else { return false }
        if display.phase == .live { return true }
        if let cs = channelState, cs.managedMemberCount > 0, cs.scopedDisplayState == .forwarding, cs.isPermitted {
            return true
        }
        return false
    }

    private var gatewayTone: TopologyVisualTone {
        if isGatewayBlocked { return .cutoffRed }
        if display.isHistorical { return graph.gatewayState == .mismatch ? .warningAmber : .historicalBlue }
        if channelState?.sandbox_ready == false || channelState?.hasUnmanagedMembers == true { return .warningAmber }
        if isGatewayForwarding { return .litConfirmed }
        if seatbeltInfraReady { return .litConfirmed }
        return .idleDashed
    }

    private var gatewayBadgeText: String {
        if isGatewayBlocked { return "已熔断阻断" }
        if display.isHistorical { return "历史记录" }
        if channelState?.sandbox_ready == false { return "门禁待就绪" }
        if isGatewayForwarding { return "放行中" }
        if seatbeltInfraReady { return "网关待命" }
        return "待就绪"
    }

    private var gatewayEndpointLine: String {
        if display.isHistorical {
            let ep = graph.gatewayEndpoint.replacingOccurrences(of: "http://", with: "")
            return ep == "—" ? "127.0.0.1:\(seatbeltPort)" : ep
        }
        if graph.routePresentation == "tun", !graph.gatewayEndpoint.isEmpty, graph.gatewayEndpoint != "—" {
            return "127.0.0.1:\(seatbeltPort) · \(graph.gatewayEndpoint)"
        }
        return "127.0.0.1:\(seatbeltPort)"
    }

    private var gatewaySubtitleLine: String {
        if isGatewayBlocked {
            return "0ms 断流锁存 · QUIC/UDP 已封死"
        }
        if display.isHistorical {
            return "\(graph.gatewayTitle) · 仅供回看"
        }
        if channelState?.sandbox_ready == false {
            return "沙箱门禁待核验 · 默认闭锁"
        }
        if let cs = channelState, cs.active_flows_count > 0 {
            return "QUIC/UDP 已封死 · \(cs.active_flows_count) 活动流"
        }
        if seatbeltInfraReady {
            return "Seatbelt 就绪 · QUIC/UDP 已封死"
        }
        return "等待后台守护回执"
    }

    private var proxyInfraOnline: Bool {
        if display.isHistorical { return graph.groupState != .pending }
        if isManagedVpnActive {
            return store.managedVpn.runtime?.state == "running"
                || (store.live && liveProxy?.entryState == "verified")
        }
        return (store.live && liveProxy?.entryState == "verified")
            || (store.live && store.managedVpn.externalController?.available == true)
    }

    private var proxyHasMismatch: Bool {
        if display.isHistorical { return graph.groupState == .mismatch }
        if graph.groupState == .mismatch { return true }
        if let lp = liveProxy, lp.entryState == "mismatch" || (lp.entryState == "verified" && !lp.coversProxy) {
            return true
        }
        return false
    }

    private var proxyTone: TopologyVisualTone {
        if proxyHasMismatch { return .warningAmber }
        if display.isHistorical { return proxyInfraOnline ? .historicalBlue : .idleDashed }
        if proxyInfraOnline { return .litConfirmed }
        return .idleDashed
    }

    private var proxyHubTitle: String {
        isManagedVpnActive ? "独立内置隧道" : "外部代理分流"
    }

    private var proxyEndpointLine: String {
        if display.isHistorical {
            return sample?.proxy.endpoint ?? "127.0.0.1:7890"
        }
        if isManagedVpnActive {
            let rtEp = store.managedVpn.runtime?.upstream_endpoint?.trimmingCharacters(in: .whitespacesAndNewlines)
            let ep = (rtEp?.isEmpty == false ? rtEp! : nil) ?? liveProxy?.endpoint ?? "127.0.0.1:2080"
            return "sing-box · \(ep)"
        }
        let ep = (liveProxy?.endpoint.isEmpty == false ? liveProxy!.endpoint : "127.0.0.1:7890")
            .replacingOccurrences(of: "http://", with: "")
        if let client = store.managedVpn.externalController?.client_label?.trimmingCharacters(in: .whitespacesAndNewlines),
           !client.isEmpty {
            let short = client.components(separatedBy: " ").first ?? client
            return "\(short) \(ep)"
        }
        return ep
    }

    private var proxyModeBadgeText: String {
        if display.isHistorical { return "历史" }
        if isManagedVpnActive {
            return store.managedVpn.runtime?.state == "running" || proxyInfraOnline ? "sing-box" : "待启动"
        }
        let raw = (liveProxy?.mode ?? store.managedVpn.externalController?.current_mode ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if !raw.isEmpty { return raw }
        return proxyInfraOnline ? "ONLINE" : "待采样"
    }

    private var proxySubtitleLine: String {
        if display.isHistorical { return graph.groupTitle }
        if isManagedVpnActive {
            let proto = store.managedVpn.selectedNode?.compactProtocolLabel
                ?? store.managedVpn.runtime?.protocol_label
                ?? "TUN/Proxy"
            return "\(proto) · 仅受控 AI 流量"
        }
        let modeUpper = (liveProxy?.mode ?? store.managedVpn.externalController?.current_mode ?? "").uppercased()
        let hasTun = store.managedVpn.externalController?.tun_enabled == true || graph.routePresentation == "tun"
        let groupName: String = {
            if graph.flow != nil, graph.groupTitle != "分组待确认" { return graph.groupTitle }
            if let g = liveProxy?.expectedGroup, !g.isEmpty { return g }
            if let g = store.managedVpn.externalController?.active_group, !g.isEmpty { return g }
            return "分流在线"
        }()
        var parts: [String] = []
        if !modeUpper.isEmpty { parts.append(modeUpper) }
        if hasTun { parts.append("TUN") }
        parts.append(groupName)
        return parts.joined(separator: " · ")
    }

    private var resolvedNodeName: String {
        if graph.flow != nil, graph.nodeTitle != "节点待确认" {
            return graph.nodeTitle
        }
        if display.isHistorical {
            return sample?.proxy.currentNode ?? graph.nodeTitle
        }
        if isManagedVpnActive {
            let candidates = [
                store.managedVpn.selectedNode?.cleanDisplayName,
                store.managedVpn.runtime?.node_name,
                liveProxy?.currentNode,
                store.liveEgress?.selected_node,
            ]
            return candidates.compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.first(where: { !$0.isEmpty }) ?? ""
        }
        let candidates = [
            liveProxy?.currentNode,
            store.managedVpn.externalController?.active_node,
            store.liveEgress?.selected_node,
            liveProxy?.selectedNode,
            liveProxy?.expectedNode,
        ]
        return candidates.compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.first(where: { !$0.isEmpty }) ?? ""
    }

    private var resolvedExitIP: String? {
        if display.isHistorical {
            return sample?.egressIP
        }
        if let ip = store.liveEgress?.ip.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
            return ip
        }
        if isManagedVpnActive,
           let probeIP = store.managedVpn.selectedNode?.probe?.egress_ip?.trimmingCharacters(in: .whitespacesAndNewlines),
           !probeIP.isEmpty {
            return probeIP
        }
        if store.live, !store.switcher.currentEnvironmentIsHistorical,
           let envIP = store.switcher.currentEnvironment?.egress_reference?.ip?.trimmingCharacters(in: .whitespacesAndNewlines),
           !envIP.isEmpty {
            return envIP
        }
        return nil
    }

    private var resolvedExitCountryAndASN: String {
        if display.isHistorical {
            return sample?.egressIP ?? "历史节点记录"
        }
        let ip = resolvedExitIP
        let country = store.liveEgress?.country.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? (isManagedVpnActive ? store.managedVpn.selectedNode?.probe?.country : nil)
            ?? (store.live && !store.switcher.currentEnvironmentIsHistorical ? store.switcher.currentEnvironment?.egress_reference?.country : nil)
        let asnText: String? = {
            if let liveAsn = store.liveEgress?.asn?.trimmingCharacters(in: .whitespacesAndNewlines), !liveAsn.isEmpty {
                return liveAsn
            }
            if let ip, let report = store.ipIntel.report(for: ip), let asn = report.asn {
                return "AS\(asn)"
            }
            return nil
        }()
        if let ip {
            if let asnText, !asnText.isEmpty {
                return "\(ip) · \(asnText)"
            }
            if let country, !country.isEmpty {
                return "\(ip) · \(country)"
            }
            return ip
        }
        if let country, !country.isEmpty {
            return "出口地区 \(country)"
        }
        return proxyInfraOnline ? "节点已就绪 · 待出口回执" : "等待出口采样"
    }

    private var nodeInfraOnline: Bool {
        if display.isHistorical { return graph.nodeState != .pending }
        return (!resolvedNodeName.isEmpty || resolvedExitIP != nil) && (proxyInfraOnline || store.liveEgress != nil)
    }

    private var nodeHasMismatch: Bool {
        if display.isHistorical { return graph.nodeState == .mismatch }
        if graph.nodeState == .mismatch { return true }
        if liveProxy?.selectionDiffers == true { return true }
        if isVpnSupervisionDriftedOrMigrationNeeded { return true }
        return false
    }

    private var nodeTone: TopologyVisualTone {
        if nodeHasMismatch { return .warningAmber }
        if display.isHistorical { return nodeInfraOnline ? .historicalBlue : .idleDashed }
        if nodeInfraOnline { return .litConfirmed }
        return .idleDashed
    }

    private var nodeBadgeText: String {
        if nodeHasMismatch { return "偏离" }
        if display.isHistorical { return "历史" }
        if isManagedVpnActive, let ms = store.managedVpn.selectedNode?.probe?.latency_ms {
            return "\(ms)ms"
        }
        if let cc = store.liveEgress?.country.trimmingCharacters(in: .whitespacesAndNewlines), !cc.isEmpty {
            return cc.uppercased()
        }
        return nodeInfraOnline ? "已就绪" : "待测定"
    }

    private var targetTone: TopologyVisualTone {
        if isGatewayBlocked && !processes.isEmpty { return .cutoffRed }
        if display.isHistorical {
            return graph.flow != nil ? (graph.targetEdgeState == .mismatch ? .warningAmber : .historicalBlue) : .idleDashed
        }
        guard graph.flow != nil else { return .idleDashed }
        if graph.targetEdgeState == .mismatch { return .warningAmber }
        if graph.targetEdgeState == .confirmed { return .litConfirmed }
        return .standbyBlue
    }

    // MARK: - Header Status & Supervision

    private var headerBadgeTitle: String {
        if isGatewayBlocked { return "网关熔断阻断" }
        if display.phase == .stopped || (processes.isEmpty && !display.isHistorical && seatbeltInfraReady && proxyInfraOnline) {
            return "应用未运行 · 底座常亮"
        }
        return display.title
    }

    private var statusColor: Color {
        if isGatewayBlocked { return p.red }
        switch display.phase {
        case .failed, .partial, .expired: return p.amber
        case .live: return p.mint
        case .stopped:
            return (seatbeltInfraReady && proxyInfraOnline) ? p.mint : p.secondary
        case _ where display.isHistorical: return p.blue
        default: return p.secondary
        }
    }

    private var countText: String {
        guard display.countsAvailable, let count = display.platformFlowCount else { return "平台连接 —" }
        return "\(count) 条平台连接"
    }

    private var sampleText: String {
        guard let sampledAt = display.sampledAt else { return display.detail }
        return (display.isHistorical ? "历史 " : "采样 ") + timeText(sampledAt)
    }

    private var isVpnSupervisionDriftedOrMigrationNeeded: Bool {
        guard let sup = store.vpnSupervision else { return false }
        let state = sup.vpn_match?.state ?? "unknown"
        return state == "mismatched" || state == "mismatch" || !sup.differences.isEmpty || sup.requires_migration == true
    }

    private var vpnSupervisionAlertText: String? {
        var parts: [String] = []
        if store.switcher.policySyncPendingApply {
            parts.append("策略已保存 · 待执行器应用")
        }
        if let sup = store.vpnSupervision {
            let state = sup.vpn_match?.state ?? "unknown"
            if state == "mismatched" || state == "mismatch" {
                parts.append("VPN 监督：偏离预期")
            } else if state == "stale" {
                parts.append("VPN 监督：采样已过期")
            }
            if sup.requires_migration == true {
                parts.append("配置待迁移确认")
            }
            if channelState?.sandbox_ready == false {
                let reason = sup.unavailable_reason ?? "I03_server_identity_unverified"
                parts.append("沙箱门禁未就绪（\(reason)）")
            }
            if !sup.differences.isEmpty {
                let diffText = sup.differences.map { "\($0.field): 预期 \($0.expected) ≠ 实际 \($0.observed)" }.joined(separator: "；")
                parts.append("偏差：\(diffText)")
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private var collapsedPipelineSummary: String {
        let clientPart: String = {
            if liveProcesses.isEmpty {
                return "\(selectedProduct.graphCLITitle)/\(selectedProduct.graphDesktopTitle) (待命)"
            }
            return "\(selectedProduct.title) (\(liveProcesses.count) 进程 / \(allProductFlows.count) 连接)"
        }()
        let gwPart = "Seatbelt :\(seatbeltPort) (\(gatewayBadgeText))"
        let proxyShort: String = {
            if isManagedVpnActive { return "内置隧道 (\(proxyModeBadgeText))" }
            let port = (liveProxy?.endpoint ?? "127.0.0.1:7890").split(separator: ":").last.map(String.init) ?? "7890"
            return "代理 :\(port) (\(proxyModeBadgeText))"
        }()
        let nodeShort = resolvedNodeName.isEmpty ? "节点待定" : resolvedNodeName
        let ipShort = resolvedExitIP.map { " (\($0))" } ?? ""
        return "\(clientPart) ──▶ \(gwPart) ──▶ \(proxyShort) ──▶ \(nodeShort)\(ipShort)"
    }

    // MARK: - Body

    var body: some View {
        VStack(spacing: 0) {
            headerBar
                .padding(.horizontal, 14)
                .padding(.top, 11)
                .padding(.bottom, 8)

            if store.switcher.busy {
                launchProgressView
                    .padding(.horizontal, 14)
                    .padding(.bottom, 6)
            }

            if let alertText = vpnSupervisionAlertText {
                supervisionAlertBar(alertText)
            }

            Divider().opacity(0.65)

            if topologyGraphCollapsed {
                collapsedSummaryBar
            } else {
                topologyCanvasContainer
                    .padding(.horizontal, 12)
                    .padding(.top, 10)
                    .padding(.bottom, 8)

                forensicsStrip
                    .padding(.horizontal, 12)
                    .padding(.bottom, 10)

                if let archived = display.archivedSample {
                    Divider().opacity(0.5)
                    archivedPath(archived)
                }
            }

            if showsEntryStrip {
                Divider().opacity(0.65)
                ManagedEntryReadonlyStrip(
                    control: store.managedEntryControl,
                    product: selectedProduct,
                    hasUnmanagedRunning: !store.unmanagedPids(for: selectedProduct).isEmpty,
                    p: p,
                    onOpenProtection: { store.page = .protection }
                )
                .id(selectedProduct)
            }
        }
        .watchCardSurface(p, cornerRadius: 16)
        .onAppear {
            store.synchronizeNetworkSelection()
            if let mapped = GraphNodeID.fromFilterKey(selectedFilterNode) {
                selectedNode = mapped
            }
        }
        .onChange(of: selectedFilterNode) { _, newValue in
            if let mapped = GraphNodeID.fromFilterKey(newValue) {
                selectedNode = mapped
            }
        }
    }

    // MARK: - Header & Collapsed Strip

    private var headerBar: some View {
        let layout = compactToolbar
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 10))
        return layout {
            HStack(spacing: 9) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(isGatewayBlocked ? p.red : p.mint)
                Text(tr("实时数据面连接拓扑"))
                    .font(WatchTypography.section)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)

                Picker(tr("应用"), selection: $store.networkSelection.product) {
                    ForEach(MonitoredProduct.allCases) { product in
                        Text(product.title).tag(product)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .controlSize(.small)
                .frame(width: 288)
                .onChange(of: selectedProduct) {
                    store.synchronizeNetworkSelection()
                    if selectedNode == .managed && selectedProduct != .openAI {
                        selectedNode = .gateway
                    }
                }

                Badge(text: headerBadgeTitle, color: statusColor)

                let platform = serviceGroups.filter { $0.purpose == .platform }
                if display.countsAvailable, platform.count > 1 {
                    Menu {
                        ForEach(platform) { group in
                            Button(group.name) {
                                store.selectNetworkFlow(group.representative, product: selectedProduct)
                            }
                        }
                    } label: {
                        Text(tr("目标 \(platform.count) 项")).font(WatchTypography.small)
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }

                if !backendCoversSelectedProduct && backendCoverageKnown {
                    Badge(text: "采集未覆盖", color: p.amber)
                }

                Spacer(minLength: 4)
            }

            HStack(spacing: 7) {
                if compactToolbar {
                    Text(tr("\(sampleText) · \(countText)"))
                        .font(WatchTypography.small)
                        .monospacedDigit()
                        .foregroundStyle(p.secondary)
                    Spacer(minLength: 4)
                } else {
                    Text(tr("\(sampleText) · \(countText)"))
                        .font(WatchTypography.small)
                        .monospacedDigit()
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                }

                if !liveProcesses.isEmpty {
                    AIProcessCloseButton(
                        product: selectedProduct,
                        store: store,
                        control: store.processControl,
                        switcher: store.switcher,
                        p: p
                    )
                    .id(selectedProduct)
                    .fixedSize()
                }

                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        topologyGraphCollapsed.toggle()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: topologyGraphCollapsed ? "chevron.down" : "chevron.up")
                            .font(.system(size: 10, weight: .semibold))
                        Text(tr(topologyGraphCollapsed ? "展开拓扑" : "收起拓扑"))
                            .font(WatchTypography.small.weight(.medium))
                    }
                    .padding(.horizontal, 10)
                    .frame(height: 26)
                    .foregroundStyle(p.text)
                    .background(p.controlFill, in: Capsule())
                }
                .buttonStyle(WatchPressButtonStyle())
                .help(tr(topologyGraphCollapsed ? "展开 2D 实时连接拓扑图" : "收起拓扑画布为单行摘要"))
            }
        }
        .onGeometryChange(for: Bool.self) { $0.size.width > 1 && $0.size.width < 1020 } action: { compactToolbar = $0 }
    }

    private func supervisionAlertBar(_ text: String) -> some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 12))
                .foregroundStyle(isVpnSupervisionDriftedOrMigrationNeeded ? p.red : p.amber)
            Text(tr(text))
                .font(WatchTypography.monoSmall)
                .foregroundStyle(isVpnSupervisionDriftedOrMigrationNeeded ? p.red : p.amber)
                .lineLimit(1)
            Spacer(minLength: 6)
            if isVpnSupervisionDriftedOrMigrationNeeded {
                if store.managedVpn.mode == .external {
                    Button(tr("采纳当前节点为基线")) {
                        Task {
                            _ = await store.switcher.adoptCurrentLiveVpnExpectation(
                                from: store.managedVpn.externalController
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .disabled(store.switcher.busy)
                }
                Button(tr("前往 VPN 与节点")) {
                    store.page = .vpn
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background((isVpnSupervisionDriftedOrMigrationNeeded ? p.red : p.amber).opacity(0.08))
    }

    private var collapsedSummaryBar: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(isGatewayBlocked ? p.red : (seatbeltInfraReady && proxyInfraOnline ? p.mint : p.amber))
                .frame(width: 7, height: 7)
            Text(collapsedPipelineSummary)
                .font(WatchTypography.monoSmall)
                .foregroundStyle(p.text)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 8)
            if selectedFilterNode != nil {
                clearFilterPill
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(p.surface.opacity(0.55))
    }

    // MARK: - Compact 2D 4-Column Topology Canvas (~174px height!)

    private var topologyCanvasContainer: some View {
        let canvasHeight: CGFloat = hasManaged ? 218 : 174
        return GeometryReader { outer in
            let available = outer.size.width
            if available < 760 {
                ScrollView(.horizontal, showsIndicators: false) {
                    topologyScene(width: 820, height: canvasHeight)
                        .frame(width: 820, height: canvasHeight)
                }
            } else {
                topologyScene(width: available, height: canvasHeight)
                    .frame(width: available, height: canvasHeight)
            }
        }
        .frame(height: canvasHeight)
    }

    @ViewBuilder
    private func topologyScene(width: CGFloat, height: CGFloat) -> some View {
        let colGap: CGFloat = max(22, min(42, (width - 720) / 3 + 22))
        let cardW = max(164, min(220, (width - 24 - colGap * 3) / 4))
        let col1X = 12 + cardW / 2
        let col2X = col1X + cardW + colGap
        let col3X = col2X + cardW + colGap
        let col4X = width - 12 - cardW / 2
        let topY: CGFloat = 55
        let midY: CGFloat = hasManaged ? 115 : 91
        let botY: CGFloat = hasManaged ? 176 : 128
        let localBoundary = (col3X + cardW / 2 + col4X - cardW / 2) / 2

        ZStack(alignment: .topLeading) {
            // Subtle Dual Zone Backdrops (whisper-light luminous wash, zero muddy nested boxes)
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(p.dark ? p.blue.opacity(0.06) : Color(red: 0.949, green: 0.965, blue: 0.988).opacity(0.76))
                .frame(width: localBoundary - 4, height: height)

            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(p.dark ? Color.white.opacity(0.04) : p.elevated.opacity(0.74))
                .frame(width: width - localBoundary - 4, height: height)
                .offset(x: localBoundary + 4, y: 0)

            HStack(spacing: 5) {
                Image(systemName: "laptopcomputer")
                    .font(.system(size: 11, weight: .medium))
                Text(tr("本机 Mac · 受控沙箱与分流底座")).font(WatchTypography.small)
            }
            .foregroundStyle(p.secondary)
            .offset(x: 10, y: 5)

            HStack(spacing: 5) {
                Image(systemName: "globe")
                    .font(.system(size: 11, weight: .medium))
                Text(tr("远端出口与 AI 目标集群")).font(WatchTypography.small)
            }
            .foregroundStyle(p.secondary)
            .offset(x: localBoundary + 12, y: 5)

            // Edges (Curved Bezier Connectors)
            topologyEdges(
                col1X: col1X,
                col2X: col2X,
                col3X: col3X,
                col4X: col4X,
                cardW: cardW,
                topY: topY,
                midY: midY,
                botY: botY
            )

            // Column 1: Client Sources (CLI + Desktop [+ optional Managed])
            clientSourceCard(
                .code,
                title: codeTitle,
                symbol: "square-terminal",
                role: .cli,
                primaryProcess: codeProcess,
                memberProcesses: cliProcesses,
                sourceGraph: codeGraph,
                width: cardW
            )
            .position(x: col1X, y: topY)

            if hasManaged {
                clientSourceCard(
                    .managed,
                    title: "Codex 托管后台",
                    symbol: "server",
                    role: .managed,
                    primaryProcess: managedProcess,
                    memberProcesses: managedProcess.map { [$0] } ?? [],
                    sourceGraph: managedGraph,
                    width: cardW
                )
                .position(x: col1X, y: 115)
            }

            clientSourceCard(
                .desktop,
                title: desktopNodeTitle,
                symbol: "monitor",
                role: .desktop,
                primaryProcess: desktopProcess,
                memberProcesses: desktopProcesses,
                sourceGraph: desktopGraph,
                width: cardW
            )
            .position(x: col1X, y: botY)

            // Column 2: Middle Hop 1 — Seatbelt Controlled Gateway (Always Lit!)
            gatewayCard(width: cardW)
                .position(x: col2X, y: midY)

            // Column 3: Middle Hop 2 — Local Proxy / Built-in Tunnel (Always Lit!)
            proxyHubCard(width: cardW)
                .position(x: col3X, y: midY)

            // Column 4: Exit Node (Always Lit!) + Target Service Session Hop
            exitNodeCard(width: cardW)
                .position(x: col4X, y: topY)

            targetServerCard(width: cardW)
                .position(x: col4X, y: botY)
        }
    }

    @ViewBuilder
    private func topologyEdges(
        col1X: CGFloat,
        col2X: CGFloat,
        col3X: CGFloat,
        col4X: CGFloat,
        cardW: CGFloat,
        topY: CGFloat,
        midY: CGFloat,
        botY: CGFloat
    ) -> some View {
        let c1Right = col1X + cardW / 2
        let c2Left = col2X - cardW / 2
        let c2Right = col2X + cardW / 2
        let c3Left = col3X - cardW / 2
        let c3Right = col3X + cardW / 2
        let c4Left = col4X - cardW / 2
        let bend1 = max(16, (c2Left - c1Right) * 0.56)
        let bend2 = max(12, (c3Left - c2Right) * 0.5)
        let bend3 = max(15, (c4Left - c3Right) * 0.54)
        let gwUpperY = midY - 6
        let gwLowerY = midY + 6

        // Edge 1a: CLI -> Seatbelt Gateway (separated upper port prevents sharp wishbone pinch)
        let cliTone = sourceEdgeTone(process: codeProcess, sourceGraph: codeGraph)
        connectorRibbon(
            from: CGPoint(x: c1Right, y: topY),
            to: CGPoint(x: c2Left, y: gwUpperY),
            c1: CGPoint(x: c1Right + bend1, y: topY),
            c2: CGPoint(x: c2Left - bend1, y: gwUpperY),
            tone: cliTone,
            animated: codeGraph?.flow != nil && shouldAnimate,
            showsArrow: cliTone != .idleDashed
        )

        // Edge 1b: Desktop -> Seatbelt Gateway (separated lower port)
        let desktopTone = sourceEdgeTone(process: desktopProcess, sourceGraph: desktopGraph)
        connectorRibbon(
            from: CGPoint(x: c1Right, y: botY),
            to: CGPoint(x: c2Left, y: gwLowerY),
            c1: CGPoint(x: c1Right + bend1, y: botY),
            c2: CGPoint(x: c2Left - bend1, y: gwLowerY),
            tone: desktopTone,
            animated: desktopGraph?.flow != nil && shouldAnimate,
            showsArrow: desktopTone != .idleDashed
        )

        if hasManaged {
            let mgTone = sourceEdgeTone(process: managedProcess, sourceGraph: managedGraph)
            connectorRibbon(
                from: CGPoint(x: c1Right, y: 115),
                to: CGPoint(x: c2Left, y: midY),
                c1: CGPoint(x: c1Right + bend1, y: 115),
                c2: CGPoint(x: c2Left - bend1, y: midY),
                tone: mgTone,
                animated: managedGraph?.flow != nil && shouldAnimate,
                showsArrow: mgTone != .idleDashed
            )
        }

        // Edge 2: Seatbelt Gateway -> Proxy/Tunnel (STAYS LIT when both are verified ready!)
        let gwToProxyTone: TopologyVisualTone = {
            if isGatewayBlocked { return .cutoffRed }
            if display.isHistorical {
                return graph.gatewayEdgeState == .mismatch ? .warningAmber : (graph.flow != nil ? .historicalBlue : .idleDashed)
            }
            if graph.gatewayEdgeState == .mismatch || proxyHasMismatch { return .warningAmber }
            if seatbeltInfraReady && proxyInfraOnline { return .litConfirmed }
            return .idleDashed
        }()
        connectorRibbon(
            from: CGPoint(x: c2Right, y: midY),
            to: CGPoint(x: c3Left, y: midY),
            c1: CGPoint(x: c2Right + bend2, y: midY),
            c2: CGPoint(x: c3Left - bend2, y: midY),
            tone: gwToProxyTone,
            animated: graph.flow != nil && shouldAnimate,
            showsArrow: gwToProxyTone != .idleDashed
        )

        // Edge 3: Proxy/Tunnel -> Exit Node (STAYS LIT when proxy & node are verified online!)
        let proxyToNodeTone: TopologyVisualTone = {
            if isGatewayBlocked { return .cutoffRed }
            if display.isHistorical {
                return graph.nodeEdgeState == .mismatch ? .warningAmber : (graph.flow != nil ? .historicalBlue : .idleDashed)
            }
            if graph.nodeEdgeState == .mismatch || nodeHasMismatch { return .warningAmber }
            if proxyInfraOnline && nodeInfraOnline { return .litConfirmed }
            return .idleDashed
        }()
        connectorRibbon(
            from: CGPoint(x: c3Right, y: midY),
            to: CGPoint(x: c4Left, y: topY),
            c1: CGPoint(x: c3Right + bend3, y: midY),
            c2: CGPoint(x: c4Left - bend3, y: topY),
            tone: proxyToNodeTone,
            animated: graph.flow != nil && shouldAnimate,
            showsArrow: proxyToNodeTone != .idleDashed
        )

        // Edge 4: Exit Node -> Target AI Server (Lit when active flow exists; dashed idle when app idle!)
        let nodeBottom = topY + 29
        let targetTop = botY - 29
        connectorRibbon(
            from: CGPoint(x: col4X, y: nodeBottom),
            to: CGPoint(x: col4X, y: targetTop),
            c1: CGPoint(x: col4X, y: (nodeBottom + targetTop) / 2),
            c2: CGPoint(x: col4X, y: (nodeBottom + targetTop) / 2),
            tone: targetTone,
            animated: graph.flow != nil && shouldAnimate,
            showsArrow: targetTone != .idleDashed
        )
    }

    private func sourceEdgeTone(process: WatchedProcess?, sourceGraph: ConnectionGraphProjection?) -> TopologyVisualTone {
        if isGatewayBlocked {
            return process != nil ? .cutoffRed : .idleDashed
        }
        if display.isHistorical {
            guard let sg = sourceGraph else { return .idleDashed }
            return sg.sourceEdgeState == .mismatch ? .warningAmber : .historicalBlue
        }
        if let sg = sourceGraph {
            return sg.sourceEdgeState == .mismatch ? .warningAmber : .litConfirmed
        }
        if let process {
            return store.isProcessUnmanaged(process) ? .warningAmber : .standbyBlue
        }
        return .idleDashed
    }

    // MARK: - 6 Clickable Topology Node Cards

    private func clientSourceCard(
        _ id: GraphNodeID,
        title: String,
        symbol: String,
        role: ProcessSourceRole,
        primaryProcess: WatchedProcess?,
        memberProcesses: [WatchedProcess],
        sourceGraph: ConnectionGraphProjection?,
        width: CGFloat
    ) -> some View {
        let pids = Set(memberProcesses.map(\.pid))
        let roleFlowCount = allProductFlows.filter { pids.contains($0.pid) }.count
        let tone: TopologyVisualTone = {
            if isGatewayBlocked && primaryProcess != nil { return .cutoffRed }
            if display.isHistorical { return sourceGraph != nil ? .historicalBlue : .idleDashed }
            if let sg = sourceGraph {
                return sg.sourceEdgeState == .mismatch ? .warningAmber : .litConfirmed
            }
            if let primaryProcess {
                return store.isProcessUnmanaged(primaryProcess) ? .warningAmber : .standbyBlue
            }
            return .idleDashed
        }()

        let line2: String = {
            if display.isHistorical {
                return sourceGraph?.sourcePID.map { "上次 PID \($0)" } ?? "未经过此来源"
            }
            guard let proc = primaryProcess else {
                return store.snapshot == nil ? (store.error == nil ? "读取中…" : "读取失败") : "未启动 · 待命"
            }
            let extra = max(0, memberProcesses.count - 1)
            return extra > 0 ? "PID \(proc.pid) (+\(extra) 子进程)" : "PID \(proc.pid)"
        }()

        let line3: String = {
            if isGatewayBlocked && primaryProcess != nil {
                return "连接已切断 · 0 字节防漏"
            }
            if display.isHistorical {
                return sourceGraph?.sourceLocal ?? "历史待命"
            }
            guard let proc = primaryProcess else {
                return seatbeltInfraReady ? "底座链路常亮待命" : "等待受控启动"
            }
            if store.isProcessUnmanaged(proc) {
                return roleFlowCount > 0 ? "\(roleFlowCount) 条连接 · 未进沙箱" : "外部启动 · 未受控"
            }
            if roleFlowCount > 0 {
                return "\(roleFlowCount) 条活跃连接 · 受控中"
            }
            return "受控运行 · 待发起连接"
        }()

        return Button { handleNodeTap(id) } label: {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    if id == .desktop {
                        let desktopBrand: ServiceBrand = (selectedProduct == .antigravity && primaryProcess?.kind.hasPrefix("antigravity-ide") == true)
                            ? .antigravityIDE
                            : selectedProduct.brand
                        BrandLogo(brand: desktopBrand, size: 15)
                    } else {
                        LucideGraphIcon(name: symbol)
                            .frame(width: 13.5, height: 13.5)
                            .foregroundStyle(toneColor(tone))
                    }
                    Text(tr(title))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    statusDot(tone: tone)
                }
                Text(tr(line2))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                Text(tr(line3))
                    .font(WatchTypography.small)
                    .foregroundStyle(tone == .idleDashed ? p.secondary.opacity(0.85) : toneColor(tone))
                    .lineLimit(1)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(width: width, height: 58, alignment: .leading)
            .background(nodeCardBackground(id: id, tone: tone))
            .opacity(tone == .idleDashed ? 0.86 : 1.0)
            .contentShape(RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr("点击查看 \(title) 取证并筛选下方列表"))
    }

    private func gatewayCard(width: CGFloat) -> some View {
        let tone = gatewayTone
        return Button { handleNodeTap(.gateway) } label: {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5.5) {
                    Image(systemName: isGatewayBlocked ? "nosign" : "shield.lefthalf.filled.badge.checkmark")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(toneColor(tone))
                    Text(tr(gatewayNodeTitle))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.82)
                    Spacer(minLength: 2)
                    miniPill(text: gatewayBadgeText, color: toneColor(tone))
                }
                Text(gatewayEndpointLine)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                Text(tr(gatewaySubtitleLine))
                    .font(WatchTypography.small)
                    .foregroundStyle(isGatewayBlocked ? p.red : p.secondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .frame(width: width, height: 64, alignment: .leading)
            .background(nodeCardBackground(id: .gateway, tone: tone))
            .contentShape(RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr("点击查看 Seatbelt 受控网关取证并筛选经网关连接"))
    }

    private func proxyHubCard(width: CGFloat) -> some View {
        let tone = proxyTone
        return Button { handleNodeTap(.tag) } label: {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5.5) {
                    LucideGraphIcon(name: "network")
                        .frame(width: 13.5, height: 13.5)
                        .foregroundStyle(toneColor(tone))
                    Text(tr(proxyHubTitle))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                        .minimumScaleFactor(0.84)
                    Spacer(minLength: 2)
                    miniPill(text: proxyModeBadgeText, color: toneColor(tone))
                }
                Text(proxyEndpointLine)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(tr(proxySubtitleLine))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .frame(width: width, height: 64, alignment: .leading)
            .background(nodeCardBackground(id: .tag, tone: tone))
            .opacity(tone == .idleDashed ? 0.86 : 1.0)
            .contentShape(RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr("点击查看分流代理/隧道取证并筛选代理链路"))
    }

    private func exitNodeCard(width: CGFloat) -> some View {
        let tone = nodeTone
        let title = isManagedVpnActive ? "内置隧道节点" : "代理节点"
        let nodeText = resolvedNodeName.isEmpty ? "节点待确认" : resolvedNodeName
        return Button { handleNodeTap(.node) } label: {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5.5) {
                    LucideGraphIcon(name: "server")
                        .frame(width: 13.5, height: 13.5)
                        .foregroundStyle(toneColor(tone))
                    Text(tr(title))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    miniPill(text: nodeBadgeText, color: toneColor(tone))
                }
                Text(tr(nodeText))
                    .font(WatchTypography.small.weight(.medium))
                    .foregroundStyle(p.text)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(tr(resolvedExitCountryAndASN))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(width: width, height: 58, alignment: .leading)
            .background(nodeCardBackground(id: .node, tone: tone))
            .opacity(tone == .idleDashed ? 0.86 : 1.0)
            .contentShape(RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr("点击查看落地节点与公网出口 IP/ASN 取证"))
    }

    private func targetServerCard(width: CGFloat) -> some View {
        let tone = targetTone
        let line2: String = {
            if let flow = graph.flow {
                let port = flow.destinationPort ?? 443
                return flow.host.contains(":") ? flow.host : "\(flow.host):\(port)"
            }
            if processes.isEmpty && !display.isHistorical {
                return "未启动 · 待命"
            }
            return "等待平台会话请求"
        }()
        let line3: String = {
            if graph.flow != nil {
                return serverTarget.addressLine
            }
            return targetServiceIdleHost
        }()
        let badgeLabel: String = {
            if let flow = graph.flow { return flow.transport.uppercased() }
            return "TLS 1.3"
        }()

        return Button { handleNodeTap(.service) } label: {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    BrandLogo(brand: selectedProduct.brand, size: 14)
                    Text(tr(targetServiceDisplayTitle))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    Text(badgeLabel)
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(tone == .idleDashed ? p.secondary : toneColor(tone))
                }
                Text(tr(line2))
                    .font(graph.flow == nil && processes.isEmpty ? WatchTypography.small : WatchTypography.monoSmall)
                    .foregroundStyle(tone == .idleDashed ? p.secondary : p.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 4) {
                    if graph.flow != nil {
                        CountryFlag(code: serverTarget.regionCountryCode, width: 13)
                    }
                    Text(tr(line3))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(width: width, height: 58, alignment: .leading)
            .background(nodeCardBackground(id: .service, tone: tone))
            .opacity(tone == .idleDashed ? 0.86 : 1.0)
            .contentShape(RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(WatchPressButtonStyle())
        .help(tr("点击查看目标服务器会话端点与 DNS/实测 IP 取证"))
    }

    // MARK: - Bottom 1-Bar Monospace Node Forensics Strip & Filter Linkage

    private func handleNodeTap(_ node: GraphNodeID) {
        selectedNode = node
        let key = node.filterKey
        if selectedFilterNode == key {
            selectedFilterNode = nil
        } else {
            selectedFilterNode = key
        }
    }

    private var forensicsStrip: some View {
        HStack(alignment: .center, spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "scope")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(p.secondary)
                Text(tr("节点取证："))
                    .font(WatchTypography.small.weight(.semibold))
                    .foregroundStyle(p.text)
                Text(forensicsSummaryText)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 8)
            if selectedFilterNode != nil {
                clearFilterPill
            } else {
                Text(tr("实线=已核验通路 · 虚线=应用待命 · 红线=熔断阻断（点击节点联动筛选）"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary.opacity(0.85))
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7.5)
        .background(p.elevated.opacity(p.dark ? 0.55 : 0.85), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var clearFilterPill: some View {
        Button {
            selectedFilterNode = nil
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "line.3.horizontal.decrease.circle.fill")
                    .font(.system(size: 11))
                Text(tr("清除节点筛选"))
                    .font(WatchTypography.small.weight(.medium))
                Image(systemName: "xmark")
                    .font(.system(size: 9, weight: .bold))
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .foregroundStyle(p.blue)
            .background(p.blue.opacity(0.11), in: Capsule())
        }
        .buttonStyle(WatchPressButtonStyle())
    }

    private var forensicsSummaryText: String {
        switch selectedNode {
        case .code:
            let pids = cliProcesses.map { String($0.pid) }
            let pidsSummary = pids.isEmpty ? "当前未运行 (0 PID)" : "PID \(pids.prefix(4).joined(separator: ",")) (共 \(cliProcesses.count) 个)"
            let flowItems = allProductFlows.filter { f in cliProcesses.contains(where: { $0.pid == f.pid }) }
            let localSocket = codeGraph?.sourceLocal ?? flowItems.first?.local ?? "待建连"
            return "[\(codeTitle)] \(pidsSummary) · 活跃流 \(flowItems.count) 条 · 本地 socket=\(localSocket) · 受控入口=127.0.0.1:\(seatbeltPort)"

        case .desktop, .managed:
            let list = selectedNode == .managed ? (managedProcess.map { [$0] } ?? []) : desktopProcesses
            let mainPid = (selectedNode == .managed ? managedProcess : desktopProcess).map { "主 PID \($0.pid)" } ?? "当前未运行 (0 PID)"
            let unmanagedCount = list.filter { store.isProcessUnmanaged($0) }.count
            let flowItems = allProductFlows.filter { f in list.contains(where: { $0.pid == f.pid }) }
            let label = selectedNode == .managed ? "Codex 托管后台" : desktopNodeTitle
            return "[\(label)] \(mainPid) · 进程树 \(list.count) 个 (未受控 \(unmanagedCount)) · 活跃流 \(flowItems.count) 条 · 受控入口=127.0.0.1:\(seatbeltPort)"

        case .gateway:
            if let cs = channelState {
                let backendName = cs.backend ?? "seatbelt"
                return "[\(gatewayNodeTitle)] 127.0.0.1:\(seatbeltPort) · backend=\(backendName) · 状态=\(gatewayBadgeText) · permit_gen=\(cs.permit_generation) · 活动流=\(cs.active_flows_count) 断开=\(cs.terminated_flows_count) 拒绝=\(cs.blocked_new_connections) · QUIC/UDP 已封死"
            }
            return "[\(gatewayNodeTitle)] 127.0.0.1:\(seatbeltPort) · 状态=\(gatewayBadgeText) · Seatbelt 沙箱直连拦截已配置 · QUIC/UDP 已封死"

        case .tag:
            if isManagedVpnActive {
                let rt = store.managedVpn.runtime
                let pidText = rt?.pid.map { "PID \($0)" } ?? "内置守护"
                let ep = rt?.upstream_endpoint ?? liveProxy?.endpoint ?? "127.0.0.1:2080"
                let state = rt?.state ?? (proxyInfraOnline ? "running" : "idle")
                return "[\(proxyHubTitle)] sing-box (\(pidText)) · 入口=\(ep) · state=\(state) · 作用域=仅受控 AI 进程独立出站"
            }
            let pSnap = liveProxy ?? proxy
            let ep = pSnap?.endpoint ?? "127.0.0.1:7890"
            let pidText = pSnap?.listenerPID.map { "PID \($0)" } ?? "PID 待确认"
            let modeText = (pSnap?.mode ?? "unknown").uppercased()
            let entryText = pSnap?.entryState ?? "pending"
            let chainText = graph.flow?.chains.isEmpty == false
                ? graph.flow!.chains.joined(separator: " → ")
                : "\(pSnap?.expectedGroup ?? "默认分组") → \(resolvedNodeName.isEmpty ? "待定" : resolvedNodeName)"
            return "[\(proxyHubTitle)] \(ep) (\(pidText)) · mode=\(modeText) · entry=\(entryText) · 链路=\(chainText)"

        case .node:
            let nodeLabel = resolvedNodeName.isEmpty ? "未测定" : resolvedNodeName
            let ipLabel = resolvedExitIP ?? "待采样"
            let asnOrg: String = {
                if let ip = resolvedExitIP, let rep = store.ipIntel.report(for: ip) {
                    let asn = rep.asn.map { "AS\($0)" } ?? ""
                    let org = rep.asOrganization ?? rep.company_name ?? ""
                    let merged = [asn, org].filter { !$0.isEmpty }.joined(separator: " ")
                    if !merged.isEmpty { return merged }
                }
                return store.liveEgress?.asn ?? "ASN 待查询"
            }()
            let expected = (liveProxy ?? proxy)?.expectedNode ?? ""
            let baseNote = expected.isEmpty ? "" : " · 预期基线=\(expected)"
            return "[落地节点] \(nodeLabel) · exit=\(ipLabel) · \(asnOrg)\(baseNote)"

        case .service:
            let hosts = Array(Set(flows.map(\.host))).sorted()
            let hostList = hosts.isEmpty
                ? "\(targetServiceIdleHost) (待命)"
                : hosts.prefix(3).joined(separator: ", ")
            let addr = graph.flow != nil ? serverTarget.addressLine : "无活跃远端会话"
            let region = graph.flow != nil ? " · \(serverTarget.regionLine)" : ""
            return "[\(targetServiceDisplayTitle)] 目标主机=\(hostList) · \(addr)\(region)"
        }
    }

    // MARK: - Visual Styling Helpers

    private func toneColor(_ tone: TopologyVisualTone) -> Color {
        switch tone {
        case .litConfirmed: return p.mint
        case .standbyBlue, .historicalBlue: return p.blue
        case .warningAmber: return p.amber
        case .cutoffRed: return p.red
        case .idleDashed: return p.secondary
        }
    }

    private func statusDot(tone: TopologyVisualTone) -> some View {
        let dotColor = tone == .litConfirmed ? p.mintIndicator : toneColor(tone)
        return Circle()
            .fill(dotColor.opacity(tone == .idleDashed ? 0.45 : 0.98))
            .frame(width: 6.5, height: 6.5)
    }

    private func miniPill(text: String, color: Color) -> some View {
        let isGreen = color == p.mint
        return Text(tr(text))
            .font(.system(size: 10.5, weight: .semibold))
            .monospacedDigit()
            .lineLimit(1)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 1.5)
            .foregroundStyle(color)
            .background(
                (isGreen ? p.mintIndicator : color).opacity(0.16),
                in: RoundedRectangle(cornerRadius: 4.5, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 4.5, style: .continuous)
                    .strokeBorder((isGreen ? Palette.hex(0x16A34A) : color).opacity(0.34), lineWidth: 0.65)
            )
    }

    @ViewBuilder
    private func nodeCardBackground(id: GraphNodeID, tone: TopologyVisualTone) -> some View {
        let isActiveFilter = selectedFilterNode == id.filterKey
        let isInspected = selectedNode == id
        let isAlertTone = (tone == .warningAmber || tone == .cutoffRed)
        let borderColor: Color = {
            if isActiveFilter { return p.blue }
            switch tone {
            case .warningAmber: return p.amber.opacity(0.60)
            case .cutoffRed: return p.red.opacity(0.65)
            case .litConfirmed:
                return isInspected ? p.blue.opacity(0.55) : p.mintIndicator.opacity(p.dark ? 0.48 : 0.55)
            case .standbyBlue, .historicalBlue:
                return isInspected ? p.blue.opacity(0.55) : p.blue.opacity(0.30)
            case .idleDashed:
                return isInspected ? p.blue.opacity(0.50) : p.borderStrong.opacity(0.75)
            }
        }()
        let lineWidth: CGFloat = isActiveFilter ? 1.5 : (isAlertTone ? 1.15 : (tone == .litConfirmed ? 0.95 : 0.8))
        let fillTint: Color = {
            if isActiveFilter { return p.dark ? p.blue.opacity(0.14) : p.surface }
            if tone == .cutoffRed { return p.dark ? p.red.opacity(0.10) : p.surface }
            if tone == .warningAmber { return p.dark ? p.amber.opacity(0.09) : p.surface }
            return p.dark ? p.elevated : p.surface
        }()

        RoundedRectangle(cornerRadius: 11, style: .continuous)
            .fill(fillTint.opacity(tone == .idleDashed && !isActiveFilter ? 0.64 : 1.0))
            .overlay {
                if tone == .idleDashed && !isActiveFilter {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(borderColor, style: StrokeStyle(lineWidth: lineWidth, dash: [4, 4]))
                } else {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(borderColor, lineWidth: lineWidth)
                }
            }
            .shadow(
                color: tone == .idleDashed ? .clear : Color.black.opacity(p.dark ? 0.32 : 0.04),
                radius: 4,
                x: 0,
                y: 2
            )
    }

    private func connectorRibbon(
        from start: CGPoint,
        to end: CGPoint,
        c1: CGPoint,
        c2: CGPoint,
        tone: TopologyVisualTone,
        animated: Bool = false,
        showsArrow: Bool = true
    ) -> some View {
        let path = Path { pth in
            pth.move(to: start)
            pth.addCurve(to: end, control1: c1, control2: c2)
        }
        return FlowRibbon(
            path: path,
            end: end,
            control: c2,
            tone: tone,
            tint: toneColor(tone),
            secondary: p.secondary,
            dark: p.dark,
            animate: animated,
            showsArrow: showsArrow
        )
        .allowsHitTesting(false)
    }

    private var launchProgressView: some View {
        HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(tr(store.switcher.activity.isEmpty ? "正在检查启动条件…" : store.switcher.activity))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let stage = store.switcher.activityStage {
                ProgressView(value: Double(stage), total: Double(SetupProgressPhase.launchStageCount))
                    .controlSize(.small)
                    .frame(width: 90)
                Text(tr("第 \(stage)/\(SetupProgressPhase.launchStageCount) 步"))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
            }
        }
        .accessibilityLabel(tr("启动检查进度"))
    }

    private func archivedPath(_ sample: GraphPathSample) -> some View {
        DisclosureGroup(tr("查看已归档的上次路径")) {
            VStack(alignment: .leading, spacing: 4) {
                let flow = sample.flow
                let source = flow.flatMap { item in sample.processes.first(where: { $0.pid == item.pid }) }
                Text(tr("采样 \(timeText(sample.observedAt)) · \(source?.sourceDisplay ?? "来源待确认") · PID \(flow?.pid.description ?? "—") · \(flow?.transport ?? "—") \(flow?.local ?? "—") → \(flow?.peer ?? "—")"))
                Text(tr("链路：\(flow?.chains.isEmpty == false ? flow!.chains.joined(separator: " → ") : (flow?.routePath ?? "未提供")) · 目标：\(flow?.host ?? "待确认")"))
            }
            .font(WatchTypography.monoSmall)
            .foregroundStyle(p.secondary)
            .padding(.top, 4)
        }
        .font(WatchTypography.small)
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
    }
}

private struct FlowRibbon: View {
    let path: Path
    let end: CGPoint
    let control: CGPoint
    let tone: TopologyVisualTone
    let tint: Color
    let secondary: Color
    let dark: Bool
    let animate: Bool
    let showsArrow: Bool

    @State private var appActive: Bool = NSApplication.shared.isActive
    @State private var windowVisible: Bool = Self.hasVisibleWindow()

    private static func hasVisibleWindow() -> Bool {
        let windows = NSApplication.shared.windows
        if windows.isEmpty { return true }
        return windows.contains { $0.isVisible && $0.occlusionState.contains(.visible) }
    }

    private var isSolidLit: Bool {
        switch tone {
        case .litConfirmed, .standbyBlue, .warningAmber, .historicalBlue:
            return true
        case .cutoffRed, .idleDashed:
            return false
        }
    }

    private var shouldAnimate: Bool { animate && isSolidLit && appActive && windowVisible }

    var body: some View {
        Group {
            if shouldAnimate {
                TimelineView(.animation(minimumInterval: 1.0 / 4.0, paused: false)) { context in
                    let progress = CGFloat((context.date.timeIntervalSinceReferenceDate * 0.24).truncatingRemainder(dividingBy: 1))
                    ribbonContent(progress: progress)
                }
            } else {
                ribbonContent(progress: 0)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            appActive = true
            windowVisible = Self.hasVisibleWindow()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            appActive = false
            windowVisible = Self.hasVisibleWindow()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { _ in
            windowVisible = Self.hasVisibleWindow()
        }
    }

    private func ribbonContent(progress: CGFloat) -> some View {
        ZStack(alignment: .topLeading) {
            if tone == .cutoffRed {
                path.stroke(tint.opacity(dark ? 0.20 : 0.14), style: StrokeStyle(lineWidth: 5, lineCap: .round))
                path.stroke(tint.opacity(0.88), style: StrokeStyle(lineWidth: 1.9, lineCap: .round, dash: [5, 4]))
            } else if isSolidLit {
                path.stroke(tint.opacity(dark ? 0.16 : 0.13), style: StrokeStyle(lineWidth: 7, lineCap: .round))
                path.stroke(
                    tint.opacity(shouldAnimate ? (dark ? 0.58 : 0.66) : (dark ? 0.82 : 0.88)),
                    style: StrokeStyle(lineWidth: 2.05, lineCap: .round)
                )
                if shouldAnimate {
                    movingMarks(progress: progress)
                }
            } else {
                path.stroke(
                    secondary.opacity(dark ? 0.38 : 0.48),
                    style: StrokeStyle(lineWidth: 1.45, lineCap: .round, dash: [4, 5])
                )
            }
            if showsArrow {
                let angle = atan2(end.y - control.y, end.x - control.x) * 180 / .pi
                Image(systemName: tone == .cutoffRed ? "xmark" : "chevron.right")
                    .font(.system(size: 9.5, weight: .bold))
                    .foregroundStyle((isSolidLit || tone == .cutoffRed) ? tint : secondary.opacity(0.55))
                    .rotationEffect(.degrees(tone == .cutoffRed ? 0 : angle))
                    .position(end)
            }
        }
    }

    @ViewBuilder
    private func movingMarks(progress: CGFloat) -> some View {
        ForEach(Array([progress, (progress + 0.48).truncatingRemainder(dividingBy: 1)].enumerated()), id: \.offset) { item in
            let start = item.element
            let length: CGFloat = 0.12
            let end = start + length
            mark(path.trimmedPath(from: start, to: min(end, 1)))
            if end > 1 {
                mark(path.trimmedPath(from: 0, to: end - 1))
            }
        }
    }

    private func mark(_ segment: Path) -> some View {
        segment.stroke(tint.opacity(dark ? 0.34 : 0.26), style: StrokeStyle(lineWidth: 5.5, lineCap: .round))
            .overlay {
                segment.stroke(tint, style: StrokeStyle(lineWidth: 2.8, lineCap: .round))
            }
    }
}

private struct LucideGraphIcon: View {
    let name: String
    private static let images: [String: NSImage] = {
        var result: [String: NSImage] = [:]
        for name in ["square-terminal", "monitor", "router", "network", "server", "cloud", "laptop", "globe"] {
            if let resource = Bundle.main.resourceURL?.appendingPathComponent("Icons/graph-" + name + ".png"),
               let image = NSImage(contentsOf: resource) {
                image.isTemplate = true
                result[name] = image
            }
        }
        return result
    }()

    private var fallbackSymbol: String {
        switch name {
        case "square-terminal": return "terminal"
        case "monitor": return "desktopcomputer"
        case "router": return "wifi.router"
        case "network": return "point.3.connected.trianglepath.dotted"
        case "server": return "server.rack"
        case "cloud": return "cloud"
        case "laptop": return "laptopcomputer"
        default: return "globe"
        }
    }

    var body: some View {
        if let image = Self.images[name] {
            Image(nsImage: image).renderingMode(.template).resizable().scaledToFit()
        } else {
            Image(systemName: fallbackSymbol).resizable().scaledToFit()
        }
    }
}

import AppKit
import SwiftUI

private struct BgpNodeFramePreferenceKey: PreferenceKey {
    static var defaultValue: [String: Anchor<CGRect>] = [:]
    static func reduce(value: inout [String: Anchor<CGRect>], nextValue: () -> [String: Anchor<CGRect>]) {
        value.merge(nextValue(), uniquingKeysWith: { _, latest in latest })
    }
}

/// Interactive 3-Column BGP Routing Topology & Per-Node Network Address Attribution Workbench.
/// Renders `Origin AS` -> `Direct Upstreams (share %)` -> `Deduplicated Tier-2 / Tier-1 Upstreams`
/// with smooth cubic Bezier links, snapshot date switching, inline AS postal addresses, and a full
/// network address directory table.
struct BgpTopologyView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject var ipIntel: IpIntelStore
    let p: Palette

    @State private var selectedASN: Int?
    @State private var copiedTag: String?

    private var report: BgpTopologyReport? { ipIntel.currentBgpReport }

    private var activeNode: BgpTopologyNode? {
        guard let r = report else { return nil }
        if let sel = selectedASN, let found = r.allNodesOrdered.first(where: { $0.asn == sel }) {
            return found
        }
        return r.origin
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            bannerRow

            if let err = ipIntel.bgpErrorMessage, !err.isEmpty {
                InlineNotice(
                    title: "BGP 路由拓扑采集提示",
                    detail: err,
                    symbol: "exclamationmark.triangle",
                    tint: p.amber,
                    p: p
                )
            }

            if let r = report, r.isComplete {
                topologyCanvasCard(r)
                if let node = activeNode {
                    selectedNodeAddressInspector(node, report: r)
                }
                topologyAddressDirectoryCard(r)
            } else {
                Surface(p, padding: 24) {
                    HStack(spacing: 12) {
                        if ipIntel.bgpRunning {
                            ProgressView()
                            VStack(alignment: .leading, spacing: 4) {
                                Text(tr("正在通过受控代理并发请求 RIPE RIS 全局 BGP 路由表与多 RIR WHOIS 网络注册档案…"))
                                    .font(WatchTypography.bodyStrong)
                                Text(tr("自动折叠 AS_PATH 重复宣告、识别全球 Tier-1 免结算骨干网，并提取每个自治系统的网络所属地址。"))
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.secondary)
                            }
                        } else {
                            Image(systemName: "point.3.connected.trianglepath.dotted")
                                .font(.system(size: 20))
                                .foregroundStyle(p.blue)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(tr("尚未加载当前出口的 BGP 路由拓扑"))
                                    .font(WatchTypography.bodyStrong)
                                Text(tr("点击右侧「刷新拓扑」立即拉取当前受控出口 IP 的全球 BGP 上游路径与各节点网络所属地址。"))
                                    .font(WatchTypography.small)
                                    .foregroundStyle(p.secondary)
                            }
                            Spacer()
                            Button(tr("立即拉取 BGP 拓扑")) {
                                ipIntel.queryBgpTopology(ip: ipIntel.selectedIP, date: ipIntel.selectedBgpDate, force: true)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .task(id: ipIntel.selectedIP) {
            if ipIntel.currentBgpReport == nil && !ipIntel.bgpRunning {
                ipIntel.queryBgpTopology(ip: ipIntel.selectedIP, date: ipIntel.selectedBgpDate, force: false)
            }
        }
    }

    // MARK: - Section Banner

    private var bannerRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("MODULE 02")
                .font(WatchTypography.monoSmall.weight(.bold))
                .foregroundStyle(p.blue)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(p.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 5))
            VStack(alignment: .leading, spacing: 2) {
                Text(tr("全球 BGP 路由拓扑与自治系统网络所属地址"))
                    .font(WatchTypography.section)
                Text(tr("聚合 RIPE RIS 全球观测点 AS_PATH 与五大 RIR (APNIC / ARIN / RIPE) 机构登记通信地址"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }
            Spacer(minLength: 8)
            Button {
                ipIntel.queryBgpTopology(ip: ipIntel.selectedIP, date: ipIntel.selectedBgpDate, force: true)
            } label: {
                HStack(spacing: 5) {
                    if ipIntel.bgpRunning {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11, weight: .semibold))
                    }
                    Text(ipIntel.bgpRunning ? "采集中…" : "刷新拓扑")
                        .font(WatchTypography.small.weight(.semibold))
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(ipIntel.bgpRunning)
        }
    }

    // MARK: - Main 3-Column Bezier Topology Card

    private func topologyCanvasCard(_ r: BgpTopologyReport) -> some View {
        let directs = r.directUpstreams ?? []
        let seconds = r.secondUpstreams ?? []
        let edges = r.edges ?? []
        let origin = r.origin

        return Surface(p, padding: 18) {
            VStack(alignment: .leading, spacing: 16) {
                // Title + Prefix + Route Count + Snapshot Pills
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: 14) {
                        topologyHeaderHeadline(r)
                        Spacer(minLength: 8)
                        snapshotSelectorBar(r)
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        topologyHeaderHeadline(r)
                        snapshotSelectorBar(r)
                    }
                }

                // 3-Column Interactive Graph
                HStack(alignment: .center, spacing: 0) {
                    // Column 1: Origin AS (Vertically Centered)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(tr("源 AS"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.secondary)
                        if let origin {
                            topologyNodeCard(origin, key: "origin:\(origin.asn)")
                                .frame(width: 224)
                        }
                    }

                    Spacer(minLength: 36)

                    // Column 2: Direct Upstreams + Share % Labels
                    VStack(alignment: .leading, spacing: 10) {
                        Text(tr("直接上游 · 路径占比"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.secondary)
                            .padding(.leading, 54)

                        ForEach(directs) { node in
                            HStack(spacing: 8) {
                                Text(String(format: "%.1f%%", node.share_percent ?? 0))
                                    .font(WatchTypography.mono.weight(.semibold))
                                    .foregroundStyle(isNodeHighlighted(node.asn, edges: edges) ? p.blue : p.secondary)
                                    .frame(width: 46, alignment: .trailing)
                                topologyNodeCard(node, key: "direct:\(node.asn)")
                                    .frame(width: 232)
                            }
                        }
                    }

                    Spacer(minLength: 42)

                    // Column 3: Deduplicated Second-Hop Upstreams (Blue = Tier 1)
                    VStack(alignment: .leading, spacing: 9) {
                        HStack(spacing: 6) {
                            Text(tr("二级上游 · 蓝框 = Tier 1"))
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.secondary)
                        }
                        if seconds.isEmpty {
                            Text(tr("该前缀直接与一级骨干对等互联，无额外二级跳"))
                                .font(WatchTypography.small)
                                .foregroundStyle(p.secondary)
                                .frame(width: 244, alignment: .leading)
                        } else {
                            ForEach(seconds) { node in
                                topologyNodeCard(node, key: "second:\(node.asn)")
                                    .frame(width: 246)
                            }
                        }
                    }
                }
                .padding(.vertical, 6)
                .backgroundPreferenceValue(BgpNodeFramePreferenceKey.self) { anchors in
                    GeometryReader { geo in
                        Canvas { ctx, _ in
                            drawBezierEdges(
                                ctx: &ctx,
                                geo: geo,
                                anchors: anchors,
                                edges: edges
                            )
                        }
                    }
                    .allowsHitTesting(false)
                }

                // Legend & Interaction Hint Footer
                HStack(spacing: 16) {
                    legendDot(color: Color(red: 0.06, green: 0.72, blue: 0.50), label: "绿框 = 源自治系统 (Origin AS)")
                    legendDot(color: Color(red: 0.23, green: 0.51, blue: 0.96), label: "蓝框 = Tier 1 国际免结算骨干")
                    legendDot(color: p.secondary.opacity(0.65), label: "灰框 = 区域传输 / 对等自治域")
                    Spacer(minLength: 8)
                    if selectedASN != nil {
                        Button(tr("取消路径高亮")) {
                            withAnimation(.easeInOut(duration: 0.15)) {
                                selectedASN = nil
                            }
                        }
                        .buttonStyle(.borderless)
                        .font(WatchTypography.small)
                        .foregroundStyle(p.blue)
                    } else {
                        Text(tr("点击任意 AS 节点可高亮关联路径并查看完整 WHOIS 注册地址；连线粗细 = 路径占比。"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                }
            }
        }
    }

    private func topologyHeaderHeadline(_ r: BgpTopologyReport) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(tr("BGP 路由拓扑"))
                    .font(WatchTypography.title)
                    .foregroundStyle(p.text)
                Text(tr("\(r.prefix ?? "—") · \(r.totalRoutes ?? 0) 条观测路径"))
                    .font(WatchTypography.mono)
                    .foregroundStyle(p.secondary)
                if let ip = r.ip, !ip.isEmpty {
                    Badge(
                        text: ip == ipIntel.currentExitIP ? "当前出口 \(ip)" : "指定查询 \(ip)",
                        color: ip == ipIntel.currentExitIP ? p.mint : p.amber
                    )
                }
            }
            Text(tr("卡片内第二行展示 RIR 权威登记的自治系统网络所属地；点击任意卡片可在下方展开完整通信地址。"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
        }
    }

    private func snapshotSelectorBar(_ r: BgpTopologyReport) -> some View {
        let options = r.snapshots ?? []
        return HStack(spacing: 8) {
            ForEach(options) { snap in
                let isSelected = snap.active
                Button {
                    let targetDate: String? = snap.id == "live" ? nil : snap.date
                    ipIntel.queryBgpTopology(ip: r.ip ?? ipIntel.selectedIP, date: targetDate, force: false)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(snap.date)
                            .font(WatchTypography.monoSmall.weight(.bold))
                            .foregroundStyle(p.text)
                        Text(
                            tr(snap.id == "live"
                                ? "当前 · \(r.totalDirectUpstreams ?? (r.directUpstreams?.count ?? 0)) 上游"
                                : snap.label)
                        )
                        .font(WatchTypography.small)
                        .foregroundStyle(isSelected ? p.blue : p.secondary)
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(
                        isSelected ? p.blue.opacity(p.dark ? 0.16 : 0.08) : p.elevated.opacity(0.55),
                        in: RoundedRectangle(cornerRadius: 9)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 9)
                            .strokeBorder(
                                isSelected ? p.blue : p.border.opacity(0.75),
                                lineWidth: isSelected ? 1.5 : 1
                            )
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(WatchPressButtonStyle())
                .disabled(ipIntel.bgpRunning)
            }
        }
    }

    private func topologyNodeCard(_ node: BgpTopologyNode, key: String) -> some View {
        let isOrigin = node.role == "origin"
        let isTier1 = node.is_tier1
        let isSelected = selectedASN == node.asn
        let edges = report?.edges ?? []
        let dimmed = selectedASN != nil && !isNodeHighlighted(node.asn, edges: edges)

        let originGreen = Color(red: 0.09, green: 0.64, blue: 0.42)
        let tier1Blue = Color(red: 0.23, green: 0.51, blue: 0.96)

        let fillColor: Color = {
            if isOrigin {
                return originGreen.opacity(p.dark ? 0.18 : 0.10)
            }
            if isTier1 {
                return tier1Blue.opacity(p.dark ? 0.20 : 0.11)
            }
            return p.elevated.opacity(p.dark ? 0.65 : 0.72)
        }()

        let borderColor: Color = {
            if isSelected { return isOrigin ? originGreen : p.blue }
            if isOrigin { return originGreen.opacity(0.85) }
            if isTier1 { return tier1Blue.opacity(0.82) }
            return p.border.opacity(0.85)
        }()

        return Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                selectedASN = (selectedASN == node.asn) ? nil : node.asn
            }
        } label: {
            VStack(alignment: .leading, spacing: 3.5) {
                HStack(spacing: 5) {
                    Text(node.asn_label)
                        .font(WatchTypography.mono.weight(.bold))
                        .foregroundStyle(p.text)
                    if !node.country_code.isEmpty {
                        Text(EnvironmentRegionCatalog.flag(for: node.country_code))
                            .font(.system(size: 11))
                    }
                    Spacer(minLength: 2)
                    if isOrigin {
                        Text(tr("源起点"))
                            .font(WatchTypography.custom(11, weight: .semibold))
                            .foregroundStyle(originGreen)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(originGreen.opacity(0.14), in: Capsule())
                    } else if isTier1 {
                        Text("Tier 1")
                            .font(WatchTypography.custom(11, weight: .semibold))
                            .foregroundStyle(tier1Blue)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(tier1Blue.opacity(0.14), in: Capsule())
                    } else if !node.rir.isEmpty {
                        Text(node.rir)
                            .font(WatchTypography.custom(11, weight: .medium, design: .monospaced))
                            .foregroundStyle(p.secondary)
                    }
                }

                Text(node.holder)
                    .font(WatchTypography.small.weight(.medium))
                    .foregroundStyle(p.text.opacity(0.92))
                    .lineLimit(1)
                    .truncationMode(.tail)

                HStack(spacing: 4) {
                    Image(systemName: "mappin.and.ellipse")
                        .font(.system(size: 9.5))
                        .foregroundStyle(isOrigin ? originGreen : (isTier1 ? tier1Blue : p.secondary))
                    Text(tr(node.short_address))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(fillColor, in: RoundedRectangle(cornerRadius: 9))
            .overlay(
                RoundedRectangle(cornerRadius: 9)
                    .strokeBorder(borderColor, lineWidth: isSelected ? 1.8 : 0.75)
            )
            .opacity(dimmed ? 0.42 : 1.0)
            .contentShape(Rectangle())
        }
        .buttonStyle(WatchPressButtonStyle())
        .anchorPreference(key: BgpNodeFramePreferenceKey.self, value: .bounds) { [key: $0] }
    }

    private func isNodeHighlighted(_ asn: Int, edges: [BgpTopologyEdge]) -> Bool {
        guard let sel = selectedASN else { return false }
        if sel == asn { return true }
        if edges.contains(where: { ($0.from_asn == sel && $0.to_asn == asn) || ($0.to_asn == sel && $0.from_asn == asn) }) {
            return true
        }
        // Transitive 2-hop highlight when clicking a 2nd-hop node or Origin AS
        let hop1 = edges.filter { $0.to_asn == sel }.map(\.from_asn)
        for mid in hop1 where edges.contains(where: { $0.to_asn == mid && $0.from_asn == asn }) {
            return true
        }
        let forward1 = edges.filter { $0.from_asn == sel }.map(\.to_asn)
        for mid in forward1 where edges.contains(where: { $0.from_asn == mid && $0.to_asn == asn }) {
            return true
        }
        return false
    }

    private func isEdgeHighlighted(_ edge: BgpTopologyEdge, allEdges: [BgpTopologyEdge]) -> Bool {
        guard let sel = selectedASN else { return false }
        if edge.from_asn == sel || edge.to_asn == sel { return true }
        if edge.layer == 1 {
            return allEdges.contains { $0.layer == 2 && $0.from_asn == edge.to_asn && $0.to_asn == sel }
        } else {
            return allEdges.contains { $0.layer == 1 && $0.to_asn == edge.from_asn && $0.from_asn == sel }
        }
    }

    private func drawBezierEdges(
        ctx: inout GraphicsContext,
        geo: GeometryProxy,
        anchors: [String: Anchor<CGRect>],
        edges: [BgpTopologyEdge]
    ) {
        for edge in edges {
            let srcKey = edge.layer == 1 ? "origin:\(edge.from_asn)" : "direct:\(edge.from_asn)"
            let dstKey = edge.layer == 1 ? "direct:\(edge.to_asn)" : "second:\(edge.to_asn)"
            guard let srcAnchor = anchors[srcKey], let dstAnchor = anchors[dstKey] else { continue }
            let srcRect = geo[srcAnchor]
            let dstRect = geo[dstAnchor]

            let start = CGPoint(x: srcRect.maxX, y: srcRect.midY)
            // Layer 1 has the `22.4%` label ~54pt to the left of the card; connect cleanly to the left edge of the card!
            let end = CGPoint(x: dstRect.minX, y: dstRect.midY)
            let dx = max(24, (end.x - start.x) * 0.48)

            var path = Path()
            path.move(to: start)
            path.addCurve(
                to: end,
                control1: CGPoint(x: start.x + dx, y: start.y),
                control2: CGPoint(x: end.x - dx, y: end.y)
            )

            let highlighted = isEdgeHighlighted(edge, allEdges: edges)
            let hasSelection = (selectedASN != nil)

            let baseWidth: CGFloat = edge.layer == 1
                ? CGFloat(min(max(1.4 + edge.share_percent * 0.13, 1.4), 4.8))
                : CGFloat(min(max(0.95 + edge.share_percent * 0.12, 0.95), 2.8))

            let strokeColor: Color = {
                if highlighted {
                    return edge.layer == 1 ? Color(red: 0.09, green: 0.64, blue: 0.42) : p.blue
                }
                if hasSelection {
                    return p.secondary.opacity(0.14)
                }
                return p.secondary.opacity(edge.layer == 1 ? 0.36 : 0.26)
            }()

            ctx.stroke(
                path,
                with: .color(strokeColor),
                style: StrokeStyle(lineWidth: highlighted ? max(baseWidth, 2.2) : baseWidth, lineCap: .round)
            )
        }
    }

    private func legendDot(color: Color, label: String) -> some View {
        HStack(spacing: 5) {
            RoundedRectangle(cornerRadius: 3)
                .strokeBorder(color, lineWidth: 1.6)
                .background(color.opacity(0.16), in: RoundedRectangle(cornerRadius: 3))
                .frame(width: 11, height: 11)
            Text(label)
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
        }
    }

    // MARK: - Selected Node WHOIS Postal Address Inspector

    private func selectedNodeAddressInspector(_ node: BgpTopologyNode, report: BgpTopologyReport) -> some View {
        let roleText: String = {
            switch node.role {
            case "origin": return "源自治系统 (Origin AS)"
            case "direct_upstream": return node.is_tier1 ? "直接上游 · Tier 1 骨干" : "直接上游自治域"
            default: return node.is_tier1 ? "二级上游 · Tier 1 骨干" : "二级上游自治域"
            }
        }()
        return Surface(p, padding: 15) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: "building.2.crop.circle.fill")
                        .font(.system(size: 15))
                        .foregroundStyle(node.is_tier1 ? p.blue : p.mint)
                    Text(tr("选中拓扑节点网络所属地址详情 · \(node.asn_label)"))
                        .font(WatchTypography.bodyStrong)
                    Badge(text: roleText, color: node.role == "origin" ? p.mint : (node.is_tier1 ? p.blue : p.secondary))
                    if !node.rir.isEmpty {
                        Badge(text: node.rir, color: p.blue)
                    }
                    Spacer()
                    Button {
                        let text = "\(node.asn_label) | \(node.org_name) | \(node.registered_address)"
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(text, forType: .string)
                        copiedTag = "node_\(node.asn)"
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            if copiedTag == "node_\(node.asn)" { copiedTag = nil }
                        }
                    } label: {
                        Label(copiedTag == "node_\(node.asn)" ? "已复制" : "复制归属信息", systemImage: copiedTag == "node_\(node.asn)" ? "checkmark" : "doc.on.doc")
                            .font(WatchTypography.small)
                    }
                    .buttonStyle(.borderless)
                }

                LazyVGrid(
                    columns: [
                        GridItem(.flexible(minimum: 240), spacing: 14),
                        GridItem(.flexible(minimum: 320), spacing: 14)
                    ],
                    alignment: .leading,
                    spacing: 8
                ) {
                    infoCell(label: "运营主体 / AS 标识", value: "\(node.org_name)\(node.as_name.isEmpty ? "" : " (\(node.as_name))")")
                    infoCell(label: "网络所属地址 (WHOIS 注册地)", value: node.registered_address, mono: false)
                    infoCell(
                        label: "登记国家与管辖机构",
                        value: "\(EnvironmentRegionCatalog.flag(for: node.country_code)) \(node.country_zh) (\(node.country_code.isEmpty ? "—" : node.country_code)) · \(node.rir.isEmpty ? "RIR" : node.rir)"
                    )
                    infoCell(
                        label: node.role == "origin" ? "BGP 宣告网段与覆盖" : "BGP 观测路径占比",
                        value: node.role == "origin"
                            ? "\(node.primary_prefix ?? report.prefix ?? "—") · 共 \(report.totalRoutes ?? 0) 条 RIS 路径"
                            : String(format: "%.1f%%（%d / %d 条全球 RIS 观测路径经过此节点）", node.share_percent ?? 0, node.route_count ?? 0, report.totalRoutes ?? 0)
                    )
                }
            }
        }
    }

    private func infoCell(label: String, value: String, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Text(value)
                .font(mono ? WatchTypography.mono : WatchTypography.captionStrong)
                .foregroundStyle(p.text)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Complete All-Nodes Network Address Directory Table

    private func topologyAddressDirectoryCard(_ r: BgpTopologyReport) -> some View {
        let allNodes = r.allNodesOrdered
        return Surface(p, padding: 16) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(tr("拓扑全节点网络所属地址名录（共 \(allNodes.count) 个自治系统）"))
                        .font(WatchTypography.bodyStrong)
                    Spacer()
                    Text(tr("数据来源：RIPEstat Multi-RIR WHOIS / APNIC / ARIN / RIPE"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }

                Divider().overlay(p.border)

                ForEach(allNodes) { node in
                    let selected = selectedASN == node.asn
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            selectedASN = (selectedASN == node.asn) ? nil : node.asn
                        }
                    } label: {
                        HStack(alignment: .center, spacing: 10) {
                            Text(
                                tr(node.role == "origin" ? "源 AS"
                                    : (node.role == "direct_upstream" ? "直接上游" : "二级上游"))
                            )
                            .font(WatchTypography.custom(11, weight: .semibold))
                            .foregroundStyle(node.role == "origin" ? p.mint : (node.is_tier1 ? p.blue : p.secondary))
                            .frame(width: 64, alignment: .leading)

                            HStack(spacing: 5) {
                                Text(node.asn_label)
                                    .font(WatchTypography.mono.weight(.bold))
                                    .foregroundStyle(p.text)
                                if node.is_tier1 {
                                    Text("T1")
                                        .font(WatchTypography.custom(10.5, weight: .bold))
                                        .foregroundStyle(p.blue)
                                        .padding(.horizontal, 4)
                                        .padding(.vertical, 1)
                                        .background(p.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
                                }
                            }
                            .frame(width: 96, alignment: .leading)

                            Text("\(EnvironmentRegionCatalog.flag(for: node.country_code)) \(node.org_name)")
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.text)
                                .lineLimit(1)
                                .frame(width: 210, alignment: .leading)

                            Text(tr(node.registered_address))
                                .font(WatchTypography.caption)
                                .foregroundStyle(p.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            Text(
                                node.role == "origin"
                                    ? (node.primary_prefix ?? "100%")
                                    : String(format: "%.1f%%", node.share_percent ?? 0)
                            )
                            .font(WatchTypography.monoSmall.weight(.semibold))
                            .foregroundStyle(node.role == "origin" ? p.mint : p.text)
                            .frame(width: 96, alignment: .trailing)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(
                            selected ? p.blue.opacity(0.09) : p.elevated.opacity(0.35),
                            in: RoundedRectangle(cornerRadius: 7)
                        )
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(WatchPressButtonStyle())
                }
            }
        }
    }
}

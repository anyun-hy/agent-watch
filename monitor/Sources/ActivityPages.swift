import AppKit
import SwiftUI
import UserNotifications

enum RuntimeMonitorSubtab: String, CaseIterable, Identifiable {
    case flowsAndProcesses = "连接与受控进程"
    case events = "事件时间线"
    case proxyParams = "代理与隧道参数"
    var id: String { rawValue }
}

private struct SnapshotSampleStamp: View {
    @ObservedObject var sampleClock: MonitorSampleClock
    let color: Color

    var body: some View {
        if let capturedAt = sampleClock.snapshotCapturedAt {
            Text(tr("采样 \(timeText(capturedAt))"))
                .font(WatchTypography.monoSmall)
                .foregroundStyle(color)
        }
    }
}

struct RuntimeConnectionsAndEventsPage: View {
    @ObservedObject var store: MonitorStore
    let p: Palette

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var subtabNamespace
    @State private var activeNodeFilter: String? = nil
    @State private var quickFilterQuery = ""
    @State private var exportingDiagnostics = false
    @State private var diagnosticExportResult: DiagnosticExportResult?
    @State private var showCurrentReview = false
    @State private var compactWorkbenchHeader = false

    init(
        store: MonitorStore,
        p: Palette
    ) {
        self._store = ObservedObject(wrappedValue: store)
        self.p = p
    }

    private var selectedProduct: MonitoredProduct { store.networkSelection.product }
    private var display: GraphDisplayState { store.graphDisplay(for: selectedProduct) }
    private var proxyEndpoint: String {
        store.proxy?.endpoint ?? display.currentProxy?.endpoint ?? "127.0.0.1:7890"
    }

    private var productProcesses: [WatchedProcess] {
        (store.snapshot?.processes ?? []).filter { $0.product == selectedProduct }
    }

    private var filteredProcesses: [WatchedProcess] {
        let term = quickFilterQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        return productProcesses.filter { proc in
            guard TopologyNodeFilterMatcher.matchesProcess(proc, filter: activeNodeFilter) else { return false }
            guard !term.isEmpty else { return true }
            return "\(proc.pid) \(proc.name) \(proc.componentName) \(proc.kind)".localizedCaseInsensitiveContains(term)
        }
    }

    private var filteredFlowCount: Int? {
        guard display.countsAvailable else { return nil }
        let byPID = Dictionary(display.currentProcesses.map { ($0.pid, $0) }, uniquingKeysWith: { a, _ in a })
        let term = quickFilterQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        return display.currentFlows.filter { flow in
            guard let owner = byPID[flow.pid] else { return false }
            guard TopologyNodeFilterMatcher.matchesFlow(flow, owner: owner, filter: activeNodeFilter, proxyEndpoint: proxyEndpoint) else {
                return false
            }
            guard !term.isEmpty else { return true }
            let text = "\(flow.pid) \(owner.name) \(flow.host) \(flow.peer) \(flow.local) \(flow.chains.joined(separator: " "))"
            return text.localizedCaseInsensitiveContains(term)
        }.count
    }

    private var flowsTabBadgeText: String {
        let pCount = filteredProcesses.count
        if let fCount = filteredFlowCount {
            return tr("\(fCount) 流 / \(pCount) 进程")
        }
        return tr("\(pCount) 进程")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if store.managedVpn.mode == .managed {
                managedTunnelCompactNotice
            }

            ConnectionGraphView(
                store: store,
                p: p,
                selectedFilterNode: $activeNodeFilter,
                showsEntryStrip: true
            )

            if let diagnosticExportResult {
                exportResultBanner(diagnosticExportResult)
            }

            Surface(p, padding: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    workbenchHeaderBar

                    Divider().opacity(0.65)

                    Group {
                        switch store.networkSubtab {
                        case .flowsAndProcesses:
                            flowsAndProcessesWorkbench
                        case .events:
                            EventTimelinePage(
                                store: store,
                                p: p,
                                nodeFilter: activeNodeFilter,
                                embedded: true
                            )
                        case .proxyParams:
                            proxyParametersWorkbench
                        }
                    }
                    .animation(nil, value: store.networkSubtab)
                }
            }
        }
        .sheet(isPresented: $showCurrentReview) {
            CurrentReviewSheet(p: p, onClose: { showCurrentReview = false })
                .watchDisplayEnvironment()
        }
    }

    private var managedTunnelCompactNotice: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(p.mint)
            Text(
                store.managedVpn.selectedNode.map {
                    tr("当前受控 AI 通道运行于「独立内置 VPN 隧道」 · 节点：\($0.cleanDisplayName)")
                } ?? tr("当前受控 AI 通道运行于「独立内置 VPN 隧道」")
            )
                .font(WatchTypography.small.weight(.medium))
                .foregroundStyle(p.text)
                .lineLimit(1)
            Spacer(minLength: 8)
            PageLink(title: "前往 VPN 与节点切换", p: p) {
                store.page = .vpn
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.mint.opacity(0.3), lineWidth: 0.5))
    }

    private var workbenchHeaderBar: some View {
        let layout = compactWorkbenchHeader
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 10))
        return layout {
            HStack(spacing: 8) {
                HStack(spacing: 3) {
                    ForEach(RuntimeMonitorSubtab.allCases) { tab in
                        let isSelected = store.networkSubtab == tab
                        Button {
                            guard store.networkSubtab != tab else { return }
                            let applySwitch = {
                                store.networkSubtab = tab
                                if store.page == .events && tab != .events {
                                    store.page = .network
                                }
                            }
                            if let anim = WatchMotion.pill(reduceMotion: reduceMotion) {
                                withAnimation(anim, applySwitch)
                            } else {
                                applySwitch()
                            }
                        } label: {
                            HStack(spacing: 5) {
                                Text(tr(tab.rawValue))
                                    .font(isSelected ? WatchTypography.captionStrong : WatchTypography.caption)
                                    .lineLimit(1)
                                if tab == .flowsAndProcesses {
                                    Text(flowsTabBadgeText)
                                        .font(WatchTypography.small)
                                        .monospacedDigit()
                                        .contentTransition(.numericText())
                                        .lineLimit(1)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background(
                                            (isSelected ? p.blue : p.secondary).opacity(0.15),
                                            in: Capsule()
                                        )
                                }
                            }
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .foregroundStyle(isSelected ? p.text : p.secondary)
                            .background {
                                if isSelected {
                                    if !reduceMotion {
                                        Capsule()
                                            .fill(p.surface)
                                            .shadow(color: Color.black.opacity(p.dark ? 0.30 : 0.09), radius: 2, x: 0, y: 1)
                                            .matchedGeometryEffect(id: "workbenchSubtabThumb", in: subtabNamespace)
                                    } else {
                                        Capsule()
                                            .fill(p.surface)
                                            .shadow(color: Color.black.opacity(p.dark ? 0.30 : 0.09), radius: 2, x: 0, y: 1)
                                    }
                                }
                            }
                        }
                        .buttonStyle(WatchPressButtonStyle())
                    }
                }
                .fixedSize(horizontal: true, vertical: false)
                .padding(2.5)
                .background(p.controlFill, in: Capsule())

                if let filterKey = activeNodeFilter {
                    Button {
                        activeNodeFilter = nil
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "line.3.horizontal.decrease.circle.fill")
                                .font(.system(size: 11))
                            Text(tr("节点筛选：\(TopologyNodeFilterMatcher.label(for: filterKey, product: selectedProduct))"))
                                .font(WatchTypography.small.weight(.medium))
                                .lineLimit(1)
                            Image(systemName: "xmark")
                                .font(.system(size: 9, weight: .bold))
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .foregroundStyle(p.blue)
                        .background(p.blue.opacity(0.12), in: Capsule())
                        .overlay(Capsule().strokeBorder(p.blue.opacity(0.3), lineWidth: 0.5))
                    }
                    .buttonStyle(WatchPressButtonStyle())
                    .help(tr("点击清除拓扑节点联动筛选"))
                }

                if !compactWorkbenchHeader {
                    Spacer(minLength: 6)
                }
            }

            HStack(spacing: 8) {
                if store.networkSubtab == .flowsAndProcesses {
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11))
                            .foregroundStyle(p.secondary)
                        TextField(tr("按 PID / 域名 / 组件过滤…"), text: $quickFilterQuery)
                            .textFieldStyle(.plain)
                            .font(WatchTypography.monoSmall)
                        if !quickFilterQuery.isEmpty {
                            Button { quickFilterQuery = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 11))
                                    .foregroundStyle(p.secondary)
                            }
                            .buttonStyle(WatchPressButtonStyle())
                        }
                    }
                    .padding(.horizontal, 10)
                    .frame(width: 204, height: 28)
                    .background(p.controlFill, in: Capsule())
                }

                if compactWorkbenchHeader {
                    Spacer(minLength: 6)
                }

                Button {
                    showCurrentReview = true
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "doc.text.magnifyingglass")
                            .font(.system(size: 11, weight: .medium))
                        Text(tr("当前复盘"))
                            .font(WatchTypography.small.weight(.medium))
                            .lineLimit(1)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 10)
                    .frame(height: 28)
                    .foregroundStyle(p.text)
                    .background(p.controlFill, in: Capsule())
                }
                .buttonStyle(WatchPressButtonStyle())
                .help(tr("汇总当前出口、环境基线、槽位指纹与近期事件生成当前复盘报告"))

                Button {
                    exportDiagnostics()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "shippingbox")
                            .font(.system(size: 11, weight: .medium))
                        Text(tr(exportingDiagnostics ? "正在导出…" : "导出诊断包"))
                            .font(WatchTypography.small.weight(.medium))
                            .lineLimit(1)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 10)
                    .frame(height: 28)
                    .foregroundStyle(p.text)
                    .background(p.controlFill, in: Capsule())
                }
                .buttonStyle(WatchPressButtonStyle())
                .disabled(exportingDiagnostics)
                .help(tr("导出经过脱敏筛选的本地运行与状态诊断包"))
            }
        }
        .onGeometryChange(for: Bool.self) { proxy in
            proxy.size.width > 1 && proxy.size.width < 920
        } action: { shouldStack in
            if compactWorkbenchHeader != shouldStack {
                compactWorkbenchHeader = shouldStack
            }
        }
    }

    @ViewBuilder
    private var flowsAndProcessesWorkbench: some View {
        if store.snapshot == nil {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(tr(store.error ?? "等待后台首次连接与受控进程快照…"))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
            }
            .padding(.vertical, 8)
        } else if productProcesses.isEmpty && (filteredFlowCount ?? 0) == 0 && activeNodeFilter == nil && quickFilterQuery.isEmpty {
            // Compact 2-line engineer idle notice instead of giant empty placeholders when 0 processes are running!
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 7) {
                    let samplingOk = store.live && store.error == nil
                    Circle().fill(samplingOk ? p.mint : p.amber).frame(width: 6, height: 6)
                    Text(tr(samplingOk
                            ? "当前无运行中的 \(selectedProduct.title) 进程（0 条活跃连接）· 监控采样正常"
                            : "当前无运行中的 \(selectedProduct.title) 进程（采样状态待核对）"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    Spacer()
                    SnapshotSampleStamp(sampleClock: store.sampleClock, color: p.secondary)
                }
                Text(tr("XNU PF 内核双死锁 (000.cutoff + 005.nic) 与上游分流底座保持常亮待命；启动应用后，此处将实时列出 TCP/UDP 流与内核 audit_token 进程树。"))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.elevated.opacity(p.dark ? 0.34 : 0.55), in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
        } else {
            VStack(alignment: .leading, spacing: 14) {
                ConnectionInventoryView(
                    store: store,
                    p: p,
                    nodeFilter: activeNodeFilter,
                    searchQuery: quickFilterQuery,
                    embedded: true
                )

                Divider().opacity(0.6)

                ProcessActivityPage(
                    store: store,
                    p: p,
                    embedded: true,
                    lockedProduct: selectedProduct,
                    nodeFilter: activeNodeFilter,
                    searchQuery: quickFilterQuery,
                    bare: true
                )
            }
        }
    }

    @ViewBuilder
    private var proxyParametersWorkbench: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(tr("本机代理监听与控制器路由参数"))
                    .font(WatchTypography.section)
                    .foregroundStyle(p.text)
                Spacer()
                if let proxy = store.proxy ?? display.currentProxy {
                    Badge(
                        text: proxy.entryState == "verified" ? "入口已核验" : proxy.entryState,
                        color: proxy.entryState == "verified" ? p.mint : p.amber
                    )
                }
            }

            if store.managedVpn.mode == .managed, let rt = store.managedVpn.runtime {
                VStack(alignment: .leading, spacing: 0) {
                    DetailRow(title: "工作模式 (vpnMode)", value: "managed · 独立内置 VPN 隧道", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "核心状态 (runtime)", value: "\(rt.state) · \(rt.pid.map { "PID \($0)" } ?? "待启动")", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "隧道入口 (upstream)", value: rt.upstream_endpoint ?? "待确认", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "选定节点 (nodeName)", value: store.managedVpn.selectedNode?.cleanDisplayName ?? rt.node_name ?? "未选定", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "协议栈 (protocol)", value: store.managedVpn.selectedNode?.protocol_label ?? rt.protocol_label ?? "—", p: p, monospaced: true, labelWidth: 170)
                }
                .padding(10)
                .background(p.elevated.opacity(0.28), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.45), lineWidth: 0.5))
            }

            if let proxy = store.proxy ?? display.currentProxy {
                VStack(alignment: .leading, spacing: 0) {
                    DetailRow(title: "本机入口 (endpoint)", value: proxy.endpoint, p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "监听进程 (listenerPID)", value: proxy.listenerPID.map { "PID \($0)" } ?? "待确认", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "程序路径 (listenerPath)", value: proxy.listenerPath, p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "控制器模式 (mode)", value: "\(proxy.mode.uppercased()) (\(modeName(proxy.mode)))", p: p, monospaced: true, labelWidth: 170)
                    Divider().padding(.vertical, 6)
                    DetailRow(title: "海外AI分组 (selectedNode)", value: proxy.selectedNode, p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "全局节点 (globalNode)", value: proxy.globalNode, p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "预期基线 (expectedNode)", value: proxy.expectedNode, p: p, tint: proxy.selectionDiffers ? p.amber : nil, monospaced: true, labelWidth: 170)
                    DetailRow(title: "预期分组 (expectedGroup)", value: proxy.expectedGroup, p: p, monospaced: true, labelWidth: 170)
                    Divider().padding(.vertical, 6)
                    DetailRow(title: "入口核对 (entryReason)", value: "\(proxy.entryState) · \(proxy.entryReason)", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "入口覆盖 (coversProxy)", value: proxy.coversProxy ? "true (控制器已关联此入口)" : "false (尚未确认)", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "基线固定 (pinned)", value: proxy.pinned ? "true (已锁定到环境基线)" : "false (随分组动态选择)", p: p, monospaced: true, labelWidth: 170)
                    DetailRow(title: "网络采样 (observedAt)", value: timeText(proxy.observedAt, date: true), p: p, monospaced: true, labelWidth: 170)
                }
                .padding(10)
                .background(p.elevated.opacity(0.28), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.45), lineWidth: 0.5))
            } else {
                Text(tr(store.proxyError ?? "等待有效的后台代理快照。"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
                    .padding(.vertical, 8)
            }
        }
    }

    @ViewBuilder
    private func exportResultBanner(_ result: DiagnosticExportResult) -> some View {
        Surface(p, padding: 10) {
            HStack(alignment: .center, spacing: 10) {
                switch result {
                case let .success(url, message):
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(p.mint)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr("诊断包已导出：\(url.lastPathComponent)"))
                            .font(WatchTypography.captionStrong)
                            .textSelection(.enabled)
                        Text(message)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                    Spacer(minLength: 8)
                    Button(tr("在访达中显示")) { DiagnosticExportRunner.revealInFinder(url) }
                        .controlSize(.small)
                case let .failure(message):
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(p.amber)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr("诊断包导出失败")).font(WatchTypography.captionStrong)
                        Text(message)
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                    Spacer(minLength: 8)
                }
                Button { diagnosticExportResult = nil } label: {
                    Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                }
                .buttonStyle(WatchPressButtonStyle())
            }
        }
    }

    @MainActor
    private func exportDiagnostics() {
        guard let url = DiagnosticExportRunner.pickDestinationURL() else { return }
        exportingDiagnostics = true
        diagnosticExportResult = nil
        Task {
            let result = await Task.detached(priority: .utility) { DiagnosticExportRunner.write(to: url) }.value
            exportingDiagnostics = false
            diagnosticExportResult = result
        }
    }
}

// MARK: - ProcessActivityPage

struct ProcessActivityPage: View {
    @ObservedObject var store: MonitorStore
    let p: Palette
    var embedded: Bool
    var lockedProduct: MonitoredProduct?
    var nodeFilter: String?
    var searchQuery: String
    var bare: Bool

    @State private var product: MonitoredProduct?

    init(
        store: MonitorStore,
        p: Palette,
        embedded: Bool = false,
        lockedProduct: MonitoredProduct? = nil,
        nodeFilter: String? = nil,
        searchQuery: String = "",
        bare: Bool = false
    ) {
        self._store = ObservedObject(wrappedValue: store)
        self.p = p
        self.embedded = embedded
        self.lockedProduct = lockedProduct
        self.nodeFilter = nodeFilter
        self.searchQuery = searchQuery
        self.bare = bare
    }

    private var effectiveProduct: MonitoredProduct? {
        lockedProduct ?? product
    }

    var body: some View {
        if bare {
            processContent
        } else {
            VStack(alignment: .leading, spacing: 12) {
                Surface(p) {
                    processContent
                }
            }
        }
    }

    @ViewBuilder
    private var processContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                if bare {
                    Text(tr("受控进程树"))
                        .font(WatchTypography.section)
                        .foregroundStyle(p.text)
                } else {
                    SectionHeading(title: "应用进程", p: p)
                }
                if let snapshot = store.snapshot {
                    Text(tr("采样 \(timeText(snapshot.capturedAt))"))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                    Badge(text: store.live ? "本轮采样" : "上次采样", color: store.live ? p.blue : p.secondary)
                }
                Spacer()
                if lockedProduct == nil {
                    Picker(tr("筛选应用"), selection: $product) {
                        Text(tr("全部")).tag(nil as MonitoredProduct?)
                        ForEach(MonitoredProduct.allCases) { Text($0.title).tag(Optional($0)) }
                    }
                    .pickerStyle(.segmented)
                    .controlSize(.small)
                    .labelsHidden()
                    .fixedSize()
                }
                if !embedded, let effectiveProduct {
                    PageLink(title: "查看该应用连接", p: p) { store.showConnections(effectiveProduct) }
                }
            }

            if let snapshot = store.snapshot {
                let term = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
                let processes = snapshot.processes.filter { proc in
                    guard effectiveProduct == nil || proc.product == effectiveProduct else { return false }
                    guard TopologyNodeFilterMatcher.matchesProcess(proc, filter: nodeFilter) else { return false }
                    guard !term.isEmpty else { return true }
                    return "\(proc.pid) \(proc.name) \(proc.componentName) \(proc.kind)".localizedCaseInsensitiveContains(term)
                }
                let groups = Dictionary(grouping: processes, by: \.componentKey)

                if groups.isEmpty {
                    if embedded {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(
                            effectiveProduct.map { tr("本轮采样未发现匹配的 \($0.title) 进程（0 PID）") }
                                ?? tr("本轮采样未发现匹配的 AI 进程（0 PID）")
                        )
                                .font(WatchTypography.captionStrong)
                                .foregroundStyle(p.text)
                            Text(tr(nodeFilter != nil || !term.isEmpty
                                    ? "可清除上方拓扑节点筛选或搜索词查看全部受控进程。"
                                    : "受控启动应用后，此处实时展示主进程、Chromium 组件与 MCP 工具子树的 PID 及内核登记状态。"))
                                .font(WatchTypography.monoSmall)
                                .foregroundStyle(p.secondary)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(p.elevated.opacity(0.28), in: RoundedRectangle(cornerRadius: 8))
                    } else {
                        EmptyState(
                            symbol: "macwindow",
                            title: "这次采样未发现" + (effectiveProduct?.title ?? " AI 应用") + "进程",
                            detail: "下次采样后会更新此列表。",
                            p: p
                        )
                    }
                } else {
                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Text(tr("应用组件与角色")).frame(maxWidth: .infinity, alignment: .leading)
                            Text(tr("内核保护状态")).frame(width: 138, alignment: .leading)
                            Text(tr("进程 PID")).frame(width: 110, alignment: .leading)
                        }
                        .font(WatchTypography.small.weight(.semibold))
                        .foregroundStyle(p.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(p.elevated.opacity(p.dark ? 0.45 : 0.6))

                        Divider().opacity(0.65)

                        ForEach(groups.keys.sorted(), id: \.self) { key in
                            if let records = groups[key] {
                                ProcessComponentRow(
                                    records: records.sorted { $0.pid < $1.pid },
                                    isUnmanaged: store.isProcessUnmanaged,
                                    evidence: store.processEvidenceText,
                                    p: p
                                )
                            }
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.5), lineWidth: 0.5))
                }
            } else {
                Text(tr(store.error ?? "等待首次进程采样。"))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .padding(.vertical, 6)
            }
        }
    }
}

private struct ProcessComponentRow: View {
    let records: [WatchedProcess]
    let isUnmanaged: (WatchedProcess) -> Bool
    let evidence: (WatchedProcess) -> String
    let p: Palette
    @State private var rawExpanded = false

    private var first: WatchedProcess { records[0] }
    private var symbol: String {
        if first.runtimeRole == "mcp" { return "puzzlepiece.extension" }
        if first.runtimeRole == "chromium_network" { return "network" }
        if first.runtimeRole == "chromium_gpu" { return "cpu" }
        if first.sourceRole == .cli { return "terminal" }
        return "macwindow"
    }
    private var protectionBadge: (text: String, color: Color) {
        let unmanagedCount = records.filter { isUnmanaged($0) }.count
        if unmanagedCount == records.count {
            return ("未受控进程", p.amber)
        }
        if unmanagedCount > 0 {
            return ("部分受控 (\(records.count - unmanagedCount)/\(records.count))", p.amber)
        }
        if records.allSatisfy({ $0.authorized == true }) {
            return ("PF 内核受控 ✓", p.mint)
        }
        return ("身份核验中", p.secondary)
    }

    var body: some View {
        DisclosureGroup(isExpanded: $rawExpanded) {
            VStack(alignment: .leading, spacing: 6) {
                Text(tr("原始内核进程身份记录（audit_token 与受控会话绑定核验）："))
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
                ForEach(records) { process in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr("PID \(process.pid) · 启动 \(process.started) · 会话登记：\(process.authorized == true ? "已登记" : "未登记或未采样")"))
                        Text(tr(evidence(process))).foregroundStyle(p.secondary)
                    }
                    .font(WatchTypography.monoSmall)
                    .textSelection(.enabled)
                }
            }
            .padding(.top, 6)
            .padding(.bottom, 8)
            .padding(.trailing, 10)
        } label: {
            HStack(spacing: 12) {
                HStack(spacing: 8) {
                    InspectorIcon(name: symbol, color: first.runtimeRole == "mcp" ? InspectorStyle(p: p).location : p.blue)
                        .frame(width: 18)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(tr(first.componentName))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Text(first.productDisplay + " · " + tr(first.runtimeRole == "mcp" ? "MCP 工具组件" : first.sourceRole == .child ? "应用关联子进程" : first.sourceDisplay))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                HStack(spacing: 4) {
                    Circle().fill(protectionBadge.color).frame(width: 5, height: 5)
                    Text(tr(protectionBadge.text))
                        .font(WatchTypography.small)
                        .foregroundStyle(protectionBadge.color)
                        .lineLimit(1)
                }
                .frame(width: 138, alignment: .leading)

                Text(verbatim: String(first.pid) + (records.count > 1 ? " (+\(records.count - 1))" : ""))
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.text)
                    .frame(width: 110, alignment: .leading)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
        }
        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.45)).frame(height: 0.5) }
    }
}

// MARK: - EventTimelinePage

struct EventTimelinePage: View {
    @ObservedObject var store: MonitorStore
    let p: Palette
    var nodeFilter: String?
    var embedded: Bool

    @State private var query = ""
    @State private var filter = "关键"
    @State private var onlyNodeMatched = false
    @State private var history: [Event] = []
    @State private var total = 0
    @State private var nextOffset = 0
    @State private var hasMore = false
    @State private var invalidRecords = 0
    @State private var historyError = false
    @State private var loading = false
    @State private var hasLoaded = false
    @State private var showingOlder = false
    @State private var requestID = UUID()
    @State private var exportingDiagnostics = false
    @State private var diagnosticExportResult: DiagnosticExportResult?
    @State private var showCurrentReview = false
    @State private var showOperationLog = false
    @State private var dismissedBackendLogNotice = false
    @State private var availableLogFiles: Set<String> = []
    @ObservedObject private var diagnosticLog = DiagnosticLogStatus.shared
    @ObservedObject private var leakTrace = LeakDiagnosticTrace.shared

    private let filters = ["关键", "需关注", "网络", "进程", "采样", "全部"]

    init(
        store: MonitorStore,
        p: Palette,
        nodeFilter: String? = nil,
        embedded: Bool = false
    ) {
        self._store = ObservedObject(wrappedValue: store)
        self.p = p
        self.nodeFilter = nodeFilter
        self.embedded = embedded
    }

    private var selectedProduct: MonitoredProduct { store.networkSelection.product }

    private var hasHistoryBackend: Bool {
        if case .rustCandidate? = BundledBackendVariant.current() { return true }
        return false
    }

    private var filterKey: String {
        switch filter {
        case "需关注": return "attention"
        case "网络": return "network"
        case "进程": return "process"
        case "采样": return "sample"
        case "全部": return "all"
        default: return "key"
        }
    }

    private var baseEvents: [Event] {
        if hasHistoryBackend { return history }
        return (store.snapshot?.events ?? []).filter { event in
            matchesFilter(event) && matchesQuery(event)
        }
    }

    private var filteredEvents: [Event] {
        guard let nodeFilter, onlyNodeMatched else { return baseEvents }
        return baseEvents.filter {
            TopologyNodeFilterMatcher.matchesEvent($0, filter: nodeFilter, product: selectedProduct)
        }
    }

    private var nodeMatchCount: Int {
        guard let nodeFilter else { return 0 }
        return baseEvents.filter {
            TopologyNodeFilterMatcher.matchesEvent($0, filter: nodeFilter, product: selectedProduct)
        }.count
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let diagnosticExportResult {
                diagnosticExportBanner(diagnosticExportResult)
            }
            if embedded {
                timelineBodyContent
            } else {
                Surface(p) {
                    timelineBodyContent
                }
            }
        }
        .onAppear {
            Task { await refreshAvailableLogFiles() }
        }
        .onChange(of: store.snapshot?.logPath) { _, _ in
            Task { await refreshAvailableLogFiles() }
        }
        .onChange(of: nodeFilter) { _, newValue in
            if newValue == nil { onlyNodeMatched = false }
        }
        .task(id: filterKey + "\u{1f}" + query) {
            guard hasHistoryBackend else { return }
            requestID = UUID(); history = []; hasLoaded = false; hasMore = false
            historyError = false; invalidRecords = 0; showingOlder = false; loading = true
            let (updates, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
            let subscription = store.historyUpdated.sink { continuation.yield(()) }
            defer { subscription.cancel(); continuation.finish() }
            do { try await Task.sleep(nanoseconds: 250_000_000) } catch { return }
            await loadHistory(reset: true)
            for await _ in updates {
                guard !Task.isCancelled else { return }
                if !showingOlder && !loading { await loadHistory(reset: true) }
            }
        }
        .sheet(isPresented: $showOperationLog) {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text(tr("工具操作记录")).font(WatchTypography.pageTitle)
                    Spacer()
                    Button(tr("关闭")) { showOperationLog = false }
                }
                Text(tr("环境确认、账号切换与后台维护的最近操作记录。")).font(WatchTypography.caption).foregroundStyle(p.secondary)
                ScrollView {
                    Text(store.switcher.operationLog.isEmpty ? tr("暂无操作记录") : store.switcher.operationLog)
                        .font(WatchTypography.mono).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }.frame(height: 360)
            }
            .padding(24).frame(width: 720).foregroundStyle(p.text).background(p.surface)
            .watchDisplayEnvironment()
        }
    }

    @ViewBuilder
    private var timelineBodyContent: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                if embedded {
                    Text(tr("结构化事件时间线"))
                        .font(WatchTypography.section)
                        .foregroundStyle(p.text)
                } else {
                    SectionHeading(
                        title: "最近事件",
                        caption: hasHistoryBackend
                            ? "本地当前与上期记录；筛选后分页，最新记录在前。"
                            : "来自已有监控日志；最新记录在前。",
                        p: p
                    )
                    .help(tr("本地日志按容量轮转。意外退出时，尚未写入的记录可能缺失。"))
                }
                Spacer()
                if let nf = nodeFilter {
                    Button {
                        onlyNodeMatched.toggle()
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: onlyNodeMatched ? "checkmark.circle.fill" : "circle")
                                .font(.system(size: 11))
                            Text(tr("仅看节点关联 (\(nodeMatchCount))"))
                                .font(WatchTypography.small.weight(.medium))
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .foregroundStyle(p.blue)
                        .background(p.blue.opacity(onlyNodeMatched ? 0.16 : 0.08), in: Capsule())
                    }
                    .buttonStyle(WatchPressButtonStyle())
                    .help(tr("仅显示与 \(TopologyNodeFilterMatcher.label(for: nf, product: selectedProduct)) 关联的事件"))
                }
                if hasHistoryBackend && hasLoaded {
                    Text(tr("已显示 \(filteredEvents.count) / \(total) 条"))
                        .font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                        .padding(.leading, 8)
                } else if !hasHistoryBackend && store.snapshot != nil {
                    Text(tr("\(filteredEvents.count) 条"))
                        .font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                        .padding(.leading, 8)
                }
            }

            controls.padding(.vertical, 10)
            Divider().opacity(0.65)

            if !dismissedBackendLogNotice, let error = store.snapshot?.eventError {
                HStack(alignment: .top, spacing: 8) {
                    InlineNotice(title: "后台诊断日志不完整", detail: error, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                    Button { dismissedBackendLogNotice = true } label: {
                        Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                    }.buttonStyle(.borderless).accessibilityLabel(tr("关闭警告")).padding(.top, 10)
                }.padding(.top, 10)
            }
            if let error = diagnosticLog.error {
                HStack(alignment: .top, spacing: 8) {
                    InlineNotice(title: "前台诊断日志不完整", detail: error, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                    Button { diagnosticLog.clearError() } label: {
                        Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                    }.buttonStyle(.borderless).accessibilityLabel(tr("关闭警告")).padding(.top, 10)
                }.padding(.top, 10)
            }
            if leakTrace.error != nil {
                HStack(alignment: .top, spacing: 8) {
                    InlineNotice(title: "检测过程日志不完整", detail: "本次运行曾发生检测过程日志写入失败，部分历史可能缺失。", symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                    Button { leakTrace.clearError() } label: {
                        Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                    }.buttonStyle(.borderless).accessibilityLabel(tr("关闭警告")).padding(.top, 10)
                }.padding(.top, 10)
            }
            if let notice = store.notificationAccess.notice {
                HStack {
                    Text(notice)
                    Button(tr("打开通知设置")) {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                }.font(WatchTypography.caption).foregroundStyle(p.amber).padding(.top, 10)
            }

            if hasHistoryBackend {
                if historyError {
                    InlineNotice(title: "无法读取事件日志", detail: "请检查本地日志文件或稍后重试；这不表示没有事件。",
                                 symbol: "exclamationmark.triangle", tint: p.amber, p: p).padding(.top, 10)
                }
                if invalidRecords > 0 {
                    InlineNotice(title: "部分记录无法解析", detail: "有 \(invalidRecords) 条记录格式无效；其余记录仍可查看。",
                                 symbol: "exclamationmark.triangle", tint: p.amber, p: p).padding(.top, 10)
                }
                if !hasLoaded && loading {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(tr("正在读取本地事件记录…")).font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                    }.padding(.vertical, 14)
                } else if filteredEvents.isEmpty && !historyError && hasLoaded {
                    compactEmptyEventNotice("没有符合当前筛选条件的事件记录。")
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(groupedTimelineItems(from: filteredEvents)) { item in
                            switch item {
                            case .single(let event):
                                EventTimelineRow(
                                    event: event,
                                    p: p,
                                    highlighted: TopologyNodeFilterMatcher.matchesEvent(event, filter: nodeFilter, product: selectedProduct)
                                )
                            case .burst(let groupID, let events):
                                EventBurstRow(
                                    groupID: groupID,
                                    events: events,
                                    highlighted: events.contains { TopologyNodeFilterMatcher.matchesEvent($0, filter: nodeFilter, product: selectedProduct) },
                                    p: p
                                )
                            }
                        }
                    }.padding(.top, 6)
                    if hasMore {
                        Button(tr(loading ? "正在读取…" : "加载更早记录")) { Task { await loadHistory(reset: false) } }
                            .buttonStyle(.bordered).controlSize(.small).disabled(loading).padding(.top, 10)
                    }
                }
            } else if let snapshot = store.snapshot {
                if snapshot.events.isEmpty {
                    compactEmptyEventNotice("当前监控快照已读取，日志中尚无事件记录。")
                } else if filteredEvents.isEmpty {
                    compactEmptyEventNotice(
                        query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ? "当前筛选条件下暂无事件记录，可切换类型或关闭「仅看节点关联」。"
                            : "没有事件匹配“\(query)”。"
                    )
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(groupedTimelineItems(from: filteredEvents)) { item in
                            switch item {
                            case .single(let event):
                                EventTimelineRow(
                                    event: event,
                                    p: p,
                                    highlighted: TopologyNodeFilterMatcher.matchesEvent(event, filter: nodeFilter, product: selectedProduct)
                                )
                            case .burst(let groupID, let events):
                                EventBurstRow(
                                    groupID: groupID,
                                    events: events,
                                    highlighted: events.contains { TopologyNodeFilterMatcher.matchesEvent($0, filter: nodeFilter, product: selectedProduct) },
                                    p: p
                                )
                            }
                        }
                    }.padding(.top, 6)
                }
            } else if let error = store.error {
                InlineNotice(title: "暂时无法读取事件记录", detail: error,
                             symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                    .padding(.top, 12)
            } else {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(tr("等待首次监控事件快照…")).font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                }.padding(.vertical, 14)
            }
        }
    }

    private func compactEmptyEventNotice(_ text: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "line.3.horizontal.decrease.circle")
                .font(.system(size: 13))
                .foregroundStyle(p.secondary)
            Text(tr(text))
                .font(WatchTypography.monoSmall)
                .foregroundStyle(p.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.28), in: RoundedRectangle(cornerRadius: 8))
        .padding(.top, 10)
    }

    private var controls: some View {
        HStack(spacing: 10) {
            Picker(tr("类型"), selection: $filter) {
                ForEach(filters, id: \.self) { Text(tr($0)).tag($0) }
            }
            .pickerStyle(.menu)
            .controlSize(.small)
            .fixedSize()

            HStack(spacing: 7) {
                Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundStyle(p.secondary)
                TextField(tr("搜索事件、原因或 PID…"), text: $query)
                    .textFieldStyle(.plain).font(WatchTypography.monoSmall)
                if !query.isEmpty {
                    Button { query = "" } label: {
                        Image(systemName: "xmark.circle.fill").foregroundStyle(p.secondary)
                    }.buttonStyle(WatchPressButtonStyle()).accessibilityLabel(tr("清除搜索"))
                }
            }
            .padding(.horizontal, 9).frame(height: 28).frame(maxWidth: 320)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 7))
            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))

            Spacer(minLength: 8)
            if hasHistoryBackend {
                if !embedded {
                    Button(tr(exportingDiagnostics ? "正在导出…" : "导出诊断包…")) { exportDiagnostics() }
                        .controlSize(.small).disabled(exportingDiagnostics)
                }
                Button(tr("刷新记录")) { Task { await loadHistory(reset: true) } }
                    .controlSize(.small).disabled(loading)
            }
            Menu(tr("日志操作")) {
                Button(tr("查看工具操作记录…")) {
                    Task {
                        await store.switcher.perform(["logs"], refresh: false)
                        if !store.switcher.failure { showOperationLog = true }
                    }
                }
                .disabled(store.switcher.busy)
                Divider()
                if hasHistoryBackend {
                    Group {
                        Button(tr("打开主事件日志")) { openLog(named: "events.jsonl") }
                        Button(tr("打开检测摘要日志")) { openLog(named: "diagnostic-events.jsonl") }
                            .disabled(!logExists(named: "diagnostic-events.jsonl"))
                        Button(tr("打开流量采样日志")) { openLog(named: "traffic-events.jsonl") }
                            .disabled(!logExists(named: "traffic-events.jsonl"))
                        Button(tr("打开网关连接流水日志")) { openLog(named: "gateway-flows.jsonl") }
                            .disabled(!logExists(named: "gateway-flows.jsonl"))
                        Button(tr("显示日志文件夹")) { openLogFolder() }
                    }.disabled(store.snapshot?.logPath.isEmpty != false)
                } else {
                    Button(tr("打开日志")) { openLog() }.disabled(store.snapshot?.logPath.isEmpty != false)
                }
            }.fixedSize().controlSize(.small)
        }
    }

    private func matchesFilter(_ event: Event) -> Bool {
        switch filter {
        case "关键":
            return event.title != "流量采样"
                && !(event.title == "保护后台心跳检查" && event.severity == "info")
        case "需关注": return ["warning", "error", "notice"].contains(event.severity)
        case "网络": return event.category == "network" && event.title != "流量采样"
        case "进程": return event.category == "process"
        case "采样": return event.title == "流量采样"
        default: return true
        }
    }

    private enum TimelineDisplayItem: Identifiable {
        case single(Event)
        case burst(id: String, events: [Event])

        var id: String {
            switch self {
            case .single(let e): return e.id
            case .burst(let id, _): return id
            }
        }
    }

    private func groupedTimelineItems(from events: [Event]) -> [TimelineDisplayItem] {
        var result: [TimelineDisplayItem] = []
        var buffer: [Event] = []

        func flushBuffer() {
            guard !buffer.isEmpty else { return }
            if buffer.count == 1 {
                result.append(.single(buffer[0]))
            } else {
                result.append(.burst(id: "burst-" + buffer[0].id, events: buffer))
            }
            buffer.removeAll()
        }

        for event in events {
            let isFoldableGateway = event.title == "受控网关执行记录"
            if isFoldableGateway {
                if let first = buffer.first,
                   first.severity == event.severity,
                   let t1 = first.epoch, let t2 = event.epoch,
                   abs(t1 - t2) <= 2.0 {
                    buffer.append(event)
                } else {
                    flushBuffer()
                    buffer.append(event)
                }
            } else {
                flushBuffer()
                result.append(.single(event))
            }
        }
        flushBuffer()
        return result
    }

    private func matchesQuery(_ event: Event) -> Bool {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return true }
        return (event.title + " " + event.detail + " " + event.timestamp).localizedCaseInsensitiveContains(term)
    }

    private func openLog() {
        guard let path = store.snapshot?.logPath, !path.isEmpty else { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: path))
    }

    @ViewBuilder
    private func diagnosticExportBanner(_ result: DiagnosticExportResult) -> some View {
        Surface(p, padding: 12) {
            HStack(alignment: .center, spacing: 12) {
                switch result {
                case let .success(url, message):
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(p.mint)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr("诊断包已导出：\(url.lastPathComponent)"))
                            .font(WatchTypography.bodyStrong)
                            .textSelection(.enabled)
                        Text(message)
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                    Spacer(minLength: 8)
                    Button(tr("在访达中显示")) { DiagnosticExportRunner.revealInFinder(url) }
                        .controlSize(.small)
                case let .failure(message):
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(p.amber)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr("诊断包导出失败")).font(WatchTypography.bodyStrong)
                        Text(message)
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                    Spacer(minLength: 8)
                }
                Button { diagnosticExportResult = nil } label: {
                    Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                }.buttonStyle(WatchPressButtonStyle()).accessibilityLabel(tr("关闭提示"))
            }
        }
    }

    @MainActor private func exportDiagnostics() {
        guard let url = DiagnosticExportRunner.pickDestinationURL() else { return }
        exportingDiagnostics = true
        diagnosticExportResult = nil
        Task {
            let result = await Task.detached(priority: .utility) { DiagnosticExportRunner.write(to: url) }.value
            exportingDiagnostics = false
            diagnosticExportResult = result
        }
    }

    private func logURL(named name: String) -> URL? {
        guard let path = store.snapshot?.logPath, !path.isEmpty else { return nil }
        return URL(fileURLWithPath: path).deletingLastPathComponent().appendingPathComponent(name)
    }
    private func logExists(named name: String) -> Bool {
        availableLogFiles.contains(name)
    }
    private static let optionalLogFileNames = [
        "events.jsonl",
        "diagnostic-events.jsonl",
        "traffic-events.jsonl",
        "gateway-flows.jsonl"
    ]
    private func refreshAvailableLogFiles() async {
        guard let path = store.snapshot?.logPath, !path.isEmpty else {
            if !availableLogFiles.isEmpty { availableLogFiles = [] }
            return
        }
        let dirURL = URL(fileURLWithPath: path).deletingLastPathComponent()
        let names = Self.optionalLogFileNames
        let existing = await Task.detached(priority: .utility) {
            var found = Set<String>()
            for name in names {
                if FileManager.default.fileExists(atPath: dirURL.appendingPathComponent(name).path) {
                    found.insert(name)
                }
            }
            return found
        }.value
        if availableLogFiles != existing {
            availableLogFiles = existing
        }
    }
    private func openLog(named name: String) {
        guard let url = logURL(named: name) else { return }
        NSWorkspace.shared.open(url)
    }
    private func openLogFolder() {
        guard let url = logURL(named: "events.jsonl") else { return }
        NSWorkspace.shared.open(url.deletingLastPathComponent())
    }

    private func loadHistory(reset: Bool) async {
        if !reset && loading { return }
        let id = UUID(); requestID = id
        let requestedFilter = filterKey, requestedQuery = query
        let offset = reset ? 0 : nextOffset
        loading = true
        let request = EventHistoryRequest(filter: requestedFilter, query: requestedQuery, offset: offset)
        let result = await Task.detached(priority: .utility) { EventHistoryRunner.read(request) }.value
        await refreshAvailableLogFiles()
        guard !Task.isCancelled, id == requestID, requestedFilter == filterKey, requestedQuery == query else { return }
        loading = false
        switch result {
        case .failure:
            historyError = true
            if reset {
                history = []; hasMore = false; invalidRecords = 0
            }
            hasLoaded = true
        case .success(let page):
            historyError = false; invalidRecords = page.invalidRecords; hasLoaded = true
            if reset { history = page.events; showingOlder = false }
            else {
                let existing = Set(history.map(\.id))
                history.append(contentsOf: page.events.filter { !existing.contains($0.id) })
                showingOlder = true
            }
            total = page.total; nextOffset = page.nextOffset; hasMore = page.hasMore
        }
    }
}

struct EventTimelineRow: View {
    let event: Event
    let p: Palette
    var compact = false
    var highlighted = false
    @State private var expanded = false

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 6) {
                Text(tr(detailText))
                if let explanation = event.explanation, !explanation.isEmpty, explanation != event.detail {
                    Text(tr(explanation))
                }
                if let raw = event.rawDetail, !raw.isEmpty, raw != event.detail {
                    Text(tr("原始记录")).font(WatchTypography.small)
                    Text(raw).font(WatchTypography.monoSmall)
                }
            }.font(WatchTypography.caption).foregroundStyle(p.secondary).textSelection(.enabled)
                .padding(.leading, 16).padding(.vertical, 5)
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(timestamp).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).fixedSize()
                Label(tr(statusLabel), systemImage: statusSymbol)
                    .font(WatchTypography.caption).foregroundStyle(statusColor).frame(minWidth: 54, alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(tr(event.title.isEmpty ? "未命名事件" : event.title))
                            .font(WatchTypography.captionStrong).foregroundStyle(p.text)
                            .lineLimit(expanded ? nil : 1)
                        if highlighted && !compact {
                            Text(tr("节点关联"))
                                .font(.system(size: 10, weight: .medium))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .foregroundStyle(p.blue)
                                .background(p.blue.opacity(0.12), in: Capsule())
                        }
                    }
                    if !compact && !expanded && !event.detail.isEmpty {
                        Text(tr(event.detail))
                            .font(WatchTypography.monoSmall)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                if !compact, !event.category.isEmpty {
                    Text(tr(categoryLabel)).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }.padding(.vertical, compact ? 4 : 6)
        }
        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        .padding(.horizontal, highlighted && !compact ? 6 : 0)
        .background(highlighted && !compact ? p.blue.opacity(p.dark ? 0.08 : 0.05) : Color.clear)
        .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.5)).frame(height: 0.5) }
    }

    private var detailText: String { event.detail.isEmpty ? "未提供原始记录内容。" : event.detail }
    private var timestamp: String { event.epoch.map { timeText($0, date: !compact) } ?? (event.timestamp.isEmpty ? "时间待确认" : event.timestamp) }

    private var statusLabel: String {
        switch event.severity {
        case "error": return "错误"
        case "warning": return "需关注"
        case "notice": return "提示"
        case "info": return "信息"
        default: return event.severity.isEmpty ? "状态待确认" : event.severity
        }
    }

    private var statusColor: Color {
        switch event.severity {
        case "error": return p.red
        case "warning": return p.amber
        case "notice": return p.blue
        default: return p.secondary
        }
    }

    private var statusSymbol: String {
        switch event.severity {
        case "error": return "xmark.octagon.fill"
        case "warning": return "exclamationmark.triangle.fill"
        case "notice": return "info.circle.fill"
        default: return "info.circle"
        }
    }

    private var categoryLabel: String {
        switch event.category {
        case "network": return "网络"
        case "process": return "进程"
        case "service": return "后台"
        default: return event.category
        }
    }
}

private struct EventBurstRow: View {
    let groupID: String
    let events: [Event]
    var highlighted = false
    let p: Palette
    @State private var expanded = false

    private var first: Event { events[0] }
    private var timestamp: String { first.epoch.map { timeText($0, date: true) } ?? first.timestamp }

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(spacing: 0) {
                ForEach(events) { item in
                    EventTimelineRow(event: item, p: p, compact: true)
                }
            }
            .padding(.leading, 14)
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(timestamp).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).fixedSize()
                Text(tr("已合并 \(events.count) 条"))
                    .font(WatchTypography.small.weight(.medium))
                    .foregroundStyle(p.blue)
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background(p.blue.opacity(0.1), in: Capsule())
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("\(first.title)（同秒批量动作）"))
                        .font(WatchTypography.captionStrong).foregroundStyle(p.text)
                    if !first.detail.isEmpty {
                        Text(tr(first.detail)).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                Text(tr("网络")).font(WatchTypography.small).foregroundStyle(p.secondary)
            }
            .padding(.vertical, 6)
        }
        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        .padding(.horizontal, highlighted ? 6 : 0)
        .background(highlighted ? p.blue.opacity(p.dark ? 0.08 : 0.05) : Color.clear)
        .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.5)).frame(height: 0.5) }
    }
}

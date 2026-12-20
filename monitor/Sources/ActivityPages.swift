import AppKit
import SwiftUI
import UserNotifications

struct ProcessActivityPage: View {
    @ObservedObject var store: MonitorStore
    let p: Palette
    var embedded: Bool = false
    @State private var product: MonitoredProduct?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Surface(p) {
                HStack(spacing: 12) {
                    SectionHeading(title: "应用进程", p: p)
                    Spacer()
                    Picker("筛选应用", selection: $product) {
                        Text("全部").tag(nil as MonitoredProduct?)
                        ForEach(MonitoredProduct.allCases) { Text($0.title).tag(Optional($0)) }
                    }.pickerStyle(.segmented).labelsHidden().fixedSize()
                }.padding(.bottom, 12)
                if let snapshot = store.snapshot {
                    let processes = snapshot.processes.filter { product == nil || $0.product == product }
                    let groups = Dictionary(grouping: processes, by: \.componentKey)
                    HStack(spacing: 8) {
                        Label(tr("后台进程采样") + " · " + timeText(snapshot.capturedAt, date: true), systemImage: "clock")
                        Badge(text: store.live ? "本轮采样" : "上次采样", color: store.live ? p.blue : p.secondary)
                        Spacer()
                        if !embedded, let product {
                            PageLink(title: "查看该应用连接", p: p) { store.showConnections(product) }
                        }
                    }.font(WatchTypography.caption).foregroundStyle(p.secondary).padding(.bottom, 12)
                    if groups.isEmpty {
                        EmptyState(symbol: "macwindow", title: "这次采样未发现" + (product?.title ?? " AI 应用") + "进程",
                                   detail: embedded ? "从「启动与账号」受控启动 AI 后，此处会实时列出受控进程与 PID。" : "下次采样后会更新此列表。", p: p)
                    } else {
                        HStack(spacing: 12) {
                            Text("应用与组件").frame(maxWidth: .infinity, alignment: .leading)
                            Text("进程 PID").frame(width: 100, alignment: .leading)
                        }.font(WatchTypography.small).foregroundStyle(p.secondary)
                            .padding(.leading, 18).padding(.bottom, 7)
                        Divider()
                        ForEach(groups.keys.sorted(), id: \.self) { key in
                            if let records = groups[key] {
                                ProcessComponentRow(records: records.sorted { $0.pid < $1.pid },
                                                    evidence: store.processEvidenceText, p: p)
                            }
                        }
                    }
                } else {
                    Text(tr(store.error ?? "等待首次进程采样。")).font(WatchTypography.body).foregroundStyle(p.secondary)
                    if let product { PageLink(title: "查看该应用连接", p: p) { store.showConnections(product) } }
                }
            }
        }
    }
}

private struct ProcessComponentRow: View {
    let records: [WatchedProcess]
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
    var body: some View {
        DisclosureGroup(isExpanded: $rawExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                Text(tr("原始进程信息，仅用于故障排查；应用与组件身份不依赖 PID 数字显示。"))
                    .font(WatchTypography.caption).foregroundStyle(p.secondary)
                ForEach(records) { process in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(tr("PID \(process.pid) · \(process.started) · 会话登记：\(process.authorized == true ? "已登记" : "未登记或未采样")"))
                        Text(tr(evidence(process))).foregroundStyle(p.secondary)
                    }.font(WatchTypography.mono).textSelection(.enabled)
                }
            }.padding(.top, 10).padding(.bottom, 12)
        } label: {
            HStack(spacing: 12) {
                InspectorIcon(name: symbol, color: first.runtimeRole == "mcp" ? InspectorStyle(p: p).location : p.blue)
                    .frame(width: 22)
                VStack(alignment: .leading, spacing: 5) {
                    Text(tr(first.componentName)).font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                    Text(first.productDisplay + " · " + tr(first.runtimeRole == "mcp" ? "工具组件" : first.sourceRole == .child ? "应用关联组件" : first.sourceDisplay))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 0)
                Text(verbatim: String(first.pid) + (records.count > 1 ? " +\(records.count - 1)" : ""))
                    .font(WatchTypography.mono).frame(width: 100, alignment: .leading)
            }.padding(.vertical, 9)
        }.disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
            .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.6)).frame(height: 0.5) }
    }
}

struct EventTimelinePage: View {
    @ObservedObject var store: MonitorStore
    let p: Palette
    @State private var query = ""
    @State private var filter = "关键"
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
    @State private var showOperationLog = false
    @State private var dismissedBackendLogNotice = false
    @ObservedObject private var diagnosticLog = DiagnosticLogStatus.shared
    @ObservedObject private var leakTrace = LeakDiagnosticTrace.shared

    private let filters = ["关键", "需关注", "网络", "进程", "采样", "全部"]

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

    private var filteredEvents: [Event] {
        if hasHistoryBackend { return history }
        return (store.snapshot?.events ?? []).filter { event in
            matchesFilter(event) && matchesQuery(event)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let diagnosticExportResult {
                diagnosticExportBanner(diagnosticExportResult)
            }
            Surface(p) {
                HStack(alignment: .firstTextBaseline) {
                    SectionHeading(title: "最近事件", caption: hasHistoryBackend
                                   ? "本地当前与上期记录；筛选后分页，最新记录在前。"
                                   : "来自已有监控日志；最新记录在前。", p: p)
                        .help("本地日志按容量轮转。意外退出时，尚未写入的记录可能缺失。")
                    Spacer()
                    if hasHistoryBackend && hasLoaded { Text("已显示 \(filteredEvents.count) / \(total) 条")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary) }
                    else if !hasHistoryBackend && store.snapshot != nil { Text("\(filteredEvents.count) 条")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary) }
                }

                controls.padding(.vertical, 12)
                Divider()
                if !dismissedBackendLogNotice, let error = store.snapshot?.eventError {
                    HStack(alignment: .top, spacing: 8) {
                        InlineNotice(title: "后台诊断日志不完整", detail: error, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        Button { dismissedBackendLogNotice = true } label: {
                            Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                        }.buttonStyle(.borderless).accessibilityLabel("关闭警告").padding(.top, 10)
                    }.padding(.top, 12)
                }
                if let error = diagnosticLog.error {
                    HStack(alignment: .top, spacing: 8) {
                        InlineNotice(title: "前台诊断日志不完整", detail: error, symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        Button { diagnosticLog.clearError() } label: {
                            Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                        }.buttonStyle(.borderless).accessibilityLabel("关闭警告").padding(.top, 10)
                    }.padding(.top, 12)
                }
                if leakTrace.error != nil {
                    HStack(alignment: .top, spacing: 8) {
                        InlineNotice(title: "检测过程日志不完整", detail: "本次运行曾发生检测过程日志写入失败，部分历史可能缺失。", symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        Button { leakTrace.clearError() } label: {
                            Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                        }.buttonStyle(.borderless).accessibilityLabel("关闭警告").padding(.top, 10)
                    }.padding(.top, 12)
                }
                if let notice = store.notificationAccess.notice {
                    HStack {
                        Text(notice)
                        Button("打开通知设置") {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") { NSWorkspace.shared.open(url) }
                        }
                    }.font(WatchTypography.caption).foregroundStyle(p.amber).padding(.top, 12)
                }
                if hasHistoryBackend {
                    if historyError {
                        InlineNotice(title: "无法读取事件日志", detail: "请检查本地日志文件或稍后重试；这不表示没有事件。",
                                     symbol: "exclamationmark.triangle", tint: p.amber, p: p).padding(.top, 12)
                    }
                    if invalidRecords > 0 {
                        InlineNotice(title: "部分记录无法解析", detail: "有 \(invalidRecords) 条记录格式无效；其余记录仍可查看。",
                                     symbol: "exclamationmark.triangle", tint: p.amber, p: p).padding(.top, 12)
                    }
                    if !hasLoaded && loading {
                        EmptyState(symbol: "clock.arrow.circlepath", title: "正在读取事件记录", detail: "正在检查本地日志。", p: p)
                    } else if filteredEvents.isEmpty && !historyError && hasLoaded {
                        EmptyState(symbol: "line.3.horizontal.decrease.circle", title: "没有符合条件的记录",
                                   detail: "可调整筛选条件或搜索内容。", p: p)
                    } else {
                        LazyVStack(spacing: 0) {
                            ForEach(groupedTimelineItems(from: filteredEvents)) { item in
                                switch item {
                                case .single(let event):
                                    EventTimelineRow(event: event, p: p)
                                case .burst(let groupID, let events):
                                    EventBurstRow(groupID: groupID, events: events, p: p)
                                }
                            }
                        }.padding(.top, 12)
                        if hasMore {
                            Button(loading ? "正在读取…" : "加载更早记录") { Task { await loadHistory(reset: false) } }
                                .buttonStyle(.bordered).disabled(loading).padding(.top, 12)
                        }
                    }
                } else if let snapshot = store.snapshot {
                    if snapshot.events.isEmpty {
                        EmptyState(symbol: "text.alignleft", title: "尚无事件记录",
                                   detail: "当前快照已读取，但日志中没有可显示的事件。", p: p)
                    } else if filteredEvents.isEmpty {
                        EmptyState(symbol: "line.3.horizontal.decrease.circle", title: "没有符合条件的记录",
                                   detail: query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                   ? "调整筛选条件，或等待新的监控事件。"
                                   : "没有记录匹配“\(query)”。可清除搜索或调整筛选条件。", p: p)
                    } else {
                        LazyVStack(spacing: 0) {
                            ForEach(groupedTimelineItems(from: filteredEvents)) { item in
                                switch item {
                                case .single(let event):
                                    EventTimelineRow(event: event, p: p)
                                case .burst(let groupID, let events):
                                    EventBurstRow(groupID: groupID, events: events, p: p)
                                }
                            }
                        }.padding(.top, 12)
                    }
                } else if let error = store.error {
                    InlineNotice(title: "暂时无法读取事件记录", detail: error,
                                 symbol: "exclamationmark.triangle", tint: p.amber, p: p)
                        .padding(.top, 18)
                } else {
                    EmptyState(symbol: "clock.arrow.circlepath", title: "正在读取事件记录",
                               detail: "等待首次监控快照。", p: p)
                }
            }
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
                if store.automatic && !showingOlder && !loading { await loadHistory(reset: true) }
            }
        }
        .sheet(isPresented: $showOperationLog) {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("工具操作记录").font(WatchTypography.pageTitle)
                    Spacer()
                    Button("关闭") { showOperationLog = false }
                }
                Text("环境确认、账号切换与后台维护的最近操作记录。").font(WatchTypography.caption).foregroundStyle(p.secondary)
                ScrollView {
                    Text(store.switcher.operationLog.isEmpty ? "暂无操作记录" : store.switcher.operationLog)
                        .font(WatchTypography.mono).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }.frame(height: 360)
            }
            .padding(24).frame(width: 720).foregroundStyle(p.text).background(p.surface)
            .watchDisplayEnvironment()
        }
    }

    private var controls: some View {
        HStack(spacing: 12) {
            Picker("类型", selection: $filter) {
                ForEach(filters, id: \.self) { Text(tr($0)).tag($0) }
            }
            .pickerStyle(.menu).fixedSize()

            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").font(.system(size: 12)).foregroundStyle(p.secondary)
                TextField("搜索事件、原因或 PID", text: $query)
                    .textFieldStyle(.plain).font(WatchTypography.caption)
                if !query.isEmpty {
                    Button { query = "" } label: {
                        Image(systemName: "xmark.circle.fill").foregroundStyle(p.secondary)
                    }.buttonStyle(.plain).accessibilityLabel("清除搜索")
                }
            }
            .padding(.horizontal, 10).frame(height: 32).frame(maxWidth: 360)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(p.border, lineWidth: 1))

            Spacer(minLength: 8)
            if hasHistoryBackend {
                Button(exportingDiagnostics ? "正在导出…" : "导出诊断包…") { exportDiagnostics() }
                    .controlSize(.small).disabled(exportingDiagnostics)
                Button("刷新记录") { Task { await loadHistory(reset: true) } }
                    .controlSize(.small).disabled(loading)
            }
            Menu("日志操作") {
                Button("查看工具操作记录…") {
                    Task {
                        await store.switcher.perform(["logs"], refresh: false)
                        if !store.switcher.failure { showOperationLog = true }
                    }
                }
                .disabled(store.switcher.busy)
                Divider()
                if hasHistoryBackend {
                    Group {
                        Button("打开主事件日志") { openLog(named: "events.jsonl") }
                        Button("打开检测摘要日志") { openLog(named: "diagnostic-events.jsonl") }
                            .disabled(!logExists(named: "diagnostic-events.jsonl"))
                        Button("打开流量采样日志") { openLog(named: "traffic-events.jsonl") }
                            .disabled(!logExists(named: "traffic-events.jsonl"))
                        Button("显示日志文件夹") { openLogFolder() }
                    }.disabled(store.snapshot?.logPath.isEmpty != false)
                } else {
                    Button("打开日志") { openLog() }.disabled(store.snapshot?.logPath.isEmpty != false)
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
                        Text("诊断包已导出：\(url.lastPathComponent)")
                            .font(WatchTypography.bodyStrong)
                            .textSelection(.enabled)
                        Text(message)
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                    Spacer(minLength: 8)
                    Button("在访达中显示") { DiagnosticExportRunner.revealInFinder(url) }
                        .controlSize(.small)
                case let .failure(message):
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(p.amber)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("诊断包导出失败").font(WatchTypography.bodyStrong)
                        Text(message)
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                    Spacer(minLength: 8)
                }
                Button { diagnosticExportResult = nil } label: {
                    Image(systemName: "xmark").font(.system(size: 11)).foregroundStyle(p.secondary)
                }.buttonStyle(.plain).accessibilityLabel("关闭提示")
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
        guard let url = logURL(named: name) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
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
        guard !Task.isCancelled, id == requestID, requestedFilter == filterKey, requestedQuery == query else { return }
        loading = false
        switch result {
        case .failure:
            historyError = true
            history = []; hasMore = false; invalidRecords = 0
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
                    Text(raw).font(WatchTypography.mono)
                }
            }.font(WatchTypography.caption).foregroundStyle(p.secondary).textSelection(.enabled)
                .padding(.leading, 16).padding(.vertical, 5)
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(timestamp).font(WatchTypography.monoSmall).foregroundStyle(p.secondary).fixedSize()
                Label(tr(statusLabel), systemImage: statusSymbol)
                    .font(WatchTypography.caption).foregroundStyle(statusColor).frame(minWidth: 54, alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr(event.title.isEmpty ? "未命名事件" : event.title))
                        .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                        .lineLimit(expanded ? nil : 1)
                    if !compact && !expanded && !event.detail.isEmpty {
                        Text(tr(event.detail))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                if !compact, !event.category.isEmpty {
                    Text(tr(categoryLabel)).font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }.padding(.vertical, compact ? 4 : 7)
        }.disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
            .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.55)).frame(height: 0.5) }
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
                Text("已合并 \(events.count) 条")
                    .font(WatchTypography.small.weight(.medium))
                    .foregroundStyle(p.blue)
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background(p.blue.opacity(0.1), in: Capsule())
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr("\(first.title)（同秒批量动作）"))
                        .font(WatchTypography.bodyStrong).foregroundStyle(p.text)
                    if !first.detail.isEmpty {
                        Text(tr(first.detail)).font(WatchTypography.small).foregroundStyle(p.secondary).lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                Text(tr("网络")).font(WatchTypography.small).foregroundStyle(p.secondary)
            }
            .padding(.vertical, 7)
        }
        .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        .overlay(alignment: .bottom) { Rectangle().fill(p.border.opacity(0.55)).frame(height: 0.5) }
    }
}

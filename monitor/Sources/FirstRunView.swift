import AppKit
import Combine
import SwiftUI

struct MonitorEntryView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject var initialization: FirstRunInitialization
    var body: some View {
        Group {
            if initialization.entered {
                MonitorView(store: store)
                    .id("monitor-main-split-root")
            } else {
                FirstRunView(store: store, initialization: initialization)
                    .id("first-run-onboarding-root")
            }
        }
        .task { await initialization.start() }
    }
}

struct FirstRunView: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject var initialization: FirstRunInitialization
    @ObservedObject private var switcher: SwitcherStore
    @ObservedObject private var leakChecks: LeakCheckStore
    @AppStorage("darkAppearance") private var dark = false
    @State private var showingApproval: InitializationApproval?
    @State private var showingReport = false
    @State private var showingPolicyDetails = false
    @State private var lastPresentedApproval: String?
    @State private var exportingDiagnostics = false
    @State private var diagnosticExportResult: DiagnosticExportResult?

    init(store: MonitorStore, initialization: FirstRunInitialization) {
        self.store = store; self.initialization = initialization; self.switcher = store.switcher
        self.leakChecks = store.leakChecks
    }
    private var p: Palette { Palette(dark: dark) }
    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    header
                    Surface(p, padding: 0) {
                        VStack(spacing: 0) {
                            VStack(alignment: .leading, spacing: 9) {
                                HStack {
                                    SectionHeading(title: "检查进度", p: p)
                                    Spacer()
                                    Text("\(initialization.passedCount) / \(initialization.rows.count) 项已通过")
                                        .font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
                                }
                                ProgressView(value: Double(initialization.passedCount), total: Double(initialization.rows.count))
                                    .progressViewStyle(.linear).tint(p.mint)
                                    .accessibilityLabel("初始化检查进度")
                            }.padding(16)
                            Divider()
                            ForEach(Array(initialization.rows.enumerated()), id: \.element.id) { index, row in
                                checkRow(row, number: index + 1)
                                if index < initialization.rows.count - 1 { Divider().padding(.leading, 68) }
                            }
                        }
                    }
                    if let policy = switcher.currentPolicyEvaluation {
                        Surface(p) {
                            DisclosureGroup(isExpanded: $showingPolicyDetails) {
                                VStack(alignment: .leading, spacing: 12) {
                                    Text("以下为该次环境采样记录；最终能否进入以第 8 项联合复核与当前后台心跳为准。")
                                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                                        .padding(.top, 4)
                                    ForEach(policy.rows.filter(\.required)) { row in
                                        HStack(alignment: .top, spacing: 12) {
                                            Image(systemName: row.state == "ok" ? "checkmark.circle.fill"
                                                    : row.state == "fail" ? "xmark.octagon.fill" : "exclamationmark.circle")
                                                .foregroundStyle(row.state == "ok" ? p.mint
                                                        : row.state == "fail" ? p.red : p.amber)
                                            VStack(alignment: .leading, spacing: 4) {
                                                Text(tr(row.id == "guard" ? row.name + "（该次采样）" : row.name)).font(WatchTypography.bodyStrong)
                                                Text(tr(row.id == "guard" ? "采样时：" + row.detail : row.detail)).font(WatchTypography.caption).foregroundStyle(p.secondary)
                                                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                                            }
                                            Spacer(minLength: 8)
                                            Text(tr(row.statusLabel)).font(WatchTypography.caption)
                                                .foregroundStyle(row.state == "ok" ? p.mint
                                                        : row.state == "fail" ? p.red : p.amber)
                                        }.accessibilityElement(children: .combine)
                                    }
                                }
                            } label: {
                                HStack(spacing: 8) {
                                    Image(systemName: "checklist.checked")
                                        .foregroundStyle(p.mint)
                                    Text("最近一次环境检测的必检项目")
                                        .font(WatchTypography.section)
                                    Spacer()
                                    Text(showingPolicyDetails ? "收起明细" : "展开查看 9 项明细")
                                        .font(WatchTypography.caption)
                                        .foregroundStyle(p.secondary)
                                }
                            }
                        }
                    }
                    Surface(p) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("当前保护后台核对").font(WatchTypography.section)
                            Group {
                                let now = max(Date(), store.now).timeIntervalSince1970
                                let background = switcher.background
                                let ready = FirstRunChecks.backendEvidenceIsCurrent(background, error: switcher.backgroundError, now: now)
                                    && background?.services.first(where: { $0.id == "guard" }).map { $0.healthy && $0.desired == true } == true
                                Text(tr(ready ? "保护心跳与后台身份已确认，等待第 8 项联合复核完成。"
                                    : FirstRunChecks.backgroundFailureDetail(background, error: switcher.backgroundError,
                                        settingsEnabled: switcher.isOn(Setting.enabled) && switcher.isOn(Setting.guardEnabled), now: now)))
                                    .font(WatchTypography.body).foregroundStyle(ready ? p.mint : p.red)
                                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                                if let at = background?.observed_at, at.isFinite {
                                    Text(tr("状态读取时间：") + Date(timeIntervalSince1970: at).formatted(date: .omitted, time: .standard))
                                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                                }
                            }
                        }
                    }
                    Text("授权与检测由此窗口依次完成。首次启用后，Watch 自有守护会按已保存设置在重新打开软件或重启电脑后恢复。")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }.frame(maxWidth: 880).frame(maxWidth: .infinity)
                    .padding(32)
            }
            footer
        }
        .foregroundStyle(p.text).background(p.background)
        .font(WatchTypography.body)
        .preferredColorScheme(dark ? .dark : .light)
        .frame(minWidth: 900, minHeight: 660)
        .navigationTitle("Agent Watch · 首次初始化")
        .onChange(of: initialization.approval?.id) {
            if initialization.approval == nil { showingApproval = nil; lastPresentedApproval = nil }
            else { presentApprovalIfNeeded() }
        }
        .onAppear { presentApprovalIfNeeded() }
        .onChange(of: store.snapshot?.capturedAt) { initialization.refreshReadiness() }
        .onChange(of: switcher.background?.observed_at) { initialization.refreshReadiness() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task {
                await initialization.returnedFromAccessibilitySettings()
                if initialization.approval?.action == .accessibility,
                   AccessibilityPermission.trusted,
                   !initialization.running {
                    showingApproval = nil
                    await initialization.recheckAuthorization()
                }
            }
        }
        .task(id: initialization.approval?.id) {
            guard initialization.approval?.action == .accessibility else { return }
            while !Task.isCancelled, initialization.approval?.action == .accessibility {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled, initialization.approval?.action == .accessibility else { break }
                if AccessibilityPermission.trusted, !initialization.running {
                    showingApproval = nil
                    await initialization.recheckAuthorization()
                    break
                }
            }
        }
        .sheet(item: $showingApproval) { request in authorization(request).watchDisplayEnvironment() }
        .sheet(isPresented: $showingReport) { report.watchDisplayEnvironment() }
    }
    private var header: some View {
        HStack(alignment: .top, spacing: 16) {
            AnyunApexMark(size: 34, color: initialization.allPassed ? p.mint : p.blue, ribbonColor: p.mint)
                .frame(width: 56, height: 56)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(p.border.opacity(0.75), lineWidth: 1))
            VStack(alignment: .leading, spacing: 8) {
                Text("首次初始化检查").font(WatchTypography.pageTitle)
                Text("全部项目通过后，才能进入 Agent Watch。需要权限时会说明操作并弹出授权窗口。")
                    .font(WatchTypography.body).foregroundStyle(p.secondary)
                Text("全部通过后，等待期间会自动刷新 DNS、WebRTC 和环境状态。")
                    .font(WatchTypography.caption).foregroundStyle(p.secondary)
            }
        }
    }
    @ViewBuilder
    private func checkRow(_ row: InitializationRow, number: Int) -> some View {
        if row.status == .passed {
            DisclosureGroup {
                Text(tr(row.detail)).font(WatchTypography.caption).foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    .padding(.leading, 25)
            } label: {
                HStack(spacing: 9) {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(tint(.passed))
                    Text("\(number). \(tr(row.step.title))").font(WatchTypography.bodyStrong)
                    Spacer()
                    Text(tr(row.status.title)).font(WatchTypography.caption).foregroundStyle(tint(.passed))
                }
            }.disclosureGroupStyle(FullWidthDisclosureStyle(p: p)).padding(.horizontal, 18).padding(.vertical, 7)
        } else {
            pendingRow(row, number: number)
        }
    }

    private func pendingRow(_ row: InitializationRow, number: Int) -> some View {
        HStack(alignment: .top, spacing: 16) {
            Group {
                if row.status == .running { ProgressView().controlSize(.small) }
                else {
                    Image(systemName: row.status == .authorization ? "lock.circle" : row.status == .failed ? "exclamationmark.circle.fill" : "circle")
                        .font(.system(size: 24, weight: .regular))
                }
            }.frame(width: 28, height: 28).foregroundStyle(tint(row.status))
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("\(number). \(tr(row.step.title))").font(WatchTypography.section)
                    Spacer(minLength: 8)
                    Text(tr(row.status == .authorization && initialization.approval?.action != .accessibility ? "等待确认" : row.status.title))
                        .font(WatchTypography.caption).foregroundStyle(tint(row.status))
                }
                if !row.detail.isEmpty {
                    Text(tr(row.detail)).font(WatchTypography.body).foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
                if row.status == .running, row.step == .dns {
                    Text("DNS 需要多轮查询，请等待本轮完成。")
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                if row.status == .authorization, let request = initialization.approval {
                    HStack(spacing: 12) {
                        if request.action == .accessibility {
                            Button("打开辅助功能设置") { Task { await initialization.authorize(request) } }
                                .buttonStyle(.borderedProminent).tint(p.mint).frame(minHeight: 36)
                            Button("在访达中显示") { AccessibilityPermission.revealAppInFinder() }
                                .frame(minHeight: 36)
                            Button("我已授权，重新核对") { Task { await initialization.recheckAuthorization() } }
                                .frame(minHeight: 36)
                        } else {
                            Button("查看并确认…") { showingApproval = request }.frame(minHeight: 36)
                        }
                    }.disabled(initialization.running)
                }
            }
        }.padding(.horizontal, 18).padding(.vertical, row.status == .pending ? 7 : 14).accessibilityElement(children: .contain)
    }
    private var footer: some View {
        HStack(spacing: 12) {
            Button("退出") { NSApp.terminate(nil) }.frame(minHeight: 44).disabled(initialization.running)
            Button("检查记录…") { showingReport = true }.frame(minHeight: 44)
            Spacer()
            Button("重新检查") { Task { await initialization.retry() } }
                .frame(minHeight: 44).disabled(initialization.running)
            Button("进入 Agent Watch") { Task { await initialization.enter() } }
                .buttonStyle(.borderedProminent).tint(p.mint).frame(minHeight: 44)
                .disabled(!initialization.canEnter(at: Date().timeIntervalSince1970))
        }.padding(.horizontal, 32).padding(.vertical, 12).background(p.surface)
            .overlay(alignment: .top) { Divider() }
    }
    private func authorization(_ request: InitializationApproval) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            Label(tr(request.title), systemImage: "lock.shield").font(WatchTypography.title)
            Text(tr(request.detail)).font(WatchTypography.body).fixedSize(horizontal: false, vertical: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(Array(request.changes.enumerated()), id: \.offset) { _, change in
                        Label(tr(change), systemImage: "arrow.right").font(WatchTypography.body)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }.frame(maxHeight: 260)
            Text("TAG 配置与独立原版保镖保持不变。")
                .font(WatchTypography.caption).foregroundStyle(p.secondary)
            HStack(spacing: 12) {
                Button(request.action == .accessibility ? "暂不授权" : "暂不应用") {
                    if request.action == .accessibility { initialization.cancelAccessibilityWait() }
                    showingApproval = nil
                }.frame(minHeight: 44)
                if request.action == .accessibility {
                    Button("在访达中显示") { AccessibilityPermission.revealAppInFinder() }
                        .frame(minHeight: 44)
                }
                Spacer()
                Button(request.action == .accessibility ? "打开系统设置…" : request.action == .runtimeInstall ? "确认并安装" : "确认并应用") {
                    showingApproval = nil
                    Task { await initialization.authorize(request) }
                }.buttonStyle(.borderedProminent).tint(p.mint).frame(minHeight: 44)
            }
        }.padding(24).frame(width: 600).foregroundStyle(p.text).background(p.surface)
            .interactiveDismissDisabled(initialization.running)
    }
    private var report: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("初始化检查记录").font(WatchTypography.title)
            Text("第 2 步逐轮记录自动保存到本机日志；首次失败与重试分别保留。可复制下方记录，不包含 IP、节点、账号或凭据。")
                .font(WatchTypography.caption).foregroundStyle(p.secondary)
            ScrollView {
                Text(initialization.diagnosticReport).font(WatchTypography.mono).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }.frame(height: 280)
            if let result = diagnosticExportResult {
                HStack(spacing: 10) {
                    switch result {
                    case let .success(url, message):
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(p.mint)
                        Text("已导出 \(url.lastPathComponent)：\(message)")
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .lineLimit(2).textSelection(.enabled)
                        Spacer(minLength: 6)
                        Button("在访达中显示") { DiagnosticExportRunner.revealInFinder(url) }
                            .controlSize(.small)
                    case let .failure(message):
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(p.amber)
                        Text(message)
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .lineLimit(2).textSelection(.enabled)
                        Spacer(minLength: 6)
                    }
                }
            }
            HStack {
                Button("关闭") { showingReport = false }.frame(minHeight: 44)
                Spacer()
                Button("复制记录") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(initialization.diagnosticReport, forType: .string)
                }.frame(minHeight: 44)
                Button("保存记录…") {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "AgentWatch-initialization.txt"
                    if panel.runModal() == .OK, let url = panel.url {
                        do { try initialization.diagnosticReport.write(to: url, atomically: true, encoding: .utf8) }
                        catch { NSAlert(error: error).runModal() }
                    }
                }.frame(minHeight: 44)
                Button(exportingDiagnostics ? "正在导出…" : "导出完整诊断包…") { exportDiagnostics() }
                    .buttonStyle(.borderedProminent).tint(p.blue).frame(minHeight: 44)
                    .disabled(exportingDiagnostics)
            }
        }.padding(24).frame(width: 720).foregroundStyle(p.text).background(p.surface)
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
    private func tint(_ status: InitializationStatus) -> Color {
        switch status {
        case .passed: return p.mint
        case .failed: return p.red
        case .authorization: return p.amber
        case .running: return p.blue
        case .pending: return p.secondary
        }
    }
    private func presentApprovalIfNeeded() {
        guard let request = initialization.approval, request.id != lastPresentedApproval else { return }
        lastPresentedApproval = request.id
        showingApproval = request
    }
}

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
    @ObservedObject private var themePrefs = WatchThemePreferences.shared
    @State private var showingApproval: InitializationApproval?
    @State private var showingReport = false
    @State private var showingPolicyDetails = false
    @State private var lastPresentedApproval: String?
    @State private var exportingDiagnostics = false
    @State private var diagnosticExportResult: DiagnosticExportResult?
    @State private var showingManagedVpnSheet = false
    @State private var recoveringTransaction = false
    @State private var applyingGateBypass = false
    @State private var copiedBrowserGeoURL = false

    init(store: MonitorStore, initialization: FirstRunInitialization) {
        self.store = store; self.initialization = initialization; self.switcher = store.switcher
        self.leakChecks = store.leakChecks
    }
    private var p: Palette { themePrefs.palette }
    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    header
                    firstRunRecoveryBanner
                    Surface(p, padding: 0) {
                        VStack(spacing: 0) {
                            VStack(alignment: .leading, spacing: 9) {
                                HStack {
                                    SectionHeading(title: "检查进度", p: p)
                                    Spacer()
                                    Text(tr("\(initialization.passedCount) / \(initialization.rows.count) 项已通过"))
                                        .font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
                                }
                                ProgressView(value: Double(initialization.passedCount), total: Double(initialization.rows.count))
                                    .progressViewStyle(.linear).tint(p.mint)
                                    .accessibilityLabel(tr("初始化检查进度"))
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
                                    Text(tr("以下为该次环境采样记录；最终能否进入以第 8 项联合复核与当前后台心跳为准。"))
                                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                                        .padding(.top, 4)
                                    ForEach(policy.rows.filter(\.required)) { row in
                                        HStack(alignment: .top, spacing: 12) {
                                            Image(systemName: row.state == "ok" ? "checkmark.circle.fill"
                                                    : row.state == "fail" ? "xmark.octagon.fill" : "exclamationmark.circle")
                                                .foregroundStyle(row.state == "ok" ? p.mint
                                                        : row.state == "fail" ? p.red : p.amber)
                                            VStack(alignment: .leading, spacing: 4) {
                                                Text(row.id == "guard" ? tr("\(tr(row.name))（该次采样）") : tr(row.name)).font(WatchTypography.bodyStrong)
                                                Text(row.id == "guard" ? tr("采样时：") + tr(row.detail) : tr(row.detail)).font(WatchTypography.caption).foregroundStyle(p.secondary)
                                                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                                                if row.state != "ok", ["location", "browser_location", "asn"].contains(row.id) {
                                                    inlinePolicyGateRemediationButtons(
                                                        forLocation: row.id == "location",
                                                        forBrowserLocation: row.id == "browser_location",
                                                        forAsn: row.id == "asn"
                                                    )
                                                    .padding(.top, 2)
                                                }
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
                                    Text(tr("最近一次环境检测的必检项目"))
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
                            Text(tr("当前保护后台核对")).font(WatchTypography.section)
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
                    Text(tr("授权与检测由此窗口依次完成。首次启用后，Watch 自有守护会按已保存设置在重新打开软件或重启电脑后恢复。"))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }.frame(maxWidth: 880).frame(maxWidth: .infinity)
                    .padding(32)
            }
            footer
        }
        .foregroundStyle(p.text).background(p.background)
        .font(WatchTypography.body)
        .preferredColorScheme(themePrefs.preferredColorScheme)
        .frame(minWidth: 900, minHeight: 660)
        .toolbar(removing: .title)
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .background(MainWindowLayoutNormalizer())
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
        .sheet(isPresented: $showingManagedVpnSheet, onDismiss: {
            Task {
                await store.managedVpn.refresh()
                store.refresh(manual: true)
                if !initialization.running,
                   !initialization.allPassed,
                   store.managedVpn.mode == .managed,
                   store.managedVpn.runtime?.state == "running" {
                    await initialization.retry()
                }
            }
        }) {
            managedVpnOnboardingSheet.watchDisplayEnvironment()
        }
    }
    private var header: some View {
        let managedRunning = store.managedVpn.mode == .managed && store.managedVpn.runtime?.state == "running"
        return HStack(alignment: .top, spacing: 16) {
            AnyunApexMark(size: 34, color: initialization.allPassed ? p.mint : p.blue, ribbonColor: p.mint)
                .frame(width: 56, height: 56)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .center, spacing: 12) {
                    Text(tr("首次初始化检查")).font(WatchTypography.pageTitle)
                    Spacer(minLength: 8)
                    Button {
                        Task {
                            _ = await switcher.emergencyReleasePfLock()
                            await store.managedVpn.refresh()
                            store.refresh(manual: true)
                        }
                    } label: {
                        Label(
                            tr(switcher.releasingPfLock ? "解锁中…" : "解除 PF 锁"),
                            systemImage: "lock.open.fill"
                        )
                    }
                    .buttonStyle(.bordered)
                    .tint(p.amber)
                    .disabled(switcher.releasingPfLock)
                    Button {
                        showingManagedVpnSheet = true
                    } label: {
                        Label(
                            managedRunning ? "独立内置 VPN 运行中（管理节点…）" : "配置独立内置 VPN…",
                            systemImage: managedRunning ? "checkmark.shield.fill" : "network.badge.shield.half.filled"
                        )
                    }
                    .buttonStyle(.bordered)
                    .tint(managedRunning ? p.mint : p.blue)
                    .disabled(recoveringTransaction)
                }
                Text(tr("全部项目通过后，才能进入 Agent Watch。需要权限时会说明操作并弹出授权窗口；若本机未安装外部 Clash / TAG，可直接点击右上角「配置独立内置 VPN…」导入订阅或节点完成初始化。"))
                    .font(WatchTypography.body).foregroundStyle(p.secondary)
                Text(tr("全部通过后，等待期间会自动刷新 DNS、WebRTC 和环境状态。"))
                    .font(WatchTypography.caption).foregroundStyle(p.secondary)
            }
        }
    }

    private var hasAccountRecoveryRequired: Bool {
        switcher.accounts?.recovery_required == true || switcher.chatGPTAccounts?.recovery_required == true
    }

    private var hasRowRecoveryFailure: Bool {
        initialization.rows.contains { $0.status == .failed && $0.code == "recovery_required" }
    }

    @ViewBuilder
    private var firstRunRecoveryBanner: some View {
        let showBanner = switcher.setupRecoveryRequired
            || switcher.updateRecoveryRequired
            || hasAccountRecoveryRequired
            || hasRowRecoveryFailure
        if showBanner {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(p.amber)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(tr("检测到未完成的历史事务，需先恢复以解除写锁"))
                            .font(WatchTypography.bodyStrong)
                            .foregroundStyle(p.text)
                        Text(tr("点击下方对应按钮即可安全回滚或收敛未完成事务（保留已有账号与节点配置），恢复完成后将自动重新运行初始化检查。"))
                            .font(WatchTypography.caption)
                            .foregroundStyle(p.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if switcher.failure, !switcher.message.isEmpty {
                            Text(tr(switcher.message))
                                .font(WatchTypography.caption)
                                .foregroundStyle(p.red)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer(minLength: 8)
                }
                HStack(spacing: 10) {
                    if switcher.setupRecoveryRequired || (!switcher.updateRecoveryRequired && !hasAccountRecoveryRequired && hasRowRecoveryFailure) {
                        Button(tr(recoveringTransaction ? "正在恢复…" : "恢复环境与服务事务")) {
                            Task { await performFirstRunRecovery(["setup", "recover", "--apply"]) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .disabled(recoveringTransaction || switcher.busy)
                    }
                    if switcher.updateRecoveryRequired {
                        Button(tr(recoveringTransaction ? "正在恢复…" : "恢复未完成升级")) {
                            Task { await performFirstRunRecovery(["update", "--recover", "--apply"]) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .disabled(recoveringTransaction || switcher.busy)
                    }
                    if hasAccountRecoveryRequired {
                        Button(tr(recoveringTransaction ? "正在恢复…" : "恢复未完成账号切换")) {
                            let targetProd = switcher.chatGPTAccounts?.recovery_required == true && switcher.accounts?.recovery_required != true
                                ? "chatgpt"
                                : "claude"
                            Task { await performFirstRunRecovery(["account", "recover", "--product", targetProd, "--apply"]) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.amberFill)
                        .disabled(recoveringTransaction || switcher.busy)
                    }
                }
            }
            .padding(14)
            .background(p.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(p.amber.opacity(0.28), lineWidth: 0.5))
        }
    }

    private func performFirstRunRecovery(_ args: [String]) async {
        guard !recoveringTransaction else { return }
        recoveringTransaction = true
        defer { recoveringTransaction = false }
        await switcher.perform(args)
        if args.first == "account" {
            await switcher.refreshChatGPTAccounts()
            await switcher.refreshAntigravityAccounts()
        }
        await switcher.inspectEnvironment()
        await switcher.refreshBackground()
        if !switcher.failure && !initialization.running {
            await initialization.retry()
        }
    }

    private var managedVpnOnboardingSheet: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr("配置独立内置 VPN 隧道")).font(WatchTypography.title)
                    Text(tr("导入订阅或单节点并点击节点启用独立内置隧道后，无需安装外部 Clash / TAG 即可直接完成首次初始化。"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }
                Spacer(minLength: 12)
                Button(tr("完成并返回向导")) {
                    showingManagedVpnSheet = false
                }
                .buttonStyle(.borderedProminent)
                .tint(p.mintFill)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
            .background(p.surface)
            .overlay(alignment: .bottom) { Divider() }

            ScrollView {
                VpnNodesPage(
                    store: store.managedVpn,
                    switcher: switcher,
                    p: p,
                    channelState: store.channelState(for:),
                    vpnSupervision: store.vpnSupervision,
                    preferredInitialTab: .managed
                )
                .padding(.horizontal, 24)
                .padding(.top, 16)
                .padding(.bottom, 24)
            }
            .background(p.background)
        }
        .frame(minWidth: 960, minHeight: 640)
        .foregroundStyle(p.text)
    }

    private var isLocationBlocking: Bool {
        if switcher.currentPolicyEvaluation?.blocked.contains("location") == true { return true }
        return switcher.currentEnvironment?.rows.contains(where: {
            $0.id == "location" && $0.required && $0.state != "ok"
        }) == true
    }

    private var isBrowserLocationBlocking: Bool {
        if switcher.currentPolicyEvaluation?.blocked.contains("browser_location") == true { return true }
        return switcher.currentEnvironment?.rows.contains(where: {
            $0.id == "browser_location" && $0.required && $0.state != "ok"
        }) == true
    }

    private var isAsnBlocking: Bool {
        if switcher.currentPolicyEvaluation?.blocked.contains("asn") == true { return true }
        return switcher.currentEnvironment?.rows.contains(where: {
            $0.id == "asn" && $0.required && $0.state != "ok"
        }) == true
    }

    private var browserLocationSettingsURL: String? {
        switcher.currentPolicyEvaluation?.rows.first(where: { $0.id == "browser_location" })?.settings_url
            ?? switcher.currentEnvironment?.rows.first(where: { $0.id == "browser_location" })?.settings_url
    }

    @ViewBuilder
    private func inlinePolicyGateRemediationButtons(
        forLocation: Bool,
        forBrowserLocation: Bool,
        forAsn: Bool
    ) -> some View {
        HStack(spacing: 10) {
            if forLocation {
                Button {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                        NSWorkspace.shared.open(url)
                    }
                } label: {
                    Label(tr("前往关闭系统定位…"), systemImage: "location.slash.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
            if forBrowserLocation, let settingsURL = browserLocationSettingsURL {
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(settingsURL, forType: .string)
                    copiedBrowserGeoURL = true
                } label: {
                    Label(
                        copiedBrowserGeoURL ? "已复制浏览器定位设置地址" : "复制浏览器定位设置地址",
                        systemImage: copiedBrowserGeoURL ? "checkmark.circle.fill" : "doc.on.doc"
                    )
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            if forLocation || forBrowserLocation {
                Button(applyingGateBypass ? "正在保存并重检…" : "暂不强制定位门禁并继续") {
                    Task { await relaxLocationGatesAndRetry(relaxSystem: forLocation, relaxBrowser: forBrowserLocation) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(applyingGateBypass || switcher.busy || initialization.running)
            }
            if forAsn {
                Button(applyingGateBypass ? "正在保存并重检…" : "暂不拦截机房 ASN 并继续") {
                    Task { await relaxAsnGateAndRetry() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(applyingGateBypass || switcher.busy || initialization.running)
            }
        }
    }

    private func relaxLocationGatesAndRetry(relaxSystem: Bool, relaxBrowser: Bool) async {
        guard !applyingGateBypass else { return }
        applyingGateBypass = true
        defer { applyingGateBypass = false }
        if !switcher.matrixLoaded && !switcher.isFixture {
            await switcher.reloadPolicyMatrixFromEngine()
        }
        var patches: [MatrixCellPatchPayload] = []
        for agent in switcher.policyMatrix.agents {
            if relaxSystem,
               switcher.matrixCell(agentId: agent.agent_id, policyId: "require_system_location_off")?.applicability.isEditable == true {
                patches.append(.init(agent_id: agent.agent_id, policy_id: "require_system_location_off", value: .bool(false)))
            }
            if relaxBrowser,
               switcher.matrixCell(agentId: agent.agent_id, policyId: "require_browser_location_off")?.applicability.isEditable == true {
                patches.append(.init(agent_id: agent.agent_id, policy_id: "require_browser_location_off", value: .bool(false)))
            }
        }
        await switcher.applyMatrixCellPatches(patches)
        if !switcher.failure && !initialization.running {
            _ = await switcher.detectCurrentEnvironment()
            await initialization.retry()
        }
    }

    private func relaxAsnGateAndRetry() async {
        guard !applyingGateBypass else { return }
        applyingGateBypass = true
        defer { applyingGateBypass = false }
        if !switcher.matrixLoaded && !switcher.isFixture {
            await switcher.reloadPolicyMatrixFromEngine()
        }
        let patches = switcher.policyMatrix.agents.compactMap { agent -> MatrixCellPatchPayload? in
            guard switcher.matrixCell(agentId: agent.agent_id, policyId: "require_residential_asn")?.applicability.isEditable == true else {
                return nil
            }
            return MatrixCellPatchPayload(agent_id: agent.agent_id, policy_id: "require_residential_asn", value: .bool(false))
        }
        await switcher.applyMatrixCellPatches(patches)
        if !switcher.failure && !initialization.running {
            _ = await switcher.detectCurrentEnvironment()
            await initialization.retry()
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
                    Text(tr("DNS 需要多轮查询，请等待本轮完成。"))
                        .font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                if row.step == .accessibility && !AccessibilityPermission.trusted && (row.status == .authorization || row.status == .failed) {
                    HStack(spacing: 12) {
                        Button(tr("打开辅助功能设置")) {
                            if let request = initialization.approval, request.action == .accessibility {
                                Task { await initialization.authorize(request) }
                            } else {
                                switcher.openAgentWatchAccessibilitySettings()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.mintFill)
                        .frame(minHeight: 36)
                        Button(tr("在访达中显示")) { AccessibilityPermission.revealAppInFinder() }
                            .frame(minHeight: 36)
                        Button(tr("我已授权，重新核对")) {
                            Task {
                                if initialization.approval?.action == .accessibility {
                                    await initialization.recheckAuthorization()
                                } else {
                                    await initialization.retry()
                                }
                            }
                        }
                        .frame(minHeight: 36)
                    }.disabled(initialization.running)
                } else if row.status == .authorization, let request = initialization.approval {
                    HStack(spacing: 12) {
                        Button(tr("查看并确认…")) { showingApproval = request }.frame(minHeight: 36)
                    }.disabled(initialization.running)
                }
                if row.step == .connection && row.status == .failed {
                    HStack(spacing: 12) {
                        Button {
                            showingManagedVpnSheet = true
                        } label: {
                            Label(tr("配置独立内置 VPN…"), systemImage: "network.badge.shield.half.filled")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.accentFill)
                        .frame(minHeight: 34)
                        Button(tr("重新检查连接")) {
                            Task { await initialization.retry() }
                        }
                        .buttonStyle(.bordered)
                        .frame(minHeight: 34)
                    }
                    .disabled(initialization.running || recoveringTransaction)
                }
                if [.dns, .webrtc, .protection, .verification].contains(row.step)
                    && row.status == .failed
                    && (isLocationBlocking || isBrowserLocationBlocking || isAsnBlocking) {
                    inlinePolicyGateRemediationButtons(
                        forLocation: isLocationBlocking,
                        forBrowserLocation: isBrowserLocationBlocking,
                        forAsn: isAsnBlocking
                    )
                    .padding(.top, 2)
                }
            }
        }.padding(.horizontal, 18).padding(.vertical, row.status == .pending ? 7 : 14).accessibilityElement(children: .contain)
    }
    private var footer: some View {
        HStack(spacing: 12) {
            Button(tr("退出")) { NSApp.terminate(nil) }.frame(minHeight: 44).disabled(initialization.running)
            Button(tr("检查记录…")) { showingReport = true }.frame(minHeight: 44)
            Spacer()
            Button(tr("重新检查")) { Task { await initialization.retry() } }
                .frame(minHeight: 44).disabled(initialization.running)
            Button(tr("进入 Agent Watch")) { Task { await initialization.enter() } }
                .buttonStyle(.borderedProminent).tint(p.mintFill).frame(minHeight: 44)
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
            Text(tr("TAG 配置与独立原版保镖保持不变。"))
                .font(WatchTypography.caption).foregroundStyle(p.secondary)
            HStack(spacing: 12) {
                Button(request.action == .accessibility ? "暂不授权" : "暂不应用") {
                    if request.action == .accessibility { initialization.cancelAccessibilityWait() }
                    showingApproval = nil
                }.frame(minHeight: 44)
                if request.action == .accessibility {
                    Button(tr("在访达中显示")) { AccessibilityPermission.revealAppInFinder() }
                        .frame(minHeight: 44)
                }
                Spacer()
                Button(request.action == .accessibility ? "打开系统设置…" : request.action == .runtimeInstall ? "确认并安装" : "确认并应用") {
                    showingApproval = nil
                    Task { await initialization.authorize(request) }
                }.buttonStyle(.borderedProminent).tint(p.mintFill).frame(minHeight: 44)
            }
        }.padding(24).frame(width: 600).foregroundStyle(p.text).background(p.surface)
            .interactiveDismissDisabled(initialization.running)
    }
    private var report: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(tr("初始化检查记录")).font(WatchTypography.title)
            Text(tr("第 2 步逐轮记录自动保存到本机日志；首次失败与重试分别保留。可复制下方记录，不包含 IP、节点、账号或凭据。"))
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
                        Text(tr("已导出 \(url.lastPathComponent)：\(message)"))
                            .font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .lineLimit(2).textSelection(.enabled)
                        Spacer(minLength: 6)
                        Button(tr("在访达中显示")) { DiagnosticExportRunner.revealInFinder(url) }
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
                Button(tr("关闭")) { showingReport = false }.frame(minHeight: 44)
                Spacer()
                Button(tr("复制记录")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(initialization.diagnosticReport, forType: .string)
                }.frame(minHeight: 44)
                Button(tr("保存记录…")) {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "AgentWatch-initialization.txt"
                    if panel.runModal() == .OK, let url = panel.url {
                        do { try initialization.diagnosticReport.write(to: url, atomically: true, encoding: .utf8) }
                        catch { NSAlert(error: error).runModal() }
                    }
                }.frame(minHeight: 44)
                Button(exportingDiagnostics ? "正在导出…" : "导出完整诊断包…") { exportDiagnostics() }
                    .buttonStyle(.borderedProminent).tint(p.accentFill).frame(minHeight: 44)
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

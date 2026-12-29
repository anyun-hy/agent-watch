import AppKit
import SwiftUI

// MARK: - Installed External Browser Discovery (Cockpit-Compatible Flexible Browser Choice)

struct AntigravityExternalBrowserApp: Identifiable, Equatable {
    let id: String
    let name: String
    let bundleIdentifier: String
    let appURL: URL

    private static let candidates: [(id: String, name: String, bundleID: String)] = [
        ("chrome", "Google Chrome", "com.google.Chrome"),
        ("safari", "Safari", "com.apple.Safari"),
        ("arc", "Arc", "company.thebrowser.Browser"),
        ("edge", "Microsoft Edge", "com.microsoft.edgemac"),
        ("brave", "Brave", "com.brave.Browser"),
        ("firefox", "Firefox", "org.mozilla.firefox"),
        ("chromium", "Chromium", "org.chromium.Chromium"),
        ("vivaldi", "Vivaldi", "com.vivaldi.Vivaldi"),
        ("opera", "Opera", "com.operasoftware.Opera"),
    ]

    static func installedBrowsers() -> [AntigravityExternalBrowserApp] {
        candidates.compactMap { item in
            guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: item.bundleID) else {
                return nil
            }
            return AntigravityExternalBrowserApp(
                id: item.id,
                name: item.name,
                bundleIdentifier: item.bundleID,
                appURL: url
            )
        }
    }
}

// MARK: - Interactive Antigravity OAuth Login (via isolated `agy login --no-browser`)

@MainActor
final class AntigravityOAuthSessionController: ObservableObject {
    enum Phase: Equatable {
        case idle
        case starting
        case awaitingCode
        case verifying
        case completed(summary: String, warning: String?)
        case cancelled
        case failed(String)
    }

    @Published var phase: Phase = .idle
    @Published var mode: String = "unified"
    @Published var authURL: String = ""
    @Published var expectedEmail: String?
    @Published var browserLaunchedOK: Bool = false
    @Published var browserAlreadyRunning: Bool = false
    @Published var browserStatusMessage: String?
    @Published var browserStatusIsWarning: Bool = false
    @Published var codeInput: String = ""
    @Published var inputValidationNotice: String?
    @Published var copiedURL: Bool = false
    @Published private(set) var installedBrowsers: [AntigravityExternalBrowserApp] = []

    private final class PipeBufferBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stdout = Data()
        private var stderr = Data()

        func reset() {
            lock.lock()
            stdout.removeAll(keepingCapacity: false)
            stderr.removeAll(keepingCapacity: false)
            lock.unlock()
        }

        func appendStdoutAndTakeLines(_ chunk: Data) -> [Data] {
            var completeLines: [Data] = []
            lock.lock()
            if !chunk.isEmpty {
                stdout.append(chunk)
            }
            while let nlIndex = stdout.firstIndex(of: 0x0A) {
                let line = Data(stdout[stdout.startIndex..<nlIndex])
                stdout.removeSubrange(stdout.startIndex...nlIndex)
                if !line.isEmpty {
                    completeLines.append(line)
                }
            }
            lock.unlock()
            return completeLines
        }

        func drainAllStdoutLines(finalChunk: Data) -> [Data] {
            var lines: [Data] = []
            lock.lock()
            if !finalChunk.isEmpty {
                stdout.append(finalChunk)
            }
            while let nlIndex = stdout.firstIndex(of: 0x0A) {
                let line = Data(stdout[stdout.startIndex..<nlIndex])
                stdout.removeSubrange(stdout.startIndex...nlIndex)
                if !line.isEmpty {
                    lines.append(line)
                }
            }
            if !stdout.isEmpty {
                lines.append(stdout)
                stdout.removeAll(keepingCapacity: false)
            }
            lock.unlock()
            return lines
        }

        func appendStderr(_ chunk: Data) {
            guard !chunk.isEmpty else { return }
            lock.lock()
            if stderr.count < 16_384 {
                let keep = min(chunk.count, 16_384 - stderr.count)
                stderr.append(chunk.prefix(keep))
            }
            lock.unlock()
        }

        func readStderr() -> Data {
            lock.lock()
            let raw = stderr
            lock.unlock()
            return raw
        }
    }

    private var process: Process?
    private var stdinPipe: Pipe?
    private var stdinClosed = false
    private var stdoutPipe: Pipe?
    private var stderrPipe: Pipe?
    private let buffers = PipeBufferBox()
    private var sessionToken = UUID()
    private var copyResetTask: Task<Void, Never>?

    deinit {
        copyResetTask?.cancel()
        process?.terminate()
        stdoutPipe?.fileHandleForReading.readabilityHandler = nil
        stderrPipe?.fileHandleForReading.readabilityHandler = nil
    }

    var isBusyPhase: Bool {
        switch phase {
        case .starting, .verifying: return true
        default: return false
        }
    }

    var canChangeModeOrRefreshLink: Bool {
        switch phase {
        case .idle, .awaitingCode, .failed, .cancelled:
            return true
        case .starting, .verifying, .completed:
            return false
        }
    }

    var canSubmitCode: Bool {
        guard case .awaitingCode = phase else { return false }
        return !codeInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    func refreshInstalledBrowsers() {
        installedBrowsers = AntigravityExternalBrowserApp.installedBrowsers()
    }

    func switchMode(_ newMode: String, slot: String, store: SwitcherStore) {
        guard newMode == "unified" || newMode == "legacy" else { return }
        guard mode != newMode || canRestartOnSameMode else { return }
        mode = newMode
        start(slot: slot, store: store)
    }

    private var canRestartOnSameMode: Bool {
        switch phase {
        case .idle, .failed, .cancelled: return true
        default: return false
        }
    }

    func start(slot: String, store: SwitcherStore) {
        stopProcessOnly()
        let token = UUID()
        sessionToken = token

        phase = .starting
        authURL = ""
        expectedEmail = nil
        browserLaunchedOK = false
        browserAlreadyRunning = false
        browserStatusMessage = nil
        browserStatusIsWarning = false
        codeInput = ""
        inputValidationNotice = nil
        copiedURL = false

        buffers.reset()

        guard let engine = Bundle.main.url(forResource: "watch-engine", withExtension: nil) else {
            phase = .failed(tr("缺少 Rust 账号与环境组件，请重新构建。"))
            return
        }

        let homePath = FileManager.default.homeDirectoryForCurrentUser.path
        let task = Process()
        task.executableURL = engine
        task.arguments = [
            "account", "oauth-login", slot,
            "--product", "antigravity",
            "--mode", mode,
            "--no-browser",
            "--apply"
        ]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "\(homePath)/.local/bin:\(homePath)/.gemini/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
        env.removeValue(forKey: "BASH_ENV")
        env.removeValue(forKey: "AGENT_WATCH_DNS_REFRESH_TOKEN")
        env.removeValue(forKey: "CLAUDE_WATCH_DNS_REFRESH_TOKEN")
        env["CW_UI_LANG"] = WatchDisplayPreferences.shared.effectiveLanguage.rawValue
        task.environment = env

        let inPipe = Pipe()
        let outPipe = Pipe()
        let errPipe = Pipe()
        task.standardInput = inPipe
        task.standardOutput = outPipe
        task.standardError = errPipe

        stdinPipe = inPipe
        stdinClosed = false
        stdoutPipe = outPipe
        stderrPipe = errPipe
        process = task

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else {
                handle.readabilityHandler = nil
                return
            }
            self?.consumeStdoutChunk(chunk, token: token, store: store)
        }
        errPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else {
                handle.readabilityHandler = nil
                return
            }
            self?.buffers.appendStderr(chunk)
        }
        task.terminationHandler = { [weak self] proc in
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            let tailOut = (try? outPipe.fileHandleForReading.readToEnd()) ?? Data()
            let tailErr = (try? errPipe.fileHandleForReading.readToEnd()) ?? Data()
            Task { @MainActor [weak self] in
                guard let self, self.sessionToken == token else { return }
                self.buffers.appendStderr(tailErr)
                let remainingLines = self.buffers.drainAllStdoutLines(finalChunk: tailOut)
                for line in remainingLines {
                    self.handleEventLine(line, store: store)
                }
                self.cleanupPipes()
                self.process = nil
                switch self.phase {
                case .completed, .cancelled, .failed:
                    break
                default:
                    if proc.terminationStatus != 0 {
                        let msg = self.extractStderrMessage() ?? tr("授权登录进程已退出，请重试。")
                        self.phase = .failed(msg)
                    } else {
                        self.phase = .cancelled
                    }
                }
            }
        }

        do {
            try task.run()
        } catch {
            cleanupPipes()
            process = nil
            phase = .failed(tr("无法启动授权登录进程。"))
        }
    }

    func pasteFromClipboard() {
        guard let raw = NSPasteboard.general.string(forType: .string) else { return }
        let cleaned = Self.cleanClipboardAuthorizationText(raw)
        if !cleaned.isEmpty {
            codeInput = cleaned
            inputValidationNotice = Self.precheckAuthorizationInput(cleaned)
        }
    }

    private static func precheckAuthorizationInput(_ candidate: String) -> String? {
        let lower = candidate.lowercased()
        guard lower.hasPrefix("https://") || lower.hasPrefix("http://") else {
            return nil
        }
        guard let comps = URLComponents(string: candidate) else {
            return tr("回调链接格式无效，请点击 Google 网页中央的黑色「Copy to clipboard」按钮复制 4/0... 授权码后粘贴。")
        }
        let hasCode = comps.queryItems?.contains(where: {
            $0.name == "code" && !($0.value?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        }) ?? false
        if !hasCode {
            return tr("浏览器地址栏已隐藏授权参数，请点击 Google 网页中央的黑色「Copy to clipboard」按钮复制 4/0... 授权码后粘贴。")
        }
        return nil
    }

    private static func cleanClipboardAuthorizationText(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.contains("\n") || trimmed.contains("\r") else {
            return trimmed
        }
        let lines = trimmed
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if let urlLine = lines.first(where: {
            $0.hasPrefix("https://") || $0.hasPrefix("http://") || $0.contains("code=")
        }) {
            return urlLine
        }
        return lines.first ?? trimmed
    }

    func submitCode() {
        guard canSubmitCode else { return }
        let trimmed = Self.cleanClipboardAuthorizationText(codeInput)
        guard !trimmed.isEmpty else { return }
        if let localIssue = Self.precheckAuthorizationInput(trimmed) {
            inputValidationNotice = localIssue
            return
        }
        inputValidationNotice = nil
        guard !stdinClosed, let handle = stdinPipe?.fileHandleForWriting else {
            phase = .failed(tr("授权会话连接已断开，请重新开始。"))
            return
        }
        let payload: [String: String] = ["action": "submit", "input": trimmed]
        guard var data = try? JSONSerialization.data(withJSONObject: payload) else {
            phase = .failed(tr("授权码编码失败，请重试。"))
            return
        }
        data.append(0x0A)
        codeInput = ""
        phase = .verifying
        do {
            try handle.write(contentsOf: data)
            stdinClosed = true
            try? handle.close()
        } catch {
            phase = .failed(tr("提交授权码失败，会话可能已超时。"))
        }
    }

    func cancel() {
        if !stdinClosed, let handle = stdinPipe?.fileHandleForWriting {
            let payload: [String: String] = ["action": "cancel"]
            if var data = try? JSONSerialization.data(withJSONObject: payload) {
                data.append(0x0A)
                try? handle.write(contentsOf: data)
            }
            stdinClosed = true
            try? handle.close()
        }
        let runningTask = process
        sessionToken = UUID()
        codeInput = ""
        copyResetTask?.cancel()
        cleanupPipes()
        process = nil
        if let task = runningTask, task.isRunning {
            Task.detached {
                try? await Task.sleep(nanoseconds: 220_000_000)
                if task.isRunning {
                    task.terminate()
                }
            }
        }
        if case .completed = phase {
            return
        }
        phase = .cancelled
    }

    func copyAuthURL() {
        guard !authURL.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(authURL, forType: .string)
        copiedURL = true
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            guard !Task.isCancelled else { return }
            self?.copiedURL = false
        }
    }

    func openIsolatedBrowser(slot: String, store: SwitcherStore) {
        guard !authURL.isEmpty else { return }
        let targetURL = authURL
        Task {
            await store.launchControlledBrowser(product: .antigravity, slot: slot, url: targetURL)
            if store.failure {
                browserLaunchedOK = false
                browserStatusIsWarning = true
                browserStatusMessage = store.message.isEmpty
                    ? tr("未能自动拉起隔离浏览器，请手动复制上方链接或改用外部浏览器打开。")
                    : store.message
            } else if store.lastBrowserLaunchAlreadyRunning {
                browserLaunchedOK = true
                browserAlreadyRunning = true
                browserStatusIsWarning = true
                browserStatusMessage = tr("隔离浏览器已在运行；请点击「复制链接」并粘贴到隔离浏览器地址栏完成授权。")
            } else {
                browserLaunchedOK = true
                browserAlreadyRunning = false
                browserStatusIsWarning = false
                browserStatusMessage = store.message.isEmpty
                    ? tr("已在 PF 内核保护下拉起本槽位隔离浏览器；完成 Google 登录后请点击网页「Copy to clipboard」复制授权码粘贴到下方。")
                    : store.message
            }
        }
    }

    func openExternalBrowser(_ app: AntigravityExternalBrowserApp? = nil) {
        guard let url = validatedGoogleOAuthURL() else {
            browserStatusIsWarning = true
            browserStatusMessage = tr("授权链接无效，请点击「重新获取链接」后重试。")
            return
        }
        if let app {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.open([url], withApplicationAt: app.appURL, configuration: config) { [weak self] _, error in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if error != nil {
                        self.browserStatusIsWarning = true
                        self.browserStatusMessage = tr("未能启动 \(app.name)，请复制链接后手动粘贴到浏览器打开。")
                    } else {
                        self.browserLaunchedOK = true
                        self.browserStatusIsWarning = false
                        self.browserStatusMessage = tr("已在外部浏览器（\(app.name)）打开授权页；完成后请点击网页「Copy to clipboard」复制授权码粘贴到下方。")
                    }
                }
            }
        } else {
            if NSWorkspace.shared.open(url) {
                browserLaunchedOK = true
                browserStatusIsWarning = false
                browserStatusMessage = tr("已在系统默认外部浏览器打开授权页；完成后请点击网页「Copy to clipboard」复制授权码粘贴到下方。")
            } else {
                browserStatusIsWarning = true
                browserStatusMessage = tr("未能打开默认外部浏览器，请复制链接后手动粘贴到浏览器打开。")
            }
        }
    }

    private func validatedGoogleOAuthURL() -> URL? {
        let trimmed = authURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              url.scheme?.lowercased() == "https",
              url.host?.lowercased() == "accounts.google.com" else {
            return nil
        }
        return url
    }

    private func stopProcessOnly() {
        sessionToken = UUID()
        codeInput = ""
        copyResetTask?.cancel()
        if let task = process, task.isRunning {
            task.terminate()
        }
        cleanupPipes()
        process = nil
    }

    private func cleanupPipes() {
        stdoutPipe?.fileHandleForReading.readabilityHandler = nil
        stderrPipe?.fileHandleForReading.readabilityHandler = nil
        if !stdinClosed {
            stdinClosed = true
            try? stdinPipe?.fileHandleForWriting.close()
        }
        stdinPipe = nil
        stdoutPipe = nil
        stderrPipe = nil
    }

    private func extractStderrMessage() -> String? {
        let raw = buffers.readStderr()
        guard let text = String(data: raw, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
            !text.isEmpty else {
            return nil
        }
        return text
    }

    nonisolated private func consumeStdoutChunk(_ chunk: Data, token: UUID, store: SwitcherStore) {
        let completeLines = buffers.appendStdoutAndTakeLines(chunk)
        guard !completeLines.isEmpty else { return }
        Task { @MainActor [weak self] in
            guard let self, self.sessionToken == token else { return }
            for line in completeLines {
                self.handleEventLine(line, store: store)
            }
        }
    }

    private func handleEventLine(_ data: Data, store: SwitcherStore) {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        if let event = obj["event"] as? String {
            switch event {
            case "auth_url":
                authURL = (obj["url"] as? String) ?? ""
                expectedEmail = obj["expected_email"] as? String
                if let returnedMode = obj["mode"] as? String, !returnedMode.isEmpty {
                    mode = returnedMode
                }
                phase = .awaitingCode
            case "browser_launched":
                let ok = (obj["ok"] as? Bool) ?? false
                let already = (obj["already_running"] as? Bool) ?? false
                browserLaunchedOK = ok
                browserAlreadyRunning = already
                browserStatusIsWarning = !ok || already
                if ok {
                    if already {
                        browserStatusMessage = tr("隔离浏览器已在运行；请点击「复制链接」并粘贴到隔离浏览器地址栏完成授权。")
                    } else {
                        browserStatusMessage = (obj["message"] as? String) ?? tr("已在 PF 内核保护下拉起本槽位隔离浏览器。")
                    }
                } else {
                    browserStatusMessage = (obj["error"] as? String) ?? tr("未能自动拉起隔离浏览器，请手动复制上方链接并在隔离浏览器中打开。")
                }
            case "verifying":
                phase = .verifying
            case "completed":
                let result = obj["result"] as? [String: Any]
                if let statusObj = result?["account_status"] {
                    store.consumeAntigravityAccounts(statusObj)
                }
                let email = (result?["email"] as? String) ?? ""
                let isActive = (result?["is_active_slot"] as? Bool) ?? false
                let liveSynced = (result?["live_synced"] as? Bool) ?? false
                let warning = result?["live_sync_warning"] as? String
                let slotLabel = (result?["slot"] as? String) ?? ""
                let summary: String
                if isActive && liveSynced {
                    summary = tr("已授权 \(email) 并同步至槽位 \(slotLabel) 与本机桌面端/CLI 凭据。")
                } else {
                    summary = tr("已加密授权并存入槽位 \(slotLabel)（\(email)）。")
                }
                phase = .completed(summary: summary, warning: warning)
            case "cancelled":
                phase = .cancelled
            case "error":
                let msg = (obj["message"] as? String) ?? tr("授权登录未完成，请重试。")
                phase = .failed(msg)
            default:
                break
            }
            return
        }

        // Handle top-level CLI / engine JSON error envelopes (`{"status":"error","message":...}`).
        if (obj["status"] as? String) == "error" {
            let msg = (obj["message"] as? String) ?? tr("授权登录未完成，请重试。")
            phase = .failed(msg)
        }
    }
}

struct AntigravityOAuthSheet: View {
    let slot: AntigravitySlotCardItem
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @StateObject private var controller = AntigravityOAuthSessionController()
    @FocusState private var codeFieldFocused: Bool

    private var titleText: String {
        slot.stored ? tr("槽位 \(slot.slot) · 重新授权") : tr("槽位 \(slot.slot) · Google 授权登录")
    }

    private var modeBinding: Binding<String> {
        Binding(
            get: { controller.mode },
            set: { newMode in
                controller.switchMode(newMode, slot: slot.slot, store: store)
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack(spacing: 10) {
                BrandLogo(brand: .antigravity, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text(titleText)
                        .font(WatchTypography.section)
                    Text(tr("生成专属 Google 授权链接：可任选本槽位隔离浏览器、外部已登录浏览器或复制链接打开，完成后粘贴授权码即可入槽。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
            }

            HStack(spacing: 10) {
                Text(tr("登录模式"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.secondary)
                Picker("", selection: modeBinding) {
                    Text(tr("统一模式 (推荐)")).tag("unified")
                    Text(tr("传统模式 (兼容)")).tag("legacy")
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 280)
                .disabled(!controller.canChangeModeOrRefreshLink)
                Spacer()
                if controller.canChangeModeOrRefreshLink {
                    Button {
                        controller.start(slot: slot.slot, store: store)
                    } label: {
                        Label(
                            tr(controller.phase == .idle ? "开始授权" : "重新获取链接"),
                            systemImage: "arrow.clockwise"
                        )
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            if controller.mode == "legacy" {
                HStack(spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11.5))
                        .foregroundStyle(p.amber)
                    Text(tr("传统兼容模式签发的旧版令牌在 Antigravity 2.43.0+ 桌面端可能于运行 3 分钟后被强制下线；日常账号强烈推荐使用「统一模式」。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.amber)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(p.amber.opacity(p.dark ? 0.12 : 0.08), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if let expected = controller.expectedEmail, !expected.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(p.mint)
                    Text(tr("仅接受校验邮箱：\(expected)（防止误登覆盖原槽位）"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
            }

            phaseContent

            HStack {
                if case .completed = controller.phase {
                    Spacer()
                    Button(tr("完成")) {
                        onClose()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.accentFill)
                } else {
                    Button(tr("取消")) {
                        controller.cancel()
                        onClose()
                    }
                    .buttonStyle(.bordered)
                    Spacer()
                    if case .failed = controller.phase, controller.mode == "unified" {
                        Button(tr("切换传统模式重试")) {
                            controller.switchMode("legacy", slot: slot.slot, store: store)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.regular)
                    }
                    if case .awaitingCode = controller.phase {
                        Button(tr("提交授权码")) {
                            controller.submitCode()
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.blue)
                        .disabled(!controller.canSubmitCode)
                    }
                }
            }
        }
        .padding(18)
        .frame(width: 600)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            controller.refreshInstalledBrowsers()
            controller.mode = "unified"
            controller.start(slot: slot.slot, store: store)
        }
        .onDisappear {
            controller.cancel()
        }
    }

    @ViewBuilder
    private var phaseContent: some View {
        switch controller.phase {
        case .idle:
            EmptyView()
        case .starting:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(tr("正在核验环境门禁、检查 agy 版本并生成 Google 授权链接…"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border, lineWidth: 0.6))
        case .awaitingCode:
            VStack(alignment: .leading, spacing: 11) {
                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        Text(tr("1. 打开 Google 授权链接（任选一种方式）"))
                            .font(WatchTypography.captionStrong)
                            .foregroundStyle(p.text)
                        Spacer()
                    }

                    HStack(spacing: 8) {
                        Text(controller.authURL)
                            .font(WatchTypography.monoSmall)
                            .foregroundStyle(p.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(p.elevated, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).strokeBorder(p.border, lineWidth: 0.6))

                        Button {
                            controller.copyAuthURL()
                        } label: {
                            Label(
                                tr(controller.copiedURL ? "已复制" : "复制链接"),
                                systemImage: controller.copiedURL ? "checkmark" : "doc.on.doc"
                            )
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    HStack(spacing: 8) {
                        Button {
                            controller.openIsolatedBrowser(slot: slot.slot, store: store)
                        } label: {
                            Label(tr("隔离浏览器打开"), systemImage: "shield.lefthalf.filled")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(p.blue)
                        .controlSize(.small)
                        .help(tr("在本槽位专属独立 Cookie 隔离 Chromium 浏览器中打开授权页"))

                        Menu {
                            Button {
                                controller.openExternalBrowser(nil)
                            } label: {
                                Label(tr("系统默认浏览器"), systemImage: "globe")
                            }
                            if !controller.installedBrowsers.isEmpty {
                                Divider()
                                ForEach(controller.installedBrowsers) { browser in
                                    Button(browser.name) {
                                        controller.openExternalBrowser(browser)
                                    }
                                }
                            }
                        } label: {
                            Label(tr("外部浏览器打开"), systemImage: "safari")
                        } primaryAction: {
                            controller.openExternalBrowser(nil)
                        }
                        .controlSize(.small)
                        .fixedSize()
                        .help(tr("点击直接用默认外部浏览器打开，或点右侧箭头指定已安装的浏览器"))

                        Spacer(minLength: 0)
                    }
                }
                .padding(12)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(p.border, lineWidth: 0.6))

                if let browserMsg = controller.browserStatusMessage, !browserMsg.isEmpty {
                    InlineNotice(
                        title: controller.browserStatusIsWarning ? "浏览器打开提示" : "已打开授权页",
                        detail: browserMsg,
                        symbol: controller.browserStatusIsWarning ? "exclamationmark.triangle" : "checkmark.circle",
                        tint: controller.browserStatusIsWarning ? p.amber : p.mint,
                        p: p
                    )
                }

                VStack(alignment: .leading, spacing: 7) {
                    Text(tr("2. 点击网页「Copy to clipboard」并粘贴授权码"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.text)
                    HStack(spacing: 8) {
                        TextField(
                            tr("点击 Google 授权完成页的 Copy to clipboard 后粘贴 4/0... 授权码（按回车提交）"),
                            text: $controller.codeInput
                        )
                        .textFieldStyle(.roundedBorder)
                        .font(WatchTypography.monoSmall)
                        .focused($codeFieldFocused)
                        .onChange(of: controller.codeInput) { _, newValue in
                            let cleaned = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                            if cleaned.isEmpty || (!cleaned.lowercased().hasPrefix("http://") && !cleaned.lowercased().hasPrefix("https://")) {
                                controller.inputValidationNotice = nil
                            }
                        }
                        .onSubmit { controller.submitCode() }

                        Button {
                            controller.pasteFromClipboard()
                            codeFieldFocused = true
                        } label: {
                            Label(tr("粘贴"), systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help(tr("从系统剪贴板粘贴授权码"))
                    }
                    if let notice = controller.inputValidationNotice, !notice.isEmpty {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(p.amber)
                            Text(notice)
                                .font(WatchTypography.small)
                                .foregroundStyle(p.amber)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.top, 2)
                    }
                }
                .padding(12)
                .background(p.surface, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(p.border, lineWidth: 0.6))
            }
        case .verifying:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(tr("正在通过加密隧道换取令牌、校验邮箱并加密入槽…"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.elevated, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border, lineWidth: 0.6))
        case .completed(let summary, let warning):
            VStack(alignment: .leading, spacing: 8) {
                InlineNotice(
                    title: "授权完成",
                    detail: summary,
                    symbol: "checkmark.circle",
                    tint: p.mint,
                    p: p
                )
                if let warning, !warning.isEmpty {
                    InlineNotice(
                        title: "本机凭据暂未同步",
                        detail: warning,
                        symbol: "exclamationmark.triangle",
                        tint: p.amber,
                        p: p
                    )
                }
            }
        case .cancelled:
            InlineNotice(
                title: "已取消",
                detail: "已终止隔离登录会话并清理临时目录。",
                symbol: "xmark.circle",
                tint: p.secondary,
                p: p
            )
        case .failed(let msg):
            InlineNotice(
                title: "授权未完成",
                detail: msg,
                symbol: "exclamationmark.triangle",
                tint: p.red,
                p: p
            )
        }
    }
}

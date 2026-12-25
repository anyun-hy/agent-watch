import AppKit
import SwiftUI

// MARK: - Interactive Antigravity OAuth Login (via isolated `agy login --no-browser` + Seatbelt browser)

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
    @Published var codeInput: String = ""
    @Published var copiedURL: Bool = false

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
            stdout.append(chunk)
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

        func takeRemainingStdout() -> Data {
            lock.lock()
            let tail = stdout
            stdout.removeAll(keepingCapacity: false)
            lock.unlock()
            return tail
        }

        func appendStderr(_ chunk: Data) {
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
    private var stdoutPipe: Pipe?
    private var stderrPipe: Pipe?
    private let buffers = PipeBufferBox()
    private var sessionToken = UUID()

    deinit {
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

    var canStartOrRestart: Bool {
        switch phase {
        case .idle, .failed, .cancelled: return true
        default: return false
        }
    }

    var canSubmitCode: Bool {
        guard case .awaitingCode = phase else { return false }
        return !codeInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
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
        codeInput = ""
        copiedURL = false

        buffers.reset()

        guard let engine = Bundle.main.url(forResource: "watch-engine", withExtension: nil) else {
            phase = .failed(tr("缺少 Rust 账号与环境组件，请重新构建。"))
            return
        }

        let task = Process()
        task.executableURL = engine
        task.arguments = [
            "account", "oauth-login", slot,
            "--product", "antigravity",
            "--mode", mode,
            "--apply"
        ]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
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
            Task { @MainActor [weak self] in
                guard let self, self.sessionToken == token else { return }
                self.flushRemainingStdout(token: token, store: store)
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

    func submitCode() {
        guard canSubmitCode else { return }
        let trimmed = codeInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let handle = stdinPipe?.fileHandleForWriting else {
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
            try? handle.close()
        } catch {
            phase = .failed(tr("提交授权码失败，会话可能已超时。"))
        }
    }

    func cancel() {
        if let handle = stdinPipe?.fileHandleForWriting {
            let payload: [String: String] = ["action": "cancel"]
            if var data = try? JSONSerialization.data(withJSONObject: payload) {
                data.append(0x0A)
                try? handle.write(contentsOf: data)
            }
            try? handle.close()
        }
        stopProcessOnly()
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
    }

    func reopenIsolatedBrowser(slot: String, store: SwitcherStore) {
        let targetURL = authURL.isEmpty ? nil : authURL
        Task {
            await store.launchControlledBrowser(product: .antigravity, slot: slot, url: targetURL)
        }
    }

    private func stopProcessOnly() {
        sessionToken = UUID()
        codeInput = ""
        if let task = process, task.isRunning {
            task.terminate()
        }
        cleanupPipes()
        process = nil
    }

    private func cleanupPipes() {
        stdoutPipe?.fileHandleForReading.readabilityHandler = nil
        stderrPipe?.fileHandleForReading.readabilityHandler = nil
        try? stdinPipe?.fileHandleForWriting.close()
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

    private func flushRemainingStdout(token: UUID, store: SwitcherStore) {
        let tail = buffers.takeRemainingStdout()
        guard !tail.isEmpty, sessionToken == token else { return }
        handleEventLine(tail, store: store)
    }

    private func handleEventLine(_ data: Data, store: SwitcherStore) {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let event = obj["event"] as? String else {
            return
        }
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
            if ok {
                if already {
                    browserStatusMessage = tr("隔离浏览器已在运行；请点击「复制链接」并粘贴到隔离浏览器地址栏完成授权。")
                } else {
                    browserStatusMessage = (obj["message"] as? String) ?? tr("已通过受控网关拉起本槽位隔离浏览器。")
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
    }
}

struct AntigravityOAuthSheet: View {
    let slot: AntigravitySlotCardItem
    @ObservedObject var store: SwitcherStore
    let p: Palette
    let onClose: () -> Void

    @StateObject private var controller = AntigravityOAuthSessionController()

    private var titleText: String {
        slot.stored ? tr("槽位 \(slot.slot) · 重新授权") : tr("槽位 \(slot.slot) · Google 授权登录")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack(spacing: 10) {
                BrandLogo(brand: .antigravity, size: 22)
                VStack(alignment: .leading, spacing: 2) {
                    Text(titleText)
                        .font(WatchTypography.section)
                    Text(tr("经受控网关启动隔离 agy 登录，并自动在本槽位 Seatbelt 隔离浏览器打开 Google 授权页。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
            }

            HStack(spacing: 10) {
                Text(tr("登录模式"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.secondary)
                Picker("", selection: $controller.mode) {
                    Text(tr("统一模式 (unified)")).tag("unified")
                    Text(tr("传统模式 (legacy)")).tag("legacy")
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 280)
                .disabled(!controller.canStartOrRestart)
                Spacer()
                if controller.canStartOrRestart {
                    Button(tr(controller.phase == .idle ? "开始授权" : "重新获取链接")) {
                        controller.start(slot: slot.slot, store: store)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            if let expected = controller.expectedEmail, !expected.isEmpty {
                Text(tr("仅接受校验邮箱：\(expected)（防止误登覆盖原槽位）"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }

            phaseContent

            HStack {
                if case .completed = controller.phase {
                    Spacer()
                    Button(tr("完成")) {
                        onClose()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(p.blue)
                } else {
                    Button(tr("取消")) {
                        controller.cancel()
                        onClose()
                    }
                    .buttonStyle(.bordered)
                    Spacer()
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
        .frame(width: 560)
        .background(p.background)
        .foregroundStyle(p.text)
        .onAppear {
            // Always default to unified OAuth because Antigravity 2.43.0 forcibly signs out legacy personal tokens.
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
                Text(tr("正在核验环境门禁、检查 agy 版本并获取 Google 授权链接…"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))
        case .awaitingCode:
            VStack(alignment: .leading, spacing: 10) {
                if let browserMsg = controller.browserStatusMessage, !browserMsg.isEmpty {
                    InlineNotice(
                        title: controller.browserLaunchedOK
                            ? (controller.browserAlreadyRunning ? "隔离浏览器已在运行" : "已拉起隔离浏览器")
                            : "请手动打开链接",
                        detail: browserMsg,
                        symbol: controller.browserLaunchedOK && !controller.browserAlreadyRunning
                            ? "checkmark.shield"
                            : "exclamationmark.triangle",
                        tint: controller.browserLaunchedOK && !controller.browserAlreadyRunning ? p.mint : p.amber,
                        p: p
                    )
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text(tr("授权链接"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.secondary)
                    HStack(spacing: 8) {
                        Text(controller.authURL)
                            .font(WatchTypography.monoSmall)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(p.elevated, in: RoundedRectangle(cornerRadius: 6))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))

                        Button(tr(controller.copiedURL ? "已复制" : "复制链接")) {
                            controller.copyAuthURL()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button(tr("打开隔离浏览器")) {
                            controller.reopenIsolatedBrowser(slot: slot.slot, store: store)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text(tr("授权码或回调 URL"))
                        .font(WatchTypography.captionStrong)
                        .foregroundStyle(p.secondary)
                    TextField(tr("在隔离浏览器完成 Google 登录后，粘贴授权码或完整回调链接"), text: $controller.codeInput)
                        .textFieldStyle(.roundedBorder)
                        .font(WatchTypography.monoSmall)
                        .onSubmit { controller.submitCode() }
                }
            }
        case .verifying:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(tr("正在通过受控网关换取令牌、校验邮箱并加密入槽…"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))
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

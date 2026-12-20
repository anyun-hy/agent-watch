import SwiftUI

enum GraphLaunchTarget: Equatable {
    case claude, chatgpt

    init(product: MonitoredProduct) {
        self = product == .claude ? .claude : .chatgpt
    }
    func hasRunningDesktop(in presence: WorkspaceDesktopPresence) -> Bool {
        self == .claude ? presence.contains(bundle: "com.anthropic.claudefordesktop") : presence.containsChatGPT()
    }
    var title: String { self == .claude ? "Claude" : "ChatGPT" }
    var arguments: [String] {
        self == .claude ? ["launch", "--apply"] : ["launch", "--target", "chatgpt-desktop", "--apply"]
    }
    func hasRunningDesktop(in processes: [WatchedProcess]) -> Bool {
        processes.contains { process in
            self == .claude
                ? process.kind == "desktop-main"
                : ["chatgpt-desktop-main", "openai-desktop-main"].contains(process.kind)
        }
    }
    /// A launch is only impossible when the backend cannot represent the target
    /// at all. This never depends on the (per-page) environment check, so it can
    /// gate the button without making it look stuck.
    @MainActor func capabilityBlockReason(store: SwitcherStore) -> String? {
        if self == .chatgpt && !store.isFixture {
            guard case .rustCandidate? = BundledBackendVariant.current() else {
                return "当前后台不支持从此处启动 ChatGPT。"
            }
        }
        return nil
    }
    /// The full pre-launch verification. This runs when the user actually taps
    /// launch (and is re-checked inside `launch`), so the environment/session
    /// prerequisites never gray out the button on a page that cannot satisfy
    /// them — they only surface as a clear result on the launch attempt.
    @MainActor func blockReason(store: SwitcherStore, at now: Date) -> String? {
        if let reason = capabilityBlockReason(store: store) { return reason }
        if let reason = store.graphLaunchBlockReason(for: self == .claude ? .claude : .openAI, at: now) { return reason }
        if self == .claude {
            guard let evidence = store.sessionDisplayEvidence,
                  evidence.backendReady, !evidence.isStale(at: now.timeIntervalSince1970) else {
                return "后台保护状态尚未确认，请查看后台保护。"
            }
            guard ["idle", "missing"].contains(evidence.session.state), evidence.session.phase != "locked" else {
                return "Claude 会话状态尚未就绪，请查看后台保护。"
            }
        }
        return nil
    }
}

struct GraphLaunchButton: View {
    let product: MonitoredProduct
    @ObservedObject var monitor: MonitorStore
    @ObservedObject var switcher: SwitcherStore
    @ObservedObject var processControl: AIProcessControl
    let p: Palette
    @State private var preflightRequest: CockpitLaunchRequest?
    @State private var fastLaunching = false

    var body: some View {
        Group {
            let target = GraphLaunchTarget(product: product)
            let reason = buttonBlockReason(for: target, at: monitor.now)
            let isBusy = switcher.busy || fastLaunching
            let isEnabled = reason == nil && !isBusy && !processControl.busy
            Button {
                triggerLaunch(target: target)
            } label: {
                HStack(spacing: 6) {
                    if isBusy {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "play.fill")
                    }
                    Text(tr(isBusy ? "正在启动…" : "受控启动 \(target.title)"))
                }
                .font(WatchTypography.caption.weight(.medium)).padding(.horizontal, 12).frame(height: 32)
                .foregroundStyle(isEnabled ? (p.dark ? Color.black : Color.white) : p.secondary)
                .background(isEnabled ? p.mint : p.elevated, in: RoundedRectangle(cornerRadius: 8))
            }
            .buttonStyle(.plain)
            .disabled(!isEnabled)
            .help(reason ?? "环境与守护未变时免弹窗直通受控启动；若上下文变更或存在风险则自动开启安全预检。")
            .accessibilityHint(reason ?? "网络上下文未变时直通受控启动，必要时自动打开安全预检单。")
        }
        .sheet(item: $preflightRequest) { req in
            MandatoryLaunchPreflightSheet(
                request: req,
                store: switcher,
                monitor: monitor,
                p: p,
                onCompleted: { preflightRequest = nil },
                onCancel: { preflightRequest = nil }
            )
            .watchDisplayEnvironment()
        }
    }

    @MainActor
    private func triggerLaunch(target: GraphLaunchTarget) {
        guard !fastLaunching, !switcher.busy, !processControl.busy else { return }
        if monitor.unmanagedPids(for: product).isEmpty,
           switcher.canFastPathControlledLaunch(product: product, targetSlot: nil, monitor: monitor) {
            Task { @MainActor in
                guard !fastLaunching, !switcher.busy else { return }
                fastLaunching = true
                defer { fastLaunching = false }
                switcher.dismissMessage()
                await switcher.perform(target.arguments)
                if switcher.failure {
                    preflightRequest = .desktop(product)
                } else {
                    monitor.refresh(manual: true)
                }
            }
        } else {
            preflightRequest = .desktop(product)
        }
    }

    @MainActor
    private func buttonBlockReason(for target: GraphLaunchTarget, at now: Date) -> String? {
        if processControl.busy { return "正在核对或关闭进程，请稍后再启动。" }
        if let reason = target.capabilityBlockReason(store: switcher) { return reason }
        let running: Bool
        if let presence = monitor.desktopPresence {
            running = target.hasRunningDesktop(in: presence)
        } else {
            let sampleTime = switcher.isFixture ? monitor.now : now
            running = monitor.error == nil && monitor.snapshot.map { snapshot in
                snapshot.health.state == "running" && MonitorSnapshotTiming.isCurrent(capturedAt: snapshot.capturedAt, now: sampleTime.timeIntervalSince1970) && target.hasRunningDesktop(in: snapshot.processes)
            } == true
        }
        if running { return "\(target.title) 已在运行；保护范围请以通道回执为准。" }
        return nil
    }
}


import SwiftUI

enum GraphLaunchTarget: Equatable {
    case claude, chatgpt, antigravity

    init(product: MonitoredProduct) {
        switch product {
        case .claude: self = .claude
        case .openAI: self = .chatgpt
        case .antigravity: self = .antigravity
        }
    }
    func hasRunningDesktop(in presence: WorkspaceDesktopPresence) -> Bool {
        switch self {
        case .claude: return presence.contains(bundle: "com.anthropic.claudefordesktop")
        case .chatgpt: return presence.containsChatGPT()
        case .antigravity: return presence.containsAntigravity()
        }
    }
    var title: String {
        switch self {
        case .claude: return "Claude"
        case .chatgpt: return "ChatGPT"
        case .antigravity: return "Antigravity"
        }
    }
    var arguments: [String] {
        switch self {
        case .claude: return ["launch", "--apply"]
        case .chatgpt: return ["launch", "--target", "chatgpt-desktop", "--apply"]
        case .antigravity: return ["launch", "--target", "antigravity-desktop", "--apply"]
        }
    }
    func hasRunningDesktop(in processes: [WatchedProcess]) -> Bool {
        processes.contains { process in
            switch self {
            case .claude:
                return process.kind == "desktop-main"
            case .chatgpt:
                return ["chatgpt-desktop-main", "openai-desktop-main", "codex-desktop-main"].contains(process.kind)
            case .antigravity:
                return ["antigravity-desktop-main", "antigravity-ide-desktop-main"].contains(process.kind)
            }
        }
    }
    /// A launch is only impossible when the backend cannot represent the target
    /// at all. This never depends on the (per-page) environment check, so it can
    /// gate the button without making it look stuck.
    @MainActor func capabilityBlockReason(store: SwitcherStore) -> String? {
        if self != .claude && !store.isFixture {
            guard case .rustCandidate? = BundledBackendVariant.current() else {
                return "当前后台不支持从此处启动 \(title)。"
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
        let product: MonitoredProduct = self == .claude ? .claude : (self == .antigravity ? .antigravity : .openAI)
        if let reason = store.graphLaunchBlockReason(for: product, at: now) { return reason }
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

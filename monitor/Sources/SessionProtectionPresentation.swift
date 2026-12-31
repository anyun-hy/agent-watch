import SwiftUI

/// Shared display evidence. This never changes a session, a gate or a protection decision.
struct SessionProtectionEvidence {
    let session: SessionGuardStatus
    let observedAt: Double
    let backendReady: Bool
    var product: MonitoredProduct = .claude
    var readError: String = ""
    var backendPendingTitle: String? = nil
    var backendPendingDetail: String? = nil

    static func fromBackground(_ receipt: BackgroundServiceReceipt, product: MonitoredProduct = .claude, error: String = "") -> Self? {
        let sessionOpt: SessionGuardStatus?
        switch product {
        case .claude: sessionOpt = receipt.session_guard
        case .openAI: sessionOpt = receipt.openai_session_guard
        case .antigravity: sessionOpt = receipt.antigravity_session_guard
        }
        guard let session = sessionOpt else { return nil }
        let guardService = receipt.services.first(where: { $0.id == "guard" })
        let backendReady = receipt.protection_ready ?? ((receipt.guard_backend_healthy ?? receipt.backend_healthy) &&
            guardService?.healthy == true)
        let backendAlive = (receipt.backend_alive ?? receipt.guard_backend_healthy) == true
        let rawDetail = guardService?.detail.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isGuardPaused = guardService?.state == "inactive" || guardService?.desired == false
        let pendingTitle: String? = isGuardPaused
            ? "后台守护已暂停"
            : ((!backendReady && backendAlive && guardService?.state == "pending")
                ? "运行中 · 保护待核验"
                : nil)
        let pendingDetail: String? = !backendReady
            ? (isGuardPaused
                ? "自动守护与 PF 内核网络锁当前已暂停；重新开启守护后恢复实时断流保护。"
                : (rawDetail.isEmpty ? (pendingTitle != nil ? "保护后台运行中，正在等待有效保护证据" : nil) : rawDetail))
            : nil
        return .init(
            session: session,
            observedAt: (session.state == "idle" || session.state == "missing" || session.state == "pending" || session.state == "unmanaged" || session.phase == "ended") ? receipt.observed_at : (session.sampled_at ?? 0),
            backendReady: backendReady,
            product: product,
            readError: error,
            backendPendingTitle: pendingTitle,
            backendPendingDetail: pendingDetail
        )
    }

    func isStale(at now: Double) -> Bool {
        let age = now - observedAt
        let activeExpired = session.state == "safe" && (session.valid_until.map { !$0.isFinite || now > $0 } ?? true)
        return !readError.isEmpty || !age.isFinite || age < 0 || age > 35 || activeExpired
    }
    func presentation(at now: Double) -> SessionProtectionPresentation {
        if !readError.isEmpty && session.state != "risk" && session.state != "locked" && session.phase != "locked" {
            return .init(title: "保护状态读取失败", detail: "保留上次记录：" + readError, symbol: "exclamationmark.triangle", tone: "warning")
        }
        return .make(
            session,
            product: product,
            stale: isStale(at: now),
            backendReady: backendReady,
            backendUnavailableTitle: backendPendingTitle,
            backendUnavailableDetail: backendPendingDetail
        )
    }
}

struct SessionProtectionPresentation {
    let title, detail, symbol, tone: String
    static let idleTitle = "后台保护待命"
    static let idleDetail = "后台保护待命，无需操作；下次使用时通过受控启动执行完整校验。"
    static let loading = Self(title: "正在读取保护状态", detail: "正在读取后台检测结果。", symbol: "clock", tone: "info")
    /// A failed read with no receipt is not a pending/safe observation.
    /// The baseline and guard panels use this same neutral failure verdict.
    static func unavailable(error: String) -> Self {
        guard !error.isEmpty else { return loading }
        return .init(title: "保护状态读取失败", detail: error,
                     symbol: "exclamationmark.triangle", tone: "warning")
    }

    static func make(
        _ session: SessionGuardStatus,
        product: MonitoredProduct = .claude,
        stale: Bool = false,
        backendReady: Bool = true,
        backendUnavailableTitle: String? = nil,
        backendUnavailableDetail: String? = nil
    ) -> Self {
        let appName = product.title
        let launchName = product == .claude ? "Claude" : (product == .antigravity ? "Antigravity" : "ChatGPT")
        if session.state == "risk" || session.state == "locked" || session.phase == "locked" {
            let stop = session.stop_state == "confirmed" ? "\(appName) 已确认退出。" : (session.stop_state == "failed" ? "退出失败（\(session.stop_error ?? "未知错误")），待后台重试。" : "正在等待退出确认。")
            return .init(title: "会话保护已触发",
                         detail: (session.reason?.detail ?? "保护检测命中阻断条件。") + " " + stop,
                         symbol: "pause.circle", tone: "danger")
        }
        if stale {
            return .init(title: "正在更新保护状态", detail: "显示的是上次记录，正在等待新的后台检测结果。",
                         symbol: "clock", tone: "info")
        }
        if !backendReady {
            return .init(
                title: backendUnavailableTitle ?? "保护后台不可用",
                detail: backendUnavailableDetail ?? "尚未取得有效保护心跳或保护未启用；具体原因见“后台保护”。",
                symbol: "exclamationmark.shield",
                tone: "warning"
            )
        }
        switch session.state {
        case "idle":
            let detail = product == .claude
                ? idleDetail
                : "后台保护待命，无需操作。\(appName) 已关闭；下次使用时通过受控启动执行完整校验。"
            return .init(title: idleTitle, detail: detail, symbol: "shield", tone: "info")
        case "safe":
            if ["egress_unconfirmed", "risk_evidence_missing", "risk_evidence_unavailable"].contains(session.reason?.code ?? "") {
                return .init(title: "本轮保护检测未完成", detail: session.reason?.detail ?? "正在重试采样。",
                             symbol: "clock", tone: "info")
            }
            return .init(title: "保护运行中", detail: "会话基准与当前出口已核对。", symbol: "checkmark.shield", tone: "success")
        case "pending":
            if session.phase == "rechecking" {
                return .init(title: "正在复核新进程", detail: "旧会话已结束，正在重新核验 \(appName) 身份和网络；出口保护继续运行。", symbol: "clock", tone: "info")
            }
            return .init(title: "正在建立受控会话", detail: "正在绑定 \(appName) 启动进程，完成后自动更新。", symbol: "clock", tone: "info")
        case "missing":
            return .init(title: "等待受控启动", detail: "使用“启动 \(launchName)”受控启动时自动建立会话，无需手动配置。", symbol: "shield", tone: "info")
        case "unmanaged":
            return .init(
                title: "进程待纳入 PF 保护作用域",
                detail: session.reason?.detail ?? "检测到尚未纳入 PF 内核双死锁保护作用域的 \(appName) 进程；请检查特权守护与 PF 内核锚点状态。",
                symbol: "exclamationmark.shield",
                tone: "warning"
            )
        default:
            return .init(title: "本轮保护检测未完成", detail: session.reason?.detail ?? "尚未取得有效的本轮保护检测结果，正在等待下一轮采样。",
                         symbol: "clock", tone: "info")
        }
    }
}

/// The same read-only status presentation is used wherever the session appears.
struct SessionProtectionStatusView: View {
    let value: SessionProtectionPresentation
    let p: Palette
    private var tint: Color {
        value.tone == "danger" ? p.red : value.tone == "warning" ? p.amber :
            (value.tone == "success" || value.title == SessionProtectionPresentation.idleTitle) ? p.color(0x4ADE80, 0x087D36) : p.secondary
    }
    var body: some View {
        InlineNotice(title: value.title, detail: value.detail, symbol: value.symbol,
                     tint: tint, p: p, iconSize: 24, iconWidth: 32, iconWeight: .medium)
    }
}

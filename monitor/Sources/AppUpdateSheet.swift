import AppKit
import SwiftUI

struct AppUpdateCenterSheet: View {
    @ObservedObject var store: MonitorStore
    @ObservedObject private var displayPrefs = WatchDisplayPreferences.shared
    let p: Palette

    private var status: UpdateStatusReceipt? { store.switcher.updateStatus }
    private var progress: UpdateProgressModel? { store.updateProgress }
    private var isReadyToRestart: Bool { store.isUpdateReadyToRestart }
    private var isLocked: Bool { store.installingUpdate || store.restartingForUpdate || store.quittingClientsForUpdate }

    private var currentVersionText: String {
        if let cur = status?.currentVersionLabel, !cur.isEmpty {
            return cur
        }
        let info = Bundle.main.infoDictionary
        let short = (info?["CFBundleShortVersionString"] as? String) ?? ""
        let build = (info?["CFBundleVersion"] as? String) ?? ""
        if !short.isEmpty && !build.isEmpty {
            return "v\(short) (Build \(build))"
        }
        return short.isEmpty ? tr("当前已安装版本") : "v\(short)"
    }

    private var targetVersionText: String {
        let lbl = status?.versionLabel ?? ""
        return lbl.isEmpty ? tr("最新验签版本") : lbl
    }

    private var noteLines: [String] {
        guard let raw = status?.release_notes?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return [
                tr("通过固定 RSA-2048 发布公钥完成离线清单与整包 SHA-256 签名核验"),
                tr("同步升级前端原生监控界面、Rust 权威守护进程与 XNU PF 内核特权守护组件"),
                tr("完整保留已登录的 Claude / ChatGPT 多账号槽位、专属 IP 通行证与内置 VPN 订阅")
            ]
        }
        return raw
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private var activeStageIndex: Int {
        if store.restartingForUpdate || store.quittingClientsForUpdate { return 3 }
        if isReadyToRestart { return 3 }
        switch progress?.phase {
        case "checking": return 0
        case "downloading": return 1
        case "verifying": return 2
        case "ready_to_restart": return 3
        case "installing", "relaunching": return 3
        default: return -1
        }
    }

    private var progressPercent: Double {
        if isReadyToRestart || store.restartingForUpdate || store.quittingClientsForUpdate { return 100.0 }
        return Double(min(max(progress?.percent ?? 0, 0), 100))
    }

    private var byteProgressLabel: String? {
        let dl = progress?.downloaded_bytes ?? (isReadyToRestart ? status?.archive_size : nil)
        guard let dlVal = dl, dlVal > 0 else { return nil }
        let dlMB = Double(dlVal) / (1024.0 * 1024.0)
        if let total = progress?.total_bytes ?? status?.archive_size, total > 0 {
            let totalMB = Double(total) / (1024.0 * 1024.0)
            return String(format: "%.1f MB / %.1f MB", dlMB, totalMB)
        }
        return tr(String(format: "已下载 %.1f MB", dlMB))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Header
            HStack(alignment: .center, spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12)
                        .fill((isReadyToRestart ? p.mint : p.blue).opacity(0.12))
                        .frame(width: 44, height: 44)
                    AnyunApexMark(size: 24, color: p.mint, ribbonColor: p.blue)
                }
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(tr("Agent Watch 版本升级中心"))
                            .font(WatchTypography.pageTitle)
                            .foregroundStyle(p.text)
                        Badge(
                            text: isReadyToRestart ? "已校验就绪 · 待重启" : "RSA-SHA256 验签源",
                            color: p.mint
                        )
                        if let sizeLabel = status?.archiveSizeLabel {
                            Badge(text: sizeLabel, color: p.blue)
                        }
                    }
                    HStack(spacing: 6) {
                        Text(currentVersionText)
                            .font(WatchTypography.mono)
                            .foregroundStyle(p.secondary)
                        Image(systemName: "arrow.right")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(p.blue)
                        Text(targetVersionText)
                            .font(WatchTypography.mono.weight(.semibold))
                            .foregroundStyle(p.blue)
                    }
                }
                Spacer(minLength: 8)
                Button {
                    Task { await store.checkForUpdates() }
                } label: {
                    HStack(spacing: 5) {
                        if store.checkingForUpdate {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        Text(tr("检查更新"))
                            .font(WatchTypography.small.weight(.medium))
                    }
                    .padding(.horizontal, 10)
                    .frame(height: 28)
                    .foregroundStyle(p.text)
                    .background(p.controlFill, in: Capsule())
                }
                .buttonStyle(WatchPressButtonStyle())
                .disabled(isLocked || store.checkingForUpdate || store.switcher.busy || store.switcher.isFixture)
            }

            Divider().overlay(p.border)

            // Release Notes Section
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label(tr("本次更新内容"), systemImage: "sparkles")
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(p.text)
                    Spacer()
                    if status?.release_notes == nil {
                        Text(tr("标准安全升级包"))
                            .font(WatchTypography.small)
                            .foregroundStyle(p.secondary)
                    }
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 7) {
                        ForEach(Array(noteLines.enumerated()), id: \.offset) { _, line in
                            if line.hasPrefix("#") {
                                let clean = line.drop(while: { $0 == "#" || $0 == " " })
                                Text(tr(String(clean)))
                                    .font(WatchTypography.captionStrong)
                                    .foregroundStyle(p.text)
                                    .padding(.top, 2)
                            } else {
                                let cleanBullet = line
                                    .replacingOccurrences(of: "^[-*•]\\s*", with: "", options: .regularExpression)
                                HStack(alignment: .firstTextBaseline, spacing: 8) {
                                    Circle()
                                        .fill(p.blue)
                                        .frame(width: 5, height: 5)
                                        .padding(.top, 4)
                                    Text(tr(cleanBullet))
                                        .font(WatchTypography.caption)
                                        .foregroundStyle(p.text)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                }
                .frame(minHeight: 110, maxHeight: 175)
                .background(p.elevated.opacity(0.55), in: RoundedRectangle(cornerRadius: 9))
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.55), lineWidth: 0.5))
            }

            // Live Progress / Ready-to-Restart / Preservation Notice
            if store.installingUpdate || store.restartingForUpdate || store.quittingClientsForUpdate || isReadyToRestart || progress != nil {
                upgradeProgressCard
            } else {
                preservationNoticeCard
            }

            Divider().overlay(p.border)

            // Bottom Action Bar
            bottomActionBar
        }
        .padding(22)
        .frame(width: 640)
        .background(p.surface)
        .foregroundStyle(p.text)
        .environment(\.locale, displayPrefs.activeLocale)
        .interactiveDismissDisabled(isLocked)
    }

    private var bottomActionBar: some View {
        HStack(spacing: 12) {
            if store.installingUpdate {
                HStack(spacing: 6) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(p.amber)
                    Text(tr("正在下载与核验更新包，完成后停在 100% 由您手动确认重启"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                }
            } else if store.quittingClientsForUpdate {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.mini)
                    Text(tr("正在优雅退出运行中的受控 AI 客户端，确认退出后立即重启完成升级…"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.amber)
                        .lineLimit(1)
                }
            } else if store.restartingForUpdate {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.mini)
                    Text(tr("正在关闭旧版窗口、原子替换组件并重新启动新版…"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.mint)
                        .lineLimit(1)
                }
            } else if isReadyToRestart && store.isUpdateBlockedByRunningClients {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.amber)
                    Text(tr("更新包已下载就绪（无需重下），退出运行中的客户端后即可重启生效。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.text)
                        .lineLimit(1)
                }
            } else if isReadyToRestart {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.mint)
                    Text(tr("更新已就绪！点击右侧按钮即可退出当前窗口并重启打开新版。"))
                        .font(WatchTypography.small)
                        .foregroundStyle(p.text)
                }
            } else {
                Text(tr("下载与核验期间不会关闭当前软件；全部就绪后由您手动点击重启生效。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
            }

            Spacer(minLength: 8)

            if !isLocked {
                Button(tr(isReadyToRestart ? "稍后重启" : "稍后再说")) {
                    store.showUpdateSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }

            if isReadyToRestart || store.restartingForUpdate || store.quittingClientsForUpdate {
                if store.isUpdateBlockedByRunningClients && !isLocked {
                    Button {
                        Task { await store.quitRunningClientsAndRestartForUpdate() }
                    } label: {
                        Label(tr("优雅退出客户端并重启"), systemImage: "power.circle")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isLocked || store.switcher.busy || store.switcher.hasUnsavedSettings || store.switcher.isFixture || store.processControl.busy)
                }

                Button {
                    Task { await store.restartToApplyStagedUpdate() }
                } label: {
                    HStack(spacing: 6) {
                        if store.restartingForUpdate || store.quittingClientsForUpdate {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                        }
                        Text(tr(store.restartingForUpdate ? "正在重启软件…" : (store.quittingClientsForUpdate ? "正在退出客户端…" : "立即重启软件并完成更新")))
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(isLocked || store.switcher.busy || store.switcher.hasUnsavedSettings || store.switcher.isFixture)
            } else {
                Button {
                    Task { await store.stageAvailableUpdate() }
                } label: {
                    HStack(spacing: 6) {
                        if store.installingUpdate {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.down.circle.fill")
                        }
                        Text(
                            store.installingUpdate
                                ? "\(tr("正在下载核验")) (\(Int(progressPercent))%)"
                                : tr(progress?.phase == "failed" ? "重新下载更新包" : "开始下载更新包")
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(p.accentFill)
                .disabled(isLocked || store.switcher.busy || store.switcher.hasUnsavedSettings || store.switcher.isFixture)
            }
        }
    }

    private var preservationNoticeCard: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 16))
                .foregroundStyle(p.mint)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 4) {
                Text(tr("两步安全升级 · 零数据丢失保障"))
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Text(tr("第 1 步先在后台完成更新包下载与全量文件 SHA-256 核验（不中断当前监控）；第 2 步待进度达到 100% 后，由您手动点击「立即重启软件」完成原子替换。您的 Claude / ChatGPT 账号登录态、A–D 槽位通行证与 VPN 订阅节点 100% 完整保留。"))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(p.elevated.opacity(0.55), in: RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(p.border.opacity(0.6), lineWidth: 0.5))
    }

    private var stageTitles: [String] {
        switch displayPrefs.effectiveLanguage {
        case .en:
            return ["① Verify", "② Download", "③ Checksum", "④ Restart"]
        case .ja:
            return ["① 署名検証", "② パッケージ取得", "③ ハッシュ照合", "④ 手動再起動"]
        case .ko:
            return ["① 서명 검증", "② 패키지 다운로드", "③ 해시 확인", "④ 수동 재시작"]
        case .zhHant:
            return ["① 清單驗簽", "② 下載整包", "③ 雜湊核驗", "④ 手動重啟"]
        case .zhHans, .system:
            return ["① 清单验签", "② 下载整包", "③ 哈希核验", "④ 手动重启"]
        }
    }

    private var upgradeProgressCard: some View {
        let hasErrorCode = !(progress?.error_code?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let isFailed = progress?.phase == "failed" || hasErrorCode
        let isStagedInstallBlocked = isReadyToRestart && isFailed
        let ready = isReadyToRestart && !isFailed
        let stages = stageTitles
        let cardTint: Color = isStagedInstallBlocked ? p.amber : (isFailed ? p.red : (ready ? p.mint : p.blue))

        return VStack(alignment: .leading, spacing: 11) {
            HStack(alignment: .center, spacing: 8) {
                ForEach(0..<stages.count, id: \.self) { idx in
                    let done = isStagedInstallBlocked
                        ? (idx < 3)
                        : (!isFailed && (activeStageIndex > idx || (store.restartingForUpdate && idx == 3)))
                    let active = isStagedInstallBlocked
                        ? (idx == 3)
                        : (!isFailed && !done && activeStageIndex == idx)
                    HStack(spacing: 4) {
                        Image(systemName: done ? "checkmark.circle.fill" : (active ? (isStagedInstallBlocked ? "exclamationmark.circle.fill" : (ready && idx == 3 ? "hand.tap.fill" : "record.circle")) : "circle"))
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(done ? p.mint : (active ? (isStagedInstallBlocked ? p.amber : (ready ? p.mint : p.blue)) : p.secondary.opacity(0.6)))
                        Text(stages[idx])
                            .font(active || done ? WatchTypography.small.weight(.semibold) : WatchTypography.small)
                            .foregroundStyle(done ? p.mint : (active ? p.text : p.secondary))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                    .layoutPriority(1)

                    if idx < stages.count - 1 {
                        Rectangle()
                            .fill(done ? p.mint.opacity(0.55) : p.border)
                            .frame(minWidth: 12, maxWidth: .infinity)
                            .frame(height: 1)
                    }
                }
            }

            ProgressView(value: progressPercent, total: 100.0)
                .tint(cardTint)

            HStack(spacing: 8) {
                if isStagedInstallBlocked {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.amber)
                } else if isFailed {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.red)
                } else if ready {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(p.mint)
                } else {
                    ProgressView().controlSize(.mini)
                }
                Text(
                    ready
                        ? tr("更新包已下载并通过全部签名校验（100%），请点击下方「立即重启软件并完成更新」。")
                        : tr(progress?.message ?? "正在执行安全升级准备流程…")
                )
                .font(WatchTypography.caption)
                .foregroundStyle(isStagedInstallBlocked ? p.amber : (isFailed ? p.red : (ready ? p.mint : p.text)))
                .lineLimit(2)

                Spacer(minLength: 6)

                if let bytesText = byteProgressLabel {
                    Text(bytesText)
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
                Text("\(Int(progressPercent))%")
                    .font(WatchTypography.monoSmall.weight(.semibold))
                    .foregroundStyle(cardTint)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
        }
        .padding(13)
        .background(cardTint.opacity(0.06), in: RoundedRectangle(cornerRadius: 9))
        .overlay(
            RoundedRectangle(cornerRadius: 9)
                .strokeBorder(cardTint.opacity(0.3), lineWidth: 0.5)
        )
    }
}

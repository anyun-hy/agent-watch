import AppKit
import Foundation
import SwiftUI

struct CurrentReviewCounts: Decodable, Sendable {
    let high: Int
    let medium: Int
    let ok: Int
    let total: Int
}

struct CurrentReviewFinding: Decodable, Identifiable, Sendable {
    let id: String
    let category: String
    let severity: String
    let title: String
    let summary: String
    let evidence_redacted: String?
    let evidence_plain: String?
    let remediation: String?
}

struct CurrentReviewReport: Decodable, Sendable {
    let schema: Int
    let scope: String
    let generated_at: Double
    let verdict: String
    let counts: CurrentReviewCounts
    let findings: [CurrentReviewFinding]
    let markdown_redacted: String
    let markdown_plain: String
}

enum CurrentReviewLoadResult: Sendable {
    case success(CurrentReviewReport)
    case failure(String)
}

enum CurrentReviewRunner {
    private struct WireResponse: Decodable {
        let status: String
        let review: CurrentReviewReport?
        let message: String?
    }

    static func collect() -> CurrentReviewLoadResult {
        do {
            let data = try SwitcherCommandRunner.run(["current-review"])
            let decoded = try JSONDecoder().decode(WireResponse.self, from: data)
            if decoded.status == "ok", let review = decoded.review {
                return .success(review)
            }
            return .failure(decoded.message ?? "当前复盘采集未返回有效报告。")
        } catch {
            let detail = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(detail.isEmpty ? "无法生成当前复盘报告。" : detail)
        }
    }
}

struct CurrentReviewSheet: View {
    let p: Palette
    let onClose: () -> Void

    @State private var loading = false
    @State private var report: CurrentReviewReport?
    @State private var errorMessage: String?
    @State private var redactedMode = true
    @State private var copied = false
    @State private var exportNotice: String?

    private let categories: [(id: String, title: String, symbol: String)] = [
        ("network", "网络与防漏", "network"),
        ("environment", "运行环境与隔离", "macwindow.on.rectangle"),
        ("accounts", "账号与设备指纹", "person.crop.circle.badge.checkmark"),
        ("incidents", "当前事件与最新日志信号", "waveform.path.ecg"),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            headerBar

            if let errorMessage {
                InlineNotice(
                    title: "当前复盘读取失败",
                    detail: errorMessage,
                    symbol: "exclamationmark.triangle.fill",
                    tint: p.amber,
                    p: p
                )
            }

            if loading && report == nil {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text(tr("正在聚合当前出口、环境基线、槽位指纹与最近周期信号…"))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
            } else if let report {
                verdictBanner(report)

                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        ForEach(categories, id: \.id) { cat in
                            let items = report.findings.filter { $0.category == cat.id }
                            if !items.isEmpty {
                                categoryCard(title: cat.title, symbol: cat.symbol, items: items)
                            }
                        }

                        InlineNotice(
                            title: "外部非本机排查提醒",
                            detail: "若本机四维均显示通过但账号仍受限，请同步排查出口 IP 历史信誉、Stripe 支付卡 BIN 归属与风控、注册手机号及对话/API 是否触发 AUP。",
                            symbol: "info.circle",
                            tint: p.blue,
                            p: p
                        )
                    }
                    .padding(.vertical, 2)
                }
            }

            Divider().opacity(0.65)
            footerBar
        }
        .padding(18)
        .frame(width: 760, height: 600)
        .background(p.surface)
        .foregroundStyle(p.text)
        .task {
            await reload()
        }
    }

    private var headerBar: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(tr("当前复盘"))
                    .font(WatchTypography.title)
                Text(tr("聚焦此刻实时出口、运行环境、多槽指纹与当前运行周期信号（只读采集，不回溯陈旧历史）。"))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
            }
            Spacer(minLength: 8)
            Button {
                Task { await reload() }
            } label: {
                RefreshActionLabel(title: "重新汇总", loading: loading)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(loading)

            Button(tr("关闭")) { onClose() }
                .buttonStyle(.bordered)
                .controlSize(.small)
        }
    }

    @ViewBuilder
    private func verdictBanner(_ report: CurrentReviewReport) -> some View {
        let (label, tint, symbol): (String, Color, String) = switch report.verdict {
        case "high_risk":
            ("高风险 · 建议先处置再继续使用", p.red, "xmark.octagon.fill")
        case "attention":
            ("需关注 · 存在可排查提示项", p.amber, "exclamationmark.triangle.fill")
        default:
            ("状态良好 · 当前四维检查通过", p.mint, "checkmark.shield.fill")
        }

        Surface(p, padding: 12) {
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(tr(label))
                        .font(WatchTypography.bodyStrong)
                        .foregroundStyle(p.text)
                    Text(tr("高风险 \(report.counts.high) 项 · 提示 \(report.counts.medium) 项 · 通过 \(report.counts.ok) 项 · 采样 \(timeText(report.generated_at, date: true))"))
                        .font(WatchTypography.monoSmall)
                        .foregroundStyle(p.secondary)
                }
                Spacer()
            }
        }
    }

    private func categoryCard(title: String, symbol: String, items: [CurrentReviewFinding]) -> some View {
        Surface(p, padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: symbol)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(p.blue)
                    Text(tr(title))
                        .font(WatchTypography.section)
                    Spacer()
                }
                Divider().opacity(0.55)
                ForEach(items) { item in
                    findingRow(item)
                }
            }
        }
    }

    private func findingRow(_ item: CurrentReviewFinding) -> some View {
        let (badgeText, tint): (String, Color) = switch item.severity {
        case "high": ("高风险", p.red)
        case "medium": ("提示", p.amber)
        default: ("通过", p.mint)
        }
        let evidence = redactedMode ? item.evidence_redacted : item.evidence_plain

        return VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 8) {
                Badge(text: badgeText, color: tint)
                Text(item.title)
                    .font(WatchTypography.captionStrong)
                    .foregroundStyle(p.text)
                Spacer()
            }
            Text(item.summary)
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let evidence, !evidence.isEmpty {
                Text(evidence)
                    .font(WatchTypography.monoSmall)
                    .foregroundStyle(p.secondary)
                    .textSelection(.enabled)
            }
            if let remediation = item.remediation, !remediation.isEmpty {
                Text(remediation)
                    .font(WatchTypography.small)
                    .foregroundStyle(p.blue)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 4)
    }

    private var footerBar: some View {
        HStack(spacing: 10) {
            Toggle(tr("脱敏分享模式（隐藏完整 IP 与邮箱）"), isOn: $redactedMode)
                .toggleStyle(.switch)
                .controlSize(.small)

            if let exportNotice {
                Text(exportNotice)
                    .font(WatchTypography.small)
                    .foregroundStyle(p.mint)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            Button {
                guard let report else { return }
                let md = redactedMode ? report.markdown_redacted : report.markdown_plain
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(md, forType: .string)
                copied = true
                exportNotice = nil
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                    copied = false
                }
            } label: {
                Text(tr(copied ? "已复制 Markdown" : "复制 Markdown 报告"))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(report == nil)

            Button(tr("导出 Markdown…")) {
                exportMarkdownFile()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(report == nil)
        }
    }

    @MainActor
    private func reload() async {
        loading = true
        errorMessage = nil
        let result = await Task.detached(priority: .userInitiated) {
            CurrentReviewRunner.collect()
        }.value
        loading = false
        switch result {
        case .success(let rep):
            report = rep
        case .failure(let msg):
            errorMessage = msg
        }
    }

    @MainActor
    private func exportMarkdownFile() {
        guard let report else { return }
        let panel = NSSavePanel()
        panel.title = "导出当前复盘 Markdown 报告"
        panel.nameFieldStringValue = "AgentWatch-current-review-\(Int(Date().timeIntervalSince1970)).md"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let md = redactedMode ? report.markdown_redacted : report.markdown_plain
        do {
            try md.write(to: url, atomically: true, encoding: .utf8)
            exportNotice = "已保存：\(url.lastPathComponent)"
        } catch {
            errorMessage = "导出失败：\(error.localizedDescription)"
        }
    }
}

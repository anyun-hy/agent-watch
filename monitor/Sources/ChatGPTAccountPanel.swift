import AppKit
import SwiftUI

struct ProductVersionsSection: View {
    let product: MonitoredProduct
    let info: AIProductVersionsInfo
    let pruneMessage: String
    let disabled: Bool
    let p: Palette
    var onConfirmPrune: ((AIProductVersionsInfo) -> Void)? = nil
    @State private var expanded = false

    private var desktopTitle: String { product == .claude ? "Claude Desktop" : "ChatGPT Desktop" }
    private var embeddedTitle: String { product == .claude ? "Claude 内置 CLI" : "ChatGPT 随包 CLI" }
    private var standaloneTitle: String { product == .claude ? "Claude Code CLI（独立安装）" : "Codex CLI（独立安装）" }
    private var needsAttention: Bool { info.has_warnings || !info.prunable_versions.isEmpty }

    var body: some View {
        let desktopVer = SwitcherStore.formattedVersion(info.desktop.selected_version, build: info.desktop.selected_build)
        return VStack(alignment: .leading, spacing: 8) {
            Divider()
            DisclosureGroup(isExpanded: Binding(get: { needsAttention || expanded }, set: { expanded = $0 })) {
                VStack(alignment: .leading, spacing: 10) {
                    desktopRow
                    embeddedCLIRow
                    standaloneCLIRow
                    if !info.prunable_versions.isEmpty {
                        HStack(alignment: .center, spacing: 10) {
                            Text("可清理旧版本：\(info.prunable_versions.joined(separator: "、"))（约 \(info.prunableMBText)）")
                                .font(WatchTypography.small).foregroundStyle(p.amber)
                            Spacer(minLength: 4)
                            if let onConfirmPrune {
                                Button("清理旧版本…") {
                                    onConfirmPrune(info)
                                }
                                .controlSize(.small)
                                .disabled(disabled)
                            }
                        }
                    }
                    if !pruneMessage.isEmpty {
                        Text(tr(pruneMessage)).font(WatchTypography.caption).foregroundStyle(p.secondary)
                            .textSelection(.enabled)
                    }
                }
                .padding(.top, 8)
            } label: {
                HStack(spacing: 8) {
                    Text("桌面端与 CLI 版本").font(WatchTypography.captionStrong).foregroundStyle(p.secondary)
                    if !desktopVer.isEmpty {
                        Text("Desktop \(desktopVer)").font(WatchTypography.monoSmall).foregroundStyle(p.secondary)
                    }
                    Spacer(minLength: 4)
                    Badge(text: needsAttention ? "发现多版本 / 旧版" : "版本正常",
                          color: needsAttention ? p.amber : p.mint)
                }
            }
            .disclosureGroupStyle(FullWidthDisclosureStyle(p: p))
        }
    }

    private var desktopRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(tr(desktopTitle)).font(WatchTypography.bodyStrong)
                let versionText = SwitcherStore.formattedVersion(info.desktop.selected_version, build: info.desktop.selected_build)
                Text(versionText.isEmpty ? tr(info.desktop.installs.isEmpty ? "未检测到安装" : "版本未确认") : versionText)
                    .font(WatchTypography.mono).foregroundStyle(p.secondary)
                Spacer(minLength: 4)
                if info.desktop.multiple_versions {
                    Badge(text: "\(info.desktop.installs.count) 个副本", color: p.amber)
                } else if !info.desktop.installs.isEmpty {
                    Text("单版本").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if info.desktop.multiple_versions {
                ForEach(info.desktop.installs) { install in
                    let ver = SwitcherStore.formattedVersion(install.version, build: install.build_version)
                    Text("\(tr(install.selected ? "当前" : "副本")) · \(ver.isEmpty ? tr("版本未知") : ver) · \(install.path)")
                        .font(WatchTypography.small).foregroundStyle(p.amber).textSelection(.enabled)
                }
            } else if !info.desktop.selected_path.isEmpty {
                Text(info.desktop.selected_path).font(WatchTypography.small).foregroundStyle(p.secondary).textSelection(.enabled)
            }
            if info.desktop.sandbox_compat_mode {
                Text("已启用受控网络沙盒兼容保护（钥匙串放行 + 高敏目录隔离）。")
                    .font(WatchTypography.small).foregroundStyle(p.blue)
            }
        }
    }

    private var embeddedCLIRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(tr(embeddedTitle)).font(WatchTypography.bodyStrong)
                if info.embedded_cli.present {
                    Text(info.embedded_cli.latest.isEmpty ? tr("已内置") : info.embedded_cli.latest)
                        .font(WatchTypography.mono).foregroundStyle(p.secondary)
                    if !info.embedded_cli.source_label.isEmpty {
                        Text("· " + tr(info.embedded_cli.source_label))
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                } else {
                    Text("未检测到").font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if !info.embedded_cli.redundant_versions.isEmpty {
                    Badge(text: "\(info.embedded_cli.redundant_versions.count) 个旧版 · \(info.embedded_cli.redundantMBText)", color: p.amber)
                } else if info.embedded_cli.bundled_in_app && info.embedded_cli.present {
                    Text("随应用包").font(WatchTypography.small).foregroundStyle(p.secondary)
                } else if info.embedded_cli.present {
                    Text("无冗余旧版").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if !info.embedded_cli.path.isEmpty {
                Text(info.embedded_cli.path).font(WatchTypography.small).foregroundStyle(p.secondary).textSelection(.enabled)
            }
            if !info.embedded_cli.legacy_redundant_versions.isEmpty {
                Text("原版切换器目录另检测到旧版：\(info.embedded_cli.legacy_redundant_versions.joined(separator: "、"))（只读提示，本工具不修改原版目录）")
                    .font(WatchTypography.small).foregroundStyle(p.secondary)
            }
        }
    }

    private var standaloneCLIRow: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(tr(standaloneTitle)).font(WatchTypography.bodyStrong)
                if !info.standalone_cli.selected_version.isEmpty {
                    Text(info.standalone_cli.selected_version).font(WatchTypography.mono).foregroundStyle(p.secondary)
                    if !info.standalone_cli.selected_source_label.isEmpty {
                        Text("· " + tr(info.standalone_cli.selected_source_label))
                            .font(WatchTypography.small).foregroundStyle(p.secondary)
                    }
                } else if info.standalone_cli.installs.isEmpty {
                    Text("未检测到独立安装").font(WatchTypography.caption).foregroundStyle(p.secondary)
                } else {
                    Text("已安装").font(WatchTypography.caption).foregroundStyle(p.secondary)
                }
                Spacer(minLength: 4)
                if info.standalone_cli.multiple_versions {
                    Badge(text: "\(info.standalone_cli.installs.count) 个安装来源", color: p.amber)
                } else if !info.standalone_cli.installs.isEmpty {
                    Text("单来源").font(WatchTypography.small).foregroundStyle(p.secondary)
                }
            }
            if info.standalone_cli.multiple_versions {
                ForEach(info.standalone_cli.installs) { install in
                    let label = tr(install.source_label.isEmpty ? install.source_kind : install.source_label)
                    let ver = install.version.isEmpty ? label : "\(install.version)（\(label)）"
                    Text("\(tr(install.selected ? "当前" : "其他来源")) · \(ver) · \(install.path)")
                        .font(WatchTypography.small).foregroundStyle(p.amber).textSelection(.enabled)
                }
            } else if !info.standalone_cli.selected_path.isEmpty {
                Text(info.standalone_cli.selected_path).font(WatchTypography.small).foregroundStyle(p.secondary).textSelection(.enabled)
            }
        }
    }
}

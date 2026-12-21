import SwiftUI

enum WatchTypography {
    static func custom(_ base: CGFloat, weight: Font.Weight = .regular, design: Font.Design = .default) -> Font {
        let size = max(10.0, base - 1.0)
        return Font.system(size: size, weight: weight, design: design)
    }

    static var pageTitle: Font { custom(20, weight: .bold) }
    static var title: Font { custom(17, weight: .semibold) }
    static var section: Font { custom(14.5, weight: .semibold) }
    static var body: Font { custom(13.5) }
    static var bodyStrong: Font { custom(13.5, weight: .semibold) }
    static var caption: Font { custom(12.5) }
    static var captionStrong: Font { custom(12.5, weight: .semibold) }
    static var small: Font { custom(11.5) }
    static var smallStrong: Font { custom(11.5, weight: .semibold) }
    static var mono: Font { custom(12.5, design: .monospaced) }
    static var monoSmall: Font { custom(11.5, design: .monospaced) }
    static var monoMicro: Font { custom(11, weight: .medium, design: .monospaced) }
}

struct Palette {
    let dark: Bool
    // High-contrast, low-glare slate tokens designed for dense engineer telemetry
    // in both light and dark macOS appearances.
    var background: Color { color(0x181F27, 0xF7F9FB) }
    var sidebar: Color { color(0x141A21, 0xF0F3F7) }
    var surface: Color { color(0x1F2833, 0xFFFFFF) }
    var elevated: Color { color(0x25303D, 0xF2F5F9) }
    var hover: Color { color(0x2B3847, 0xE8EEF5) }
    var active: Color { color(0x2F4054, 0xDFE8F3) }
    var graphBackground: Color { color(0x1B232D, 0xF9FBFD) }
    var border: Color { color(0x313F4F, 0xD8E0E9) }
    var borderStrong: Color { color(0x425368, 0xC2CEDB) }
    var text: Color { color(0xE6EDF5, 0x18222D) }
    var secondary: Color { color(0x9FB0C2, 0x52606E) }
    var tertiary: Color { color(0x6E8094, 0x7B8896) }
    var mint: Color { color(0x34D399, 0x057A55) }
    var blue: Color { color(0x60A5FA, 0x2563EB) }
    var amber: Color { color(0xFBBF24, 0x9A5B00) }
    var red: Color { color(0xF87171, 0xC81E1E) }

    func color(_ night: UInt32, _ day: UInt32) -> Color {
        let value = dark ? night : day
        return Color(
            red: Double((value >> 16) & 255) / 255,
            green: Double((value >> 8) & 255) / 255,
            blue: Double(value & 255) / 255
        )
    }
}

struct Surface<Content: View>: View {
    let p: Palette
    let padding: CGFloat
    let content: Content

    init(_ p: Palette, padding: CGFloat = 14, @ViewBuilder content: () -> Content) {
        self.p = p
        self.padding = padding
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(
                RoundedRectangle(cornerRadius: 9)
                    .strokeBorder(p.border.opacity(0.9), lineWidth: 1)
            )
    }
}

struct Badge: View {
    let text: String
    let color: Color

    var body: some View {
        HStack(spacing: 4.5) {
            Circle().fill(color).frame(width: 5, height: 5)
            Text(tr(text))
                .font(WatchTypography.small.weight(.medium))
                .monospacedDigit()
                .lineLimit(1)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .foregroundStyle(color)
        .background(color.opacity(0.11), in: RoundedRectangle(cornerRadius: 5))
        .overlay(
            RoundedRectangle(cornerRadius: 5)
                .strokeBorder(color.opacity(0.28), lineWidth: 0.8)
        )
        .accessibilityElement(children: .combine)
    }
}

/// Crisp monospace tag for technical identifiers (IP, ASN, port, slot ID, digest).
struct MonospaceTag: View {
    let text: String
    let p: Palette
    var tint: Color? = nil

    var body: some View {
        let fg = tint ?? p.secondary
        let bg = tint != nil ? fg.opacity(0.11) : p.elevated
        let stroke = tint != nil ? fg.opacity(0.28) : p.border
        Text(text)
            .font(WatchTypography.monoMicro)
            .monospacedDigit()
            .lineLimit(1)
            .padding(.horizontal, 6.5)
            .padding(.vertical, 2.5)
            .foregroundStyle(fg)
            .background(bg, in: RoundedRectangle(cornerRadius: 4.5))
            .overlay(
                RoundedRectangle(cornerRadius: 4.5)
                    .strokeBorder(stroke, lineWidth: 0.8)
            )
    }
}

/// High-density interactive or passive telemetry chip for top strips and status headers.
struct TelemetryPill: View {
    let label: String?
    let value: String
    var detail: String? = nil
    var symbol: String? = nil
    let statusColor: Color
    let p: Palette
    var isSelected: Bool = false
    var monospacedValue: Bool = true
    var action: (() -> Void)? = nil

    @State private var isHovered = false

    var body: some View {
        Group {
            if let action {
                Button(action: action) {
                    pillContent(interactive: true)
                }
                .buttonStyle(.plain)
                .onHover { isHovered = $0 }
            } else {
                pillContent(interactive: false)
            }
        }
    }

    private func pillContent(interactive: Bool) -> some View {
        let bgFill: Color = {
            if isSelected { return p.blue.opacity(p.dark ? 0.16 : 0.10) }
            if interactive && isHovered { return p.hover }
            return p.elevated
        }()
        let borderColor: Color = {
            if isSelected { return p.blue.opacity(0.55) }
            if interactive && isHovered { return p.borderStrong }
            return p.border
        }()

        return HStack(spacing: 5.5) {
            Circle()
                .fill(statusColor)
                .frame(width: 6, height: 6)
            if let symbol {
                Image(systemName: symbol)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(p.secondary)
            }
            if let label, !label.isEmpty {
                Text(tr(label))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }
            Text(tr(value))
                .font(monospacedValue ? WatchTypography.monoSmall.weight(.semibold) : WatchTypography.smallStrong)
                .monospacedDigit()
                .foregroundStyle(p.text)
                .lineLimit(1)
            if let detail, !detail.isEmpty {
                Text(tr(detail))
                    .font(WatchTypography.monoMicro)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(p.surface.opacity(p.dark ? 0.7 : 0.85), in: RoundedRectangle(cornerRadius: 4))
            }
            if interactive {
                Image(systemName: "chevron.right")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(isHovered ? p.blue : p.tertiary)
            }
        }
        .padding(.horizontal, 8.5)
        .padding(.vertical, 4.5)
        .background(bgFill, in: RoundedRectangle(cornerRadius: 6))
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .strokeBorder(borderColor, lineWidth: 0.9)
        )
        .contentShape(Rectangle())
    }
}

/// Compact header bar matching engineer panel chrome (`panel-hd` in prototype).
struct EngineerPanelHeader<Trailing: View>: View {
    let title: String
    var symbol: String? = nil
    var subtitle: String? = nil
    let p: Palette
    let trailing: Trailing

    init(
        title: String,
        symbol: String? = nil,
        subtitle: String? = nil,
        p: Palette,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.title = title
        self.symbol = symbol
        self.subtitle = subtitle
        self.p = p
        self.trailing = trailing()
    }

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(p.blue)
            }
            Text(tr(title))
                .font(WatchTypography.captionStrong)
                .foregroundStyle(p.text)
                .lineLimit(1)
            if let subtitle, !subtitle.isEmpty {
                Text(tr(subtitle))
                    .font(WatchTypography.small)
                    .foregroundStyle(p.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            trailing
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(p.elevated)
        .overlay(alignment: .bottom) {
            Rectangle().fill(p.border).frame(height: 1)
        }
    }
}

extension EngineerPanelHeader where Trailing == EmptyView {
    init(title: String, symbol: String? = nil, subtitle: String? = nil, p: Palette) {
        self.init(title: title, symbol: symbol, subtitle: subtitle, p: p) { EmptyView() }
    }
}

struct SectionHeading: View {
    let title: String
    var caption: String? = nil
    let p: Palette

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(tr(title))
                .font(WatchTypography.section)
                .foregroundStyle(p.text)
                .accessibilityAddTraits(.isHeader)
            if let caption {
                Text(tr(caption))
                    .font(WatchTypography.caption)
                    .foregroundStyle(p.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct PageLink: View {
    let title: String
    let p: Palette
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Text(tr(title))
                Image(systemName: "chevron.right").imageScale(.small)
            }
        }
        .buttonStyle(.borderless)
        .font(WatchTypography.captionStrong)
        .foregroundStyle(p.blue)
    }
}

/// A single native button owns the entire header. Detail controls remain outside
/// its hit target, so selecting text or inspecting a connection never collapses it.
struct FullWidthDisclosureStyle: DisclosureGroupStyle {
    let p: Palette

    func makeBody(configuration: Configuration) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                configuration.isExpanded.toggle()
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: configuration.isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(p.secondary)
                        .frame(width: 10)
                        .accessibilityHidden(true)
                    configuration.label.frame(maxWidth: .infinity, alignment: .leading)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(tr(configuration.isExpanded ? "已展开" : "已收起"))
            if configuration.isExpanded {
                configuration.content.padding(.leading, 18)
            }
        }
    }
}

struct DetailRow: View {
    let title: String
    let value: String
    let p: Palette
    var tint: Color? = nil
    var monospaced = false
    var labelWidth: CGFloat = 124

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(tr(title))
                .font(WatchTypography.caption)
                .foregroundStyle(p.secondary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .frame(minWidth: labelWidth, alignment: .leading)
            Text(tr(value.isEmpty ? "待确认" : value))
                .font(monospaced ? WatchTypography.mono : WatchTypography.body)
                .monospacedDigit()
                .foregroundStyle(tint ?? p.text)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 4)
    }
}

struct InlineNotice: View {
    let title: String
    let detail: String
    let symbol: String
    let tint: Color
    let p: Palette
    var iconSize: CGFloat = 14
    var iconWidth: CGFloat = 18
    var iconWeight: Font.Weight = .medium
    var iconTint: Color? = nil

    var body: some View {
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: symbol)
                .font(.system(size: iconSize, weight: iconWeight))
                .foregroundStyle(iconTint ?? tint)
                .frame(width: iconWidth)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                Text(tr(title))
                    .font(WatchTypography.bodyStrong)
                    .foregroundStyle(p.text)
                if !detail.isEmpty {
                    Text(tr(detail))
                        .font(WatchTypography.caption)
                        .foregroundStyle(p.secondary)
                        .lineSpacing(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(10)
        .background(tint.opacity(p.dark ? 0.12 : 0.08), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(tint.opacity(0.28), lineWidth: 1)
        )
    }
}

struct EmptyState: View {
    let symbol, title, detail: String
    let p: Palette

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 20, weight: .regular))
                .foregroundStyle(p.secondary)
                .frame(width: 38, height: 38)
                .background(p.elevated, in: RoundedRectangle(cornerRadius: 9))
            Text(tr(title))
                .font(WatchTypography.bodyStrong)
                .foregroundStyle(p.text)
            Text(tr(detail))
                .font(WatchTypography.caption)
                .lineSpacing(2)
                .multilineTextAlignment(.center)
                .foregroundStyle(p.secondary)
                .frame(maxWidth: 460)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 18)
    }
}

/// Compact controls share a fixed icon slot so the spinner never shifts the label.
struct AutomaticRefreshControl: View {
    @Binding var automatic: Bool
    let p: Palette

    var body: some View {
        HStack(spacing: 6) {
            Text(tr("自动监听"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Toggle(tr("自动检测环境并刷新后台数据"), isOn: $automatic)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
        }
        .fixedSize()
        .padding(.horizontal, 4)
        .help(tr("自动更新环境、DNS、WebRTC 与后台数据；关闭后后台守护仍继续运行。"))
    }
}

struct RefreshActionLabel: View {
    let title: String
    let loading: Bool

    var body: some View {
        HStack(spacing: 6) {
            ZStack {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 12.5, weight: .medium))
                    .opacity(loading ? 0 : 1)
                if loading {
                    ProgressView()
                        .controlSize(.small)
                        .scaleEffect(0.75)
                        .accessibilityHidden(true)
                }
            }
            .frame(width: 14, height: 14)
            Text(tr(title))
                .font(WatchTypography.smallStrong)
                .lineLimit(1)
                .fixedSize()
        }
        .padding(.horizontal, 8)
        .frame(minHeight: 26)
    }
}

struct BackgroundRefreshControl: View {
    let refreshing: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                ZStack {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11.5, weight: .semibold))
                        .opacity(refreshing ? 0 : 1)
                    if refreshing {
                        ProgressView()
                            .controlSize(.mini)
                    }
                }
                .frame(width: 14, height: 14)
                Text(tr(refreshing ? "刷新中…" : "重测刷新"))
                    .font(WatchTypography.smallStrong)
                    .lineLimit(1)
            }
            .padding(.horizontal, 6)
            .frame(height: 24)
        }
        .disabled(refreshing)
        .accessibilityLabel(tr(refreshing ? "正在刷新后台与检测数据" : "刷新后台与检测数据"))
    }
}

struct EnvironmentDetectionControl: View {
    let reading: Bool
    let disabled: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            RefreshActionLabel(title: reading ? "取消检测" : "检测环境", loading: reading)
        }
        .disabled(disabled)
        .accessibilityLabel(tr(reading ? "取消环境检测" : "检测环境"))
    }
}

struct MonitorRefreshToolbar: ToolbarContent {
    @Binding var automatic: Bool
    let refreshing: Bool
    let p: Palette
    let action: () -> Void

    var body: some ToolbarContent {
        ToolbarItem(placement: .automatic) {
            AutomaticRefreshControl(automatic: $automatic, p: p)
        }.sharedBackgroundVisibility(.hidden)
        ToolbarSpacer(.fixed, placement: .primaryAction)
        ToolbarItem(placement: .primaryAction) {
            BackgroundRefreshControl(refreshing: refreshing, action: action)
                .keyboardShortcut("r", modifiers: .command)
                .help(tr("立即重测并刷新当前状态（⌘R）"))
        }
    }
}

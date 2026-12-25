import AppKit
import SwiftUI

enum WatchFontScale: String, CaseIterable, Identifiable, Codable, Sendable {
    case compact = "compact"
    case standard = "standard"
    case large = "large"

    var id: String { rawValue }

    /// Delta applied on top of our comfortable macOS HIG baseline (`body = 14pt`, `small = 12pt`).
    var delta: CGFloat {
        switch self {
        case .compact: return -0.5
        case .standard: return 0.5
        case .large: return 1.5
        }
    }

    var shortTitle: String {
        switch self {
        case .compact: return "紧凑"
        case .standard: return "舒适"
        case .large: return "大号"
        }
    }

    var menuTitle: String {
        switch self {
        case .compact: return "紧凑字号 (13pt)"
        case .standard: return "标准舒适 (14pt · 推荐)"
        case .large: return "护眼大号 (15pt)"
        }
    }
}

enum WatchTypography {
    static func custom(_ base: CGFloat, weight: Font.Weight = .regular, design: Font.Design = .default) -> Font {
        let delta = WatchThemePreferences.shared.fontScale.delta
        let size = max(11.5, base + delta)
        return Font.system(size: size, weight: weight, design: design)
    }

    static var pageTitle: Font { custom(20.5, weight: .bold) }
    static var title: Font { custom(17.5, weight: .semibold) }
    static var section: Font { custom(15.0, weight: .semibold) }
    static var body: Font { custom(13.5) }
    static var bodyStrong: Font { custom(13.5, weight: .semibold) }
    static var caption: Font { custom(12.5) }
    static var captionStrong: Font { custom(12.5, weight: .semibold) }
    static var small: Font { custom(11.5) }
    static var smallStrong: Font { custom(11.5, weight: .semibold) }
    static var mono: Font { custom(12.5, design: .monospaced) }
    static var monoSmall: Font { custom(11.5, design: .monospaced) }
    static var monoMicro: Font { custom(11.0, weight: .medium, design: .monospaced) }
}

enum WatchThemePreset: String, CaseIterable, Identifiable, Codable, Sendable {
    case daylight = "daylight"
    case ocean = "ocean"
    case warmPaper = "warm"
    case graphite = "graphite"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .daylight: return "苹果柔光"
        case .ocean: return "北境冰蓝"
        case .warmPaper: return "护眼暖纸"
        case .graphite: return "极简钢灰"
        }
    }

    var subtitle: String {
        switch self {
        case .daylight: return "Apple 原生分组 · 柔和系统蓝"
        case .ocean: return "Primer 清透 · Nord 低眩光"
        case .warmPaper: return "Rosé Pine 柔米 · 零蓝光护眼"
        case .graphite: return "Linear 纯中性 · 低对比疲劳"
        }
    }

    var previewSwatches: (canvas: UInt32, accent: UInt32, secondaryAccent: UInt32) {
        switch self {
        case .daylight: return (0xF2F2F7, 0x0071E3, 0x047857)
        case .ocean: return (0xF3F6F9, 0x0969DA, 0x1A7F37)
        case .warmPaper: return (0xF6F1E9, 0x286983, 0x2B7A69)
        case .graphite: return (0xF3F3F5, 0x3E63DD, 0x18794E)
        }
    }
}

enum WatchAppearanceMode: String, CaseIterable, Identifiable, Codable, Sendable {
    case system = "system"
    case light = "light"
    case dark = "dark"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "跟随系统外观"
        case .light: return "浅色模式"
        case .dark: return "深色模式"
        }
    }

    var shortTitle: String {
        switch self {
        case .system: return "自动"
        case .light: return "浅色"
        case .dark: return "深色"
        }
    }

    var symbol: String {
        switch self {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max"
        case .dark: return "moon.stars"
        }
    }
}

final class WatchThemePreferences: ObservableObject, @unchecked Sendable {
    static let themeKey = "watch.ui.themePreset"
    static let appearanceModeKey = "watch.ui.appearanceMode"
    static let fontScaleKey = "watch.ui.fontScale"
    static let legacyDarkKey = "darkAppearance"

    static let shared = WatchThemePreferences()

    @Published var theme: WatchThemePreset {
        didSet {
            guard oldValue != theme else { return }
            UserDefaults.standard.set(theme.rawValue, forKey: Self.themeKey)
        }
    }

    @Published var appearanceMode: WatchAppearanceMode {
        didSet {
            guard oldValue != appearanceMode else { return }
            UserDefaults.standard.set(appearanceMode.rawValue, forKey: Self.appearanceModeKey)
            refreshSystemDarkFlag()
            syncLegacyDarkKey()
            applyToNSApp()
        }
    }

    @Published var fontScale: WatchFontScale {
        didSet {
            guard oldValue != fontScale else { return }
            UserDefaults.standard.set(fontScale.rawValue, forKey: Self.fontScaleKey)
        }
    }

    @Published private(set) var systemIsDark: Bool

    private var distributedAppearanceObserver: NSObjectProtocol?

    private init() {
        let savedTheme = UserDefaults.standard.string(forKey: Self.themeKey)
            .flatMap(WatchThemePreset.init(rawValue:)) ?? .daylight
        let savedFontScale = UserDefaults.standard.string(forKey: Self.fontScaleKey)
            .flatMap(WatchFontScale.init(rawValue:)) ?? .standard
        let savedMode: WatchAppearanceMode = {
            if let raw = UserDefaults.standard.string(forKey: Self.appearanceModeKey),
               let parsed = WatchAppearanceMode(rawValue: raw) {
                return parsed
            }
            if let legacyDark = UserDefaults.standard.object(forKey: Self.legacyDarkKey) as? Bool {
                return legacyDark ? .dark : .light
            }
            return .light
        }()
        let sysDark = Self.detectSystemDarkAppearance()
        self.theme = savedTheme
        self.appearanceMode = savedMode
        self.fontScale = savedFontScale
        self.systemIsDark = sysDark
        syncLegacyDarkKey()
        distributedAppearanceObserver = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("AppleInterfaceThemeChangedNotification"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            self.refreshSystemDarkFlag()
            self.syncLegacyDarkKey()
        }
    }

    deinit {
        if let distributedAppearanceObserver {
            DistributedNotificationCenter.default().removeObserver(distributedAppearanceObserver)
        }
    }

    private static func detectSystemDarkAppearance() -> Bool {
        if let style = CFPreferencesCopyValue(
            "AppleInterfaceStyle" as CFString,
            kCFPreferencesAnyApplication,
            kCFPreferencesCurrentUser,
            kCFPreferencesAnyHost
        ) as? String {
            return style.caseInsensitiveCompare("Dark") == .orderedSame
        }
        return false
    }

    private func refreshSystemDarkFlag() {
        let detected = Self.detectSystemDarkAppearance()
        if systemIsDark != detected {
            systemIsDark = detected
        }
    }

    private func syncLegacyDarkKey() {
        UserDefaults.standard.set(effectiveDark, forKey: Self.legacyDarkKey)
    }

    var effectiveDark: Bool {
        switch appearanceMode {
        case .system: return systemIsDark
        case .light: return false
        case .dark: return true
        }
    }

    var preferredColorScheme: ColorScheme {
        effectiveDark ? .dark : .light
    }

    var palette: Palette {
        Palette(dark: effectiveDark, theme: theme)
    }

    func cycleAppearanceMode() {
        switch appearanceMode {
        case .light: appearanceMode = .dark
        case .dark: appearanceMode = .system
        case .system: appearanceMode = .light
        }
    }

    func applyToNSApp() {
        DispatchQueue.main.async { [appearanceMode] in
            switch appearanceMode {
            case .system:
                NSApp?.appearance = nil
            case .light:
                NSApp?.appearance = NSAppearance(named: .aqua)
            case .dark:
                NSApp?.appearance = NSAppearance(named: .darkAqua)
            }
        }
    }
}

struct Palette: Equatable {
    let dark: Bool
    var theme: WatchThemePreset = .daylight

    var background: Color {
        switch theme {
        case .daylight: return color(0x151517, 0xF2F2F7)
        case .ocean: return color(0x242933, 0xF3F6F9)
        case .warmPaper: return color(0x191724, 0xF6F1E9)
        case .graphite: return color(0x101113, 0xF3F3F5)
        }
    }

    var sidebar: Color {
        switch theme {
        case .daylight: return color(0x1C1C1E, 0xE9E9F0)
        case .ocean: return color(0x2E3440, 0xE8EEF3)
        case .warmPaper: return color(0x1F1D2E, 0xECE5DA)
        case .graphite: return color(0x151619, 0xEAEAEF)
        }
    }

    var surface: Color {
        switch theme {
        case .daylight: return color(0x242426, 0xFCFCFE)
        case .ocean: return color(0x3B4252, 0xFAFBFD)
        case .warmPaper: return color(0x26233A, 0xFCF9F3)
        case .graphite: return color(0x1B1D21, 0xFCFCFD)
        }
    }

    var elevated: Color {
        switch theme {
        case .daylight: return color(0x2C2C2E, 0xF2F2F7)
        case .ocean: return color(0x434C5E, 0xEFF3F7)
        case .warmPaper: return color(0x2E2B44, 0xF2ECE2)
        case .graphite: return color(0x22252A, 0xF1F1F4)
        }
    }

    var hover: Color {
        switch theme {
        case .daylight: return color(0x333336, 0xEAEAEE)
        case .ocean: return color(0x485266, 0xE5ECF2)
        case .warmPaper: return color(0x35314E, 0xE9E1D5)
        case .graphite: return color(0x282C32, 0xE7E7EC)
        }
    }

    var active: Color {
        switch theme {
        case .daylight: return color(0x3A3A3D, 0xDFDFE6)
        case .ocean: return color(0x4C566A, 0xDAE4EE)
        case .warmPaper: return color(0x403D52, 0xDFD5C7)
        case .graphite: return color(0x2F333B, 0xDDDDE4)
        }
    }

    var graphBackground: Color {
        switch theme {
        case .daylight: return color(0x19191C, 0xF7F7FA)
        case .ocean: return color(0x292E39, 0xF6F8FB)
        case .warmPaper: return color(0x1C1A29, 0xF9F5EE)
        case .graphite: return color(0x131417, 0xF7F7F9)
        }
    }

    var border: Color {
        switch theme {
        case .daylight: return color(0x38383A, 0xDDDDE3)
        case .ocean: return color(0x434C5E, 0xD0D7DE)
        case .warmPaper: return color(0x393552, 0xDDD5C8)
        case .graphite: return color(0x2A2D35, 0xDFDFE4)
        }
    }

    var borderStrong: Color {
        switch theme {
        case .daylight: return color(0x48484A, 0xC5C5CC)
        case .ocean: return color(0x5E81AC, 0xAFB8C1)
        case .warmPaper: return color(0x524F67, 0xC4BAAA)
        case .graphite: return color(0x3D424D, 0xC4C4CC)
        }
    }

    var text: Color {
        switch theme {
        case .daylight: return color(0xF5F5F7, 0x1D1D1F)
        case .ocean: return color(0xECEFF4, 0x1F2328)
        case .warmPaper: return color(0xE0DEF4, 0x2D2A32)
        case .graphite: return color(0xECEEF2, 0x18181B)
        }
    }

    var secondary: Color {
        switch theme {
        case .daylight: return color(0xA1A1A6, 0x636368)
        case .ocean: return color(0xD8DEE9, 0x57606A)
        case .warmPaper: return color(0xA4A0BE, 0x686370)
        case .graphite: return color(0xA0A5B1, 0x52525B)
        }
    }

    var tertiary: Color {
        switch theme {
        case .daylight: return color(0x86868B, 0x8E8E93)
        case .ocean: return color(0x9AA5B8, 0x848D97)
        case .warmPaper: return color(0x797593, 0x908A96)
        case .graphite: return color(0x737884, 0x7E7E87)
        }
    }

    var mint: Color {
        switch theme {
        case .daylight: return color(0x30D158, 0x047857)
        case .ocean: return color(0xA3BE8C, 0x1A7F37)
        case .warmPaper: return color(0x76C7B7, 0x2B7A69)
        case .graphite: return color(0x3DD68C, 0x18794E)
        }
    }

    var blue: Color {
        switch theme {
        case .daylight: return color(0x0A84FF, 0x0071E3)
        case .ocean: return color(0x88C0D0, 0x0969DA)
        case .warmPaper: return color(0x9CCFD8, 0x286983)
        case .graphite: return color(0x7C9BFF, 0x3E63DD)
        }
    }

    var amber: Color {
        switch theme {
        case .daylight: return color(0xFF9F0A, 0xB85C00)
        case .ocean: return color(0xEBCB8B, 0x9A6700)
        case .warmPaper: return color(0xF6C177, 0xB4632A)
        case .graphite: return color(0xFFB224, 0xAD5700)
        }
    }

    var red: Color {
        switch theme {
        case .daylight: return color(0xFF453A, 0xC92A2A)
        case .ocean: return color(0xBF616A, 0xCF222E)
        case .warmPaper: return color(0xEB6F92, 0xB44C63)
        case .graphite: return color(0xFF6369, 0xC92A2A)
        }
    }

    var accentBadgeFill: Color {
        switch theme {
        case .daylight: return color(0x3A3A3D, 0x1D1D1F)
        case .ocean: return color(0x4C566A, 0x0969DA)
        case .warmPaper: return color(0x403D52, 0x286983)
        case .graphite: return color(0x2F333B, 0x18181B)
        }
    }

    var accentGradientStart: Color {
        switch theme {
        case .daylight: return Self.hex(0x0071E3)
        case .ocean: return Self.hex(0x0969DA)
        case .warmPaper: return Self.hex(0x286983)
        case .graphite: return Self.hex(0x3E63DD)
        }
    }

    var accentGradientEnd: Color {
        switch theme {
        case .daylight: return Self.hex(0x005BB5)
        case .ocean: return Self.hex(0x2E7D9B)
        case .warmPaper: return Self.hex(0x2B7A69)
        case .graphite: return Self.hex(0x2A3242)
        }
    }

    static func hex(_ value: UInt32) -> Color {
        Color(
            red: Double((value >> 16) & 255) / 255,
            green: Double((value >> 8) & 255) / 255,
            blue: Double(value & 255) / 255
        )
    }

    func color(_ night: UInt32, _ day: UInt32) -> Color {
        Self.hex(dark ? night : day)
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
            .background(p.surface, in: RoundedRectangle(cornerRadius: 10))
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(p.border.opacity(p.dark ? 0.92 : 0.85), lineWidth: 1)
            )
            .shadow(color: .black.opacity(p.dark ? 0.16 : 0.032), radius: 5, x: 0, y: 1.5)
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
        .background(color.opacity(0.075), in: RoundedRectangle(cornerRadius: 5))
        .overlay(
            RoundedRectangle(cornerRadius: 5)
                .strokeBorder(color.opacity(0.19), lineWidth: 0.8)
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
        let bg = tint != nil ? fg.opacity(0.075) : p.elevated
        let stroke = tint != nil ? fg.opacity(0.19) : p.border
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
            if isSelected { return p.active }
            if interactive && isHovered { return p.hover }
            return p.elevated
        }()
        let borderColor: Color = {
            if isSelected { return p.borderStrong }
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
                    .foregroundStyle(isHovered ? p.text : p.tertiary)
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
                    .foregroundStyle(p.secondary)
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
        .background(tint.opacity(p.dark ? 0.09 : 0.06), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(tint.opacity(0.22), lineWidth: 1)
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
            Text(tr("自动检测与刷新"))
                .font(WatchTypography.small)
                .foregroundStyle(p.secondary)
            Toggle(tr("自动检测环境并刷新后台数据"), isOn: $automatic)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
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
            ZStack {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 12.5, weight: .semibold))
                    .opacity(refreshing ? 0 : 1)
                if refreshing {
                    ProgressView()
                        .controlSize(.mini)
                }
            }
            .frame(width: 24, height: 22)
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

#if compiler(>=6.2)
@available(macOS 26.0, *)
private struct MonitorRefreshToolbar26: ToolbarContent {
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
#endif

private struct MonitorRefreshToolbarCompat: ToolbarContent {
    @Binding var automatic: Bool
    let refreshing: Bool
    let p: Palette
    let action: () -> Void

    var body: some ToolbarContent {
        ToolbarItem(placement: .automatic) {
            AutomaticRefreshControl(automatic: $automatic, p: p)
        }
        ToolbarItem(placement: .primaryAction) {
            BackgroundRefreshControl(refreshing: refreshing, action: action)
                .keyboardShortcut("r", modifiers: .command)
                .help(tr("立即重测并刷新当前状态（⌘R）"))
        }
    }
}

extension View {
    @ViewBuilder
    func monitorRefreshToolbar(
        automatic: Binding<Bool>,
        refreshing: Bool,
        p: Palette,
        action: @escaping () -> Void
    ) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.toolbar {
                MonitorRefreshToolbar26(
                    automatic: automatic,
                    refreshing: refreshing,
                    p: p,
                    action: action
                )
            }
        } else {
            self.toolbar {
                MonitorRefreshToolbarCompat(
                    automatic: automatic,
                    refreshing: refreshing,
                    p: p,
                    action: action
                )
            }
        }
        #else
        self.toolbar {
            MonitorRefreshToolbarCompat(
                automatic: automatic,
                refreshing: refreshing,
                p: p,
                action: action
            )
        }
        #endif
    }
}

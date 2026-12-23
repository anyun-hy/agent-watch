import AppKit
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

enum WatchThemePreset: String, CaseIterable, Identifiable, Codable, Sendable {
    case daylight = "daylight"
    case ocean = "ocean"
    case warmPaper = "warm"
    case graphite = "graphite"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .daylight: return "纯净极昼"
        case .ocean: return "深海青岚"
        case .warmPaper: return "温润宣纸"
        case .graphite: return "钛金石墨"
        }
    }

    var subtitle: String {
        switch self {
        case .daylight: return "冰白高透 · 皇家蓝"
        case .ocean: return "清透青雾 · 护航青蓝"
        case .warmPaper: return "暖米护眼 · 赤陶松石"
        case .graphite: return "精密银灰 · 极客靛紫"
        }
    }

    var previewSwatches: (canvas: UInt32, accent: UInt32, secondaryAccent: UInt32) {
        switch self {
        case .daylight: return (0xF6F8FB, 0x375FB0, 0x08795E)
        case .ocean: return (0xEFF7FA, 0x0284C7, 0x0D9488)
        case .warmPaper: return (0xFAF7F2, 0xC85A32, 0x1F7A5C)
        case .graphite: return (0xF4F5F7, 0x3B5CCC, 0x18794E)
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

    @Published private(set) var systemIsDark: Bool

    private var distributedAppearanceObserver: NSObjectProtocol?

    private init() {
        let savedTheme = UserDefaults.standard.string(forKey: Self.themeKey)
            .flatMap(WatchThemePreset.init(rawValue:)) ?? .daylight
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
        case .daylight: return color(0x26323F, 0xF6F8FB)
        case .ocean: return color(0x09131C, 0xF0F6F9)
        case .warmPaper: return color(0x151311, 0xFAF7F2)
        case .graphite: return color(0x111214, 0xF4F5F7)
        }
    }

    var sidebar: Color {
        switch theme {
        case .daylight: return color(0x2B3744, 0xEDF1F6)
        case .ocean: return color(0x0D1823, 0xE5EFF4)
        case .warmPaper: return color(0x1A1714, 0xF1EDE6)
        case .graphite: return color(0x151619, 0xECEEF1)
        }
    }

    var surface: Color {
        switch theme {
        case .daylight: return color(0x334150, 0xFFFFFF)
        case .ocean: return color(0x111F2C, 0xFFFFFF)
        case .warmPaper: return color(0x201D19, 0xFFFFFF)
        case .graphite: return color(0x181A1E, 0xFAFBFD)
        }
    }

    var elevated: Color {
        switch theme {
        case .daylight: return color(0x3A4959, 0xF1F4F8)
        case .ocean: return color(0x17293A, 0xEBF3F7)
        case .warmPaper: return color(0x292520, 0xF4F0E8)
        case .graphite: return color(0x202328, 0xEFF1F4)
        }
    }

    var hover: Color {
        switch theme {
        case .daylight: return color(0x415264, 0xE8EEF5)
        case .ocean: return color(0x1E3347, 0xDFECF2)
        case .warmPaper: return color(0x322D27, 0xEBE5DA)
        case .graphite: return color(0x262A31, 0xE7EAEF)
        }
    }

    var active: Color {
        switch theme {
        case .daylight: return color(0x495B6F, 0xE0E7F1)
        case .ocean: return color(0x233D54, 0xD2E6F0)
        case .warmPaper: return color(0x3B342C, 0xE4DDD0)
        case .graphite: return color(0x2B2F37, 0xE1E5EC)
        }
    }

    var graphBackground: Color {
        switch theme {
        case .daylight: return color(0x2A3745, 0xFAFBFE)
        case .ocean: return color(0x0C1722, 0xF4F9FB)
        case .warmPaper: return color(0x181512, 0xFCFBF8)
        case .graphite: return color(0x14161A, 0xF6F7F9)
        }
    }

    var border: Color {
        switch theme {
        case .daylight: return color(0x58687A, 0xD9E0E8)
        case .ocean: return color(0x203548, 0xD7E5EC)
        case .warmPaper: return color(0x332E28, 0xE6E0D5)
        case .graphite: return color(0x282B32, 0xE1E4E8)
        }
    }

    var borderStrong: Color {
        switch theme {
        case .daylight: return color(0x6D7E91, 0xC2CDD9)
        case .ocean: return color(0x2E4B63, 0xBBD1DC)
        case .warmPaper: return color(0x463F37, 0xCFC7B8)
        case .graphite: return color(0x363A44, 0xCBD0D8)
        }
    }

    var text: Color {
        switch theme {
        case .daylight: return color(0xE7EDF3, 0x27313B)
        case .ocean: return color(0xECF4F8, 0x0F1D2A)
        case .warmPaper: return color(0xF2EDE6, 0x1C1917)
        case .graphite: return color(0xECEEF2, 0x181A1F)
        }
    }

    var secondary: Color {
        switch theme {
        case .daylight: return color(0xC0CAD5, 0x59636D)
        case .ocean: return color(0x8CA8BD, 0x4A6378)
        case .warmPaper: return color(0xA69E93, 0x635B51)
        case .graphite: return color(0x949AA6, 0x5C626E)
        }
    }

    var tertiary: Color {
        switch theme {
        case .daylight: return color(0x8FA0B2, 0x7E8894)
        case .ocean: return color(0x5E7A90, 0x7A93A6)
        case .warmPaper: return color(0x787066, 0x91887C)
        case .graphite: return color(0x686E7A, 0x8A909C)
        }
    }

    var mint: Color {
        switch theme {
        case .daylight: return color(0x7BE0C3, 0x08795E)
        case .ocean: return color(0x2DD4BF, 0x0D9488)
        case .warmPaper: return color(0x34D399, 0x1F7A5C)
        case .graphite: return color(0x30A46C, 0x18794E)
        }
    }

    var blue: Color {
        switch theme {
        case .daylight: return color(0xA8C8FF, 0x375FB0)
        case .ocean: return color(0x38BDF8, 0x0284C7)
        case .warmPaper: return color(0xE6845E, 0xC85A32)
        case .graphite: return color(0x6E8EF5, 0x3B5CCC)
        }
    }

    var amber: Color {
        switch theme {
        case .daylight: return color(0xF2CA86, 0x8C5908)
        case .graphite: return color(0xE5A000, 0xAD5700)
        default: return color(0xF59E0B, 0xB45309)
        }
    }

    var red: Color {
        switch theme {
        case .daylight: return color(0xF5ABB4, 0xB33445)
        case .graphite: return color(0xE5484D, 0xC52828)
        default: return color(0xF87171, 0xDC2626)
        }
    }

    var accentBadgeFill: Color {
        switch theme {
        case .daylight: return color(0x415264, 0x27313B)
        case .ocean: return color(0x0284C7, 0x0284C7)
        case .warmPaper: return color(0xC85A32, 0xC2562D)
        case .graphite: return color(0x2A2E37, 0x1F232B)
        }
    }

    var accentGradientStart: Color {
        switch theme {
        case .daylight: return Self.hex(0x375FB0)
        case .ocean: return Self.hex(0x0284C7)
        case .warmPaper: return Self.hex(0xD96B43)
        case .graphite: return Self.hex(0x4C5C78)
        }
    }

    var accentGradientEnd: Color {
        switch theme {
        case .daylight: return Self.hex(0x08795E)
        case .ocean: return Self.hex(0x0D9488)
        case .warmPaper: return Self.hex(0xB44A25)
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

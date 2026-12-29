import AppKit
import SwiftUI

enum WatchTypography {
    /// Comfortable 14pt macOS HIG scale (`Body = 14pt`, `Title 3 = 15.5pt`, `Callout = 13pt`, `Subheadline = 12pt`)
    /// with an `11pt` floor for crisp CJK legibility.
    static func custom(_ base: CGFloat, weight: Font.Weight = .regular, design: Font.Design = .default) -> Font {
        let size = max(11.0, base)
        return Font.system(size: size, weight: weight, design: design)
    }

    static var pageTitle: Font { custom(22.0, weight: .bold) }
    static var title: Font { custom(18.0, weight: .semibold) }
    static var section: Font { custom(15.5, weight: .semibold) }
    static var body: Font { custom(14.0) }
    static var bodyStrong: Font { custom(14.0, weight: .semibold) }
    static var caption: Font { custom(13.0) }
    static var captionStrong: Font { custom(13.0, weight: .semibold) }
    static var small: Font { custom(12.0) }
    static var smallStrong: Font { custom(12.0, weight: .semibold) }
    static var mono: Font { custom(13.0, design: .monospaced) }
    static var monoSmall: Font { custom(12.0, design: .monospaced) }
    static var monoMicro: Font { custom(11.0, weight: .medium, design: .monospaced) }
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
    static let appearanceModeKey = "watch.ui.appearanceMode"
    static let legacyDarkKey = "darkAppearance"

    static let shared = WatchThemePreferences()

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
        Palette(dark: effectiveDark)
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

    /// Low-glare cool slate-white page canvas (`#F5F7FA` light / `#111215` dark) letting pure `#FFFFFF` cards float cleanly without harsh borders.
    var background: Color { color(0x111215, 0xF5F7FA) }

    /// Translucent sidebar fallback (live sidebar uses native macOS vibrancy/glass).
    var sidebar: Color { dark ? Color(red: 0.141, green: 0.145, blue: 0.165, opacity: 0.80) : Color(red: 0.965, green: 0.973, blue: 0.988, opacity: 0.82) }

    /// Pure solid primary content cards (`#FFFFFF` light / `#1C1E22` dark).
    var surface: Color { color(0x1C1E22, 0xFFFFFF) }

    /// Subtle recessed cool-slate tray (`#EEF2F7` light / `#16181C` dark) for multi-card workspaces.
    var containerTray: Color { color(0x16181C, 0xEEF2F7) }

    /// Soft cool-grey nested fill (`#F3F5F9` light / `#24272D` dark) for inner telemetry wells, tracks, and summary rows.
    var elevated: Color { color(0x24272D, 0xF3F5F9) }

    /// Low-alpha control track / hover / input fill.
    var controlFill: Color {
        dark ? Color(red: 120/255, green: 120/255, blue: 128/255, opacity: 0.18)
             : Color(red: 120/255, green: 120/255, blue: 128/255, opacity: 0.09)
    }

    var hover: Color {
        dark ? Color(red: 120/255, green: 120/255, blue: 128/255, opacity: 0.20)
             : Color(red: 120/255, green: 120/255, blue: 128/255, opacity: 0.09)
    }

    var active: Color {
        dark ? Color(red: 120/255, green: 120/255, blue: 128/255, opacity: 0.28)
             : Color(red: 120/255, green: 120/255, blue: 128/255, opacity: 0.14)
    }

    /// Unified solid surface for the topology card (eliminates muddy blue-grey tint slab).
    var graphBackground: Color { surface }

    /// Refined slate hairline (`0.8pt`, subtle on `#F5F7FA` canvas without harsh boxiness).
    var border: Color {
        dark ? Color.white.opacity(0.11)
             : Color(red: 15/255, green: 23/255, blue: 42/255, opacity: 0.09)
    }

    var borderStrong: Color {
        dark ? Color.white.opacity(0.20)
             : Color(red: 15/255, green: 23/255, blue: 42/255, opacity: 0.18)
    }

    var text: Color { color(0xF5F5F7, 0x0F172A) }
    var secondary: Color { color(0xA3A6B0, 0x475569) }
    var tertiary: Color { color(0x8E929C, 0x5E6C80) }

    var mint: Color { color(0x34D399, 0x047857) }
    var mintIndicator: Color { color(0x34D399, 0x10B981) }
    var mintFill: Color { color(0x047857, 0x047857) }
    var blue: Color { color(0x38BDF8, 0x0369A1) }
    var accentFill: Color { color(0x0273B0, 0x0369A1) }
    var amber: Color { color(0xFF9F0A, 0xB45309) }
    var amberFill: Color { color(0xB45309, 0xB45309) }
    var red: Color { color(0xFF453A, 0xD70015) }
    var purple: Color { color(0xBF5AF2, 0x6D28D9) }
    var teal: Color { color(0x64D2FF, 0x0E7490) }

    var onAccent: Color { .white }

    var accentBadgeFill: Color { accentFill }
    var accentGradientStart: Color { Self.hex(0x0EA5E9) }
    var accentGradientEnd: Color { Self.hex(0x0369A1) }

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
    let fill: Color?
    let content: Content

    init(_ p: Palette, padding: CGFloat = 14, fill: Color? = nil, @ViewBuilder content: () -> Content) {
        self.p = p
        self.padding = padding
        self.fill = fill
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .watchCardSurface(p, cornerRadius: 16, fill: fill)
    }
}

extension View {
    /// Unified Apple macOS card surface on cool-slate / dark canvas: opaque surface, continuous corners,
    /// subtle `0.75pt` outline, and soft ambient lift shadow.
    func watchCardSurface(_ p: Palette, cornerRadius: CGFloat = 16, fill: Color? = nil) -> some View {
        self
            .background(fill ?? p.surface, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        p.dark
                            ? Color.white.opacity(0.10)
                            : Color(red: 15/255, green: 23/255, blue: 42/255, opacity: 0.085),
                        lineWidth: 0.75
                    )
            }
            .shadow(color: Color.black.opacity(p.dark ? 0.34 : 0.028), radius: 1.5, x: 0, y: 1)
            .shadow(color: Color.black.opacity(p.dark ? 0.22 : 0.038), radius: 8, x: 0, y: 2.5)
    }
}

struct Badge: View {
    let text: String
    let color: Color

    private var greenVariant: Bool? {
        if color == Palette(dark: false).mint { return false }
        if color == Palette(dark: true).mint { return true }
        return nil
    }

    var body: some View {
        let dotColor: Color = {
            switch greenVariant {
            case .some(false): return Palette.hex(0x10B981)
            case .some(true): return Palette.hex(0x34D399)
            case .none: return color
            }
        }()
        let fillColor: Color = {
            switch greenVariant {
            case .some(false): return Palette.hex(0x10B981).opacity(0.115)
            case .some(true): return Palette.hex(0x34D399).opacity(0.15)
            case .none: return color.opacity(0.14)
            }
        }()
        let strokeColor: Color = {
            switch greenVariant {
            case .some(false): return Palette.hex(0x059669).opacity(0.22)
            case .some(true): return Palette.hex(0x34D399).opacity(0.30)
            case .none: return color.opacity(0.32)
            }
        }()

        HStack(spacing: 5) {
            Circle().fill(dotColor).frame(width: 5.5, height: 5.5)
            Text(tr(text))
                .font(WatchTypography.smallStrong)
                .monospacedDigit()
                .contentTransition(.numericText())
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .fixedSize(horizontal: true, vertical: false)
        .foregroundStyle(color)
        .background(fillColor, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(strokeColor, lineWidth: 0.8)
        )
        .accessibilityElement(children: .combine)
    }
}

struct PlanTierBadge: View {
    let plan: String
    let p: Palette

    private enum TierStyle {
        case ultra
        case pro
        case starter
        case team
        case standard
    }

    private var normalizedLabel: String {
        let trimmed = plan.trimmingCharacters(in: .whitespacesAndNewlines)
        let upper = trimmed.uppercased()
        if upper.contains("STARTER") || upper.hasPrefix("ANTIGRAVITY STAR") {
            return "STARTER"
        }
        return trimmed
    }

    private var tierStyle: TierStyle {
        let upper = normalizedLabel.uppercased()
        if upper.contains("STARTER") {
            return .starter
        }
        if upper.contains("ULTRA") || upper.contains("MAX") {
            return .ultra
        }
        if upper.contains("PRO") || upper.contains("PLUS") {
            return .pro
        }
        if upper.contains("TEAM") || upper.contains("ENTERPRISE") || upper.contains("GCP")
            || upper.contains("BUSINESS") || upper.contains("WORKSPACE") || upper.contains("EDU") {
            return .team
        }
        return .standard
    }

    var body: some View {
        let style = tierStyle
        let fg: Color = {
            switch style {
            case .ultra:
                return Palette.hex(0x3B1500)
            case .pro, .team:
                return .white
            case .starter:
                return p.dark ? Palette.hex(0xFECACA) : Palette.hex(0xB91C1C)
            case .standard:
                return p.dark ? Palette.hex(0xE2E8F0) : Palette.hex(0x334155)
            }
        }()
        let bg: Color = {
            switch style {
            case .ultra:
                return Palette.hex(0xF59E0B)
            case .pro:
                return p.accentFill
            case .starter:
                return p.dark ? Palette.hex(0x7F1D1D) : Palette.hex(0xFEE2E2)
            case .team:
                return Palette.hex(0x0F766E)
            case .standard:
                return p.dark ? Color.white.opacity(0.14) : Palette.hex(0xE2E8F0)
            }
        }()
        let stroke: Color = {
            switch style {
            case .ultra:
                return Palette.hex(0xD97706).opacity(0.55)
            case .pro:
                return p.accentFill.opacity(0.45)
            case .starter:
                return (p.dark ? Palette.hex(0xF87171) : Palette.hex(0xFCA5A5)).opacity(0.65)
            case .team:
                return Palette.hex(0x0D9488).opacity(0.45)
            case .standard:
                return p.dark ? Color.white.opacity(0.22) : Palette.hex(0xCBD5E1)
            }
        }()

        Text(normalizedLabel)
            .font(WatchTypography.smallStrong)
            .monospacedDigit()
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 8.5)
            .padding(.vertical, 2.5)
            .foregroundStyle(fg)
            .background(bg, in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(stroke, lineWidth: 0.85)
            )
    }
}

/// Crisp monospace tag for technical identifiers (IP, ASN, port, slot ID, digest).
struct MonospaceTag: View {
    let text: String
    let p: Palette
    var tint: Color? = nil

    var body: some View {
        let fg = tint ?? p.secondary
        let bg = tint != nil ? fg.opacity(0.10) : p.elevated
        Text(text)
            .font(WatchTypography.monoMicro)
            .monospacedDigit()
            .lineLimit(1)
            .padding(.horizontal, 6.5)
            .padding(.vertical, 2.5)
            .foregroundStyle(fg)
            .background(bg, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
    }
}

/// Apple HIG-compliant motion primitives: brief, zero-overshoot, cancelable mid-flight,
/// and automatically degraded when `accessibilityReduceMotion` is enabled.
enum WatchMotion {
    static func pill(reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : .snappy(duration: 0.22, extraBounce: 0)
    }

    static func content(reduceMotion: Bool) -> Animation? {
        reduceMotion ? .easeOut(duration: 0.10) : .smooth(duration: 0.18)
    }

    static func pageTransition(reduceMotion: Bool) -> AnyTransition {
        if reduceMotion {
            return .opacity
        }
        return .asymmetric(
            insertion: .opacity.combined(with: .offset(y: 4)),
            removal: .opacity
        )
    }
}

/// Subtle tactile press state for custom macOS controls (honors Reduce Motion).
struct WatchPressButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var pressedScale: CGFloat = 0.985

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.80 : 1.0)
            .scaleEffect(configuration.isPressed && !reduceMotion ? pressedScale : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

struct WatchSoftAccentButtonStyle: ButtonStyle {
    let p: Palette
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovered = false

    func makeBody(configuration: Configuration) -> some View {
        let activeHover = hovered && isEnabled
        let fg: Color = activeHover
            ? (p.dark ? Palette.hex(0x38BDF8) : Palette.hex(0x0369A1))
            : p.text
        let bg: Color = activeHover
            ? (p.dark ? Palette.hex(0x0EA5E9).opacity(0.20) : Palette.hex(0x0284C7).opacity(0.10))
            : p.elevated
        let stroke: Color = activeHover
            ? (p.dark ? Palette.hex(0x38BDF8).opacity(0.42) : Palette.hex(0x0284C7).opacity(0.34))
            : p.borderStrong

        configuration.label
            .foregroundStyle(fg)
            .padding(.horizontal, 9.5)
            .padding(.vertical, 3.5)
            .frame(minHeight: 23)
            .background(bg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(stroke, lineWidth: 0.75)
            )
            .contentShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .opacity(isEnabled ? (configuration.isPressed ? 0.82 : 1.0) : 0.45)
            .scaleEffect(configuration.isPressed && isEnabled && !reduceMotion ? 0.985 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: activeHover)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
            .onHover { hovered = $0 }
    }
}

struct WatchSidebarRowStyle: ButtonStyle {
    let selected: Bool
    let p: Palette
    var namespace: Namespace.ID? = nil
    var matchedID: String = "sidebarActivePill"
    @State private var hovered = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background {
                if selected {
                    if let namespace, !reduceMotion {
                        Capsule()
                            .fill(p.accentFill)
                            .shadow(color: p.accentFill.opacity(p.dark ? 0.30 : 0.18), radius: 6, x: 0, y: 2)
                            .matchedGeometryEffect(id: matchedID, in: namespace)
                    } else {
                        Capsule()
                            .fill(p.accentFill)
                            .shadow(color: p.accentFill.opacity(p.dark ? 0.30 : 0.18), radius: 6, x: 0, y: 2)
                    }
                } else if hovered {
                    Capsule().fill(p.hover)
                }
            }
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.985 : 1.0)
            .opacity(configuration.isPressed ? 0.86 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: hovered)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.10), value: configuration.isPressed)
            .onHover { hovered = $0 }
    }
}

extension View {
    @ViewBuilder
    func watchScrollEdgeEffect() -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.scrollEdgeEffectStyle(.soft, for: .top)
        } else {
            self
        }
        #else
        self
        #endif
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
                .buttonStyle(WatchPressButtonStyle())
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
                .strokeBorder(borderColor, lineWidth: 0.5)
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
        .padding(.vertical, 9)
        .background(p.surface)
        .overlay(alignment: .bottom) {
            Rectangle().fill(p.border).frame(height: 0.5)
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
            .buttonStyle(WatchPressButtonStyle())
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
        .padding(11)
        .background(tint.opacity(p.dark ? 0.12 : 0.07), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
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
    let refreshing: Bool
    let action: () -> Void

    var body: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            BackgroundRefreshControl(refreshing: refreshing, action: action)
                .keyboardShortcut("r", modifiers: .command)
                .help(tr("立即重测并刷新当前状态（⌘R）"))
        }
    }
}
#endif

private struct MonitorRefreshToolbarCompat: ToolbarContent {
    let refreshing: Bool
    let action: () -> Void

    var body: some ToolbarContent {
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
        refreshing: Bool,
        action: @escaping () -> Void
    ) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.toolbar {
                MonitorRefreshToolbar26(
                    refreshing: refreshing,
                    action: action
                )
            }
        } else {
            self.toolbar {
                MonitorRefreshToolbarCompat(
                    refreshing: refreshing,
                    action: action
                )
            }
        }
        #else
        self.toolbar {
            MonitorRefreshToolbarCompat(
                refreshing: refreshing,
                action: action
            )
        }
        #endif
    }
}

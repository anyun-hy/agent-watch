import CoreFoundation
import Foundation
import SwiftUI

enum WatchLanguage: String, CaseIterable, Identifiable, Codable, Sendable {
    case system = "system"
    case zhHans = "zh-Hans"
    case zhHant = "zh-Hant"
    case en = "en"
    case ja = "ja"
    case ko = "ko"

    var id: String { rawValue }

    func menuTitle(currentEffective: WatchLanguage) -> String {
        switch self {
        case .system:
            switch currentEffective {
            case .zhHans, .system: return "跟随系统"
            case .zhHant: return "跟隨系統"
            case .en: return "Follow System"
            case .ja: return "システム設定に従う"
            case .ko: return "시스템 설정 따르기"
            }
        case .zhHans: return "简体中文"
        case .zhHant: return "繁體中文"
        case .en: return "English"
        case .ja: return "日本語"
        case .ko: return "한국어"
        }
    }

    var shortBadge: String {
        switch self {
        case .system: return WatchLanguage.resolveSystemLanguage().shortBadge
        case .zhHans: return "简中"
        case .zhHant: return "繁中"
        case .en: return "EN"
        case .ja: return "日本語"
        case .ko: return "한국어"
        }
    }

    var localeIdentifier: String {
        switch self {
        case .system: return Self.resolveSystemLanguage().localeIdentifier
        case .zhHans: return "zh-Hans"
        case .zhHant: return "zh-Hant"
        case .en: return "en"
        case .ja: return "ja"
        case .ko: return "ko"
        }
    }

    var lprojName: String { localeIdentifier }

    static func resolveSystemLanguage() -> WatchLanguage {
        for pref in Locale.preferredLanguages {
            let lower = pref.lowercased()
            if lower.hasPrefix("zh-hant") || lower.hasPrefix("zh-tw") || lower.hasPrefix("zh-hk") || lower.hasPrefix("zh-mo") {
                return .zhHant
            }
            if lower.hasPrefix("zh") {
                return .zhHans
            }
            if lower.hasPrefix("ja") {
                return .ja
            }
            if lower.hasPrefix("ko") {
                return .ko
            }
            if lower.hasPrefix("en") {
                return .en
            }
        }
        return .zhHans
    }
}

enum WatchFontScale: String, CaseIterable, Identifiable, Codable, Sendable {
    case compact = "compact"
    case standard = "standard"
    case comfortable = "comfortable"

    var id: String { rawValue }

    var delta: CGFloat {
        switch self {
        case .compact: return -1.0
        case .standard: return 0.0
        case .comfortable: return 1.5
        }
    }

    func title(in lang: WatchLanguage) -> String {
        switch (self, lang) {
        case (.compact, .zhHant): return "緊湊"
        case (.compact, .en): return "Compact"
        case (.compact, .ja): return "コンパクト"
        case (.compact, .ko): return "조밀"
        case (.compact, _): return "紧凑"

        case (.standard, .zhHant): return "標準（預設）"
        case (.standard, .en): return "Standard"
        case (.standard, .ja): return "標準"
        case (.standard, .ko): return "표준"
        case (.standard, _): return "标准（默认）"

        case (.comfortable, .zhHant): return "舒適大字"
        case (.comfortable, .en): return "Comfortable Large"
        case (.comfortable, .ja): return "大きめ（快適）"
        case (.comfortable, .ko): return "크게 (편안함)"
        case (.comfortable, _): return "舒适大字"
        }
    }

    func shortTitle(in lang: WatchLanguage) -> String {
        switch (self, lang) {
        case (.compact, .zhHant): return "緊湊"
        case (.compact, .en): return "Compact"
        case (.compact, .ja): return "小"
        case (.compact, .ko): return "작게"
        case (.compact, _): return "紧凑"

        case (.standard, .zhHant): return "標準"
        case (.standard, .en): return "Std"
        case (.standard, .ja): return "標準"
        case (.standard, .ko): return "표준"
        case (.standard, _): return "标准"

        case (.comfortable, .zhHant): return "大字"
        case (.comfortable, .en): return "Large"
        case (.comfortable, .ja): return "大"
        case (.comfortable, .ko): return "크게"
        case (.comfortable, _): return "大字"
        }
    }
}

final class WatchDisplayPreferences: ObservableObject, @unchecked Sendable {
    static let languageKey = "watch.ui.language"
    static let fontScaleKey = "watch.ui.fontScale"

    static let shared = WatchDisplayPreferences()

    private let stateLock = NSLock()
    private var cachedLanguage: WatchLanguage
    private var cachedFontScale: WatchFontScale
    private var bundleCache: [String: Bundle] = [:]

    @Published var language: WatchLanguage {
        didSet {
            guard oldValue != language else { return }
            stateLock.lock()
            cachedLanguage = language
            stateLock.unlock()
            UserDefaults.standard.set(language.rawValue, forKey: Self.languageKey)
            Self.applyAppleLanguagesOverride(for: language)
            revision &+= 1
        }
    }

    @Published var fontScale: WatchFontScale {
        didSet {
            guard oldValue != fontScale else { return }
            stateLock.lock()
            cachedFontScale = fontScale
            stateLock.unlock()
            UserDefaults.standard.set(fontScale.rawValue, forKey: Self.fontScaleKey)
            revision &+= 1
        }
    }

    @Published private(set) var revision: UInt64 = 0

    private init() {
        let savedLang = UserDefaults.standard.string(forKey: Self.languageKey)
            .flatMap(WatchLanguage.init(rawValue:)) ?? .system
        let savedScale = UserDefaults.standard.string(forKey: Self.fontScaleKey)
            .flatMap(WatchFontScale.init(rawValue:)) ?? .standard
        self.cachedLanguage = savedLang
        self.cachedFontScale = savedScale
        self.language = savedLang
        self.fontScale = savedScale
        Self.applyAppleLanguagesOverride(for: savedLang)
    }

    static func syncLaunchLanguageDefaults() {
        let savedLang = UserDefaults.standard.string(forKey: Self.languageKey)
            .flatMap(WatchLanguage.init(rawValue:)) ?? .system
        applyAppleLanguagesOverride(for: savedLang)
    }

    private static func applyAppleLanguagesOverride(for setting: WatchLanguage) {
        if setting == .system {
            UserDefaults.standard.removeObject(forKey: "AppleLanguages")
        } else {
            UserDefaults.standard.set([setting.localeIdentifier], forKey: "AppleLanguages")
        }
    }

    var currentLanguageSetting: WatchLanguage {
        stateLock.lock()
        defer { stateLock.unlock() }
        return cachedLanguage
    }

    var effectiveLanguage: WatchLanguage {
        let setting = currentLanguageSetting
        return setting == .system ? WatchLanguage.resolveSystemLanguage() : setting
    }

    var fontDelta: CGFloat {
        stateLock.lock()
        defer { stateLock.unlock() }
        return cachedFontScale.delta
    }

    var activeLocale: Locale {
        Locale(identifier: effectiveLanguage.localeIdentifier)
    }

    func stepFontScaleUp() {
        switch fontScale {
        case .compact: fontScale = .standard
        case .standard, .comfortable: fontScale = .comfortable
        }
    }

    func stepFontScaleDown() {
        switch fontScale {
        case .comfortable: fontScale = .standard
        case .standard, .compact: fontScale = .compact
        }
    }

    func resetFontScale() {
        fontScale = .standard
    }

    func localizedBundle(for lang: WatchLanguage) -> Bundle? {
        let lproj = lang.lprojName
        stateLock.lock()
        if let hit = bundleCache[lproj] {
            stateLock.unlock()
            return hit
        }
        stateLock.unlock()
        guard let path = Bundle.main.path(forResource: lproj, ofType: "lproj"),
              let b = Bundle(path: path) else {
            return nil
        }
        stateLock.lock()
        bundleCache[lproj] = b
        stateLock.unlock()
        return b
    }
}

enum WatchL10n {
    private static let cacheLock = NSLock()
    private static var dynamicCache: [String: String] = [:]
    private static var dynamicCacheLang: WatchLanguage = .zhHans

    private static let zhHantTermPairs: [(String, String)] = [
        ("操作系统", "作業系統"),
        ("系统设置", "系統設定"),
        ("环境设置", "環境設定"),
        ("默认", "預設"),
        ("软件", "軟體"),
        ("网络", "網路"),
        ("网卡", "網卡"),
        ("网关", "閘道"),
        ("内存", "記憶體"),
        ("缓存", "快取"),
        ("文件", "檔案"),
        ("文件夹", "資料夾"),
        ("数据", "資料"),
        ("信息", "資訊"),
        ("账号", "帳號"),
        ("登录", "登入"),
        ("服务器", "伺服器"),
        ("客户端", "用戶端"),
        ("端口", "連接埠"),
        ("进程", "程序"),
        ("线程", "執行緒"),
        ("剪贴板", "剪貼簿"),
        ("刷新", "重新整理"),
        ("导入", "匯入"),
        ("导出", "匯出"),
        ("粘贴", "貼上"),
        ("点击", "點擊"),
        ("菜单", "選單"),
        ("带宽", "頻寬"),
        ("丢包", "封包遺失"),
        ("内核", "核心"),
        ("签名", "簽章"),
        ("验签", "驗簽"),
        ("哈希", "雜湊"),
        ("校验", "驗證"),
        ("证书", "憑證"),
        ("链接", "連結"),
        ("配置", "設定"),
        ("设置", "設定"),
        ("未激活", "未啟用"),
        ("启用", "啟用"),
        ("禁用", "停用"),
    ]

    static func toTraditionalChinese(_ text: String) -> String {
        guard !text.isEmpty else { return text }
        var preprocessed = text
        for (hans, hant) in zhHantTermPairs {
            if preprocessed.contains(hans) {
                preprocessed = preprocessed.replacingOccurrences(of: hans, with: hant)
            }
        }
        let mutable = NSMutableString(string: preprocessed)
        CFStringTransform(mutable, nil, "Hans-Hant" as CFString, false)
        return mutable as String
    }

    static func translate(_ raw: String, to targetLang: WatchLanguage? = nil) -> String {
        guard !raw.isEmpty else { return raw }
        let lang = targetLang ?? WatchDisplayPreferences.shared.effectiveLanguage
        if lang == .zhHans {
            return raw
        }
        if !containsCJK(raw) {
            return raw
        }

        cacheLock.lock()
        if dynamicCacheLang != lang {
            dynamicCache.removeAll(keepingCapacity: true)
            dynamicCacheLang = lang
        } else if let cached = dynamicCache[raw] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()

        let resolved = translateUncached(raw, lang: lang)

        cacheLock.lock()
        if dynamicCache.count >= 2048 {
            dynamicCache.removeAll(keepingCapacity: true)
        }
        dynamicCache[raw] = resolved
        cacheLock.unlock()
        return resolved
    }

    private static func containsCJK(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            if (0x4E00...0x9FFF).contains(scalar.value) || (0x3400...0x4DBF).contains(scalar.value) {
                return true
            }
        }
        return false
    }

    private static func translateUncached(_ raw: String, lang: WatchLanguage) -> String {
        // 1. Exact catalog lookup
        if let exact = GeneratedL10nCatalog.exact(raw, lang: lang) {
            return exact
        }

        // 2. Bundle .lproj lookup if available
        if let bundle = WatchDisplayPreferences.shared.localizedBundle(for: lang) {
            let sentinel = "\u{0007}__NOT_FOUND__\u{0007}"
            let hit = bundle.localizedString(forKey: raw, value: sentinel, table: nil)
            if hit != sentinel && hit != raw {
                return hit
            }
        }

        // 3. Compiled regex template patterns (recursively translating captured arguments)
        if let patterned = GeneratedL10nCatalog.matchTemplate(raw, lang: lang, recurse: { sub in
            sub == raw ? sub : translate(sub, to: lang)
        }) {
            return patterned
        }

        // 4. Multi-line / composite separator fallback (`\n`, ` · `, `　`, `；`, `：`)
        for sep in ["\n", " · ", "　", "；"] {
            if raw.contains(sep) {
                let parts = raw.components(separatedBy: sep)
                if parts.count > 1 {
                    let mapped = parts.map { part in
                        part.isEmpty ? part : translate(part, to: lang)
                    }
                    let joined = mapped.joined(separator: sep)
                    if joined != raw {
                        return joined
                    }
                }
            }
        }

        if let colonRange = raw.range(of: "：") {
            let lhs = String(raw[..<colonRange.lowerBound])
            let rhs = String(raw[colonRange.upperBound...])
            if !lhs.isEmpty && !rhs.isEmpty {
                let tl = translate(lhs, to: lang)
                let trhs = translate(rhs, to: lang)
                if tl != lhs || trhs != rhs {
                    let outColon = (lang == .en || lang == .ko) ? ": " : "："
                    return tl + outColon + trhs
                }
            }
        }

        // 5. Deterministic Traditional Chinese converter
        if lang == .zhHant {
            return toTraditionalChinese(raw)
        }

        return raw
    }
}

@inline(__always)
func tr(_ text: String) -> String {
    WatchL10n.translate(text)
}

private struct WatchDisplayEnvironmentModifier: ViewModifier {
    @ObservedObject private var prefs = WatchDisplayPreferences.shared

    func body(content: Content) -> some View {
        content
            .environment(\.locale, prefs.activeLocale)
            .id("\(prefs.effectiveLanguage.rawValue)-\(prefs.fontScale.rawValue)")
    }
}

extension View {
    func watchDisplayEnvironment() -> some View {
        modifier(WatchDisplayEnvironmentModifier())
    }
}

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

    private static let systemLangLock = NSLock()
    private static var cachedSystemLanguage: WatchLanguage = computeSystemLanguage()

    static func resolveSystemLanguage() -> WatchLanguage {
        systemLangLock.lock()
        let lang = cachedSystemLanguage
        systemLangLock.unlock()
        return lang
    }

    @discardableResult
    static func refreshSystemLanguageCache() -> WatchLanguage {
        let computed = computeSystemLanguage()
        systemLangLock.lock()
        cachedSystemLanguage = computed
        systemLangLock.unlock()
        return computed
    }

    private static func globalSystemPreferredLanguages() -> [String] {
        // Read macOS global system AppleLanguages directly (NSGlobalDomain / -g),
        // bypassing any stale app-domain UserDefaults "AppleLanguages" override or
        // in-process Foundation startup cache.
        if let anyHost = CFPreferencesCopyValue(
            "AppleLanguages" as CFString,
            kCFPreferencesAnyApplication,
            kCFPreferencesCurrentUser,
            kCFPreferencesAnyHost
        ) as? [String], !anyHost.isEmpty {
            return anyHost
        }
        if let currentHost = CFPreferencesCopyValue(
            "AppleLanguages" as CFString,
            kCFPreferencesAnyApplication,
            kCFPreferencesCurrentUser,
            kCFPreferencesCurrentHost
        ) as? [String], !currentHost.isEmpty {
            return currentHost
        }
        return Locale.preferredLanguages
    }

    private static func computeSystemLanguage() -> WatchLanguage {
        for pref in globalSystemPreferredLanguages() {
            let lower = pref.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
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
        return .en
    }
}

final class WatchDisplayPreferences: ObservableObject, @unchecked Sendable {
    static let languageKey = "watch.ui.language"

    static let shared = WatchDisplayPreferences()

    private let stateLock = NSLock()
    private var cachedLanguage: WatchLanguage
    private var cachedSystemEffective: WatchLanguage
    private var effectiveLanguageRawByte: UInt8
    private var bundleCache: [String: Bundle] = [:]
    private var localeChangeToken: NSObjectProtocol?

    private static func rawByte(for lang: WatchLanguage) -> UInt8 {
        switch lang {
        case .zhHans, .system: return 0
        case .zhHant: return 1
        case .en: return 2
        case .ja: return 3
        case .ko: return 4
        }
    }

    private static func langFromByte(_ byte: UInt8) -> WatchLanguage {
        switch byte {
        case 1: return .zhHant
        case 2: return .en
        case 3: return .ja
        case 4: return .ko
        default: return .zhHans
        }
    }

    @Published var language: WatchLanguage {
        didSet {
            guard oldValue != language else { return }
            let freshSys = (language == .system) ? WatchLanguage.refreshSystemLanguageCache() : nil
            stateLock.lock()
            cachedLanguage = language
            if let freshSys {
                cachedSystemEffective = freshSys
            }
            let eff = (language == .system) ? cachedSystemEffective : language
            effectiveLanguageRawByte = Self.rawByte(for: eff)
            stateLock.unlock()
            UserDefaults.standard.set(language.rawValue, forKey: Self.languageKey)
            Self.clearLegacyAppAppleLanguagesOverride()
            revision &+= 1
        }
    }

    @Published private(set) var revision: UInt64 = 0

    private init() {
        Self.clearLegacyAppAppleLanguagesOverride()
        let savedLang = UserDefaults.standard.string(forKey: Self.languageKey)
            .flatMap(WatchLanguage.init(rawValue:)) ?? .system
        let sysLang = WatchLanguage.refreshSystemLanguageCache()
        self.cachedLanguage = savedLang
        self.cachedSystemEffective = sysLang
        let eff = (savedLang == .system) ? sysLang : savedLang
        self.effectiveLanguageRawByte = Self.rawByte(for: eff)
        self.language = savedLang
        self.localeChangeToken = NotificationCenter.default.addObserver(
            forName: NSLocale.currentLocaleDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            let updatedSys = WatchLanguage.refreshSystemLanguageCache()
            self.stateLock.lock()
            let changed = (self.cachedSystemEffective != updatedSys)
            self.cachedSystemEffective = updatedSys
            let isSystem = (self.cachedLanguage == .system)
            if isSystem {
                self.effectiveLanguageRawByte = Self.rawByte(for: updatedSys)
            }
            self.stateLock.unlock()
            if changed && isSystem {
                self.revision &+= 1
            }
        }
    }

    deinit {
        if let localeChangeToken {
            NotificationCenter.default.removeObserver(localeChangeToken)
        }
    }

    static func syncLaunchLanguageDefaults() {
        clearLegacyAppAppleLanguagesOverride()
        _ = WatchLanguage.refreshSystemLanguageCache()
    }

    private static func clearLegacyAppAppleLanguagesOverride() {
        if UserDefaults.standard.object(forKey: "AppleLanguages") != nil {
            UserDefaults.standard.removeObject(forKey: "AppleLanguages")
        }
        CFPreferencesSetAppValue("AppleLanguages" as CFString, nil, kCFPreferencesCurrentApplication)
    }

    var currentLanguageSetting: WatchLanguage {
        stateLock.lock()
        defer { stateLock.unlock() }
        return cachedLanguage
    }

    @inline(__always)
    var effectiveLanguage: WatchLanguage {
        Self.langFromByte(effectiveLanguageRawByte)
    }

    var activeLocale: Locale {
        Locale(identifier: effectiveLanguage.localeIdentifier)
    }

    var selectorBadgeLabel: String {
        let eff = effectiveLanguage
        if currentLanguageSetting == .system {
            let prefix: String = {
                switch eff {
                case .zhHans, .system: return "系统"
                case .zhHant: return "系統"
                case .en: return "Auto"
                case .ja: return "自動"
                case .ko: return "자동"
                }
            }()
            return "\(prefix) · \(eff.shortBadge)"
        }
        return eff.shortBadge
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
    private static let maxDynamicCacheEntries = 4096
    private static var dynamicCacheCurrent: [String: String] = [:]
    private static var dynamicCachePrevious: [String: String] = [:]
    private static var dynamicCacheLang: WatchLanguage = .zhHans
    private static let reverseLock = NSLock()
    private static var cachedReverseToZhHans: [String: String]?

    private static func reverseCanonicalZhHans(_ raw: String) -> String? {
        reverseLock.lock()
        if let map = cachedReverseToZhHans {
            reverseLock.unlock()
            return map[raw]
        }
        var map: [String: String] = [:]
        map.reserveCapacity(GeneratedL10nCatalog.enExact.count * 3)
        for dict in [
            GeneratedL10nCatalog.enExact,
            GeneratedL10nCatalog.jaExact,
            GeneratedL10nCatalog.koExact,
            GeneratedL10nCatalog.zhHantExact,
        ] {
            for (zh, loc) in dict where !loc.isEmpty && loc != zh {
                if map[loc] == nil {
                    map[loc] = zh
                }
            }
        }
        cachedReverseToZhHans = map
        reverseLock.unlock()
        return map[raw]
    }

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
            if let canonical = reverseCanonicalZhHans(raw) {
                return canonical
            }
            return raw
        }
        let sourceKey: String
        if containsCJK(raw) {
            sourceKey = reverseCanonicalZhHans(raw) ?? raw
        } else if let canonical = reverseCanonicalZhHans(raw) {
            sourceKey = canonical
        } else {
            return raw
        }

        cacheLock.lock()
        if dynamicCacheLang != lang {
            dynamicCacheCurrent.removeAll(keepingCapacity: true)
            dynamicCachePrevious.removeAll(keepingCapacity: true)
            dynamicCacheLang = lang
        } else if let cached = dynamicCacheCurrent[sourceKey] {
            cacheLock.unlock()
            return cached
        } else if let older = dynamicCachePrevious[sourceKey] {
            dynamicCacheCurrent[sourceKey] = older
            cacheLock.unlock()
            return older
        }
        cacheLock.unlock()

        let resolved = translateUncached(sourceKey, lang: lang)

        cacheLock.lock()
        if dynamicCacheLang == lang {
            if dynamicCacheCurrent.count >= maxDynamicCacheEntries {
                dynamicCachePrevious = dynamicCacheCurrent
                dynamicCacheCurrent.removeAll(keepingCapacity: true)
            }
            dynamicCacheCurrent[sourceKey] = resolved
        }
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

private struct WatchLanguageRevisionKey: EnvironmentKey {
    static let defaultValue: UInt64 = 0
}

extension EnvironmentValues {
    var watchLanguageRevision: UInt64 {
        get { self[WatchLanguageRevisionKey.self] }
        set { self[WatchLanguageRevisionKey.self] = newValue }
    }
}

private struct WatchDisplayEnvironmentModifier: ViewModifier {
    @ObservedObject private var prefs = WatchDisplayPreferences.shared
    @ObservedObject private var themePrefs = WatchThemePreferences.shared
    let resetIdentity: Bool

    @ViewBuilder
    func body(content: Content) -> some View {
        let base = content
            .environment(\.locale, prefs.activeLocale)
            .environment(\.watchLanguageRevision, prefs.revision)
            .preferredColorScheme(themePrefs.preferredColorScheme)
        if resetIdentity {
            base.id("\(prefs.revision)-\(themePrefs.fontScale.rawValue)")
        } else {
            base
        }
    }
}

extension View {
    func watchDisplayEnvironment(resetIdentity: Bool = true) -> some View {
        modifier(WatchDisplayEnvironmentModifier(resetIdentity: resetIdentity))
    }
}

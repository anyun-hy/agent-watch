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
        DispatchQueue.global(qos: .utility).async {
            WatchL10n.prewarm()
        }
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

    private static let reverseToZhHans: [String: String] = {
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
        return map
    }()

    static func prewarm() {
        GeneratedL10nCatalog.prewarm()
        _ = reverseToZhHans.count
    }

    @inline(__always)
    private static func reverseCanonicalZhHans(_ raw: String) -> String? {
        reverseToZhHans[raw]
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

    static func resolve(_ key: WatchL10nKey, to targetLang: WatchLanguage? = nil) -> String {
        let lang = targetLang ?? WatchDisplayPreferences.shared.effectiveLanguage
        switch key.payload {
        case .preformattedZh(let zh):
            return lang == .zhHans ? zh : translate(zh, to: lang)
        case .literal(let lit):
            guard !lit.isEmpty else { return lit }
            if lang == .zhHans { return lit }
            if let hit = GeneratedL10nCatalog.exact(lit, lang: lang) {
                return hit
            }
            return translate(lit, to: lang)
        case .interpolated(let templateKey, let fallbackZh, let args):
            if lang == .zhHans { return fallbackZh }
            if let tpl = GeneratedL10nCatalog.template(templateKey, lang: lang) {
                let translatedArgs = args.map { arg in
                    (!arg.isEmpty && containsCJK(arg)) ? translate(arg, to: lang) : arg
                }
                return GeneratedL10nCatalog.substitutePlaceholders(tpl, args: translatedArgs)
            }
            return translate(fallbackZh, to: lang)
        }
    }

    static func translate(_ raw: String, to targetLang: WatchLanguage? = nil) -> String {
        guard !raw.isEmpty else { return raw }
        let lang = targetLang ?? WatchDisplayPreferences.shared.effectiveLanguage
        let (hasCJK, hasLetters) = classifyText(raw)

        // Pure digits, IPs, ports, timestamps, and punctuation never require translation in any locale.
        if !hasCJK && !hasLetters {
            return raw
        }

        if lang == .zhHans {
            if hasCJK { return raw }
            return reverseCanonicalZhHans(raw) ?? raw
        }

        // 1. Lock-free O(1) direct exact catalog lookup before touching any lock or reverse table.
        if hasCJK, let exactHit = GeneratedL10nCatalog.exact(raw, lang: lang) {
            return exactHit
        }

        // 2. Non-CJK text (English tokens, hostnames, or pre-localized strings from another locale):
        // resolve completely lock-free via static reverse table before touching dynamic cache lock.
        let sourceKey: String
        if hasCJK {
            sourceKey = raw
        } else {
            if lang == .en {
                return raw
            }
            guard let canonical = reverseCanonicalZhHans(raw) else {
                return raw
            }
            if let exactHit = GeneratedL10nCatalog.exact(canonical, lang: lang) {
                return exactHit
            }
            sourceKey = canonical
        }

        // 3. Direct O(1) dynamic cache lookup for CJK composite / template strings.
        cacheLock.lock()
        if dynamicCacheLang != lang {
            dynamicCacheCurrent.removeAll(keepingCapacity: true)
            dynamicCachePrevious.removeAll(keepingCapacity: true)
            dynamicCacheLang = lang
        } else if let cached = dynamicCacheCurrent[raw] {
            cacheLock.unlock()
            return cached
        } else if let older = dynamicCachePrevious[raw] {
            dynamicCacheCurrent[raw] = older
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
            dynamicCacheCurrent[raw] = resolved
        }
        cacheLock.unlock()
        return resolved
    }

    @inline(__always)
    fileprivate static func classifyText(_ s: String) -> (hasCJK: Bool, hasLetters: Bool) {
        var hasCJK = false
        var hasLetters = false
        for scalar in s.unicodeScalars {
            let v = scalar.value
            if (0x4E00...0x9FFF).contains(v) || (0x3400...0x4DBF).contains(v) || (0xF900...0xFAFF).contains(v) {
                hasCJK = true
                if hasLetters { break }
            } else if (0x41...0x5A).contains(v) || (0x61...0x7A).contains(v)
                || (0x3040...0x30FF).contains(v) || (0xAC00...0xD7AF).contains(v)
                || (v >= 0xC0 && scalar.properties.isAlphabetic) {
                hasLetters = true
                if hasCJK { break }
            }
        }
        return (hasCJK, hasLetters)
    }

    fileprivate static func containsCJK(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            let v = scalar.value
            if (0x4E00...0x9FFF).contains(v) || (0x3400...0x4DBF).contains(v) || (0xF900...0xFAFF).contains(v) {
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

        // 2. Zero-regex first/last-scalar indexed literal template slicing
        if let patterned = GeneratedL10nCatalog.matchTemplate(raw, lang: lang, recurse: { sub in
            (sub == raw || !containsCJK(sub)) ? sub : translate(sub, to: lang)
        }) {
            return patterned
        }

        // 3. Multi-line / composite separator fallback (`\n`, ` · `, `　`, `；`, `：`)
        for sep in ["\n", " · ", "　", "；"] {
            if raw.contains(sep) {
                let parts = raw.components(separatedBy: sep)
                if parts.count > 1 {
                    let mapped = parts.map { part in
                        (part.isEmpty || !containsCJK(part)) ? part : translate(part, to: lang)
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
                let tl = containsCJK(lhs) ? translate(lhs, to: lang) : lhs
                let trhs = containsCJK(rhs) ? translate(rhs, to: lang) : rhs
                if tl != lhs || trhs != rhs {
                    let outColon = (lang == .en || lang == .ko) ? ": " : "："
                    return tl + outColon + trhs
                }
            }
        }

        // 4. Bundle .lproj lookup if available
        if let bundle = WatchDisplayPreferences.shared.localizedBundle(for: lang) {
            let sentinel = "\u{0007}__NOT_FOUND__\u{0007}"
            let hit = bundle.localizedString(forKey: raw, value: sentinel, table: nil)
            if hit != sentinel && hit != raw {
                return hit
            }
        }

        // 5. Deterministic Traditional Chinese converter
        if lang == .zhHant {
            return toTraditionalChinese(raw)
        }

        return raw
    }
}

struct WatchL10nKey: ExpressibleByStringLiteral, ExpressibleByStringInterpolation {
    fileprivate enum Payload {
        case literal(String)
        case preformattedZh(String)
        case interpolated(templateKey: String, fallbackZh: String, args: [String])
    }

    fileprivate let payload: Payload

    init(stringLiteral value: String) {
        self.payload = .literal(value)
    }

    init(stringInterpolation: StringInterpolation) {
        if stringInterpolation.args.isEmpty {
            self.payload = .literal(stringInterpolation.fallbackZh)
        } else if stringInterpolation.isZhHansFastPath {
            self.payload = .preformattedZh(stringInterpolation.fallbackZh)
        } else {
            self.payload = .interpolated(
                templateKey: stringInterpolation.templateKey,
                fallbackZh: stringInterpolation.fallbackZh,
                args: stringInterpolation.args
            )
        }
    }

    struct StringInterpolation: StringInterpolationProtocol {
        fileprivate let isZhHansFastPath: Bool
        fileprivate var templateKey: String = ""
        fileprivate var fallbackZh: String = ""
        fileprivate var args: [String] = []

        init(literalCapacity: Int, interpolationCount: Int) {
            let isZh = WatchDisplayPreferences.shared.effectiveLanguage == .zhHans
            self.isZhHansFastPath = isZh
            let cap = max(0, literalCapacity) + max(0, interpolationCount) * 8
            self.fallbackZh.reserveCapacity(cap)
            if !isZh && interpolationCount > 0 {
                self.templateKey.reserveCapacity(max(0, literalCapacity) + interpolationCount * 3)
                self.args.reserveCapacity(interpolationCount)
            }
        }

        mutating func appendLiteral(_ literal: String) {
            fallbackZh.append(literal)
            if !isZhHansFastPath {
                templateKey.append(literal)
            }
        }

        mutating func appendInterpolation(_ value: String) {
            recordArg(value)
        }

        mutating func appendInterpolation(_ value: Substring) {
            recordArg(String(value))
        }

        mutating func appendInterpolation<T: CustomStringConvertible>(_ value: T) {
            recordArg(value.description)
        }

        @_disfavoredOverload
        mutating func appendInterpolation<T>(_ value: T) {
            recordArg(String(describing: value))
        }

        private mutating func recordArg(_ str: String) {
            fallbackZh.append(str)
            if !isZhHansFastPath {
                let idx = args.count
                templateKey.append("{\(idx)}")
                args.append(str)
            }
        }
    }
}

@inline(__always)
func tr(_ key: WatchL10nKey) -> String {
    WatchL10n.resolve(key)
}

@_disfavoredOverload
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
            .tint(themePrefs.palette.accentFill)
        if resetIdentity {
            base.id(prefs.revision)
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

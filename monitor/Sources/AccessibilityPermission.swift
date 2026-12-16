import AppKit
import ApplicationServices

enum AccessibilityPermission {
    static let bundleID = "io.local.watchpanel"
    static let installedPath = "/Applications/Agent Watch.app"
    /// Privacy & Security > Accessibility, newest pane identifier first. The
    /// older alias is kept because the renamed pane is not addressable on
    /// every macOS release, and a failed deep link must not be silent.
    static let settingsPanes = [
        "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Accessibility",
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
    ]

    @MainActor static var trusted: Bool {
        #if UI_REVIEW
        return false
        #else
        return AXIsProcessTrusted()
        #endif
    }

    static func shouldPrompt(trusted: Bool, build: String, previous: String?, bundle: String?, path: String) -> Bool {
        !trusted && !build.isEmpty && previous != build && bundle == bundleID && path == installedPath
    }

    @MainActor static func checkInstalledBuild() {
        #if !UI_REVIEW
        let bundle = Bundle.main
        let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        let key = "accessibilityPromptedBuild"
        guard shouldPrompt(trusted: AXIsProcessTrusted(), build: build,
                           previous: UserDefaults.standard.string(forKey: key),
                           bundle: bundle.bundleIdentifier, path: bundle.bundleURL.standardizedFileURL.path) else { return }
        UserDefaults.standard.set(build, forKey: key)
        request()
        #endif
    }

    /// Triggers the macOS TCC Accessibility registration/prompt. On macOS 26,
    /// `universalAccessAuthWarn` may silently drop the floating prompt when a
    /// bundle-level `recentlyDenied` cooldown is active, so interactive setup
    /// actions pair this with `openSettings()` via `requestAndOpenSettings()`.
    @MainActor static func request() {
        #if !UI_REVIEW
        let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
        #endif
    }

    /// Deterministically opens System Settings › Privacy & Security › Accessibility,
    /// falling back to launching System Settings.app directly if deep links fail.
    @MainActor @discardableResult static func openSettings() -> Bool {
        #if UI_REVIEW
        return true
        #else
        for pane in settingsPanes {
            if let url = URL(string: pane), NSWorkspace.shared.open(url) { return true }
        }
        let settingsApp = URL(fileURLWithPath: "/System/Applications/System Settings.app")
        if FileManager.default.fileExists(atPath: settingsApp.path) {
            return NSWorkspace.shared.open(settingsApp)
        }
        return false
        #endif
    }

    /// Registers the running app bundle with TCC (when permitted by macOS) and
    /// deterministically opens the Accessibility settings pane so the user is
    /// never left with a silent no-op during macOS `recentlyDenied` cooldowns.
    @MainActor @discardableResult static func requestAndOpenSettings() -> Bool {
        request()
        return openSettings()
    }

    /// Reveals the installed `/Applications/Agent Watch.app` (or current bundle)
    /// selected in Finder so the user can drag it directly into System Settings ›
    /// Accessibility if macOS TCC cooldown suppressed automatic list insertion.
    @MainActor static func revealAppInFinder() {
        #if !UI_REVIEW
        let installedURL = URL(fileURLWithPath: installedPath)
        let target = FileManager.default.fileExists(atPath: installedURL.path)
            ? installedURL
            : Bundle.main.bundleURL.standardizedFileURL
        NSWorkspace.shared.activateFileViewerSelecting([target])
        #endif
    }
}

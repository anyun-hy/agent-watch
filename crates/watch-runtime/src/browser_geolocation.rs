//! Browser geolocation hardening for controlled isolated Chromium slots and
//! read-only geolocation posture inspection for installed host browsers.
//!
//! Safety boundaries:
//! - Host personal browser profiles (`~/Library/Application Support/...`) are
//!   inspected **100% read-only** and never mutated.
//! - `~/Library/Safari` is intentionally never touched to avoid macOS Full Disk
//!   Access (TCC) prompts; Safari relies on macOS `CoreLocation` (`locationd`),
//!   which is governed by the system `location` check and blocked inside
//!   Seatbelt via `(deny mach-lookup (global-name-prefix "com.apple.locationd"))`.
//! - Zero PII (no emails, account names, or browsing history) is read or logged;
//!   labels use sanitized directory identifiers only (e.g. `Google Chrome (Default)`).

use crate::target_discovery::isolated_home;
use agent_watch_core::error::{CoreError, Result};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const MAX_JSON_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FIREFOX_PREFS_BYTES: u64 = 4 * 1024 * 1024;

struct ChromiumBrowserCandidate {
    app_name: &'static str,
    bundle_name: &'static str,
    bundle_id: &'static str,
    support_rel_dir: &'static str,
    settings_url: &'static str,
}

const CHROMIUM_BROWSERS: [ChromiumBrowserCandidate; 6] = [
    ChromiumBrowserCandidate {
        app_name: "Google Chrome",
        bundle_name: "Google Chrome.app",
        bundle_id: "com.google.Chrome",
        support_rel_dir: "Library/Application Support/Google/Chrome",
        settings_url: "chrome://settings/content/location",
    },
    ChromiumBrowserCandidate {
        app_name: "Microsoft Edge",
        bundle_name: "Microsoft Edge.app",
        bundle_id: "com.microsoft.edgemac",
        support_rel_dir: "Library/Application Support/Microsoft Edge",
        settings_url: "edge://settings/content/location",
    },
    ChromiumBrowserCandidate {
        app_name: "Brave Browser",
        bundle_name: "Brave Browser.app",
        bundle_id: "com.brave.Browser",
        support_rel_dir: "Library/Application Support/BraveSoftware/Brave-Browser",
        settings_url: "brave://settings/content/location",
    },
    ChromiumBrowserCandidate {
        app_name: "Arc",
        bundle_name: "Arc.app",
        bundle_id: "company.thebrowser.Browser",
        support_rel_dir: "Library/Application Support/Arc/User Data",
        settings_url: "arc://settings/content/location",
    },
    ChromiumBrowserCandidate {
        app_name: "Chromium",
        bundle_name: "Chromium.app",
        bundle_id: "org.chromium.Chromium",
        support_rel_dir: "Library/Application Support/Chromium",
        settings_url: "chrome://settings/content/location",
    },
    ChromiumBrowserCandidate {
        app_name: "Vivaldi",
        bundle_name: "Vivaldi.app",
        bundle_id: "com.vivaldi.Vivaldi",
        support_rel_dir: "Library/Application Support/Vivaldi",
        settings_url: "vivaldi://settings/content/location",
    },
];

const AI_SENSITIVE_DOMAINS: [&str; 6] = [
    "claude.ai",
    "anthropic.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
];

fn application_roots_for_home(home: &Path) -> Vec<PathBuf> {
    let resolved = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut roots = Vec::new();
    if let Some(custom) = std::env::var_os("CW_APPLICATIONS_DIR").map(PathBuf::from) {
        if custom.is_absolute() {
            roots.push(custom);
        }
    }
    if !isolated_home(&resolved) {
        roots.push(PathBuf::from("/Applications"));
    }
    roots.push(resolved.join("Applications"));
    roots
}

fn is_app_bundle_installed(roots: &[PathBuf], bundle_name: &str) -> bool {
    roots.iter().any(|root| root.join(bundle_name).is_dir())
}

fn is_safe_chromium_profile_dir_name(name: &str) -> bool {
    if name == "Default" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("Profile ") {
        return !rest.is_empty()
            && rest.len() <= 32
            && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ');
    }
    false
}

fn read_bounded_json(path: &Path) -> Option<Value> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_JSON_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn setting_as_int(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn pattern_matches_ai_domain(pattern_key: &str) -> bool {
    let lower = pattern_key.to_ascii_lowercase();
    AI_SENSITIVE_DOMAINS.iter().any(|domain| {
        lower.contains(domain)
    })
}

fn discover_active_chromium_profiles(user_data_dir: &Path) -> Vec<String> {
    let mut names = BTreeSet::new();
    if let Some(local_state) = read_bounded_json(&user_data_dir.join("Local State")) {
        if let Some(cache) = local_state
            .pointer("/profile/info_cache")
            .and_then(Value::as_object)
        {
            for key in cache.keys() {
                if is_safe_chromium_profile_dir_name(key)
                    && user_data_dir.join(key).join("Preferences").is_file()
                {
                    names.insert(key.clone());
                }
            }
        }
    }
    if names.is_empty() {
        if let Ok(entries) = fs::read_dir(user_data_dir) {
            for entry in entries.take(64).flatten() {
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if is_safe_chromium_profile_dir_name(name)
                    && entry.path().join("Preferences").is_file()
                {
                    names.insert(name.to_owned());
                }
            }
        }
    }
    names.into_iter().collect()
}

fn parse_firefox_geolocation_disabled(profile_dir: &Path) -> bool {
    let mut geo_enabled: Option<bool> = None;
    let mut default_geo_permission: Option<i64> = None;

    for filename in ["prefs.js", "user.js"] {
        let path = profile_dir.join(filename);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_FIREFOX_PREFS_BYTES
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for raw_line in content.lines() {
            let line = raw_line.trim();
            let Some(rest) = line.strip_prefix("user_pref(") else {
                continue;
            };
            let Some(inner) = rest.strip_suffix(");") else {
                continue;
            };
            let Some((raw_key, raw_val)) = inner.split_once(',') else {
                continue;
            };
            let key = raw_key.trim().trim_matches('"');
            let val = raw_val.trim();
            match key {
                "geo.enabled" => {
                    if val == "false" {
                        geo_enabled = Some(false);
                    } else if val == "true" {
                        geo_enabled = Some(true);
                    }
                }
                "permissions.default.geo" => {
                    if let Ok(n) = val.trim_matches('"').parse::<i64>() {
                        default_geo_permission = Some(n);
                    }
                }
                _ => {}
            }
        }
    }
    geo_enabled == Some(false) || default_geo_permission == Some(2)
}

fn summarize_labels(labels: &[String]) -> String {
    match labels.len() {
        0 => String::new(),
        1 => labels[0].clone(),
        2 => format!("{}、{}", labels[0], labels[1]),
        n => format!("{}、{} 等 {n} 个配置", labels[0], labels[1]),
    }
}

/// Daemon-safe geolocation posture inspection that checks ONLY Agent Watch-owned
/// isolated Chromium profile containers (`~/.cache/io.darwin.webcache/*`) plus
/// system-level MDM browser policies, intentionally avoiding personal browser
/// App Data directories (`~/Library/Application Support/Google/Chrome`, etc.)
/// that macOS 15 TCC denies to background LaunchAgents.
pub fn inspect_controlled_browser_geolocation(home: &Path, policy_overrides: Option<&Value>) -> Value {
    let mut checked_count: usize = 0;
    let mut unclosed_profiles: Vec<String> = Vec::new();
    let mut ai_allowed_profiles: Vec<String> = Vec::new();
    let mut first_failing_url: Option<&'static str> = None;

    for candidate in CHROMIUM_BROWSERS {
        let policy_setting = policy_overrides
            .and_then(|m| m.get(candidate.bundle_id))
            .and_then(setting_as_int);
        if policy_setting == Some(1) {
            checked_count += 1;
            unclosed_profiles.push(format!("{} (系统策略全局允许)", candidate.app_name));
            if first_failing_url.is_none() {
                first_failing_url = Some(candidate.settings_url);
            }
        }
    }

    let webcache_root = home.join(".cache/io.darwin.webcache");
    for ns in ["claude", "openai", "antigravity"] {
        let ns_dir = webcache_root.join(ns);
        let Ok(entries) = fs::read_dir(&ns_dir) else {
            continue;
        };
        let mut slot_dirs: Vec<PathBuf> = entries
            .take(32)
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p)
                    .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            })
            .collect();
        slot_dirs.sort();
        for slot_dir in slot_dirs {
            let slot_name = slot_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("slot");
            let profiles = discover_active_chromium_profiles(&slot_dir);
            for profile_id in profiles {
                let prefs_path = slot_dir.join(&profile_id).join("Preferences");
                let Some(prefs) = read_bounded_json(&prefs_path) else {
                    continue;
                };
                checked_count += 1;
                let label = format!("受控隔离浏览器 ({ns}/{slot_name}/{profile_id})");
                if let Some(exceptions) = prefs
                    .pointer("/profile/content_settings/exceptions/geolocation")
                    .and_then(Value::as_object)
                {
                    if exceptions.iter().any(|(pattern, entry)| {
                        pattern_matches_ai_domain(pattern)
                            && entry.get("setting").and_then(setting_as_int) == Some(1)
                    }) {
                        ai_allowed_profiles.push(label.clone());
                    }
                }
                let default_geo = prefs
                    .pointer("/profile/default_content_setting_values/geolocation")
                    .and_then(setting_as_int);
                if default_geo != Some(2) {
                    unclosed_profiles.push(label);
                }
            }
        }
    }

    let (state, current, detail) = if !ai_allowed_profiles.is_empty() {
        let summary = summarize_labels(&ai_allowed_profiles);
        (
            "fail",
            format!("{} 项高危放行", ai_allowed_profiles.len()),
            format!("检测到受控隔离容器 {summary} 已放行 AI 站点定位权限；重新启动隔离浏览器将自动强制锁死"),
        )
    } else if !unclosed_profiles.is_empty() {
        let summary = summarize_labels(&unclosed_profiles);
        (
            "fail",
            format!("{} 个配置未关闭", unclosed_profiles.len()),
            format!("检测到 {summary} 尚未关闭网站定位权限（受控隔离浏览器重启后会自动强制锁死）"),
        )
    } else if checked_count > 0 {
        (
            "ok",
            format!("已受控锁死（{checked_count} 个容器）"),
            format!(
                "已核验 {checked_count} 个受控隔离浏览器配置均已禁用定位（后台守护不扫描个人浏览器目录，避免触发 macOS 应用数据隐私拦截）"
            ),
        )
    } else {
        (
            "ok",
            "已受控锁死".to_string(),
            "受控隔离浏览器启动时自动强制锁死定位；后台守护不扫描个人浏览器目录，避免触发 macOS 应用数据隐私拦截"
                .to_string(),
        )
    };

    json!({
        "state": state,
        "current": current,
        "detail": detail,
        "checked_count": checked_count,
        "unclosed_profiles": unclosed_profiles,
        "ai_allowed_profiles": ai_allowed_profiles,
        "settings_url": first_failing_url,
    })
}

/// Read-only audit of installed host browsers' geolocation permission settings.
pub fn inspect_host_browser_geolocation(home: &Path, policy_overrides: Option<&Value>) -> Value {
    let roots = application_roots_for_home(home);
    let mut checked_count: usize = 0;
    let mut unclosed_profiles: Vec<String> = Vec::new();
    let mut ai_allowed_profiles: Vec<String> = Vec::new();
    let mut first_failing_url: Option<&'static str> = None;

    for candidate in CHROMIUM_BROWSERS {
        if !is_app_bundle_installed(&roots, candidate.bundle_name) {
            continue;
        }
        let policy_setting = policy_overrides
            .and_then(|m| m.get(candidate.bundle_id))
            .and_then(setting_as_int);
        if policy_setting == Some(1) {
            checked_count += 1;
            unclosed_profiles.push(format!("{} (系统策略全局允许)", candidate.app_name));
            if first_failing_url.is_none() {
                first_failing_url = Some(candidate.settings_url);
            }
            continue;
        }
        let policy_blocks_all = policy_setting == Some(2);

        let user_data_dir = home.join(candidate.support_rel_dir);
        if !user_data_dir.is_dir() {
            continue;
        }
        let profiles = discover_active_chromium_profiles(&user_data_dir);
        for profile_id in profiles {
            checked_count += 1;
            let label = format!("{} ({profile_id})", candidate.app_name);
            let prefs_path = user_data_dir.join(&profile_id).join("Preferences");
            let Some(prefs) = read_bounded_json(&prefs_path) else {
                if !policy_blocks_all {
                    unclosed_profiles.push(label);
                    if first_failing_url.is_none() {
                        first_failing_url = Some(candidate.settings_url);
                    }
                }
                continue;
            };

            let mut ai_site_explicitly_allowed = false;
            if let Some(exceptions) = prefs
                .pointer("/profile/content_settings/exceptions/geolocation")
                .and_then(Value::as_object)
            {
                for (pattern, entry) in exceptions {
                    if pattern_matches_ai_domain(pattern)
                        && entry.get("setting").and_then(setting_as_int) == Some(1)
                    {
                        ai_site_explicitly_allowed = true;
                        break;
                    }
                }
            }
            if ai_site_explicitly_allowed && !policy_blocks_all {
                ai_allowed_profiles.push(label.clone());
                if first_failing_url.is_none() {
                    first_failing_url = Some(candidate.settings_url);
                }
            }

            let default_geo = prefs
                .pointer("/profile/default_content_setting_values/geolocation")
                .and_then(setting_as_int);
            let is_blocked = policy_blocks_all || default_geo == Some(2);
            if !is_blocked {
                unclosed_profiles.push(label);
                if first_failing_url.is_none() {
                    first_failing_url = Some(candidate.settings_url);
                }
            }
        }
    }

    // Firefox (only if Firefox.app is currently installed)
    if is_app_bundle_installed(&roots, "Firefox.app") {
        let ff_profiles_root = home.join("Library/Application Support/Firefox/Profiles");
        if let Ok(entries) = fs::read_dir(&ff_profiles_root) {
            let mut ff_dirs: Vec<PathBuf> = entries
                .take(32)
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && p.join("prefs.js").is_file())
                .collect();
            ff_dirs.sort();
            for (idx, ff_dir) in ff_dirs.into_iter().enumerate() {
                checked_count += 1;
                let label = if idx == 0 {
                    "Firefox (Default)".to_string()
                } else {
                    format!("Firefox (Profile {})", idx + 1)
                };
                if !parse_firefox_geolocation_disabled(&ff_dir) {
                    unclosed_profiles.push(label);
                    if first_failing_url.is_none() {
                        first_failing_url = Some("about:preferences#privacy");
                    }
                }
            }
        }
    }

    let (state, current, detail) = if !ai_allowed_profiles.is_empty() {
        let summary = summarize_labels(&ai_allowed_profiles);
        let url_hint = first_failing_url
            .map(|u| format!("（打开 {u} 清除放行并设为禁止）"))
            .unwrap_or_default();
        (
            "fail",
            format!("{} 项高危放行", ai_allowed_profiles.len()),
            format!(
                "检测到 {summary} 已对 AI 站点显式放行定位权限；请立即在浏览器中清除站点定位权限并关闭网站定位{url_hint}"
            ),
        )
    } else if !unclosed_profiles.is_empty() {
        let summary = summarize_labels(&unclosed_profiles);
        let url_hint = first_failing_url
            .map(|u| format!("（在浏览器打开 {u} 勾选「不允许网站查看您的位置」）"))
            .unwrap_or_default();
        (
            "fail",
            format!("{} 个配置未关闭", unclosed_profiles.len()),
            format!("检测到 {summary} 尚未关闭网站定位权限{url_hint}"),
        )
    } else if checked_count > 0 {
        (
            "ok",
            format!("已关闭（{checked_count} 个配置）"),
            format!(
                "已核验本机 {checked_count} 个浏览器配置均已禁止网站获取位置；受控隔离浏览器启动时亦自动强制锁死定位"
            ),
        )
    } else {
        (
            "ok",
            "已受控锁死".to_string(),
            "未检测到开启定位的第三方浏览器配置（Safari 随系统定位同步失效；受控隔离浏览器启动时自动强制锁死定位）"
                .to_string(),
        )
    };

    json!({
        "state": state,
        "current": current,
        "detail": detail,
        "checked_count": checked_count,
        "unclosed_profiles": unclosed_profiles,
        "ai_allowed_profiles": ai_allowed_profiles,
        "settings_url": first_failing_url,
    })
}

fn harden_single_chromium_profile_dir(profile_dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(profile_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CoreError::new(
                "invalid_browser_profile_dir",
                "受控浏览器配置子目录必须是真实目录且非符号链接",
            ));
        }
    } else {
        fs::create_dir_all(profile_dir).map_err(|_| {
            CoreError::new("profile_dir_create_failed", "无法初始化受控浏览器配置目录")
        })?;
    }
    let _ = fs::set_permissions(profile_dir, fs::Permissions::from_mode(0o700));

    let prefs_path = profile_dir.join("Preferences");
    if let Ok(meta) = fs::symlink_metadata(&prefs_path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::new(
                "invalid_browser_preferences",
                "受控浏览器 Preferences 不能为符号链接",
            ));
        }
    }

    let mut root_obj: Map<String, Value> = read_bounded_json(&prefs_path)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let profile_val = root_obj
        .entry("profile".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !profile_val.is_object() {
        *profile_val = Value::Object(Map::new());
    }
    let profile_obj = profile_val.as_object_mut().expect("object ensured above");

    let defaults_val = profile_obj
        .entry("default_content_setting_values".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !defaults_val.is_object() {
        *defaults_val = Value::Object(Map::new());
    }
    defaults_val
        .as_object_mut()
        .expect("object ensured above")
        .insert("geolocation".to_string(), json!(2));

    // Scrub any non-blocked (`setting != 2`) site exceptions under
    // `profile.content_settings.exceptions.geolocation` so previously cached or
    // imported site overrides can never bypass the global block.
    if let Some(exceptions) = profile_obj
        .get_mut("content_settings")
        .and_then(Value::as_object_mut)
        .and_then(|cs| cs.get_mut("exceptions"))
        .and_then(Value::as_object_mut)
        .and_then(|ex| ex.get_mut("geolocation"))
        .and_then(Value::as_object_mut)
    {
        exceptions.retain(|_, entry| entry.get("setting").and_then(setting_as_int) == Some(2));
    }

    let serialized = serde_json::to_vec(&Value::Object(root_obj)).map_err(|_| {
        CoreError::new(
            "browser_preferences_serialize_failed",
            "序列化受控浏览器定位加固配置失败",
        )
    })?;
    let tmp_path = profile_dir.join(".Preferences.watch-geo.tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|_| {
            CoreError::new(
                "browser_preferences_write_failed",
                "写入受控浏览器定位加固配置失败",
            )
        })?;
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    file.write_all(&serialized).map_err(|_| {
        CoreError::new(
            "browser_preferences_write_failed",
            "落盘受控浏览器定位加固配置失败",
        )
    })?;
    file.sync_all().ok();
    drop(file);
    fs::rename(&tmp_path, &prefs_path).map_err(|_| {
        let _ = fs::remove_file(&tmp_path);
        CoreError::new(
            "browser_preferences_commit_failed",
            "提交受控浏览器定位加固配置失败",
        )
    })?;
    Ok(())
}

/// Deterministically locks `geolocation = 2` (`CONTENT_SETTING_BLOCK`) across
/// `Default` and any existing `Profile *` directories inside an Agent Watch-owned
/// isolated Chromium `--user-data-dir` without disturbing cookies or login storage.
pub fn enforce_chromium_profile_geolocation_disabled(user_data_dir: &Path) -> Result<()> {
    harden_single_chromium_profile_dir(&user_data_dir.join("Default"))?;
    if let Ok(entries) = fs::read_dir(user_data_dir) {
        for entry in entries.take(64).flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name != "Default" && is_safe_chromium_profile_dir_name(name) && entry.path().is_dir()
            {
                harden_single_chromium_profile_dir(&entry.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn controlled_profile_hardening_locks_geolocation_and_preserves_existing_preferences() {
        let root = std::env::temp_dir().join(format!("cw-geo-harden-{}", Uuid::new_v4()));
        let default_dir = root.join("Default");
        fs::create_dir_all(&default_dir).unwrap();
        fs::write(
            default_dir.join("Preferences"),
            serde_json::to_vec(&json!({
                "intl": {"accept_languages": "en-US,en"},
                "profile": {
                    "name": "Slot A",
                    "default_content_setting_values": {
                        "notifications": 2,
                        "geolocation": 3
                    },
                    "content_settings": {
                        "exceptions": {
                            "geolocation": {
                                "https://claude.ai:443,*": {"setting": 1},
                                "https://chatgpt.com:443,*": {"setting": 1},
                                "https://example.org:443,*": {"setting": 2}
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        enforce_chromium_profile_geolocation_disabled(&root).unwrap();

        let hardened: Value =
            serde_json::from_slice(&fs::read(default_dir.join("Preferences")).unwrap()).unwrap();
        assert_eq!(
            hardened.pointer("/intl/accept_languages"),
            Some(&json!("en-US,en")),
            "existing non-geolocation browser settings must remain intact"
        );
        assert_eq!(
            hardened.pointer("/profile/default_content_setting_values/notifications"),
            Some(&json!(2))
        );
        assert_eq!(
            hardened.pointer("/profile/default_content_setting_values/geolocation"),
            Some(&json!(2)),
            "default geolocation setting must be forced to 2 (Block)"
        );
        let exceptions = hardened
            .pointer("/profile/content_settings/exceptions/geolocation")
            .and_then(Value::as_object)
            .unwrap();
        assert!(!exceptions.contains_key("https://claude.ai:443,*"));
        assert!(!exceptions.contains_key("https://chatgpt.com:443,*"));
        assert!(exceptions.contains_key("https://example.org:443,*"));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn host_browser_inspector_checks_only_installed_apps_and_catches_ask_or_ai_exceptions() {
        let home = std::env::temp_dir().join(format!("cw-host-geo-{}", Uuid::new_v4()));
        let apps = home.join("Applications");
        fs::create_dir_all(apps.join("Google Chrome.app")).unwrap();
        // Microsoft Edge is NOT installed in `Applications`, even though stale Application Support data exists!
        let stale_edge = home.join("Library/Application Support/Microsoft Edge/Default");
        fs::create_dir_all(&stale_edge).unwrap();
        fs::write(stale_edge.join("Preferences"), b"{}").unwrap();

        // 1. Chrome installed, Default profile has default Ask (unset geolocation) -> fail
        let chrome_default = home.join("Library/Application Support/Google/Chrome/Default");
        fs::create_dir_all(&chrome_default).unwrap();
        fs::write(chrome_default.join("Preferences"), b"{\"profile\":{}}").unwrap();

        let res1 = inspect_host_browser_geolocation(&home, None);
        assert_eq!(res1["state"], "fail");
        assert_eq!(res1["checked_count"], 1, "uninstalled Edge folder must be ignored");
        assert_eq!(res1["unclosed_profiles"], json!(["Google Chrome (Default)"]));
        assert_eq!(res1["settings_url"], "chrome://settings/content/location");

        // 2. Chrome Default sets geolocation=2, BUT still has an explicit setting=1 for claude.ai -> fail!
        fs::write(
            chrome_default.join("Preferences"),
            serde_json::to_vec(&json!({
                "profile": {
                    "default_content_setting_values": {"geolocation": 2},
                    "content_settings": {
                        "exceptions": {
                            "geolocation": {
                                "https://claude.ai:443,*": {"setting": 1}
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let res2 = inspect_host_browser_geolocation(&home, None);
        assert_eq!(res2["state"], "fail");
        assert_eq!(res2["ai_allowed_profiles"], json!(["Google Chrome (Default)"]));

        // 3. Remove claude.ai allow exception while keeping geolocation=2 -> ok!
        fs::write(
            chrome_default.join("Preferences"),
            serde_json::to_vec(&json!({
                "profile": {
                    "default_content_setting_values": {"geolocation": 2}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let res3 = inspect_host_browser_geolocation(&home, None);
        assert_eq!(res3["state"], "ok");
        assert_eq!(res3["checked_count"], 1);

        // 4. Firefox installed with default prefs -> fail; with permissions.default.geo=2 -> ok!
        fs::create_dir_all(apps.join("Firefox.app")).unwrap();
        let ff_prof = home.join("Library/Application Support/Firefox/Profiles/abcd1234.default-release");
        fs::create_dir_all(&ff_prof).unwrap();
        fs::write(ff_prof.join("prefs.js"), "user_pref(\"browser.startup.page\", 3);\n").unwrap();
        let res4 = inspect_host_browser_geolocation(&home, None);
        assert_eq!(res4["state"], "fail");
        assert_eq!(res4["settings_url"], "about:preferences#privacy");

        fs::write(
            ff_prof.join("prefs.js"),
            "user_pref(\"permissions.default.geo\", 2);\n",
        )
        .unwrap();
        let res5 = inspect_host_browser_geolocation(&home, None);
        assert_eq!(res5["state"], "ok");
        assert_eq!(res5["checked_count"], 2);

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn controlled_browser_inspector_ignores_personal_app_data_and_checks_isolated_slots() {
        let home = std::env::temp_dir().join(format!("cw-ctrl-geo-{}", Uuid::new_v4()));
        // Personal browser profile with open geolocation must NOT be scanned by daemon check.
        let personal_chrome = home.join("Library/Application Support/Google/Chrome/Default");
        fs::create_dir_all(&personal_chrome).unwrap();
        fs::write(personal_chrome.join("Preferences"), b"{\"profile\":{}}").unwrap();

        let res_empty = inspect_controlled_browser_geolocation(&home, None);
        assert_eq!(res_empty["state"], "ok");
        assert_eq!(res_empty["checked_count"], 0);

        let slot_dir = home.join(".cache/io.darwin.webcache/antigravity/slot-deadbeef");
        enforce_chromium_profile_geolocation_disabled(&slot_dir).unwrap();
        let res_hardened = inspect_controlled_browser_geolocation(&home, None);
        assert_eq!(res_hardened["state"], "ok");
        assert_eq!(res_hardened["checked_count"], 1);

        fs::write(slot_dir.join("Default/Preferences"), b"{\"profile\":{}}").unwrap();
        let res_open = inspect_controlled_browser_geolocation(&home, None);
        assert_eq!(res_open["state"], "fail");
        assert_eq!(res_open["checked_count"], 1);

        let _ = fs::remove_dir_all(home);
    }
}

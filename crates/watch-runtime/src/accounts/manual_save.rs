use super::*;
use crate::{commands::ReadRunner, native::Observer};
use agent_watch_core::processes::Identity;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;

const CLAUDE_MAIN: &str = "/Applications/Claude.app/Contents/MacOS/Claude";

/// Match the same official main executable as the native desktop supervisor.
pub fn observe_claude_source_optional<R: ReadRunner>(runner: &R) -> Result<Option<Identity>> {
    let observer = Observer { runner };
    let inventory = observer.inventory()?;
    if !inventory.complete {
        return Err(err(
            "account_source_unavailable",
            "系统进程清单暂未完整读取，请稍后重试",
        ));
    }
    let mains: Vec<&Identity> = inventory
        .processes
        .values()
        .map(|row| &row.identity)
        .filter(|id| id.uid == inventory.uid && id.valid() && id.executable == CLAUDE_MAIN)
        .collect();
    match mains.as_slice() {
        [] => Ok(None),
        [id] => {
            let args = observer.arguments(std::slice::from_ref(*id), &Uuid::new_v4().to_string())?;
            let standard_profile = args.get(&id.pid).is_some_and(|args| {
                !args.truncated
                    && !args.tokens.is_empty()
                    && !args.tokens.iter().any(|arg| {
                        matches!(
                            arg.split('=').next(),
                            Some("--user-data-dir" | "--profile-directory")
                        )
                    })
            });
            if !standard_profile {
                return Err(err(
                    "account_source_unavailable",
                    "无法确认当前 Claude 使用标准资料目录，未绑定槽位",
                ));
            }
            Ok(Some((*id).clone()))
        }
        _ => Err(err(
            "account_source_unavailable",
            "检测到多个 Claude 桌面主进程，请保留单个实例后再读取",
        )),
    }
}

pub fn observe_claude_source<R: ReadRunner>(runner: &R) -> Result<Identity> {
    observe_claude_source_optional(runner)?.ok_or_else(|| {
        err(
            "account_source_unavailable",
            "请打开 Claude 的主窗口，再读取当前账号",
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeLocalProfileReading {
    pub login_state: &'static str,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub account_uuid: Option<String>,
    pub plan_type: Option<String>,
    pub device_id_short: Option<String>,
}

fn extract_claude_plan_type(oa: &serde_json::Map<String, Value>) -> Option<String> {
    let is_enterprise = oa
        .get("isEnterprise")
        .or_else(|| oa.get("organizationIsEnterprise"))
        .and_then(Value::as_bool)
        == Some(true);

    if let Some(caps) = oa.get("capabilities").and_then(Value::as_array) {
        let has = |needle: &str| {
            caps.iter()
                .filter_map(Value::as_str)
                .any(|c| c.eq_ignore_ascii_case(needle))
        };
        if has("claude_ultra") || has("ultra") {
            return Some("Ultra".into());
        }
        if has("claude_max") {
            for key in ["planDisplayName", "plan_display_name", "rateLimitTier", "rate_limit_tier"] {
                if let Some(tier) = oa.get(key).and_then(Value::as_str) {
                    let tl = tier.to_ascii_lowercase();
                    if tl.contains("ultra") || tl.contains("20x") {
                        return Some("Ultra".into());
                    }
                    if tl.contains("5x") {
                        return Some("Max".into());
                    }
                }
            }
            return Some("Max".into());
        }
        if has("raven_enterprise") {
            return Some("Enterprise".into());
        }
        if has("raven") {
            return Some(if is_enterprise { "Enterprise" } else { "Team" }.into());
        }
        if has("claude_pro") {
            return Some("Pro".into());
        }
        if has("claude_free") {
            return Some("Free".into());
        }
    }

    for key in [
        "planDisplayName",
        "plan_display_name",
        "rateLimitTier",
        "rate_limit_tier",
        "paidAccountTier",
        "subscriptionType",
        "subscription_type",
        "organizationType",
        "organization_type",
        "planType",
        "billingType",
        "billing_type",
    ] {
        if let Some(raw) = oa.get(key).and_then(Value::as_str) {
            let lower = raw.trim().to_ascii_lowercase();
            if lower.is_empty() {
                continue;
            }
            if lower.contains("ultra")
                || lower.contains("max_20x")
                || lower.contains("max20x")
                || lower.contains("max 20x")
            {
                return Some("Ultra".into());
            }
            if lower.contains("max_5x")
                || lower.contains("max5x")
                || lower.contains("max 5x")
                || lower.contains("max")
            {
                return Some("Max".into());
            }
            if lower.contains("enterprise") {
                return Some("Enterprise".into());
            }
            if lower.contains("team") || lower == "raven" {
                return Some(if is_enterprise { "Enterprise" } else { "Team" }.into());
            }
            if lower.contains("pro")
                || lower.starts_with("stripe_subscription")
                || lower.starts_with("apple_")
                || lower.starts_with("google_")
            {
                return Some("Pro".into());
            }
            if lower == "free" || lower == "claude_free" {
                return Some("Free".into());
            }
        }
    }
    None
}

fn inspect_desktop_leveldb_plan_hint(store: &StateStore, profile_dir: &Path) -> Option<String> {
    let mut files = Vec::new();
    for rel in ["Local Storage/leveldb", "Session Storage"] {
        let dir = profile_dir.join(rel);
        if store.guarded(&dir).is_err() || !dir.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            files.extend(
                entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|ext| matches!(ext, "log" | "ldb"))
                    }),
            );
        }
    }
    if files.is_empty() {
        return None;
    }
    // Prefer uncompressed `.log` WAL files first, then newest modified files.
    files.sort_by_key(|p| {
        let is_ldb = p.extension().and_then(|s| s.to_str()) == Some("ldb");
        let mtime = std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .map(std::cmp::Reverse);
        (is_ldb, mtime)
    });
    let mut budget = 2 * 1024 * 1024usize;
    let mut saw_ultra = false;
    let mut saw_max = false;
    let mut saw_enterprise = false;
    let mut saw_team = false;
    let mut saw_pro = false;
    let mut saw_free = false;
    for path in files.into_iter().take(8) {
        if budget == 0 || store.guarded(&path).is_err() {
            break;
        }
        let Ok(Some(bytes)) = store.read_bytes(&path, budget.min(512 * 1024)) else {
            continue;
        };
        budget = budget.saturating_sub(bytes.len());
        // Strip NUL bytes so both UTF-8 and Chromium UTF-16LE LevelDB entries match cleanly.
        let ascii: String = bytes
            .iter()
            .copied()
            .filter(|&b| b != 0 && b.is_ascii())
            .map(char::from)
            .collect();
        let lower = ascii.to_ascii_lowercase();
        if lower.contains("default_claude_max_20x")
            || lower.contains("claude_ultra")
            || lower.contains("\"plandisplayname\":\"ultra\"")
            || lower.contains("\"plan_display_name\":\"ultra\"")
        {
            saw_ultra = true;
        }
        if lower.contains("default_claude_max_5x")
            || lower.contains("\"claude_max\"")
            || lower.contains("\"plandisplayname\":\"max\"")
            || lower.contains("\"plan_display_name\":\"max\"")
        {
            saw_max = true;
        }
        if lower.contains("\"raven_enterprise\"") {
            saw_enterprise = true;
        }
        if lower.contains("\"claude_team\"") {
            saw_team = true;
        }
        if lower.contains("\"claude_pro\"") {
            saw_pro = true;
        }
        if lower.contains("\"claude_free\"") {
            saw_free = true;
        }
    }
    if saw_ultra {
        Some("Ultra".into())
    } else if saw_max {
        Some("Max".into())
    } else if saw_enterprise {
        Some("Enterprise".into())
    } else if saw_team {
        Some("Team".into())
    } else if saw_pro {
        Some("Pro".into())
    } else if saw_free {
        Some("Free".into())
    } else {
        None
    }
}

/// Extracts a non-secret user email hint from Claude Desktop's Chromium LevelDB storage
/// when `~/.claude.json` belongs to another slot or CLI has not been signed in yet.
fn inspect_desktop_leveldb_email_hint(
    store: &StateStore,
    profile_dir: &Path,
    expected_uuid: Option<&str>,
) -> Option<String> {
    let mut files = Vec::new();
    for rel in ["Local Storage/leveldb", "Session Storage"] {
        let dir = profile_dir.join(rel);
        if store.guarded(&dir).is_err() || !dir.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            files.extend(
                entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|ext| matches!(ext, "log" | "ldb"))
                    }),
            );
        }
    }
    if files.is_empty() {
        return None;
    }
    files.sort_by_key(|p| {
        let is_ldb = p.extension().and_then(|s| s.to_str()) == Some("ldb");
        let mtime = std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .map(std::cmp::Reverse);
        (is_ldb, mtime)
    });

    let is_excluded_system_domain = |em: &str| {
        let lower = em.to_ascii_lowercase();
        lower.ends_with("@anthropic.com")
            || lower.ends_with("@claude.ai")
            || lower.ends_with("@sentry.io")
            || lower.ends_with("@statsig.com")
            || lower.ends_with("@intercom.io")
            || lower.ends_with("@segment.io")
            || lower.ends_with("@example.com")
    };

    let scan_chunk_for_email = |ascii: &str| -> Option<String> {
        for marker in ["\"email\":\"", "\"emailAddress\":\"", "\"email_address\":\""] {
            let mut search_from = 0usize;
            while let Some(pos) = ascii[search_from..].find(marker) {
                let val_start = search_from + pos + marker.len();
                let rest = &ascii[val_start..];
                let end = rest
                    .find(|c: char| c == '"' || c == '\\' || c.is_whitespace() || c.is_control())
                    .unwrap_or(rest.len().min(160));
                let raw_candidate = &rest[..end];
                if let Some(valid) = clean_public_email(Some(raw_candidate)) {
                    if !is_excluded_system_domain(&valid) {
                        return Some(valid);
                    }
                }
                search_from = val_start + end;
            }
        }
        None
    };

    let mut budget = 1536 * 1024usize;
    let mut fallback_email: Option<String> = None;
    let needle_uuid = expected_uuid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    for path in files.into_iter().take(8) {
        if budget == 0 || store.guarded(&path).is_err() {
            break;
        }
        let Ok(Some(bytes)) = store.read_bytes(&path, budget.min(384 * 1024)) else {
            continue;
        };
        budget = budget.saturating_sub(bytes.len());
        let ascii: String = bytes
            .iter()
            .copied()
            .filter(|&b| b != 0 && b.is_ascii())
            .map(char::from)
            .collect();
        if let Some(found) = scan_chunk_for_email(&ascii) {
            if let Some(ref u) = needle_uuid {
                if ascii.to_ascii_lowercase().contains(u) {
                    return Some(found);
                }
                if fallback_email.is_none() {
                    fallback_email = Some(found);
                }
            } else {
                return Some(found);
            }
        }
    }
    fallback_email
}

impl ClaudeLocalProfileReading {
    pub fn public_label(&self) -> Option<String> {
        let dn = self.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let em = self.email.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let joined = match (dn, em) {
            (Some(a), Some(b)) if a != b => format!("{a} · {b}"),
            (Some(a), _) => a.to_owned(),
            (None, Some(b)) => b.to_owned(),
            (None, None) => return None,
        };
        let clipped: String = joined.chars().take(160).collect();
        valid_label(&clipped).then_some(clipped)
    }
}

fn clean_public_text(raw: Option<&str>, max_chars: usize) -> Option<String> {
    let text = raw?.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    let clipped: String = text.chars().take(max_chars).collect();
    (!clipped.is_empty()).then_some(clipped)
}

fn clean_public_email(raw: Option<&str>) -> Option<String> {
    let email = clean_public_text(raw, 160)?;
    if email.chars().any(char::is_whitespace) {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    (!local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.'))
        .then_some(email)
}

/// Inspects non-secret public metadata in a Claude Desktop profile directory
/// (`config.json` sign-in state + UUID matched against `~/.claude.json` `oauthAccount`).
/// Never reads or exposes OAuth tokens, cookies, or session keys.
pub fn inspect_claude_profile(store: &StateStore, profile_dir: &Path) -> ClaudeLocalProfileReading {
    let device_id_short =
        crate::accounts::chatgpt_bundle::read_device_id_short(store, &profile_dir.join("ant-did"));
    let unknown = ClaudeLocalProfileReading {
        login_state: "unknown",
        display_name: None,
        email: None,
        account_uuid: None,
        plan_type: None,
        device_id_short: device_id_short.clone(),
    };
    if store.guarded(profile_dir).is_err() {
        return unknown;
    }
    let cfg_path = profile_dir.join("config.json");
    let Ok(cfg_bytes) = store.read_bytes(&cfg_path, 256 * 1024) else {
        return unknown;
    };
    let Some(cfg_bytes) = cfg_bytes else {
        return unknown;
    };
    let Ok(cfg) = serde_json::from_slice::<Value>(&cfg_bytes) else {
        return unknown;
    };
    let Some(cfg_obj) = cfg.as_object() else {
        return unknown;
    };

    let signed_in_flag = cfg_obj.get("windowSizeWasSignedIn").and_then(Value::as_bool);
    let account_uuid = clean_public_text(
        cfg_obj.get("lastKnownAccountUuid").and_then(Value::as_str),
        64,
    );
    let has_oauth_cache = cfg_obj
        .get("oauth:tokenCacheV2")
        .is_some_and(|v| !v.is_null())
        || cfg_obj
            .get("oauth:tokenCache")
            .is_some_and(|v| !v.is_null());

    let login_state = if signed_in_flag == Some(true)
        || (account_uuid.is_some() && has_oauth_cache && signed_in_flag != Some(false))
    {
        "logged_in"
    } else if signed_in_flag == Some(false) {
        "signed_out"
    } else {
        "unknown"
    };

    if login_state != "logged_in" {
        return ClaudeLocalProfileReading {
            login_state,
            display_name: None,
            email: None,
            account_uuid,
            plan_type: None,
            device_id_short,
        };
    }

    let mut display_name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut plan_type: Option<String> = None;
    let mut matched_free_eligible_oauth_account = false;

    let mut cli_candidates = Vec::with_capacity(18);
    let mut dynamic_cli_slots: Vec<String> = agent_watch_core::account::ACCOUNT_SLOTS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let webcache_claude = store.paths.home.join(".cache/io.darwin.webcache/claude");
    if let Ok(entries) = fs::read_dir(&webcache_claude) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if !name.starts_with("slot-") && !name.starts_with('.') {
                    if let Some(canon) = agent_watch_core::account::canonical_account_slot(name) {
                        if !dynamic_cli_slots.iter().any(|s| s == canon) {
                            dynamic_cli_slots.push(canon.to_owned());
                        }
                    }
                }
            }
        }
    }
    for slot_id in &dynamic_cli_slots {
        if let Some(dir) = claude_slot_config_dir(&store.paths.home, slot_id) {
            cli_candidates.push(dir.join(".claude.json"));
        }
    }
    cli_candidates.push(store.paths.home.join(".claude.json"));
    if let Some(slot_parent) = profile_dir.parent() {
        cli_candidates.push(slot_parent.join("claude-cli-account.json"));
    }
    for slot_id in agent_watch_core::account::ACCOUNT_SLOTS {
        if let Some(id_path) = legacy_switcher_cli_identity_path(&store.paths.home, slot_id) {
            cli_candidates.push(id_path);
        }
        if let Some(ws_dir) = legacy_switcher_cli_workspace_dir(&store.paths.home, slot_id) {
            cli_candidates.push(ws_dir.join(".claude.json"));
        }
    }

    for candidate in cli_candidates {
        if email.is_some() && plan_type.is_some() {
            break;
        }
        if store.guarded(&candidate).is_ok() {
            if let Ok(Some(bytes)) = store.read_bytes(&candidate, 2 * 1024 * 1024) {
                if let Ok(doc) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(oa) = doc.get("oauthAccount").and_then(Value::as_object) {
                        let oa_uuid = clean_public_text(
                            oa.get("accountUuid").and_then(Value::as_str),
                            64,
                        );
                        let uuid_matches = match (&account_uuid, &oa_uuid) {
                            (Some(expected), Some(actual)) => expected == actual,
                            (None, _) => {
                                profile_dir == store.paths.active()
                                    || candidate.file_name().and_then(|s| s.to_str())
                                        == Some("claude-cli-account.json")
                            }
                            (Some(_), None) => false,
                        };
                        if uuid_matches {
                            if email.is_none() {
                                email = clean_public_email(
                                    oa.get("emailAddress").and_then(Value::as_str),
                                );
                            }
                            if display_name.is_none() {
                                display_name = clean_public_text(
                                    oa.get("displayName")
                                        .or_else(|| oa.get("fullName"))
                                        .and_then(Value::as_str),
                                    80,
                                );
                            }
                            if plan_type.is_none() {
                                if let Some(claude_oauth) =
                                    doc.get("claudeAiOauth").and_then(Value::as_object)
                                {
                                    plan_type = extract_claude_plan_type(claude_oauth);
                                }
                            }
                            if plan_type.is_none() {
                                plan_type = extract_claude_plan_type(oa);
                            }
                            if plan_type.is_none() {
                                let billing_none = match oa.get("billingType") {
                                    None | Some(Value::Null) => true,
                                    Some(Value::String(s)) => {
                                        let b = s.trim().to_ascii_lowercase();
                                        b.is_empty() || b == "none"
                                    }
                                    _ => false,
                                };
                                let oauth_sub_none = doc
                                    .pointer("/claudeAiOauth/subscriptionType")
                                    .is_none_or(|v| v.is_null());
                                if billing_none && oauth_sub_none {
                                    matched_free_eligible_oauth_account = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if plan_type.as_deref() == Some("Pro") {
        // Pro, Max, and Ultra all share `stripe_subscription*` in `oauthAccount.billingType`;
        // upgrade to `Ultra` or `Max` when the slot's Desktop cache proves a higher tier.
        if let Some(ldb_plan) = inspect_desktop_leveldb_plan_hint(store, profile_dir) {
            if matches!(ldb_plan.as_str(), "Ultra" | "Max") {
                plan_type = Some(ldb_plan);
            }
        }
    } else if plan_type.is_none() {
        if matched_free_eligible_oauth_account {
            plan_type = Some("Free".into());
        } else {
            plan_type = inspect_desktop_leveldb_plan_hint(store, profile_dir);
        }
    }

    if email.is_none() {
        email = inspect_desktop_leveldb_email_hint(store, profile_dir, account_uuid.as_deref());
    }

    if display_name.is_none() && email.is_none() {
        display_name = Some(match &account_uuid {
            Some(uuid) => {
                let short: String = uuid.chars().take(8).collect();
                format!("Claude 已登录账号 ({short})")
            }
            None => "Claude 本地已登录账号".into(),
        });
    }

    ClaudeLocalProfileReading {
        login_state,
        display_name,
        email,
        account_uuid,
        plan_type,
        device_id_short,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveCurrentAccount {
    pub source_token: String,
    pub account_label: String,
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && label.chars().count() <= 160
        && !label.chars().any(char::is_control)
}

type FileId = [u64; 2];
struct SourceProof {
    token: String,
    process: Option<Identity>,
    directory: FileId,
    slot: Option<String>,
}
fn same_optional_process(lhs: &Option<Identity>, rhs: &Option<Identity>) -> bool {
    match (lhs, rhs) {
        (Some(a), Some(b)) => a.same_process(b),
        (None, None) => true,
        _ => false,
    }
}
fn config_file_stamp(store: &StateStore, active: &Path) -> Value {
    let cfg = active.join("config.json");
    if store.guarded(&cfg).is_err() {
        return Value::Null;
    }
    match fs::symlink_metadata(&cfg) {
        Ok(meta) if meta.is_file() => json!([meta.dev(), meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec()]),
        _ => Value::Null,
    }
}
fn directory_id(store: &StateStore, path: &Path) -> Result<Option<FileId>> {
    store.guarded(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(Some([meta.dev(), meta.ino()])),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(err("unsafe_path", "账号资料路径不是普通目录")),
    }
}

fn digest(value: &Value) -> Result<String> {
    let raw = serde_json::to_vec(value).map_err(|_| err("invalid_state", "账号状态无法编码"))?;
    Ok(hex_digest(sha2::Sha256::digest(raw).as_slice()))
}

// Only archives and the small slot marker participate. The running application's
// profile is never moved, replaced or restored by this transaction.
#[derive(Serialize, Deserialize)]
struct SaveJournal {
    schema: u8,
    kind: String,
    token: String,
    target: String,
    previous_state: String,
    previous_slot: Option<FileId>,
    staged_slot: Option<FileId>,
}

impl<O: AccountOs> AccountStore<O> {
    fn state_value(&self) -> Result<Value> {
        self.storage.read_json(&self.state_path(), Value::Null)
    }

    pub(super) fn saved_label(&self, id: &str) -> Option<String> {
        if let Ok(Some(meta)) = self.read_slot_meta(id) {
            if let Some(lbl) = meta.account_label.filter(|s| valid_label(s)) {
                return Some(lbl);
            }
        }
        let bytes = self
            .storage
            .read_bytes(&self.slot(id).join("account-label.json"), 2048)
            .ok()??;
        let label: String = serde_json::from_slice(&bytes).ok()?;
        valid_label(&label).then_some(label)
    }

    fn source_proof_inner(&mut self, enforce_ownership: bool) -> Result<(SourceProof, bool)> {
        let state = self.state_value()?;
        let slot = self.state()?;
        if state["current"].as_str() != slot.as_deref() {
            return Err(err(
                "account_source_changed",
                "Claude 资料槽位正在变化，请重新读取",
            ));
        }
        let ownership_clean = match self.check_external_ownership(slot.as_deref()) {
            Ok(_) => true,
            Err(e) => {
                if enforce_ownership {
                    return Err(e);
                }
                false
            }
        };
        let process = self.os.current_desktop_optional()?;
        let active_path = self.storage.paths.active();
        let active = directory_id(&self.storage, &active_path)?
            .ok_or_else(|| err("account_source_missing", "当前 Claude 的本地资料不存在"))?;
        let proc_stamp = match &process {
            Some(p) => json!([
                p.pid,
                p.uid,
                p.start_seconds,
                p.start_microseconds,
                p.executable,
            ]),
            None => json!("desktop_closed"),
        };
        let source = json!([
            proc_stamp,
            active,
            config_file_stamp(&self.storage, &active_path),
            state,
            directory_id(&self.storage, &self.slot("A"))?,
            directory_id(&self.storage, &self.slot("B"))?,
            directory_id(&self.storage, &self.slot("C"))?,
            directory_id(&self.storage, &self.slot("D"))?
        ]);
        Ok((
            SourceProof {
                token: digest(&source)?,
                process,
                directory: active,
                slot,
            },
            ownership_clean,
        ))
    }

    fn source_proof(&mut self) -> Result<SourceProof> {
        self.source_proof_inner(true).map(|(s, _)| s)
    }

    pub fn current_source(&mut self) -> Result<Value> {
        if self.storage.paths.journal().exists() {
            return Err(err(
                "recovery_required",
                "先完成当前账号操作或恢复未完成事务",
            ));
        }
        let source = self.source_proof()?;
        Ok(json!({
            "source_token": source.token,
            "process_id": source.process.as_ref().map(|p| p.pid),
            "slot": source.slot
        }))
    }

    pub fn read_identity(&mut self) -> Result<Value> {
        let uid = agent_watch_system::effective_uid();
        if uid == 0 {
            return Ok(json!({
                "state": "unknown",
                "detail": "请在当前登录用户的 Agent Watch 中读取账号。"
            }));
        }
        self.storage.paths.require_owner(uid)?;
        if self.storage.paths.journal().exists() {
            return Ok(json!({
                "state": "unknown",
                "detail": "存在未完成的 Claude 账号切换事务，请先恢复后再读取。"
            }));
        }
        let (source, ownership_clean) = match self.source_proof_inner(false) {
            Ok(pair) => pair,
            Err(e) if e.code == "account_source_missing" => {
                return Ok(json!({
                    "state": "signed_out",
                    "detail": "本机尚未建立 Claude 桌面资料目录，请先启动 Claude 完成登录。"
                }));
            }
            Err(e) => {
                return Ok(json!({
                    "state": "unknown",
                    "detail": e.message
                }));
            }
        };
        let reading = inspect_claude_profile(&self.storage, &self.storage.paths.active());
        let (after, after_clean) = match self.source_proof_inner(false) {
            Ok((s, clean)) if s.token == source.token && clean == ownership_clean => (s, clean),
            _ => {
                return Ok(json!({
                    "state": "unknown",
                    "detail": "读取期间 Claude 桌面实例或本地资料发生变化，请重新读取。"
                }));
            }
        };
        match reading.login_state {
            "logged_in" => {
                let same_as_slot = after_clean
                    && after
                        .slot
                        .as_deref()
                        .is_some_and(|s| !self.active_differs_from_stored_slot(s, &reading));
                let fallback_saved = if same_as_slot {
                    after.slot.as_deref().and_then(|s| self.saved_label(s))
                } else {
                    None
                };
                let display_name = reading.display_name.clone().or(fallback_saved);
                let detail = if !after_clean {
                    "已识别本机当前 Claude 登录账号（检测到跨工具切换或目录变更，请在卡片横幅选择归入槽位）。"
                } else if after.slot.is_some() && !same_as_slot {
                    "检测到本机已更换登录新的 Claude 账号（与原槽位存档不同），请在卡片横幅选择归入空槽或替换原槽位。"
                } else if after.process.is_some() {
                    "已从当前运行实例与本机资料核对 Claude 登录账号。"
                } else {
                    "已从本机 Claude 桌面资料核对登录账号（桌面端当前未运行，可直接保存到槽位）。"
                };
                Ok(json!({
                    "state": "logged_in",
                    "detail": detail,
                    "display_name": display_name,
                    "email": reading.email,
                    "plan_type": reading.plan_type,
                    "device_id_short": reading.device_id_short,
                    "slot": if same_as_slot { after.slot.clone() } else { None },
                    "source_token": if after_clean {
                        Some(after.token)
                    } else {
                        None
                    },
                }))
            }
            "signed_out" => Ok(json!({
                "state": "signed_out",
                "detail": "本机 Claude 桌面资料当前处于未登录状态，请先启动 Claude 完成登录。",
                "slot": if after_clean { after.slot } else { None },
            })),
            _ => Ok(json!({
                "state": "unknown",
                "detail": "本机已有 Claude 资料目录，但尚未发现有效登录标记；请打开 Claude 确认登录状态。",
                "slot": if after_clean { after.slot } else { None },
            })),
        }
    }

    pub fn save_current(&mut self, slot: &str, read: &SaveCurrentAccount) -> Result<Value> {
        Self::valid(slot)?;
        if !valid_label(&read.account_label) || read.source_token.len() != 64 {
            return Err(err("invalid_account_source", "请重新读取当前 Claude 账号"));
        }
        let _lock = self.storage.lock("operation", None)?;
        self.sweep_orphan_account_staging_dirs();
        let stale = || {
            err(
                "account_source_changed",
                "Claude 实例或账号资料已变化，请重新读取当前账号",
            )
        };
        let source = self.source_proof()?;
        if source.token != read.source_token {
            return Err(stale());
        }
        let destination = self.slot(slot);
        let live_reading_for_dup = inspect_claude_profile(&self.storage, &self.storage.paths.active());
        if let Some(dup_slot) = self.find_matching_stored_slot(&live_reading_for_dup, Some(slot)) {
            return Err(err(
                "duplicate_account_across_slots",
                &format!(
                    "当前登录账号已存在于槽位 {dup_slot}，无需重复存入槽位 {slot}；请直接切换或对齐至槽位 {dup_slot}"
                ),
            ));
        }
        let previous_slot = directory_id(&self.storage, &destination)?;
        if previous_slot.is_some() {
            if self.state()?.as_deref() != Some(slot) {
                return Err(err(
                    "account_slot_occupied",
                    "该槽位已有另一份账号资料，请选择空槽或当前槽",
                ));
            }
            let live_reading = inspect_claude_profile(&self.storage, &self.storage.paths.active());
            if self.active_differs_from_stored_slot(slot, &live_reading) {
                return Err(err(
                    "active_account_mismatch",
                    "检测到本机当前登录了新账号（与该槽位原存档账号不同）；请通过卡片归槽提示选择存入空槽或确认替换原存档",
                ));
            }
            self.validate(slot)?;
        }
        let mut journal = SaveJournal {
            schema: 1,
            kind: "save_current".into(),
            token: Uuid::new_v4().simple().to_string(),
            target: slot.into(),
            previous_state: digest(&self.state_value()?)?,
            previous_slot,
            staged_slot: None,
        };
        let path = self.storage.paths.journal();
        let work = self
            .storage
            .paths
            .accounts()
            .join(format!(".save-{}", journal.token));
        let stage = work.join("slot");
        let profile = stage.join("profile");
        let active = self.storage.paths.active();
        let record = |journal: &SaveJournal| {
            serde_json::to_value(journal).map_err(|_| err("invalid_state", "账号保存记录无效"))
        };
        self.storage.atomic_json(&path, &record(&journal)?)?;
        let saved = (|| {
            self.storage.private_dir(&stage)?;
            let (_, files) = self.copy_verified_tree(&active, &profile)?;
            self.seal_staged_slot(
                slot,
                &stage,
                &profile,
                &files,
                "manual-save",
                Some(read.account_label.clone()),
            )?;
            journal.staged_slot = directory_id(&self.storage, &stage)?;
            self.storage.atomic_json(&path, &record(&journal)?)?;
            self.os.checkpoint("save_staged")?;
            if tree_manifest(&active)? != files || self.source_proof()?.token != source.token {
                return Err(stale());
            }
            if previous_slot.is_some() {
                fs::rename(&destination, work.join("previous-slot")).map_err(io)?;
            }
            fs::rename(&stage, &destination).map_err(io)?;
            self.os.checkpoint("save_published")?;
            if !same_optional_process(&self.os.current_desktop_optional()?, &source.process)
                || directory_id(&self.storage, &active)? != Some(source.directory)
                || digest(&self.state_value()?)? != journal.previous_state
            {
                return Err(stale());
            }
            self.check_external_ownership(self.state()?.as_deref())?;
            let (_, anchor) = self.observe_legacy_switcher()?;
            self.save_state(Some(slot), Some(&journal.token), anchor.as_ref())?;
            self.os.checkpoint("save_marked")
        })();
        // Re-read the on-disk record even on error. A marker already written
        // means commit; any earlier interruption restores only our archive.
        self.recover_manual_save(&self.storage.read_json(&path, Value::Null)?)?;
        if self.state_value()?["transaction_id"].as_str() != Some(journal.token.as_str()) {
            saved?;
            return Err(stale());
        }
        self.restore_claude_cli_account_snapshot(slot, true);
        Ok(
            json!({"status":"ok","saved":true,"account":slot,"message": format!("已将当前 Claude 资料保存到账号 {slot}。")}),
        )
    }

    pub(super) fn recover_manual_save(&self, record: &Value) -> Result<()> {
        let conflict = || {
            err(
                "recovery_conflict",
                "账号资料在保存期间发生变化，已保留存档供核对",
            )
        };
        let j: SaveJournal = serde_json::from_value(record.clone()).map_err(|_| conflict())?;
        Self::valid(&j.target)?;
        if j.schema != 1
            || j.kind != "save_current"
            || j.token.len() != 32
            || !j.token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(conflict());
        }
        let work = self
            .storage
            .paths
            .accounts()
            .join(format!(".save-{}", j.token));
        let stage = work.join("slot");
        let backup = work.join("previous-slot");
        let destination = self.slot(&j.target);
        let existing = directory_id(&self.storage, &destination)?;
        let old = directory_id(&self.storage, &backup)?;
        let state = self.state_value()?;
        if old.is_some() && old != j.previous_slot {
            return Err(conflict());
        }
        if state["transaction_id"].as_str() == Some(&j.token) {
            if state["current"].as_str() != Some(&j.target)
                || existing.is_none()
                || existing != j.staged_slot
            {
                return Err(conflict());
            }
        } else {
            if digest(&state)? != j.previous_state {
                return Err(conflict());
            }
            if existing.is_some() && existing == j.staged_slot {
                if stage.exists() || old != j.previous_slot {
                    return Err(conflict());
                }
                fs::rename(&destination, &stage).map_err(io)?;
            } else if existing.is_some() && existing != j.previous_slot {
                return Err(conflict());
            }
            if old.is_some() {
                if destination.exists() {
                    return Err(conflict());
                }
                fs::rename(&backup, &destination).map_err(io)?;
            }
            if directory_id(&self.storage, &destination)? != j.previous_slot {
                return Err(conflict());
            }
        }
        if work.exists() {
            fs::remove_dir_all(work).map_err(io)?;
        }
        fs::remove_file(self.storage.paths.journal()).map_err(io)
    }

    /// Account-scoped keys inside `.claude.json` that carry user/org/device identity,
    /// remote-control bindings, migration timestamps, or per-account plugin usage profiles
    /// and must be isolated per slot (and stripped from the unscoped default `~/.claude.json`).
    const CLAUDE_CLI_ACCOUNT_SCOPED_KEYS: &[&str] = CLAUDE_CLI_SCOPED_IDENTITY_KEYS;

    fn read_claude_json_object(&self, path: &Path) -> Option<serde_json::Map<String, Value>> {
        if self.storage.guarded(path).is_err() || !path.is_file() {
            return None;
        }
        let bytes = self.storage.read_bytes(path, 2 * 1024 * 1024).ok()??;
        let doc = serde_json::from_slice::<Value>(&bytes).ok()?;
        doc.as_object().cloned()
    }

    /// Captures all account-scoped fields from `~/.claude.json` and `~/.claude/.claude.json`
    /// only when their `oauthAccount.accountUuid` (if present) is compatible with `expected_uuid`,
    /// preventing another slot's CLI `userID` / OAuth block from leaking into a newly sealed slot.
    pub(super) fn capture_claude_cli_account_snapshot_matching(
        &self,
        slot_hint: Option<&str>,
        expected_uuid: Option<&str>,
    ) -> Option<Value> {
        let home = &self.storage.paths.home;
        let mut candidate_paths: Vec<(bool, PathBuf)> = Vec::with_capacity(6);
        if let Some(sl) = slot_hint {
            if let Some(slot_dir) = claude_slot_config_dir(home, sl) {
                candidate_paths.push((true, slot_dir.join(".claude.json")));
            }
            if let Some(leg_id) = legacy_switcher_cli_identity_path(home, sl) {
                candidate_paths.push((false, leg_id));
            }
            if let Some(leg_ws) = legacy_switcher_cli_workspace_dir(home, sl) {
                candidate_paths.push((false, leg_ws.join(".claude.json")));
            }
        }
        candidate_paths.push((false, home.join(".claude.json")));

        let extract_cli_uuid = |obj: &serde_json::Map<String, Value>| -> Option<String> {
            obj.get("oauthAccount")
                .and_then(|oa| oa.get("accountUuid"))
                .or_else(|| obj.get("accountUuid"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };

        let exp_norm = expected_uuid.map(str::trim).filter(|s| !s.is_empty());
        let mut chosen_outer: Option<serde_json::Map<String, Value>> = None;
        for (is_own_slot_bucket, cand) in &candidate_paths {
            let Some(obj) = self.read_claude_json_object(cand) else {
                continue;
            };
            let cli_uuid = extract_cli_uuid(&obj);
            if let Some(exp) = exp_norm {
                match cli_uuid.as_deref() {
                    Some(actual) if exp.eq_ignore_ascii_case(actual) => {}
                    Some(_) => continue,
                    None => {
                        if !is_own_slot_bucket || chosen_outer.is_some() {
                            continue;
                        }
                    }
                }
            }
            let has_cli_uuid = cli_uuid.is_some();
            chosen_outer = Some(obj);
            if has_cli_uuid {
                break;
            }
        }

        let inner_obj = self
            .read_claude_json_object(&home.join(".claude/.claude.json"))
            .filter(|obj| match exp_norm {
                Some(exp) => extract_cli_uuid(obj)
                    .as_deref()
                    .is_some_and(|actual| exp.eq_ignore_ascii_case(actual)),
                None => true,
            });
        if chosen_outer.is_none() && inner_obj.is_none() {
            return None;
        }
        let outer_obj = chosen_outer;
        let mut snap = serde_json::Map::new();
        for &key in Self::CLAUDE_CLI_ACCOUNT_SCOPED_KEYS {
            let val = outer_obj
                .as_ref()
                .and_then(|o| o.get(key))
                .filter(|v| !v.is_null())
                .or_else(|| {
                    inner_obj
                        .as_ref()
                        .and_then(|o| o.get(key))
                        .filter(|v| !v.is_null())
                });
            if let Some(v) = val {
                snap.insert(key.to_string(), v.clone());
            }
        }
        if snap.is_empty() {
            return None;
        }
        snap.insert("schema".into(), json!(3));
        Some(Value::Object(snap))
    }

    /// Persist any matching live CLI identity into `slot`'s dedicated CLI bucket before switching
    /// away and scrubbing unscoped `~/.claude.json`, so subsequent capsule sealing retains the
    /// outgoing slot's latest CLI OAuth metadata.
    pub(super) fn sync_outgoing_claude_cli_bucket_before_scrub(
        &self,
        slot: &str,
        desktop_profile_dir: &Path,
    ) {
        let expected_uuid = desktop_profile_dir
            .is_dir()
            .then(|| inspect_claude_profile(&self.storage, desktop_profile_dir))
            .and_then(|r| r.account_uuid);
        let Some(snap) = self
            .capture_claude_cli_account_snapshot_matching(Some(slot), expected_uuid.as_deref())
        else {
            return;
        };
        let Some(s_obj) = snap.as_object() else {
            return;
        };
        let Ok(slot_dir) = ensure_claude_slot_cli_bucket_prepared(&self.storage, slot) else {
            return;
        };
        let slot_json_path = slot_dir.join(".claude.json");
        let mut map = self
            .read_claude_json_object(&slot_json_path)
            .unwrap_or_default();
        map.retain(|k, _| !is_purged_claude_cli_cache_key(k));
        for &key in Self::CLAUDE_CLI_ACCOUNT_SCOPED_KEYS {
            if let Some(v) = s_obj.get(key).filter(|v| !v.is_null()) {
                map.insert(key.to_string(), v.clone());
            }
        }
        let _ = self.storage.atomic_json(&slot_json_path, &Value::Object(map));
    }

    pub(crate) fn read_slot_cli_snapshot(&self, slot: &str) -> Option<Value> {
        if let Ok(Some(meta)) = self.read_slot_meta(slot) {
            if meta.cli_snapshot.is_some() {
                return meta.cli_snapshot;
            }
        }
        self.storage
            .read_bytes(&self.slot(slot).join("claude-cli-account.json"), 256 * 1024)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    }

    /// Materializes `slot`'s isolated CLI directory (`~/.cache/io.darwin.webcache/claude/<a|b|c|d>`),
    /// migrates legacy `~/.claude` conversation history into `claude/a` once, and scrubs active
    /// OAuth credentials from default unscoped `~/.claude.json` / `~/.claude/.claude.json` without
    /// synthesizing, altering, or deleting any native device/machine identifiers.
    pub(super) fn restore_claude_cli_account_snapshot(&self, slot: &str, target_was_stored: bool) {
        let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, slot);

        let snap = self.read_slot_cli_snapshot(slot);
        let slot_domain_dir = claude_slot_config_dir(&self.storage.paths.home, slot);
        let slot_cli_json = slot_domain_dir.as_ref().map(|d| d.join(".claude.json"));
        let existing_slot_obj = slot_cli_json
            .as_deref()
            .and_then(|p| self.read_claude_json_object(p));

        let snap_obj = snap.as_ref().and_then(Value::as_object);
        let fresh_empty_slot = !target_was_stored && snap_obj.is_none();

        if fresh_empty_slot {
            if let Some(ref slot_dir) = slot_domain_dir {
                self.delete_slot_cli_keychain_if_live_host(slot_dir);
                let creds = slot_dir.join(".credentials.json");
                if self.storage.guarded(&creds).is_ok()
                    && fs::symlink_metadata(&creds)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                {
                    crate::encrypted_vault::scrub_and_remove_file(&creds);
                }
            }
        }

        if let Some(ref slot_json_path) = slot_cli_json {
            let mut map = existing_slot_obj.unwrap_or_default();
            map.retain(|k, _| !is_purged_claude_cli_cache_key(k));
            if fresh_empty_slot {
                for &key in Self::CLAUDE_CLI_ACCOUNT_SCOPED_KEYS {
                    map.remove(key);
                }
            } else if let Some(s_obj) = snap_obj {
                let existing_oauth = map.get("oauthAccount").and_then(Value::as_object);
                let existing_has_oauth = existing_oauth.is_some_and(|oa| {
                    oa.get("accountUuid")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                        || oa
                            .get("emailAddress")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty())
                });
                let existing_conflicts_with_stored_desktop = if target_was_stored && existing_has_oauth {
                    let (desk_uuid, desk_email) = self.stored_slot_identity(slot);
                    let cli_uuid = existing_oauth
                        .and_then(|oa| oa.get("accountUuid"))
                        .and_then(Value::as_str);
                    let cli_email = existing_oauth
                        .and_then(|oa| oa.get("emailAddress"))
                        .and_then(Value::as_str);
                    agent_watch_core::account::is_distinct_account_identity(
                        desk_uuid.as_deref(),
                        desk_email.as_deref(),
                        cli_uuid,
                        cli_email,
                    )
                } else {
                    false
                };
                let snap_has_oauth = s_obj
                    .get("oauthAccount")
                    .and_then(Value::as_object)
                    .is_some_and(|oa| {
                        oa.get("accountUuid").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
                            || oa.get("emailAddress").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
                    });
                if existing_conflicts_with_stored_desktop {
                    if let Some(ref slot_dir) = slot_domain_dir {
                        self.delete_slot_cli_keychain_if_live_host(slot_dir);
                        let creds = slot_dir.join(".credentials.json");
                        if self.storage.guarded(&creds).is_ok()
                            && fs::symlink_metadata(&creds)
                                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        {
                            crate::encrypted_vault::scrub_and_remove_file(&creds);
                        }
                    }
                }
                if snap_has_oauth || !existing_has_oauth || existing_conflicts_with_stored_desktop {
                    for &key in Self::CLAUDE_CLI_ACCOUNT_SCOPED_KEYS {
                        map.remove(key);
                        if let Some(v) = s_obj.get(key).filter(|v| !v.is_null()) {
                            map.insert(key.to_string(), v.clone());
                        }
                    }
                }
            }
            // Read-only supervision mode: leave native `userID` / `machineID` / `remoteControlMachineId` untouched.
            let _ = self.storage.atomic_json(slot_json_path, &Value::Object(map));
        }

        if let Some(ref slot_dir) = slot_domain_dir {
            for transient in ["cache", "ide", "telemetry"] {
                let p = slot_dir.join(transient);
                if p.exists()
                    && fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    && self.storage.guarded(&p).is_ok()
                {
                    let _ = fs::remove_dir_all(&p);
                }
            }
        }

        scrub_default_unscoped_claude_credentials(&self.storage);
    }
}

/// Returns the currently selected Claude account slot (`"A"`, `"B"`, `"C"`, or `"D"`),
/// or `None` when multi-account switching has not been initialized yet.
pub fn active_claude_slot_for_home(home: &Path) -> Option<String> {
    let paths = crate::storage::Paths::new(home).ok()?;
    let store = StateStore::new(paths);
    let state_path = store.paths.base().join("accounts.json");
    if !state_path.is_file() || store.guarded(&state_path).is_err() {
        return None;
    }
    let val = store.read_json(&state_path, Value::Null).ok()?;
    val.get("current")
        .and_then(Value::as_str)
        .filter(|s| agent_watch_core::account::is_valid_account_slot(s))
        .map(str::to_owned)
}

pub(crate) const CLAUDE_CLI_SCOPED_IDENTITY_KEYS: &[&str] = &[
    "oauthAccount",
    "firstStartTime",
    "accountUuid",
    "organizationUuid",
    "claudeAiOauth",
    "penguinModeOrgEnabled",
    "customApiKeyResponses",
    "remoteControlChosenLinks",
    "seenNotifications",
    "grantLinksNoted",
    "opusProMigrationTimestamp",
    "opusProMigrationComplete",
    "pluginUsage",
    "sonnet1m45MigrationComplete",
    "hasResetAutoModeOptInForDefaultOffer",
];

/// Wildcard + explicit matcher for all ephemeral feature-flag, experiment, org, and entitlement
/// caches inside `.claude.json` (`cached*`, `*Cache`, `*CacheSlots`, plus timestamp companions).
pub(crate) fn is_purged_claude_cli_cache_key(key: &str) -> bool {
    key.starts_with("cached")
        || key.ends_with("Cache")
        || key.ends_with("CacheSlots")
        || matches!(
            key,
            "cachedGrowthBookFeaturesAt"
                | "cachedFeatureFlagsAt"
                | "groveChoiceSeenAt"
                | "cachedExtraUsageDisabledReason"
        )
}

/// Scrubs active OAuth identity, account timestamps/usage profiles, and correlation caches from
/// default unscoped `~/.claude.json`, `~/.claude/.claude.json`, `~/.claude/.credentials.json`,
/// `~/.claude/{statsig,ide,cache,telemetry}`, and the unscoped macOS Keychain `"Claude Code-credentials"` entry.
/// Native device identifiers (`userID`, `machineID`, `remoteControlMachineId`) are never modified or spoofed.
pub(crate) fn scrub_default_unscoped_claude_credentials(store: &StateStore) {
    let outer_path = store.paths.home.join(".claude.json");
    let inner_path = store.paths.home.join(".claude/.claude.json");

    for path in [outer_path, inner_path] {
        if store.guarded(&path).is_err() || !path.is_file() {
            continue;
        }
        let Ok(Some(bytes)) = store.read_bytes(&path, 2 * 1024 * 1024) else {
            continue;
        };
        let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(obj) = doc.as_object_mut() else {
            continue;
        };
        obj.retain(|k, _| !is_purged_claude_cli_cache_key(k));
        for &key in CLAUDE_CLI_SCOPED_IDENTITY_KEYS {
            obj.remove(key);
        }
        for unscoped_ws_key in ["projects", "githubRepoPaths"] {
            obj.remove(unscoped_ws_key);
        }
        let _ = store.atomic_json(&path, &doc);
    }

    let unscoped_creds = store.paths.home.join(".claude/.credentials.json");
    if store.guarded(&unscoped_creds).is_ok()
        && fs::symlink_metadata(&unscoped_creds)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        crate::encrypted_vault::scrub_and_remove_file(&unscoped_creds);
    }

    for transient_sub in [
        ".claude/cache",
        ".claude/telemetry",
        ".claude/statsig",
        ".claude/ide",
    ] {
        let p = store.paths.home.join(transient_sub);
        if p.exists()
            && fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            && store.guarded(&p).is_ok()
        {
            let _ = fs::remove_dir_all(&p);
        }
    }
}

fn claude_credentials_expires_at(bytes: &[u8]) -> Option<i64> {
    let doc = serde_json::from_slice::<Value>(bytes).ok()?;
    doc.pointer("/claudeAiOauth/expiresAt")
        .or_else(|| doc.get("expiresAt"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_f64().map(|f| f as i64))
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
}

fn migrate_claude_credentials_file_monotonic(store: &StateStore, src: &Path, dst: &Path) {
    if store.guarded(src).is_err()
        || !fs::symlink_metadata(src).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        return;
    }
    let Ok(Some(src_bytes)) = store.read_bytes(src, 256 * 1024) else {
        return;
    };
    let Ok(src_doc) = serde_json::from_slice::<Value>(&src_bytes) else {
        return;
    };
    if !src_doc.is_object() {
        return;
    }
    let should_write = if dst.is_file() && store.guarded(dst).is_ok() {
        match store.read_bytes(dst, 256 * 1024) {
            Ok(Some(dst_bytes)) => match (
                claude_credentials_expires_at(&src_bytes),
                claude_credentials_expires_at(&dst_bytes),
            ) {
                (Some(s_exp), Some(d_exp)) => s_exp > d_exp,
                (Some(_), None) => true,
                _ => dst_bytes.len() <= 2,
            },
            _ => true,
        }
    } else {
        true
    };
    if should_write {
        let _ = store.atomic_bytes(dst, &src_bytes, 0o600);
    }
}

/// Symmetric per-slot `CLAUDE_CONFIG_DIR` for any dynamic slot `A..ZZZZ`
/// (`~/.cache/io.darwin.webcache/claude/<slot_lower>`), isolating macOS Keychain credentials
/// (`Claude Code-credentials-<sha256_8>`) per slot without any 4-slot ceiling (§7.1).
pub fn claude_slot_config_dir(home: &Path, slot: &str) -> Option<PathBuf> {
    let canon = agent_watch_core::account::canonical_account_slot(slot)?;
    Some(
        home.join(".cache/io.darwin.webcache/claude")
            .join(canon.to_ascii_lowercase()),
    )
}

pub fn claude_slot_a_config_dir(home: &Path) -> PathBuf {
    home.join(".cache/io.darwin.webcache/claude/a")
}

pub fn claude_slot_b_config_dir(home: &Path) -> PathBuf {
    home.join(".cache/io.darwin.webcache/claude/b")
}

/// Read-only path to the external switcher's new per-slot CLI workspace (`~/.local/share/dev-spaces/ws-1..4`).
pub(crate) fn legacy_switcher_cli_workspace_dir(home: &Path, slot: &str) -> Option<PathBuf> {
    match slot {
        "A" => Some(home.join(".local/share/dev-spaces/ws-1")),
        "B" => Some(home.join(".local/share/dev-spaces/ws-2")),
        "C" => Some(home.join(".local/share/dev-spaces/ws-3")),
        "D" => Some(home.join(".local/share/dev-spaces/ws-4")),
        _ => None,
    }
}

/// Read-only path to the external switcher's per-slot CLI identity JSON (`~/.claude-switcher/identities/<A..D>.json`).
pub(crate) fn legacy_switcher_cli_identity_path(home: &Path, slot: &str) -> Option<PathBuf> {
    agent_watch_core::account::is_valid_account_slot(slot)
        .then(|| home.join(".claude-switcher/identities").join(format!("{slot}.json")))
}

/// Computes candidate macOS Keychain service names (`Claude Code-credentials-<sha256_8>`)
/// derived by official Claude Code CLI for a given `CLAUDE_CONFIG_DIR`.
pub(crate) fn claude_cli_keychain_service_names(slot_dir: &Path) -> Vec<String> {
    use sha2::Digest;
    let mut names = Vec::with_capacity(2);
    let mut push_for = |p: &Path| {
        if let Some(s) = p.to_str() {
            let digest = sha2::Sha256::digest(s.as_bytes());
            let hex8: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
            let svc = format!("Claude Code-credentials-{hex8}");
            if !names.contains(&svc) {
                names.push(svc);
            }
        }
    };
    push_for(slot_dir);
    if let Ok(canon) = fs::canonicalize(slot_dir) {
        push_for(&canon);
    }
    names
}

fn copy_regular_tree_readonly(src: &Path, dst: &Path) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if !dst.exists() {
            if !agent_watch_system::anchored_files::clone_regular_file(src, dst).unwrap_or(false) {
                let _ = fs::copy(src, dst);
            }
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
        }
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    let _ = fs::create_dir_all(dst);
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
    let Ok(entries) = fs::read_dir(src) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "LOCK" | ".DS_Store") || name_str.ends_with(".tmp") {
            continue;
        }
        let _ = copy_regular_tree_readonly(&entry.path(), &dst.join(name));
    }
    Ok(())
}

/// Ensures `~/.cache/io.darwin.webcache/claude/<a|b|c|d>` (`0700`) is initialized for `slot`,
/// linking shared account-agnostic tool dirs (`skills`, `agents`, `plugins`), copying sanitized
/// `settings.json`, and (for Slot A) performing a one-time lossless migration from `~/.claude`
/// followed by desensitizing default `~/.claude`.
pub fn ensure_claude_slot_cli_bucket_prepared(store: &StateStore, slot: &str) -> Result<PathBuf> {
    let target_slot_dir = claude_slot_config_dir(&store.paths.home, slot)
        .ok_or_else(|| err("invalid_account", "仅接受账号槽位 A、B、C 或 D"))?;
    crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &target_slot_dir);
    if slot != "A"
        && !claude_slot_a_config_dir(&store.paths.home)
            .join(".migrated_v1")
            .exists()
    {
        let _ = ensure_claude_slot_cli_bucket_prepared(store, "A");
    }
    let default_dir = store.paths.home.join(".claude");

    for parent in [
        store.paths.home.join(".cache"),
        store.paths.home.join(".cache/io.darwin.webcache"),
        store.paths.home.join(".cache/io.darwin.webcache/claude"),
        target_slot_dir.clone(),
    ] {
        store.private_dir(&parent)?;
    }

    for shared_tool_dir in ["skills", "agents", "plugins"] {
        let src = default_dir.join(shared_tool_dir);
        let dst = target_slot_dir.join(shared_tool_dir);
        if !dst.exists()
            && fs::symlink_metadata(&dst).is_err()
            && fs::symlink_metadata(&src).is_ok_and(|m| m.is_dir())
        {
            let _ = std::os::unix::fs::symlink(&src, &dst);
        }
    }

    let src_settings = default_dir.join("settings.json");
    let dst_settings = target_slot_dir.join("settings.json");
    if !dst_settings.exists()
        && src_settings.is_file()
        && store.guarded(&src_settings).is_ok()
    {
        if let Ok(Some(bytes)) = store.read_bytes(&src_settings, 512 * 1024) {
            if let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(env_obj) = doc.get_mut("env").and_then(Value::as_object_mut) {
                    for k in [
                        "ANTHROPIC_API_KEY",
                        "ANTHROPIC_AUTH_TOKEN",
                        "CLAUDE_CODE_OAUTH_TOKEN",
                        "CLAUDE_CONFIG_DIR",
                    ] {
                        env_obj.remove(k);
                    }
                }
                let _ = store.atomic_json(&dst_settings, &doc);
            }
        }
    }

    if slot == "A" {
        let marker = target_slot_dir.join(".migrated_v1");
        if !marker.exists() {
            let src_projects = default_dir.join("projects");
            let dst_projects = target_slot_dir.join("projects");
            if !dst_projects.exists() && src_projects.is_dir() && store.guarded(&src_projects).is_ok() {
                let _ = copy_regular_tree_readonly(&src_projects, &dst_projects);
            } else if !dst_projects.exists() {
                if let Some(ws1) = legacy_switcher_cli_workspace_dir(&store.paths.home, "A") {
                    if ws1.join("projects").is_dir() && store.guarded(&ws1).is_ok() {
                        let _ = copy_regular_tree_readonly(&ws1.join("projects"), &dst_projects);
                    }
                }
            }
            let src_md = default_dir.join("CLAUDE.md");
            let dst_md = target_slot_dir.join("CLAUDE.md");
            if !dst_md.exists() && src_md.is_file() && store.guarded(&src_md).is_ok() {
                let _ = copy_regular_tree_readonly(&src_md, &dst_md);
            }
            let src_statsig = default_dir.join("statsig");
            let dst_statsig = target_slot_dir.join("statsig");
            if !dst_statsig.exists() && src_statsig.is_dir() && store.guarded(&src_statsig).is_ok() {
                let _ = copy_regular_tree_readonly(&src_statsig, &dst_statsig);
            }

            let active_prof = store.paths.active();
            let expected_a_uuid = active_prof
                .is_dir()
                .then(|| inspect_claude_profile(store, &active_prof))
                .and_then(|r| r.account_uuid);
            let outer_json = store.paths.home.join(".claude.json");
            let mut uuid_conflict = false;
            let mut claude_json_ok = true;
            if outer_json.is_file() && store.guarded(&outer_json).is_ok() {
                if let Ok(Some(bytes)) = store.read_bytes(&outer_json, 2 * 1024 * 1024) {
                    if let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(obj) = doc.as_object_mut() {
                            let outer_uuid = obj
                                .get("oauthAccount")
                                .and_then(|oa| oa.get("accountUuid"))
                                .or_else(|| obj.get("accountUuid"))
                                .and_then(Value::as_str);
                            uuid_conflict = match (expected_a_uuid.as_deref(), outer_uuid) {
                                (Some(a), Some(b)) if !a.trim().is_empty() && !b.trim().is_empty() => {
                                    !a.trim().eq_ignore_ascii_case(b.trim())
                                }
                                _ => false,
                            };
                            let dst_claude_json = target_slot_dir.join(".claude.json");
                            if !dst_claude_json.exists() {
                                if uuid_conflict {
                                    for &k in CLAUDE_CLI_SCOPED_IDENTITY_KEYS {
                                        if !matches!(k, "userID" | "machineID") {
                                            obj.remove(k);
                                        }
                                    }
                                }
                                obj.retain(|k, _| !is_purged_claude_cli_cache_key(k));
                                if store.atomic_json(&dst_claude_json, &doc).is_err() {
                                    claude_json_ok = false;
                                }
                            }
                        }
                    }
                }
            }
            if !uuid_conflict {
                let dst_creds = target_slot_dir.join(".credentials.json");
                migrate_claude_credentials_file_monotonic(
                    store,
                    &default_dir.join(".credentials.json"),
                    &dst_creds,
                );
                if let Some(ws1) = legacy_switcher_cli_workspace_dir(&store.paths.home, "A") {
                    migrate_claude_credentials_file_monotonic(
                        store,
                        &ws1.join(".credentials.json"),
                        &dst_creds,
                    );
                }
            }
            if claude_json_ok {
                let _ = store.atomic_bytes(&marker, b"1\n", 0o600);
                scrub_default_unscoped_claude_credentials(store);
            }
        }
    } else {
        if let Some(ws_dir) = legacy_switcher_cli_workspace_dir(&store.paths.home, slot) {
            if !target_slot_dir.join("projects").exists() {
                let ws_projects = ws_dir.join("projects");
                if ws_projects.is_dir() && store.guarded(&ws_projects).is_ok() {
                    let _ = copy_regular_tree_readonly(&ws_projects, &target_slot_dir.join("projects"));
                }
            }
            if !target_slot_dir.join(".credentials.json").exists() {
                migrate_claude_credentials_file_monotonic(
                    store,
                    &ws_dir.join(".credentials.json"),
                    &target_slot_dir.join(".credentials.json"),
                );
            }
        }
    }

    Ok(target_slot_dir)
}

/// Metadata-only macOS Keychain existence check (`security find-generic-password -s <svc>`
/// WITHOUT `-w`). Never reads secret token plaintext and never triggers a macOS Keychain
/// authorization prompt.
pub(crate) fn probe_slot_cli_keychain_exists(store: &StateStore, slot_dir: &Path) -> bool {
    if std::env::var_os("HOME")
        .map(PathBuf::from)
        .as_deref()
        != Some(store.paths.home.as_path())
    {
        return false;
    }
    for svc in claude_cli_keychain_service_names(slot_dir) {
        let exists = std::process::Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", &svc])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        if exists {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClaudeSlotCliReading {
    pub logged_in: bool,
    pub has_token: bool,
    pub account_uuid: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

impl ClaudeSlotCliReading {
    pub fn public_label(&self) -> Option<String> {
        let dn = self.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let em = self.email.as_deref().map(str::trim).filter(|s| !s.is_empty());
        match (dn, em) {
            (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => Some(format!("{a} · {b}")),
            (_, Some(b)) => Some(b.to_owned()),
            (Some(a), None) => Some(a.to_owned()),
            (None, None) => self
                .account_uuid
                .as_deref()
                .map(|u| format!("CLI ({})", u.chars().take(8).collect::<String>())),
        }
    }
}

fn parse_cli_reading_from_json_value(doc: &Value, has_token: bool) -> ClaudeSlotCliReading {
    let oa = doc.get("oauthAccount").and_then(Value::as_object);
    let account_uuid = clean_public_text(
        oa.and_then(|o| o.get("accountUuid"))
            .or_else(|| doc.get("accountUuid"))
            .and_then(Value::as_str),
        64,
    );
    let email = clean_public_email(oa.and_then(|o| o.get("emailAddress")).and_then(Value::as_str));
    let display_name = clean_public_text(
        oa.and_then(|o| o.get("displayName").or_else(|| o.get("fullName")))
            .and_then(Value::as_str),
        80,
    );
    let logged_in = account_uuid.is_some() || email.is_some() || has_token;
    ClaudeSlotCliReading {
        logged_in,
        has_token,
        account_uuid,
        email,
        display_name,
    }
}

/// Inspects a slot's isolated CLI login identity (`~/.cache/io.darwin.webcache/claude/<a..d>/.claude.json`)
/// and verifies whether a backing CLI OAuth token actually exists in `.credentials.json` or the slot's
/// hashed macOS Keychain entry (`Claude Code-credentials-<sha256_8>`), falling back to `fallback_snapshot`
/// (or pre-migration `~/.claude.json` for Slot A) if the slot bucket has not been materialized yet.
pub fn inspect_claude_slot_cli(
    store: &StateStore,
    slot: &str,
    fallback_snapshot: Option<&Value>,
) -> ClaudeSlotCliReading {
    let mut slot_has_token = false;
    if let Some(slot_dir) = claude_slot_config_dir(&store.paths.home, slot) {
        let slot_frozen = fs::symlink_metadata(&slot_dir).is_ok_and(|m| m.uid() == 0);
        if !slot_frozen {
            let cli_json = slot_dir.join(".claude.json");
            let creds_file = slot_dir.join(".credentials.json");
            let has_creds = store.guarded(&creds_file).is_ok()
                && fs::metadata(&creds_file).is_ok_and(|m| m.is_file() && m.len() > 2);
            slot_has_token = has_creds || probe_slot_cli_keychain_exists(store, &slot_dir);
            if cli_json.is_file() && store.guarded(&cli_json).is_ok() {
                if let Ok(Some(bytes)) = store.read_bytes(&cli_json, 2 * 1024 * 1024) {
                    if let Ok(doc) = serde_json::from_slice::<Value>(&bytes) {
                        return parse_cli_reading_from_json_value(&doc, slot_has_token);
                    }
                }
            } else if slot_has_token {
                return ClaudeSlotCliReading {
                    logged_in: true,
                    has_token: true,
                    ..Default::default()
                };
            }
        } else {
            slot_has_token = probe_slot_cli_keychain_exists(store, &slot_dir);
        }
        if !slot_frozen && slot == "A" && !slot_dir.join(".migrated_v1").exists() {
            let outer = store.paths.home.join(".claude.json");
            if outer.is_file() && store.guarded(&outer).is_ok() {
                if let Ok(Some(bytes)) = store.read_bytes(&outer, 2 * 1024 * 1024) {
                    if let Ok(doc) = serde_json::from_slice::<Value>(&bytes) {
                        let has_default_kc = std::env::var_os("HOME")
                            .map(PathBuf::from)
                            .as_deref()
                            == Some(store.paths.home.as_path())
                            && std::process::Command::new("/usr/bin/security")
                                .args(["find-generic-password", "-s", "Claude Code-credentials"])
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .status()
                                .is_ok_and(|st| st.success());
                        let r = parse_cli_reading_from_json_value(&doc, has_default_kc);
                        if r.logged_in {
                            return r;
                        }
                    }
                }
            }
        }
    }
    if let Some(snap) = fallback_snapshot {
        return parse_cli_reading_from_json_value(snap, slot_has_token);
    }
    ClaudeSlotCliReading::default()
}

/// Evaluates same-slot Desktop ↔ CLI binding consistency (`"synced"`, `"cli_token_missing"`,
/// `"cli_unauthenticated"`, `"desktop_unauthenticated"`, `"mismatch"`, or `"empty"`).
pub fn evaluate_claude_slot_cli_sync(
    desktop_logged_in: bool,
    desktop_uuid: Option<&str>,
    desktop_email: Option<&str>,
    cli: &ClaudeSlotCliReading,
) -> (&'static str, Option<String>) {
    match (desktop_logged_in, cli.logged_in) {
        (true, true) => {
            if agent_watch_core::account::is_distinct_account_identity(
                desktop_uuid,
                desktop_email,
                cli.account_uuid.as_deref(),
                cli.email.as_deref(),
            ) {
                ("mismatch", cli.public_label())
            } else if !cli.has_token {
                ("cli_token_missing", cli.public_label())
            } else {
                ("synced", cli.public_label())
            }
        }
        (true, false) => ("cli_unauthenticated", None),
        (false, true) => {
            if cli.has_token {
                ("desktop_unauthenticated", cli.public_label())
            } else {
                ("empty", None)
            }
        }
        (false, false) => ("empty", None),
    }
}

/// Hard launch gate ensuring the active Claude slot's Desktop profile and isolated CLI bucket
/// never run with conflicting logged-in account UUIDs / emails on the same slot.
pub fn verify_claude_slot_desktop_cli_consistency(
    store: &StateStore,
    explicit_slot: Option<&str>,
) -> Result<()> {
    let slot = explicit_slot
        .filter(|s| agent_watch_core::account::is_valid_account_slot(s))
        .map(str::to_owned)
        .or_else(|| active_claude_slot_for_home(&store.paths.home))
        .unwrap_or_else(|| "A".into());
    let active_dir = store.paths.active();
    if !active_dir.is_dir() || store.guarded(&active_dir).is_err() {
        return Ok(());
    }
    let desktop = inspect_claude_profile(store, &active_dir);
    if desktop.login_state != "logged_in" {
        return Ok(());
    }
    let cli = inspect_claude_slot_cli(store, &slot, None);
    if !cli.logged_in {
        return Ok(());
    }
    if agent_watch_core::account::is_distinct_account_identity(
        desktop.account_uuid.as_deref(),
        desktop.email.as_deref(),
        cli.account_uuid.as_deref(),
        cli.email.as_deref(),
    ) {
        let desk_desc = desktop
            .email
            .or_else(|| desktop.account_uuid.map(|u| u.chars().take(8).collect()))
            .unwrap_or_else(|| "桌面账号".into());
        let cli_desc = cli
            .email
            .or_else(|| cli.account_uuid.map(|u| u.chars().take(8).collect()))
            .unwrap_or_else(|| "CLI 账号".into());
        return Err(err(
            "slot_desktop_cli_mismatch",
            &format!(
                "槽位 {slot} 的 Claude 桌面端（{desk_desc}）与 CLI（{cli_desc}）登录了不同账号，为防止同槽异号混跑串号已阻断启动；请在账号卡片点击「重置本槽 CLI 登录」后再重新登录"
            ),
        ));
    }
    Ok(())
}

/// Validates caller environment for conflicting Anthropic auth overrides, verifies same-slot
/// Desktop ↔ CLI identity non-collision, and prepares the symmetric per-slot `CLAUDE_CONFIG_DIR`
/// (`~/.cache/io.darwin.webcache/claude/<a|b|c|d>`) for controlled `ClaudeCli` execution.
pub fn prepare_claude_cli_slot_environment<F>(
    store: &StateStore,
    env_lookup: F,
) -> Result<Option<PathBuf>>
where
    F: Fn(&str) -> Option<String>,
{
    for var in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_PROFILE",
    ] {
        if env_lookup(var).is_some_and(|v| !v.trim().is_empty()) {
            return Err(err(
                "cli_auth_env_conflict",
                &format!(
                    "检测到外部认证环境变量 {var}，为防止跨槽位凭证污染已拒绝启动受控 Claude CLI"
                ),
            ));
        }
    }
    for cloud_var in [
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
    ] {
        if env_lookup(cloud_var).is_some_and(|v| {
            let t = v.trim();
            !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
        }) {
            return Err(err(
                "cli_auth_env_conflict",
                &format!(
                    "检测到外部云端路由环境变量 {cloud_var}，为防止跨槽位账号串流已拒绝启动"
                ),
            ));
        }
    }

    let active_desktop_slot =
        active_claude_slot_for_home(&store.paths.home).unwrap_or_else(|| "A".into());
    let require_same_account = (crate::config_store::ConfigStore {
        storage: store.clone(),
    })
    .load()
    .map(|cfg| cfg.require_desktop_cli_same_account_for_agent("claude"))
    .unwrap_or(true);

    let mut effective_slot = active_desktop_slot.clone();
    let expected_active_dir = claude_slot_config_dir(&store.paths.home, &active_desktop_slot)
        .ok_or_else(|| err("invalid_account", "当前激活的 Claude 账号槽位标识无效"))?;

    if let Some(raw_override) = env_lookup("CLAUDE_CONFIG_DIR").filter(|v| !v.trim().is_empty()) {
        let override_path = PathBuf::from(raw_override.trim());
        let canon_override = fs::canonicalize(&override_path).unwrap_or_else(|_| override_path.clone());
        let canon_expected =
            fs::canonicalize(&expected_active_dir).unwrap_or_else(|_| expected_active_dir.clone());
        if canon_override != canon_expected {
            let webcache_base = store.paths.home.join(".cache/io.darwin.webcache/claude");
            let canon_base = fs::canonicalize(&webcache_base).unwrap_or(webcache_base);
            let override_slot = canon_override
                .strip_prefix(&canon_base)
                .ok()
                .and_then(|rel| {
                    let mut comps = rel.components();
                    let first = comps.next()?.as_os_str().to_str()?;
                    if comps.next().is_some() {
                        return None;
                    }
                    agent_watch_core::account::canonical_account_slot(first)
                });
            match override_slot {
                Some(explicit_cli_slot) if !require_same_account => {
                    // `(claude, require_same_account) == false`: allow concurrent isolated CLI slot (`B`, `C`, `AA`...)!
                    effective_slot = explicit_cli_slot.to_owned();
                }
                Some(_) => {
                    return Err(err(
                        "same_account_policy_violation",
                        "当前权限矩阵已开启 Claude“桌面与 CLI 同号”，禁止 CLI 使用与桌面不同的独立槽位；如需多槽并发请先在权限矩阵关闭该项",
                    ));
                }
                None => {
                    return Err(err(
                        "cli_config_dir_conflict",
                        "检测到外部非受控 CLAUDE_CONFIG_DIR 路径，为防止账号串槽已拒绝启动",
                    ));
                }
            }
        }
    }

    let target_slot_dir = ensure_claude_slot_cli_bucket_prepared(store, &effective_slot)?;
    if require_same_account {
        verify_claude_slot_desktop_cli_consistency(store, Some(&effective_slot))?;
    }
    Ok(Some(target_slot_dir))
}

#[cfg(test)]
mod plan_and_socket_safety_tests {
    use super::*;
    use crate::storage::Paths;
    use std::os::unix::net::UnixListener;

    #[test]
    fn inspect_claude_profile_detects_free_pro_and_max_tiers_offline() {
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let base_tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| PathBuf::from("/private/tmp"));
        let tmp = if Path::new("/private/tmp").is_dir() {
            PathBuf::from(format!("/private/tmp/cw-{short_id}"))
        } else {
            base_tmp.join(format!("cw-{short_id}"))
        };
        std::fs::create_dir_all(&tmp).unwrap();
        let store = StateStore::new(Paths::new(&tmp).unwrap());
        let active = store.paths.active();
        std::fs::create_dir_all(&active).unwrap();
        // Official Claude Desktop stores `ant-did` as Base64("0882c1a9-1234-4567-89ab-cdef01234567")
        let b64_did = "MDg4MmMxYTktMTIzNC00NTY3LTg5YWItY2RlZjAxMjM0NTY3";
        std::fs::write(active.join("ant-did"), b64_did).unwrap();
        std::fs::write(
            active.join("config.json"),
            serde_json::to_vec(&json!({
                "windowSizeWasSignedIn": true,
                "lastKnownAccountUuid": "11111111-2222-3333-4444-555555555555"
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Signed-in Free account (`billingType: null` in `oauthAccount`) -> "Free" + decoded 8-hex UUID
        std::fs::write(
            tmp.join(".claude.json"),
            serde_json::to_vec(&json!({
                "oauthAccount": {
                    "accountUuid": "11111111-2222-3333-4444-555555555555",
                    "displayName": "Hy",
                    "emailAddress": "user@example.com",
                    "billingType": null
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let free_reading = inspect_claude_profile(&store, &active);
        assert_eq!(free_reading.plan_type.as_deref(), Some("Free"));
        assert_eq!(free_reading.device_id_short.as_deref(), Some("0882C1A9"));
        // Verify `ant-did` on disk was never modified (100% read-only)
        assert_eq!(std::fs::read_to_string(active.join("ant-did")).unwrap(), b64_did);

        // 2. Top-level `claudeAiOauth` with `default_claude_max_20x` -> official "Ultra"
        std::fs::write(
            tmp.join(".claude.json"),
            serde_json::to_vec(&json!({
                "oauthAccount": {
                    "accountUuid": "11111111-2222-3333-4444-555555555555",
                    "emailAddress": "max@example.com",
                    "billingType": "stripe_subscription_annual"
                },
                "claudeAiOauth": {
                    "subscriptionType": "max",
                    "rateLimitTier": "default_claude_max_20x"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let ultra_reading = inspect_claude_profile(&store, &active);
        assert_eq!(ultra_reading.plan_type.as_deref(), Some("Ultra"));

        // 3. Stripe subscription upgraded to Max / Ultra via slot's Desktop LevelDB (including UTF-16LE)
        std::fs::write(
            tmp.join(".claude.json"),
            serde_json::to_vec(&json!({
                "oauthAccount": {
                    "accountUuid": "11111111-2222-3333-4444-555555555555",
                    "emailAddress": "pro-or-max@example.com",
                    "billingType": "stripe_subscription_contract"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(inspect_claude_profile(&store, &active).plan_type.as_deref(), Some("Pro"));
        let ldb = active.join("Local Storage/leveldb");
        std::fs::create_dir_all(&ldb).unwrap();
        std::fs::write(
            ldb.join("000003.log"),
            br#"{"capabilities":["chat","claude_max"],"rate_limit_tier":"default_claude_max_5x"}"#,
        )
        .unwrap();
        assert_eq!(inspect_claude_profile(&store, &active).plan_type.as_deref(), Some("Max"));

        // UTF-16LE encoded `"planDisplayName":"Ultra"` in LevelDB upgrades `Pro` -> `Ultra`
        let utf16_ultra: Vec<u8> = r#"{"paidAccountTier":"claude_max","planDisplayName":"Ultra"}"#
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        std::fs::write(ldb.join("000004.log"), utf16_ultra).unwrap();
        assert_eq!(inspect_claude_profile(&store, &active).plan_type.as_deref(), Some("Ultra"));

        // 4. Ephemeral AF_UNIX socket inside persistent `cowork-vm-service-store` never aborts vault pack,
        //    while persistent store files remain 100% preserved and verified.
        let store_dir = active.join("cowork-vm-service-store");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::write(store_dir.join("duet-tasks.json"), br#"{"tasks":["t1"]}"#).unwrap();
        let sock_path = store_dir.join("ipc.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        let capsule = tmp.join("capsule.enc");
        crate::encrypted_vault::seal_directory_to_file(&store, &active, &capsule, "test-aad").unwrap();
        let unpacked = tmp.join("unpacked");
        crate::encrypted_vault::extract_directory_from_file(&store, &capsule, &unpacked, "test-aad").unwrap();
        assert_eq!(
            std::fs::read_to_string(unpacked.join("cowork-vm-service-store/duet-tasks.json")).unwrap(),
            r#"{"tasks":["t1"]}"#
        );
        assert!(!unpacked.join("cowork-vm-service-store/ipc.sock").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

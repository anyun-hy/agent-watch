//! Unified whitelist credential-bundle engine for ChatGPT / Codex (`~/.codex/auth.json` +
//! `Application Support/Codex` core session files), plus 6-dimension account & gateway
//! health inspection for both Claude and ChatGPT.
//!
//! Security & Anti-Ban Guarantees:
//! 1. Never exposes raw OAuth tokens, refresh tokens, or cookie values in receipts or logs.
//! 2. Auto Write-Back before switching so rotated single-use `refresh_token`s are never lost.
//! 3. Read-only preservation of native client installation IDs (cleared only when preparing an empty slot).
//! 4. 100% per-slot physical isolation of Codex sessions (`~/.codex/sessions`, `archived_sessions`,
//!    `history.jsonl`) and SQLite databases (`state_*.sqlite`, `thread_history_*.sqlite`,
//!    `.codex-global-state.*`, `memories*.sqlite`) via APFS copy-on-write cloning, preserving only
//!    pure account-agnostic static config (`AGENTS.md`, `skills`, `config.toml`, `hooks.json`).

use crate::{
    accounts::{inspect_claude_profile, AccountOs, AccountStore},
    commands::ReadRunner,
    config_store::ConfigStore,
    storage::{sha256, StateStore},
};
use agent_watch_core::{
    config::Config,
    error::{CoreError, Result},
    processes::Provider,
    tag_config::{OPENAI_RULE_DOMAINS, RULE_DOMAINS},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

use super::chatgpt::Slot;

const CODEX_ROOT_WHITELIST_FILES: &[&str] = &[
    "Local State",
    "Preferences",
    "Cookies",
    "Cookies-wal",
    "Cookies-journal",
    "Trust Tokens",
    "Trust Tokens-journal",
    ".codex-tpp-local-executor-installation-id",
];

const CODEX_DEFAULT_WHITELIST_FILES: &[&str] = &[
    "Cookies",
    "Cookies-wal",
    "Cookies-journal",
    "DIPS",
    "DIPS-wal",
    "DIPS-journal",
    "Account Web Data",
    "Account Web Data-wal",
    "Account Web Data-journal",
    "Login Data",
    "Login Data-wal",
    "Login Data-journal",
    "Login Data For Account",
    "Login Data For Account-wal",
    "Login Data For Account-journal",
    "Preferences",
    "Secure Preferences",
    "Trust Tokens",
    "Trust Tokens-journal",
    "Web Data",
    "Web Data-wal",
    "Web Data-journal",
];

/// Full per-slot Chromium origin storage isolation (`IndexedDB`, `Local Storage`,
/// `Session Storage`, `SharedStorage`) so Statsig `stableID`, Segment/Datadog anonymous IDs,
/// and Turnstile state never leak across Slot A and Slot B.
const CODEX_DEFAULT_WHITELIST_DIRS: &[&str] = &[
    "IndexedDB",
    "Local Storage",
    "Session Storage",
    "SharedStorage",
];

/// Per-slot fetched browser/network/render caches (`Cache` / `Cache.noindex`, `Shared Dictionary`,
/// `Code Cache`, `Service Worker`, QUIC/HSTS state, GPU caches) moved via O(1) `fs::rename`
/// into `switcher/runtime-cache/chatgpt/<A..D>/` on slot switches so each ChatGPT/Codex slot
/// retains its own natural fetched assets & ETags without cross-account leakage.
const CODEX_PER_SLOT_RUNTIME_CACHE_BASES: &[&str] = &[
    "Cache",
    "Cache.set-aside",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GraphiteDawnCache",
    "GPUPersistentCache",
    "GrShaderCache",
    "ShaderCache",
    "DawnCache",
    "Shared Dictionary",
    "Service Worker",
    "WebStorage",
    "Network Persistent State",
    "Reporting and Nel",
    "TransportSecurity",
    "VideoDecodeStats",
    "Dictionaries",
    "fcache",
    "blob_storage",
];

fn is_codex_per_slot_runtime_cache_name(name: &str) -> bool {
    let base = name.strip_suffix(".noindex").unwrap_or(name);
    CODEX_PER_SLOT_RUNTIME_CACHE_BASES.contains(&base)
}

fn is_codex_discarded_crash_name(name: &str) -> bool {
    matches!(name, "Crashpad" | "sentry")
        || name.ends_with(".unused.noindex")
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CodexLocalAuthReading {
    pub login_state: &'static str,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub plan_type: Option<String>,
    pub account_id: Option<String>,
    pub user_id: Option<String>,
    pub organization_id: Option<String>,
    pub token_exp: Option<i64>,
    pub account_id_short: Option<String>,
    pub device_id_short: Option<String>,
    pub auth_mode: Option<String>,
    pub has_refresh_token: bool,
    pub token_expired: bool,
    pub last_refresh: Option<String>,
}

impl CodexLocalAuthReading {
    pub fn public_label(&self) -> Option<String> {
        let dn = self.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let em = self.email.as_deref().map(str::trim).filter(|s| !s.is_empty());
        match (dn, em) {
            (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => Some(format!("{a} · {b}")),
            (_, Some(b)) => Some(b.to_owned()),
            (Some(a), None) => Some(a.to_owned()),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BundleMetadata {
    pub schema: u32,
    pub slot: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub plan_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_exp: Option<i64>,
    pub device_id_short: Option<String>,
    pub saved_at: f64,
    pub auto_writeback_at: Option<f64>,
    pub total_bytes: u64,
    pub file_count: usize,
}

pub fn is_same_openai_identity(
    a_account_id: Option<&str>,
    a_org_id: Option<&str>,
    a_user_id: Option<&str>,
    a_email: Option<&str>,
    b_account_id: Option<&str>,
    b_org_id: Option<&str>,
    b_user_id: Option<&str>,
    b_email: Option<&str>,
) -> bool {
    fn norm(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    if let (Some(aa), Some(ba)) = (norm(a_account_id), norm(b_account_id)) {
        return aa.eq_ignore_ascii_case(ba);
    }
    if let (Some(ao), Some(bo)) = (norm(a_org_id), norm(b_org_id)) {
        if !ao.eq_ignore_ascii_case(bo) {
            return false;
        }
        return !agent_watch_core::account::is_distinct_account_identity(
            a_user_id, a_email, b_user_id, b_email,
        );
    }
    agent_watch_core::account::is_same_account_identity(a_user_id, a_email, b_user_id, b_email)
}

pub fn is_distinct_openai_identity(
    a_account_id: Option<&str>,
    a_org_id: Option<&str>,
    a_user_id: Option<&str>,
    a_email: Option<&str>,
    b_account_id: Option<&str>,
    b_org_id: Option<&str>,
    b_user_id: Option<&str>,
    b_email: Option<&str>,
) -> bool {
    fn norm(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    if let (Some(aa), Some(ba)) = (norm(a_account_id), norm(b_account_id)) {
        return !aa.eq_ignore_ascii_case(ba);
    }
    if let (Some(ao), Some(bo)) = (norm(a_org_id), norm(b_org_id)) {
        if !ao.eq_ignore_ascii_case(bo) {
            return true;
        }
    }
    agent_watch_core::account::is_distinct_account_identity(a_user_id, a_email, b_user_id, b_email)
}

pub fn is_same_openai_meta_vs_live(meta: &BundleMetadata, live: &CodexLocalAuthReading) -> bool {
    is_same_openai_identity(
        meta.account_id.as_deref(),
        meta.organization_id.as_deref(),
        meta.user_id.as_deref(),
        meta.email.as_deref(),
        live.account_id.as_deref(),
        live.organization_id.as_deref(),
        live.user_id.as_deref(),
        live.email.as_deref(),
    )
}

pub fn is_distinct_openai_meta_vs_live(meta: &BundleMetadata, live: &CodexLocalAuthReading) -> bool {
    is_distinct_openai_identity(
        meta.account_id.as_deref(),
        meta.organization_id.as_deref(),
        meta.user_id.as_deref(),
        meta.email.as_deref(),
        live.account_id.as_deref(),
        live.organization_id.as_deref(),
        live.user_id.as_deref(),
        live.email.as_deref(),
    )
}

pub fn is_same_openai_meta_vs_meta(a: &BundleMetadata, b: &BundleMetadata) -> bool {
    is_same_openai_identity(
        a.account_id.as_deref(),
        a.organization_id.as_deref(),
        a.user_id.as_deref(),
        a.email.as_deref(),
        b.account_id.as_deref(),
        b.organization_id.as_deref(),
        b.user_id.as_deref(),
        b.email.as_deref(),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BundleState {
    pub schema: u32,
    pub active_slot: Option<String>,
    pub updated_at: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_slots: Vec<String>,
}

fn clean_email(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (local, domain) = s.split_once('@')?;
    (!local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.'))
        .then(|| s.to_owned())
}

fn clean_short(raw: Option<&str>, max_len: usize) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.chars().any(char::is_control) {
        return None;
    }
    Some(s.chars().take(max_len).collect())
}

fn normalize_plan_label(raw: Option<&str>) -> Option<String> {
    let lower = raw?.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    Some(match lower.as_str() {
        "pro" | "chatgpt_pro" => "Pro".into(),
        "plus" | "chatgpt_plus" => "Plus".into(),
        "team" | "chatgpt_team" => "Team".into(),
        "enterprise" | "chatgpt_enterprise" => "Enterprise".into(),
        "edu" | "chatgpt_edu" => "Edu".into(),
        "ultra" | "claude_ultra" | "default_claude_ultra" | "chatgpt_ultra" | "max_20x"
        | "claude_max_20x" | "default_claude_max_20x" => "Ultra".into(),
        "max" | "claude_max" | "max_5x" | "claude_max_5x" | "default_claude_max_5x" => "Max".into(),
        "free" => "Free".into(),
        other => {
            let mut ch = other.chars();
            match ch.next() {
                Some(first) => first.to_uppercase().collect::<String>() + ch.as_str(),
                None => return None,
            }
        }
    })
}

fn decode_base64url_nopad(segment: &str) -> Option<Vec<u8>> {
    if segment.len() > 32_768 {
        return None;
    }
    let mut table = [255u8; 256];
    for (i, &b) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".iter().enumerate() {
        table[b as usize] = i as u8;
    }
    table[b'+' as usize] = 62;
    table[b'/' as usize] = 63;

    let clean: Vec<u8> = segment
        .bytes()
        .filter(|&b| b != b'=')
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in clean {
        let val = table[b as usize];
        if val == 255 {
            return None;
        }
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn parse_jwt_public_claims(jwt: &str) -> Option<Value> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    let decoded = decode_base64url_nopad(payload_b64)?;
    serde_json::from_slice::<Value>(&decoded).ok()
}

fn decode_optional_base64_uuid(trimmed: &str) -> Option<String> {
    if !(40..=64).contains(&trimmed.len()) || trimmed.contains('-') {
        return None;
    }
    let bytes = decode_base64url_nopad(trimmed)?;
    let decoded = std::str::from_utf8(&bytes).ok()?.trim();
    if decoded.len() == 36 && Uuid::parse_str(decoded).is_ok() {
        Some(decoded.to_owned())
    } else {
        None
    }
}

pub fn short_device_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    // Official Claude Desktop stores `ant-did` on disk as Base64(UUIDv4).
    // Decode in-memory (read-only) so UI displays the real 8-hex UUID prefix.
    let effective = decode_optional_base64_uuid(trimmed);
    let source = effective.as_deref().unwrap_or(trimmed);
    let compact: String = source.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    (!compact.is_empty()).then(|| compact.to_ascii_uppercase())
}

pub fn read_device_id_short(store: &StateStore, path: &Path) -> Option<String> {
    if store.guarded(path).is_err() {
        return None;
    }
    let bytes = store.read_bytes(path, 256).ok()??;
    let text = std::str::from_utf8(&bytes).ok()?;
    short_device_id(text)
}

/// Offline, non-secret inspection of a Codex home directory (`~/.codex` or bundle `codex/`).
/// Extracts public email, plan tier, refresh-token presence, and device ID prefix without
/// running any subprocess or exposing any token value.
pub fn inspect_codex_auth(store: &StateStore, codex_dir: &Path) -> CodexLocalAuthReading {
    let mut out = CodexLocalAuthReading {
        login_state: "signed_out",
        ..Default::default()
    };
    if store.guarded(codex_dir).is_err() || !codex_dir.is_dir() {
        out.login_state = "uninitialized";
        return out;
    }
    out.device_id_short = read_device_id_short(store, &codex_dir.join("installation_id"));

    let auth_path = codex_dir.join("auth.json");
    let Ok(Some(bytes)) = store.read_bytes(&auth_path, 128 * 1024) else {
        return out;
    };
    let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
        out.login_state = "unknown";
        return out;
    };
    out.auth_mode = clean_short(doc.get("auth_mode").and_then(Value::as_str), 32);
    out.last_refresh = clean_short(doc.get("last_refresh").and_then(Value::as_str), 64);

    let Some(tokens) = doc.get("tokens").and_then(Value::as_object) else {
        if doc
            .get("OPENAI_API_KEY")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            out.login_state = "api_key";
        }
        return out;
    };

    out.has_refresh_token = tokens
        .get("refresh_token")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let has_access = tokens
        .get("access_token")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());

    if let Some(acct_id) = tokens.get("account_id").and_then(Value::as_str) {
        out.account_id = clean_short(Some(acct_id), 128);
        out.account_id_short = short_device_id(acct_id);
    }

    let mut access_exp: Option<i64> = None;
    let mut id_exp: Option<i64> = None;
    for key in ["id_token", "access_token"] {
        if let Some(jwt) = tokens.get(key).and_then(Value::as_str) {
            if let Some(claims) = parse_jwt_public_claims(jwt) {
                if let Some(exp_val) = claims.get("exp").and_then(Value::as_i64) {
                    if key == "access_token" {
                        access_exp = Some(exp_val);
                    } else {
                        id_exp = Some(exp_val);
                    }
                }
                let auth_block = claims.get("https://api.openai.com/auth");
                if out.account_id.is_none() {
                    if let Some(aid) = auth_block
                        .and_then(|a| a.get("chatgpt_account_id"))
                        .and_then(Value::as_str)
                    {
                        out.account_id = clean_short(Some(aid), 128);
                        if out.account_id_short.is_none() {
                            out.account_id_short = short_device_id(aid);
                        }
                    }
                }
                if out.user_id.is_none() {
                    out.user_id = auth_block
                        .and_then(|a| a.get("chatgpt_user_id").or_else(|| a.get("user_id")))
                        .or_else(|| claims.get("sub"))
                        .and_then(Value::as_str)
                        .and_then(|s| clean_short(Some(s), 128));
                }
                if out.organization_id.is_none() {
                    out.organization_id = auth_block
                        .and_then(|a| {
                            a.get("organization_id").or_else(|| {
                                a.pointer("/organizations/0/id")
                            })
                        })
                        .and_then(Value::as_str)
                        .and_then(|s| clean_short(Some(s), 128));
                }
                if out.email.is_none() {
                    out.email = clean_email(claims.get("email").and_then(Value::as_str)).or_else(
                        || {
                            claims
                                .pointer("/https:~1~1api.openai.com~1profile/email")
                                .and_then(Value::as_str)
                                .and_then(|s| clean_email(Some(s)))
                        },
                    );
                }
                if out.display_name.is_none() {
                    out.display_name = clean_short(claims.get("name").and_then(Value::as_str), 80);
                }
                if out.plan_type.is_none() {
                    let raw_plan = auth_block
                        .and_then(|a| a.get("chatgpt_plan_type"))
                        .and_then(Value::as_str);
                    out.plan_type = normalize_plan_label(raw_plan);
                }
            }
        }
    }
    out.token_exp = match (access_exp, id_exp) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if has_access || out.has_refresh_token || out.email.is_some() {
        out.login_state = "logged_in";
        let now_sec = crate::native::now() as i64;
        let jwt_not_fresh = match access_exp.or(id_exp) {
            Some(exp) => exp + 60 < now_sec,
            None => false,
        };
        if jwt_not_fresh && codex_log_reports_invalid_refresh_token(codex_dir, &auth_path) {
            out.token_expired = true;
        }
    }
    out
}

fn codex_log_reports_invalid_refresh_token(codex_dir: &Path, auth_path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let auth_mtime = fs::symlink_metadata(auth_path)
        .ok()
        .and_then(|m| m.modified().ok());
    for (rel, is_wal) in [("logs_2.sqlite-wal", true), ("logs_2.sqlite", false)] {
        let cand = codex_dir.join(rel);
        let Ok(meta) = fs::symlink_metadata(&cand) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 32 {
            continue;
        }
        if let (Some(am), Ok(lm)) = (auth_mtime, meta.modified()) {
            if lm <= am {
                continue;
            }
        }
        let Ok(mut file) = fs::File::open(&cand) else {
            continue;
        };
        let mut hdr = [0u8; 16];
        if file.read_exact(&mut hdr).is_err() {
            continue;
        }
        if is_wal {
            if !matches!(&hdr[..4], [0x37, 0x7f, 0x06, 0x82] | [0x37, 0x7f, 0x06, 0x83]) {
                continue;
            }
        } else if &hdr != b"SQLite format 3\0" {
            continue;
        }
        let tail_offset = meta.len().saturating_sub(512 * 1024);
        if file.seek(SeekFrom::Start(tail_offset)).is_err() {
            continue;
        }
        let mut buf = Vec::with_capacity((meta.len() - tail_offset) as usize);
        if file.take(512 * 1024).read_to_end(&mut buf).is_err() {
            continue;
        }
        const SIG_A: &[u8] = b"Your access token could not be refreshed";
        const SIG_B: &[u8] = b"invalid_refresh_token";
        if buf.windows(SIG_A.len()).any(|w| w == SIG_A)
            || buf.windows(SIG_B.len()).any(|w| w == SIG_B)
        {
            return true;
        }
    }
    false
}

const BUNDLE_STATE_KEY: &str = "chatgpt:bundle-state-v1";
const BUNDLE_SWITCH_JOURNAL_KEY: &str = "chatgpt:switch-journal-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BundleSwitchJournal {
    schema: u32,
    target_slot: String,
    target_had_bundle: bool,
    started_at: f64,
}

pub fn has_pending_chatgpt_switch_journal(store: &StateStore) -> bool {
    crate::encrypted_vault::blob_exists(store, BUNDLE_SWITCH_JOURNAL_KEY)
}

pub fn pending_chatgpt_switch_target_slot(store: &StateStore) -> Option<String> {
    if !has_pending_chatgpt_switch_journal(store) {
        return None;
    }
    crate::encrypted_vault::read_blob_json::<BundleSwitchJournal>(store, BUNDLE_SWITCH_JOURNAL_KEY)
        .ok()
        .flatten()
        .map(|j| j.target_slot.trim().to_ascii_uppercase())
}

pub fn recover_pending_chatgpt_switch(store: &StateStore) -> Result<()> {
    if !has_pending_chatgpt_switch_journal(store) {
        return Ok(());
    }
    let _op = store.lock("operation", Some("account"))?;
    recover_pending_chatgpt_switch_locked(store)
}

fn recover_pending_chatgpt_switch_locked(store: &StateStore) -> Result<()> {
    if !has_pending_chatgpt_switch_journal(store) {
        return Ok(());
    }
    let _custody_guard = crate::pf_enforcer::SlotCustodySwitchGuard::acquire(store, "chatgpt");
    let journal = match crate::encrypted_vault::read_blob_json::<BundleSwitchJournal>(
        store,
        BUNDLE_SWITCH_JOURNAL_KEY,
    ) {
        Ok(Some(j)) => j,
        Ok(None) => return Ok(()),
        Err(err) => {
            // Never silently delete an unreadable/corrupted switch journal and claim success (§7.2, T20)!
            return Err(CoreError::new(
                "switch_journal_unreadable",
                &format!("ChatGPT 切号恢复日志无法读取或金库未解锁，已保留日志并停止冲突写入: {err}"),
            ));
        }
    };
    let target = Slot::parse(Some(journal.target_slot.as_str())).map_err(|_| {
        CoreError::new(
            "switch_journal_invalid_target",
            "ChatGPT 切号恢复日志目标槽位无效，已保留日志供核查",
        )
    })?;
    if journal.target_had_bundle && has_saved_bundle(store, target) {
        install_bundle_to_active(store, target)?;
    } else if !has_saved_bundle(store, target) {
        let _ = reset_active_for_fresh_login(store)?;
    }
    write_bundle_state(store, Some(target))?;
    crate::encrypted_vault::delete_blob(store, BUNDLE_SWITCH_JOURNAL_KEY);
    Ok(())
}

fn codex_config_credentials_store_mode(store: &StateStore) -> String {
    let cfg_path = active_codex_dir(store).join("config.toml");
    if store.guarded(&cfg_path).is_err() || !cfg_path.is_file() {
        return "file".into();
    }
    let Ok(Some(bytes)) = store.read_bytes(&cfg_path, 128 * 1024) else {
        return "file".into();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return "file".into();
    };
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() == "cli_auth_credentials_store" {
            let unquoted = v.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
            if !unquoted.is_empty() {
                return unquoted;
            }
        }
    }
    "file".into()
}

fn probe_codex_keychain_auth_exists(store: &StateStore) -> bool {
    if std::env::var_os("HOME")
        .map(PathBuf::from)
        .as_deref()
        != Some(store.paths.home.as_path())
    {
        return false;
    }
    std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "Codex Auth"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|st| st.success())
}

fn ensure_codex_keyring_not_unarchived(store: &StateStore) -> Result<()> {
    let auth_file = active_codex_dir(store).join("auth.json");
    if auth_file.is_file() {
        return Ok(());
    }
    let mode = codex_config_credentials_store_mode(store);
    if matches!(mode.as_str(), "keyring" | "auto") && probe_codex_keychain_auth_exists(store) {
        return Err(CoreError::new(
            "codex_keyring_mode_unarchived",
            "检测到 Codex 当前将登录凭据仅存于系统钥匙串 (cli_auth_credentials_store = keyring/auto)，尚未落盘 ~/.codex/auth.json；为防止切号删除原账号钥匙串凭据，请先在 ~/.codex/config.toml 切换为 file 模式并完成一次登录后再切号",
        ));
    }
    Ok(())
}

fn bundle_capsule_key(slot: Slot) -> String {
    format!("chatgpt:bundle:{}", slot.label())
}

fn bundle_meta_key(slot: Slot) -> String {
    format!("chatgpt:meta:{}", slot.label())
}

fn legacy_accounts_parent(store: &StateStore) -> PathBuf {
    store
        .paths
        .home
        .join("Library/Application Support/Claude Watch Accounts")
}

fn legacy_bundles_root(store: &StateStore) -> PathBuf {
    legacy_accounts_parent(store).join("ChatGPT/bundles")
}

fn temp_stage_dir(store: &StateStore, prefix: &str) -> Result<PathBuf> {
    let root = crate::encrypted_vault::container_root(store);
    store.private_dir(&root)?;
    Ok(root.join(format!(".{prefix}-{}", Uuid::new_v4().simple())))
}

fn migrate_legacy_chatgpt_bundles_locked(store: &StateStore) {
    let legacy_root = legacy_bundles_root(store);
    if store.guarded(&legacy_root).is_err() || !legacy_root.is_dir() {
        return;
    }
    let mut all_ok = true;
    let legacy_state = legacy_root.join("state.json");
    if legacy_state.is_file() && !crate::encrypted_vault::blob_exists(store, BUNDLE_STATE_KEY) {
        if let Some(st) = store
            .read_json(&legacy_state, json!({}))
            .ok()
            .and_then(|v| serde_json::from_value::<BundleState>(v).ok())
        {
            if crate::encrypted_vault::write_blob_json(store, BUNDLE_STATE_KEY, &st).is_err() {
                all_ok = false;
            }
        }
    }
    for slot in Slot::ALL {
        let dir = legacy_root.join(slot.label());
        if !dir.is_dir() {
            continue;
        }
        let cap_key = bundle_capsule_key(slot);
        let meta_key = bundle_meta_key(slot);
        if !crate::encrypted_vault::blob_exists(store, &cap_key) {
            if crate::encrypted_vault::write_blob_directory(store, &cap_key, &dir).is_err() {
                all_ok = false;
                continue;
            }
        }
        if !crate::encrypted_vault::blob_exists(store, &meta_key) {
            let meta_file = dir.join("metadata.json");
            let parsed_meta = store
                .read_json(&meta_file, json!({}))
                .ok()
                .and_then(|v| serde_json::from_value::<BundleMetadata>(v).ok())
                .unwrap_or_else(|| {
                    let r = inspect_codex_auth(store, &dir.join("codex"));
                    BundleMetadata {
                        schema: 1,
                        slot: slot.label().to_string(),
                        email: r.email,
                        display_name: r.display_name,
                        plan_type: r.plan_type,
                        account_id: r.account_id,
                        user_id: r.user_id,
                        organization_id: r.organization_id,
                        token_exp: r.token_exp,
                        device_id_short: r.device_id_short,
                        saved_at: crate::native::now(),
                        auto_writeback_at: None,
                        total_bytes: 0,
                        file_count: 0,
                    }
                });
            if crate::encrypted_vault::write_blob_json(store, &meta_key, &parsed_meta).is_err() {
                all_ok = false;
            }
        }
    }
    if all_ok {
        crate::encrypted_vault::scrub_and_remove_tree(&legacy_root);
        let chatgpt_parent = legacy_accounts_parent(store).join("ChatGPT");
        let _ = fs::remove_dir(&chatgpt_parent);
        let _ = fs::remove_dir(legacy_accounts_parent(store));
    }
}

pub fn read_bundle_state(store: &StateStore) -> BundleState {
    if let Some(st) = crate::encrypted_vault::read_blob_json::<BundleState>(store, BUNDLE_STATE_KEY)
        .ok()
        .flatten()
    {
        return st;
    }
    let legacy_state = legacy_bundles_root(store).join("state.json");
    if store.guarded(&legacy_state).is_ok() && legacy_state.is_file() {
        if let Some(st) = store
            .read_json(&legacy_state, json!({}))
            .ok()
            .and_then(|v| serde_json::from_value::<BundleState>(v).ok())
        {
            return st;
        }
    }
    BundleState::default()
}

fn write_bundle_state(store: &StateStore, active_slot: Option<Slot>) -> Result<()> {
    let prev = read_bundle_state(store);
    let mut known: Vec<String> = prev
        .known_slots
        .into_iter()
        .filter_map(|s| Slot::parse(Some(&s)).ok())
        .filter(|&sl| has_saved_bundle(store, sl))
        .map(|sl| sl.label().to_owned())
        .collect();
    for sl in Slot::ALL {
        if has_saved_bundle(store, sl) && !known.iter().any(|k| k == sl.label()) {
            known.push(sl.label().to_owned());
        }
    }
    if let Some(act) = active_slot {
        if has_saved_bundle(store, act) && !known.iter().any(|k| k == act.label()) {
            known.push(act.label().to_owned());
        }
    }
    let known_sorted: Vec<String> = agent_watch_core::account::sorted_unique_slot_labels(
        known.iter().map(String::as_str),
    )
    .into_iter()
    .map(str::to_owned)
    .collect();
    let state = BundleState {
        schema: 1,
        active_slot: active_slot.map(|s| s.label().to_string()),
        updated_at: crate::native::now(),
        known_slots: known_sorted,
    };
    crate::encrypted_vault::write_blob_json(store, BUNDLE_STATE_KEY, &state)
}

pub fn discover_stored_chatgpt_slots(store: &StateStore) -> Vec<Slot> {
    let st = read_bundle_state(store);
    let mut out: Vec<Slot> = Vec::new();
    for sl in Slot::ALL {
        if has_saved_bundle(store, sl) || read_bundle_metadata(store, sl).is_some() {
            out.push(sl);
        }
    }
    for raw in &st.known_slots {
        if let Ok(sl) = Slot::parse(Some(raw)) {
            if !out.contains(&sl) && (has_saved_bundle(store, sl) || read_bundle_metadata(store, sl).is_some()) {
                out.push(sl);
            }
        }
    }
    if let Some(ref act) = st.active_slot {
        if let Ok(sl) = Slot::parse(Some(act)) {
            if !out.contains(&sl) && (has_saved_bundle(store, sl) || read_bundle_metadata(store, sl).is_some()) {
                out.push(sl);
            }
        }
    }
    let ws_root = store.paths.base().join("codex-slots");
    if let Ok(entries) = fs::read_dir(&ws_root) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(sl) = Slot::parse(Some(name)) {
                    if !out.contains(&sl) && (has_saved_bundle(store, sl) || read_bundle_metadata(store, sl).is_some()) {
                        out.push(sl);
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

pub fn read_bundle_metadata(store: &StateStore, slot: Slot) -> Option<BundleMetadata> {
    if let Some(meta) =
        crate::encrypted_vault::read_blob_json::<BundleMetadata>(store, &bundle_meta_key(slot))
            .ok()
            .flatten()
    {
        return Some(meta);
    }
    let dir = legacy_bundles_root(store).join(slot.label());
    if store.guarded(&dir).is_ok() && dir.is_dir() {
        let meta_file = dir.join("metadata.json");
        return store
            .read_json(&meta_file, json!({}))
            .ok()
            .and_then(|v| serde_json::from_value::<BundleMetadata>(v).ok());
    }
    None
}

pub fn has_saved_bundle(store: &StateStore, slot: Slot) -> bool {
    if crate::encrypted_vault::blob_exists(store, &bundle_capsule_key(slot)) {
        return true;
    }
    let dir = legacy_bundles_root(store).join(slot.label());
    store.guarded(&dir).is_ok() && dir.is_dir()
}

pub(crate) fn has_any_saved_bundle_evidence(store: &StateStore, slot: Slot) -> bool {
    crate::encrypted_vault::blob_exists(store, &bundle_capsule_key(slot))
        || crate::encrypted_vault::blob_exists(store, &bundle_meta_key(slot))
}

fn active_codex_dir(store: &StateStore) -> PathBuf {
    store.paths.home.join(".codex")
}

fn active_codex_app_support_dir(store: &StateStore) -> PathBuf {
    store.paths.home.join("Library/Application Support/Codex")
}

fn file_stamp(path: &Path) -> Value {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => json!([m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()]),
        _ => Value::Null,
    }
}

pub fn offline_chatgpt_source_token(store: &StateStore, email: Option<&str>) -> String {
    let codex = active_codex_dir(store);
    let state = read_bundle_state(store);
    let payload = json!([
        "chatgpt_offline_v1",
        file_stamp(&codex.join("auth.json")),
        file_stamp(&codex.join("installation_id")),
        state.active_slot,
        email,
    ]);
    let digest = sha2::Sha256::digest(payload.to_string().as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn copy_regular_file_checked(src: &Path, dst: &Path) -> Result<(u64, usize)> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(_) => return Err(CoreError::new("chatgpt_bundle_io", "读取账号凭据文件失败")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok((0, 0));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| CoreError::new("chatgpt_bundle_io", "创建凭据存档目录失败"))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if dst.exists() {
        let _ = fs::remove_file(dst);
    }
    if !agent_watch_system::anchored_files::clone_regular_file(src, dst).unwrap_or(false) {
        fs::copy(src, dst)
            .map_err(|_| CoreError::new("chatgpt_bundle_io", "复制账号凭据文件失败"))?;
    }
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    Ok((meta.len(), 1))
}

fn copy_small_dir_checked(src: &Path, dst: &Path) -> Result<(u64, usize)> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(_) => return Err(CoreError::new("chatgpt_bundle_io", "读取会话存储目录失败")),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok((0, 0));
    }
    fs::create_dir_all(dst)
        .map_err(|_| CoreError::new("chatgpt_bundle_io", "创建会话存储目录失败"))?;
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
    let mut bytes = 0u64;
    let mut count = 0usize;
    for entry in fs::read_dir(src)
        .map_err(|_| CoreError::new("chatgpt_bundle_io", "遍历会话存储目录失败"))?
    {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "LOCK" | ".DS_Store")
            || name_str.ends_with(".tmp")
            || name_str.ends_with("-shm")
        {
            continue;
        }
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            let (b, c) = copy_small_dir_checked(&p, &dst.join(&name))?;
            bytes += b;
            count += c;
        } else if m.is_file() && m.len() <= 32 * 1024 * 1024 {
            let (b, c) = copy_regular_file_checked(&p, &dst.join(&name))?;
            bytes += b;
            count += c;
        }
    }
    Ok((bytes, count))
}

fn stage_active_chatgpt_to_dir(
    store: &StateStore,
    slot: Slot,
    stage_dir: &Path,
    preserve_auto_writeback_at: Option<f64>,
) -> Result<BundleMetadata> {
    store.private_dir(stage_dir)?;
    let codex_src = active_codex_dir(store);
    let codex_dst = stage_dir.join("codex");
    store.private_dir(&codex_dst)?;

    let mut total_bytes = 0u64;
    let mut file_count = 0usize;

    let (b, c) = copy_regular_file_checked(&codex_src.join("auth.json"), &codex_dst.join("auth.json"))?;
    total_bytes += b;
    file_count += c;

    // Ensure every saved slot owns a dedicated, non-colliding `installation_id` across all 4 slots (A..D).
    // Preserve native `installation_id` verbatim when present; never synthesize or rewrite live IDs.
    let inst_src = codex_src.join("installation_id");
    if inst_src.is_file() {
        let (b2, c2) = copy_regular_file_checked(&inst_src, &codex_dst.join("installation_id"))?;
        total_bytes += b2;
        file_count += c2;
    }

    let app_src = active_codex_app_support_dir(store);
    if app_src.is_dir() && store.guarded(&app_src).is_ok() {
        let app_dst = stage_dir.join("app-support");
        store.private_dir(&app_dst)?;
        for name in CODEX_ROOT_WHITELIST_FILES {
            let (b3, c3) = copy_regular_file_checked(&app_src.join(name), &app_dst.join(name))?;
            total_bytes += b3;
            file_count += c3;
        }
        // Native `.codex-tpp-local-executor-installation-id` (if copied above) is preserved verbatim.

        for profile_rel in ["Default", "codex-browser-app"] {
            let prof_src = app_src.join(profile_rel);
            if prof_src.is_dir() && fs::symlink_metadata(&prof_src).is_ok_and(|m| !m.file_type().is_symlink()) {
                let prof_dst = app_dst.join(profile_rel);
                store.private_dir(&prof_dst)?;
                for name in CODEX_DEFAULT_WHITELIST_FILES {
                    let (b4, c4) = copy_regular_file_checked(&prof_src.join(name), &prof_dst.join(name))?;
                    total_bytes += b4;
                    file_count += c4;
                }
                for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
                    let (b5, c5) = copy_small_dir_checked(&prof_src.join(dir_name), &prof_dst.join(dir_name))?;
                    total_bytes += b5;
                    file_count += c5;
                }
            }
        }

        for parts_rel in ["Partitions", "Default/Partitions"] {
            let parts_src = app_src.join(parts_rel);
            if parts_src.is_dir() {
                if let Ok(entries) = fs::read_dir(&parts_src) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        let Ok(m) = fs::symlink_metadata(&p) else { continue };
                        if m.file_type().is_symlink() || !m.is_dir() {
                            continue;
                        }
                        let part_dst = app_dst.join(parts_rel).join(entry.file_name());
                        store.private_dir(&part_dst)?;
                        for name in CODEX_DEFAULT_WHITELIST_FILES {
                            let (bp, cp) = copy_regular_file_checked(&p.join(name), &part_dst.join(name))?;
                            total_bytes += bp;
                            file_count += cp;
                        }
                        for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
                            let (bp2, cp2) = copy_small_dir_checked(&p.join(dir_name), &part_dst.join(dir_name))?;
                            total_bytes += bp2;
                            file_count += cp2;
                        }
                    }
                }
            }
        }
    }

    let reading = inspect_codex_auth(store, &codex_dst);
    let now = crate::native::now();
    let meta = BundleMetadata {
        schema: 1,
        slot: slot.label().to_string(),
        email: reading.email,
        display_name: reading.display_name,
        plan_type: reading.plan_type,
        account_id: reading.account_id,
        user_id: reading.user_id,
        organization_id: reading.organization_id,
        token_exp: reading.token_exp,
        device_id_short: reading.device_id_short,
        saved_at: now,
        auto_writeback_at: preserve_auto_writeback_at,
        total_bytes,
        file_count,
    };
    store.atomic_json(&stage_dir.join("metadata.json"), &json!(meta))?;
    Ok(meta)
}

fn publish_staged_bundle(
    store: &StateStore,
    slot: Slot,
    stage_dir: &Path,
    meta: &BundleMetadata,
) -> Result<()> {
    crate::encrypted_vault::write_blob_directory(store, &bundle_capsule_key(slot), stage_dir)?;
    crate::encrypted_vault::write_blob_json(store, &bundle_meta_key(slot), meta)?;
    crate::encrypted_vault::scrub_and_remove_tree(stage_dir);
    let mut st = read_bundle_state(store);
    if !st.known_slots.iter().any(|s| s.eq_ignore_ascii_case(slot.label())) {
        st.known_slots.push(slot.label().to_owned());
        st.known_slots = agent_watch_core::account::sorted_unique_slot_labels(
            st.known_slots.iter().map(String::as_str),
        )
        .into_iter()
        .map(str::to_owned)
        .collect();
        st.updated_at = crate::native::now();
        let _ = crate::encrypted_vault::write_blob_json(store, BUNDLE_STATE_KEY, &st);
    }
    Ok(())
}

/// Saves the current `~/.codex/auth.json` + `Application Support/Codex` whitelist credential
/// bundle into Slot A or Slot B without launching or restarting ChatGPT Desktop.
pub fn save_chatgpt_bundle(
    store: &StateStore,
    destination: Slot,
    expected_token: Option<&str>,
) -> Result<Value> {
    save_chatgpt_bundle_inner(store, destination, expected_token, false)
}

/// Reconciles an in-place signed-in ChatGPT / Codex account into `destination` (`Slot::A` or `Slot::B`),
/// refusing to overwrite a distinct archived account unless `allow_overwrite` is explicitly true.
pub fn reconcile_chatgpt_bundle(
    store: &StateStore,
    destination: Slot,
    allow_overwrite: bool,
) -> Result<Value> {
    save_chatgpt_bundle_inner(store, destination, None, allow_overwrite)
}

fn save_chatgpt_bundle_inner(
    store: &StateStore,
    destination: Slot,
    expected_token: Option<&str>,
    allow_overwrite: bool,
) -> Result<Value> {
    let _op = store.lock("operation", None)?;
    check_external_codex_mutation_locks(store)?;
    migrate_legacy_chatgpt_bundles_locked(store);
    recover_pending_chatgpt_switch_locked(store)?;
    ensure_codex_keyring_not_unarchived(store)?;
    let codex_dir = active_codex_dir(store);
    let reading = inspect_codex_auth(store, &codex_dir);
    if reading.login_state != "logged_in" {
        return Err(CoreError::new(
            "chatgpt_not_logged_in",
            "本机 ~/.codex/auth.json 当前未处于 ChatGPT 登录状态，请先登录再保存",
        ));
    }
    if let Some(tok) = expected_token.filter(|t| !t.is_empty()) {
        if tok.len() != 64 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::new(
                "chatgpt_source_changed",
                "账号读取凭证格式无效，请重新读取账号",
            ));
        }
        let current_offline_tok = offline_chatgpt_source_token(store, reading.email.as_deref());
        if !tok.eq_ignore_ascii_case(&current_offline_tok) {
            return Err(CoreError::new(
                "chatgpt_source_changed",
                "当前 ChatGPT 账号或本地凭证已变化，请重新读取账号",
            ));
        }
    }

    for sib in discover_stored_chatgpt_slots(store)
        .into_iter()
        .filter(|&s| s != destination)
    {
        if has_saved_bundle(store, sib) {
            if let Some(sib_meta) = read_bundle_metadata(store, sib) {
                if is_same_openai_meta_vs_live(&sib_meta, &reading) {
                    let sib_lbl = sib_meta
                        .email
                        .unwrap_or_else(|| format!("槽位 {}", sib.label()));
                    return Err(CoreError::new(
                        "duplicate_account_across_slots",
                        &format!(
                            "当前登录账号/工作区已存在于槽位 {}（{}），无需重复存入槽位 {}；请直接切换或对齐至槽位 {}",
                            sib.label(),
                            sib_lbl,
                            destination.label(),
                            sib.label()
                        ),
                    ));
                }
            }
        }
    }

    let existing_meta = read_bundle_metadata(store, destination);
    let replacing_distinct_account = existing_meta
        .as_ref()
        .is_some_and(|m| is_distinct_openai_meta_vs_live(m, &reading));
    if !allow_overwrite && replacing_distinct_account {
        let prev_email = existing_meta
            .and_then(|m| m.email)
            .unwrap_or_else(|| "已保存资料".into());
        return Err(CoreError::new(
            "chatgpt_slot_occupied",
            &format!(
                "槽位 {} 已保存另一账号（{}），请选择空槽或在卡片横幅确认替换该槽位",
                destination.label(),
                prev_email
            ),
        ));
    }

    if replacing_distinct_account {
        retire_codex_slot_workspace_for_distinct_account(store, destination, "replaced")?;
    }
    let stage = temp_stage_dir(store, &format!("stage-{}", destination.label()))?;
    let res = (|| {
        let meta = stage_active_chatgpt_to_dir(store, destination, &stage, None)?;
        snapshot_codex_workspace_to_slot(store, destination)?;
        publish_staged_bundle(store, destination, &stage, &meta)?;
        write_bundle_state(store, Some(destination))?;
        Ok(meta)
    })();
    if stage.exists() {
        crate::encrypted_vault::scrub_and_remove_tree(&stage);
    }
    let meta = res?;
    if replacing_distinct_account {
        crate::controlled_browser::purge_slot_browser_profile(
            store,
            "chatgpt",
            destination.label(),
        );
        crate::accounts::purge_product_slot_runtime_cache(
            store,
            "chatgpt",
            destination.label(),
        );
    }
    let (self_check_ok, self_check_summary, slot_audits) = audit_chatgpt_slots(store);
    let label = meta
        .email
        .clone()
        .or(meta.display_name.clone())
        .unwrap_or_else(|| format!("ChatGPT 槽位 {}", destination.label()));
    Ok(json!({
        "status": "ok",
        "product": "chatgpt",
        "saved": true,
        "account": destination,
        "current": destination,
        "selected": destination,
        "account_label": label,
        "plan_type": meta.plan_type,
        "device_id_short": meta.device_id_short,
        "bundle_bytes": meta.total_bytes,
        "self_check_passed": self_check_ok,
        "self_check_summary": self_check_summary,
        "slot_audits": slot_audits,
        "message": format!(
            "已将 ChatGPT 账号「{}」安全保存至槽位 {}（仅凭据包 {:.1} KB，未打断桌面端）。自检：{}",
            label,
            destination.label(),
            meta.total_bytes as f64 / 1024.0,
            self_check_summary
        ),
    }))
}

fn extract_auth_refresh_token_sha256(bytes: &[u8]) -> Option<String> {
    let doc = serde_json::from_slice::<Value>(bytes).ok()?;
    let tok = doc
        .get("tokens")
        .or_else(|| doc.get("token"))
        .or_else(|| doc.get("credentials"))
        .unwrap_or(&doc);
    let rt = tok
        .get("refresh_token")
        .or_else(|| tok.get("refreshToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(sha256(rt.as_bytes()))
}

fn normalize_imported_chatgpt_auth_item(
    item: &Value,
    fallback_email: Option<&str>,
) -> Result<(Value, Option<String>, Option<String>, Option<String>)> {
    let Some(item_obj) = item.as_object() else {
        return Err(CoreError::new(
            "invalid_chatgpt_json",
            "导入的 JSON 记录必须是对象（如标准 auth.json 或含 tokens / refresh_token 的 JSON）",
        ));
    };
    let tok = item
        .get("tokens")
        .or_else(|| item.get("token"))
        .or_else(|| item.get("credentials"))
        .unwrap_or(item);
    let pick_str = |keys: &[&str]| -> Option<String> {
        for &k in keys {
            if let Some(v) = tok
                .get(k)
                .or_else(|| item.get(k))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(v.to_owned());
            }
        }
        None
    };

    let refresh_tok = pick_str(&["refresh_token", "refreshToken"]);
    let access_tok = pick_str(&["access_token", "accessToken"]);
    let id_tok = pick_str(&["id_token", "idToken"]);
    let account_id = pick_str(&["account_id", "accountId", "chatgpt_account_id"]);
    if refresh_tok.is_none() && access_tok.is_none() {
        return Err(CoreError::new(
            "missing_chatgpt_oauth_tokens",
            "导入的 JSON 缺少有效的 refresh_token 或 access_token，无法建立 ChatGPT / Codex 登录凭据",
        ));
    }

    let rt_hash = refresh_tok.as_deref().map(|rt| sha256(rt.as_bytes()));
    let hint_email = clean_email(
        item.get("email")
            .or_else(|| tok.get("email"))
            .and_then(Value::as_str),
    )
    .or_else(|| clean_email(fallback_email));
    let hint_plan = normalize_plan_label(
        item.get("plan_type")
            .or_else(|| item.get("chatgpt_plan_type"))
            .or_else(|| tok.get("plan_type"))
            .and_then(Value::as_str),
    );

    let canonical = if let Some(existing_tokens) = item_obj.get("tokens").and_then(Value::as_object) {
        let mut cloned_root = item_obj.clone();
        let mut tokens_map = existing_tokens.clone();
        if let Some(rt) = refresh_tok {
            tokens_map.insert("refresh_token".into(), Value::String(rt));
        }
        if let Some(at) = access_tok {
            tokens_map.insert("access_token".into(), Value::String(at));
        }
        if let Some(idt) = id_tok {
            tokens_map.insert("id_token".into(), Value::String(idt));
        }
        if let Some(aid) = account_id {
            tokens_map.insert("account_id".into(), Value::String(aid));
        }
        cloned_root
            .entry("auth_mode".to_string())
            .or_insert_with(|| Value::String("chatgpt".into()));
        cloned_root.insert("tokens".into(), Value::Object(tokens_map));
        Value::Object(cloned_root)
    } else {
        let mut tokens_map = serde_json::Map::new();
        if let Some(idt) = id_tok {
            tokens_map.insert("id_token".into(), Value::String(idt));
        }
        if let Some(at) = access_tok {
            tokens_map.insert("access_token".into(), Value::String(at));
        }
        if let Some(rt) = refresh_tok {
            tokens_map.insert("refresh_token".into(), Value::String(rt));
        }
        if let Some(aid) = account_id {
            tokens_map.insert("account_id".into(), Value::String(aid));
        }
        let api_key = item
            .get("OPENAI_API_KEY")
            .or_else(|| item.get("api_key"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_owned()))
            .unwrap_or(Value::Null);
        let last_refresh_opt = item
            .get("last_refresh")
            .or_else(|| item.get("lastRefresh"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut obj = serde_json::Map::new();
        obj.insert(
            "auth_mode".into(),
            Value::String(
                item.get("auth_mode")
                    .and_then(Value::as_str)
                    .unwrap_or("chatgpt")
                    .to_owned(),
            ),
        );
        obj.insert("OPENAI_API_KEY".into(), api_key);
        obj.insert("tokens".into(), Value::Object(tokens_map));
        if let Some(lr) = last_refresh_opt {
            obj.insert("last_refresh".into(), Value::String(lr));
        }
        Value::Object(obj)
    };

    Ok((canonical, rt_hash, hint_email, hint_plan))
}

/// Imports one or more ChatGPT / Codex OAuth JSON payloads (`auth.json`, flat OAuth JSON,
/// or a JSON array of records) strictly into unoccupied slots (`A..D`) without overwriting
/// any archived or active unarchived account and without interrupting running sessions.
pub fn import_chatgpt_auth_json(
    store: &StateStore,
    preferred_slot: Slot,
    raw_json: &str,
    fallback_email: Option<&str>,
) -> Result<Value> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(
            "empty_chatgpt_json",
            "请粘贴或选择有效的 ChatGPT / Codex auth.json 内容",
        ));
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
        CoreError::new(
            "invalid_chatgpt_json",
            "JSON 语法解析失败，请确认文件或粘贴内容为合法 JSON",
        )
    })?;
    let items: Vec<Value> = match parsed {
        Value::Array(arr) if !arr.is_empty() => arr,
        obj @ Value::Object(_) => vec![obj],
        _ => {
            return Err(CoreError::new(
                "invalid_chatgpt_json",
                "导入的 JSON 必须为单条对象或非空对象数组",
            ))
        }
    };

    let _op = store.lock("operation", None)?;
    check_external_codex_mutation_locks(store)?;
    migrate_legacy_chatgpt_bundles_locked(store);
    recover_pending_chatgpt_switch_locked(store)?;

    let bundle_state = read_bundle_state(store);
    let active_slot_opt = bundle_state
        .active_slot
        .as_deref()
        .and_then(|s| Slot::parse(Some(s)).ok());
    let active_dir = active_codex_dir(store);
    let active_reading = inspect_codex_auth(store, &active_dir);
    let active_rt_hash = store
        .read_bytes(&active_dir.join("auth.json"), 128 * 1024)
        .ok()
        .flatten()
        .and_then(|b| extract_auth_refresh_token_sha256(&b));

    let mut occupied_slots: Vec<Slot> = Vec::new();
    let mut existing_identities: Vec<(Slot, BundleMetadata, Option<String>)> = Vec::new();
    let mut used_device_shorts: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    if let Some(ref d) = active_reading.device_id_short {
        used_device_shorts.insert(d.clone());
    }

    let mut candidate_slots = discover_stored_chatgpt_slots(store);
    for sl in Slot::ALL {
        if !candidate_slots.contains(&sl) {
            candidate_slots.push(sl);
        }
    }
    if !candidate_slots.contains(&preferred_slot) {
        candidate_slots.push(preferred_slot);
    }
    candidate_slots.sort_unstable();

    for sl in candidate_slots {
        let has_b = has_saved_bundle(store, sl);
        let meta_opt = read_bundle_metadata(store, sl);
        let has_legacy = super::chatgpt::slot_has_legacy_binding(store, sl);
        let is_active_live =
            active_slot_opt == Some(sl) && active_reading.login_state == "logged_in";

        if has_b || meta_opt.is_some() || has_legacy || is_active_live {
            occupied_slots.push(sl);
        }
        if let Some(ref m) = meta_opt {
            if let Some(ref d) = m.device_id_short {
                used_device_shorts.insert(d.clone());
            }
        }
        let slot_rt_hash = if is_active_live {
            active_rt_hash.clone()
        } else if has_b {
            crate::encrypted_vault::inspect_blob_archive(
                store,
                &bundle_capsule_key(sl),
                &["codex/auth.json"],
            )
            .ok()
            .flatten()
            .and_then(|inv| inv.sampled_bytes("codex/auth.json").and_then(extract_auth_refresh_token_sha256))
        } else {
            None
        };
        if let Some(m) = meta_opt {
            existing_identities.push((sl, m, slot_rt_hash));
        } else if is_active_live {
            let synth = BundleMetadata {
                schema: 1,
                slot: sl.label().to_string(),
                email: active_reading.email.clone(),
                display_name: active_reading.display_name.clone(),
                plan_type: active_reading.plan_type.clone(),
                account_id: active_reading.account_id.clone(),
                user_id: active_reading.user_id.clone(),
                organization_id: active_reading.organization_id.clone(),
                token_exp: active_reading.token_exp,
                device_id_short: active_reading.device_id_short.clone(),
                ..Default::default()
            };
            existing_identities.push((sl, synth, slot_rt_hash));
        }
    }
    if active_slot_opt.is_none() && active_reading.login_state == "logged_in" {
        let synth = BundleMetadata {
            schema: 1,
            slot: "live".to_string(),
            email: active_reading.email.clone(),
            display_name: active_reading.display_name.clone(),
            plan_type: active_reading.plan_type.clone(),
            account_id: active_reading.account_id.clone(),
            user_id: active_reading.user_id.clone(),
            organization_id: active_reading.organization_id.clone(),
            token_exp: active_reading.token_exp,
            device_id_short: active_reading.device_id_short.clone(),
            ..Default::default()
        };
        existing_identities.push((Slot::A, synth, active_rt_hash.clone()));
    }

    let mut free_slots: Vec<Slot> = Vec::new();
    if !occupied_slots.contains(&preferred_slot) {
        free_slots.push(preferred_slot);
    }
    for idx in 0..agent_watch_core::account::MAX_DYNAMIC_ACCOUNT_SLOTS {
        if free_slots.len() >= items.len() {
            break;
        }
        if let Some(sl) = Slot::from_index(idx) {
            if !occupied_slots.contains(&sl) && !free_slots.contains(&sl) {
                free_slots.push(sl);
            }
        }
    }
    if free_slots.len() < items.len() {
        return Err(CoreError::new(
            "chatgpt_no_free_slots",
            &format!(
                "当前空闲槽位数（{} 个）少于待导入账号数（{} 个）；为防止覆盖已有账号，请先解绑不用的槽位后再导入",
                free_slots.len(),
                items.len()
            ),
        ));
    }

    let mut imported_slots: Vec<String> = Vec::new();
    let mut imported_labels: Vec<String> = Vec::new();
    let mut last_meta: Option<(Slot, BundleMetadata)> = None;

    for (idx, item) in items.iter().enumerate() {
        let target_slot = free_slots[idx];
        let (canonical_auth, rt_hash, hint_email, hint_plan) =
            normalize_imported_chatgpt_auth_item(item, if items.len() == 1 { fallback_email } else { None })?;
        let auth_bytes = serde_json::to_vec_pretty(&canonical_auth)
            .map_err(|_| CoreError::new("chatgpt_bundle_io", "序列化导入 auth.json 失败"))?;

        let stage = temp_stage_dir(store, &format!("import-{}", target_slot.label()))?;
        let staged_res: Result<BundleMetadata> = (|| {
            store.private_dir(&stage)?;
            let codex_dst = stage.join("codex");
            store.private_dir(&codex_dst)?;
            store.atomic_bytes(&codex_dst.join("auth.json"), &auth_bytes, 0o600)?;

            let fresh_inst_id = loop {
                let candidate = format!("{}\n", Uuid::new_v4());
                let short = short_device_id(&candidate).unwrap_or_default();
                if short.is_empty() || !used_device_shorts.contains(&short) {
                    if !short.is_empty() {
                        used_device_shorts.insert(short);
                    }
                    break candidate;
                }
            };
            store.atomic_bytes(
                &codex_dst.join("installation_id"),
                fresh_inst_id.as_bytes(),
                0o600,
            )?;

            let mut reading = inspect_codex_auth(store, &codex_dst);
            if reading.email.is_none() {
                reading.email = hint_email.clone();
            }
            if reading.plan_type.is_none() {
                reading.plan_type = hint_plan.clone();
            }
            if reading.login_state != "logged_in" {
                return Err(CoreError::new(
                    "invalid_chatgpt_json",
                    "导入的 JSON 未能通过离线登录凭据核验（缺少有效 OAuth 令牌）",
                ));
            }

            let has_comparable_identity = reading.account_id.is_some()
                || reading.user_id.is_some()
                || reading.email.is_some();
            for (ex_slot, ex_meta, ex_rt) in &existing_identities {
                let same_rt = match (rt_hash.as_deref(), ex_rt.as_deref()) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => false,
                };
                let same_id = has_comparable_identity && is_same_openai_meta_vs_live(ex_meta, &reading);
                if same_rt || same_id {
                    let lbl = ex_meta
                        .email
                        .clone()
                        .or_else(|| reading.email.clone())
                        .unwrap_or_else(|| format!("槽位 {}", ex_slot.label()));
                    return Err(CoreError::new(
                        "duplicate_account_across_slots",
                        &format!(
                            "账号「{}」已存在于槽位 {}；为防止覆盖已有存档，如需重新导入请先解绑槽位 {}",
                            lbl,
                            ex_slot.label(),
                            ex_slot.label()
                        ),
                    ));
                }
            }

            let total_bytes = (auth_bytes.len() + fresh_inst_id.len()) as u64;
            let meta = BundleMetadata {
                schema: 1,
                slot: target_slot.label().to_string(),
                email: reading.email,
                display_name: reading.display_name,
                plan_type: reading.plan_type,
                account_id: reading.account_id,
                user_id: reading.user_id,
                organization_id: reading.organization_id,
                token_exp: reading.token_exp,
                device_id_short: reading.device_id_short,
                saved_at: crate::native::now(),
                auto_writeback_at: None,
                total_bytes,
                file_count: 2,
            };
            store.atomic_json(&stage.join("metadata.json"), &json!(meta))?;
            // §3.2: Retire any leftover workspace for reused slot BEFORE publishing staged bundle;
            // fail closed if migration fails so old history is never overwritten or inherited!
            retire_codex_slot_workspace_for_distinct_account(store, target_slot, "pre-import")?;
            publish_staged_bundle(store, target_slot, &stage, &meta)?;
            Ok(meta)
        })();
        if stage.exists() {
            crate::encrypted_vault::scrub_and_remove_tree(&stage);
        }
        let meta = staged_res?;

        crate::controlled_browser::purge_slot_browser_profile(
            store,
            "chatgpt",
            target_slot.label(),
        );
        crate::accounts::purge_product_slot_runtime_cache(
            store,
            "chatgpt",
            target_slot.label(),
        );

        let lbl = meta
            .email
            .clone()
            .or_else(|| meta.display_name.clone())
            .unwrap_or_else(|| format!("槽位 {}", target_slot.label()));
        imported_slots.push(target_slot.label().to_string());
        imported_labels.push(format!("槽位 {}（{}）", target_slot.label(), lbl));
        existing_identities.push((target_slot, meta.clone(), rt_hash));
        last_meta = Some((target_slot, meta));
    }

    let (self_check_ok, self_check_summary, slot_audits) = audit_chatgpt_slots(store);
    let (primary_slot, primary_meta) = last_meta.unwrap();
    let primary_label = primary_meta
        .email
        .clone()
        .or_else(|| primary_meta.display_name.clone())
        .unwrap_or_else(|| format!("ChatGPT 槽位 {}", primary_slot.label()));

    let msg = if imported_slots.len() == 1 {
        format!(
            "已从 JSON 加密导入 ChatGPT 账号至{}（独立设备指纹 id:{}，未改动当前活动会话）。",
            imported_labels[0],
            primary_meta.device_id_short.as_deref().unwrap_or("--")
        )
    } else {
        format!(
            "已从 JSON 批量加密导入 {} 个 ChatGPT 账号：{}（均已分配独立设备指纹，未改动当前活动会话）。",
            imported_slots.len(),
            imported_labels.join("、")
        )
    };

    Ok(json!({
        "status": "ok",
        "product": "chatgpt",
        "saved": true,
        "imported_count": imported_slots.len(),
        "imported_slots": imported_slots,
        "account": primary_slot,
        "account_label": primary_label,
        "plan_type": primary_meta.plan_type,
        "device_id_short": primary_meta.device_id_short,
        "self_check_passed": self_check_ok,
        "self_check_summary": self_check_summary,
        "slot_audits": slot_audits,
        "message": msg,
    }))
}

/// Unbinds an archived ChatGPT / Codex account slot (`A..D`) and its linked
/// `SlotEnvironmentPassport` while preserving the currently active local
/// `~/.codex` / `Application Support/Codex` login and conversation history untouched.
pub fn unbind_chatgpt_slot(store: &StateStore, target: Slot) -> Result<Value> {
    unbind_chatgpt_slot_with_options(store, target, false)
}

/// Archives an existing `codex-ws/<slot>` conversation workspace into `codex-ws-retired/<slot>-<tag>`
/// before a distinct new account occupies the reused slot letter, preserving old conversation
/// history while preventing cross-account leakage (§3.2, §7.3, §8.1).
/// Fails closed if an existing workspace directory cannot be safely retired.
pub(crate) fn retire_codex_slot_workspace_for_distinct_account(
    store: &StateStore,
    slot: Slot,
    tag: &str,
) -> Result<()> {
    let _custody_guard = crate::pf_enforcer::SlotCustodySwitchGuard::acquire(store, "chatgpt");
    let slot_ws = codex_slot_workspace_dir(store, slot);
    crate::pf_enforcer::ensure_dirs_unfrozen_and_user_readable(
        store,
        std::slice::from_ref(&slot_ws),
    )?;
    let Ok(meta) = fs::symlink_metadata(&slot_ws) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(CoreError::new(
            "workspace_retirement_failed",
            &format!(
                "槽位 {} 的 Codex 工作区存在非法符号链接，已拒绝复用该资料域",
                slot.label()
            ),
        ));
    }
    if !meta.is_dir() {
        return Ok(());
    }
    let ts = (crate::native::now() * 1000.0) as i64;
    let safe_tag: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(36)
        .collect();
    let retired_dst = crate::encrypted_vault::container_root(store)
        .join("codex-ws-retired")
        .join(format!("{}-{safe_tag}-{ts}", slot.label().to_ascii_lowercase()));
    if !crate::accounts::move_entry_replacing_nosymlink(&slot_ws, &retired_dst) {
        return Err(CoreError::new(
            "workspace_retirement_failed",
            &format!(
                "无法将槽位 {} 的旧 Codex 会话历史迁移至保留目录，已拒绝覆盖复用",
                slot.label()
            ),
        ));
    }
    Ok(())
}

pub fn clear_unassigned_chatgpt_live_login(store: &StateStore) -> Result<Value> {
    let _op = store.lock("operation", None)?;
    check_external_codex_mutation_locks(store)?;
    // §4.1, R13, R36: Verify actual live `~/.codex/auth.json` identity against EVERY saved bundle
    // rather than trusting `state.active_slot` marker alone!
    let codex_dir = active_codex_dir(store);
    let auth_json_path = codex_dir.join("auth.json");
    let live = inspect_codex_auth(store, &codex_dir);
    if auth_json_path.exists() && live.login_state != "logged_in" {
        return Err(CoreError::new(
            "live_identity_unverified",
            "检测到本机 ~/.codex/auth.json 存在但无法解析实际登录身份，已暂停清理以保护现有登录态",
        ));
    }
    if live.login_state == "logged_in" {
        for slot in discover_stored_chatgpt_slots(store) {
            if let Some(meta) = read_bundle_metadata(store, slot) {
                if is_same_openai_meta_vs_live(&meta, &live) {
                    return Err(CoreError::new(
                        "live_login_is_archived_slot",
                        &format!(
                            "本机当前 ChatGPT / Codex 登录实测归属已保存槽位 {}，不属于未归槽登录；已保护归档登录不被清除",
                            slot.label()
                        ),
                    ));
                }
            }
        }
    } else {
        let state = read_bundle_state(store);
        if let Some(ref active_lbl) = state.active_slot {
            if let Ok(active_slot) = Slot::parse(Some(active_lbl)) {
                if has_saved_bundle(store, active_slot)
                    || read_bundle_metadata(store, active_slot).is_some()
                {
                    return Err(CoreError::new(
                        "live_login_is_archived_slot",
                        &format!(
                            "本机当前 ChatGPT / Codex 登录已归属已保存槽位 {}，不属于未归槽登录；已保护归档登录不被清除",
                            active_slot.label()
                        ),
                    ));
                }
            }
        }
    }
    scrub_active_chatgpt_login_credentials_unlocked(store)?;
    write_bundle_state(store, None)?;
    Ok(json!({
        "status": "ok",
        "product": "chatgpt",
        "cleared_live_login": true,
        "message": "已安全退出并清空本机未归槽的 ChatGPT / Codex 登录凭证（本地会话历史完整保留）。"
    }))
}

fn scrub_active_chatgpt_login_credentials_unlocked(store: &StateStore) -> Result<()> {
    let auth_path = active_codex_dir(store).join("auth.json");
    if store.guarded(&auth_path).is_ok() && auth_path.exists() {
        crate::encrypted_vault::scrub_and_remove_file(&auth_path);
    }
    for app_dir in [
        active_codex_app_support_dir(store),
        store.paths.home.join("Library/Application Support/ChatGPT"),
    ] {
        if !app_dir.is_dir() || store.guarded(&app_dir).is_err() {
            continue;
        }
        for rel in [
            "Cookies",
            "Cookies-journal",
            "DIPS",
            "DIPS-journal",
            "DIPS-wal",
            "Network Persistent State",
            "Default/Cookies",
            "Default/Cookies-journal",
            "Default/DIPS",
            "Default/DIPS-journal",
            "Default/DIPS-wal",
            "Default/Network Persistent State",
            "Local Storage",
            "Default/Local Storage",
            "Session Storage",
            "Default/Session Storage",
            "IndexedDB",
            "Default/IndexedDB",
            "codex-browser-app/Cookies",
            "codex-browser-app/Cookies-journal",
            "codex-browser-app/Local Storage",
            "codex-browser-app/Session Storage",
            "codex-browser-app/IndexedDB",
        ] {
            let p = app_dir.join(rel);
            if store.guarded(&p).is_ok() && p.exists() {
                if p.is_dir() {
                    crate::encrypted_vault::scrub_and_remove_tree(&p);
                } else {
                    crate::encrypted_vault::scrub_and_remove_file(&p);
                }
            }
        }
        // Scrub Chromium `Partitions/*` (`persist:codex-browser-app`, `persist:codex-portal-*`, etc.)
        // used by ChatGPT.app >= 26.1218.102019 (`com.openai.codex`).
        for parts_rel in ["Partitions", "Default/Partitions"] {
            let parts_root = app_dir.join(parts_rel);
            if !parts_root.is_dir() || store.guarded(&parts_root).is_err() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&parts_root) {
                for entry in entries.flatten() {
                    let part_dir = entry.path();
                    if !fs::symlink_metadata(&part_dir)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    {
                        continue;
                    }
                    for leaf in [
                        "Cookies",
                        "Cookies-journal",
                        "DIPS",
                        "DIPS-journal",
                        "DIPS-wal",
                        "Network Persistent State",
                        "Local Storage",
                        "Session Storage",
                        "IndexedDB",
                        "Service Worker",
                    ] {
                        let target = part_dir.join(leaf);
                        if store.guarded(&target).is_ok() && target.exists() {
                            if target.is_dir() {
                                crate::encrypted_vault::scrub_and_remove_tree(&target);
                            } else {
                                crate::encrypted_vault::scrub_and_remove_file(&target);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn unbind_chatgpt_slot_with_options(
    store: &StateStore,
    target: Slot,
    purge_live_login: bool,
) -> Result<Value> {
    let _op = store.lock("operation", None)?;
    check_external_codex_mutation_locks(store)?;
    migrate_legacy_chatgpt_bundles_locked(store);
    crate::current_review::record_pre_reset_egress_snapshot(
        store,
        "chatgpt",
        target.label(),
        "unbind",
    );

    let bundle_state = read_bundle_state(store);
    let is_active = bundle_state.active_slot.as_deref() == Some(target.label());
    let target_meta = read_bundle_metadata(store, target);
    let had_bundle = has_saved_bundle(store, target) || target_meta.is_some();

    // §4.2, R13, R36: Positively verify actual live `~/.codex/auth.json` identity BEFORE deleting
    // bundle metadata or scrubbing active credentials — never trust `is_active` slot marker alone!
    let codex_dir = active_codex_dir(store);
    let auth_file_exists = codex_dir.join("auth.json").exists();
    let live = inspect_codex_auth(store, &codex_dir);
    let mut live_matches_target = false;
    let mut preserved_distinct_live = false;
    if purge_live_login {
        if auth_file_exists && live.login_state != "logged_in" {
            return Err(CoreError::new(
                "live_identity_unverified",
                "检测到 ~/.codex/auth.json 无法读取实际登录身份，已拒绝清除活动登录凭证",
            ));
        }
        if live.login_state == "logged_in" {
            match target_meta.as_ref() {
                Some(meta) if is_same_openai_meta_vs_live(meta, &live) => {
                    live_matches_target = true;
                }
                Some(meta) if is_distinct_openai_meta_vs_live(meta, &live) => {
                    preserved_distinct_live = true;
                }
                _ => {
                    return Err(CoreError::new(
                        "live_identity_unverified",
                        "无法证实当前本机 ChatGPT / Codex 登录属于待移除槽位，已拒绝清除活动登录凭证",
                    ));
                }
            }
        }
    }

    crate::encrypted_vault::delete_blob(store, &bundle_capsule_key(target));
    crate::encrypted_vault::delete_blob(store, &bundle_meta_key(target));

    if !is_active || purge_live_login {
        crate::accounts::purge_product_slot_runtime_cache(store, "chatgpt", target.label());
    }

    let mut actually_purged_live = false;
    if purge_live_login && live_matches_target {
        scrub_active_chatgpt_login_credentials_unlocked(store)?;
        actually_purged_live = true;
    }
    if is_active || actually_purged_live {
        write_bundle_state(store, None)?;
    } else {
        let next_active = bundle_state
            .active_slot
            .as_deref()
            .and_then(|s| Slot::parse(Some(s)).ok());
        let _ = write_bundle_state(store, next_active);
    }

    let remaining_stored = discover_stored_chatgpt_slots(store);
    let sibling_has_bundle = remaining_stored.iter().any(|&s| s != target);
    let had_legacy = super::chatgpt::clear_legacy_slot_unlocked(
        store,
        target,
        (is_active && !purge_live_login) || preserved_distinct_live,
        sibling_has_bundle,
    )?;

    crate::controlled_browser::purge_slot_browser_profile(store, "chatgpt", target.label());

    let sl = target.label();
    let message = if actually_purged_live {
        format!(
            "已彻底移除 ChatGPT / Codex 槽位 {sl} 存档并退出本机当前匹配的登录态（本地会话历史完整保留）。"
        )
    } else if preserved_distinct_live {
        format!(
            "已移除 ChatGPT / Codex 槽位 {sl} 存档；检测到本机当前登录属于另一账号，已安全保留当前登录态不被误删。"
        )
    } else if is_active {
        format!(
            "已解除 ChatGPT / Codex 槽位 {sl} 的归档与专属环境绑定（本机当前已登录状态与会话历史完整保留）。"
        )
    } else if had_bundle || had_legacy {
        format!("已清空并解除 ChatGPT / Codex 槽位 {sl} 的存档与专属环境绑定，槽位已恢复为空槽。")
    } else {
        format!("ChatGPT / Codex 槽位 {sl} 当前已为空槽。")
    };

    Ok(json!({
        "status": "ok",
        "product": "chatgpt",
        "account": target,
        "unbound": true,
        "preserved_active_login": (is_active && !purge_live_login) || preserved_distinct_live,
        "preserved_distinct_live_login": preserved_distinct_live,
        "purged_live_login": actually_purged_live,
        "message": message,
    }))
}

fn remove_entry_if_present(dir: &Path, name: &str) {
    let target = dir.join(name);
    let Ok(meta) = fs::symlink_metadata(&target) else { return };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        let _ = fs::remove_dir_all(&target);
    } else {
        let _ = fs::remove_file(&target);
    }
}

const CODEX_ACCOUNT_SCOPED_DIRS: &[&str] = &[
    "sessions",
    "archived_sessions",
    "attachments",
    "dictation-history",
    "ambient-suggestions",
    "automations",
    "generated_images",
];

const CODEX_ACCOUNT_SCOPED_FILES: &[&str] = &[
    "history.jsonl",
    "history.jsonl.bak",
    ".codex-global-state.json",
    ".codex-global-state.json.bak",
    ".codex-global-state.json.bak.bak",
    "external_agent_session_imports.json",
];

fn is_account_scoped_codex_sqlite(name: &str) -> bool {
    (name.ends_with(".sqlite")
        || name.ends_with(".sqlite-wal")
        || name.ends_with(".sqlite-journal"))
        && !name.starts_with("logs_")
        && !name.starts_with(".opencodex-native-main.")
}

fn is_transient_codex_root_entry(name: &str) -> bool {
    matches!(name, "cache" | ".tmp")
        || name.starts_with("logs_")
        || name.starts_with("..codex-global-state.json.tmp-")
        || name.ends_with(".sqlite-shm")
}

fn codex_slot_workspace_dir(store: &StateStore, slot: Slot) -> PathBuf {
    let dir = crate::encrypted_vault::container_root(store)
        .join("codex-ws")
        .join(slot.label().to_ascii_lowercase());
    crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &dir);
    dir
}

fn copy_tree_apfs_unbounded(src: &Path, dst: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(CoreError::new("chatgpt_bundle_io", "读取 Codex 会话目录失败")),
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        let _ = copy_regular_file_checked(src, dst)?;
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)
        .map_err(|_| CoreError::new("chatgpt_bundle_io", "创建 Codex 槽位隔离目录失败"))?;
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(src)
        .map_err(|_| CoreError::new("chatgpt_bundle_io", "遍历 Codex 会话目录失败"))?
    {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "LOCK" | ".DS_Store")
            || name_str.ends_with(".tmp")
            || name_str.ends_with("-shm")
        {
            continue;
        }
        let child_src = entry.path();
        let Ok(cm) = fs::symlink_metadata(&child_src) else { continue };
        if cm.file_type().is_symlink() {
            continue;
        }
        let child_dst = dst.join(&name);
        if cm.is_dir() {
            copy_tree_apfs_unbounded(&child_src, &child_dst)?;
        } else if cm.is_file() {
            let _ = copy_regular_file_checked(&child_src, &child_dst)?;
        }
    }
    Ok(())
}

fn ensure_codex_slot_workspace_unfrozen_with_stale_sweep(
    store: &StateStore,
    slot: Slot,
) -> Result<()> {
    let ws_root = crate::encrypted_vault::container_root(store).join("codex-ws");
    let final_dst = codex_slot_workspace_dir(store, slot);
    let mut dirs_to_unfreeze = vec![final_dst];
    if let Ok(entries) = fs::read_dir(&ws_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".prev-") {
                dirs_to_unfreeze.push(entry.path());
            }
        }
    }
    crate::pf_enforcer::ensure_dirs_unfrozen_and_user_readable(store, &dirs_to_unfreeze)
}

fn snapshot_codex_workspace_to_slot(store: &StateStore, slot: Slot) -> Result<()> {
    ensure_codex_slot_workspace_unfrozen_with_stale_sweep(store, slot)?;
    let codex_src = active_codex_dir(store);
    let ws_root = crate::encrypted_vault::container_root(store).join("codex-ws");
    store.private_dir(&ws_root)?;
    let stage = ws_root.join(format!(".stage-{}-{}", slot.label(), Uuid::new_v4().simple()));
    store.private_dir(&stage)?;

    let copy_res = (|| -> Result<()> {
        if codex_src.is_dir() && store.guarded(&codex_src).is_ok() {
            for &dir_name in CODEX_ACCOUNT_SCOPED_DIRS {
                let s = codex_src.join(dir_name);
                if s.is_dir() {
                    copy_tree_apfs_unbounded(&s, &stage.join(dir_name))?;
                }
            }
            for &file_name in CODEX_ACCOUNT_SCOPED_FILES {
                let s = codex_src.join(file_name);
                if s.is_file() {
                    let _ = copy_regular_file_checked(&s, &stage.join(file_name))?;
                }
            }
            if let Ok(entries) = fs::read_dir(&codex_src) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let fname_str = fname.to_string_lossy();
                    if is_account_scoped_codex_sqlite(&fname_str) {
                        let p = entry.path();
                        if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
                            let _ = copy_regular_file_checked(&p, &stage.join(&fname))?;
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(e) = copy_res {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }

    let final_dst = codex_slot_workspace_dir(store, slot);
    let prev_backup = ws_root.join(format!(".prev-{}-{}", slot.label(), Uuid::new_v4().simple()));
    if final_dst.exists() {
        let _ = fs::rename(&final_dst, &prev_backup);
    }
    if let Err(_) = fs::rename(&stage, &final_dst) {
        if prev_backup.exists() && !final_dst.exists() {
            let _ = fs::rename(&prev_backup, &final_dst);
        }
        let _ = fs::remove_dir_all(&stage);
        return Err(CoreError::new("chatgpt_bundle_io", "提交 Codex 槽位会话存档失败"));
    }
    if prev_backup.exists() {
        let _ = fs::remove_dir_all(&prev_backup);
    }
    Ok(())
}

fn restore_codex_workspace_from_slot(store: &StateStore, slot: Slot) -> Result<()> {
    ensure_codex_slot_workspace_unfrozen_with_stale_sweep(store, slot)?;
    let slot_ws = codex_slot_workspace_dir(store, slot);
    if !slot_ws.exists() {
        return Ok(());
    }
    if !slot_ws.is_dir() {
        return Err(CoreError::new(
            "chatgpt_slot_workspace_invalid",
            &format!("槽位 {} 的 Codex 会话隔离目录状态异常", slot.label()),
        ));
    }
    let entries = fs::read_dir(&slot_ws).map_err(|err| {
        CoreError::new(
            "slot_directory_frozen_unreadable",
            &format!(
                "无法读取槽位 {} 的 Codex 会话目录 {} ({err})，已拒绝以空会话覆盖",
                slot.label(),
                slot_ws.display()
            ),
        )
    })?;
    let codex_dst = active_codex_dir(store);
    store.private_dir(&codex_dst)?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::new(
                "chatgpt_bundle_io",
                &format!("读取槽位 {} 会话条目失败: {err}", slot.label()),
            )
        })?;
        let name = entry.file_name();
        let src = entry.path();
        let dst = codex_dst.join(&name);
        copy_tree_apfs_unbounded(&src, &dst)?;
    }

    let active_gs = codex_dst.join(".codex-global-state.json");
    let _ = &active_gs;
    Ok(())
}

fn check_external_codex_mutation_locks(store: &StateStore) -> Result<()> {
    let codex_dir = active_codex_dir(store);
    let now_sys = std::time::SystemTime::now();
    for lock_dir_name in [
        ".cockpit-profile-mutation-locks",
        ".cockpit-token-locks",
    ] {
        let dir = codex_dir.join(lock_dir_name);
        if !dir.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with('.') {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    let fresh = meta
                        .modified()
                        .ok()
                        .and_then(|m| now_sys.duration_since(m).ok())
                        .is_some_and(|age| age.as_secs() <= 30);
                    if fresh {
                        return Err(CoreError::new(
                            "external_codex_switcher_locked",
                            "检测到外部切号工具正在操作 ~/.codex 锁文件，为防止凭据撞车已拒绝切换",
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn purge_codex_workspace_runtime_state(store: &StateStore) {
    let codex_dst = active_codex_dir(store);
    if !codex_dst.is_dir() || store.guarded(&codex_dst).is_err() {
        return;
    }
    for &dir_name in CODEX_ACCOUNT_SCOPED_DIRS {
        remove_entry_if_present(&codex_dst, dir_name);
    }
    for &file_name in CODEX_ACCOUNT_SCOPED_FILES {
        remove_entry_if_present(&codex_dst, file_name);
    }
    if let Ok(entries) = fs::read_dir(&codex_dst) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();
            if is_account_scoped_codex_sqlite(&fname_str) || is_transient_codex_root_entry(&fname_str) {
                remove_entry_if_present(&codex_dst, &fname_str);
            }
        }
    }
}

fn purge_openai_external_correlation_traces(store: &StateStore) {
    let http_root = store.paths.home.join("Library/HTTPStorages");
    if http_root.is_dir() {
        for rel in [
            "com.openai.codex",
            "com.openai.codex.binarycookies",
            "com.openai.chat",
            "com.openai.chat.binarycookies",
            "com.openai.sky.CUAService",
            "com.openai.sky.CUAService.binarycookies",
            "com.openai.sky.CUAService.cli",
            "com.openai.sky.CUAService.cli.binarycookies",
        ] {
            remove_entry_if_present(&http_root, rel);
        }
    }
    // Purge macOS NSURLCache (`Cache.db` / `fsCachedData`) while leaving `*.ShipIt` untouched.
    let caches_root = store.paths.home.join("Library/Caches");
    if caches_root.is_dir() {
        for rel in [
            "com.openai.codex",
            "com.openai.chat",
            "com.openai.sky.CUAService",
            "com.openai.sky.CUAService.cli",
        ] {
            remove_entry_if_present(&caches_root, rel);
        }
    }

    let prefs_root = store.paths.home.join("Library/Preferences");
    if prefs_root.is_dir() {
        if let Ok(entries) = fs::read_dir(&prefs_root) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str.starts_with("com.openai.chat.RemoteFeatureFlags.")
                    && fname_str.ends_with(".plist")
                {
                    remove_entry_if_present(&prefs_root, &fname_str);
                }
            }
        }
        for cua_plist in [
            "com.openai.sky.CUAService.plist",
            "com.openai.sky.CUAService.cli.plist",
        ] {
            let plist_path = prefs_root.join(cua_plist);
            if fs::symlink_metadata(&plist_path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                && store.guarded(&plist_path).is_ok()
            {
                for statsig_key in [
                    "com.Statsig.InternalStore.stableIDKey",
                    "com.Statsig.InternalStore.localStorageKeyV2",
                    "com.Statsig.InternalStore.cacheKeyMappingKey",
                ] {
                    let _ = std::process::Command::new("/usr/libexec/PlistBuddy")
                        .arg("-c")
                        .arg(format!("Delete :{statsig_key}"))
                        .arg(&plist_path)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
            }
        }
    }

    // Only clear stale Keychain `Codex Auth` when keyring-only storage is not configured in
    // `~/.codex/config.toml` (so file-backed `auth.json` stays authoritative without destroying
    // unarchived keyring credentials).
    if std::env::var_os("HOME")
        .map(PathBuf::from)
        .as_deref()
        == Some(store.paths.home.as_path())
        && codex_config_credentials_store_mode(store) == "file"
    {
        let _ = std::process::Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", "Codex Auth"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn remove_codex_caches_in_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if is_codex_per_slot_runtime_cache_name(&name) || is_codex_discarded_crash_name(&name) {
            remove_entry_if_present(dir, &name);
        }
    }
}

fn chatgpt_runtime_cache_dir(store: &StateStore, slot: Slot) -> PathBuf {
    let dir = store
        .paths
        .base()
        .join("runtime-cache/chatgpt")
        .join(slot.label());
    crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &dir);
    dir
}

fn chatgpt_external_macos_cache_targets(store: &StateStore) -> [(&'static str, PathBuf); 6] {
    let http_root = store.paths.home.join("Library/HTTPStorages");
    let caches_root = store.paths.home.join("Library/Caches");
    [
        ("http_codex", http_root.join("com.openai.codex")),
        (
            "http_codex_cookies",
            http_root.join("com.openai.codex.binarycookies"),
        ),
        ("http_chat", http_root.join("com.openai.chat")),
        (
            "http_chat_cookies",
            http_root.join("com.openai.chat.binarycookies"),
        ),
        ("nsurl_codex", caches_root.join("com.openai.codex")),
        ("nsurl_chat", caches_root.join("com.openai.chat")),
    ]
}

fn stash_chatgpt_runtime_caches_by_rename(store: &StateStore, slot: Slot) {
    let bucket = chatgpt_runtime_cache_dir(store, slot);
    if store.guarded(&bucket).is_err() {
        return;
    }
    let app_src = active_codex_app_support_dir(store);
    if app_src.is_dir() && store.guarded(&app_src).is_ok() {
        let app_bucket = bucket.join("app-support");
        if fs::symlink_metadata(&app_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            let _ = fs::remove_dir_all(&app_bucket);
        }
        let _ = store.private_dir(&app_bucket);

        if let Ok(entries) = fs::read_dir(&app_src) {
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let src = entry.path();
                if is_codex_per_slot_runtime_cache_name(&name) {
                    let _ = crate::accounts::move_entry_replacing_nosymlink(
                        &src,
                        &app_bucket.join(&name),
                    );
                } else if matches!(name.as_str(), "Default" | "codex-browser-app")
                    && fs::symlink_metadata(&src)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                {
                    if let Ok(children) = fs::read_dir(&src) {
                        for child in children.flatten() {
                            let Ok(cname) = child.file_name().into_string() else {
                                continue;
                            };
                            if is_codex_per_slot_runtime_cache_name(&cname) {
                                let dst = app_bucket.join(&name).join(&cname);
                                let _ = crate::accounts::move_entry_replacing_nosymlink(
                                    &child.path(),
                                    &dst,
                                );
                            }
                        }
                    }
                }
            }
        }
        for parts_rel in ["Partitions", "Default/Partitions"] {
            let parts_src = app_src.join(parts_rel);
            if !fs::symlink_metadata(&parts_src)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                continue;
            }
            if let Ok(parts) = fs::read_dir(&parts_src) {
                for part in parts.flatten() {
                    let p = part.path();
                    if !fs::symlink_metadata(&p)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                    {
                        continue;
                    }
                    let Ok(pname) = part.file_name().into_string() else {
                        continue;
                    };
                    if let Ok(children) = fs::read_dir(&p) {
                        for child in children.flatten() {
                            let Ok(cname) = child.file_name().into_string() else {
                                continue;
                            };
                            if is_codex_per_slot_runtime_cache_name(&cname) {
                                let dst = app_bucket
                                    .join(parts_rel)
                                    .join(&pname)
                                    .join(&cname);
                                let _ = crate::accounts::move_entry_replacing_nosymlink(
                                    &child.path(),
                                    &dst,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let ext_bucket = bucket.join("_macos_ext");
    if fs::symlink_metadata(&ext_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        let _ = fs::remove_dir_all(&ext_bucket);
    }
    let _ = store.private_dir(&ext_bucket);
    for (tag, live_target) in chatgpt_external_macos_cache_targets(store) {
        if store.guarded(&live_target).is_ok() && live_target.exists() {
            let _ = crate::accounts::move_entry_replacing_nosymlink(
                &live_target,
                &ext_bucket.join(tag),
            );
        }
    }
}

fn restore_chatgpt_runtime_caches_by_rename(store: &StateStore, slot: Slot) {
    let bucket = chatgpt_runtime_cache_dir(store, slot);
    if store.guarded(&bucket).is_err() {
        return;
    }
    let app_bucket = bucket.join("app-support");
    let app_dst = active_codex_app_support_dir(store);
    if fs::symlink_metadata(&app_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && store.guarded(&app_dst).is_ok()
    {
        for parts_rel in ["Partitions", "Default/Partitions"] {
            let parts_src = app_bucket.join(parts_rel);
            if !fs::symlink_metadata(&parts_src)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                continue;
            }
            if let Ok(parts) = fs::read_dir(&parts_src) {
                for part in parts.flatten() {
                    let p = part.path();
                    if !fs::symlink_metadata(&p)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                    {
                        continue;
                    }
                    let Ok(pname) = part.file_name().into_string() else {
                        continue;
                    };
                    if let Ok(children) = fs::read_dir(&p) {
                        for child in children.flatten() {
                            let Ok(cname) = child.file_name().into_string() else {
                                continue;
                            };
                            if is_codex_per_slot_runtime_cache_name(&cname) {
                                let dst = app_dst
                                    .join(parts_rel)
                                    .join(&pname)
                                    .join(&cname);
                                let _ = crate::accounts::move_entry_replacing_nosymlink(
                                    &child.path(),
                                    &dst,
                                );
                            }
                        }
                    }
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&app_bucket) {
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if name == "Partitions" {
                    continue;
                }
                let src = entry.path();
                if matches!(name.as_str(), "Default" | "codex-browser-app")
                    && fs::symlink_metadata(&src)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                {
                    if let Ok(children) = fs::read_dir(&src) {
                        for child in children.flatten() {
                            let Ok(cname) = child.file_name().into_string() else {
                                continue;
                            };
                            if is_codex_per_slot_runtime_cache_name(&cname) {
                                let dst = app_dst.join(&name).join(&cname);
                                let _ = crate::accounts::move_entry_replacing_nosymlink(
                                    &child.path(),
                                    &dst,
                                );
                            }
                        }
                    }
                } else if is_codex_per_slot_runtime_cache_name(&name) {
                    let _ = crate::accounts::move_entry_replacing_nosymlink(
                        &src,
                        &app_dst.join(&name),
                    );
                }
            }
        }
    }

    let ext_bucket = bucket.join("_macos_ext");
    if fs::symlink_metadata(&ext_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        for (tag, live_target) in chatgpt_external_macos_cache_targets(store) {
            let stashed = ext_bucket.join(tag);
            if store.guarded(&live_target).is_ok() && stashed.exists() {
                let _ = crate::accounts::move_entry_replacing_nosymlink(&stashed, &live_target);
            }
        }
    }
}

/// Wipes outgoing per-account storage (`Cookies`, `IndexedDB`, `DIPS`, `Local Storage`,
/// `Session Storage`, `SharedStorage`), Codex sessions & SQLite state databases, AND
/// external `HTTPStorages` / `Statsig` plists before installing another slot or fresh login.
fn purge_codex_active_cross_account_state(store: &StateStore) {
    purge_codex_workspace_runtime_state(store);
    purge_openai_external_correlation_traces(store);
    let app_dst = active_codex_app_support_dir(store);
    if !app_dst.is_dir() || store.guarded(&app_dst).is_err() {
        return;
    }
    for name in CODEX_ROOT_WHITELIST_FILES {
        remove_entry_if_present(&app_dst, name);
    }
    for journal in ["Cookies-journal", "Cookies-wal", "Cookies-shm", "Trust Tokens-journal"] {
        remove_entry_if_present(&app_dst, journal);
    }
    remove_codex_caches_in_dir(&app_dst);

    let mut profile_dirs = vec![app_dst.join("Default"), app_dst.join("codex-browser-app")];
    for parts_rel in ["Partitions", "Default/Partitions"] {
        let parts_dir = app_dst.join(parts_rel);
        if let Ok(entries) = fs::read_dir(&parts_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                    profile_dirs.push(p);
                }
            }
        }
    }

    for dir in profile_dirs {
        if !dir.is_dir() {
            continue;
        }
        for name in CODEX_DEFAULT_WHITELIST_FILES {
            remove_entry_if_present(&dir, name);
        }
        for journal in [
            "Cookies-journal",
            "Cookies-wal",
            "Cookies-shm",
            "DIPS-journal",
            "DIPS-wal",
            "DIPS-shm",
            "Account Web Data-journal",
            "Login Data-journal",
            "Login Data For Account-journal",
            "Web Data-journal",
            "Trust Tokens-journal",
        ] {
            remove_entry_if_present(&dir, journal);
        }
        for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
            remove_entry_if_present(&dir, dir_name);
        }
        remove_codex_caches_in_dir(&dir);
    }
}

fn install_bundle_to_active(store: &StateStore, slot: Slot) -> Result<()> {
    install_bundle_to_active_with_stage_driver(store, slot, None)
}

fn install_bundle_to_active_with_stage_driver(
    store: &StateStore,
    slot: Slot,
    driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
) -> Result<()> {
    use crate::account_engine::AccountTxStage;
    let extracted = temp_stage_dir(store, &format!("unpack-{}", slot.label()))?;
    crate::encrypted_vault::extract_blob_directory(store, &bundle_capsule_key(slot), &extracted)?;
    let res = (|| {
        if let Some(driver) = driver {
            driver.complete_stage(AccountTxStage::Staged, "codex_target_capsule_extracted")?;
            driver.record_intent("publish_codex_capsule")?;
        }
        install_extracted_bundle_to_active(store, slot, &extracted)
    })();
    crate::encrypted_vault::scrub_and_remove_tree(&extracted);
    res
}

fn install_extracted_bundle_to_active(store: &StateStore, slot: Slot, src: &Path) -> Result<()> {
    // Verify target slot workspace & runtime cache are unfrozen and readable BEFORE purging `~/.codex`!
    ensure_codex_slot_workspace_unfrozen_with_stale_sweep(store, slot)?;
    let rt_cache_dir = store
        .paths
        .base()
        .join("runtime-cache/chatgpt")
        .join(slot.label());
    crate::pf_enforcer::ensure_dirs_unfrozen_and_user_readable(
        store,
        std::slice::from_ref(&rt_cache_dir),
    )?;
    let codex_dst = active_codex_dir(store);
    store.private_dir(&codex_dst)?;

    // Clean-slate purge first so outgoing `IndexedDB`, `DIPS`, or HTTP ETag `Cache` never linger!
    purge_codex_active_cross_account_state(store);

    let src_codex = src.join("codex");
    if src_codex.join("auth.json").is_file() {
        let bytes = fs::read(src_codex.join("auth.json"))
            .map_err(|_| CoreError::new("chatgpt_bundle_io", "读取槽位 auth.json 失败"))?;
        store.atomic_bytes(&codex_dst.join("auth.json"), &bytes, 0o600)?;
    }
    // Restore native `installation_id` verbatim when archived; never synthesize UUIDs.
    let stored_inst = src_codex.join("installation_id");
    if stored_inst.is_file() {
        let _ = copy_regular_file_checked(&stored_inst, &codex_dst.join("installation_id"))?;
    }

    let app_src = src.join("app-support");
    let app_dst = active_codex_app_support_dir(store);
    if app_src.is_dir() {
        store.private_dir(&app_dst)?;
        for name in CODEX_ROOT_WHITELIST_FILES {
            let s = app_src.join(name);
            if s.is_file() {
                let _ = copy_regular_file_checked(&s, &app_dst.join(name))?;
            }
        }
        for profile_rel in ["Default", "codex-browser-app"] {
            let prof_src = app_src.join(profile_rel);
            if prof_src.is_dir() {
                let prof_dst = app_dst.join(profile_rel);
                store.private_dir(&prof_dst)?;
                for name in CODEX_DEFAULT_WHITELIST_FILES {
                    let s = prof_src.join(name);
                    if s.is_file() {
                        let _ = copy_regular_file_checked(&s, &prof_dst.join(name))?;
                    }
                }
                for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
                    let s = prof_src.join(dir_name);
                    let d = prof_dst.join(dir_name);
                    if s.is_dir() {
                        let _ = copy_small_dir_checked(&s, &d)?;
                    }
                }
            }
        }
        for parts_rel in ["Partitions", "Default/Partitions"] {
            let parts_src = app_src.join(parts_rel);
            if parts_src.is_dir() {
                if let Ok(entries) = fs::read_dir(&parts_src) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if !fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                            continue;
                        }
                        let part_dst = app_dst.join(parts_rel).join(entry.file_name());
                        store.private_dir(&part_dst)?;
                        for name in CODEX_DEFAULT_WHITELIST_FILES {
                            let s = p.join(name);
                            if s.is_file() {
                                let _ = copy_regular_file_checked(&s, &part_dst.join(name))?;
                            }
                        }
                        for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
                            let s = p.join(dir_name);
                            if s.is_dir() {
                                let _ = copy_small_dir_checked(&s, &part_dst.join(dir_name))?;
                            }
                        }
                    }
                }
            }
        }
    }
    restore_codex_workspace_from_slot(store, slot)?;
    restore_chatgpt_runtime_caches_by_rename(store, slot);
    Ok(())
}

fn reset_active_for_fresh_login(store: &StateStore) -> Result<Option<String>> {
    let codex_dst = active_codex_dir(store);
    store.private_dir(&codex_dst)?;
    for rel in ["auth.json", "auth.json.bak", "installation_id"] {
        remove_entry_if_present(&codex_dst, rel);
    }
    purge_codex_active_cross_account_state(store);
    Ok(None)
}

/// Switches ChatGPT / Codex active credential bundle across slots `A..D`, writing back the
/// outgoing slot's refreshed credentials before installing the target slot or preparing a
/// signed-out active directory for signing in a new account.
pub fn switch_chatgpt_bundle_files(store: &StateStore, target: Slot) -> Result<Value> {
    switch_chatgpt_bundle_files_with_stage_driver(store, target, None)
}

pub fn switch_chatgpt_bundle_files_with_stage_driver(
    store: &StateStore,
    target: Slot,
    driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
) -> Result<Value> {
    let _custody_guard = crate::pf_enforcer::SlotCustodySwitchGuard::acquire(store, "chatgpt");
    let res = switch_chatgpt_bundle_files_with_custody(store, target, driver);
    let status_str = if res.is_ok() { "ok" } else { "error" };
    let err_code = res.as_ref().err().map(|e| e.code.as_str());
    let _ = crate::events::EventStore::new(store.clone()).append(
        "account-switch",
        crate::events::EventFields {
            operation: Some("chatgpt".into()),
            family: Some("openai".into()),
            account: Some(target.label().to_owned()),
            action: Some("switch".into()),
            status: Some(status_str.into()),
            code: err_code.map(str::to_owned),
            ..Default::default()
        },
        crate::native::now(),
    );
    res
}

fn switch_chatgpt_bundle_files_with_custody(
    store: &StateStore,
    target: Slot,
    mut driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
) -> Result<Value> {
    use crate::account_engine::AccountTxStage;
    if let Some(driver) = driver.as_deref_mut() {
        driver.record_intent("prepare_codex_bundle_switch")?;
    }
    check_external_codex_mutation_locks(store)?;
    migrate_legacy_chatgpt_bundles_locked(store);
    recover_pending_chatgpt_switch_locked(store)?;
    ensure_codex_keyring_not_unarchived(store)?;
    ensure_codex_slot_workspace_unfrozen_with_stale_sweep(store, target)?;
    let state = read_bundle_state(store);
    if let Some(prev) = state
        .active_slot
        .as_deref()
        .and_then(|s| Slot::parse(Some(s)).ok())
    {
        ensure_codex_slot_workspace_unfrozen_with_stale_sweep(store, prev)?;
    }
    let active_reading = inspect_codex_auth(store, &active_codex_dir(store));
    let target_has_bundle = has_saved_bundle(store, target);

    let outgoing_slot = match state
        .active_slot
        .as_deref()
        .and_then(|s| Slot::parse(Some(s)).ok())
    {
        Some(s) => Some(s),
        None
            if target != Slot::A
                && !has_saved_bundle(store, Slot::A)
                && active_reading.login_state == "logged_in" =>
        {
            Some(Slot::A)
        }
        None => None,
    };

    if outgoing_slot == Some(target) && target_has_bundle {
        let stored_meta = read_bundle_metadata(store, target);
        if active_reading.login_state == "logged_in" {
            if !stored_meta.as_ref().is_some_and(|meta| is_same_openai_meta_vs_live(meta, &active_reading)) {
                return Err(CoreError::new("active_account_mismatch", "当前 ChatGPT / Codex 登录无法与所选槽位归档核对，已保留存档"));
            }
            let live_is_not_staler = match (
                active_reading.token_exp,
                stored_meta.as_ref().and_then(|m| m.token_exp),
            ) {
                (Some(live_exp), Some(stored_exp)) => live_exp >= stored_exp,
                _ => !active_reading.token_expired,
            };
            if live_is_not_staler {
                let stage = temp_stage_dir(store, &format!("wb-same-{}", target.label()))?;
                let wb_res = (|| {
                    let wb_meta = stage_active_chatgpt_to_dir(
                        store,
                        target,
                        &stage,
                        Some(crate::native::now()),
                    )?;
                    if let Some(driver) = driver.as_deref_mut() {
                        driver.complete_stage(AccountTxStage::Staged, "codex_same_slot_credentials_staged")?;
                        driver.record_intent("publish_codex_same_slot_writeback")?;
                    }
                    snapshot_codex_workspace_to_slot(store, target)?;
                    publish_staged_bundle(store, target, &stage, &wb_meta)
                })();
                if stage.exists() {
                    crate::encrypted_vault::scrub_and_remove_tree(&stage);
                }
                wb_res?;
            }
            write_bundle_state(store, Some(target))?;
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Applied, "codex_same_slot_login_retained")?;
            }
            let label = active_reading
                .email
                .clone()
                .or_else(|| stored_meta.as_ref().and_then(|m| m.email.clone()));
            let plan_type = active_reading
                .plan_type
                .clone()
                .or_else(|| stored_meta.as_ref().and_then(|m| m.plan_type.clone()));
            let device_short = active_reading
                .device_id_short
                .clone()
                .or_else(|| stored_meta.as_ref().and_then(|m| m.device_id_short.clone()));
            return Ok(json!({
                "status": "ok",
                "product": "chatgpt",
                "account": target,
                "current": target,
                "selected": target,
                "fresh_login": false,
                "account_label": label,
                "plan_type": plan_type,
                "device_id_short": device_short,
                "message": format!(
                    "ChatGPT / Codex 当前已在槽位 {}{}（最新旋转令牌与会话已同步保护）。",
                    target.label(),
                    label.as_deref().map(|e| format!("（{e}）")).unwrap_or_default()
                ),
            }));
        }
    }

    if let Some(prev_slot) = outgoing_slot {
        if prev_slot != target && active_reading.login_state == "logged_in" {
            let prev_meta = read_bundle_metadata(store, prev_slot);
            if has_saved_bundle(store, prev_slot)
                && !prev_meta.as_ref().is_some_and(|meta| is_same_openai_meta_vs_live(meta, &active_reading))
            {
                    return Err(CoreError::new(
                        "active_account_mismatch",
                        &format!(
                            "检测到本机当前登录了新的 ChatGPT / Codex 账号，与槽位 {} 已存档账号不一致；为防止丢失未保存新号或覆盖旧存档，请先在卡片提示条将当前新号存入空槽或确认替换",
                            prev_slot.label()
                        ),
                    ));
            }
            let stage = temp_stage_dir(store, &format!("wb-{}", prev_slot.label()))?;
            let wb_res = (|| {
                let mut wb_meta = stage_active_chatgpt_to_dir(
                    store,
                    prev_slot,
                    &stage,
                    Some(crate::native::now()),
                )?;
                if let (Some(live_exp), Some(stored_exp)) = (
                    active_reading.token_exp,
                    prev_meta.as_ref().and_then(|m| m.token_exp),
                ) {
                    if stored_exp > live_exp && has_saved_bundle(store, prev_slot) {
                        if let Ok(Some(inv)) = crate::encrypted_vault::inspect_blob_archive(
                            store,
                            &bundle_capsule_key(prev_slot),
                            &["codex/auth.json"],
                        ) {
                            if let Some(fresher_auth) = inv.sampled_bytes("codex/auth.json") {
                                store.atomic_bytes(
                                    &stage.join("codex/auth.json"),
                                    fresher_auth,
                                    0o600,
                                )?;
                                wb_meta.token_exp = Some(stored_exp);
                            }
                        }
                    }
                }
                snapshot_codex_workspace_to_slot(store, prev_slot)?;
                publish_staged_bundle(store, prev_slot, &stage, &wb_meta)
            })();
            if stage.exists() {
                crate::encrypted_vault::scrub_and_remove_tree(&stage);
            }
            wb_res?;
            stash_chatgpt_runtime_caches_by_rename(store, prev_slot);
        }
    }

    let journal = BundleSwitchJournal {
        schema: 1,
        target_slot: target.label().to_owned(),
        target_had_bundle: target_has_bundle,
        started_at: crate::native::now(),
    };
    if let Err(err) =
        crate::encrypted_vault::write_blob_json(store, BUNDLE_SWITCH_JOURNAL_KEY, &journal)
    {
        if let Some(prev_slot) = outgoing_slot {
            if prev_slot != target {
                restore_chatgpt_runtime_caches_by_rename(store, prev_slot);
            }
        }
        return Err(err);
    }

    let (fresh_login, label, plan_type, device_short) = if target_has_bundle {
        // Keep `BUNDLE_SWITCH_JOURNAL_KEY` authoritative during install rather than clearing
        // `active_slot = None` first (which previously allowed daemon custody to freeze `codex-ws`).
        if let Err(err) = install_bundle_to_active_with_stage_driver(store, target, driver.as_deref_mut()) {
            if let Some(prev_slot) = outgoing_slot {
                if prev_slot != target {
                    restore_chatgpt_runtime_caches_by_rename(store, prev_slot);
                }
            }
            return Err(err);
        }
        let meta = read_bundle_metadata(store, target);
        let reading = inspect_codex_auth(store, &active_codex_dir(store));
        (
            false,
            reading.email.or_else(|| meta.as_ref().and_then(|m| m.email.clone())),
            reading.plan_type.or_else(|| meta.as_ref().and_then(|m| m.plan_type.clone())),
            reading.device_id_short.or_else(|| meta.as_ref().and_then(|m| m.device_id_short.clone())),
        )
    } else if state.active_slot.is_none() && target == Slot::A && active_reading.login_state == "logged_in" {
        let stage = temp_stage_dir(store, "init-A")?;
        let init_res = (|| {
            let meta = stage_active_chatgpt_to_dir(store, Slot::A, &stage, None)?;
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Staged, "codex_initial_capsule_copied")?;
                driver.record_intent("publish_initial_codex_archive")?;
            }
            snapshot_codex_workspace_to_slot(store, Slot::A)?;
            publish_staged_bundle(store, Slot::A, &stage, &meta)?;
            Ok(meta)
        })();
        if stage.exists() {
            crate::encrypted_vault::scrub_and_remove_tree(&stage);
        }
        let meta = init_res?;
        (false, meta.email, meta.plan_type, meta.device_id_short)
    } else {
        if state.active_slot.is_some() {
            write_bundle_state(store, None)?;
        }
        if let Some(driver) = driver.as_deref_mut() {
            driver.record_intent("prepare_empty_codex_workspace")?;
        }
        let dev = reset_active_for_fresh_login(store)?;
        (true, None, None, dev)
    };

    write_bundle_state(store, Some(target))?;
    if let Some(driver) = driver.as_deref_mut() {
        driver.complete_stage(AccountTxStage::Applied, "codex_bundle_and_workspace_installed")?;
    }
    crate::encrypted_vault::delete_blob(store, BUNDLE_SWITCH_JOURNAL_KEY);

    let msg = if fresh_login {
        format!(
            "已保护原槽位最新凭证，并为槽位 {} 准备好全新空白环境（官方客户端首次启动将原生生成新安装标识），请登录新订阅账号后点击保存。",
            target.label()
        )
    } else {
        format!(
            "已切换至 ChatGPT / Codex 槽位 {}{}（桌面端与 Codex CLI 已同步更新）。",
            target.label(),
            label.as_deref().map(|e| format!("（{e}）")).unwrap_or_default()
        )
    };

    Ok(json!({
        "status": "ok",
        "product": "chatgpt",
        "account": target,
        "current": target,
        "selected": target,
        "fresh_login": fresh_login,
        "account_label": label,
        "plan_type": plan_type,
        "device_id_short": device_short,
        "message": msg,
    }))
}

struct ReadOnlyCheckOs;
impl AccountOs for ReadOnlyCheckOs {
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(None)
    }
    fn quit_claude(&mut self) -> Result<()> {
        Err(CoreError::new("readonly", "readonly"))
    }
    fn claude_running(&mut self) -> Result<bool> {
        Ok(false)
    }
    fn launch_claude(&mut self) -> Result<()> {
        Err(CoreError::new("readonly", "readonly"))
    }
    fn preflight(&mut self) -> Result<()> {
        Err(CoreError::new("readonly", "readonly"))
    }
}

fn inspect_claude_cli_path_shadowing(home: &Path) -> Option<String> {
    let path_os = std::env::var_os("PATH")?;
    let mut first_hit: Option<PathBuf> = None;
    for dir in std::env::split_paths(&path_os) {
        let cand = dir.join("claude");
        if fs::metadata(&cand).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0)) {
            first_hit = Some(cand);
            break;
        }
    }
    let hit = first_hit?;
    if hit.starts_with(home.join("Library/Application Support/AgentWatch"))
        || hit.starts_with(home.join("Library/Application Support/ClaudeWatch"))
    {
        return None;
    }
    if let Ok(meta) = fs::metadata(&hit) {
        if meta.len() <= 16 * 1024 {
            if let Ok(text) = fs::read_to_string(&hit) {
                if text.contains("watch-engine") || text.contains("CLAUDE_CONFIG_DIR") {
                    return None;
                }
            }
        }
    }
    Some(format!(
        "PATH 首选命中非受控命令 {}（默认 ~/.claude 已脱敏不会偷拿 A 号发包，建议从本页受控启动 CLI）",
        hit.display()
    ))
}

fn worst_audit_status<'a>(a: &'a str, b: &'a str) -> &'a str {
    let rank = |s: &str| match s {
        "fail" => 3,
        "warn" => 2,
        "ok" => 1,
        _ => 0,
    };
    if rank(b) > rank(a) { b } else { a }
}

fn parse_claude_config_login_flag(cfg_bytes: &[u8]) -> Result<(bool, Option<String>)> {
    let doc: Value = serde_json::from_slice(cfg_bytes)
        .map_err(|_| CoreError::new("corrupt_config_json", "config.json 格式损坏"))?;
    let Some(obj) = doc.as_object() else {
        return Err(CoreError::new("corrupt_config_json", "config.json 非对象结构"));
    };
    let uuid = obj
        .get("lastKnownAccountUuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let has_token_cache = obj
        .keys()
        .any(|k| k.starts_with("oauth:tokenCache") && !obj[k].is_null());
    let signed_flag = obj.get("windowSizeWasSignedIn").and_then(Value::as_bool);
    let logged_in = signed_flag == Some(true) || (signed_flag != Some(false) && (has_token_cache || uuid.is_some()));
    Ok((logged_in, uuid))
}

fn extract_json_salt_keys(raw_bytes: &[u8], keys: &[&str]) -> Option<String> {
    if let Ok(val) = serde_json::from_slice::<Value>(raw_bytes) {
        for key in keys {
            if let Some(s) = val
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_owned());
            }
        }
    }
    let s = std::str::from_utf8(raw_bytes).ok()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn extract_ccd_salt(raw_bytes: &[u8]) -> Option<String> {
    extract_json_salt_keys(raw_bytes, &["salt", "deviceId"])
}

fn extract_telemetry_salt(raw_bytes: &[u8]) -> Option<String> {
    extract_json_salt_keys(raw_bytes, &["telemetrySalt", "salt"])
}

/// Deep per-slot profile completeness, AES-256-GCM capsule integrity, Desktop 3-piece auth check,
/// cross-slot duplicate-account detection, 5-identifier anti-correlation uniqueness audit, and
/// zero-popup CLI Keychain token pairing verification across Claude slots `A..D`.
pub fn audit_claude_slots(store: &StateStore) -> (bool, String, Vec<Value>) {
    #[derive(Default)]
    struct ClaudeSlotFacts {
        slot: &'static str,
        occupied: bool,
        is_current: bool,
        active_unarchived: bool,
        account_label: Option<String>,
        plan_type: Option<String>,
        uuid: Option<String>,
        email: Option<String>,
        vault_status: &'static str,
        vault_detail: String,
        desktop_status: &'static str,
        desktop_detail: String,
        cli_status: &'static str,
        cli_detail: String,
        ant_did: Option<String>,
        ccd_salt: Option<String>,
        telemetry_salt: Option<String>,
        registry_uuids: Vec<String>,
        cli_uid: Option<String>,
        cli_mid: Option<String>,
        cli_rc_mid: Option<String>,
    }

    let acct_store = AccountStore::new(store.clone(), ReadOnlyCheckOs);
    let st = acct_store.status().ok();
    let active_dir = store.paths.active();

    let mut claude_audit_slots: Vec<&'static str> =
        agent_watch_core::account::ACCOUNT_SLOTS.to_vec();
    for sl in acct_store.stored_slot_ids() {
        if !claude_audit_slots.contains(&sl) {
            claude_audit_slots.push(sl);
        }
    }
    claude_audit_slots = agent_watch_core::account::sorted_unique_slot_labels(claude_audit_slots);
    let mut facts_list: Vec<ClaudeSlotFacts> = Vec::with_capacity(claude_audit_slots.len());

    for sl in claude_audit_slots {
        let slot_row = st
            .as_ref()
            .and_then(|s| s.accounts.iter().find(|a| a.id == sl));
        let stored = acct_store.has_stored_slot(sl);
        let is_current = slot_row.is_some_and(|a| a.current);
        let active_unarchived = slot_row.is_some_and(|a| a.profile_state == "active_unarchived");
        let occupied = stored || is_current || active_unarchived;
        if !occupied {
            facts_list.push(ClaudeSlotFacts {
                slot: sl,
                occupied: false,
                ..Default::default()
            });
            continue;
        }

        let mut f = ClaudeSlotFacts {
            slot: sl,
            occupied: true,
            is_current,
            active_unarchived,
            account_label: slot_row.and_then(|a| a.account_label.clone()),
            plan_type: slot_row.and_then(|a| a.plan_type.clone()),
            ..Default::default()
        };

        // 1. Vault & Manifest Integrity
        let mut cap_inspect = None;
        let meta_res = acct_store.read_slot_meta(sl);
        if stored {
            if acct_store.has_encrypted_capsule(sl) {
                match (
                    meta_res,
                    acct_store.inspect_slot_capsule(
                        sl,
                        &[
                            "config.json",
                            "ant-did",
                            "ccd-ids.json",
                            "remote-control-state.json",
                            "ant-device-registry.json",
                        ],
                    ),
                ) {
                    (Ok(Some(meta)), Ok(Some(inv))) => {
                        let expected_files = meta
                            .manifest
                            .pointer("/files")
                            .and_then(Value::as_object);
                        let missing_count = expected_files
                            .map(|m| {
                                m.keys()
                                    .filter(|k| {
                                        let clean = k.trim_start_matches('/');
                                        !inv.file_sizes.contains_key(clean)
                                    })
                                    .count()
                            })
                            .unwrap_or(0);
                        if missing_count > 0 {
                            f.vault_status = "fail";
                            f.vault_detail = format!("加密清单缺失 {missing_count} 个归档文件");
                        } else {
                            let rt_cache_note = if is_current {
                                " · 活动缓存就绪"
                            } else if fs::read_dir(
                                acct_store.claude_runtime_cache_dir(sl).join("profile"),
                            )
                            .ok()
                            .is_some_and(|mut it| it.next().is_some())
                            {
                                " · 专属缓存桶已保留"
                            } else {
                                ""
                            };
                            f.vault_status = "ok";
                            f.vault_detail = format!(
                                "AES-256-GCM 校验通过 · {} 项文件无损{}",
                                inv.file_count, rt_cache_note
                            );
                        }
                        if f.uuid.is_none() {
                            f.uuid = meta.account_uuid;
                        }
                        if f.email.is_none() {
                            f.email = meta.email;
                        }
                        cap_inspect = Some(inv);
                    }
                    (Err(_), _) | (_, Err(_)) => {
                        f.vault_status = "fail";
                        f.vault_detail = "AES-256-GCM 密文或元数据损坏，校验未通过".into();
                    }
                    _ => {
                        f.vault_status = "warn";
                        f.vault_detail = "存档元数据不完整".into();
                    }
                }
            } else {
                f.vault_status = "ok";
                f.vault_detail = "兼容目录存档可读".into();
            }
        } else {
            f.vault_status = "warn";
            f.vault_detail = "当前登录尚未加密归档入槽（建议点保存入槽）".into();
        }

        // 2. Desktop 3-Piece Completeness & Device Identifiers
        let use_live_dir = (is_current || active_unarchived) && active_dir.is_dir();
        if use_live_dir {
            let live_r = inspect_claude_profile(store, &active_dir);
            if f.uuid.is_none() {
                f.uuid = live_r.account_uuid.clone();
            }
            if f.email.is_none() {
                f.email = live_r.email.clone();
            }
            let cfg_path = active_dir.join("config.json");
            let has_cookies = fs::metadata(active_dir.join("Cookies"))
                .is_ok_and(|m| m.is_file() && m.len() > 0);
            let has_leveldb = fs::read_dir(active_dir.join("Local Storage/leveldb"))
                .ok()
                .is_some_and(|it| it.flatten().next().is_some());
            if cfg_path.is_file() {
                match fs::read(&cfg_path).ok().map(|b| parse_claude_config_login_flag(&b)) {
                    Some(Ok((true, cfg_u))) => {
                        if f.uuid.is_none() {
                            f.uuid = cfg_u;
                        }
                        if has_cookies && has_leveldb {
                            f.desktop_status = "ok";
                            f.desktop_detail = "config + Cookies + LevelDB 三件套齐全".into();
                        } else {
                            f.desktop_status = "warn";
                            f.desktop_detail = format!(
                                "config 已登录（Cookies={} · LevelDB={}）",
                                if has_cookies { "有" } else { "缺" },
                                if has_leveldb { "有" } else { "缺" }
                            );
                        }
                    }
                    Some(Ok((false, _))) => {
                        f.desktop_status = "fail";
                        f.desktop_detail = "活动目录当前处于退出未登录态".into();
                    }
                    _ => {
                        f.desktop_status = "fail";
                        f.desktop_detail = "config.json 无法解析或已损坏".into();
                    }
                }
            } else if live_r.login_state == "logged_in" {
                f.desktop_status = "ok";
                f.desktop_detail = "桌面登录态有效".into();
            } else {
                f.desktop_status = "warn";
                f.desktop_detail = "未检出 config.json 登录凭据".into();
            }
            f.ant_did = fs::read_to_string(active_dir.join("ant-did"))
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            f.ccd_salt = fs::read(active_dir.join("ccd-ids.json"))
                .ok()
                .and_then(|b| extract_ccd_salt(&b));
            f.telemetry_salt = fs::read(active_dir.join("remote-control-state.json"))
                .ok()
                .and_then(|b| extract_telemetry_salt(&b));
            if let Ok(raw_reg) = fs::read(active_dir.join("ant-device-registry.json")) {
                if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&raw_reg) {
                    f.registry_uuids = map.keys().cloned().collect();
                }
            }
        } else if let Some(ref inv) = cap_inspect {
            let (stored_u, stored_e) = acct_store.stored_slot_identity(sl);
            if f.uuid.is_none() {
                f.uuid = stored_u;
            }
            if f.email.is_none() {
                f.email = stored_e;
            }
            let has_cookies = inv.has_nonempty_file("Cookies");
            let has_leveldb = inv.count_files_with_prefix("Local Storage/leveldb/") > 0;
            if let Some(cfg_bytes) = inv.sampled_bytes("config.json") {
                match parse_claude_config_login_flag(cfg_bytes) {
                    Ok((true, cfg_u)) => {
                        if f.uuid.is_none() {
                            f.uuid = cfg_u;
                        }
                        if has_cookies && has_leveldb {
                            f.desktop_status = "ok";
                            f.desktop_detail = "config + Cookies + LevelDB 三件套齐全".into();
                        } else {
                            f.desktop_status = "warn";
                            f.desktop_detail = format!(
                                "config 已归档（Cookies={} · LevelDB={}）",
                                if has_cookies { "有" } else { "缺" },
                                if has_leveldb { "有" } else { "缺" }
                            );
                        }
                    }
                    Ok((false, _)) => {
                        f.desktop_status = "fail";
                        f.desktop_detail = "存档快照处于退出未登录态（空壳风险）".into();
                    }
                    Err(_) => {
                        f.desktop_status = "fail";
                        f.desktop_detail = "归档内 config.json 损坏".into();
                    }
                }
            } else if slot_row.is_some_and(|r| r.login_state == "logged_in") {
                f.desktop_status = "ok";
                f.desktop_detail = "已归档资料就绪".into();
            } else {
                f.desktop_status = "warn";
                f.desktop_detail = "归档内未检出标准 config.json（待启动核实）".into();
            }
            f.ant_did = inv
                .sampled_utf8("ant-did")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            f.ccd_salt = inv
                .sampled_bytes("ccd-ids.json")
                .and_then(extract_ccd_salt);
            f.telemetry_salt = inv
                .sampled_bytes("remote-control-state.json")
                .and_then(extract_telemetry_salt);
            if let Some(raw_reg) = inv.sampled_bytes("ant-device-registry.json") {
                if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(raw_reg) {
                    f.registry_uuids = map.keys().cloned().collect();
                }
            }
        } else {
            let (stored_u, stored_e) = acct_store.stored_slot_identity(sl);
            if f.uuid.is_none() {
                f.uuid = stored_u;
            }
            if f.email.is_none() {
                f.email = stored_e;
            }
            f.desktop_status = if f.vault_status == "fail" { "fail" } else { "ok" };
            f.desktop_detail = if f.vault_status == "fail" {
                "因加密胶囊损坏无法读取桌面资料".into()
            } else {
                "本地资料目录可读".into()
            };
        }

        // 3. CLI Bucket Identifiers & Keychain Pairing
        let cli_snap = acct_store.read_slot_cli_snapshot(sl);
        if let Some(slot_cli_dir) = crate::accounts::claude_slot_config_dir(&store.paths.home, sl) {
            let cli_json = slot_cli_dir.join(".claude.json");
            if cli_json.is_file() && store.guarded(&cli_json).is_ok() {
                if let Ok(Some(bytes)) = store.read_bytes(&cli_json, 2 * 1024 * 1024) {
                    if let Ok(doc) = serde_json::from_slice::<Value>(&bytes) {
                        f.cli_uid = doc
                            .get("userID")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        f.cli_mid = doc
                            .get("machineID")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        f.cli_rc_mid = doc
                            .get("remoteControlMachineId")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                    }
                }
            }
        }
        if let Some(ref snap) = cli_snap {
            if f.cli_uid.is_none() {
                f.cli_uid = snap
                    .get("userID")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            if f.cli_mid.is_none() {
                f.cli_mid = snap
                    .get("machineID")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            if f.cli_rc_mid.is_none() {
                f.cli_rc_mid = snap
                    .get("remoteControlMachineId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
        }

        let sync_state = slot_row
            .map(|r| r.cli_sync_state.as_str())
            .unwrap_or("empty");
        match sync_state {
            "synced" => {
                f.cli_status = "ok";
                f.cli_detail = "桌面 + CLI 同号 · 钥匙串令牌已核实存在".into();
            }
            "cli_token_missing" => {
                f.cli_status = "ok";
                f.cli_detail = "CLI 身份已对齐 · 钥匙串尚无令牌（终端首登一次即可）".into();
            }
            "cli_unauthenticated" => {
                f.cli_status = "ok";
                f.cli_detail = "桌面端完整 · 本槽独立 CLI 按需登录".into();
            }
            "desktop_unauthenticated" => {
                f.cli_status = "warn";
                f.cli_detail = "仅 CLI 有令牌 · 桌面端尚未登录".into();
            }
            "mismatch" => {
                f.cli_status = "fail";
                f.cli_detail = "桌面端与 CLI 登录了不同账号（已启动阻断，请重置本槽 CLI）".into();
            }
            _ => {
                f.cli_status = "ok";
                f.cli_detail = "对称 CLI 分桶就绪".into();
            }
        }

        facts_list.push(f);
    }

    // 4. Cross-Slot Pairwise Uniqueness Audit (Account Identity + 5 Fingerprints)
    let mut overall_failed = false;
    let mut occupied_count = 0usize;
    let mut healthy_count = 0usize;
    let mut slot_audits = Vec::with_capacity(4);

    for idx in 0..facts_list.len() {
        let f = &facts_list[idx];
        if !f.occupied {
            slot_audits.push(json!({
                "slot": f.slot,
                "occupied": false,
                "is_current": false,
                "status": "empty",
                "account_label": Value::Null,
                "plan_type": Value::Null,
                "summary_badge": "空槽待命",
                "items": [],
            }));
            continue;
        }
        occupied_count += 1;

        let mut account_collisions: Vec<String> = Vec::new();
        let mut shared_native_notes: Vec<String> = Vec::new();
        for (other_idx, other) in facts_list.iter().enumerate() {
            if other_idx == idx || !other.occupied {
                continue;
            }
            if agent_watch_core::account::is_same_account_identity(
                f.uuid.as_deref(),
                f.email.as_deref(),
                other.uuid.as_deref(),
                other.email.as_deref(),
            ) {
                account_collisions.push(format!("与槽位 {} 重复存了同一账号", other.slot));
            }
            if let (Some(a), Some(b)) = (f.ant_did.as_deref(), other.ant_did.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!("ant-did 与槽位 {} 相同", other.slot));
                }
            }
            if let (Some(a), Some(b)) = (f.ccd_salt.as_deref(), other.ccd_salt.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!("ccd-ids 与槽位 {} 相同", other.slot));
                }
            }
            if let (Some(a), Some(b)) = (f.telemetry_salt.as_deref(), other.telemetry_salt.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!("telemetrySalt 与槽位 {} 相同", other.slot));
                }
            }
            if let Some(other_u) = other.uuid.as_deref() {
                if f.registry_uuids
                    .iter()
                    .any(|ru| ru.eq_ignore_ascii_case(other_u))
                    && f.uuid
                        .as_deref()
                        .is_none_or(|my_u| !my_u.eq_ignore_ascii_case(other_u))
                {
                    shared_native_notes.push(format!(
                        "ant-device-registry 含槽位 {} 记录",
                        other.slot
                    ));
                }
            }
            if let (Some(a), Some(b)) = (f.cli_uid.as_deref(), other.cli_uid.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!("CLI userID 与槽位 {} 相同", other.slot));
                }
            }
            if let (Some(a), Some(b)) = (f.cli_mid.as_deref(), other.cli_mid.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!("CLI machineID 与槽位 {} 相同", other.slot));
                }
            }
            if let (Some(a), Some(b)) = (f.cli_rc_mid.as_deref(), other.cli_rc_mid.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!(
                        "remoteControlMachineId 与槽位 {} 相同",
                        other.slot
                    ));
                }
            }
        }

        let (fp_status, fp_detail) = if !account_collisions.is_empty() {
            ("fail", account_collisions.join("；"))
        } else if !shared_native_notes.is_empty() {
            (
                "ok",
                format!(
                    "账号唯一 · 监督模式保留原生标识未修改（{}）",
                    shared_native_notes.join("；")
                ),
            )
        } else {
            let did_tag = f
                .ant_did
                .as_deref()
                .and_then(short_device_id)
                .unwrap_or_else(|| "原生待创建".into());
            (
                "ok",
                format!("账号唯一 · 原生 ant-did=#{did_tag}（监督模式未修改）"),
            )
        };

        let mut slot_status = "ok";
        for st_part in [f.vault_status, f.desktop_status, fp_status, f.cli_status] {
            slot_status = worst_audit_status(slot_status, st_part);
        }
        if slot_status == "fail" {
            overall_failed = true;
        } else {
            healthy_count += 1;
        }
        let summary_badge = match slot_status {
            "ok" => "资料完整 · 原生标识未修改",
            "warn" => {
                if f.active_unarchived {
                    "待保存入槽"
                } else {
                    "基本可用 · 含提示项"
                }
            }
            _ => "自检发现异常",
        };

        slot_audits.push(json!({
            "slot": f.slot,
            "occupied": true,
            "is_current": f.is_current,
            "status": slot_status,
            "account_label": f.account_label,
            "plan_type": f.plan_type,
            "summary_badge": summary_badge,
            "items": [
                { "label": "加密胶囊与清单", "status": f.vault_status, "value": f.vault_detail },
                { "label": "桌面核心三件套", "status": f.desktop_status, "value": f.desktop_detail },
                { "label": "跨槽身份与原生标识观测", "status": fp_status, "value": fp_detail },
                { "label": "CLI 与钥匙串配对", "status": f.cli_status, "value": f.cli_detail },
            ],
        }));
    }

    // Check default unscoped `~/.claude.json` desensitization once `claude/a/.migrated_v1` exists
    let migrated_a = crate::accounts::claude_slot_a_config_dir(&store.paths.home)
        .join(".migrated_v1")
        .exists();
    let unscoped_leaked = migrated_a && {
        let outer = store.paths.home.join(".claude.json");
        outer.is_file()
            && store.guarded(&outer).is_ok()
            && store
                .read_bytes(&outer, 2 * 1024 * 1024)
                .ok()
                .flatten()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .is_some_and(|doc| {
                    doc.get("oauthAccount").is_some_and(|v| !v.is_null())
                        || doc.get("claudeAiOauth").is_some_and(|v| !v.is_null())
                })
    };

    let summary = if occupied_count == 0 {
        "当前 A–D 四槽均为空槽待命。".into()
    } else if overall_failed {
        format!(
            "已核验 {occupied_count} 个卡槽，发现 {} 个槽位存在资料残缺、重复账号或指纹冲突，请展开体检报告修复。",
            occupied_count.saturating_sub(healthy_count)
        )
    } else if unscoped_leaked {
        format!(
            "已核验 {occupied_count} 个卡槽资料齐全，但默认 ~/.claude.json 存在未脱敏字段（切换一次槽位即可自动清洗）。"
        )
    } else {
        format!(
            "已核验 {occupied_count} 个已用卡槽：加密胶囊无损、登录凭据完整、账号唯一（监督模式保留原生标识未修改）。"
        )
    };

    (!overall_failed, summary, slot_audits)
}

/// Audits per-slot AES-256-GCM capsule integrity, OAuth refresh-token presence,
/// cross-slot duplicate-account status, and recorded native device identifiers across
/// ChatGPT / Codex slots `A..D`.
pub fn audit_chatgpt_slots(store: &StateStore) -> (bool, String, Vec<Value>) {
    #[derive(Default)]
    struct ChatgptSlotFacts {
        slot: &'static str,
        occupied: bool,
        has_bundle: bool,
        is_current: bool,
        account_label: Option<String>,
        email: Option<String>,
        account_id: Option<String>,
        user_id: Option<String>,
        organization_id: Option<String>,
        plan_type: Option<String>,
        vault_status: &'static str,
        vault_detail: String,
        auth_status: &'static str,
        auth_detail: String,
        workspace_status: &'static str,
        workspace_detail: String,
        inst_id: Option<String>,
        exec_id: Option<String>,
        rc_id: Option<String>,
    }

    let bundle_state = read_bundle_state(store);
    let active_codex = active_codex_dir(store);
    let active_app = active_codex_app_support_dir(store);
    let active_r = inspect_codex_auth(store, &active_codex);

    let mut audit_slots: Vec<Slot> = Slot::ALL.to_vec();
    for sl in discover_stored_chatgpt_slots(store) {
        if !audit_slots.contains(&sl) {
            audit_slots.push(sl);
        }
    }
    audit_slots.sort_unstable();

    let mut facts_list: Vec<ChatgptSlotFacts> = Vec::with_capacity(audit_slots.len());
    for sl in audit_slots {
        let has_bundle = has_saved_bundle(store, sl);
        let is_current = bundle_state.active_slot.as_deref() == Some(sl.label());
        let unarchived_a = sl == Slot::A
            && bundle_state.active_slot.is_none()
            && !has_bundle
            && active_r.login_state == "logged_in";
        let occupied = has_bundle || is_current || unarchived_a;
        if !occupied {
            facts_list.push(ChatgptSlotFacts {
                slot: sl.label(),
                occupied: false,
                ..Default::default()
            });
            continue;
        }

        let meta = read_bundle_metadata(store, sl);
        let mut f = ChatgptSlotFacts {
            slot: sl.label(),
            occupied: true,
            has_bundle,
            is_current: is_current || unarchived_a,
            email: meta.as_ref().and_then(|m| m.email.clone()),
            account_id: meta.as_ref().and_then(|m| m.account_id.clone()),
            user_id: meta.as_ref().and_then(|m| m.user_id.clone()),
            organization_id: meta.as_ref().and_then(|m| m.organization_id.clone()),
            plan_type: meta.as_ref().and_then(|m| m.plan_type.clone()),
            account_label: meta
                .as_ref()
                .and_then(|m| m.email.clone().or_else(|| m.display_name.clone())),
            ..Default::default()
        };

        let mut cap_inv = None;
        if has_bundle {
            match crate::encrypted_vault::inspect_blob_archive(
                store,
                &bundle_capsule_key(sl),
                &[
                    "codex/auth.json",
                    "codex/installation_id",
                    "app-support/.codex-tpp-local-executor-installation-id",
                ],
            ) {
                Ok(Some(inv)) if meta.is_some() => {
                    f.vault_status = "ok";
                    f.vault_detail = format!(
                        "AES-256-GCM 校验通过 · {} 项白名单凭据无损",
                        inv.file_count
                    );
                    cap_inv = Some(inv);
                }
                Ok(Some(inv)) => {
                    f.vault_status = "warn";
                    f.vault_detail = format!("胶囊可读（{} 项），缺少元数据索引", inv.file_count);
                    cap_inv = Some(inv);
                }
                _ => {
                    f.vault_status = "fail";
                    f.vault_detail = "加密凭据胶囊损坏或无法解密".into();
                }
            }
        } else {
            f.vault_status = "warn";
            f.vault_detail = "当前登录尚未归档入槽（建议点保存至 A）".into();
        }

        if f.is_current && active_codex.is_dir() {
            if f.email.is_none() {
                f.email = active_r.email.clone();
            }
            if f.account_id.is_none() {
                f.account_id = active_r.account_id.clone();
            }
            if f.user_id.is_none() {
                f.user_id = active_r.user_id.clone();
            }
            if f.organization_id.is_none() {
                f.organization_id = active_r.organization_id.clone();
            }
            if f.plan_type.is_none() {
                f.plan_type = active_r.plan_type.clone();
            }
            if f.account_label.is_none() {
                f.account_label = active_r.public_label();
            }
            let has_cookies = active_app.join("Cookies").is_file()
                || active_app.join("Default/Cookies").is_file();
            if active_r.login_state == "logged_in" && active_r.has_refresh_token {
                f.auth_status = "ok";
                f.auth_detail = format!(
                    "auth.json + refresh_token 有效 · 桌面 Cookies={}",
                    if has_cookies { "已同步" } else { "按需生成" }
                );
            } else if active_r.login_state == "logged_in" {
                f.auth_status = "warn";
                f.auth_detail = "已登录但缺少 refresh_token（可能无法自动续期）".into();
            } else {
                f.auth_status = "fail";
                f.auth_detail = "当前活动 ~/.codex/auth.json 未登录或已失效".into();
            }
            f.inst_id = fs::read_to_string(active_codex.join("installation_id"))
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            f.exec_id = fs::read_to_string(
                active_app.join(".codex-tpp-local-executor-installation-id"),
            )
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
            f.rc_id = fs::read(active_codex.join(".codex-global-state.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| {
                    v.get("electron-local-remote-control-installation-id")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_owned())
                })
                .filter(|s| !s.is_empty());
        } else if let Some(ref inv) = cap_inv {
            let has_cookies = inv.has_nonempty_file("app-support/Cookies")
                || inv.has_nonempty_file("app-support/Default/Cookies");
            if let Some(auth_bytes) = inv.sampled_bytes("codex/auth.json") {
                if let Ok(doc) = serde_json::from_slice::<Value>(auth_bytes) {
                    let has_rt = doc
                        .pointer("/tokens/refresh_token")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    let has_at = doc
                        .pointer("/tokens/access_token")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if has_rt && has_at {
                        f.auth_status = "ok";
                        f.auth_detail = format!(
                            "refresh_token + access_token 齐全 · Cookies={}",
                            if has_cookies { "已归档" } else { "仅 CLI" }
                        );
                    } else if has_rt || has_at {
                        f.auth_status = "warn";
                        f.auth_detail = "归档内仅含部分 OAuth 令牌（缺 refresh_token）".into();
                    } else {
                        f.auth_status = "fail";
                        f.auth_detail = "归档内 auth.json 无有效登录令牌".into();
                    }
                } else {
                    f.auth_status = "fail";
                    f.auth_detail = "归档内 codex/auth.json JSON 损坏".into();
                }
            } else {
                f.auth_status = "fail";
                f.auth_detail = "归档内缺失 codex/auth.json".into();
            }
            f.inst_id = inv
                .sampled_utf8("codex/installation_id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            f.exec_id = inv
                .sampled_utf8("app-support/.codex-tpp-local-executor-installation-id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        } else {
            f.auth_status = "fail";
            f.auth_detail = "无法读取归档凭据".into();
        }

        let ws_dir = codex_slot_workspace_dir(store, sl);
        if f.rc_id.is_none() && ws_dir.join(".codex-global-state.json").is_file() {
            f.rc_id = fs::read(ws_dir.join(".codex-global-state.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| {
                    v.get("electron-local-remote-control-installation-id")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_owned())
                })
                .filter(|s| !s.is_empty());
        }
        f.workspace_status = "ok";
        f.workspace_detail = if ws_dir.is_dir() {
            "独立会话与线程状态隔离桶已就绪".into()
        } else {
            "切号时自动建立专属会话历史隔离桶".into()
        };

        facts_list.push(f);
    }

    let mut overall_failed = false;
    let mut occupied_count = 0usize;
    let mut healthy_count = 0usize;
    let mut slot_audits = Vec::with_capacity(4);

    for idx in 0..facts_list.len() {
        let f = &facts_list[idx];
        if !f.occupied {
            slot_audits.push(json!({
                "slot": f.slot,
                "occupied": false,
                "is_current": false,
                "status": "empty",
                "account_label": Value::Null,
                "plan_type": Value::Null,
                "summary_badge": "空槽待命",
                "items": [],
            }));
            continue;
        }
        occupied_count += 1;

        let mut account_collisions: Vec<String> = Vec::new();
        let mut shared_native_notes: Vec<String> = Vec::new();
        for (other_idx, other) in facts_list.iter().enumerate() {
            if other_idx == idx || !other.occupied {
                continue;
            }
            if is_same_openai_identity(
                f.account_id.as_deref(),
                f.organization_id.as_deref(),
                f.user_id.as_deref(),
                f.email.as_deref(),
                other.account_id.as_deref(),
                other.organization_id.as_deref(),
                other.user_id.as_deref(),
                other.email.as_deref(),
            ) {
                account_collisions.push(format!(
                    "与槽位 {} 重复存了同一账号/工作区",
                    other.slot
                ));
            }
            if let (Some(a), Some(b)) = (f.inst_id.as_deref(), other.inst_id.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!(
                        "installation_id 与槽位 {} 相同",
                        other.slot
                    ));
                }
            }
            if let (Some(a), Some(b)) = (f.exec_id.as_deref(), other.exec_id.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!(
                        "executor_id 与槽位 {} 相同",
                        other.slot
                    ));
                }
            }
            if let (Some(a), Some(b)) = (f.rc_id.as_deref(), other.rc_id.as_deref()) {
                if a == b {
                    shared_native_notes.push(format!(
                        "remote_control_id 与槽位 {} 相同",
                        other.slot
                    ));
                }
            }
        }

        let (fp_status, fp_detail) = if !account_collisions.is_empty() {
            ("fail", account_collisions.join("；"))
        } else if !shared_native_notes.is_empty() {
            (
                "ok",
                format!(
                    "账号唯一 · 监督模式保留原生标识未修改（{}）",
                    shared_native_notes.join("；")
                ),
            )
        } else {
            let inst_short = f
                .inst_id
                .as_deref()
                .and_then(short_device_id)
                .unwrap_or_else(|| "原生待创建".into());
            (
                "ok",
                format!("账号唯一 · 原生 installation_id=#{inst_short}（监督模式未修改）"),
            )
        };

        let mut slot_status = "ok";
        for st_part in [f.vault_status, f.auth_status, fp_status, f.workspace_status] {
            slot_status = worst_audit_status(slot_status, st_part);
        }
        if slot_status == "fail" {
            overall_failed = true;
        } else {
            healthy_count += 1;
        }
        let summary_badge = match slot_status {
            "ok" => "资料完整 · 原生标识未修改",
            "warn" => {
                if !f.has_bundle {
                    "待保存入槽"
                } else {
                    "基本可用 · 含提示项"
                }
            }
            _ => "自检发现异常",
        };

        slot_audits.push(json!({
            "slot": f.slot,
            "occupied": true,
            "is_current": f.is_current,
            "status": slot_status,
            "account_label": f.account_label,
            "plan_type": f.plan_type,
            "summary_badge": summary_badge,
            "items": [
                { "label": "加密胶囊与清单", "status": f.vault_status, "value": f.vault_detail },
                { "label": "双端登录凭据", "status": f.auth_status, "value": f.auth_detail },
                { "label": "跨槽身份与原生标识观测", "status": fp_status, "value": fp_detail },
                { "label": "会话历史隔离桶", "status": f.workspace_status, "value": f.workspace_detail },
            ],
        }));
    }

    let summary = if occupied_count == 0 {
        "当前 A–D 四槽均为空槽待命。".into()
    } else if overall_failed {
        format!(
            "已核验 {occupied_count} 个卡槽，发现 {} 个槽位存在凭据残缺或重复账号。",
            occupied_count.saturating_sub(healthy_count)
        )
    } else {
        format!(
            "已核验 {occupied_count} 个已用卡槽：加密胶囊无损、OAuth 刷新令牌完整、账号唯一（监督模式保留原生标识未修改）。"
        )
    };

    (!overall_failed, summary, slot_audits)
}

/// Comprehensive 6-dimension health inspection + A–D per-slot deep integrity self-check
/// (`account check --product claude|chatgpt`) powering the Cockpit check drawer.
pub fn check_product_health<R: ReadRunner>(
    store: &StateStore,
    _runner: &R,
    product: &str,
) -> Result<Value> {
    let config = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .unwrap_or_else(|_| Config::default_for_new_install());
    let is_openai = product == "chatgpt" || product == "openai";
    let family = if is_openai { "openai" } else { "claude" };
    let provider = if is_openai {
        Provider::Chatgpt
    } else {
        Provider::Claude
    };
    let sup_frame = store
        .read_json(&store.paths.watch().join("state/channel-supervision.json"), Value::Null)
        .unwrap_or(Value::Null);
    let fam_frame = &sup_frame["families"][family];
    let pf_ready = fam_frame["coverage_scope"]["server_identity_verified"] == Value::Bool(true)
        && fam_frame["coverage_scope"]["gateway_endpoint_protection_verified"] == Value::Bool(true);
    let pf_utun = fam_frame["upstream_endpoint"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("待挂载");

    let ip_action = config.close_action("egress_ip_changed", provider);
    let cn_action = config.close_action("egress_country_cn", provider);

    let mut checks = Vec::new();
    let (slot_audit_passed, slot_audit_summary, slot_audits);

    if is_openai {
        (slot_audit_passed, slot_audit_summary, slot_audits) = audit_chatgpt_slots(store);
        let codex_dir = active_codex_dir(store);
        let active = inspect_codex_auth(store, &codex_dir);
        let bundle_state = read_bundle_state(store);
        let mut check_slots = discover_stored_chatgpt_slots(store);
        for sl in Slot::ALL {
            if !check_slots.contains(&sl) {
                check_slots.push(sl);
            }
        }
        check_slots.sort_unstable();
        let slot_ids: Vec<(&'static str, Option<String>)> = check_slots
            .into_iter()
            .map(|s| {
                (
                    s.label(),
                    read_bundle_metadata(store, s).and_then(|m| m.device_id_short),
                )
            })
            .collect();

        // 1. Credential & Refresh Token Health
        let cred_ok = active.login_state == "logged_in"
            && !active.token_expired
            && active.auth_mode.as_deref() == Some("chatgpt")
            && active.has_refresh_token;
        let cred_status = if !slot_audit_passed {
            "fail"
        } else if active.token_expired {
            "warn"
        } else if cred_ok {
            "ok"
        } else if active.login_state == "logged_in" {
            "warn"
        } else {
            "idle"
        };
        checks.push(json!({
            "id": "credential_health",
            "title": "Token 轮换与多槽资料完整性",
            "status": cred_status,
            "summary": if !slot_audit_passed { "槽位资料异常" } else if active.token_expired { "令牌已失效 · 需重登" } else if cred_ok { "正常 · 胶囊无损" } else if active.login_state == "logged_in" { "缺少刷新令牌" } else { "未登录" },
            "detail": format!(
                "auth_mode={} · refresh_token={} · {}",
                active.auth_mode.as_deref().unwrap_or("未设置"),
                if active.token_expired { "已失效(401 需重新登录)" } else if active.has_refresh_token { "有效" } else { "未检出" },
                slot_audit_summary
            )
        }));

        // 2. Desktop & CLI Sync
        let desktop_cookies_present = active_codex_app_support_dir(store)
            .join("Default/Cookies")
            .is_file()
            || active_codex_app_support_dir(store).join("Cookies").is_file();
        let sync_ok = active.login_state != "logged_in" || desktop_cookies_present;
        checks.push(json!({
            "id": "desktop_cli_sync",
            "title": "Desktop 与 Codex CLI 同步",
            "status": if sync_ok { "ok" } else { "warn" },
            "summary": if sync_ok { "双端一致" } else { "仅 CLI 登录" },
            "detail": format!(
                "当前活跃槽位：{} · 账号：{}",
                bundle_state.active_slot.as_deref().unwrap_or("默认原位"),
                active.email.as_deref().unwrap_or("未登录")
            )
        }));

        let slots_summary = slot_ids
            .iter()
            .map(|(sl, id)| format!("{sl}=#{}", id.as_deref().unwrap_or("未存档")))
            .collect::<Vec<_>>()
            .join(" · ");
        let any_fp_fail = slot_audits.iter().any(|sa| {
            sa.get("items")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|it| {
                        it.get("label") == Some(&json!("跨槽身份与原生标识观测"))
                            && it.get("status") == Some(&json!("fail"))
                    })
                })
        });
        checks.push(json!({
            "id": "device_id_isolation",
            "title": "动态多槽账号防重与原生标识观测",
            "status": if !any_fp_fail { "ok" } else { "fail" },
            "summary": if !any_fp_fail { "账号唯一 · 原生保留" } else { "发现跨槽重号" },
            "detail": format!(
                "当前 installation_id=#{}（只读保留不伪造） · {}",
                active.device_id_short.as_deref().unwrap_or("待生成"),
                slots_summary
            )
        }));
    } else {
        (slot_audit_passed, slot_audit_summary, slot_audits) = audit_claude_slots(store);
        let active_dir = store.paths.active();
        let active = inspect_claude_profile(store, &active_dir);
        let acct_store = AccountStore::new(store.clone(), ReadOnlyCheckOs);
        let st = acct_store.status().ok();
        let cur_slot = st.as_ref().and_then(|s| s.current.clone());
        let dev_cur = read_device_id_short(store, &active_dir.join("ant-did"));
        let mut claude_slots: Vec<&'static str> =
            agent_watch_core::account::ACCOUNT_SLOTS.to_vec();
        for sl in acct_store.stored_slot_ids() {
            if !claude_slots.contains(&sl) {
                claude_slots.push(sl);
            }
        }
        claude_slots = agent_watch_core::account::sorted_unique_slot_labels(claude_slots);
        let slot_devs: Vec<(&'static str, Option<String>)> = claude_slots
            .into_iter()
            .map(|sl| {
                let dev = st
                    .as_ref()
                    .and_then(|s| s.accounts.iter().find(|a| a.id == sl))
                    .and_then(|a| a.device_id_short.clone());
                (sl, dev)
            })
            .collect();

        // 1. Credential, Capsule Integrity & OAuth Cache Health
        let cred_ok = active.login_state == "logged_in";
        let cred_status = if !slot_audit_passed {
            "fail"
        } else if cred_ok {
            "ok"
        } else {
            "idle"
        };
        checks.push(json!({
            "id": "credential_health",
            "title": "多槽胶囊完整性与会话凭证",
            "status": cred_status,
            "summary": if !slot_audit_passed { "槽位自检异常" } else if cred_ok { "正常 · 胶囊无损" } else { "未登录" },
            "detail": slot_audit_summary.clone()
        }));

        // 2. Same-Slot Desktop ↔ Claude Code CLI UUID Sync, Keychain Probe & PATH Priority
        let effective_slot = cur_slot.clone().unwrap_or_else(|| "A".into());
        let active_slot_cli = crate::accounts::inspect_claude_slot_cli(
            store,
            &effective_slot,
            acct_store.read_slot_cli_snapshot(&effective_slot).as_ref(),
        );
        let mismatch_slots: Vec<String> = st
            .as_ref()
            .map(|s| {
                s.accounts
                    .iter()
                    .filter(|a| a.cli_sync_state == "mismatch")
                    .map(|a| a.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        let path_warning = inspect_claude_cli_path_shadowing(&store.paths.home);
        let (sync_status, sync_summary) = if !mismatch_slots.is_empty() {
            (
                "fail",
                format!("槽位 {} 双端异号拦截", mismatch_slots.join("/")),
            )
        } else if path_warning.is_some() {
            ("warn", "PATH 存在裸二进制抢占".to_string())
        } else if active.login_state == "logged_in" && active_slot_cli.has_token {
            ("ok", "双端同号 · 令牌就绪".to_string())
        } else if active.login_state == "logged_in" && active_slot_cli.logged_in {
            ("ok", "身份已对齐 · CLI 待登令牌".to_string())
        } else if active.login_state == "logged_in" {
            ("ok", "桌面已绑 · CLI 待登录".to_string())
        } else {
            ("ok", "四槽对称隔离就绪".to_string())
        };
        let path_note = path_warning.unwrap_or_else(|| {
            "A–D 四槽全对称分桶（钥匙串零弹窗核验 · 默认 ~/.claude 已脱敏）".to_string()
        });
        let cli_status_label = if active_slot_cli.has_token {
            active_slot_cli.email.as_deref().unwrap_or("令牌已就绪")
        } else if active_slot_cli.logged_in {
            "身份已记录（缺钥匙串令牌）"
        } else {
            "待登录"
        };
        checks.push(json!({
            "id": "desktop_cli_sync",
            "title": "同槽 Desktop ↔ CLI 强一致与钥匙串核验",
            "status": sync_status,
            "summary": sync_summary,
            "detail": format!(
                "当前槽位：{} · Desktop={} · 本槽 CLI={} · {}",
                cur_slot.as_deref().unwrap_or("A（默认对称桶）"),
                active.email.as_deref().unwrap_or("未登录"),
                cli_status_label,
                path_note
            )
        }));

        let any_fp_fail = slot_audits.iter().any(|sa| {
            sa.get("items")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|it| {
                        it.get("label") == Some(&json!("跨槽身份与原生标识观测"))
                            && it.get("status") == Some(&json!("fail"))
                    })
                })
        });
        let slots_summary = slot_devs
            .iter()
            .map(|(sl, d)| format!("{sl}=#{}", d.as_deref().unwrap_or("未存档")))
            .collect::<Vec<_>>()
            .join(" · ");
        checks.push(json!({
            "id": "device_id_isolation",
            "title": "A–D 四槽账号隔离与原生标识观测",
            "status": if !any_fp_fail { "ok" } else { "fail" },
            "summary": if !any_fp_fail { "账号唯一 · 原生保留" } else { "发现跨槽重号" },
            "detail": format!(
                "当前 ant-did=#{}（只读保留不伪造） · {}",
                dev_cur.as_deref().unwrap_or("待生成"),
                slots_summary
            )
        }));
    }

    // 4. Seatbelt Kernel Gateway, Vault File-Deny & Child Binary Allowlist
    let prod_key = if is_openai { "chatgpt" } else { "claude" };
        let bound_parts: Vec<String> =
            crate::slot_passport_store::list_bound_slot_passports(store, prod_key)
                .into_iter()
                .map(|(sl, p)| format!("{sl}({})", p.bound_country))
                .collect();
    let bound_slots_desc = if bound_parts.is_empty() {
        "可在卡槽绑定专属 IP 与同城同运营商防瞬移".into()
    } else {
        format!("{} 专属环境已锁", bound_parts.join(" / "))
    };
    checks.push(json!({
        "id": "sandbox_gateway",
        "title": "XNU 内核 PF 双锚点与 Root 保险箱托管",
        "status": if pf_ready { "ok" } else { "fail" },
        "summary": if pf_ready { "已挂载 · 非活跃槽已封存" } else { "待挂载" },
        "detail": format!(
            "主隧道 {} · 000.watchpanel.cutoff 瞬断闸门 + 005.watchpanel.nic 网卡硬锁 · {}",
            pf_utun, bound_slots_desc
        )
    }));

    checks.push(json!({
        "id": "dock_auto_adopt",
        "title": "Dock 原版图标与终端 100% 原生无沙箱覆盖",
        "status": if pf_ready { "ok" } else { "warn" },
        "summary": if pf_ready { "全路径原生受控" } else { "等待内核锚点挂载" },
        "detail": "直接点击 Dock 原版图标或在任意终端运行 CLI 均由 XNU 内核 PF 双锚点自动覆盖，无需沙箱包装或重塞重启"
    }));

    // 6. Cutoff Enforcement & Rule Coverage
    let domain_count = if is_openai {
        OPENAI_RULE_DOMAINS.len()
    } else {
        RULE_DOMAINS.len()
    };
    let is_strict_force = ip_action == "force" && cn_action == "force";
    let cutoff_desc = if is_strict_force {
        "立即强杀 (SIGKILL)"
    } else if ip_action == "close" || cn_action == "close" {
        "正常关闭 (SIGTERM · 可在配置切换强杀)"
    } else {
        "仅网关断流提醒"
    };
    checks.push(json!({
        "id": "cutoff_policy",
        "title": "异常断流与分流规则覆盖",
        "status": if is_strict_force { "ok" } else { "warn" },
        "summary": cutoff_desc,
        "detail": format!(
            "网关毫秒级断 socket + {} · 专属分流规则 {} 个核心域名",
            cutoff_desc, domain_count
        )
    }));

    let _ = sha256;
    Ok(json!({
        "status": "ok",
        "product": if is_openai { "chatgpt" } else { "claude" },
        "checked_at": crate::native::now(),
        "checks": checks,
        "slot_audit_passed": slot_audit_passed,
        "slot_audit_summary": slot_audit_summary,
        "slot_audits": slot_audits,
    }))
}

/// Real live-credential identity observer for `UnifiedSlotEngine` (R36, R38, R39).
/// Inspects actual `~/.codex/auth.json` credentials on disk against all archived slot bundles.
pub(crate) fn observe_live_chatgpt_identity_for_engine(
    store: &StateStore,
) -> crate::account_engine::LiveAccountObservation {
    let codex_dir = active_codex_dir(store);
    let auth_path = codex_dir.join("auth.json");
    let file_is_present = match fs::symlink_metadata(&auth_path) {
        Ok(meta) if meta.file_type().is_file() => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        _ => return crate::account_engine::LiveAccountObservation::Unreadable {
            reason: "codex_auth_json_unreadable".into(),
        },
    };
    let live = inspect_codex_auth(store, &codex_dir);
    if file_is_present && live.login_state != "logged_in" {
        return crate::account_engine::LiveAccountObservation::Unreadable {
            reason: "codex_auth_json_not_a_verified_account_login".into(),
        };
    }
    if live.login_state == "logged_in" {
        let mut matches = discover_stored_chatgpt_slots(store).into_iter()
            .filter_map(|slot| read_bundle_metadata(store, slot).map(|meta| (slot, meta)))
            .filter(|(_, meta)| is_same_openai_meta_vs_live(meta, &live));
        let unique_match = matches.next().filter(|_| matches.next().is_none());
        let matched_slot = unique_match.as_ref().map(|(slot, _)| slot.label().to_owned());
        let matched_archive_id = unique_match.and_then(|(slot, meta)| {
            crate::account_engine::UnifiedSlotEngine::lookup_committed_archive_slot_readonly(
                store, "chatgpt", slot.label(),
            ).ok().flatten().filter(|entry| {
                agent_watch_core::account::is_same_account_identity(
                    entry.account_uid.as_deref(), entry.email.as_deref(),
                    meta.user_id.as_deref(), meta.email.as_deref(),
                )
            }).map(|entry| entry.archive_id)
        });
        let Some(identity) = live.user_id.as_ref().or(live.email.as_ref()).or(live.account_id.as_ref()) else {
            return crate::account_engine::LiveAccountObservation::Unreadable {
                reason: "codex_live_account_identity_missing".into(),
            };
        };
        let identity = sha256(serde_json::to_string(&(
            identity, &live.account_id, &live.organization_id
        )).unwrap_or_default().as_bytes());
        return crate::account_engine::LiveAccountObservation::SignedIn {
            identity,
            matched_slot,
            matched_archive_id,
        };
    }
    crate::account_engine::LiveAccountObservation::SignedOut
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;

    fn make_fake_jwt(payload: &Value) -> String {
        fn b64url(bytes: &[u8]) -> String {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::new();
            let mut i = 0;
            while i < bytes.len() {
                let b0 = bytes[i];
                let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
                out.push(ALPHABET[(b0 >> 2) as usize] as char);
                out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                if i + 1 < bytes.len() {
                    out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                }
                if i + 2 < bytes.len() {
                    out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
                }
                i += 3;
            }
            out
        }
        let header = b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let body = b64url(&serde_json::to_vec(payload).unwrap());
        format!("{header}.{body}.signature")
    }

    #[test]
    fn offline_jwt_extracts_email_and_plan_and_bundle_swap_auto_writes_back_and_isolates_device_ids() {
        let root = std::env::temp_dir().join(format!("cw-gpt-bundle-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let codex = store.paths.home.join(".codex");
        fs::create_dir_all(codex.join("sessions")).unwrap();
        fs::write(codex.join("sessions/keep.jsonl"), "shared history").unwrap();
        fs::write(codex.join("installation_id"), "11111111-2222-3333-4444-555555555555\n").unwrap();

        // Simulate Electron `Application Support/Codex` with Slot A's `IndexedDB` (`stableID`),
        // `DIPS`, and an HTTP `Cache` ETag file that MUST NOT leak to Slot B!
        let app_sup = store.paths.home.join("Library/Application Support/Codex");
        fs::create_dir_all(app_sup.join("Default/IndexedDB/https_chatgpt.com_0.indexeddb.leveldb")).unwrap();
        fs::create_dir_all(app_sup.join("Default/Cache")).unwrap();
        fs::write(
            app_sup.join("Default/IndexedDB/https_chatgpt.com_0.indexeddb.leveldb/0001.ldb"),
            "statsig_stable_id_slot_A",
        )
        .unwrap();
        fs::write(app_sup.join("Default/DIPS"), "dips_slot_A").unwrap();
        fs::write(app_sup.join("Default/Cache/etag_entry"), "etag_slot_A").unwrap();
        fs::write(
            app_sup.join(".codex-tpp-local-executor-installation-id"),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
        )
        .unwrap();

        let jwt_a = make_fake_jwt(&json!({
            "email": "alpha@example.com",
            "name": "Alpha",
            "https://api.openai.com/auth": { "chatgpt_plan_type": "pro" }
        }));
        fs::write(
            codex.join("auth.json"),
            serde_json::to_vec(&json!({
                "auth_mode": "chatgpt",
                "last_refresh": "2026-11-30T10:00:00Z",
                "tokens": {
                    "id_token": jwt_a,
                    "access_token": "acc_v1",
                    "refresh_token": "rt_v1",
                    "account_id": "acct_alpha"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let reading = inspect_codex_auth(&store, &codex);
        assert_eq!(reading.login_state, "logged_in");
        assert_eq!(reading.email.as_deref(), Some("alpha@example.com"));
        assert_eq!(reading.plan_type.as_deref(), Some("Pro"));
        assert_eq!(reading.device_id_short.as_deref(), Some("11111111"));
        assert!(reading.has_refresh_token);

        // Save to Slot A
        let saved_a = save_chatgpt_bundle(&store, Slot::A, None).unwrap();
        assert_eq!(saved_a["saved"], true);
        assert_eq!(saved_a["plan_type"], "Pro");

        // Simulate token rotation while using Slot A (`rt_v1` -> `rt_v2_rotated`)
        fs::write(
            codex.join("auth.json"),
            serde_json::to_vec(&json!({
                "auth_mode": "chatgpt",
                "tokens": {
                    "id_token": jwt_a,
                    "access_token": "acc_v2",
                    "refresh_token": "rt_v2_rotated"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Switch to empty Slot B (fresh login): must auto-write-back `rt_v2_rotated` AND Slot A's
        // `sessions/` to A's isolated workspace, wipe `sessions/` from active `~/.codex` so zero
        // Slot A session UUIDs / encrypted_content leak to Slot B, clear active `auth.json`, wipe
        // Slot A's `IndexedDB`, `DIPS`, and HTTP ETag `Cache/`, and mint distinct device IDs!
        let sw_b = switch_chatgpt_bundle_files(&store, Slot::B).unwrap();
        assert_eq!(sw_b["fresh_login"], true);
        assert!(!codex.join("auth.json").exists());
        assert!(!app_sup.join("Default/IndexedDB").exists(), "Slot A IndexedDB must be wiped on switch to B");
        assert!(!app_sup.join("Default/DIPS").exists(), "Slot A DIPS must be wiped on switch to B");
        assert!(!app_sup.join("Default/Cache").exists(), "HTTP ETag Cache must be purged on switch");
        assert!(
            !codex.join("sessions/keep.jsonl").exists(),
            "Slot A sessions must be physically isolated from Slot B"
        );
        assert!(
            read_device_id_short(&store, &codex.join("installation_id")).is_none(),
            "empty fresh-login slot must clear outgoing slot installation_id so Codex generates a clean per-slot ID"
        );
        assert!(
            !app_sup.join(".codex-tpp-local-executor-installation-id").exists(),
            "empty fresh-login slot must clear outgoing slot executor installation_id"
        );

        // Switch back to Slot A: must restore rotated `rt_v2_rotated`, original `11111111` device ID,
        // original executor ID, Slot A's isolated `sessions/keep.jsonl`, AND `IndexedDB` + `DIPS`!
        let sw_a = switch_chatgpt_bundle_files(&store, Slot::A).unwrap();
        assert_eq!(sw_a["fresh_login"], false);
        assert_eq!(
            fs::read_to_string(codex.join("sessions/keep.jsonl")).unwrap(),
            "shared history",
            "Slot A sessions must be restored intact when switching back to Slot A"
        );
        let restored: Value = serde_json::from_slice(&fs::read(codex.join("auth.json")).unwrap()).unwrap();
        assert_eq!(restored["tokens"]["refresh_token"], "rt_v2_rotated");
        assert_eq!(
            read_device_id_short(&store, &codex.join("installation_id")).as_deref(),
            Some("11111111")
        );
        assert_eq!(
            fs::read_to_string(app_sup.join("Default/IndexedDB/https_chatgpt.com_0.indexeddb.leveldb/0001.ldb")).unwrap(),
            "statsig_stable_id_slot_A"
        );
        assert_eq!(fs::read_to_string(app_sup.join("Default/DIPS")).unwrap(), "dips_slot_A");
        assert_eq!(
            fs::read_to_string(app_sup.join(".codex-tpp-local-executor-installation-id")).unwrap().trim(),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        );

        // Verify zero plaintext directory `Claude Watch Accounts` and zero plaintext email/tokens in encrypted blobs!
        assert!(
            !store
                .paths
                .home
                .join("Library/Application Support/Claude Watch Accounts")
                .exists(),
            "legacy plaintext directory name must never be created"
        );
        for entry in fs::read_dir(crate::encrypted_vault::blobs_dir(&store)).unwrap() {
            let raw = fs::read(entry.unwrap().path()).unwrap();
            assert!(!raw.windows(b"alpha@example.com".len()).any(|w| w == b"alpha@example.com"));
            assert!(!raw.windows(b"rt_v2_rotated".len()).any(|w| w == b"rt_v2_rotated"));
            assert!(!raw.windows(b"statsig_stable_id_slot_A".len()).any(|w| w == b"statsig_stable_id_slot_A"));
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn codex_slot_switch_isolates_sqlite_global_state_scrubs_external_cookies_statsig_and_honors_locks() {
        let root = std::env::temp_dir().join(format!("cw-gpt-iso-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let codex = store.paths.home.join(".codex");
        fs::create_dir_all(codex.join("sessions/2026/12/07")).unwrap();
        fs::create_dir_all(codex.join("archived_sessions")).unwrap();
        fs::create_dir_all(codex.join("cache")).unwrap();

        // Static shared config vs Slot A runtime state & SQLite databases
        fs::write(codex.join("AGENTS.md"), "# Shared Repo Rules").unwrap();
        fs::write(codex.join("config.toml"), "model = \"gpt-5\"\n").unwrap();
        fs::write(
            codex.join("sessions/2026/12/07/rollout-a.jsonl"),
            r#"{"payload":{"creator_account_id":"acct_alpha","encrypted_content":"cipher_a"}}"#,
        )
        .unwrap();
        fs::write(codex.join("history.jsonl"), r#"{"session_id":"sess-a"}"#).unwrap();
        fs::write(codex.join("state_5.sqlite"), b"sqlite-slot-a-threads").unwrap();
        fs::write(codex.join("thread_history_1.sqlite"), b"sqlite-slot-a-items").unwrap();
        fs::write(codex.join("logs_2.sqlite"), b"ephemeral-70mb-debug-log").unwrap();
        fs::write(codex.join("cache/model_etag.json"), b"etag-a").unwrap();
        fs::write(
            codex.join(".codex-global-state.json"),
            serde_json::to_vec(&json!({
                "electron-local-remote-control-installation-id": "rc-id-same",
                "electron-owner-atoms:alpha": true
            }))
            .unwrap(),
        )
        .unwrap();

        // Seed external macOS HTTPStorages & Preferences residue
        let http_dir = store.paths.home.join("Library/HTTPStorages");
        let prefs_dir = store.paths.home.join("Library/Preferences");
        fs::create_dir_all(&http_dir).unwrap();
        fs::create_dir_all(&prefs_dir).unwrap();
        fs::write(http_dir.join("com.openai.codex.binarycookies"), b"cf_bm_a").unwrap();
        fs::write(
            prefs_dir.join("com.openai.chat.RemoteFeatureFlags.11111111-2222-3333-4444-555555555555.plist"),
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict/></plist>",
        )
        .unwrap();
        fs::write(
            prefs_dir.join("com.openai.sky.CUAService.cli.plist"),
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>com.Statsig.InternalStore.stableIDKey</key><string>stable-a</string><key>KeepKey</key><string>ok</string></dict></plist>",
        )
        .unwrap();

        let jwt_a = make_fake_jwt(&json!({
            "email": "alpha@example.com",
            "https://api.openai.com/auth": { "chatgpt_plan_type": "plus" }
        }));
        fs::write(
            codex.join("auth.json"),
            serde_json::to_vec(&json!({
                "auth_mode": "chatgpt",
                "tokens": { "id_token": jwt_a, "access_token": "acc_a", "refresh_token": "rt_a" }
            }))
            .unwrap(),
        )
        .unwrap();

        // Active external `.cockpit-profile-mutation-locks` file must block concurrent mutation
        let ext_lock_dir = codex.join(".cockpit-profile-mutation-locks");
        fs::create_dir_all(&ext_lock_dir).unwrap();
        fs::write(ext_lock_dir.join("active.lock"), b"locked").unwrap();
        assert_eq!(
            save_chatgpt_bundle(&store, Slot::A, None).unwrap_err().code,
            "external_codex_switcher_locked"
        );
        fs::remove_file(ext_lock_dir.join("active.lock")).unwrap();

        // Save Slot A and switch to empty Slot B
        save_chatgpt_bundle(&store, Slot::A, None).unwrap();
        let sw_b = switch_chatgpt_bundle_files(&store, Slot::B).unwrap();
        assert_eq!(sw_b["fresh_login"], true);

        // Slot B must see ZERO Slot A sessions, SQLite DBs, global state, logs, HTTPStorages, or Statsig IDs!
        assert!(!codex.join("sessions").exists());
        assert!(!codex.join("history.jsonl").exists());
        assert!(!codex.join("state_5.sqlite").exists());
        assert!(!codex.join("thread_history_1.sqlite").exists());
        assert!(!codex.join(".codex-global-state.json").exists());
        assert!(!codex.join("logs_2.sqlite").exists());
        assert!(!codex.join("cache").exists());
        // Static user config remains untouched
        assert_eq!(fs::read_to_string(codex.join("AGENTS.md")).unwrap(), "# Shared Repo Rules");
        assert_eq!(fs::read_to_string(codex.join("config.toml")).unwrap(), "model = \"gpt-5\"\n");
        // External traces scrubbed
        assert!(!http_dir.join("com.openai.codex.binarycookies").exists());
        assert!(!prefs_dir
            .join("com.openai.chat.RemoteFeatureFlags.11111111-2222-3333-4444-555555555555.plist")
            .exists());
        let scrubbed_plist = fs::read_to_string(prefs_dir.join("com.openai.sky.CUAService.cli.plist")).unwrap();
        assert!(!scrubbed_plist.contains("stableIDKey"), "{scrubbed_plist}");
        assert!(scrubbed_plist.contains("KeepKey"), "{scrubbed_plist}");

        // Switch back to Slot A: Slot A's sessions, `state_5.sqlite`, `thread_history_1.sqlite`,
        // `history.jsonl`, and `.codex-global-state.json` restore bit-for-bit!
        switch_chatgpt_bundle_files(&store, Slot::A).unwrap();
        assert!(codex.join("sessions/2026/12/07/rollout-a.jsonl").is_file());
        assert_eq!(fs::read(codex.join("state_5.sqlite")).unwrap(), b"sqlite-slot-a-threads");
        assert_eq!(
            fs::read(codex.join("thread_history_1.sqlite")).unwrap(),
            b"sqlite-slot-a-items"
        );
        assert!(codex.join(".codex-global-state.json").is_file());

        // Unbinding active Slot A through the unified slot transaction engine preserves live
        // `~/.codex/auth.json` & sessions untouched, retires archived capsule + `slot_passport`,
        // and detaches `active_slot`.
        struct NoopReadRunner;
        impl crate::commands::ReadRunner for NoopReadRunner {
            fn run(
                &self,
                _command: crate::commands::ReadCommand,
                _input: &[u8],
                _timeout: std::time::Duration,
                _max_stdout: usize,
            ) -> Result<crate::commands::Output> {
                Ok(crate::commands::Output {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            }
        }
        let arc_a = crate::account_engine::UnifiedSlotEngine::record_slot_commit(
            &store,
            "chatgpt",
            "A",
            Some("alpha@example.com"),
            Some("alpha@example.com"),
            Some("Plus"),
            true,
        )
        .unwrap();
        crate::slot_passport_store::bind_slot_passport(
            &store,
            "chatgpt",
            "A",
            &json!({
                "expected_archive_id": arc_a.archive_id,
                "expected_archive_revision": arc_a.revision,
                "expected_environment_revision": 0,
                "bound_ip": "106.154.12.34",
                "bound_country": "JP",
                "ip_policy": "exact_ip"
            }),
        )
        .unwrap();
        let confirm_a =
            crate::account_engine::UnifiedSlotEngine::prepare_destructive_confirmation(
                &store,
                &NoopReadRunner,
                "chatgpt",
                Some("A"),
                "unbind_archive",
                "archive_only",
            )
            .unwrap();
        let unb_a = crate::account_engine::UnifiedSlotEngine::unbind_slot_with_confirmation(
            &store,
            &NoopReadRunner,
            "chatgpt",
            "A",
            false,
            &confirm_a,
        )
        .unwrap();
        assert_eq!(unb_a["status"], "ok");
        assert_eq!(unb_a["preserved_active_login"], true);
        assert_eq!(unb_a["passport_removed"], true);
        assert!(!has_saved_bundle(&store, Slot::A));
        assert!(read_bundle_state(&store).active_slot.is_none());
        assert!(crate::slot_passport_store::read_slot_passport(&store, "chatgpt", "A").is_none());
        // Live session & auth files MUST remain 100% intact!
        assert!(codex.join("auth.json").is_file());
        assert!(codex.join("sessions/2026/12/07/rollout-a.jsonl").is_file());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn inspect_codex_auth_detects_expired_jwt_with_invalid_refresh_token_log_and_clears_on_relogin() {
        let root = std::env::temp_dir().join(format!("cw-gpt-exp-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let codex = store.paths.home.join(".codex");
        fs::create_dir_all(&codex).unwrap();

        let expired_jwt = make_fake_jwt(&json!({
            "email": "expired@example.com",
            "exp": 1_700_000_000_i64,
            "https://api.openai.com/auth": { "chatgpt_plan_type": "free" }
        }));
        fs::write(
            codex.join("auth.json"),
            serde_json::to_vec(&json!({
                "auth_mode": "chatgpt",
                "tokens": { "id_token": expired_jwt, "access_token": expired_jwt, "refresh_token": "rt_dead" }
            }))
            .unwrap(),
        )
        .unwrap();

        // Without a newer SQLite failure log, an expired access_token alone is still considered refreshable
        let r0 = inspect_codex_auth(&store, &codex);
        assert_eq!(r0.login_state, "logged_in");
        assert!(!r0.token_expired);

        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut fake_sqlite = Vec::from(&b"SQLite format 3\0"[..]);
        fake_sqlite.extend_from_slice(&[0u8; 64]);
        fake_sqlite.extend_from_slice(b"auth: Failed to refresh token: Your access token could not be refreshed.");
        fs::write(codex.join("logs_2.sqlite"), &fake_sqlite).unwrap();

        let r1 = inspect_codex_auth(&store, &codex);
        assert_eq!(r1.login_state, "logged_in");
        assert!(r1.token_expired, "newer invalid_refresh_token SQLite entry must flag token_expired");

        // Re-login writes a fresh future `exp` JWT -> immediately clears `token_expired`
        let fresh_exp = (crate::native::now() as i64) + 3600;
        let fresh_jwt = make_fake_jwt(&json!({
            "email": "expired@example.com",
            "exp": fresh_exp,
            "https://api.openai.com/auth": { "chatgpt_plan_type": "free" }
        }));
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(
            codex.join("auth.json"),
            serde_json::to_vec(&json!({
                "auth_mode": "chatgpt",
                "tokens": { "id_token": fresh_jwt, "access_token": fresh_jwt, "refresh_token": "rt_fresh" }
            }))
            .unwrap(),
        )
        .unwrap();

        let r2 = inspect_codex_auth(&store, &codex);
        assert_eq!(r2.login_state, "logged_in");
        assert!(!r2.token_expired, "fresh login JWT must clear token_expired immediately");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn import_chatgpt_auth_json_supports_canonical_and_flat_json_without_overwriting_occupied_slots() {
        let root = std::env::temp_dir().join(format!("cw-gpt-import-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let codex = store.paths.home.join(".codex");
        fs::create_dir_all(&codex).unwrap();

        // Occupy Slot A with an active local account
        let jwt_a = make_fake_jwt(&json!({
            "email": "active_a@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-a",
                "chatgpt_plan_type": "plus"
            }
        }));
        fs::write(
            codex.join("auth.json"),
            serde_json::to_vec(&json!({
                "auth_mode": "chatgpt",
                "tokens": { "id_token": jwt_a, "access_token": jwt_a, "refresh_token": "rt_slot_a", "account_id": "acct-a" }
            }))
            .unwrap(),
        )
        .unwrap();
        save_chatgpt_bundle(&store, Slot::A, None).unwrap();

        // 1. Even if caller passes preferred_slot = Slot::A, import must never overwrite Slot A -> lands in Slot B!
        let jwt_b = make_fake_jwt(&json!({
            "email": "imported_b@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-b",
                "chatgpt_plan_type": "team"
            }
        }));
        let canonical_b = serde_json::to_string(&json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "id_token": jwt_b,
                "access_token": jwt_b,
                "refresh_token": "rt_slot_b",
                "account_id": "acct-b"
            }
        }))
        .unwrap();
        let res_b = import_chatgpt_auth_json(&store, Slot::A, &canonical_b, None).unwrap();
        assert_eq!(res_b["account"], "B");
        assert_eq!(res_b["plan_type"], "Team");
        assert_eq!(res_b["self_check_passed"], true);
        // Active slot remains A untouched!
        assert_eq!(read_bundle_state(&store).active_slot.as_deref(), Some("A"));

        // 2. Flat OAuth JSON format lands in Slot C with distinct installation_id
        let jwt_c = make_fake_jwt(&json!({
            "email": "flat_c@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-c",
                "chatgpt_plan_type": "pro"
            }
        }));
        let flat_c = serde_json::to_string(&json!({
            "id_token": jwt_c,
            "access_token": jwt_c,
            "refresh_token": "rt_slot_c",
            "account_id": "acct-c"
        }))
        .unwrap();
        let res_c = import_chatgpt_auth_json(&store, Slot::C, &flat_c, None).unwrap();
        assert_eq!(res_c["account"], "C");
        assert_eq!(res_c["plan_type"], "Pro");
        assert_ne!(res_b["device_id_short"], res_c["device_id_short"]);

        // 3. Re-importing duplicate account B is rejected cleanly
        let dup_err = import_chatgpt_auth_json(&store, Slot::D, &canonical_b, None).unwrap_err();
        assert_eq!(dup_err.code, "duplicate_account_across_slots");

        fs::remove_dir_all(root).unwrap();
    }
}

//! Authoritative Antigravity multi-account storage, silent credential observer,
//! per-account device fingerprint isolation, and three-client (`Antigravity` Desktop 2.x,
//! `Antigravity IDE`, and `Antigravity CLI (agy)`) Stage 1 → Stage 2 → Stage 3 switch engine.
//!
//! Architectural Guarantees:
//! 1. Stage 1 (`先检查环境`): Verifies host egress/environment gate and per-account
//!    `SlotEnvironmentPassport` BEFORE touching any running process, file, DB, or Keychain.
//! 2. Stage 2 (`再替换登录信息与独立指纹`): Auto-writes back rotated live tokens, then
//!    atomically publishes `state.vscdb`, `~/.gemini/*`, per-account `machineId` /
//!    `serviceMachineId`, and macOS Keychain (`service = "gemini"`), with full rollback on error.
//! 3. Stage 3 (`最后按所选客户端启动 / 热载`): Distinguishes `Antigravity` (`/Applications/Antigravity.app`),
//!    `Antigravity IDE` (`/Applications/Antigravity IDE.app`), and `Antigravity CLI (agy)`
//!    (supporting both shared CLI login and `0700` isolated `HOME`/`GEMINI_HOME` login).
//! 4. Zero Keychain popups in background polling: `status()` and `check()` inspect only
//!    disk mirrors (`~/.gemini/*` and `state.vscdb`) and never invoke `/usr/bin/security`.

use crate::{
    encrypted_vault, native,
    slot_passport_store::{
        migrate_slot_passport_key_unlocked, read_slot_passport_value,
    },
    storage::{sha256, StateStore},
};
use agent_watch_core::error::{CoreError, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

use super::antigravity_vscdb::{
    clear_vscdb_account_atomic, count_cockpit_importable_accounts,
    extract_email_from_user_status_b64, extract_oauth_info_from_topic_b64,
    extract_tier_from_load_code_assist_json, inject_vscdb_account_atomic, locate_cockpit_root,
    normalize_antigravity_tier_badge, read_cockpit_accounts_readonly, read_vscdb_items,
    restore_vscdb_backup, VscdbBackup,
    SERVICE_MACHINE_ID_KEY, UNIFIED_OAUTH_KEY, USER_STATUS_KEY,
};

const ANTIGRAVITY_VAULT_KEY: &str = "antigravity:vault-v1";
const KEYCHAIN_SERVICE: &str = "gemini";
const KEYCHAIN_LEGACY_USER: &str = "antigravity";
const KEYCHAIN_UNIFIED_USER: &str = "antigravity-unified";

const DESKTOP_FALLBACK_FILE: &str = "jetski-standalone-oauth-token";
const DESKTOP_UNIFIED_FILE: &str = "jetski-standalone-oauth-token-unified";
const DESKTOP_UNIFIED_SESSION_MARKER: &str = "antigravity-unified-session";
const DESKTOP_FILE_UNIFIED_SESSION_MARKER: &str = "jetski-standalone-oauth-token-unified-session";

pub(super) const CLI_TOKEN_FILE: &str = "antigravity-oauth-token";
pub(super) const CLI_UNIFIED_TOKEN_FILE: &str = "antigravity-oauth-token-unified";
const CLI_UNIFIED_SESSION_FILE: &str = "antigravity-oauth-token-unified-session";

const PERSONAL_OAUTH_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";
const CLOUD_OAUTH_CLIENT_ID: &str =
    "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com";
const DESKTOP_AICODE_SCOPE: &str = "https://www.googleapis.com/auth/aicode";
pub(super) const UNIFIED_FLEXIBLE_SCOPE: &str = "https://www.googleapis.com/auth/flexible-api";

pub const SHARED_CREDENTIAL_DENY_RELS: [&str; 10] = [
    "Library/Application Support/Antigravity",
    "Library/Application Support/Antigravity IDE",
    ".gemini/antigravity",
    ".gemini/jetski-standalone-oauth-token",
    ".gemini/jetski-standalone-oauth-token-unified",
    ".gemini/antigravity-unified-session",
    ".gemini/jetski-standalone-oauth-token-unified-session",
    ".gemini/antigravity-cli/antigravity-oauth-token",
    ".gemini/antigravity-cli/antigravity-oauth-token-unified",
    ".gemini/antigravity-cli/antigravity-oauth-token-unified-session",
];

const ISOLATED_CLI_UNSET_VARS: &[&str] = &[
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GCLOUD_PROJECT",
    "CLOUDSDK_CORE_PROJECT",
    "AGY_ADC_AUTH",
    "JETSKI_OAUTH_TOKEN",
    "ANTIGRAVITY_GEMINI_DIR",
    "ANTIGRAVITY_APP_DATA_DIR",
    "GOOGLE_GEMINI_BASE_URL",
    "CLOUD_CODE_URL",
];

fn agy_err(code: &str, msg: &str) -> CoreError {
    CoreError::new(code, msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntigravityClientKind {
    Desktop,
    Ide,
    Cli,
}

impl AntigravityClientKind {
    /// Accepts ONLY canonical `ClientId` normalized by `CatalogRegistry` at the protocol boundary (§5.1).
    /// Never defaults to an arbitrary client or re-parses product alias strings independently.
    pub fn from_canonical_client_id(canonical_id: Option<&str>) -> Result<Self> {
        let Some(cid) = canonical_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(agy_err(
                "ambiguous_client",
                "产品 antigravity 含多个客户端，当前动作必须显式指定唯一 client_id",
            ));
        };
        match cid {
            "desktop" => Ok(Self::Desktop),
            "ide" => Ok(Self::Ide),
            "cli" => Ok(Self::Cli),
            _ => Err(agy_err(
                "unknown_client",
                "客户端类型必须为 desktop、ide 或 cli",
            )),
        }
    }

    pub fn canonical_id(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Ide => "ide",
            Self::Cli => "cli",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "antigravity",
            Self::Ide => "antigravity_ide",
            Self::Cli => "cli",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Desktop => "Antigravity",
            Self::Ide => "Antigravity IDE",
            Self::Cli => "Antigravity CLI (agy)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AntigravityDeviceFingerprint {
    pub machine_id: String,
    pub service_machine_id: String,
    pub dev_device_id: String,
    pub sqm_id: String,
}

impl AntigravityDeviceFingerprint {
    pub fn fresh() -> Self {
        let seed = Uuid::new_v4().to_string();
        let machine_id = sha256(seed.as_bytes());
        let service_machine_id = Uuid::new_v4().to_string().to_ascii_lowercase();
        let dev_device_id = Uuid::new_v4().to_string().to_ascii_lowercase();
        let sqm_id = format!("{{{}}}", Uuid::new_v4().to_string().to_ascii_uppercase());
        Self {
            machine_id,
            service_machine_id,
            dev_device_id,
            sqm_id,
        }
    }

    pub fn short_label(&self) -> String {
        let src = if !self.machine_id.is_empty() {
            &self.machine_id
        } else {
            &self.service_machine_id
        };
        src.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(8)
            .collect::<String>()
            .to_ascii_uppercase()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AntigravityClientPaths {
    pub antigravity: Option<String>,
    pub antigravity_ide: Option<String>,
    pub antigravity_cli: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityStoredAccount {
    pub id: String,
    #[serde(default)]
    pub slot: String,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub plan_type: Option<String>,
    #[serde(default)]
    pub tier_verified: bool,
    pub access_token: String,
    pub refresh_token: String,
    pub expiry_timestamp: i64,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub granted_scopes: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub is_gcp_tos: Option<bool>,
    #[serde(default)]
    pub unified_oauth: bool,
    pub fingerprint: AntigravityDeviceFingerprint,
    #[serde(default)]
    pub source: String,
    pub created_at: i64,
    #[serde(default)]
    pub last_switched_at: Option<i64>,
    pub updated_at: i64,
}

impl AntigravityStoredAccount {
    /// Returns `false` for Unified OAuth accounts (which carry `flexible-api` / `agy login`
    /// credentials accepted by Antigravity 2.43.0+). For legacy personal accounts, returns
    /// `true` when `granted_scopes` is missing or lacks both `aicode` and `flexible-api`,
    /// because Antigravity 2.43.0 forcibly signs out those tokens after 3 minutes.
    pub fn missing_desktop_oauth_scope(&self) -> bool {
        if self.unified_oauth {
            return false;
        }
        let Some(raw) = self
            .granted_scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return true;
        };
        let lower = raw.to_ascii_lowercase();
        !lower
            .split_whitespace()
            .any(|s| s == DESKTOP_AICODE_SCOPE || s == UNIFIED_FLEXIBLE_SCOPE)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct AntigravityVaultDoc {
    schema: u32,
    current_account_id: Option<String>,
    pending_fresh_slot: Option<String>,
    pending_fresh_fingerprint: Option<AntigravityDeviceFingerprint>,
    client_paths: AntigravityClientPaths,
    accounts: Vec<AntigravityStoredAccount>,
    #[serde(skip)]
    read_degraded: bool,
}

pub fn index_to_slot_letter(mut idx: usize) -> String {
    let mut chars = Vec::new();
    loop {
        chars.push((b'A' + (idx % 26) as u8) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

pub fn slot_letter_to_index(label: &str) -> Option<usize> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 3 || !trimmed.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut acc = 0usize;
    for b in trimmed.bytes() {
        acc = acc.checked_mul(26)?.checked_add((b - b'A') as usize + 1)?;
    }
    Some(acc - 1)
}

fn next_free_slot_letter(accounts: &[AntigravityStoredAccount]) -> String {
    let used: std::collections::BTreeSet<&str> = accounts
        .iter()
        .map(|a| a.slot.trim())
        .filter(|s| !s.is_empty())
        .collect();
    for idx in 0..702 {
        let cand = index_to_slot_letter(idx);
        if !used.contains(cand.as_str()) {
            return cand;
        }
    }
    index_to_slot_letter(accounts.len())
}

fn normalize_slot_letter(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    slot_letter_to_index(&upper).map(|_| upper)
}

fn ensure_letter_slots(
    store: &StateStore,
    doc: &mut AntigravityVaultDoc,
    persist_passport_migration: bool,
) -> bool {
    let mut reserved: BTreeSet<String> = doc
        .accounts
        .iter()
        .filter_map(|a| normalize_slot_letter(&a.slot))
        .collect();
    let mut claimed: BTreeSet<String> = BTreeSet::new();
    let mut changed = false;
    for acct in &mut doc.accounts {
        if let Some(norm) = normalize_slot_letter(&acct.slot).filter(|s| !claimed.contains(s)) {
            if acct.slot != norm {
                acct.slot = norm.clone();
                changed = true;
            }
            claimed.insert(norm);
        } else {
            let mut next_idx = 0usize;
            let assigned = loop {
                let cand = index_to_slot_letter(next_idx);
                if !reserved.contains(&cand) && !claimed.contains(&cand) {
                    break cand;
                }
                next_idx += 1;
            };
            if persist_passport_migration {
                migrate_slot_passport_key_unlocked(store, "antigravity", &acct.id, &assigned);
            }
            acct.slot = assigned.clone();
            reserved.insert(assigned.clone());
            claimed.insert(assigned);
            changed = true;
        }
    }
    let before_order: Vec<String> = doc.accounts.iter().map(|a| a.slot.clone()).collect();
    doc.accounts
        .sort_by_key(|a| slot_letter_to_index(&a.slot).unwrap_or(usize::MAX));
    let after_order: Vec<String> = doc.accounts.iter().map(|a| a.slot.clone()).collect();
    if before_order != after_order {
        changed = true;
    }
    changed
}

fn find_account_index_by_slot_or_id(
    accounts: &[AntigravityStoredAccount],
    target: &str,
) -> Option<usize> {
    let t = target.trim();
    if t.is_empty() {
        return None;
    }
    accounts
        .iter()
        .position(|a| a.slot.eq_ignore_ascii_case(t) || a.id == t)
}

fn load_vault_readonly(store: &StateStore) -> AntigravityVaultDoc {
    let mut doc = match encrypted_vault::read_blob_json::<AntigravityVaultDoc>(
        store,
        ANTIGRAVITY_VAULT_KEY,
    ) {
        Ok(Some(d)) => d,
        Ok(None) => AntigravityVaultDoc {
            schema: 2,
            ..AntigravityVaultDoc::default()
        },
        Err(_) => AntigravityVaultDoc {
            schema: 2,
            read_degraded: true,
            ..AntigravityVaultDoc::default()
        },
    };
    let _ = ensure_letter_slots(store, &mut doc, false);
    doc
}

fn load_vault(store: &StateStore) -> AntigravityVaultDoc {
    let mut doc = match encrypted_vault::read_blob_json::<AntigravityVaultDoc>(
        store,
        ANTIGRAVITY_VAULT_KEY,
    ) {
        Ok(Some(d)) => d,
        Ok(None) => AntigravityVaultDoc {
            schema: 2,
            ..AntigravityVaultDoc::default()
        },
        Err(_) => AntigravityVaultDoc {
            schema: 2,
            read_degraded: true,
            ..AntigravityVaultDoc::default()
        },
    };
    if !doc.read_degraded && ensure_letter_slots(store, &mut doc, true) {
        let _ = save_vault(store, &doc);
    }
    doc
}

fn save_vault(store: &StateStore, doc: &AntigravityVaultDoc) -> Result<()> {
    if doc.read_degraded {
        return Err(agy_err(
            "antigravity_vault_unreadable",
            "Antigravity 加密金库当前无法读取或解密，已拒绝覆写以防丢失既有账号",
        ));
    }
    let mut next = doc.clone();
    next.schema = 2;
    next.accounts
        .sort_by_key(|a| slot_letter_to_index(&a.slot).unwrap_or(usize::MAX));
    encrypted_vault::write_blob_json(store, ANTIGRAVITY_VAULT_KEY, &next)
}

pub fn has_stored_account(store: &StateStore, account_id: &str) -> bool {
    verify_stored_account_readonly(store, account_id).unwrap_or(false)
}

pub(crate) fn verify_stored_account_readonly(store: &StateStore, account_id: &str) -> Result<bool> {
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let doc = load_vault_readonly(store);
    if doc.read_degraded {
        return Err(agy_err("antigravity_vault_unreadable", "无法核验 Antigravity 槽位是否仍有归档"));
    }
    Ok(find_account_index_by_slot_or_id(&doc.accounts, trimmed).is_some())
}

// MARK: - JWT & OAuth Mode Helpers

fn decode_jwt_claims(id_token: &str) -> Option<Value> {
    let payload_b64 = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| URL_SAFE.decode(payload_b64))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn verified_email_from_jwt(id_token: Option<&str>) -> Option<String> {
    let claims = decode_jwt_claims(id_token?)?;
    if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    claims
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn explicit_jwt_client_mode(id_token: Option<&str>) -> Option<bool> {
    let claims = decode_jwt_claims(id_token?)?;
    let client_id = claims
        .get("azp")
        .and_then(Value::as_str)
        .or_else(|| claims.get("aud").and_then(Value::as_str));
    if client_id == Some(CLOUD_OAUTH_CLIENT_ID) {
        Some(true)
    } else if client_id == Some(PERSONAL_OAUTH_CLIENT_ID) {
        Some(false)
    } else {
        None
    }
}

fn is_authoritative_oauth_mode_source(source_label: &str) -> bool {
    matches!(
        source_label,
        "gemini_unified_file"
            | "cli_unified_file"
            | "gemini_personal_file"
            | "cli_personal_file"
            | "keychain_unified"
            | "keychain_personal"
    )
}

/// Keeps `unified_oauth`, `id_token`, and `granted_scopes` consistent across OAuth login,
/// silent live write-back, local save, manual JSON import, and one-time Cockpit migration.
/// When upgrading to Unified OAuth, stale personal `id_token` values are cleared and
/// `UNIFIED_FLEXIBLE_SCOPE` is populated when no explicit scope string was returned.
fn sync_oauth_mode_fields(
    acct: &mut AntigravityStoredAccount,
    new_unified: bool,
    new_id_token: Option<String>,
    new_granted_scopes: Option<String>,
) -> bool {
    let mut dirty = false;
    let was_unified = acct.unified_oauth;
    if acct.unified_oauth != new_unified {
        acct.unified_oauth = new_unified;
        dirty = true;
    }
    if new_unified {
        let keep_id_token = new_id_token.filter(|idt| explicit_jwt_client_mode(Some(idt)) != Some(false));
        if let Some(idt) = keep_id_token {
            if acct.id_token.as_deref() != Some(idt.as_str()) {
                acct.id_token = Some(idt);
                dirty = true;
            }
        } else if acct.id_token.take().is_some() {
            dirty = true;
        }
        if let Some(sc) = new_granted_scopes {
            if acct.granted_scopes.as_deref() != Some(sc.as_str()) {
                acct.granted_scopes = Some(sc);
                dirty = true;
            }
        } else if !was_unified || acct.granted_scopes.is_none() {
            let unified_scope = UNIFIED_FLEXIBLE_SCOPE.to_owned();
            if acct.granted_scopes.as_deref() != Some(unified_scope.as_str()) {
                acct.granted_scopes = Some(unified_scope);
                dirty = true;
            }
        }
    } else {
        if let Some(idt) = new_id_token {
            if acct.id_token.as_deref() != Some(idt.as_str()) {
                acct.id_token = Some(idt);
                dirty = true;
            }
        } else if was_unified && acct.id_token.take().is_some() {
            dirty = true;
        }
        if let Some(sc) = new_granted_scopes {
            if acct.granted_scopes.as_deref() != Some(sc.as_str()) {
                acct.granted_scopes = Some(sc);
                dirty = true;
            }
        } else if was_unified && acct.granted_scopes.take().is_some() {
            dirty = true;
        }
    }
    dirty
}

pub fn detect_unified_oauth(
    id_token: Option<&str>,
    scopes: Option<&str>,
    oauth_mode: Option<&str>,
) -> bool {
    if oauth_mode.is_some_and(|m| {
        let trimmed = m.trim();
        trimmed.eq_ignore_ascii_case("unified")
            || trimmed.to_ascii_lowercase().contains("unified")
            || trimmed == CLOUD_OAUTH_CLIENT_ID
    }) {
        return true;
    }
    if scopes.is_some_and(|sc| {
        sc.split_whitespace()
            .any(|s| s.eq_ignore_ascii_case(UNIFIED_FLEXIBLE_SCOPE))
    }) {
        return true;
    }
    if let Some(mode) = explicit_jwt_client_mode(id_token) {
        return mode;
    }
    false
}

fn format_rfc3339_utc(unix_secs: i64) -> String {
    // Pure integer civil-from-days algorithm (Howard Hinnant), zero external chrono dependency!
    let secs = unix_secs.max(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.000000Z")
}

pub(super) fn parse_rfc3339_approx(raw: &str, fallback: i64) -> i64 {
    let trimmed = raw.trim();
    if trimmed.len() < 19 || !trimmed.is_ascii() {
        return fallback;
    }
    let b = trimmed.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return fallback;
    }
    let Ok(year) = trimmed[0..4].parse::<i64>() else {
        return fallback;
    };
    let Ok(month) = trimmed[5..7].parse::<i64>() else {
        return fallback;
    };
    let Ok(day) = trimmed[8..10].parse::<i64>() else {
        return fallback;
    };
    let Ok(hour) = trimmed[11..13].parse::<i64>() else {
        return fallback;
    };
    let Ok(min) = trimmed[14..16].parse::<i64>() else {
        return fallback;
    };
    let Ok(sec) = trimmed[17..19].parse::<i64>() else {
        return fallback;
    };
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return fallback;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let base_secs = days * 86_400 + hour * 3600 + min * 60 + sec;

    // Parse optional fractional seconds (`.123456`) and RFC3339 timezone offset (`Z`, `+09:00`, `-0500`)
    // written by Go `time.Time` in `language_server` / `agy`.
    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        rest = &after_dot[digits..];
    }
    let rest = rest.trim();
    let offset_secs = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
        0
    } else if let Some(tz) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-')) {
        let sign = if rest.starts_with('-') { -1i64 } else { 1i64 };
        let (hh_str, mm_str) = if let Some((h, m)) = tz.split_once(':') {
            (h, m)
        } else if tz.len() >= 4 {
            (&tz[0..2], &tz[2..4])
        } else if tz.len() == 2 {
            (tz, "00")
        } else {
            return fallback;
        };
        let (Ok(tz_h), Ok(tz_m)) = (
            hh_str[..hh_str.len().min(2)].parse::<i64>(),
            mm_str[..mm_str.len().min(2)].parse::<i64>(),
        ) else {
            return fallback;
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return fallback;
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        0
    };
    base_secs - offset_secs
}

/// Normalizes OAuth `expiry_timestamp` before serializing to Go (`agy` / `language_server`)
/// and Protobuf (`state.vscdb`). Google OAuth access tokens live at most ~3600s; if the stored
/// timestamp is expired, missing, or previously skewed >70m into the future by local-offset
/// parsing, emit `now_secs - 60` (non-zero, since Go `oauth2` treats `Expiry.IsZero()` as
/// never-expiring) so Go `oauth2.ReuseTokenSource` immediately refreshes via `refresh_token`.
fn effective_oauth_expiry_for_write(
    stored_expiry: i64,
    access_token: &str,
    now_secs: i64,
) -> i64 {
    if access_token.trim().is_empty()
        || stored_expiry <= now_secs + 120
        || stored_expiry > now_secs + 4200
    {
        (now_secs - 60).max(1)
    } else {
        stored_expiry
    }
}

// MARK: - Silent Read-Only Live Credential Observation (Zero Keychain Calls)

#[derive(Debug, Clone)]
struct LiveAntigravityObservation {
    email: Option<String>,
    access_token: String,
    refresh_token: String,
    expiry_timestamp: i64,
    id_token: Option<String>,
    granted_scopes: Option<String>,
    unified_oauth: bool,
    is_gcp_tos: Option<bool>,
    source_label: &'static str,
    source_mtime_secs: i64,
}

fn file_mtime_secs(path: &Path) -> i64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn parse_credential_json_str(
    raw: &str,
    source_label: &'static str,
    now_secs: i64,
) -> Option<LiveAntigravityObservation> {
    let normalized = raw.trim().strip_prefix("go-keyring-base64:").map_or_else(
        || Some(raw.trim().to_owned()),
        |b64| {
            STANDARD
                .decode(b64.trim())
                .ok()
                .and_then(|v| String::from_utf8(v).ok())
        },
    )?;
    let val: Value = serde_json::from_str(&normalized).ok()?;
    let tok = val.get("token").unwrap_or(&val);
    let refresh_token = tok
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let access_token = tok
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let id_token = val
        .get("id_token")
        .or_else(|| tok.get("id_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let granted_scopes = tok
        .get("scope")
        .or_else(|| tok.get("granted_scopes"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let expiry_timestamp = tok
        .get("expiry_timestamp")
        .and_then(Value::as_i64)
        .or_else(|| {
            tok.get("expiry")
                .and_then(Value::as_str)
                .map(|s| parse_rfc3339_approx(s, now_secs + 3600))
        })
        .unwrap_or(now_secs + 3600);
    let meta_email = val
        .get("id_token_email")
        .or_else(|| val.get("email"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let jwt_email = verified_email_from_jwt(id_token.as_deref());
    let email = jwt_email.or(meta_email);
    let source_is_unified = matches!(
        source_label,
        "gemini_unified_file" | "cli_unified_file" | "keychain_unified"
    );
    let explicit_unified = val.get("unified").and_then(Value::as_bool) == Some(true)
        || tok.get("unified").and_then(Value::as_bool) == Some(true)
        || source_is_unified;
    let mode_hint = tok
        .get("oauth_mode")
        .or_else(|| val.get("oauth_mode"))
        .or_else(|| tok.get("oauth_client_key"))
        .or_else(|| val.get("oauth_client_key"))
        .and_then(Value::as_str);
    let unified_oauth = explicit_unified
        || detect_unified_oauth(id_token.as_deref(), granted_scopes.as_deref(), mode_hint);
    let granted_scopes =
        granted_scopes.or_else(|| unified_oauth.then(|| UNIFIED_FLEXIBLE_SCOPE.to_owned()));

    Some(LiveAntigravityObservation {
        email,
        access_token,
        refresh_token,
        expiry_timestamp,
        id_token,
        granted_scopes,
        unified_oauth,
        is_gcp_tos: None,
        source_label,
        source_mtime_secs: 0,
    })
}

fn ide_profile_dir(home: &Path) -> PathBuf {
    home.join("Library/Application Support/Antigravity IDE")
}

fn desktop_profile_dir(home: &Path) -> PathBuf {
    home.join("Library/Application Support/Antigravity")
}

fn ide_vscdb_path(home: &Path) -> PathBuf {
    ide_profile_dir(home).join("User/globalStorage/state.vscdb")
}

fn desktop_vscdb_path(home: &Path) -> PathBuf {
    desktop_profile_dir(home).join("User/globalStorage/state.vscdb")
}

fn should_skip_keychain_storage(home: &Path) -> bool {
    if !crate::pf_enforcer::is_real_process_user_home(home) {
        return true;
    }
    let env_forced = std::env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
        .is_ok_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"));
    let keyring_unavailable = desktop_profile_dir(home)
        .join("cache/antigravity-keyring-unavailable")
        .is_file();
    env_forced || keyring_unavailable
}

fn read_vscdb_observation(
    vscdb: &Path,
    source_label: &'static str,
    now_secs: i64,
) -> Option<LiveAntigravityObservation> {
    if !vscdb.is_file() {
        return None;
    }
    let mtime = file_mtime_secs(vscdb);
    read_vscdb_items(vscdb, &[UNIFIED_OAUTH_KEY, USER_STATUS_KEY])
        .ok()
        .and_then(|items| {
            let oauth_b64 = std::str::from_utf8(items.get(UNIFIED_OAUTH_KEY)?).ok()?;
            let info = extract_oauth_info_from_topic_b64(oauth_b64)?;
            let status_email = items
                .get(USER_STATUS_KEY)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(extract_email_from_user_status_b64);
            let email = verified_email_from_jwt(info.id_token.as_deref()).or(status_email);
            let unified_oauth = detect_unified_oauth(info.id_token.as_deref(), None, None);
            Some(LiveAntigravityObservation {
                email,
                access_token: info.access_token.unwrap_or_default(),
                refresh_token: info.refresh_token?,
                expiry_timestamp: info.expiry_timestamp.unwrap_or(now_secs + 3600),
                id_token: info.id_token,
                granted_scopes: None,
                unified_oauth,
                is_gcp_tos: info.is_gcp_tos,
                source_label,
                source_mtime_secs: mtime,
            })
        })
}

fn observe_live_antigravity_readonly(home: &Path, now_secs: i64) -> Option<LiveAntigravityObservation> {
    let gemini = home.join(".gemini");
    let unified_selected = gemini.join(DESKTOP_UNIFIED_SESSION_MARKER).exists()
        || gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER).exists()
        || gemini
            .join("antigravity-cli")
            .join(CLI_UNIFIED_SESSION_FILE)
            .exists();

    let mut candidate_files: Vec<(PathBuf, &'static str)> = Vec::new();
    if unified_selected {
        candidate_files.push((gemini.join(DESKTOP_UNIFIED_FILE), "gemini_unified_file"));
        candidate_files.push((
            gemini.join("antigravity-cli").join(CLI_UNIFIED_TOKEN_FILE),
            "cli_unified_file",
        ));
        candidate_files.push((gemini.join(DESKTOP_FALLBACK_FILE), "gemini_personal_file"));
    } else {
        candidate_files.push((gemini.join(DESKTOP_FALLBACK_FILE), "gemini_personal_file"));
        candidate_files.push((
            gemini.join("antigravity-cli").join(CLI_TOKEN_FILE),
            "cli_personal_file",
        ));
        candidate_files.push((gemini.join(DESKTOP_UNIFIED_FILE), "gemini_unified_file"));
    }

    let mut file_obs = None;
    for (path, label) in candidate_files {
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Some(mut obs) = parse_credential_json_str(&raw, label, now_secs) {
                obs.source_mtime_secs = file_mtime_secs(&path);
                file_obs = Some(obs);
                break;
            }
        }
    }

    let ide_obs = read_vscdb_observation(&ide_vscdb_path(home), "ide_state_vscdb", now_secs)
        .or_else(|| {
            read_vscdb_observation(&desktop_vscdb_path(home), "desktop_state_vscdb", now_secs)
        });

    match (file_obs, ide_obs) {
        (Some(mut f), Some(ide)) => {
            if f.email.is_none() {
                f.email = ide.email;
            }
            if f.is_gcp_tos.is_none() {
                f.is_gcp_tos = ide.is_gcp_tos;
            }
            Some(f)
        }
        (Some(f), None) => Some(f),
        (None, Some(ide)) => Some(ide),
        (None, None) => None,
    }
}

/// Explicitly reads macOS Keychain (`service = "gemini"`) ONLY during user-initiated
/// `save` or `switch` actions — NEVER during background `status` polling!
fn read_keychain_secret_explicit(account_user: &str) -> Option<String> {
    let output = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            account_user,
            "-w",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn delete_keychain_secret_explicit(account_user: &str) {
    let _ = Command::new("/usr/bin/security")
        .args([
            "delete-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            account_user,
        ])
        .output();
}

fn has_any_shared_antigravity_credentials(home: &Path) -> bool {
    let gemini = home.join(".gemini");
    let cli_dir = gemini.join("antigravity-cli");
    for path in [
        ide_vscdb_path(home),
        desktop_vscdb_path(home),
        desktop_profile_dir(home).join("credential-user-scope"),
        gemini.join(DESKTOP_FALLBACK_FILE),
        gemini.join(DESKTOP_UNIFIED_FILE),
        gemini.join(DESKTOP_UNIFIED_SESSION_MARKER),
        gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER),
        cli_dir.join(CLI_TOKEN_FILE),
        cli_dir.join(CLI_UNIFIED_TOKEN_FILE),
        cli_dir.join(CLI_UNIFIED_SESSION_FILE),
    ] {
        if fs::symlink_metadata(&path).is_ok() {
            return true;
        }
    }
    false
}

fn clear_shared_credentials_for_fresh_login(home: &Path) -> Result<()> {
    let gemini = home.join(".gemini");
    let cli_dir = gemini.join("antigravity-cli");
    for vscdb_path in [ide_vscdb_path(home), desktop_vscdb_path(home)] {
        if vscdb_path.is_file() {
            clear_vscdb_account_atomic(&vscdb_path, "")?;
        }
    }
    for path in [
        desktop_profile_dir(home).join("credential-user-scope"),
        gemini.join(DESKTOP_FALLBACK_FILE),
        gemini.join(DESKTOP_UNIFIED_FILE),
        gemini.join(DESKTOP_UNIFIED_SESSION_MARKER),
        gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER),
        cli_dir.join(CLI_TOKEN_FILE),
        cli_dir.join(CLI_UNIFIED_TOKEN_FILE),
        cli_dir.join(CLI_UNIFIED_SESSION_FILE),
    ] {
        if fs::symlink_metadata(&path).is_ok() {
            fs::remove_file(&path).map_err(|e| {
                agy_err(
                    "shared_credential_cleanup_failed",
                    &format!("清除 Antigravity 共享登录文件失败 ({}): {e}", path.display()),
                )
            })?;
        }
    }
    if !should_skip_keychain_storage(home) {
        delete_keychain_secret_explicit(KEYCHAIN_UNIFIED_USER);
        delete_keychain_secret_explicit(KEYCHAIN_LEGACY_USER);
    }
    Ok(())
}

fn write_keychain_secret_explicit(account_user: &str, raw_json_payload: &str) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let wrapped = if raw_json_payload.trim().starts_with("go-keyring-base64:") {
        raw_json_payload.trim().to_owned()
    } else {
        format!(
            "go-keyring-base64:{}",
            STANDARD.encode(raw_json_payload.as_bytes())
        )
    };
    if account_user.is_empty()
        || account_user.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\' | '\''))
        || wrapped.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\' | '\''))
    {
        return Err(agy_err("keychain_invalid_input", "钥匙串凭据标识包含不支持的字符"));
    }
    let line = format!(
        "add-generic-password -U -s \"{KEYCHAIN_SERVICE}\" -a \"{account_user}\" -w \"{wrapped}\"\n"
    );
    if line.len() > 4095 {
        return Err(agy_err(
            "keychain_payload_oversize",
            "钥匙串凭据长度超出系统 security 管道单行上限（4095 字节），已拒绝截断写入",
        ));
    }
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| agy_err("keychain_exec_failed", "无法调用系统钥匙串组件 /usr/bin/security"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(line.as_bytes())
            .map_err(|_| agy_err("keychain_write_failed", "向系统钥匙串管道写入凭据失败"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|_| agy_err("keychain_exec_failed", "等待系统钥匙串写入完成失败"))?;
    if !output.status.success() {
        return Err(agy_err(
            "keychain_write_failed",
            "写入 macOS 钥匙串 gemini 凭据失败（若弹出系统授权框请允许）",
        ));
    }
    Ok(())
}

// MARK: - Client Path Discovery, Version & Running Process Inspection

#[derive(Debug, Clone, Serialize)]
pub struct AntigravityClientStatus {
    pub client: String,
    pub label: String,
    pub installed: bool,
    pub resolved_path: String,
    pub default_path: String,
    pub is_custom_path: bool,
    pub version: Option<String>,
    pub initialized: bool,
    pub running: bool,
    pub running_pids: Vec<u32>,
}

fn normalize_executable_candidate(raw: &str, kind: AntigravityClientKind) -> PathBuf {
    let p = PathBuf::from(raw.trim());
    if p.extension().and_then(|e| e.to_str()) == Some("app") {
        match kind {
            AntigravityClientKind::Desktop => p.join("Contents/MacOS/Antigravity"),
            AntigravityClientKind::Ide => p.join("Contents/MacOS/Electron"),
            AntigravityClientKind::Cli => p,
        }
    } else {
        p
    }
}

pub fn bundle_root_from_client_path(exe_path: &Path) -> Option<PathBuf> {
    app_bundle_root_from_exe(exe_path)
}

pub fn slot_context_for_home(home: &Path) -> (String, Vec<String>) {
    let mut all_slots: Vec<String> = ["A", "B", "C", "D"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let Ok(paths) = crate::storage::Paths::new(home) else {
        return ("A".to_string(), all_slots);
    };
    let store = StateStore::new(paths);
    let doc = load_vault_readonly(&store);
    for acct in &doc.accounts {
        let s = acct.slot.trim().to_ascii_uppercase();
        if !s.is_empty() && !all_slots.contains(&s) {
            all_slots.push(s);
        }
    }
    if let Some(ref pending) = doc.pending_fresh_slot {
        let s = pending.trim().to_ascii_uppercase();
        if !s.is_empty() && !all_slots.contains(&s) {
            all_slots.push(s.clone());
        }
        if !s.is_empty() {
            return (s, all_slots);
        }
    }
    let active = doc
        .current_account_id
        .as_deref()
        .and_then(|cid| doc.accounts.iter().find(|a| a.id == cid))
        .map(|a| a.slot.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "A".to_string());
    (active, all_slots)
}

pub fn sibling_isolated_cli_profile_dirs(home: &Path, current_slot: &str) -> Vec<PathBuf> {
    let Ok(paths) = crate::storage::Paths::new(home) else {
        return Vec::new();
    };
    let store = StateStore::new(paths);
    let doc = load_vault_readonly(&store);
    let cur = current_slot.trim().to_ascii_uppercase();
    let mut dirs = Vec::new();
    for acct in &doc.accounts {
        if acct.slot.trim().to_ascii_uppercase() != cur {
            let dir = isolated_cli_home_dir(&store, &acct.id);
            if fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
                dirs.push(dir);
            }
        }
    }
    dirs
}

pub fn resolve_isolated_cli_slot_from_env_home(
    watch_home: &Path,
    env_home: Option<&Path>,
) -> Option<String> {
    let env_home = env_home.filter(|p| p.is_absolute())?;
    let Ok(paths) = crate::storage::Paths::new(watch_home) else {
        return None;
    };
    let store = StateStore::new(paths);
    let env_canon = fs::canonicalize(env_home).ok();
    let doc = load_vault_readonly(&store);
    for acct in &doc.accounts {
        let expected = isolated_cli_home_dir(&store, &acct.id);
        let matches = expected == env_home
            || env_canon
                .as_ref()
                .zip(fs::canonicalize(&expected).ok())
                .is_some_and(|(a, b)| a == &b);
        if matches {
            let slot = acct.slot.trim().to_ascii_uppercase();
            if !slot.is_empty() {
                return Some(slot);
            }
        }
    }
    None
}

pub fn is_configured_cli_override(watch_home: &Path, candidate: &Path, canonical: &Path) -> bool {
    let Ok(paths) = crate::storage::Paths::new(watch_home) else {
        return false;
    };
    if canonical.starts_with(paths.watch()) || canonical.starts_with(paths.legacy_watch()) {
        return false;
    }
    if canonical.file_name().and_then(|n| n.to_str()) != Some("agy") {
        return false;
    }
    let store = StateStore::new(paths);
    let doc = load_vault_readonly(&store);
    let Some(raw) = doc
        .client_paths
        .antigravity_cli
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let configured = Path::new(raw);
    if !configured.is_absolute() {
        return false;
    }
    configured == candidate
        || configured == canonical
        || fs::canonicalize(configured).ok().as_deref() == Some(canonical)
}

fn app_bundle_root_from_exe(exe_path: &Path) -> Option<PathBuf> {
    for anc in exe_path.ancestors() {
        if anc.extension().and_then(|e| e.to_str()) == Some("app") {
            return Some(anc.to_path_buf());
        }
    }
    None
}

fn read_macos_bundle_version(exe_path: &Path) -> Option<String> {
    let app_root = app_bundle_root_from_exe(exe_path)?;
    for rel in [
        "Contents/Resources/app/product.json",
        "Contents/Resources/app/package.json",
    ] {
        let p = app_root.join(rel);
        if let Ok(bytes) = fs::read(&p) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(v) = val
                    .get("ideVersion")
                    .or_else(|| val.get("antigravityVersion"))
                    .or_else(|| val.get("version"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(v.to_owned());
                }
            }
        }
    }
    let plist = app_root.join("Contents/Info.plist");
    if plist.is_file() {
        if let Ok(out) = Command::new("/usr/bin/plutil")
            .args([
                "-extract",
                "CFBundleShortVersionString",
                "raw",
                "-o",
                "-",
                &plist.to_string_lossy(),
            ])
            .output()
        {
            if out.status.success() {
                let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn collect_running_client_pids_for_home(home: &Path) -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    if !crate::pf_enforcer::is_real_process_user_home(home) {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    collect_running_client_pids()
}

fn stop_antigravity_hubs_for_home(
    home: &Path,
    filter: Option<AntigravityClientKind>,
    wait_timeout: Duration,
) -> usize {
    if !crate::pf_enforcer::is_real_process_user_home(home) {
        return 0;
    }
    stop_antigravity_hubs(filter, wait_timeout)
}

fn collect_running_client_pids() -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    let mut desktop_pids = Vec::new();
    let mut ide_pids = Vec::new();
    let mut cli_pids = Vec::new();
    let my_uid = agent_watch_system::effective_uid();
    let my_pid = std::process::id();
    let Ok(out) = Command::new("/bin/ps")
        .args(["-axww", "-o", "uid=,pid=,command="])
        .output()
    else {
        return (desktop_pids, ide_pids, cli_pids);
    };
    if !out.status.success() {
        return (desktop_pids, ide_pids, cli_pids);
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(uid_str), Some(pid_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(uid), Ok(pid)) = (uid_str.parse::<u32>(), pid_str.parse::<u32>()) else {
            continue;
        };
        if uid != my_uid || pid <= 1 || pid == my_pid {
            continue;
        }
        let lower_cmd = parts.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        let Some(identity) = agent_watch_system::inspect_process_identity(pid) else {
            continue;
        };
        if identity.uid != my_uid {
            continue;
        }
        let exe_lower = identity.executable_path.to_ascii_lowercase();
        if (exe_lower.ends_with("/agy") || exe_lower == "agy") && !lower_cmd.contains("--hub") {
            cli_pids.push(pid);
            continue;
        }
        if lower_cmd.contains("--type=")
            || exe_lower.ends_with("crashpad_handler")
            || exe_lower.contains(" helper.app/")
        {
            continue;
        }
        if exe_lower.ends_with("antigravity ide.app/contents/macos/electron") {
            ide_pids.push(pid);
        } else if exe_lower.ends_with("antigravity.app/contents/macos/antigravity")
            && !exe_lower.contains("antigravity ide.app/")
            && !exe_lower.contains("antigravity tools.app/")
        {
            desktop_pids.push(pid);
        }
    }
    desktop_pids.sort_unstable();
    desktop_pids.dedup();
    ide_pids.sort_unstable();
    ide_pids.dedup();
    cli_pids.sort_unstable();
    cli_pids.dedup();
    (desktop_pids, ide_pids, cli_pids)
}

pub(super) fn resolve_cli_binary(home: &Path, overrides: &AntigravityClientPaths) -> PathBuf {
    let default_cli = home.join(".local/bin/agy");
    if let Some(custom) = overrides
        .antigravity_cli
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(custom);
    }
    for cand in [
        default_cli.clone(),
        home.join(".gemini/bin/agy"),
        PathBuf::from("/opt/homebrew/bin/agy"),
        PathBuf::from("/usr/local/bin/agy"),
        PathBuf::from("/Applications/Antigravity IDE.app/Contents/Resources/app/bin/agy"),
        PathBuf::from("/Applications/Antigravity.app/Contents/Resources/app/bin/agy"),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    default_cli
}

pub(super) fn resolve_cli_binary_for_store(store: &StateStore) -> Option<PathBuf> {
    let doc = load_vault_readonly(store);
    let cand = resolve_cli_binary(&store.paths.home, &doc.client_paths);
    cand.is_file().then_some(cand)
}

pub fn resolve_slot_letter_for_store(store: &StateStore, slot_or_id: &str) -> Option<String> {
    let trimmed = slot_or_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    let doc = load_vault_readonly(store);
    if let Some(idx) = find_account_index_by_slot_or_id(&doc.accounts, trimmed) {
        return Some(doc.accounts[idx].slot.clone());
    }
    let upper = trimmed.to_ascii_uppercase();
    slot_letter_to_index(&upper).map(|_| upper)
}

pub fn active_antigravity_slot_for_store(store: &StateStore) -> Option<String> {
    let now_secs = native::now() as i64;
    let doc = load_vault_readonly(store);
    if let Some(obs) = observe_live_antigravity_readonly(&store.paths.home, now_secs) {
        if let Some(idx) = find_matching_account_index(&doc.accounts, &obs) {
            return Some(doc.accounts[idx].slot.clone());
        }
    }
    let cid = doc.current_account_id.as_deref()?;
    doc.accounts
        .iter()
        .find(|a| a.id == cid)
        .map(|a| a.slot.clone())
}

pub fn record_isolated_cli_pid(iso_home: &Path, pid: u32) {
    if let Some(live) = agent_watch_system::inspect_process_identity(pid) {
        let marker = iso_home.join(".isolated_cli.pid");
        let content = format!("{}:{}\n", live.pid, live.start_seconds);
        let _ = atomic_write_0600(&marker, content.as_bytes());
        if let Some(user_home) = iso_home.ancestors().nth(4) {
            if let Ok(paths) = crate::storage::Paths::new(user_home) {
                let store = StateStore::new(paths);
                let lease_path = store.paths.watch().join("state/isolated-cli-leases.json");
                let mut map = store
                    .read_json(&lease_path, serde_json::json!({}))
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                if let Some(key) = iso_home.to_str() {
                    map.insert(
                        key.to_owned(),
                        serde_json::Value::String(format!("{}:{}", live.pid, live.start_seconds)),
                    );
                    let _ = store.atomic_json(&lease_path, &serde_json::Value::Object(map));
                }
            }
        }
    }
}

pub fn live_isolated_cli_profile_dirs(store: &StateStore) -> BTreeSet<PathBuf> {
    let mut dirs = BTreeSet::new();
    let lease_path = store.paths.watch().join("state/isolated-cli-leases.json");
    if let Ok(serde_json::Value::Object(mut map)) = store.read_json(&lease_path, serde_json::json!({})) {
        let before_len = map.len();
        map.retain(|dir_str, val| {
            let Some(stamp) = val.as_str() else {
                return false;
            };
            let Some((pid_s, start_s)) = stamp.trim().split_once(':') else {
                return false;
            };
            let (Ok(pid), Ok(start_secs)) = (pid_s.parse::<u32>(), start_s.parse::<u64>()) else {
                return false;
            };
            let alive = agent_watch_system::inspect_process_identity(pid)
                .is_some_and(|live| live.start_seconds == start_secs);
            if alive {
                dirs.insert(PathBuf::from(dir_str));
            }
            alive
        });
        if map.len() != before_len {
            let _ = store.atomic_json(&lease_path, &serde_json::Value::Object(map));
        }
    }
    let root = isolated_cli_profiles_root(store);
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let dir_path = entry.path();
            let marker = dir_path.join(".isolated_cli.pid");
            let Ok(raw) = fs::read_to_string(&marker) else {
                continue;
            };
            let Some((pid_s, start_s)) = raw.trim().split_once(':') else {
                continue;
            };
            let (Ok(pid), Ok(start_secs)) = (pid_s.parse::<u32>(), start_s.parse::<u64>()) else {
                continue;
            };
            if agent_watch_system::inspect_process_identity(pid)
                .is_some_and(|live| live.start_seconds == start_secs)
            {
                dirs.insert(dir_path);
            } else {
                let _ = fs::remove_file(&marker);
            }
        }
    }
    dirs
}

/// Enumerates live isolated `agy` CLI containers as `(slot_id, pid)` pairs for per-instance
/// session & environment tracking (§8.4, R23).
pub fn active_isolated_cli_slot_leases(store: &StateStore) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let doc = load_vault(store);
    let mut seen = BTreeSet::new();
    let lease_path = store.paths.watch().join("state/isolated-cli-leases.json");
    if let Ok(serde_json::Value::Object(map)) = store.read_json(&lease_path, serde_json::json!({})) {
        for (dir_str, val) in &map {
            let Some((pid_s, start_s)) = val.as_str().and_then(|s| s.trim().split_once(':')) else {
                continue;
            };
            let (Ok(pid), Ok(start_secs)) = (pid_s.parse::<u32>(), start_s.parse::<u64>()) else {
                continue;
            };
            if !agent_watch_system::inspect_process_identity(pid)
                .is_some_and(|live| live.start_seconds == start_secs)
            {
                continue;
            }
            let dir_path = Path::new(dir_str);
            if let Some(acct) = doc.accounts.iter().find(|a| {
                isolated_cli_home_dir(store, &a.id) == dir_path
                    || legacy_isolated_cli_home_dir(store, &a.id) == dir_path
            }) {
                if seen.insert((acct.slot.clone(), pid)) {
                    out.push((acct.slot.clone(), pid));
                }
            }
        }
    }
    for acct in &doc.accounts {
        let dir_path = isolated_cli_home_dir(store, &acct.id);
        let marker = dir_path.join(".isolated_cli.pid");
        let Ok(raw) = fs::read_to_string(&marker) else {
            continue;
        };
        let Some((pid_s, start_s)) = raw.trim().split_once(':') else {
            continue;
        };
        let (Ok(pid), Ok(start_secs)) = (pid_s.parse::<u32>(), start_s.parse::<u64>()) else {
            continue;
        };
        if agent_watch_system::inspect_process_identity(pid)
            .is_some_and(|live| live.start_seconds == start_secs)
        {
            if seen.insert((acct.slot.clone(), pid)) {
                out.push((acct.slot.clone(), pid));
            }
        }
    }
    out
}

fn active_isolated_cli_pids(store: &StateStore) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    let lease_path = store.paths.watch().join("state/isolated-cli-leases.json");
    if let Ok(serde_json::Value::Object(map)) = store.read_json(&lease_path, serde_json::json!({})) {
        for val in map.values() {
            if let Some((pid_s, start_s)) = val.as_str().and_then(|s| s.trim().split_once(':')) {
                if let (Ok(pid), Ok(start_secs)) = (pid_s.parse::<u32>(), start_s.parse::<u64>()) {
                    if agent_watch_system::inspect_process_identity(pid)
                        .is_some_and(|live| live.start_seconds == start_secs)
                    {
                        out.insert(pid);
                    }
                }
            }
        }
    }
    let root = isolated_cli_profiles_root(store);
    let Ok(entries) = fs::read_dir(&root) else {
        return out;
    };
    for entry in entries.flatten() {
        let marker = entry.path().join(".isolated_cli.pid");
        let Ok(raw) = fs::read_to_string(&marker) else {
            continue;
        };
        let Some((pid_s, start_s)) = raw.trim().split_once(':') else {
            continue;
        };
        let (Ok(pid), Ok(start_secs)) = (pid_s.parse::<u32>(), start_s.parse::<u64>()) else {
            continue;
        };
        if let Some(live) = agent_watch_system::inspect_process_identity(pid) {
            if live.start_seconds == start_secs {
                out.insert(pid);
                continue;
            }
        }
        let _ = fs::remove_file(&marker);
    }
    out
}

pub(super) struct AntigravityOAuthTokenResult {
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expiry_timestamp: i64,
    pub id_token: Option<String>,
    pub granted_scopes: Option<String>,
    pub unified_oauth: bool,
    pub onboarding_incomplete: bool,
}

pub(super) fn expected_email_for_slot(store: &StateStore, slot: &str) -> Result<Option<String>> {
    let norm = slot.trim().to_ascii_uppercase();
    if slot_letter_to_index(&norm).is_none() || norm.len() > 2 {
        return Err(agy_err(
            "invalid_slot",
            "Antigravity 授权槽位参数须为有效大写字母槽位（A–Z）",
        ));
    }
    let doc = load_vault_readonly(store);
    Ok(find_account_index_by_slot_or_id(&doc.accounts, &norm)
        .map(|idx| doc.accounts[idx].email.clone()))
}

pub(super) fn store_oauth_result(
    store: &StateStore,
    slot: &str,
    result: AntigravityOAuthTokenResult,
) -> Result<Value> {
    let norm = slot.trim().to_ascii_uppercase();
    if slot_letter_to_index(&norm).is_none() || norm.len() > 2 {
        return Err(agy_err(
            "invalid_slot",
            "Antigravity 授权槽位参数须为有效大写字母槽位（A–Z）",
        ));
    }
    let clean_email = result.email.trim().to_owned();
    if clean_email.is_empty()
        || !clean_email.contains('@')
        || clean_email.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(agy_err("oauth_status_invalid_email", "授权登录邮箱格式无效"));
    }
    let (probed_tier, probed_project) =
        match probe_google_code_assist_tier_with_token(store, &result.access_token) {
            Ok((tier, proj)) => (tier, proj),
            Err(_) => (None, None),
        };
    let op = store.lock("operation", None)?;
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let mut doc = load_vault(store);
    let live_now = observe_live_antigravity_readonly(home, now_secs);
    let live_matched_idx = live_now
        .as_ref()
        .and_then(|obs| find_matching_account_index(&doc.accounts, obs));

    let (saved_account, is_active_slot) =
        if let Some(idx) = find_account_index_by_slot_or_id(&doc.accounts, &norm) {
            if !doc.accounts[idx]
                .email
                .trim()
                .eq_ignore_ascii_case(&clean_email)
            {
                return Err(agy_err(
                    "oauth_account_mismatch",
                    &format!(
                        "授权账号与槽位 {norm} 原存档邮箱不一致，未覆盖原存档；请在对应槽位重新授权。"
                    ),
                ));
            }
            let live_allows_active = match (&live_now, live_matched_idx) {
                (Some(_), Some(m_idx)) => m_idx == idx,
                (Some(_), None) => false,
                (None, _) => doc.current_account_id.as_deref() == Some(doc.accounts[idx].id.as_str()),
            };
            let existing = &mut doc.accounts[idx];
            existing.access_token = result.access_token;
            existing.refresh_token = result.refresh_token;
            existing.expiry_timestamp = result.expiry_timestamp;
            existing.plan_type = probed_tier.clone();
            existing.tier_verified = probed_tier.is_some();
            if probed_project.is_some() {
                existing.project_id = probed_project;
            }
            let _ = sync_oauth_mode_fields(
                existing,
                result.unified_oauth,
                result.id_token,
                result.granted_scopes,
            );
            existing.updated_at = now_secs;
            (existing.clone(), live_allows_active)
        } else {
            if let Some(other) = doc
                .accounts
                .iter()
                .find(|a| a.email.trim().eq_ignore_ascii_case(&clean_email))
            {
                return Err(agy_err(
                    "oauth_account_exists_in_other_slot",
                    &format!(
                        "该账号已存档于槽位 {}，请在槽位 {} 点击「重新授权」。",
                        other.slot, other.slot
                    ),
                ));
            }
            let is_pending_fresh = doc
                .pending_fresh_slot
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&norm));
            let fp = if is_pending_fresh {
                doc.pending_fresh_slot = None;
                doc.pending_fresh_fingerprint
                    .take()
                    .unwrap_or_else(AntigravityDeviceFingerprint::fresh)
            } else {
                AntigravityDeviceFingerprint::fresh()
            };
            let acct = AntigravityStoredAccount {
                id: Uuid::new_v4().to_string(),
                slot: norm.clone(),
                email: clean_email,
                name: None,
                notes: None,
                plan_type: probed_tier.clone(),
                tier_verified: probed_tier.is_some(),
                access_token: result.access_token,
                refresh_token: result.refresh_token,
                expiry_timestamp: result.expiry_timestamp,
                id_token: result.id_token,
                granted_scopes: result.granted_scopes,
                project_id: probed_project,
                is_gcp_tos: None,
                unified_oauth: result.unified_oauth,
                fingerprint: fp,
                source: "oauth_login".into(),
                created_at: now_secs,
                last_switched_at: is_pending_fresh.then_some(now_secs),
                updated_at: now_secs,
            };
            let activate_fresh = is_pending_fresh && live_now.is_none();
            if activate_fresh {
                doc.current_account_id = Some(acct.id.clone());
            }
            doc.accounts.push(acct.clone());
            (acct, activate_fresh)
        };

    save_vault(store, &doc)?;
    if isolated_cli_home_dir(store, &saved_account.id).is_dir() {
        let _ = prepare_isolated_cli_profile(store, &saved_account, now_secs);
    }

    let (live_synced, mut live_sync_warning) = if is_active_slot {
        let (d_pids, i_pids, c_pids) = collect_running_client_pids_for_home(home);
        let iso_pids = active_isolated_cli_pids(store);
        let shared_cli_running = c_pids.iter().any(|p| !iso_pids.contains(p));
        if !d_pids.is_empty() || !i_pids.is_empty() || shared_cli_running {
            (
                false,
                Some("新统一授权令牌已加密存入本槽位；检测到客户端正在运行，点击卡片重启或切号启动即可挂载生效。".into()),
            )
        } else {
            let _ = stop_antigravity_hubs_for_home(home, None, Duration::from_millis(800));
            match publish_shared_credentials_atomic(
                home,
                &saved_account,
                AntigravityClientKind::Desktop,
                now_secs,
                None,
            ) {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.message)),
            }
        }
    } else {
        (false, None)
    };
    if result.onboarding_incomplete {
        let plan_note = "该账号已完成统一授权入槽，但尚未选定首次套餐；首次启动受控客户端或运行 agy login 时确认套餐即可。";
        live_sync_warning = Some(match live_sync_warning {
            Some(prev) => format!("{prev} {plan_note}"),
            None => plan_note.into(),
        });
    }
    drop(op);
    let latest_status = status(store)?;
    Ok(json!({
        "slot": norm,
        "email": saved_account.email,
        "unified_oauth": saved_account.unified_oauth,
        "onboarding_incomplete": result.onboarding_incomplete,
        "is_active_slot": is_active_slot,
        "live_synced": live_synced,
        "live_sync_warning": live_sync_warning,
        "account_status": latest_status,
    }))
}

pub fn detect_all_clients(
    home: &Path,
    overrides: &AntigravityClientPaths,
) -> Vec<AntigravityClientStatus> {
    let (desktop_pids, ide_pids, cli_pids) = collect_running_client_pids_for_home(home);

    // 1. Antigravity (Desktop 2.x)
    let default_desktop = PathBuf::from("/Applications/Antigravity.app/Contents/MacOS/Antigravity");
    let custom_desktop = overrides
        .antigravity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let resolved_desktop = custom_desktop
        .map(|s| normalize_executable_candidate(s, AntigravityClientKind::Desktop))
        .unwrap_or_else(|| {
            if default_desktop.is_file() {
                default_desktop.clone()
            } else {
                let user_app = home.join("Applications/Antigravity.app/Contents/MacOS/Antigravity");
                if user_app.is_file() {
                    user_app
                } else {
                    default_desktop.clone()
                }
            }
        });
    let desktop_installed = resolved_desktop.is_file();
    let desktop_ver = desktop_installed
        .then(|| read_macos_bundle_version(&resolved_desktop))
        .flatten();

    // 2. Antigravity IDE
    let default_ide = PathBuf::from("/Applications/Antigravity IDE.app/Contents/MacOS/Electron");
    let custom_ide = overrides
        .antigravity_ide
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let resolved_ide = custom_ide
        .map(|s| normalize_executable_candidate(s, AntigravityClientKind::Ide))
        .unwrap_or_else(|| {
            if default_ide.is_file() {
                default_ide.clone()
            } else {
                let user_ide =
                    home.join("Applications/Antigravity IDE.app/Contents/MacOS/Electron");
                if user_ide.is_file() {
                    user_ide
                } else {
                    default_ide.clone()
                }
            }
        });
    let ide_installed = resolved_ide.is_file();
    let ide_ver = ide_installed
        .then(|| read_macos_bundle_version(&resolved_ide))
        .flatten();
    let ide_initialized = ide_vscdb_path(home).is_file();

    // 3. Antigravity CLI (agy)
    let default_cli = home.join(".local/bin/agy");
    let custom_cli = overrides
        .antigravity_cli
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let resolved_cli = resolve_cli_binary(home, overrides);
    let cli_installed = resolved_cli.is_file();

    vec![
        AntigravityClientStatus {
            client: "antigravity".into(),
            label: "Antigravity".into(),
            installed: desktop_installed,
            resolved_path: resolved_desktop.to_string_lossy().into_owned(),
            default_path: default_desktop.to_string_lossy().into_owned(),
            is_custom_path: custom_desktop.is_some(),
            version: desktop_ver,
            initialized: desktop_profile_dir(home).is_dir() || home.join(".gemini").is_dir(),
            running: !desktop_pids.is_empty(),
            running_pids: desktop_pids,
        },
        AntigravityClientStatus {
            client: "antigravity_ide".into(),
            label: "Antigravity IDE".into(),
            installed: ide_installed,
            resolved_path: resolved_ide.to_string_lossy().into_owned(),
            default_path: default_ide.to_string_lossy().into_owned(),
            is_custom_path: custom_ide.is_some(),
            version: ide_ver,
            initialized: ide_initialized,
            running: !ide_pids.is_empty(),
            running_pids: ide_pids,
        },
        AntigravityClientStatus {
            client: "cli".into(),
            label: "Antigravity CLI (agy)".into(),
            installed: cli_installed,
            resolved_path: resolved_cli.to_string_lossy().into_owned(),
            default_path: default_cli.to_string_lossy().into_owned(),
            is_custom_path: custom_cli.is_some(),
            version: None,
            initialized: home.join(".gemini/antigravity-cli").is_dir() || cli_installed,
            running: !cli_pids.is_empty(),
            running_pids: cli_pids,
        },
    ]
}

// MARK: - Auto Write-Back & Public Read-Only Status / Health Check

fn find_matching_account_index(
    accounts: &[AntigravityStoredAccount],
    live: &LiveAntigravityObservation,
) -> Option<usize> {
    if let Some(idx) = accounts
        .iter()
        .position(|a| a.refresh_token == live.refresh_token)
    {
        return Some(idx);
    }
    if let Some(ref email) = live.email {
        if let Some(idx) = accounts
            .iter()
            .position(|a| a.email.eq_ignore_ascii_case(email))
        {
            return Some(idx);
        }
    }
    None
}

fn auto_write_back_if_needed(
    doc: &mut AntigravityVaultDoc,
    live: Option<&LiveAntigravityObservation>,
    now_secs: i64,
) -> bool {
    let Some(obs) = live else {
        return false;
    };
    if let Some(idx) = find_matching_account_index(&doc.accounts, obs) {
        let mut dirty = false;
        let acct = &mut doc.accounts[idx];
        let effective_unified = if obs.unified_oauth {
            true
        } else if is_authoritative_oauth_mode_source(obs.source_label) {
            false
        } else if let Some(jwt_mode) = explicit_jwt_client_mode(obs.id_token.as_deref()) {
            jwt_mode
        } else {
            acct.unified_oauth
        };
        let disk_older_than_vault =
            obs.source_mtime_secs > 0 && acct.updated_at > obs.source_mtime_secs + 2;
        let would_downgrade_unified = acct.unified_oauth && !effective_unified;

        if !disk_older_than_vault && !would_downgrade_unified {
            if !obs.refresh_token.is_empty() && acct.refresh_token != obs.refresh_token {
                acct.refresh_token = obs.refresh_token.clone();
                dirty = true;
            }
            if !obs.access_token.is_empty() && acct.access_token != obs.access_token {
                acct.access_token = obs.access_token.clone();
                acct.expiry_timestamp = obs.expiry_timestamp;
                dirty = true;
            } else if acct.expiry_timestamp > now_secs + 4200
                && obs.expiry_timestamp <= now_secs + 4200
            {
                acct.expiry_timestamp = obs.expiry_timestamp;
                dirty = true;
            } else if acct.expiry_timestamp > now_secs + 4200 {
                acct.expiry_timestamp = now_secs - 60;
                dirty = true;
            }
            if sync_oauth_mode_fields(
                acct,
                effective_unified,
                obs.id_token.clone(),
                obs.granted_scopes.clone(),
            ) {
                dirty = true;
            }
        }
        if dirty {
            acct.updated_at = now_secs;
        }
        if doc.current_account_id.as_deref() != Some(acct.id.as_str()) {
            doc.current_account_id = Some(acct.id.clone());
            dirty = true;
        }
        if doc.pending_fresh_slot.is_some() || doc.pending_fresh_fingerprint.is_some() {
            doc.pending_fresh_slot = None;
            doc.pending_fresh_fingerprint = None;
            dirty = true;
        }
        return dirty;
    }
    if let Some(pending_slot) = doc.pending_fresh_slot.clone() {
        let slot_free = !doc.accounts.iter().any(|a| a.slot == pending_slot);
        if slot_free {
            let email = obs.email.clone().unwrap_or_else(|| {
                let suffix = &sha256(obs.refresh_token.as_bytes())[..6];
                format!("antigravity-{suffix}@local")
            });
            let fp = doc
                .pending_fresh_fingerprint
                .take()
                .unwrap_or_else(AntigravityDeviceFingerprint::fresh);
            let id = Uuid::new_v4().to_string();
            doc.accounts.push(AntigravityStoredAccount {
                id: id.clone(),
                slot: pending_slot,
                email,
                name: None,
                notes: None,
                plan_type: None,
                tier_verified: false,
                access_token: obs.access_token.clone(),
                refresh_token: obs.refresh_token.clone(),
                expiry_timestamp: obs.expiry_timestamp,
                id_token: obs.id_token.clone(),
                granted_scopes: obs.granted_scopes.clone(),
                project_id: None,
                is_gcp_tos: obs.is_gcp_tos,
                unified_oauth: obs.unified_oauth,
                fingerprint: fp,
                source: "fresh_slot_login".into(),
                created_at: now_secs,
                last_switched_at: Some(now_secs),
                updated_at: now_secs,
            });
            doc.current_account_id = Some(id);
            doc.pending_fresh_slot = None;
            return true;
        }
    }
    false
}

fn resolve_tier_probe_proxy(store: &StateStore) -> std::result::Result<Option<String>, ()> {
    let frame = crate::channel_policy_status::read_frame(store);
    let live_cc = frame
        .pointer("/live_egress/country")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let last_detect = store
        .read_json(
            &store.paths.base().join("last-environment-detection.json"),
            Value::Null,
        )
        .unwrap_or(Value::Null);
    let detect_cc = last_detect
        .pointer("/egress_reference/country")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let effective_cc = live_cc.or(detect_cc);
    let Some(cc) = effective_cc else {
        return Err(());
    };
    if cc.eq_ignore_ascii_case("CN") {
        return Err(());
    }

    let cfg = crate::config_store::ConfigStore {
        storage: store.clone(),
    }
    .load()
    .unwrap_or_default();
    let pf_armed = store
        .read_json(
            &store.paths.watch().join("state/pf-kernel-status.json"),
            Value::Null,
        )
        .ok()
        .and_then(|v| v.get("armed").and_then(Value::as_bool))
        .unwrap_or(false);

    if cfg.effective_vpn_source_mode() == agent_watch_core::vpn_profile::VpnSourceMode::Managed {
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], 18990).into();
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
            return Ok(Some("http://127.0.0.1:18990".into()));
        }
        return if pf_armed { Ok(None) } else { Err(()) };
    }
    let proxy = cfg.proxy_url.trim();
    if !proxy.is_empty() {
        Ok(Some(proxy.to_owned()))
    } else if pf_armed {
        Ok(None)
    } else {
        Err(())
    }
}

fn probe_google_code_assist_tier_with_token(
    store: &StateStore,
    access_token: &str,
) -> std::result::Result<(Option<String>, Option<String>), bool> {
    let tok = access_token.trim();
    if tok.is_empty()
        || tok.len() > 4096
        || tok
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\')
    {
        return Err(false);
    }
    if !Path::new("/usr/bin/curl").is_file() {
        return Err(false);
    }
    let Ok(proxy_opt) = resolve_tier_probe_proxy(store) else {
        return Err(false);
    };
    if let Some(ref p) = proxy_opt {
        if p.chars().any(|c| c.is_control() || c == '"' || c == '\\') {
            return Err(false);
        }
    }

    for endpoint in [
        "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
    ] {
        let mut curl_cfg = format!(
            "url = \"{endpoint}\"\nheader = \"Authorization: Bearer {tok}\"\nheader = \"Content-Type: application/json\"\nheader = \"User-Agent: antigravity/2.43.1 darwin/arm64\"\ndata = \"{{\\\"metadata\\\":{{\\\"ideType\\\":\\\"ANTIGRAVITY\\\",\\\"platform\\\":\\\"DARWIN_ARM64\\\",\\\"pluginType\\\":\\\"GEMINI\\\"}}}}\"\n"
        );
        if let Some(ref p) = proxy_opt {
            curl_cfg.push_str(&format!("proxy = \"{p}\"\n"));
        }
        let mut child = match Command::new("/usr/bin/curl")
            .args(["-sS", "--max-time", "5", "-w", "\n%{http_code}", "-K", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return Err(false),
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(curl_cfg.as_bytes());
        }
        let Ok(out) = child.wait_with_output() else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let Some((body, status_line)) = text.trim_end().rsplit_once('\n') else {
            continue;
        };
        let code = status_line.trim();
        if code == "401" {
            return Err(true);
        }
        if code == "200" {
            if let Ok(val) = serde_json::from_str::<Value>(body) {
                let (tier, proj) = extract_tier_from_load_code_assist_json(&val);
                if tier.is_some() {
                    return Ok((tier, proj));
                }
            }
        }
    }
    Err(false)
}

fn refresh_account_access_token_via_isolated_agy(
    store: &StateStore,
    acct: &AntigravityStoredAccount,
    now_secs: i64,
) -> Option<(String, i64)> {
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let proxy_opt = resolve_tier_probe_proxy(store).ok()?;
    let clients = detect_all_clients(&store.paths.home, &AntigravityClientPaths::default());
    let agy_bin = clients
        .iter()
        .find(|c| c.client == "cli" && c.installed)
        .map(|c| PathBuf::from(&c.resolved_path))
        .filter(|p| p.is_file())?;
    let canon_agy = fs::canonicalize(&agy_bin).ok()?;

    let temp_root = std::env::temp_dir().join(format!("watch-agy-tier-{}", Uuid::new_v4()));
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&temp_root).ok()?;
    let _guard = TempDirGuard(temp_root.clone());

    let gemini_dir = temp_root.join(".gemini");
    let cli_dir = gemini_dir.join("antigravity-cli");
    ensure_private_0700_dir_no_symlink(&gemini_dir).ok()?;
    ensure_private_0700_dir_no_symlink(&cli_dir).ok()?;

    let mut expired_copy = acct.clone();
    expired_copy.expiry_timestamp = now_secs.saturating_sub(120);
    let payload = build_system_credential_json(&expired_copy, acct.unified_oauth, expired_copy.expiry_timestamp, now_secs);
    let (active_file, label) = if acct.unified_oauth {
        (CLI_UNIFIED_TOKEN_FILE, "cli_unified_file")
    } else {
        (CLI_TOKEN_FILE, "cli_personal_file")
    };
    let tok_path = cli_dir.join(active_file);
    atomic_write_0600(&tok_path, payload.as_bytes()).ok()?;
    if acct.unified_oauth {
        let _ = atomic_write_0600(&cli_dir.join(CLI_UNIFIED_SESSION_FILE), b"");
    }

    let mut cmd = Command::new(&canon_agy);
    cmd.args(["usage", "--json"])
        .current_dir(&temp_root)
        .env("HOME", &temp_root)
        .env("USERPROFILE", &temp_root)
        .env("TMPDIR", &temp_root)
        .env("GEMINI_HOME", &gemini_dir)
        .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .env("NO_BROWSER", "1")
        .env("AGY_UNIFIED_LOGIN", if acct.unified_oauth { "1" } else { "0" })
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(ref p) = proxy_opt {
        cmd.env("HTTPS_PROXY", p)
            .env("HTTP_PROXY", p)
            .env("https_proxy", p)
            .env("http_proxy", p);
    }
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(60));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let refreshed_raw = fs::read_to_string(&tok_path).ok()?;
    let obs = parse_credential_json_str(&refreshed_raw, label, now_secs)?;
    if !obs.access_token.is_empty() && obs.access_token != acct.access_token {
        Some((obs.access_token, obs.expiry_timestamp.max(now_secs + 1800)))
    } else {
        None
    }
}

fn verify_slot_tier_against_google(
    store: &StateStore,
    acct: &mut AntigravityStoredAccount,
    allow_agy_token_refresh: bool,
    now_secs: i64,
) -> bool {
    let mut dirty = false;
    let token_seemingly_fresh = !acct.access_token.is_empty() && acct.expiry_timestamp > now_secs + 30;
    let mut probe_res = if token_seemingly_fresh {
        Some(probe_google_code_assist_tier_with_token(store, &acct.access_token))
    } else {
        None
    };

    let needs_refresh = matches!(probe_res, None | Some(Err(true)));
    if needs_refresh && allow_agy_token_refresh && !acct.refresh_token.trim().is_empty() {
        if let Some((new_access, new_exp)) =
            refresh_account_access_token_via_isolated_agy(store, acct, now_secs)
        {
            acct.access_token = new_access;
            acct.expiry_timestamp = new_exp;
            acct.updated_at = now_secs;
            dirty = true;
            probe_res = Some(probe_google_code_assist_tier_with_token(
                store,
                &acct.access_token,
            ));
        }
    }

    if let Some(Ok((Some(tier), proj))) = probe_res {
        if acct.plan_type.as_deref() != Some(tier.as_str()) {
            acct.plan_type = Some(tier);
            dirty = true;
        }
        if !acct.tier_verified {
            acct.tier_verified = true;
            dirty = true;
        }
        if let Some(p) = proj {
            if acct.project_id.as_deref() != Some(p.as_str()) {
                acct.project_id = Some(p);
                dirty = true;
            }
        }
    }
    dirty
}

pub fn status(store: &StateStore) -> Result<Value> {
    status_with_options(store, false)
}

pub fn status_with_options(store: &StateStore, online_refresh: bool) -> Result<Value> {
    let _online_lock = if online_refresh {
        store.lock("operation", None).ok()
    } else {
        None
    };
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let mut doc = load_vault_readonly(store);
    let live = observe_live_antigravity_readonly(home, now_secs);
    let mut vault_dirty = online_refresh && auto_write_back_if_needed(&mut doc, live.as_ref(), now_secs);

    let mut probe_targets: Vec<&mut AntigravityStoredAccount> = doc
        .accounts
        .iter_mut()
        .filter(|_| online_refresh)
        .collect();
    if probe_targets.len() == 1 {
        if verify_slot_tier_against_google(store, probe_targets[0], online_refresh, now_secs) {
            vault_dirty = true;
        }
    } else if probe_targets.len() > 1 {
        let probed_dirty = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(probe_targets.len());
            for acct in probe_targets {
                let st = store.clone();
                handles.push(s.spawn(move || {
                    verify_slot_tier_against_google(&st, acct, online_refresh, now_secs)
                }));
            }
            let mut any = false;
            for h in handles {
                if h.join().unwrap_or(false) {
                    any = true;
                }
            }
            any
        });
        if probed_dirty {
            vault_dirty = true;
        }
    }
    if vault_dirty && !doc.read_degraded {
        let _ = save_vault(store, &doc);
    }

    let matched_idx = live
        .as_ref()
        .and_then(|obs| find_matching_account_index(&doc.accounts, obs));
    let effective_current_id = matched_idx
        .map(|i| doc.accounts[i].id.clone())
        .or_else(|| {
            doc.current_account_id
                .as_ref()
                .filter(|cid| doc.accounts.iter().any(|a| &a.id == *cid))
                .cloned()
        });
    let effective_current_slot = effective_current_id
        .as_deref()
        .and_then(|cid| doc.accounts.iter().find(|a| a.id == cid))
        .map(|a| a.slot.clone());

    let highest_occupied_idx = doc
        .accounts
        .iter()
        .filter_map(|a| slot_letter_to_index(&a.slot))
        .max();
    let total_slot_cards = match highest_occupied_idx {
        None => 1,
        Some(max_idx) => {
            let needed = max_idx + 1;
            let all_filled = (0..needed).all(|i| {
                let lbl = index_to_slot_letter(i);
                doc.accounts.iter().any(|a| a.slot == lbl)
            });
            if all_filled {
                needed + 1
            } else {
                needed
            }
        }
    };
    let recommended_empty_slot = (0..=total_slot_cards)
        .map(index_to_slot_letter)
        .find(|lbl| !doc.accounts.iter().any(|a| &a.slot == lbl))
        .unwrap_or_else(|| next_free_slot_letter(&doc.accounts));

    let active_unassigned = match (&live, matched_idx) {
        (Some(obs), None) => Some(json!({
            "email": obs.email.clone().unwrap_or_else(|| "已登录 Antigravity 账号".into()),
            "unified_oauth": obs.unified_oauth,
            "source": obs.source_label,
            "recommended_slot": recommended_empty_slot,
        })),
        _ => None,
    };

    let clients = detect_all_clients(home, &doc.client_paths);
    let cockpit_total = count_cockpit_importable_accounts(home);
    let cockpit_root = locate_cockpit_root(home).map(|p| p.to_string_lossy().into_owned());

    let resolve_plan_type = |acct: &AntigravityStoredAccount| -> Option<String> {
        acct.plan_type
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && !s.eq_ignore_ascii_case("personal")
                    && !s.eq_ignore_ascii_case("unified")
            })
            .map(normalize_antigravity_tier_badge)
    };

    let accounts_json: Vec<Value> = doc
        .accounts
        .iter()
        .enumerate()
        .map(|(idx, acct)| {
            let is_current = effective_current_id.as_deref() == Some(acct.id.as_str());
            let passport = read_slot_passport_value(store, "antigravity", &acct.slot)
                .or_else(|| read_slot_passport_value(store, "antigravity", &acct.id));
            json!({
                "id": acct.id,
                "slot": acct.slot,
                "index": idx + 1,
                "stored": true,
                "account_uid": acct.id,
                "email": acct.email,
                "name": acct.name,
                "notes": acct.notes,
                "plan_type": resolve_plan_type(acct),
                "current": is_current,
                "unified_oauth": acct.unified_oauth,
                "missing_desktop_scope": acct.missing_desktop_oauth_scope(),
                "project_id": acct.project_id,
                "is_gcp_tos": acct.is_gcp_tos,
                "device_id_short": acct.fingerprint.short_label(),
                "source": acct.source,
                "created_at": acct.created_at,
                "last_switched_at": acct.last_switched_at,
                "slot_passport": passport,
            })
        })
        .collect();

    let slots_json: Vec<Value> = (0..total_slot_cards)
        .map(|slot_idx| {
            let slot_label = index_to_slot_letter(slot_idx);
            if let Some(acct) = doc.accounts.iter().find(|a| a.slot == slot_label) {
                let is_current = effective_current_id.as_deref() == Some(acct.id.as_str());
                let passport = read_slot_passport_value(store, "antigravity", &acct.slot)
                    .or_else(|| read_slot_passport_value(store, "antigravity", &acct.id));
                json!({
                    "slot": slot_label,
                    "id": acct.id,
                    "stored": true,
                    "current": is_current,
                    "email": acct.email,
                    "name": acct.name,
                    "notes": acct.notes,
                    "plan_type": resolve_plan_type(acct),
                    "unified_oauth": acct.unified_oauth,
                    "missing_desktop_scope": acct.missing_desktop_oauth_scope(),
                    "project_id": acct.project_id,
                    "is_gcp_tos": acct.is_gcp_tos,
                    "device_id_short": acct.fingerprint.short_label(),
                    "source": acct.source,
                    "created_at": acct.created_at,
                    "last_switched_at": acct.last_switched_at,
                    "slot_passport": passport,
                })
            } else {
                let passport = read_slot_passport_value(store, "antigravity", &slot_label);
                json!({
                    "slot": slot_label,
                    "id": slot_label,
                    "stored": false,
                    "current": false,
                    "email": "",
                    "name": Value::Null,
                    "notes": Value::Null,
                    "plan_type": Value::Null,
                    "unified_oauth": false,
                    "missing_desktop_scope": false,
                    "project_id": Value::Null,
                    "is_gcp_tos": Value::Null,
                    "device_id_short": "",
                    "source": "",
                    "created_at": 0,
                    "last_switched_at": Value::Null,
                    "slot_passport": passport,
                })
            }
        })
        .collect();

    Ok(json!({
        "status": "ok",
        "schema": 2,
        "product": "antigravity",
        "current": effective_current_slot,
        "current_account_id": effective_current_id,
        "accounts": accounts_json,
        "slots": slots_json,
        "active_unassigned": active_unassigned,
        "clients": clients,
        "cockpit_import": {
            "available": cockpit_total > 0,
            "count": cockpit_total,
            "path": cockpit_root,
        }
    }))
}

pub fn check_health(store: &StateStore) -> Result<Value> {
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let doc = load_vault_readonly(store);
    let clients = detect_all_clients(home, &doc.client_paths);
    let live = observe_live_antigravity_readonly(home, now_secs);
    let vscdb = ide_vscdb_path(home);
    let vscdb_machine_id = read_vscdb_items(&vscdb, &[SERVICE_MACHINE_ID_KEY])
        .ok()
        .and_then(|m| m.get(SERVICE_MACHINE_ID_KEY).cloned())
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.trim().is_empty());

    let desktop_info = clients.iter().find(|c| c.client == "antigravity");
    let ide_info = clients.iter().find(|c| c.client == "antigravity_ide");
    let cli_info = clients.iter().find(|c| c.client == "cli");

    let checks = vec![
        json!({
            "id": "vault",
            "title": "本地加密账号库 (AES-256-GCM)",
            "status": "ok",
            "summary": format!("已存档 {} 号", doc.accounts.len()),
            "detail": format!("已加密存档 {} 个 Antigravity 账号，零明文 Token 暴露", doc.accounts.len()),
        }),
        json!({
            "id": "desktop_client",
            "title": "Antigravity 独立桌面端",
            "status": if desktop_info.is_some_and(|c| c.installed) { "ok" } else { "info" },
            "summary": match desktop_info {
                Some(c) if c.installed => c.version.clone().unwrap_or_else(|| "已安装".into()),
                _ => "未安装".into(),
            },
            "detail": match desktop_info {
                Some(c) if c.installed => format!(
                    "已检测到 {} ({})",
                    c.resolved_path,
                    c.version.as_deref().unwrap_or("版本已识别")
                ),
                _ => "未安装独立桌面端（不影响 Antigravity IDE 或 agy CLI 使用）".into(),
            }
        }),
        json!({
            "id": "ide_client",
            "title": "Antigravity IDE 与 state.vscdb",
            "status": if ide_info.is_some_and(|c| c.installed && c.initialized) { "ok" } else { "info" },
            "summary": match ide_info {
                Some(c) if c.installed => format!(
                    "{} · {}",
                    c.version.as_deref().unwrap_or("已安装"),
                    if c.initialized { "已初始化" } else { "待初始化" }
                ),
                _ => "未安装".into(),
            },
            "detail": match ide_info {
                Some(c) if c.installed => format!(
                    "{} ({}) · state.vscdb {}",
                    c.resolved_path,
                    c.version.as_deref().unwrap_or("已安装"),
                    if c.initialized { "已初始化" } else { "待首次启动初始化" }
                ),
                _ => "未安装 Antigravity IDE".into(),
            }
        }),
        json!({
            "id": "cli_client",
            "title": "Antigravity CLI (agy) 与独立登录容器",
            "status": if cli_info.is_some_and(|c| c.installed) { "ok" } else { "info" },
            "summary": if cli_info.is_some_and(|c| c.installed) { "支持独立容器" } else { "未检测到 agy" },
            "detail": match cli_info {
                Some(c) if c.installed => format!("已检测到 {}，支持 0700 独立 HOME 容器多号并发", c.resolved_path),
                _ => "未检测到 ~/.gemini/bin/agy".into(),
            }
        }),
        json!({
            "id": "live_credential",
            "title": "本机当前凭据静默核对（免钥匙串弹窗）",
            "status": if live.is_some() { "ok" } else { "info" },
            "summary": match &live {
                Some(obs) => obs.email.clone().unwrap_or_else(|| "已识别".into()),
                None => "未登录".into(),
            },
            "detail": match live {
                Some(obs) => format!(
                    "已识别 {} ({} · {})",
                    obs.email.as_deref().unwrap_or("活跃凭据"),
                    if obs.unified_oauth { "Unified OAuth" } else { "Personal OAuth" },
                    obs.source_label
                ),
                None => "当前未检测到本地活跃凭据文件".into(),
            }
        }),
        json!({
            "id": "fingerprint_isolation",
            "title": "原生设备标识观测（只读，未修改）",
            "status": "ok",
            "summary": "保留原生标识",
            "detail": format!(
                "监督模式不写入、不生成或伪造设备标识；当前 IDE 原生 serviceMachineId: {}",
                vscdb_machine_id.as_deref().unwrap_or("未检测到")
            ),
        }),
    ];

    Ok(json!({
        "status": "ok",
        "product": "antigravity",
        "checked_at": native::now(),
        "healthy": true,
        "checks": checks,
        "message": "Antigravity 三端凭据与独立指纹体检完成",
    }))
}

// MARK: - Save Current / Token Import / Path Override / Cockpit Import / Unbind

pub fn save_or_update(
    store: &StateStore,
    target_id: Option<&str>,
    input: Option<&Value>,
) -> Result<Value> {
    let _op = store.lock("operation", None)?;
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let mut doc = load_vault(store);

    // 1. Optional client launch path overrides update
    if let Some(paths_obj) = input.and_then(|v| v.get("client_paths")).and_then(Value::as_object) {
        let norm = |v: Option<&Value>| -> Option<String> {
            v.and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        if paths_obj.contains_key("antigravity") {
            doc.client_paths.antigravity = norm(paths_obj.get("antigravity"));
        }
        if paths_obj.contains_key("antigravity_ide") {
            doc.client_paths.antigravity_ide = norm(paths_obj.get("antigravity_ide"));
        }
        if paths_obj.contains_key("antigravity_cli") {
            doc.client_paths.antigravity_cli = norm(paths_obj.get("antigravity_cli"));
        }
        save_vault(store, &doc)?;
        if input.and_then(|v| v.get("only_paths")).and_then(Value::as_bool) == Some(true) {
            let mut st = status(store)?;
            st["only_paths"] = json!(true);
            return Ok(st);
        }
    }

    // 2. Metadata-only edit on an existing account (`notes` / `name` / `plan_type`)
    if let Some(tid) = target_id.filter(|t| *t != "new" && !t.is_empty()) {
        if let Some(inp) = input {
            if inp.get("metadata_only").and_then(Value::as_bool) == Some(true) {
                let idx = find_account_index_by_slot_or_id(&doc.accounts, tid)
                    .ok_or_else(|| agy_err("account_not_found", "未找到指定的 Antigravity 槽位账号"))?;
                let acct = &mut doc.accounts[idx];
                if let Some(notes) = inp.get("notes").and_then(Value::as_str) {
                    let t = notes.trim();
                    acct.notes = (!t.is_empty()).then(|| t.to_owned());
                }
                if let Some(name) = inp.get("name").and_then(Value::as_str) {
                    let t = name.trim();
                    acct.name = (!t.is_empty()).then(|| t.to_owned());
                }
                if let Some(plan) = inp.get("plan_type").and_then(Value::as_str) {
                    let t = plan.trim();
                    acct.plan_type = (!t.is_empty()).then(|| normalize_antigravity_tier_badge(t));
                    acct.tier_verified = acct.plan_type.is_some();
                }
                acct.updated_at = now_secs;
                let edited_slot = acct.slot.clone();
                save_vault(store, &doc)?;
                let mut st = status(store)?;
                st["slot"] = json!(edited_slot);
                return Ok(st);
            }
        }
    }

    // 3. Token / JSON manual import via stdin (`raw_token_json` or `refresh_token` + `email`)
    if let Some(inp) = input {
        let direct_payload = inp
            .get("raw_token_json")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                inp.get("refresh_token")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|_| inp.to_string())
            });
        if let Some(raw_payload) = direct_payload {
            let preferred_slot = target_id
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && !matches!(
                            s.to_ascii_lowercase().as_str(),
                            "new" | "auto" | "import" | "sync-legacy"
                        )
                })
                .map(|s| s.to_ascii_uppercase())
                .filter(|s| slot_letter_to_index(s).is_some());
            let imported_slots = import_pasted_token_payload(
                &mut doc,
                &raw_payload,
                inp,
                preferred_slot.as_deref(),
                now_secs,
            )?;
            let count = imported_slots.len();
            let first_slot = imported_slots[0].clone();
            save_vault(store, &doc)?;
            let mut st = status(store)?;
            st["slot"] = json!(first_slot);
            st["imported_slots"] = json!(imported_slots);
            st["message"] = json!(format!("已成功导入 {count} 个 Antigravity 账号"));
            return Ok(st);
        }
    }

    // 4. Save current live logged-in Antigravity account on this Mac (explicit user action:
    // checks disk mirrors first, then falls back to Keychain `service="gemini"` if needed).
    let live = observe_live_antigravity_readonly(home, now_secs).or_else(|| {
        if !crate::pf_enforcer::is_real_process_user_home(home) {
            return None;
        }
        read_keychain_secret_explicit(KEYCHAIN_UNIFIED_USER)
            .and_then(|s| parse_credential_json_str(&s, "keychain_unified", now_secs))
            .or_else(|| {
                read_keychain_secret_explicit(KEYCHAIN_LEGACY_USER)
                    .and_then(|s| parse_credential_json_str(&s, "keychain_personal", now_secs))
            })
    });
    let obs = live.ok_or_else(|| {
        agy_err(
            "antigravity_not_logged_in",
            "未检测到本机已登录的 Antigravity 凭据；请先在 Antigravity 或 Antigravity IDE 完成登录，或从 Cockpit Tools / JSON 导入。",
        )
    })?;
    let email = obs
        .email
        .clone()
        .or_else(|| {
            input
                .and_then(|v| v.get("email"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            let suffix = &sha256(obs.refresh_token.as_bytes())[..6];
            format!("antigravity-{suffix}@local")
        });

    let requested_slot = target_id
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !matches!(
                    s.to_ascii_lowercase().as_str(),
                    "new" | "auto" | "import" | "sync-legacy"
                )
        })
        .map(|s| s.to_ascii_uppercase())
        .filter(|s| slot_letter_to_index(s).is_some());

    let existing_idx = target_id
        .filter(|t| *t != "new" && !t.is_empty())
        .and_then(|tid| find_account_index_by_slot_or_id(&doc.accounts, tid))
        .or_else(|| find_matching_account_index(&doc.accounts, &obs));

    // Inherit current IDE `serviceMachineId` when archiving the live account for the first time
    // so the currently logged-in account keeps its original machine fingerprint!
    let live_service_mid = read_vscdb_items(&ide_vscdb_path(home), &[SERVICE_MACHINE_ID_KEY])
        .ok()
        .and_then(|m| m.get(SERVICE_MACHINE_ID_KEY).cloned())
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let (live_probed_tier, live_probed_proj) =
        match probe_google_code_assist_tier_with_token(store, &obs.access_token) {
            Ok((tier, proj)) => (tier, proj),
            Err(_) => (None, None),
        };

    let (saved_id, saved_slot) = if let Some(idx) = existing_idx {
        let acct = &mut doc.accounts[idx];
        acct.email = email.clone();
        acct.access_token = obs.access_token;
        acct.refresh_token = obs.refresh_token;
        acct.expiry_timestamp = obs.expiry_timestamp;
        if let Some(t) = live_probed_tier {
            acct.plan_type = Some(t);
            acct.tier_verified = true;
        }
        if live_probed_proj.is_some() {
            acct.project_id = live_probed_proj;
        }
        if obs.is_gcp_tos.is_some() {
            acct.is_gcp_tos = obs.is_gcp_tos;
        }
        let _ = sync_oauth_mode_fields(
            acct,
            obs.unified_oauth,
            obs.id_token,
            obs.granted_scopes,
        );
        acct.updated_at = now_secs;
        (acct.id.clone(), acct.slot.clone())
    } else {
        let mut fp = AntigravityDeviceFingerprint::fresh();
        if let Some(smid) = live_service_mid {
            fp.service_machine_id = smid;
        }
        let id = Uuid::new_v4().to_string();
        let slot = requested_slot
            .filter(|s| !doc.accounts.iter().any(|a| &a.slot == s))
            .unwrap_or_else(|| next_free_slot_letter(&doc.accounts));
        doc.accounts.push(AntigravityStoredAccount {
            id: id.clone(),
            slot: slot.clone(),
            email: email.clone(),
            name: None,
            notes: input
                .and_then(|v| v.get("notes"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            plan_type: live_probed_tier.clone(),
            tier_verified: live_probed_tier.is_some(),
            access_token: obs.access_token,
            refresh_token: obs.refresh_token,
            expiry_timestamp: obs.expiry_timestamp,
            id_token: obs.id_token,
            granted_scopes: obs.granted_scopes,
            project_id: live_probed_proj,
            is_gcp_tos: obs.is_gcp_tos,
            unified_oauth: obs.unified_oauth,
            fingerprint: fp,
            source: "local_capture".into(),
            created_at: now_secs,
            last_switched_at: Some(now_secs),
            updated_at: now_secs,
        });
        (id, slot)
    };

    doc.current_account_id = Some(saved_id);
    doc.pending_fresh_slot = None;
    doc.pending_fresh_fingerprint = None;
    save_vault(store, &doc)?;
    let mut st = status(store)?;
    st["slot"] = json!(saved_slot);
    st["message"] = json!(format!(
        "已将当前登录账号 {email} 加密归档至槽位 {saved_slot}（保留原生设备标识只读不变）"
    ));
    Ok(st)
}

fn import_pasted_token_payload(
    doc: &mut AntigravityVaultDoc,
    raw: &str,
    extra: &Value,
    mut preferred_first_slot: Option<&str>,
    now_secs: i64,
) -> Result<Vec<String>> {
    let items: Vec<Value> = if let Ok(val) = serde_json::from_str::<Value>(raw) {
        match val {
            Value::Array(arr) => arr,
             obj @ Value::Object(_) => vec![obj],
            _ => Vec::new(),
        }
    } else if raw.starts_with("1//") {
        let email = extra
            .get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                agy_err(
                    "email_required_for_refresh_token",
                    "直接粘贴裸 refresh_token (1//...) 时请填写对应 Google 邮箱",
                )
            })?;
        vec![json!({
            "email": email,
            "refresh_token": raw,
        })]
    } else {
        return Err(agy_err(
            "invalid_antigravity_token_input",
            "无法解析输入的 JSON 或 Refresh Token",
        ));
    };

    let mut imported_slots: Vec<String> = Vec::new();
    for item in items {
        let tok = item.get("token").unwrap_or(&item);
        let Some(rt) = tok
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let access = tok
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        let id_tok = tok
            .get("id_token")
            .or_else(|| item.get("id_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let scopes = tok
            .get("granted_scopes")
            .or_else(|| tok.get("scope"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let email = item
            .get("email")
            .or_else(|| item.get("id_token_email"))
            .or_else(|| tok.get("email"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| verified_email_from_jwt(id_tok.as_deref()))
            .or_else(|| {
                extra
                    .get("email")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| {
                let short = &sha256(rt.as_bytes())[..6];
                format!("imported-{short}@antigravity")
            });
        let expiry = tok
            .get("expiry_timestamp")
            .and_then(Value::as_i64)
            .unwrap_or(now_secs + 3600);
        let explicit_unified = item.get("unified").and_then(Value::as_bool) == Some(true)
            || tok.get("unified").and_then(Value::as_bool) == Some(true);
        let mode_hint = tok
            .get("oauth_mode")
            .or_else(|| item.get("oauth_mode"))
            .or_else(|| tok.get("oauth_client_key"))
            .or_else(|| item.get("oauth_client_key"))
            .and_then(Value::as_str);
        let unified = explicit_unified
            || detect_unified_oauth(id_tok.as_deref(), scopes.as_deref(), mode_hint);
        let scopes = scopes.or_else(|| unified.then(|| UNIFIED_FLEXIBLE_SCOPE.to_owned()));
        let plan_type = item
            .pointer("/quota/subscription_tier")
            .or_else(|| item.get("plan_type"))
            .and_then(Value::as_str)
            .map(normalize_antigravity_tier_badge);
        let notes = item
            .get("notes")
            .or_else(|| extra.get("notes"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(existing) = doc
            .accounts
            .iter()
            .find(|a| a.refresh_token == rt || a.email.eq_ignore_ascii_case(&email))
        {
            return Err(agy_err(
                "antigravity_account_already_exists",
                &format!(
                    "账号 {} 已存在于槽位 {}；为防止覆盖已有账号，请先解绑该槽位后再重新导入。",
                    existing.email, existing.slot
                ),
            ));
        } else {
            let slot = preferred_first_slot
                .take()
                .filter(|s| !doc.accounts.iter().any(|a| a.slot == *s))
                .map(str::to_owned)
                .unwrap_or_else(|| next_free_slot_letter(&doc.accounts));
            doc.accounts.push(AntigravityStoredAccount {
                id: Uuid::new_v4().to_string(),
                slot,
                email,
                name: None,
                notes,
                plan_type,
                tier_verified: false,
                access_token: access,
                refresh_token: rt.to_owned(),
                expiry_timestamp: expiry,
                id_token: id_tok,
                granted_scopes: scopes,
                project_id: tok
                    .get("project_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "aicode-consumers")
                    .map(str::to_owned),
                is_gcp_tos: tok.get("is_gcp_tos").and_then(Value::as_bool),
                unified_oauth: unified,
                fingerprint: AntigravityDeviceFingerprint::fresh(),
                source: "token_import".into(),
                created_at: now_secs,
                last_switched_at: None,
                updated_at: now_secs,
            });
            if let Some(last) = doc.accounts.last() {
                imported_slots.push(last.slot.clone());
            }
        }
    }

    if imported_slots.is_empty() {
        return Err(agy_err(
            "no_valid_tokens_found",
            "输入内容中未找到包含有效 refresh_token 的账号记录",
        ));
    }
    Ok(imported_slots)
}

pub fn import_from_cockpit(store: &StateStore, apply: bool) -> Result<Value> {
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let discovered = read_cockpit_accounts_readonly(home, now_secs)?;
    if !apply {
        let preview: Vec<Value> = discovered
            .iter()
            .map(|a| {
                json!({
                    "id": a.id,
                    "email": a.email,
                    "plan_type": a.plan_type,
                    "unified_oauth": a.unified_oauth,
                    "missing_desktop_scope": a.missing_desktop_oauth_scope(),
                    "device_id_short": a.fingerprint.short_label(),
                })
            })
            .collect();
        return Ok(json!({
            "status": "ok",
            "applied": false,
            "discovered_count": preview.len(),
            "accounts": preview,
            "message": format!("只读预览：可从 Cockpit Tools 无损导入 {} 个账号及绑定指纹", preview.len()),
        }));
    }

    let _op = store.lock("operation", None)?;
    let mut doc = load_vault(store);
    let mut added = 0usize;
    let mut updated = 0usize;
    for item in discovered {
        if let Some(existing) = doc.accounts.iter_mut().find(|a| {
            a.id == item.id
                || a.refresh_token == item.refresh_token
                || a.email.eq_ignore_ascii_case(&item.email)
        }) {
            existing.refresh_token = item.refresh_token;
            if !item.access_token.is_empty() {
                existing.access_token = item.access_token;
                existing.expiry_timestamp = item.expiry_timestamp;
            }
            if item.plan_type.is_some() {
                existing.plan_type = item.plan_type;
            }
            if existing.notes.is_none() && item.notes.is_some() {
                existing.notes = item.notes;
            }
            if item.project_id.is_some() {
                existing.project_id = item.project_id;
            }
            if item.is_gcp_tos.is_some() {
                existing.is_gcp_tos = item.is_gcp_tos;
            }
            let _ = sync_oauth_mode_fields(
                existing,
                item.unified_oauth,
                item.id_token,
                item.granted_scopes,
            );
            existing.updated_at = now_secs;
            updated += 1;
        } else {
            let mut item = item;
            item.slot = next_free_slot_letter(&doc.accounts);
            doc.accounts.push(item);
            added += 1;
        }
    }
    save_vault(store, &doc)?;
    let mut st = status(store)?;
    st["imported_added"] = json!(added);
    st["imported_updated"] = json!(updated);
    st["message"] = json!(format!(
        "已从 Cockpit Tools 无损导入 {} 个新账号（同步更新 {} 个已有账号，原样保留绑定设备指纹）",
        added, updated
    ));
    Ok(st)
}

pub fn unbind_account(store: &StateStore, account_id: &str) -> Result<Value> {
    unbind_account_with_options(store, account_id, false)
}

pub fn clear_unassigned_antigravity_live_login(store: &StateStore) -> Result<Value> {
    let _op = store.lock("operation", None)?;
    let (d_pids, i_pids, c_pids) = collect_running_client_pids_for_home(&store.paths.home);
    if !d_pids.is_empty() || !i_pids.is_empty() || !c_pids.is_empty() {
        return Err(agy_err(
            "antigravity_client_running",
            "请先退出正在运行的 Antigravity 客户端，再清空本机未归槽登录凭证",
        ));
    }
    let mut doc = load_vault(store);
    let now_secs = crate::native::now() as i64;
    match observe_live_antigravity_readonly(&store.paths.home, now_secs) {
        Some(live_obs) => {
            if let Some(archived) = doc.accounts.iter().find(|acc| {
                (!acc.refresh_token.is_empty() && live_obs.refresh_token == acc.refresh_token)
                    || live_obs
                        .email
                        .as_deref()
                        .is_some_and(|e| !acc.email.is_empty() && e.eq_ignore_ascii_case(&acc.email))
            }) {
                return Err(agy_err(
                    "live_login_is_archived_slot",
                    &format!(
                        "本机当前登录账号已归属槽位 {}（{}），不属于未归槽登录；如需退出该槽位请对该槽位执行解绑并退出登录",
                        archived.slot, archived.email
                    ),
                ));
            }
        }
        None if has_any_shared_antigravity_credentials(&store.paths.home) => {
            return Err(agy_err(
                "live_identity_unverified",
                "无法核实当前本机 Antigravity 实际登录身份，已拒绝清除共享凭证",
            ));
        }
        None => {}
    }
    clear_shared_credentials_for_fresh_login(&store.paths.home)?;
    doc.current_account_id = None;
    save_vault(store, &doc)?;
    let mut st = status(store)?;
    st["cleared_live_login"] = json!(true);
    st["message"] = json!("已安全退出并清空本机未归槽的 Antigravity 登录凭证。");
    Ok(st)
}

pub fn unbind_account_with_options(
    store: &StateStore,
    account_id: &str,
    purge_live_login: bool,
) -> Result<Value> {
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        return Err(agy_err("invalid_account", "请指定要解绑的 Antigravity 槽位"));
    }
    let _op = store.lock("operation", None)?;
    let mut doc = load_vault(store);
    let idx = find_account_index_by_slot_or_id(&doc.accounts, trimmed)
        .ok_or_else(|| agy_err("account_not_found", "未找到要解绑的 Antigravity 槽位账号"))?;
    let target_preview = &doc.accounts[idx];
    let was_current = doc.current_account_id.as_deref() == Some(target_preview.id.as_str());

    // §4.3, R15: Before clearing shared live credentials, we MUST positively verify the live
    // local client holds THIS account's identity. If live identity cannot be read (`None`) while
    // shared credential files exist on disk, NEVER fall back to `was_current` — refuse to clear!
    let now_secs = crate::native::now() as i64;
    let live_obs = observe_live_antigravity_readonly(&store.paths.home, now_secs);
    let live_matches_removed = match live_obs.as_ref() {
        Some(obs) => {
            (!target_preview.refresh_token.is_empty()
                && obs.refresh_token == target_preview.refresh_token)
                || (!target_preview.email.is_empty()
                    && obs
                        .email
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(&target_preview.email)))
        }
        None => {
            if purge_live_login && has_any_shared_antigravity_credentials(&store.paths.home) {
                return Err(agy_err(
                    "live_identity_unverified",
                    "无法读取当前本机 Antigravity 实际登录身份，已拒绝清除共享登录凭证",
                ));
            }
            false
        }
    };
    if purge_live_login && live_matches_removed {
        let (d_pids, i_pids, c_pids) = collect_running_client_pids_for_home(&store.paths.home);
        if !d_pids.is_empty() || !i_pids.is_empty() || !c_pids.is_empty() {
            return Err(agy_err(
                "antigravity_client_running",
                "请先退出正在运行的 Antigravity 客户端，再彻底移除并退出当前本机登录凭证",
            ));
        }
    }

    let removed = doc.accounts.remove(idx);
    crate::current_review::record_pre_reset_egress_snapshot(
        store,
        "antigravity",
        &removed.slot,
        "unbind",
    );
    if was_current {
        doc.current_account_id = None;
    }
    save_vault(store, &doc)?;

    let mut actually_purged_live = false;
    let mut preserved_distinct_live = false;
    let mut cleanup_pending: Vec<String> = Vec::new();
    let mut cleanup_error_msg: Option<String> = None;
    if purge_live_login {
        if live_matches_removed {
            match clear_shared_credentials_for_fresh_login(&store.paths.home) {
                Ok(()) => {
                    actually_purged_live = true;
                }
                Err(clean_err) => {
                    cleanup_pending.push(clean_err.code);
                    cleanup_error_msg = Some(clean_err.message);
                }
            }
        } else {
            preserved_distinct_live = true;
        }
    }
    remove_isolated_cli_tokens(store, &removed.id);
    crate::controlled_browser::purge_slot_browser_profile(store, "antigravity", &removed.slot);

    let mut st = status(store)?;
    st["purged_live_login"] = json!(actually_purged_live);
    if preserved_distinct_live {
        st["preserved_distinct_live_login"] = json!(true);
    }
    if !cleanup_pending.is_empty() {
        st["cleanup_pending"] = json!(cleanup_pending);
        if let Some(ref em) = cleanup_error_msg {
            st["cleanup_error"] = json!(em);
        }
        st["message"] = json!(format!(
            "槽位 {} 归档已移除，但共享登录凭证清理未完全确认（进入 cleanup_pending 隔离核验，槽位暂不释放）",
            removed.slot
        ));
        return Ok(st);
    }
    st["message"] = json!(if actually_purged_live {
        format!(
            "已彻底移除槽位 {} ({}) 存档并退出本机当前匹配的登录凭证",
            removed.slot, removed.email
        )
    } else if preserved_distinct_live {
        format!(
            "已移除槽位 {} ({}) 存档；检测到本机当前共享登录属于另一账号，已安全保留当前登录态不被误删",
            removed.slot, removed.email
        )
    } else {
        format!(
            "已解绑并清空槽位 {} ({}) 的存档（不会强制退出正在运行的客户端）",
            removed.slot, removed.email
        )
    });
    Ok(st)
}

// MARK: - Stage 1 → Stage 2 → Stage 3 Three-Client Switch & Launch Pipeline

#[derive(Debug, Clone)]
pub struct AntigravitySwitchOptions {
    pub account_id: String,
    pub client: AntigravityClientKind,
    pub launch: bool,
    pub hot_reload: bool,
    pub isolated_cli: bool,
    pub copy_only: bool,
    pub working_dir: Option<String>,
    pub terminal: Option<String>,
    pub custom_command: Option<String>,
    pub client_path_override: Option<String>,
}

pub(crate) fn fresh_id_token_for_write(id_token: Option<&str>, now_secs: i64) -> Option<&str> {
    let trimmed = id_token.map(str::trim).filter(|s| !s.is_empty())?;
    let claims = decode_jwt_claims(trimmed)?;
    if let Some(exp) = claims.get("exp").and_then(Value::as_i64) {
        if exp <= now_secs + 60 {
            return None;
        }
    }
    Some(trimmed)
}

fn strip_app_storage_onboarding_keys(raw: &[u8]) -> Option<Vec<u8>> {
    let mut doc: Value = serde_json::from_slice(raw).ok()?;
    let obj = doc.as_object_mut()?;
    let mut changed = false;
    for key in [
        "agy.onboarding.lastLoginUsername",
        "agy.onboarding.lastLoginIsGcpTos",
    ] {
        changed |= obj.remove(key).is_some();
    }
    changed.then(|| serde_json::to_vec_pretty(&doc).ok()).flatten()
}

/// Serializes the system credential JSON matching Cockpit Tools v1.6.6 / Antigravity 2.43.0:
/// - `unified` omits `id_token` and `token.scope` (589-byte shape).
/// - `personal` omits `token.scope` and only keeps an unexpired `id_token` (1490-byte shape).
fn build_system_credential_json(
    account: &AntigravityStoredAccount,
    unified: bool,
    effective_expiry_timestamp: i64,
    now_secs: i64,
) -> String {
    let mut payload = json!({
        "token": {
            "access_token": account.access_token,
            "token_type": "Bearer",
            "refresh_token": account.refresh_token,
            "expiry": format_rfc3339_utc(effective_expiry_timestamp),
        },
        "auth_method": "consumer",
        "id_token_email": account.email.trim(),
    });
    if unified {
        payload["unified"] = json!(true);
    } else if let Some(idt) = fresh_id_token_for_write(account.id_token.as_deref(), now_secs) {
        payload["id_token"] = json!(idt);
    }
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into())
}

fn atomic_write_0600(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| agy_err("credential_dir_failed", "创建凭据目录失败"))?;
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(agy_err("unsafe_symlink", "拒绝写入符号链接凭据路径"));
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| agy_err("credential_write_failed", "无法创建临时凭据文件"))?;
    if let Err(_) = file.write_all(content).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(agy_err("credential_write_failed", "写入凭据文件失败"));
    }
    fs::rename(&tmp, path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        agy_err("credential_write_failed", "原子替换凭据文件失败")
    })
}

struct FileChangesBackup {
    entries: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl FileChangesBackup {
    fn apply(changes: Vec<(PathBuf, Option<Vec<u8>>)>) -> Result<Self> {
        let mut previous = Vec::with_capacity(changes.len());
        for (path, _) in &changes {
            if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(agy_err("unsafe_symlink", "拒绝修改符号链接凭据文件"));
            }
            let old = fs::read(path).ok();
            previous.push((path.clone(), old));
        }
        for (path, next) in changes {
            let res = match next {
                Some(bytes) => atomic_write_0600(&path, &bytes),
                None => match fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(_) => Err(agy_err("credential_cleanup_failed", "清理旧模式凭据标记失败")),
                },
            };
            if let Err(err) = res {
                let backup = Self { entries: previous };
                backup.rollback();
                return Err(err);
            }
        }
        Ok(Self { entries: previous })
    }

    fn rollback(&self) {
        for (path, old) in self.entries.iter().rev() {
            match old {
                Some(bytes) => {
                    let _ = atomic_write_0600(path, bytes);
                }
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

fn rollback_vscdb_backups(backups: &[VscdbBackup]) {
    for vb in backups.iter().rev() {
        restore_vscdb_backup(vb);
    }
}

fn verify_written_credential_file(
    path: &Path,
    expected_refresh_token: &str,
    label: &'static str,
    now_secs: i64,
) -> Result<()> {
    let raw = fs::read_to_string(path).map_err(|_| {
        agy_err(
            "credential_readback_failed",
            &format!("切号写后读回凭据文件失败：{}", path.display()),
        )
    })?;
    let obs = parse_credential_json_str(&raw, label, now_secs).ok_or_else(|| {
        agy_err(
            "credential_readback_invalid",
            &format!("切号写后读回凭据格式校验未通过：{}", path.display()),
        )
    })?;
    if obs.refresh_token != expected_refresh_token {
        return Err(agy_err(
            "credential_readback_mismatch",
            "切号写后读回发现凭据被后台残留进程改写，已安全回滚并拦截；请重试切号",
        ));
    }
    Ok(())
}

fn publish_shared_credentials_atomic(
    home: &Path,
    account: &AntigravityStoredAccount,
    target_client: AntigravityClientKind,
    now_secs: i64,
    driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
) -> Result<()> {
    let gemini = home.join(".gemini");
    let cli_dir = gemini.join("antigravity-cli");
    let unified = account.unified_oauth;
    let effective_expiry = effective_oauth_expiry_for_write(
        account.expiry_timestamp,
        &account.access_token,
        now_secs,
    );
    let payload = build_system_credential_json(account, unified, effective_expiry, now_secs);

    // Step B: Stage atomic `~/.gemini/*`, `credential-user-scope`, and `app_storage.json`
    // updates, removing the opposite mode's stale files so unified/personal never collide.
    let skip_keychain = should_skip_keychain_storage(home);
    let mut file_ops: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let scope_file = desktop_profile_dir(home).join("credential-user-scope");
    if scope_file.is_file() {
        file_ops.push((scope_file, None));
    }
    let app_storage = desktop_profile_dir(home).join("app_storage.json");
    if let Ok(raw) = fs::read(&app_storage) {
        if let Some(cleaned) = strip_app_storage_onboarding_keys(&raw) {
            file_ops.push((app_storage, Some(cleaned)));
        }
    }
    let (desktop_cred_path, cli_cred_path) = if unified {
        let cp = cli_dir.join(CLI_UNIFIED_TOKEN_FILE);
        file_ops.push((gemini.join(DESKTOP_FALLBACK_FILE), None));
        file_ops.push((cli_dir.join(CLI_TOKEN_FILE), None));
        if skip_keychain {
            let dp = gemini.join(DESKTOP_UNIFIED_FILE);
            file_ops.push((dp.clone(), Some(payload.as_bytes().to_vec())));
            file_ops.push((gemini.join(DESKTOP_UNIFIED_SESSION_MARKER), None));
            file_ops.push((
                gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER),
                Some(Vec::new()),
            ));
            file_ops.push((cp.clone(), Some(payload.as_bytes().to_vec())));
            file_ops.push((cli_dir.join(CLI_UNIFIED_SESSION_FILE), Some(Vec::new())));
            (Some(dp), cp)
        } else {
            file_ops.push((gemini.join(DESKTOP_UNIFIED_FILE), None));
            file_ops.push((gemini.join(DESKTOP_UNIFIED_SESSION_MARKER), Some(Vec::new())));
            file_ops.push((gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER), None));
            file_ops.push((cp.clone(), Some(payload.as_bytes().to_vec())));
            file_ops.push((cli_dir.join(CLI_UNIFIED_SESSION_FILE), Some(Vec::new())));
            (None, cp)
        }
    } else {
        let dp = gemini.join(DESKTOP_FALLBACK_FILE);
        let cp = cli_dir.join(CLI_TOKEN_FILE);
        file_ops.push((dp.clone(), Some(payload.as_bytes().to_vec())));
        file_ops.push((gemini.join(DESKTOP_UNIFIED_FILE), None));
        file_ops.push((gemini.join(DESKTOP_UNIFIED_SESSION_MARKER), None));
        file_ops.push((gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER), None));
        file_ops.push((cp.clone(), Some(payload.as_bytes().to_vec())));
        file_ops.push((cli_dir.join(CLI_UNIFIED_TOKEN_FILE), None));
        file_ops.push((cli_dir.join(CLI_UNIFIED_SESSION_FILE), None));
        (Some(dp), cp)
    };

    if let Some(driver) = driver {
        driver.complete_stage(crate::account_engine::AccountTxStage::Staged, "antigravity_shared_credential_payload_prepared")?;
        driver.record_intent("apply_antigravity_shared_credential_payload")?;
    }

    // Apply the staged payload to Update IDE `state.vscdb` and (when present) Desktop `state.vscdb`
    // Read-only supervision mode: pass empty service_machine_id so `storage.serviceMachineId` is never modified.
    let mut vscdb_backups: Vec<VscdbBackup> = Vec::new();
    let ide_db = ide_vscdb_path(home);
    if target_client == AntigravityClientKind::Ide || ide_db.is_file() {
        let vb = inject_vscdb_account_atomic(
            &ide_db,
            account,
            effective_expiry,
            "",
            now_secs,
        )?;
        vscdb_backups.push(vb);
    }
    let desktop_db = desktop_vscdb_path(home);
    if desktop_db.is_file() {
        match inject_vscdb_account_atomic(
            &desktop_db,
            account,
            effective_expiry,
            "",
            now_secs,
        ) {
            Ok(vb) => vscdb_backups.push(vb),
            Err(err) => {
                rollback_vscdb_backups(&vscdb_backups);
                return Err(err);
            }
        }
    }

    let files_backup = match FileChangesBackup::apply(file_ops) {
        Ok(b) => b,
        Err(e) => {
            rollback_vscdb_backups(&vscdb_backups);
            return Err(e);
        }
    };

    // Step C: Update macOS Keychain (`service="gemini"`) and remove the opposite mode's entry,
    // snapshotting both entries beforehand so any failure rolls Keychain back cleanly.
    let (kc_user, opposite_kc_user) = if unified {
        (KEYCHAIN_UNIFIED_USER, KEYCHAIN_LEGACY_USER)
    } else {
        (KEYCHAIN_LEGACY_USER, KEYCHAIN_UNIFIED_USER)
    };
    let prev_active_kc = (!skip_keychain).then(|| read_keychain_secret_explicit(kc_user)).flatten();
    let prev_opposite_kc = (!skip_keychain)
        .then(|| read_keychain_secret_explicit(opposite_kc_user))
        .flatten();
    let restore_keychain = || {
        if skip_keychain {
            return;
        }
        match prev_active_kc.as_deref() {
            Some(old) => {
                let _ = write_keychain_secret_explicit(kc_user, old);
            }
            None => delete_keychain_secret_explicit(kc_user),
        }
        match prev_opposite_kc.as_deref() {
            Some(old) => {
                let _ = write_keychain_secret_explicit(opposite_kc_user, old);
            }
            None => delete_keychain_secret_explicit(opposite_kc_user),
        }
    };
    if !skip_keychain {
        if let Err(err) = write_keychain_secret_explicit(kc_user, &payload) {
            files_backup.rollback();
            rollback_vscdb_backups(&vscdb_backups);
            return Err(err);
        }
        delete_keychain_secret_explicit(opposite_kc_user);
    }

    // Step D: Post-write readback verification across disk credential files & Keychain
    let readback_check = (|| -> Result<()> {
        if let Some(ref dp) = desktop_cred_path {
            verify_written_credential_file(
                dp,
                &account.refresh_token,
                "desktop_readback",
                now_secs,
            )?;
        }
        verify_written_credential_file(
            &cli_cred_path,
            &account.refresh_token,
            "cli_readback",
            now_secs,
        )?;
        if !skip_keychain {
            let kc_raw = read_keychain_secret_explicit(kc_user).ok_or_else(|| {
                agy_err(
                    "keychain_readback_failed",
                    "切号写后读回 macOS 钥匙串 gemini 凭据为空",
                )
            })?;
            let kc_obs = parse_credential_json_str(&kc_raw, "keychain_readback", now_secs)
                .ok_or_else(|| {
                    agy_err(
                        "keychain_readback_invalid",
                        "切号写后读回 macOS 钥匙串 gemini 凭据解析失败",
                    )
                })?;
            if kc_obs.refresh_token != account.refresh_token {
                return Err(agy_err(
                    "keychain_readback_mismatch",
                    "切号写后读回发现钥匙串凭据不一致，已安全回滚；请确认无后台残留进程后重试",
                ));
            }
        }
        for vb in &vscdb_backups {
            let db_obs = read_vscdb_observation(&vb.db_path, "vscdb_readback", now_secs)
                .ok_or_else(|| {
                    agy_err(
                        "vscdb_readback_failed",
                        "切号写后读回 state.vscdb 凭据失败，已安全回滚",
                    )
                })?;
            if db_obs.refresh_token != account.refresh_token {
                return Err(agy_err(
                    "vscdb_readback_mismatch",
                    "切号写后读回发现 state.vscdb 被残留进程改写，已安全回滚；请确认客户端已完全退出后重试",
                ));
            }
        }
        Ok(())
    })();
    if let Err(err) = readback_check {
        restore_keychain();
        files_backup.rollback();
        rollback_vscdb_backups(&vscdb_backups);
        return Err(err);
    }

    // Step E: Read-only supervision mode — preserve native `machineid` and `storage.json` telemetry IDs untouched.
    Ok(())
}

// MARK: - Isolated `0700` CLI Container (`为 CLI 使用独立登录`)

fn isolated_cli_profiles_root(store: &StateStore) -> PathBuf {
    store
        .paths
        .home
        .join(".cache")
        .join("io.darwin.webcache")
        .join("antigravity")
        .join("cli_profiles")
}

fn isolated_cli_home_dir(store: &StateStore, account_id: &str) -> PathBuf {
    let digest = sha256(account_id.as_bytes());
    isolated_cli_profiles_root(store).join(digest)
}

pub fn active_isolated_cli_profile_dir(store: &StateStore) -> Option<PathBuf> {
    let doc = load_vault_readonly(store);
    let active_id = doc.current_account_id.as_deref()?;
    if active_id.trim().is_empty() {
        return None;
    }
    Some(isolated_cli_home_dir(store, active_id))
}

pub fn isolated_cli_profile_dir_for_slot(store: &StateStore, slot: &str) -> Option<PathBuf> {
    let clean = slot.trim();
    if clean.is_empty() {
        return None;
    }
    let doc = load_vault_readonly(store);
    doc.accounts
        .iter()
        .find(|a| a.slot.trim().eq_ignore_ascii_case(clean) || a.id == clean)
        .map(|a| isolated_cli_home_dir(store, &a.id))
}

fn legacy_isolated_cli_home_dir(store: &StateStore, account_id: &str) -> PathBuf {
    let digest = sha256(account_id.as_bytes());
    encrypted_vault::container_root(store)
        .join("antigravity_cli_profiles")
        .join(digest)
}

fn ensure_private_0700_dir_no_symlink(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(agy_err(
                "isolated_cli_dir_failed",
                "无法创建独立 CLI 0700 隔离目录",
            ))
        }
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| agy_err("isolated_cli_dir_failed", "无法核验独立 CLI 隔离目录元数据"))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(agy_err(
            "isolated_cli_symlink_rejected",
            "检测到独立 CLI 目录包含符号链接，已安全拒绝写入",
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| agy_err("isolated_cli_perm_failed", "无法收紧独立 CLI 目录 0700 权限"))?;
    }
    Ok(())
}

fn prepare_isolated_cli_profile(
    store: &StateStore,
    account: &AntigravityStoredAccount,
    now_secs: i64,
) -> Result<PathBuf> {
    let webcache_base = store.paths.home.join(".cache").join("io.darwin.webcache");
    let agy_cache = webcache_base.join("antigravity");
    let profiles_root = isolated_cli_profiles_root(store);
    let iso_home = isolated_cli_home_dir(store, &account.id);
    crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &iso_home);
    let gemini = iso_home.join(".gemini");
    let cli_profile = gemini.join("antigravity-cli");

    for dir in [&webcache_base, &agy_cache, &profiles_root, &iso_home, &gemini, &cli_profile] {
        ensure_private_0700_dir_no_symlink(dir)?;
    }
    let legacy_dir = legacy_isolated_cli_home_dir(store, &account.id);
    if fs::symlink_metadata(&legacy_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        encrypted_vault::scrub_and_remove_tree(&legacy_dir);
    }

    let unified = account.unified_oauth;
    let effective_expiry = effective_oauth_expiry_for_write(
        account.expiry_timestamp,
        &account.access_token,
        now_secs,
    );
    let payload = build_system_credential_json(account, unified, effective_expiry, now_secs);
    let (active_name, inactive_name) = if unified {
        (CLI_UNIFIED_TOKEN_FILE, CLI_TOKEN_FILE)
    } else {
        (CLI_TOKEN_FILE, CLI_UNIFIED_TOKEN_FILE)
    };
    atomic_write_0600(&cli_profile.join(active_name), payload.as_bytes())?;
    if unified {
        atomic_write_0600(&cli_profile.join(CLI_UNIFIED_SESSION_FILE), b"")?;
    } else {
        let _ = fs::remove_file(cli_profile.join(CLI_UNIFIED_SESSION_FILE));
    }
    let _ = fs::remove_file(cli_profile.join(inactive_name));

    Ok(iso_home)
}

fn remove_isolated_cli_tokens(store: &StateStore, account_id: &str) {
    for home_dir in [
        isolated_cli_home_dir(store, account_id),
        legacy_isolated_cli_home_dir(store, account_id),
    ] {
        crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &home_dir);
        let cli_profile = home_dir.join(".gemini/antigravity-cli");
        if fs::symlink_metadata(&cli_profile).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            for name in [CLI_TOKEN_FILE, CLI_UNIFIED_TOKEN_FILE, CLI_UNIFIED_SESSION_FILE] {
                let _ = fs::remove_file(cli_profile.join(name));
            }
        }
    }
}

// MARK: - Process Lifecycle: Graceful Quit, Hub Reload & Controlled Terminal Command

fn bind_live_targets(pids: &[u32]) -> Vec<agent_watch_system::ProcessKernelIdentity> {
    let my_uid = agent_watch_system::effective_uid();
    pids.iter()
        .copied()
        .filter_map(agent_watch_system::inspect_process_identity)
        .filter(|id| id.uid == my_uid)
        .collect()
}

fn terminate_shared_cli_pids(pids: &[u32]) {
    let targets = bind_live_targets(pids);
    if targets.is_empty() {
        return;
    }
    for target in &targets {
        let _ = agent_watch_system::terminate_bound_process(target);
    }
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(1800) {
        if targets.iter().all(agent_watch_system::bound_lifetime_exited) {
            return;
        }
        thread::sleep(Duration::from_millis(90));
    }
    for target in &targets {
        if !agent_watch_system::bound_lifetime_exited(target) {
            let _ = agent_watch_system::signal_bound_process(target);
        }
    }
}

fn graceful_quit_target_client(kind: AntigravityClientKind, pids: &[u32]) -> Result<()> {
    let targets = bind_live_targets(pids);
    if targets.is_empty() {
        return Ok(());
    }
    let bundle_id = match kind {
        AntigravityClientKind::Desktop => "com.google.antigravity",
        AntigravityClientKind::Ide => "com.google.antigravity-ide",
        AntigravityClientKind::Cli => return Ok(()),
    };
    let _ = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            &format!("tell application id \"{bundle_id}\" to quit"),
        ])
        .output();

    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if targets.iter().all(agent_watch_system::bound_lifetime_exited) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(150));
    }

    for target in &targets {
        if !agent_watch_system::bound_lifetime_exited(target) {
            let _ = agent_watch_system::terminate_bound_process(target);
        }
    }
    let term_started = Instant::now();
    while term_started.elapsed() < Duration::from_secs(3) {
        if targets.iter().all(agent_watch_system::bound_lifetime_exited) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(150));
    }
    if targets.iter().any(|t| !agent_watch_system::bound_lifetime_exited(t)) {
        return Err(agy_err(
            "antigravity_close_timeout",
            &format!(
                "无法自动退出正在运行的 {}（可能有未保存更改弹窗），请手动关闭后重试",
                kind.display_name()
            ),
        ));
    }
    Ok(())
}

/// Discovers running background Antigravity Hub processes (`agy --hub` and
/// `language_server --standalone ... --subclient_type hub`) owned by the current UID,
/// including orphaned/reparented (`ppid == 1`) Hubs left behind after closing the desktop window.
fn collect_antigravity_hub_identities(
    filter: Option<AntigravityClientKind>,
) -> Vec<agent_watch_system::ProcessKernelIdentity> {
    let my_pid = std::process::id();
    let current_uid = agent_watch_system::effective_uid();

    let Ok(out) = Command::new("/bin/ps")
        .args(["-axww", "-o", "uid=,pid=,command="])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let mut hubs = Vec::new();
    let mut seen_pids = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(uid_s), Some(pid_s)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(uid), Ok(pid)) = (uid_s.parse::<u32>(), pid_s.parse::<u32>()) else {
            continue;
        };
        if pid <= 1 || pid == my_pid || uid != current_uid || !seen_pids.insert(pid) {
            continue;
        }
        let lower = parts.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        if !lower.contains("antigravity") && !lower.contains("--hub") {
            continue;
        }
        let Some(identity) = agent_watch_system::inspect_process_identity(pid) else {
            continue;
        };
        if identity.uid != current_uid {
            continue;
        }
        let exe_lower = identity.executable_path.to_ascii_lowercase();
        let is_agy_hub = (exe_lower.ends_with("/agy") || exe_lower == "agy")
            && lower.contains("--hub")
            && (lower.contains("--app_data_dir") || lower.contains("--hub-port"));
        let is_desktop_ls_hub = exe_lower.contains("language_server")
            && lower.contains("--standalone")
            && lower.contains("hub")
            && !lower.contains("--persistent_mode")
            && !lower.contains("--headless");
        let is_desktop_sidecar_helper = exe_lower
            .contains("antigravity.app/contents/frameworks/antigravity helper")
            && lower.contains("--import=")
            && lower.contains("sidecar");
        let is_ide_sidecar_helper = exe_lower
            .contains("antigravity ide.app/contents/frameworks/antigravity ide helper")
            && lower.contains("--import=")
            && lower.contains("sidecar");

        let matched = match filter {
            None => {
                is_agy_hub
                    || is_desktop_ls_hub
                    || is_desktop_sidecar_helper
                    || is_ide_sidecar_helper
            }
            Some(AntigravityClientKind::Ide) => is_agy_hub || is_ide_sidecar_helper,
            Some(AntigravityClientKind::Desktop) => {
                is_desktop_ls_hub || is_desktop_sidecar_helper
            }
            Some(AntigravityClientKind::Cli) => false,
        };
        if matched {
            hubs.push(identity);
        }
    }
    hubs
}

/// Sends `SIGTERM` to kernel-verified Antigravity Hub processes and optionally waits for exit
/// so orphaned Hubs cannot overwrite freshly written OAuth tokens in `~/.gemini/*` or Keychain.
fn stop_antigravity_hubs(filter: Option<AntigravityClientKind>, wait_timeout: Duration) -> usize {
    let hubs = collect_antigravity_hub_identities(filter);
    if hubs.is_empty() {
        return 0;
    }
    for hub in &hubs {
        let _ = agent_watch_system::terminate_bound_process(hub);
    }
    if !wait_timeout.is_zero() {
        let started = Instant::now();
        while started.elapsed() < wait_timeout {
            if hubs.iter().all(agent_watch_system::bound_lifetime_exited) {
                return hubs.len();
            }
            thread::sleep(Duration::from_millis(100));
        }
        for hub in &hubs {
            if !agent_watch_system::bound_lifetime_exited(hub) {
                let _ = agent_watch_system::signal_bound_process(hub);
            }
        }
        let kill_started = Instant::now();
        while kill_started.elapsed() < Duration::from_millis(600) {
            if hubs.iter().all(agent_watch_system::bound_lifetime_exited) {
                break;
            }
            thread::sleep(Duration::from_millis(60));
        }
    }
    hubs.len()
}

fn record_antigravity_switch_audit_event(
    store: &StateStore,
    client: AntigravityClientKind,
    slot: &str,
    launch: bool,
    status: &str,
    code: Option<&str>,
) {
    let action = if launch { "switch_and_launch" } else { "switch" };
    let _ = crate::events::EventStore::new(store.clone()).append(
        "account-switch",
        crate::events::EventFields {
            operation: Some(client.as_str().into()),
            family: Some("antigravity".into()),
            account: (!slot.trim().is_empty()).then(|| slot.trim().to_ascii_uppercase()),
            action: Some(action.into()),
            status: Some(status.into()),
            code: code.map(str::to_owned),
            ..Default::default()
        },
        native::now(),
    );
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn parse_safe_agy_extra_args(agy_binary: &Path, raw: Option<&str>) -> Vec<String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return Vec::new();
    }
    let agy_str = agy_binary.to_string_lossy();
    let start = if tokens[0] == "agy" || tokens[0].ends_with("/agy") || tokens[0] == agy_str {
        1
    } else {
        0
    };
    tokens[start..].iter().map(|s| (*s).to_owned()).collect()
}

fn resolve_watch_engine_exe(watch_home: &Path) -> Option<PathBuf> {
    if let Ok(cur) = std::env::current_exe() {
        if cur
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "watch-engine" || n == "agent-watch-engine")
        {
            return Some(cur);
        }
    }
    for candidate in [
        watch_home.join("Library/Application Support/AgentWatch/runtime/watch-engine"),
        PathBuf::from("/Applications/Agent Watch.app/Contents/Resources/watch-engine"),
    ] {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn build_cli_shell_command(
    watch_home: &Path,
    agy_binary: &Path,
    working_dir: &Path,
    custom_command: Option<&str>,
    isolated_home: Option<&Path>,
) -> Result<String> {
    let mut parts = Vec::new();
    parts.push(format!(
        "cd {}",
        shell_single_quote(&working_dir.to_string_lossy())
    ));

    if let Some(raw) = custom_command.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.chars().any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '>' | '<' | '\n' | '\r')) {
            return Err(agy_err(
                "antigravity_cli_unsafe_custom_command",
                "自定义 agy 启动参数不允许包含 Shell 管道或命令拼接符号，请仅填写 agy 参数",
            ));
        }
    }
    let engine = resolve_watch_engine_exe(watch_home).ok_or_else(|| {
        agy_err(
            "watch_engine_unavailable",
            "未找到受控启动引擎 watch-engine，拒绝在 PF 内核受控链路外直接启动 agy",
        )
    })?;
    let extra_args = parse_safe_agy_extra_args(agy_binary, custom_command);
    let agy_q = shell_single_quote(&agy_binary.to_string_lossy());
    let mut engine_cmd = format!(
        "{} --home {} launch --target antigravity-cli --apply",
        shell_single_quote(&engine.to_string_lossy()),
        shell_single_quote(&watch_home.to_string_lossy()),
    );
    if !extra_args.is_empty() {
        engine_cmd.push_str(" --");
        for arg in &extra_args {
            engine_cmd.push(' ');
            engine_cmd.push_str(&shell_single_quote(arg));
        }
    }

    if let Some(iso_home) = isolated_home {
        let unset_clause = format!("unset {};", ISOLATED_CLI_UNSET_VARS.join(" "));
        let home_q = shell_single_quote(&iso_home.to_string_lossy());
        let gemini_q = shell_single_quote(&iso_home.join(".gemini").to_string_lossy());
        parts.push(format!(
            "{unset_clause} HOME={home_q} USERPROFILE={home_q} GEMINI_HOME={gemini_q} AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 ANTIGRAVITY_CLI_BIN={agy_q} exec {engine_cmd}"
        ));
    } else {
        parts.push(format!("ANTIGRAVITY_CLI_BIN={agy_q} exec {engine_cmd}"));
    }
    Ok(parts.join(" && "))
}

fn open_macos_terminal_with_command(
    shell_cmd: &str,
    preferred_terminal: Option<&str>,
) -> Result<&'static str> {
    let pref = preferred_terminal.unwrap_or("auto").trim().to_ascii_lowercase();
    let escaped_applescript = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");

    if (pref == "iterm2" || pref == "iterm") && Path::new("/Applications/iTerm.app").exists() {
        let script = format!(
            "tell application \"iTerm\"\nactivate\nif (count of windows) = 0 then\ncreate window with default profile\nend if\ntell current session of current window\nwrite text \"{escaped_applescript}\"\nend tell\nend tell"
        );
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .map_err(|_| agy_err("terminal_launch_failed", "启动 iTerm2 失败"))?;
        if out.status.success() {
            return Ok("iTerm2");
        }
    }

    if pref == "ghostty" && Path::new("/Applications/Ghostty.app").exists() {
        let out = Command::new("/usr/bin/open")
            .args([
                "-na",
                "/Applications/Ghostty.app",
                "--args",
                "-e",
                "/bin/zsh",
                "-lc",
                shell_cmd,
            ])
            .output()
            .map_err(|_| agy_err("terminal_launch_failed", "启动 Ghostty 失败"))?;
        if out.status.success() {
            return Ok("Ghostty");
        }
    }

    // Default / universal fallback: macOS `Terminal.app`
    let script = format!("tell application \"Terminal\"\nactivate\ndo script \"{escaped_applescript}\"\nend tell");
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|_| agy_err("terminal_launch_failed", "调用 macOS Terminal.app 失败"))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        return Err(agy_err(
            "terminal_launch_failed",
            &format!("打开终端运行 agy 失败：{}", detail.trim()),
        ));
    }
    Ok("Terminal.app")
}

pub fn switch_account(
    store: &StateStore,
    opts: &AntigravitySwitchOptions,
    preflight_gate: impl FnOnce() -> Result<()>,
    controlled_desktop_launcher: impl FnMut(AntigravityClientKind, &str) -> Result<Value>,
) -> Result<Value> {
    switch_account_with_stage_driver(store, opts, preflight_gate, controlled_desktop_launcher, None)
}

pub fn switch_account_with_stage_driver(
    store: &StateStore,
    opts: &AntigravitySwitchOptions,
    preflight_gate: impl FnOnce() -> Result<()>,
    mut controlled_desktop_launcher: impl FnMut(AntigravityClientKind, &str) -> Result<Value>,
    mut driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
) -> Result<Value> {
    use crate::account_engine::AccountTxStage;
    let target_id = opts.account_id.trim();
    if target_id.is_empty() {
        return Err(agy_err("invalid_account", "请选择要切换的 Antigravity 槽位"));
    }

    let resolved_passport_slot = {
        let doc = load_vault_readonly(store);
        if let Some(idx) = find_account_index_by_slot_or_id(&doc.accounts, target_id) {
            doc.accounts[idx].slot.clone()
        } else {
            target_id.to_ascii_uppercase()
        }
    };

    preflight_gate()?;
    crate::slot_passport_store::verify_quiet_switch_slot_passport_gate(
        store,
        "antigravity",
        &resolved_passport_slot,
    )?;

    let _op = store.lock("operation", None)?;
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let mut doc = load_vault(store);

    if let Some(ref custom_path) = opts
        .client_path_override
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        match opts.client {
            AntigravityClientKind::Desktop => {
                doc.client_paths.antigravity = Some((*custom_path).to_owned());
            }
            AntigravityClientKind::Ide => {
                doc.client_paths.antigravity_ide = Some((*custom_path).to_owned());
            }
            AntigravityClientKind::Cli => {
                doc.client_paths.antigravity_cli = Some((*custom_path).to_owned());
            }
        }
        if let Some(driver) = driver.as_deref_mut() {
            driver.record_intent("save_antigravity_client_path")?;
        }
        save_vault(store, &doc)?;
    }

    let clients = detect_all_clients(home, &doc.client_paths);
    let client_status = clients
        .iter()
        .find(|c| c.client == opts.client.as_str())
        .cloned()
        .ok_or_else(|| agy_err("client_unknown", "无法识别所选客户端"))?;

    if (opts.launch || opts.copy_only || opts.isolated_cli) && !client_status.installed {
        return Err(agy_err(
            "antigravity_client_missing",
            &format!(
                "未找到 {} 可执行文件（{}），请在右上角「配置」中重新指定启动路径",
                opts.client.display_name(),
                client_status.resolved_path
            ),
        ));
    }

    let work_dir = match opts
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let p = if let Some(rest) = raw.strip_prefix("~/") {
                home.join(rest)
            } else {
                PathBuf::from(raw)
            };
            if !p.is_dir() {
                return Err(agy_err(
                    "antigravity_cli_invalid_directory",
                    &format!("指定的 CLI 工作目录不存在或不是文件夹：{}", p.display()),
                ));
            }
            p
        }
        None => home.clone(),
    };

    let found_idx = find_account_index_by_slot_or_id(&doc.accounts, target_id);
    if found_idx.is_none() {
        let upper_slot = target_id.to_ascii_uppercase();
        if slot_letter_to_index(&upper_slot).is_some() {
            let live_before = observe_live_antigravity_readonly(home, now_secs);
            if let Some(ref obs) = live_before {
                if find_matching_account_index(&doc.accounts, obs).is_some() {
                    let _ = auto_write_back_if_needed(&mut doc, live_before.as_ref(), now_secs);
                } else {
                    let mut backup_slot = String::new();
                    for idx in 0..702 {
                        let cand = index_to_slot_letter(idx);
                        if cand != upper_slot && !doc.accounts.iter().any(|a| a.slot == cand) {
                            backup_slot = cand;
                            break;
                        }
                    }
                    if !backup_slot.is_empty() {
                        let email = obs.email.clone().unwrap_or_else(|| {
                            let suffix = &sha256(obs.refresh_token.as_bytes())[..6];
                            format!("antigravity-{suffix}@local")
                        });
                        let mut prev_fp = AntigravityDeviceFingerprint::fresh();
                        if let Some(smid) =
                            read_vscdb_items(&ide_vscdb_path(home), &[SERVICE_MACHINE_ID_KEY])
                                .ok()
                                .and_then(|m| m.get(SERVICE_MACHINE_ID_KEY).cloned())
                                .and_then(|b| String::from_utf8(b).ok())
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                        {
                            prev_fp.service_machine_id = smid;
                        }
                        doc.accounts.push(AntigravityStoredAccount {
                            id: Uuid::new_v4().to_string(),
                            slot: backup_slot,
                            email,
                            name: None,
                            notes: None,
                            plan_type: None,
                            tier_verified: false,
                            access_token: obs.access_token.clone(),
                            refresh_token: obs.refresh_token.clone(),
                            expiry_timestamp: obs.expiry_timestamp,
                            id_token: obs.id_token.clone(),
                            granted_scopes: obs.granted_scopes.clone(),
                            project_id: None,
                            is_gcp_tos: obs.is_gcp_tos,
                            unified_oauth: obs.unified_oauth,
                            fingerprint: prev_fp,
                            source: "auto_archived_before_fresh_login".into(),
                            created_at: now_secs,
                            last_switched_at: Some(now_secs),
                            updated_at: now_secs,
                        });
                    }
                }
            }
            let (pre_desktop_pids, pre_ide_pids, pre_all_cli_pids) =
                collect_running_client_pids_for_home(home);
            let iso_cli_pids = active_isolated_cli_pids(store);
            let pre_shared_cli_pids: Vec<u32> = pre_all_cli_pids
                .into_iter()
                .filter(|p| !iso_cli_pids.contains(p))
                .collect();
            if let Some(driver) = driver.as_deref_mut() {
                driver.record_intent("stop_antigravity_shared_clients")?;
            }
            if !pre_desktop_pids.is_empty() {
                graceful_quit_target_client(AntigravityClientKind::Desktop, &pre_desktop_pids)?;
            }
            if !pre_ide_pids.is_empty() {
                graceful_quit_target_client(AntigravityClientKind::Ide, &pre_ide_pids)?;
            }
            if !pre_shared_cli_pids.is_empty() {
                terminate_shared_cli_pids(&pre_shared_cli_pids);
            }
            let _ = stop_antigravity_hubs_for_home(home, None, Duration::from_millis(2000));
            let remaining = collect_running_client_pids_for_home(home);
            if !remaining.0.is_empty() || !remaining.1.is_empty()
                || remaining.2.iter().any(|pid| !iso_cli_pids.contains(pid))
            {
                return Err(agy_err("antigravity_client_running", "共享凭据客户端尚未退出"));
            }
            let fresh_fp = AntigravityDeviceFingerprint::fresh();
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Quiesced, "antigravity_shared_clients_stopped")?;
                driver.record_intent("clear_antigravity_shared_credentials")?;
            }
            clear_shared_credentials_for_fresh_login(home)?;
            doc.current_account_id = None;
            doc.pending_fresh_slot = Some(upper_slot.clone());
            doc.pending_fresh_fingerprint = Some(fresh_fp);
            save_vault(store, &doc)?;
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Applied, "antigravity_empty_workspace_prepared")?;
            }
            drop(_op);

            let mut launched = false;
            let mut fresh_launch_receipt: Option<Value> = None;
            let mut terminal_requested = false;
            if opts.launch {
                if let Some(driver) = driver.as_deref_mut() {
                    driver.record_launch_intent("launch_antigravity_client")?;
                }
                match opts.client {
                    AntigravityClientKind::Desktop | AntigravityClientKind::Ide => {
                        match controlled_desktop_launcher(opts.client, &client_status.resolved_path) {
                            Ok(receipt) => {
                                launched = receipt["status"] == "ok"
                                    && receipt["pid"].as_u64().is_some_and(|pid| pid > 0);
                                fresh_launch_receipt = Some(receipt);
                            }
                            Err(err) => {
                                record_antigravity_switch_audit_event(
                                    store,
                                    opts.client,
                                    &upper_slot,
                                    true,
                                    "failed",
                                    Some(&err.code),
                                );
                                return Err(err);
                            }
                        }
                    }
                    AntigravityClientKind::Cli => {
                        let cmd_str = build_cli_shell_command(
                            home,
                            Path::new(&client_status.resolved_path),
                            &work_dir,
                            opts.custom_command.as_deref(),
                            None,
                        )?;
                        let _ = open_macos_terminal_with_command(&cmd_str, opts.terminal.as_deref())?;
                        terminal_requested = true;
                    }
                }
            }
            record_antigravity_switch_audit_event(
                store,
                opts.client,
                &upper_slot,
                opts.launch,
                "ok",
                None,
            );
            let mut st = status(store)?;
            st["launched"] = json!(launched);
            st["fresh_slot"] = json!(upper_slot);
            st["client"] = json!(opts.client.as_str());
            if terminal_requested {
                st["terminal_requested"] = json!(true);
                st["launch_execution"] = json!({"status": "pending_verification", "receipts": []});
            }
            if let Some(receipt) = fresh_launch_receipt {
                if let Some(pid) = receipt.get("pid") {
                    st["pid"] = pid.clone();
                }
                if let Some(exec) = receipt.get("launch_execution") {
                    st["launch_execution"] = exec.clone();
                }
                st["launch_receipt"] = receipt;
            }
            st["message"] = json!(format!(
                "已为槽位 {} 准备好空白登录环境（原账号已自动保护归档，保留原生设备标识只读不变）",
                upper_slot
            ));
            return Ok(st);
        }
    }

    let target_account = found_idx
        .map(|i| doc.accounts[i].clone())
        .ok_or_else(|| agy_err("account_not_found", "未找到目标 Antigravity 槽位账号"))?;

    if opts.client == AntigravityClientKind::Cli && opts.isolated_cli {
        let iso_home = prepare_isolated_cli_profile(store, &target_account, now_secs)?;
        save_vault(store, &doc)?;
        drop(_op);
        let cmd_str = build_cli_shell_command(
            home,
            Path::new(&client_status.resolved_path),
            &work_dir,
            opts.custom_command.as_deref(),
            Some(&iso_home),
        )?;
        if opts.copy_only {
            record_antigravity_switch_audit_event(
                store,
                opts.client,
                &target_account.slot,
                false,
                "ok",
                None,
            );
            let mut st = status(store)?;
            st["launched"] = json!(false);
            st["isolated_cli"] = json!(true);
            st["copied_command"] = json!(cmd_str);
            st["client"] = json!("cli");
            st["message"] = json!(format!(
                "已为槽位 {} ({}) 生成 PF 内核受控独立容器 agy 启动命令",
                target_account.slot, target_account.email
            ));
            return Ok(st);
        }
        let opened_term =
            open_macos_terminal_with_command(&cmd_str, opts.terminal.as_deref())?;
        record_antigravity_switch_audit_event(
            store,
            opts.client,
            &target_account.slot,
            true,
            "ok",
            None,
        );
        let mut st = status(store)?;
        st["launched"] = json!(true);
        st["isolated_cli"] = json!(true);
        st["client"] = json!("cli");
        st["terminal"] = json!(opened_term);
        st["message"] = json!(format!(
            "已在 {} 启动槽位 {} ({}) 的独立 agy CLI 容器（桌面端与 IDE 当前账号保持不变）",
            opened_term, target_account.slot, target_account.email
        ));
        return Ok(st);
    }

    let live_before = observe_live_antigravity_readonly(home, now_secs);
    let _ = auto_write_back_if_needed(&mut doc, live_before.as_ref(), now_secs);
    let target_account = found_idx
        .map(|i| doc.accounts[i].clone())
        .ok_or_else(|| agy_err("account_not_found", "未找到目标 Antigravity 槽位账号"))?;

    let (pre_desktop_pids, pre_ide_pids, pre_all_cli_pids) =
        collect_running_client_pids_for_home(home);
    let iso_cli_pids = active_isolated_cli_pids(store);
    let pre_cli_pids: Vec<u32> = pre_all_cli_pids
        .into_iter()
        .filter(|p| !iso_cli_pids.contains(p))
        .collect();

    let live_matches_target = live_before
        .as_ref()
        .is_some_and(|obs| {
            obs.refresh_token == target_account.refresh_token
                && obs.unified_oauth == target_account.unified_oauth
        });
    let is_same_active_slot =
        doc.current_account_id.as_deref() == Some(target_account.id.as_str()) && live_matches_target;
    let any_shared_client_running =
        !pre_desktop_pids.is_empty() || !pre_ide_pids.is_empty() || !pre_cli_pids.is_empty();

    let require_exit_by_policy = (crate::config_store::ConfigStore {
        storage: store.clone(),
    })
    .load()
    .map(|c| c.require_exit_before_switch_for_agent("antigravity"))
    .unwrap_or(false);
    let allow_online_hot_reload = !require_exit_by_policy && (opts.hot_reload || !opts.launch);

    if !opts.launch && !opts.copy_only {
        let sibling_running = match opts.client {
            AntigravityClientKind::Desktop => !pre_ide_pids.is_empty() || !pre_cli_pids.is_empty(),
            AntigravityClientKind::Ide => !pre_desktop_pids.is_empty() || !pre_cli_pids.is_empty(),
            AntigravityClientKind::Cli => !pre_desktop_pids.is_empty() || !pre_ide_pids.is_empty(),
        };
        if sibling_running && !is_same_active_slot {
            return Err(agy_err(
                "antigravity_sibling_client_running",
                "检测到另一共享凭据客户端正在运行，为防止跨端账号脑裂，请先关闭另一客户端或使用标准切换启动",
            ));
        }
        if !allow_online_hot_reload && any_shared_client_running && !is_same_active_slot {
            return Err(agy_err(
                if require_exit_by_policy {
                    "hot_reload_disabled_by_policy"
                } else {
                    "antigravity_client_running"
                },
                if require_exit_by_policy {
                    "当前权限矩阵已开启 Antigravity“切换前完全退出”，已禁止在线热重载切号；请先退出正在运行的客户端或使用标准切换启动"
                } else {
                    "检测到共享凭据客户端正在运行，请先退出运行中客户端或使用「热重载」切换"
                },
            ));
        }
    }

    let preserve_same_slot_siblings = opts.launch && is_same_active_slot && any_shared_client_running;
    let mut hubs_cleaned_before = 0usize;

    if let Some(driver) = driver.as_deref_mut() {
        driver.record_intent("prepare_antigravity_shared_client_transition")?;
    }
    if preserve_same_slot_siblings {
        if opts.client == AntigravityClientKind::Ide && !ide_vscdb_path(home).is_file() {
            let effective_expiry = effective_oauth_expiry_for_write(
                target_account.expiry_timestamp,
                &target_account.access_token,
                now_secs,
            );
            let _ = inject_vscdb_account_atomic(
                &ide_vscdb_path(home),
                &target_account,
                effective_expiry,
                "",
                now_secs,
            )?;
        }
    } else {
        if opts.launch {
            if !pre_desktop_pids.is_empty() {
                graceful_quit_target_client(AntigravityClientKind::Desktop, &pre_desktop_pids)?;
            }
            if !pre_ide_pids.is_empty() {
                graceful_quit_target_client(AntigravityClientKind::Ide, &pre_ide_pids)?;
            }
            if !pre_cli_pids.is_empty() {
                terminate_shared_cli_pids(&pre_cli_pids);
            }
            let live_after_quit = observe_live_antigravity_readonly(home, now_secs);
            let _ = auto_write_back_if_needed(&mut doc, live_after_quit.as_ref(), now_secs);
        }

        let (live_desktop_pids, live_ide_pids, _) = collect_running_client_pids_for_home(home);
        hubs_cleaned_before = if live_desktop_pids.is_empty() && live_ide_pids.is_empty() {
            stop_antigravity_hubs_for_home(home, None, Duration::from_millis(2000))
        } else if opts.launch
            && matches!(
                opts.client,
                AntigravityClientKind::Desktop | AntigravityClientKind::Ide
            )
        {
            stop_antigravity_hubs_for_home(home, Some(opts.client), Duration::from_millis(1500))
        } else {
            0
        };

        let (desktop, ide, cli) = collect_running_client_pids_for_home(home);
        let shared_processes_running = !desktop.is_empty()
            || !ide.is_empty()
            || cli.iter().any(|pid| !iso_cli_pids.contains(pid));
        if opts.launch && shared_processes_running {
            return Err(agy_err("antigravity_client_running", "共享凭据客户端尚未退出"));
        }
        if let Some(driver) = driver.as_deref_mut() {
            let evidence = if shared_processes_running { "antigravity_hot_reload_allowed" } else { "antigravity_shared_clients_stopped" };
            driver.complete_stage(AccountTxStage::Quiesced, evidence)?;
            driver.record_intent("publish_antigravity_shared_credentials")?;
        }
        let refreshed_target = found_idx
            .map(|i| doc.accounts[i].clone())
            .unwrap_or_else(|| target_account.clone());
        if let Err(err) =
            publish_shared_credentials_atomic(home, &refreshed_target, opts.client, now_secs, driver.as_deref_mut())
        {
            record_antigravity_switch_audit_event(
                store,
                opts.client,
                &target_account.slot,
                opts.launch,
                "failed",
                Some(&err.code),
            );
            return Err(err);
        }
    }

    if let Some(acct_mut) = doc
        .accounts
        .iter_mut()
        .find(|a| a.id == target_account.id)
    {
        acct_mut.last_switched_at = Some(now_secs);
        acct_mut.updated_at = now_secs;
    }
    doc.current_account_id = Some(target_account.id.clone());
    doc.pending_fresh_slot = None;
    doc.pending_fresh_fingerprint = None;
    save_vault(store, &doc)?;
    if let Some(driver) = driver.as_deref_mut() {
        driver.complete_stage(AccountTxStage::Applied, "antigravity_native_credentials_and_selection_published")?;
    }
    drop(_op);

    if opts.client == AntigravityClientKind::Cli && opts.copy_only {
        let cmd_str = build_cli_shell_command(
            home,
            Path::new(&client_status.resolved_path),
            &work_dir,
            opts.custom_command.as_deref(),
            None,
        )?;
        record_antigravity_switch_audit_event(
            store,
            opts.client,
            &target_account.slot,
            false,
            "ok",
            None,
        );
        let mut st = status(store)?;
        st["launched"] = json!(false);
        st["copied_command"] = json!(cmd_str);
        st["client"] = json!("cli");
        st["message"] = json!(format!(
            "已切换至槽位 {} ({}) 并生成 agy CLI 启动命令",
            target_account.slot, target_account.email
        ));
        return Ok(st);
    }

    if !opts.launch {
        let reloaded = if opts.hot_reload
            && matches!(
                opts.client,
                AntigravityClientKind::Ide | AntigravityClientKind::Desktop
            )
            && !client_status.running_pids.is_empty()
        {
            let filter = if opts.client == AntigravityClientKind::Desktop
                && collect_running_client_pids_for_home(home).1.is_empty()
            {
                None
            } else {
                Some(opts.client)
            };
            stop_antigravity_hubs_for_home(home, filter, Duration::from_millis(500)) > 0
        } else {
            false
        };
        record_antigravity_switch_audit_event(
            store,
            opts.client,
            &target_account.slot,
            false,
            "ok",
            None,
        );
        let mut st = status(store)?;
        st["launched"] = json!(false);
        st["hot_reloaded"] = json!(reloaded);
        st["hubs_cleaned"] = json!(hubs_cleaned_before);
        st["client"] = json!(opts.client.as_str());
        st["message"] = json!(if reloaded {
            format!(
                "已切换至槽位 {} ({}) 并无感重载 {} 后台 Hub 服务",
                target_account.slot,
                target_account.email,
                opts.client.display_name()
            )
        } else {
            format!(
                "已切换至槽位 {} ({}) 的三端登录凭据（未重启客户端，原生设备标识保持不变）",
                target_account.slot, target_account.email
            )
        });
        return Ok(st);
    }

    if let Some(driver) = driver.as_deref_mut() {
        driver.record_launch_intent("launch_antigravity_client")?;
    }
    match opts.client {
        AntigravityClientKind::Desktop | AntigravityClientKind::Ide => {
            let launch_receipt =
                match controlled_desktop_launcher(opts.client, &client_status.resolved_path) {
                    Ok(v) => v,
                    Err(err) => {
                        record_antigravity_switch_audit_event(
                            store,
                            opts.client,
                            &target_account.slot,
                            true,
                            "failed",
                            Some(&err.code),
                        );
                        return Err(err);
                    }
                };
            record_antigravity_switch_audit_event(
                store,
                opts.client,
                &target_account.slot,
                true,
                "ok",
                None,
            );
            let mut st = status(store)?;
            st["launched"] = json!(launch_receipt["status"] == "ok"
                && launch_receipt["pid"].as_u64().is_some_and(|pid| pid > 0));
            st["hubs_cleaned"] = json!(hubs_cleaned_before);
            st["client"] = json!(opts.client.as_str());
            if let Some(pid) = launch_receipt.get("pid") {
                st["pid"] = pid.clone();
            }
            if let Some(exec) = launch_receipt.get("launch_execution") {
                st["launch_execution"] = exec.clone();
            }
            st["launch_receipt"] = launch_receipt;
            st["message"] = json!(format!(
                "已完成环境核验、切换至槽位 {} ({}) 并在 PF 内核原生无沙箱保护下启动 {}",
                target_account.slot,
                target_account.email,
                opts.client.display_name()
            ));
            Ok(st)
        }
        AntigravityClientKind::Cli => {
            let cmd_str = build_cli_shell_command(
                home,
                Path::new(&client_status.resolved_path),
                &work_dir,
                opts.custom_command.as_deref(),
                None,
            )?;
            let opened_term =
                match open_macos_terminal_with_command(&cmd_str, opts.terminal.as_deref()) {
                    Ok(t) => t,
                    Err(err) => {
                        record_antigravity_switch_audit_event(
                            store,
                            opts.client,
                            &target_account.slot,
                            true,
                            "failed",
                            Some(&err.code),
                        );
                        return Err(err);
                    }
                };
            record_antigravity_switch_audit_event(
                store,
                opts.client,
                &target_account.slot,
                true,
                "ok",
                None,
            );
            let mut st = status(store)?;
            st["launched"] = json!(false);
            st["terminal_requested"] = json!(true);
            st["launch_execution"] = json!({"status": "pending_verification", "receipts": []});
            st["hubs_cleaned"] = json!(hubs_cleaned_before);
            st["client"] = json!("cli");
            st["terminal"] = json!(opened_term);
            st["message"] = json!(format!(
                "已完成环境核验、切换至槽位 {} ({}) 并在 {} 启动 agy CLI",
                target_account.slot, target_account.email, opened_term
            ));
            Ok(st)
        }
    }
}

/// Real live-credential identity observer for `UnifiedSlotEngine` (R36, R38, R39).
/// Reads shared `state.vscdb` / `.gemini` OAuth credentials directly and matches against archived slots.
pub(crate) fn observe_live_antigravity_identity_for_engine(
    store: &StateStore,
) -> crate::account_engine::LiveAccountObservation {
    let now_secs = crate::native::now() as i64;
    let doc = load_vault_readonly(store);
    if doc.read_degraded {
        return crate::account_engine::LiveAccountObservation::Unreadable {
            reason: "antigravity_vault_unreadable".into(),
        };
    }
    match observe_live_antigravity_readonly(&store.paths.home, now_secs) {
        Some(live_obs) => {
            let matched_slot = find_matching_account_index(&doc.accounts, &live_obs)
                .map(|i| doc.accounts[i].slot.clone());
            let matched_archive_id = matched_slot.as_deref().and_then(|sl| {
                crate::account_engine::UnifiedSlotEngine::lookup_committed_archive_slot_readonly(
                    store,
                    "antigravity",
                    sl,
                )
                .ok()
                .flatten()
                .map(|e| e.archive_id)
            });
            let identity = sha256(live_obs.email.as_deref().unwrap_or(&live_obs.refresh_token).as_bytes());
            crate::account_engine::LiveAccountObservation::SignedIn {
                identity,
                matched_slot,
                matched_archive_id,
            }
        }
        None if has_any_shared_antigravity_credentials(&store.paths.home) => {
            crate::account_engine::LiveAccountObservation::Unreadable {
                reason: "antigravity_shared_credentials_unreadable".into(),
            }
        }
        None => crate::account_engine::LiveAccountObservation::SignedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;

    #[test]
    fn cli_shell_command_places_env_assignments_before_exec_and_isolates_slots() {
        let temp_home = std::env::temp_dir().join(format!("cw-agy-cli-test-{}", Uuid::new_v4()));
        let engine_dir = temp_home.join("Library/Application Support/AgentWatch/runtime");
        fs::create_dir_all(&engine_dir).unwrap();
        let mock_engine = engine_dir.join("watch-engine");
        fs::write(&mock_engine, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&mock_engine, fs::Permissions::from_mode(0o755)).unwrap();

        let agy_bin = temp_home.join(".local/bin/agy");
        fs::create_dir_all(agy_bin.parent().unwrap()).unwrap();
        fs::write(&agy_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&agy_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let regular_cmd =
            build_cli_shell_command(&temp_home, &agy_bin, &temp_home, Some("chat"), None).unwrap();
        assert!(regular_cmd.contains("ANTIGRAVITY_CLI_BIN="));
        assert!(!regular_cmd.contains("exec ANTIGRAVITY_CLI_BIN="));
        let pos_env = regular_cmd.find("ANTIGRAVITY_CLI_BIN=").unwrap();
        let pos_exec = regular_cmd.find(" exec ").unwrap();
        assert!(pos_env < pos_exec);

        let store = StateStore::new(Paths::new(&temp_home).unwrap());
        let acct_a = AntigravityStoredAccount {
            id: "acct-a".into(),
            slot: "A".into(),
            email: "a@example.com".into(),
            name: None,
            notes: None,
            plan_type: None,
            tier_verified: false,
            access_token: "ya29.a".into(),
            refresh_token: "1//a".into(),
            expiry_timestamp: 1_900_000_000,
            id_token: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: None,
            unified_oauth: true,
            fingerprint: AntigravityDeviceFingerprint::fresh(),
            source: "test".into(),
            created_at: 1,
            last_switched_at: None,
            updated_at: 1,
        };
        let mut acct_b = acct_a.clone();
        acct_b.id = "acct-b".into();
        acct_b.slot = "B".into();
        acct_b.email = "b@example.com".into();
        let doc = AntigravityVaultDoc {
            schema: 2,
            current_account_id: Some("acct-a".into()),
            accounts: vec![acct_a.clone(), acct_b.clone()],
            ..Default::default()
        };
        save_vault(&store, &doc).unwrap();

        let iso_a = prepare_isolated_cli_profile(&store, &acct_a, 1_800_000_000).unwrap();
        let iso_b = prepare_isolated_cli_profile(&store, &acct_b, 1_800_000_000).unwrap();
        let iso_cmd =
            build_cli_shell_command(&temp_home, &agy_bin, &temp_home, None, Some(&iso_b)).unwrap();
        assert!(!iso_cmd.contains("exec ANTIGRAVITY_CLI_BIN="));
        assert!(iso_cmd.find("ANTIGRAVITY_CLI_BIN=").unwrap() < iso_cmd.find(" exec ").unwrap());

        assert_eq!(
            resolve_isolated_cli_slot_from_env_home(&temp_home, Some(&iso_b)).as_deref(),
            Some("B")
        );
        let _ = iso_a;

        let _ = fs::remove_dir_all(&temp_home);
    }
}

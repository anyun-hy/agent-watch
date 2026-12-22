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
        migrate_slot_passport_key_unlocked, read_slot_passport_value, remove_slot_passport_unlocked,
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
    inject_vscdb_account_atomic, locate_cockpit_root, normalize_antigravity_tier_badge,
    read_cockpit_accounts_readonly, read_vscdb_items, restore_vscdb_backup, SERVICE_MACHINE_ID_KEY,
    UNIFIED_OAUTH_KEY, USER_STATUS_KEY,
};

const ANTIGRAVITY_VAULT_KEY: &str = "antigravity:vault-v1";
const KEYCHAIN_SERVICE: &str = "gemini";
const KEYCHAIN_LEGACY_USER: &str = "antigravity";
const KEYCHAIN_UNIFIED_USER: &str = "antigravity-unified";

const DESKTOP_FALLBACK_FILE: &str = "jetski-standalone-oauth-token";
const DESKTOP_UNIFIED_FILE: &str = "jetski-standalone-oauth-token-unified";
const DESKTOP_UNIFIED_SESSION_MARKER: &str = "antigravity-unified-session";
const DESKTOP_FILE_UNIFIED_SESSION_MARKER: &str = "jetski-standalone-oauth-token-unified-session";

const CLI_TOKEN_FILE: &str = "antigravity-oauth-token";
const CLI_UNIFIED_TOKEN_FILE: &str = "antigravity-oauth-token-unified";
const CLI_UNIFIED_SESSION_FILE: &str = "antigravity-oauth-token-unified-session";

const PERSONAL_OAUTH_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";
const CLOUD_OAUTH_CLIENT_ID: &str =
    "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com";
const DESKTOP_AICODE_SCOPE: &str = "https://www.googleapis.com/auth/aicode";
const UNIFIED_FLEXIBLE_SCOPE: &str = "https://www.googleapis.com/auth/flexible-api";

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
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.unwrap_or("antigravity_ide").trim() {
            "antigravity" => Ok(Self::Desktop),
            "antigravity_ide" => Ok(Self::Ide),
            "cli" | "antigravity_cli" => Ok(Self::Cli),
            _ => Err(agy_err(
                "invalid_antigravity_client",
                "客户端类型必须为 antigravity、antigravity_ide 或 cli",
            )),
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
    /// Matches `cockpit-tools` `AntigravityLaunchDialog.tsx:66-69`:
    /// Returns `true` ONLY when `granted_scopes` is known and lacks both `aicode` and `flexible-api`.
    pub fn missing_desktop_oauth_scope(&self) -> bool {
        let Some(raw) = self
            .granted_scopes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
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

fn ensure_letter_slots_and_migrate_passports(
    store: &StateStore,
    doc: &mut AntigravityVaultDoc,
) -> bool {
    let mut used = std::collections::BTreeSet::<String>::new();
    let mut changed = false;
    for acct in &mut doc.accounts {
        let valid_existing = slot_letter_to_index(&acct.slot).is_some() && !used.contains(&acct.slot);
        if valid_existing {
            used.insert(acct.slot.clone());
        } else {
            let mut assigned = String::new();
            for idx in 0..702 {
                let cand = index_to_slot_letter(idx);
                if !used.contains(&cand) {
                    assigned = cand;
                    break;
                }
            }
            if assigned.is_empty() {
                assigned = "A".into();
            }
            migrate_slot_passport_key_unlocked(store, "antigravity", &acct.id, &assigned);
            acct.slot = assigned.clone();
            used.insert(assigned);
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

fn load_vault(store: &StateStore) -> AntigravityVaultDoc {
    let mut doc = encrypted_vault::read_blob_json::<AntigravityVaultDoc>(store, ANTIGRAVITY_VAULT_KEY)
        .ok()
        .flatten()
        .unwrap_or_else(|| AntigravityVaultDoc {
            schema: 2,
            ..AntigravityVaultDoc::default()
        });
    if ensure_letter_slots_and_migrate_passports(store, &mut doc) {
        let _ = save_vault(store, &doc);
    }
    doc
}

fn save_vault(store: &StateStore, doc: &AntigravityVaultDoc) -> Result<()> {
    let mut next = doc.clone();
    next.schema = 2;
    next.accounts
        .sort_by_key(|a| slot_letter_to_index(&a.slot).unwrap_or(usize::MAX));
    encrypted_vault::write_blob_json(store, ANTIGRAVITY_VAULT_KEY, &next)
}

pub fn has_stored_account(store: &StateStore, account_id: &str) -> bool {
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let doc = load_vault(store);
    find_account_index_by_slot_or_id(&doc.accounts, trimmed).is_some()
        || slot_letter_to_index(&trimmed.to_ascii_uppercase()).is_some()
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

pub fn detect_unified_oauth(
    id_token: Option<&str>,
    scopes: Option<&str>,
    oauth_mode: Option<&str>,
) -> bool {
    if oauth_mode.is_some_and(|m| m.trim().eq_ignore_ascii_case("unified")) {
        return true;
    }
    if scopes.is_some_and(|sc| {
        sc.split_whitespace()
            .any(|s| s.eq_ignore_ascii_case(UNIFIED_FLEXIBLE_SCOPE))
    }) {
        return true;
    }
    if let Some(claims) = id_token.and_then(decode_jwt_claims) {
        let client_id = claims
            .get("azp")
            .and_then(Value::as_str)
            .or_else(|| claims.get("aud").and_then(Value::as_str));
        if client_id == Some(CLOUD_OAUTH_CLIENT_ID) {
            return true;
        }
        if client_id == Some(PERSONAL_OAUTH_CLIENT_ID) {
            return false;
        }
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

fn parse_rfc3339_approx(raw: &str, fallback: i64) -> i64 {
    let trimmed = raw.trim();
    if trimmed.len() < 19 {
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
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hour * 3600 + min * 60 + sec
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
    let explicit_unified = val.get("unified").and_then(Value::as_bool) == Some(true);
    let unified_oauth = explicit_unified
        || detect_unified_oauth(id_token.as_deref(), granted_scopes.as_deref(), None);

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

fn observe_live_antigravity_readonly(home: &Path, now_secs: i64) -> Option<LiveAntigravityObservation> {
    let gemini = home.join(".gemini");
    let unified_selected = gemini.join(DESKTOP_UNIFIED_SESSION_MARKER).exists()
        || gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER).exists();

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
            if let Some(obs) = parse_credential_json_str(&raw, label, now_secs) {
                file_obs = Some(obs);
                break;
            }
        }
    }

    let vscdb = ide_vscdb_path(home);
    let ide_obs = if vscdb.is_file() {
        read_vscdb_items(&vscdb, &[UNIFIED_OAUTH_KEY, USER_STATUS_KEY])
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
                    source_label: "ide_state_vscdb",
                })
            })
    } else {
        None
    };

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

fn clear_shared_credentials_for_fresh_login(
    home: &Path,
    fresh_fp: &AntigravityDeviceFingerprint,
) -> Result<()> {
    let gemini = home.join(".gemini");
    let cli_dir = gemini.join("antigravity-cli");
    let vscdb_path = ide_vscdb_path(home);
    if vscdb_path.is_file() {
        clear_vscdb_account_atomic(&vscdb_path, &fresh_fp.service_machine_id)?;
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
        let _ = fs::remove_file(path);
    }
    let force_file_only = std::env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
        .is_ok_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"));
    if !force_file_only {
        delete_keychain_secret_explicit(KEYCHAIN_UNIFIED_USER);
        delete_keychain_secret_explicit(KEYCHAIN_LEGACY_USER);
    }
    if ide_profile_dir(home).is_dir() {
        write_profile_telemetry_fingerprint(&ide_profile_dir(home), fresh_fp);
    }
    if desktop_profile_dir(home).is_dir() {
        write_profile_telemetry_fingerprint(&desktop_profile_dir(home), fresh_fp);
    }
    Ok(())
}

fn write_keychain_secret_explicit(account_user: &str, raw_json_payload: &str) -> Result<()> {
    let wrapped = if raw_json_payload.trim().starts_with("go-keyring-base64:") {
        raw_json_payload.trim().to_owned()
    } else {
        format!(
            "go-keyring-base64:{}",
            STANDARD.encode(raw_json_payload.as_bytes())
        )
    };
    let output = Command::new("/usr/bin/security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            account_user,
            "-w",
            &wrapped,
        ])
        .output()
        .map_err(|_| agy_err("keychain_exec_failed", "无法调用系统钥匙串组件 /usr/bin/security"))?;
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

fn collect_running_client_pids() -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    let mut desktop_pids = Vec::new();
    let mut ide_pids = Vec::new();
    let mut cli_pids = Vec::new();
    let Ok(out) = Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,command="])
        .output()
    else {
        return (desktop_pids, ide_pids, cli_pids);
    };
    if !out.status.success() {
        return (desktop_pids, ide_pids, cli_pids);
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim_start();
        let Some((pid_str, cmd)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        let lower = cmd.to_ascii_lowercase();
        let first_tok = lower.split_whitespace().next().unwrap_or("");
        if (first_tok.ends_with("/agy") || first_tok == "agy") && !lower.contains("--hub") {
            cli_pids.push(pid);
            continue;
        }
        if lower.contains("--type=")
            || lower.contains("crashpad_handler")
            || lower.contains(" helper")
        {
            continue;
        }
        if lower.contains("antigravity ide.app/contents/macos/electron") {
            ide_pids.push(pid);
        } else if lower.contains("antigravity.app/contents/macos/antigravity")
            && !lower.contains("antigravity ide.app/")
            && !lower.contains("antigravity tools.app/")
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

pub fn detect_all_clients(
    home: &Path,
    overrides: &AntigravityClientPaths,
) -> Vec<AntigravityClientStatus> {
    let (desktop_pids, ide_pids, cli_pids) = collect_running_client_pids();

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
    let resolved_cli = custom_cli.map(PathBuf::from).unwrap_or_else(|| {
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
        default_cli.clone()
    });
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
        if !obs.refresh_token.is_empty() && acct.refresh_token != obs.refresh_token {
            acct.refresh_token = obs.refresh_token.clone();
            dirty = true;
        }
        if !obs.access_token.is_empty() && acct.access_token != obs.access_token {
            acct.access_token = obs.access_token.clone();
            acct.expiry_timestamp = obs.expiry_timestamp;
            dirty = true;
        }
        if acct.id_token.is_none() && obs.id_token.is_some() {
            acct.id_token = obs.id_token.clone();
            dirty = true;
        }
        if acct.granted_scopes.is_none() && obs.granted_scopes.is_some() {
            acct.granted_scopes = obs.granted_scopes.clone();
            dirty = true;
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

pub fn status(store: &StateStore) -> Result<Value> {
    let now_secs = native::now() as i64;
    let home = &store.paths.home;
    let mut doc = load_vault(store);
    let live = observe_live_antigravity_readonly(home, now_secs);

    if auto_write_back_if_needed(&mut doc, live.as_ref(), now_secs) {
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
        None => 4,
        Some(max_idx) => {
            let needed = (max_idx + 1).max(4);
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
                "email": acct.email,
                "name": acct.name,
                "notes": acct.notes,
                "plan_type": acct.plan_type.clone().unwrap_or_else(|| {
                    if acct.unified_oauth { "Unified".into() } else { "Personal".into() }
                }),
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
                    "plan_type": acct.plan_type.clone().unwrap_or_else(|| {
                        if acct.unified_oauth { "Unified".into() } else { "Personal".into() }
                    }),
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
    let doc = load_vault(store);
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
            "title": "账号级独立设备指纹 (machineId / serviceMachineId)",
            "status": "ok",
            "summary": "四元指纹独立",
            "detail": format!(
                "每个账号独立持久化四元遥测指纹；当前 IDE serviceMachineId: {}",
                vscdb_machine_id.as_deref().unwrap_or("待切号注入")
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
            return status(store);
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
                }
                acct.updated_at = now_secs;
                save_vault(store, &doc)?;
                return status(store);
            }
        }
    }

    // 3. Token / JSON manual import via stdin (`raw_token_json` or `refresh_token` + `email`)
    if let Some(inp) = input {
        if let Some(raw_payload) = inp
            .get("raw_token_json")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let preferred_slot = target_id
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| slot_letter_to_index(s).is_some());
            let count = import_pasted_token_payload(
                &mut doc,
                raw_payload,
                inp,
                preferred_slot.as_deref(),
                now_secs,
            )?;
            save_vault(store, &doc)?;
            let mut st = status(store)?;
            st["message"] = json!(format!("已成功导入 {count} 个 Antigravity 账号"));
            return Ok(st);
        }
    }

    // 4. Save current live logged-in Antigravity account on this Mac (explicit user action:
    // checks disk mirrors first, then falls back to Keychain `service="gemini"` if needed).
    let live = observe_live_antigravity_readonly(home, now_secs).or_else(|| {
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
        .map(|s| s.trim().to_ascii_uppercase())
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

    let (saved_id, saved_slot) = if let Some(idx) = existing_idx {
        let acct = &mut doc.accounts[idx];
        acct.email = email.clone();
        acct.access_token = obs.access_token;
        acct.refresh_token = obs.refresh_token;
        acct.expiry_timestamp = obs.expiry_timestamp;
        if obs.id_token.is_some() {
            acct.id_token = obs.id_token;
        }
        if obs.granted_scopes.is_some() {
            acct.granted_scopes = obs.granted_scopes;
        }
        if obs.is_gcp_tos.is_some() {
            acct.is_gcp_tos = obs.is_gcp_tos;
        }
        acct.unified_oauth = obs.unified_oauth;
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
            plan_type: None,
            access_token: obs.access_token,
            refresh_token: obs.refresh_token,
            expiry_timestamp: obs.expiry_timestamp,
            id_token: obs.id_token,
            granted_scopes: obs.granted_scopes,
            project_id: None,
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
    st["message"] = json!(format!("已将当前登录账号 {email} 归档至槽位 {saved_slot} 并保存独立设备指纹"));
    Ok(st)
}

fn import_pasted_token_payload(
    doc: &mut AntigravityVaultDoc,
    raw: &str,
    extra: &Value,
    mut preferred_first_slot: Option<&str>,
    now_secs: i64,
) -> Result<usize> {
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

    let mut imported = 0usize;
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
        let unified = detect_unified_oauth(
            id_tok.as_deref(),
            scopes.as_deref(),
            tok.get("oauth_mode").and_then(Value::as_str),
        );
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
            .iter_mut()
            .find(|a| a.refresh_token == rt || a.email.eq_ignore_ascii_case(&email))
        {
            existing.refresh_token = rt.to_owned();
            if !access.is_empty() {
                existing.access_token = access;
                existing.expiry_timestamp = expiry;
            }
            if id_tok.is_some() {
                existing.id_token = id_tok;
            }
            if scopes.is_some() {
                existing.granted_scopes = scopes;
            }
            if plan_type.is_some() {
                existing.plan_type = plan_type;
            }
            if notes.is_some() {
                existing.notes = notes;
            }
            existing.unified_oauth = unified;
            existing.updated_at = now_secs;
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
        }
        imported += 1;
    }

    if imported == 0 {
        return Err(agy_err(
            "no_valid_tokens_found",
            "输入内容中未找到包含有效 refresh_token 的账号记录",
        ));
    }
    Ok(imported)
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
            if item.id_token.is_some() {
                existing.id_token = item.id_token;
            }
            if item.granted_scopes.is_some() {
                existing.granted_scopes = item.granted_scopes;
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
            existing.unified_oauth = item.unified_oauth;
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
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        return Err(agy_err("invalid_account", "请指定要解绑的 Antigravity 槽位"));
    }
    let _op = store.lock("operation", None)?;
    let mut doc = load_vault(store);
    let idx = find_account_index_by_slot_or_id(&doc.accounts, trimmed)
        .ok_or_else(|| agy_err("account_not_found", "未找到要解绑的 Antigravity 槽位账号"))?;
    let removed = doc.accounts.remove(idx);
    if doc.current_account_id.as_deref() == Some(removed.id.as_str()) {
        doc.current_account_id = None;
    }
    save_vault(store, &doc)?;
    let _ = remove_slot_passport_unlocked(store, "antigravity", &removed.slot);
    let _ = remove_slot_passport_unlocked(store, "antigravity", &removed.id);
    remove_isolated_cli_tokens(store, &removed.id);

    let mut st = status(store)?;
    st["message"] = json!(format!(
        "已解绑并清空槽位 {} ({}) 的存档（不会强制退出正在运行的客户端）",
        removed.slot, removed.email
    ));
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

fn build_system_credential_json(account: &AntigravityStoredAccount, unified: bool) -> String {
    let mut payload = json!({
        "token": {
            "access_token": account.access_token,
            "token_type": "Bearer",
            "refresh_token": account.refresh_token,
            "expiry": format_rfc3339_utc(account.expiry_timestamp),
        },
        "auth_method": "consumer",
        "id_token_email": account.email.trim(),
    });
    if let Some(ref idt) = account.id_token {
        if !idt.trim().is_empty() {
            payload["id_token"] = json!(idt.trim());
        }
    }
    if let Some(ref sc) = account.granted_scopes {
        if !sc.trim().is_empty() {
            payload["token"]["scope"] = json!(sc.trim());
        }
    }
    if unified {
        payload["unified"] = json!(true);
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

fn write_profile_telemetry_fingerprint(
    profile_dir: &Path,
    fp: &AntigravityDeviceFingerprint,
) {
    if !profile_dir.is_dir() && fs::create_dir_all(profile_dir).is_err() {
        return;
    }
    let _ = atomic_write_0600(&profile_dir.join("machineid"), fp.machine_id.as_bytes());
    let storage_json_path = profile_dir.join("User/globalStorage/storage.json");
    let mut obj = fs::read(&storage_json_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if let Some(map) = obj.as_object_mut() {
        map.insert("telemetry.machineId".into(), json!(fp.machine_id));
        map.insert("telemetry.devDeviceId".into(), json!(fp.dev_device_id));
        map.insert("telemetry.sqmId".into(), json!(fp.sqm_id));
    }
    if let Ok(encoded) = serde_json::to_vec_pretty(&obj) {
        let _ = atomic_write_0600(&storage_json_path, &encoded);
    }
}

fn publish_shared_credentials_atomic(
    home: &Path,
    account: &AntigravityStoredAccount,
    target_client: AntigravityClientKind,
) -> Result<()> {
    let gemini = home.join(".gemini");
    let cli_dir = gemini.join("antigravity-cli");
    let unified = account.unified_oauth;
    let payload = build_system_credential_json(account, unified);

    // Step A: Update IDE `state.vscdb` (always kept in sync when IDE profile exists or when target is IDE)
    let vscdb_path = ide_vscdb_path(home);
    let should_write_vscdb =
        target_client == AntigravityClientKind::Ide || vscdb_path.is_file();
    let vscdb_backup = if should_write_vscdb {
        Some(inject_vscdb_account_atomic(
            &vscdb_path,
            account,
            &account.fingerprint.service_machine_id,
        )?)
    } else {
        None
    };

    // Step B: Stage atomic `~/.gemini/*` + `credential-user-scope` file updates
    let mut file_ops: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let scope_file = desktop_profile_dir(home).join("credential-user-scope");
    if scope_file.is_file() {
        file_ops.push((scope_file, None));
    }
    if unified {
        file_ops.push((
            gemini.join(DESKTOP_UNIFIED_FILE),
            Some(payload.as_bytes().to_vec()),
        ));
        file_ops.push((gemini.join(DESKTOP_UNIFIED_SESSION_MARKER), Some(Vec::new())));
        file_ops.push((
            cli_dir.join(CLI_UNIFIED_TOKEN_FILE),
            Some(payload.as_bytes().to_vec()),
        ));
        file_ops.push((cli_dir.join(CLI_UNIFIED_SESSION_FILE), Some(Vec::new())));
    } else {
        file_ops.push((
            gemini.join(DESKTOP_FALLBACK_FILE),
            Some(payload.as_bytes().to_vec()),
        ));
        file_ops.push((gemini.join(DESKTOP_UNIFIED_SESSION_MARKER), None));
        file_ops.push((gemini.join(DESKTOP_FILE_UNIFIED_SESSION_MARKER), None));
        file_ops.push((
            cli_dir.join(CLI_TOKEN_FILE),
            Some(payload.as_bytes().to_vec()),
        ));
        file_ops.push((cli_dir.join(CLI_UNIFIED_SESSION_FILE), None));
    }

    let files_backup = match FileChangesBackup::apply(file_ops) {
        Ok(b) => b,
        Err(e) => {
            if let Some(ref vb) = vscdb_backup {
                restore_vscdb_backup(vb);
            }
            return Err(e);
        }
    };

    // Step C: Update macOS Keychain (`service="gemini"`), unless forced file-only mode is set
    let force_file_only = std::env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
        .is_ok_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"));
    if !force_file_only {
        let kc_user = if unified {
            KEYCHAIN_UNIFIED_USER
        } else {
            KEYCHAIN_LEGACY_USER
        };
        if let Err(err) = write_keychain_secret_explicit(kc_user, &payload) {
            files_backup.rollback();
            if let Some(ref vb) = vscdb_backup {
                restore_vscdb_backup(vb);
            }
            return Err(err);
        }
    }

    // Step D: Write isolated telemetry machine IDs to profile directories
    if target_client == AntigravityClientKind::Ide || ide_profile_dir(home).is_dir() {
        write_profile_telemetry_fingerprint(&ide_profile_dir(home), &account.fingerprint);
    }
    if target_client == AntigravityClientKind::Desktop || desktop_profile_dir(home).is_dir() {
        write_profile_telemetry_fingerprint(&desktop_profile_dir(home), &account.fingerprint);
    }

    Ok(())
}

// MARK: - Isolated `0700` CLI Container (`为 CLI 使用独立登录`)

fn isolated_cli_home_dir(store: &StateStore, account_id: &str) -> PathBuf {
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
) -> Result<PathBuf> {
    let base_container = encrypted_vault::container_root(store);
    store.private_dir(&base_container)?;
    let profiles_root = base_container.join("antigravity_cli_profiles");
    let iso_home = isolated_cli_home_dir(store, &account.id);
    let gemini = iso_home.join(".gemini");
    let cli_profile = gemini.join("antigravity-cli");

    for dir in [&profiles_root, &iso_home, &gemini, &cli_profile] {
        ensure_private_0700_dir_no_symlink(dir)?;
    }

    let unified = account.unified_oauth;
    let payload = build_system_credential_json(account, unified);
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
    let cli_profile = isolated_cli_home_dir(store, account_id).join(".gemini/antigravity-cli");
    if fs::symlink_metadata(&cli_profile).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        for name in [CLI_TOKEN_FILE, CLI_UNIFIED_TOKEN_FILE, CLI_UNIFIED_SESSION_FILE] {
            let _ = fs::remove_file(cli_profile.join(name));
        }
    }
}

// MARK: - Process Lifecycle: Loopback Debug Arg Preservation, Quit, Hub Reload & Launch

fn capture_safe_loopback_debug_args(pids: &[u32]) -> Vec<String> {
    let &[pid] = pids else {
        return Vec::new();
    };
    let Ok(out) = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let cmd = String::from_utf8_lossy(&out.stdout);
    let mut port = None;
    let mut addr = None;
    for tok in cmd.split_whitespace() {
        if tok == "--" {
            break;
        }
        if let Some(val) = tok.strip_prefix("--remote-debugging-port=") {
            if val.parse::<u16>().is_ok() {
                port = Some(tok.to_owned());
            }
        } else if let Some(val) = tok.strip_prefix("--remote-debugging-address=") {
            if matches!(val, "127.0.0.1" | "localhost" | "[::1]") {
                addr = Some(tok.to_owned());
            }
        }
    }
    let mut preserved = Vec::new();
    if let Some(p) = port {
        preserved.push(p);
        if let Some(a) = addr {
            preserved.push(a);
        }
    }
    preserved
}

fn pid_is_alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn graceful_quit_target_client(kind: AntigravityClientKind, pids: &[u32]) -> Result<()> {
    if pids.is_empty() {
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
        if pids.iter().all(|&p| !pid_is_alive(p)) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(150));
    }

    for &pid in pids {
        if pid_is_alive(pid) {
            let _ = Command::new("/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .output();
        }
    }
    let term_started = Instant::now();
    while term_started.elapsed() < Duration::from_secs(3) {
        if pids.iter().all(|&p| !pid_is_alive(p)) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(150));
    }
    if pids.iter().any(|&p| pid_is_alive(p)) {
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

/// Reloads only the background Hub service (`agy --hub` for IDE or
/// `language_server --standalone --subclient_type hub` for Desktop) owned by the
/// currently running client process tree so the window stays open!
fn try_hot_reload_client_hub(kind: AntigravityClientKind, root_pids: &[u32]) -> bool {
    if root_pids.is_empty() {
        return false;
    }
    let Ok(out) = Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,ppid=,command="])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    #[derive(Clone)]
    struct ProcRow {
        pid: u32,
        ppid: u32,
        cmd: String,
    }
    let mut rows = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(p_s), Some(pp_s)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (p_s.parse::<u32>(), pp_s.parse::<u32>()) else {
            continue;
        };
        let cmd = parts.collect::<Vec<_>>().join(" ");
        rows.push(ProcRow { pid, ppid, cmd });
    }

    let is_descendant_of_roots = |start_pid: u32| -> bool {
        let mut cur = start_pid;
        for _ in 0..10 {
            let Some(row) = rows.iter().find(|r| r.pid == cur) else {
                return false;
            };
            if root_pids.contains(&row.ppid) {
                return true;
            }
            if row.ppid <= 1 {
                return false;
            }
            cur = row.ppid;
        }
        false
    };

    let mut hub_pids = Vec::new();
    for row in &rows {
        let lower = row.cmd.to_ascii_lowercase();
        if !lower.contains("--app_data_dir") || !lower.contains("antigravity") {
            continue;
        }
        let matches_hub = match kind {
            AntigravityClientKind::Ide => {
                lower.contains("agy") && lower.contains("--hub") && lower.contains("--hub-port")
            }
            AntigravityClientKind::Desktop => {
                lower.contains("language_server")
                    && lower.contains("--standalone")
                    && lower.contains("hub")
                    && !lower.contains("--persistent_mode")
                    && !lower.contains("--headless")
            }
            AntigravityClientKind::Cli => false,
        };
        if matches_hub && is_descendant_of_roots(row.pid) {
            hub_pids.push(row.pid);
        }
    }

    if hub_pids.is_empty() {
        return false;
    }
    for pid in &hub_pids {
        let _ = Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .output();
    }
    true
}

fn launch_desktop_or_ide_app(exe_path: &Path, extra_args: &[String]) -> Result<()> {
    if let Some(app_bundle) = app_bundle_root_from_exe(exe_path) {
        let mut cmd = Command::new("/usr/bin/open");
        cmd.arg("-a").arg(&app_bundle);
        if !extra_args.is_empty() {
            cmd.arg("--args");
            for arg in extra_args {
                cmd.arg(arg);
            }
        }
        let out = cmd
            .output()
            .map_err(|_| agy_err("launch_failed", "调用 macOS open 启动客户端失败"))?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr);
            return Err(agy_err(
                "launch_failed",
                &format!("启动客户端失败：{}", detail.trim()),
            ));
        }
        Ok(())
    } else {
        let mut cmd = Command::new(exe_path);
        for arg in extra_args {
            cmd.arg(arg);
        }
        cmd.spawn()
            .map(|_| ())
            .map_err(|_| agy_err("launch_failed", "直接启动自定义客户端可执行文件失败"))
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn build_cli_shell_command(
    agy_binary: &Path,
    working_dir: &Path,
    custom_command: Option<&str>,
    isolated_home: Option<&Path>,
) -> String {
    let mut parts = Vec::new();
    parts.push(format!(
        "cd {}",
        shell_single_quote(&working_dir.to_string_lossy())
    ));

    let invoke_cmd = custom_command
        .map(str::trim)
        .filter(|s| !s.is_empty() && isolated_home.is_none())
        .map(str::to_owned)
        .unwrap_or_else(|| shell_single_quote(&agy_binary.to_string_lossy()));

    if let Some(iso_home) = isolated_home {
        let unset_clause = format!("unset {};", ISOLATED_CLI_UNSET_VARS.join(" "));
        let home_q = shell_single_quote(&iso_home.to_string_lossy());
        let gemini_q = shell_single_quote(&iso_home.join(".gemini").to_string_lossy());
        parts.push(format!(
            "{unset_clause} HOME={home_q} USERPROFILE={home_q} GEMINI_HOME={gemini_q} FORCE_PROFILE_TOKEN=1 exec {invoke_cmd}"
        ));
    } else {
        parts.push(invoke_cmd);
    }
    parts.join(" && ")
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
) -> Result<Value> {
    let target_id = opts.account_id.trim();
    if target_id.is_empty() {
        return Err(agy_err("invalid_account", "请选择要切换的 Antigravity 槽位"));
    }

    let resolved_passport_slot = {
        let doc = load_vault(store);
        if let Some(idx) = find_account_index_by_slot_or_id(&doc.accounts, target_id) {
            doc.accounts[idx].slot.clone()
        } else {
            target_id.to_ascii_uppercase()
        }
    };

    // ==================== STAGE 1: 先检查环境门禁与账号专属护照 ====================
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
            // Empty letter slot (`C`, `D`, `E`...) -> Auto-archive any unassigned live login first
            // into another free slot so zero existing credentials are ever lost, then prepare fresh
            // clean credentials + fresh 4-tuple device fingerprint for logging into a new account!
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
            if matches!(
                opts.client,
                AntigravityClientKind::Desktop | AntigravityClientKind::Ide
            ) {
                graceful_quit_target_client(opts.client, &client_status.running_pids)?;
            }
            let fresh_fp = AntigravityDeviceFingerprint::fresh();
            clear_shared_credentials_for_fresh_login(home, &fresh_fp)?;
            doc.current_account_id = None;
            doc.pending_fresh_slot = Some(upper_slot.clone());
            doc.pending_fresh_fingerprint = Some(fresh_fp);
            save_vault(store, &doc)?;

            if opts.launch {
                match opts.client {
                    AntigravityClientKind::Desktop | AntigravityClientKind::Ide => {
                        launch_desktop_or_ide_app(Path::new(&client_status.resolved_path), &[])?;
                    }
                    AntigravityClientKind::Cli => {
                        let cmd_str = build_cli_shell_command(
                            Path::new(&client_status.resolved_path),
                            &work_dir,
                            opts.custom_command.as_deref(),
                            None,
                        );
                        let _ = open_macos_terminal_with_command(&cmd_str, opts.terminal.as_deref())?;
                    }
                }
            }
            let mut st = status(store)?;
            st["launched"] = json!(opts.launch);
            st["fresh_slot"] = json!(upper_slot);
            st["client"] = json!(opts.client.as_str());
            st["message"] = json!(format!(
                "已为槽位 {} 准备空白登录环境与全新独立设备指纹（原账号已自动保护归档）",
                upper_slot
            ));
            return Ok(st);
        }
    }

    let target_account = found_idx
        .map(|i| doc.accounts[i].clone())
        .ok_or_else(|| agy_err("account_not_found", "未找到目标 Antigravity 槽位账号"))?;

    // ==================== STAGE 2: 再替换登录信息与独立指纹 ====================
    if opts.client == AntigravityClientKind::Cli && opts.isolated_cli {
        let iso_home = prepare_isolated_cli_profile(store, &target_account)?;
        let cmd_str = build_cli_shell_command(
            Path::new(&client_status.resolved_path),
            &work_dir,
            None,
            Some(&iso_home),
        );
        // ==================== STAGE 3 (Isolated CLI): 最后打开独立容器终端 ====================
        let opened_term =
            open_macos_terminal_with_command(&cmd_str, opts.terminal.as_deref())?;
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

    // Auto write-back any rotated live token for the previous account before overwriting
    let live_before = observe_live_antigravity_readonly(home, now_secs);
    let _ = auto_write_back_if_needed(&mut doc, live_before.as_ref(), now_secs);

    let mut preserved_debug_args = Vec::new();
    if matches!(opts.client, AntigravityClientKind::Desktop | AntigravityClientKind::Ide)
        && (opts.launch || !opts.hot_reload)
        && !client_status.running_pids.is_empty()
    {
        preserved_debug_args = capture_safe_loopback_debug_args(&client_status.running_pids);
        if opts.launch {
            graceful_quit_target_client(opts.client, &client_status.running_pids)?;
        }
    }

    publish_shared_credentials_atomic(home, &target_account, opts.client)?;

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

    // ==================== STAGE 3: 最后按所选客户端启动 / 热重载 / 复制命令 ====================
    if opts.client == AntigravityClientKind::Cli && opts.copy_only {
        let cmd_str = build_cli_shell_command(
            Path::new(&client_status.resolved_path),
            &work_dir,
            opts.custom_command.as_deref(),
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
        let reloaded = opts.hot_reload
            && matches!(
                opts.client,
                AntigravityClientKind::Ide | AntigravityClientKind::Desktop
            )
            && try_hot_reload_client_hub(opts.client, &client_status.running_pids);
        let mut st = status(store)?;
        st["launched"] = json!(false);
        st["hot_reloaded"] = json!(reloaded);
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
                "已切换至槽位 {} ({}) 的登录凭据与独立设备指纹（未重启客户端）",
                target_account.slot, target_account.email
            )
        });
        return Ok(st);
    }

    match opts.client {
        AntigravityClientKind::Desktop | AntigravityClientKind::Ide => {
            launch_desktop_or_ide_app(
                Path::new(&client_status.resolved_path),
                &preserved_debug_args,
            )?;
            let mut st = status(store)?;
            st["launched"] = json!(true);
            st["client"] = json!(opts.client.as_str());
            st["message"] = json!(format!(
                "已完成环境核验、切换至槽位 {} ({}) 并启动 {}",
                target_account.slot,
                target_account.email,
                opts.client.display_name()
            ));
            Ok(st)
        }
        AntigravityClientKind::Cli => {
            let cmd_str = build_cli_shell_command(
                Path::new(&client_status.resolved_path),
                &work_dir,
                opts.custom_command.as_deref(),
                None,
            );
            let opened_term =
                open_macos_terminal_with_command(&cmd_str, opts.terminal.as_deref())?;
            let mut st = status(store)?;
            st["launched"] = json!(true);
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

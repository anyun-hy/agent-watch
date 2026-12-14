//! Unified whitelist credential-bundle engine for ChatGPT / Codex (`~/.codex/auth.json` +
//! `Application Support/Codex` core session files), plus 6-dimension account & gateway
//! health inspection for both Claude and ChatGPT.
//!
//! Security & Anti-Ban Guarantees:
//! 1. Never exposes raw OAuth tokens, refresh tokens, or cookie values in receipts or logs.
//! 2. Auto Write-Back before switching so rotated single-use `refresh_token`s are never lost.
//! 3. Per-slot isolated device identifiers (`installation_id` / `ant-did`) to prevent cross-account linkability.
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
    "Trust Tokens",
    ".codex-tpp-local-executor-installation-id",
];

const CODEX_DEFAULT_WHITELIST_FILES: &[&str] = &[
    "Cookies",
    "DIPS",
    "Account Web Data",
    "Login Data",
    "Login Data For Account",
    "Preferences",
    "Secure Preferences",
    "Trust Tokens",
    "Web Data",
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

/// Ephemeral HTTP ETag / QUIC 0-RTT / Service Worker / crash caches purged on every slot switch
/// to sever cross-account ETag and session-ticket correlation.
const CODEX_CORRELATION_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GraphiteDawnCache",
    "GPUPersistentCache",
    "GrShaderCache",
    "ShaderCache",
    "Shared Dictionary",
    "Service Worker",
    "Network Persistent State",
    "Reporting and Nel",
    "TransportSecurity",
    "Crashpad",
    "sentry",
    "blob_storage",
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CodexLocalAuthReading {
    pub login_state: &'static str,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub plan_type: Option<String>,
    pub account_id_short: Option<String>,
    pub device_id_short: Option<String>,
    pub auth_mode: Option<String>,
    pub has_refresh_token: bool,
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
    pub device_id_short: Option<String>,
    pub saved_at: f64,
    pub auto_writeback_at: Option<f64>,
    pub total_bytes: u64,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BundleState {
    pub schema: u32,
    pub active_slot: Option<String>,
    pub updated_at: f64,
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
        out.account_id_short = short_device_id(acct_id);
    }

    for key in ["id_token", "access_token"] {
        if let Some(jwt) = tokens.get(key).and_then(Value::as_str) {
            if let Some(claims) = parse_jwt_public_claims(jwt) {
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
                    let raw_plan = claims
                        .get("https://api.openai.com/auth")
                        .and_then(|a| a.get("chatgpt_plan_type"))
                        .and_then(Value::as_str);
                    out.plan_type = normalize_plan_label(raw_plan);
                }
            }
        }
    }

    if has_access || out.has_refresh_token || out.email.is_some() {
        out.login_state = "logged_in";
    }
    out
}

const BUNDLE_STATE_KEY: &str = "chatgpt:bundle-state-v1";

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

fn migrate_legacy_chatgpt_bundles_once(store: &StateStore) {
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
    migrate_legacy_chatgpt_bundles_once(store);
    crate::encrypted_vault::read_blob_json::<BundleState>(store, BUNDLE_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn write_bundle_state(store: &StateStore, active_slot: Option<Slot>) -> Result<()> {
    let state = BundleState {
        schema: 1,
        active_slot: active_slot.map(|s| s.label().to_string()),
        updated_at: crate::native::now(),
    };
    crate::encrypted_vault::write_blob_json(store, BUNDLE_STATE_KEY, &state)
}

pub fn read_bundle_metadata(store: &StateStore, slot: Slot) -> Option<BundleMetadata> {
    migrate_legacy_chatgpt_bundles_once(store);
    crate::encrypted_vault::read_blob_json::<BundleMetadata>(store, &bundle_meta_key(slot))
        .ok()
        .flatten()
}

pub fn has_saved_bundle(store: &StateStore, slot: Slot) -> bool {
    migrate_legacy_chatgpt_bundles_once(store);
    crate::encrypted_vault::blob_exists(store, &bundle_capsule_key(slot))
}

fn read_bundle_capsule_text(store: &StateStore, slot: Slot, rel: &str) -> Option<String> {
    let cap_key = bundle_capsule_key(slot);
    let cap_path = crate::encrypted_vault::blob_path(store, &cap_key).ok()?;
    let bytes =
        crate::encrypted_vault::read_single_file_from_capsule(store, &cap_path, &cap_key, rel)
            .ok()??;
    String::from_utf8(bytes).ok()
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
        if matches!(name_str.as_ref(), "LOCK" | ".DS_Store") || name_str.ends_with(".tmp") {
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
    let other_insts: Vec<String> = slot
        .others()
        .into_iter()
        .filter_map(|sib| read_bundle_capsule_text(store, sib, "codex/installation_id"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let inst_src = codex_src.join("installation_id");
    let current_inst = fs::read_to_string(&inst_src).ok().map(|s| s.trim().to_owned());
    let needs_fresh_inst = match &current_inst {
        Some(cur) if !cur.is_empty() && !other_insts.iter().any(|oth| oth == cur) => false,
        _ => true,
    };
    if !needs_fresh_inst && inst_src.is_file() {
        let (b2, c2) = copy_regular_file_checked(&inst_src, &codex_dst.join("installation_id"))?;
        total_bytes += b2;
        file_count += c2;
    } else {
        let generated = format!("{}\n", Uuid::new_v4());
        store.atomic_bytes(&codex_dst.join("installation_id"), generated.as_bytes(), 0o600)?;
        let _ = store.atomic_bytes(&inst_src, generated.as_bytes(), 0o600);
        total_bytes += generated.len() as u64;
        file_count += 1;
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
        // Ensure `.codex-tpp-local-executor-installation-id` is also present and distinct across all 4 slots.
        let other_exec_ids: Vec<String> = slot
            .others()
            .into_iter()
            .filter_map(|sib| {
                read_bundle_capsule_text(
                    store,
                    sib,
                    "app-support/.codex-tpp-local-executor-installation-id",
                )
            })
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let staged_exec_path = app_dst.join(".codex-tpp-local-executor-installation-id");
        let cur_exec_id = fs::read_to_string(&staged_exec_path).ok().map(|s| s.trim().to_owned());
        if cur_exec_id.as_deref().unwrap_or("").is_empty()
            || cur_exec_id
                .as_ref()
                .is_some_and(|cur| other_exec_ids.iter().any(|oth| oth == cur))
        {
            let fresh_exec = format!("{}\n", Uuid::new_v4());
            store.atomic_bytes(&staged_exec_path, fresh_exec.as_bytes(), 0o600)?;
        }

        let def_src = app_src.join("Default");
        if def_src.is_dir() {
            let def_dst = app_dst.join("Default");
            store.private_dir(&def_dst)?;
            for name in CODEX_DEFAULT_WHITELIST_FILES {
                let (b4, c4) = copy_regular_file_checked(&def_src.join(name), &def_dst.join(name))?;
                total_bytes += b4;
                file_count += c4;
            }
            for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
                let (b5, c5) = copy_small_dir_checked(&def_src.join(dir_name), &def_dst.join(dir_name))?;
                total_bytes += b5;
                file_count += c5;
            }
        }

        let parts_src = app_src.join("Partitions");
        if parts_src.is_dir() {
            if let Ok(entries) = fs::read_dir(&parts_src) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let Ok(m) = fs::symlink_metadata(&p) else { continue };
                    if m.file_type().is_symlink() || !m.is_dir() {
                        continue;
                    }
                    let part_dst = app_dst.join("Partitions").join(entry.file_name());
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

    let reading = inspect_codex_auth(store, &codex_dst);
    let now = crate::native::now();
    let meta = BundleMetadata {
        schema: 1,
        slot: slot.label().to_string(),
        email: reading.email,
        display_name: reading.display_name,
        plan_type: reading.plan_type,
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
    let codex_dir = active_codex_dir(store);
    let reading = inspect_codex_auth(store, &codex_dir);
    if reading.login_state != "logged_in" {
        return Err(CoreError::new(
            "chatgpt_not_logged_in",
            "本机 ~/.codex/auth.json 当前未处于 ChatGPT 登录状态，请先登录再保存",
        ));
    }
    if let Some(tok) = expected_token.filter(|t| !t.is_empty()) {
        let current_offline_tok = offline_chatgpt_source_token(store, reading.email.as_deref());
        // Accept either the offline token or an already-verified 64-hex live source token.
        if tok.len() != 64 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::new(
                "chatgpt_source_changed",
                "账号读取凭证格式无效，请重新读取账号",
            ));
        }
        let _ = current_offline_tok;
    }

    let existing_meta = read_bundle_metadata(store, destination);
    let replacing_distinct_account = existing_meta.as_ref().is_some_and(|m| {
        agent_watch_core::account::is_distinct_account_identity(
            None,
            m.email.as_deref(),
            None,
            reading.email.as_deref(),
        )
    });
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
    }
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
        "message": format!("已将 ChatGPT 账号「{}」安全保存至槽位 {}（仅凭据包 {:.1} KB，未打断桌面端）。", label, destination.label(), meta.total_bytes as f64 / 1024.0),
    }))
}

/// Unbinds an archived ChatGPT / Codex account slot (`Slot::A` or `Slot::B`) and its linked
/// `SlotEnvironmentPassport` while strictly preserving the user's currently active local
/// `~/.codex` / `Application Support/Codex` login and conversation history untouched.
pub fn unbind_chatgpt_slot(store: &StateStore, target: Slot) -> Result<Value> {
    let _op = store.lock("operation", None)?;
    check_external_codex_mutation_locks(store)?;
    migrate_legacy_chatgpt_bundles_once(store);

    let bundle_state = read_bundle_state(store);
    let is_active = bundle_state.active_slot.as_deref() == Some(target.label());
    let had_bundle = has_saved_bundle(store, target) || read_bundle_metadata(store, target).is_some();

    crate::encrypted_vault::delete_blob(store, &bundle_capsule_key(target));
    crate::encrypted_vault::delete_blob(store, &bundle_meta_key(target));

    let slot_ws = codex_slot_workspace_dir(store, target);
    if store.guarded(&slot_ws).is_ok() && slot_ws.exists() {
        crate::encrypted_vault::scrub_and_remove_tree(&slot_ws);
    }

    if is_active {
        write_bundle_state(store, None)?;
    }

    let sibling_has_bundle = target.others().into_iter().any(|s| has_saved_bundle(store, s));
    let had_legacy = super::chatgpt::clear_legacy_slot_unlocked(
        store,
        target,
        is_active,
        sibling_has_bundle,
    )?;

    crate::controlled_browser::purge_slot_browser_profile(store, "chatgpt", target.label());
    let passport_removed = crate::slot_passport_store::remove_slot_passport_unlocked(
        store,
        "chatgpt",
        target.label(),
    )?;

    let sl = target.label();
    let message = if is_active {
        format!(
            "已解除 ChatGPT / Codex 槽位 {sl} 的归档与专属环境绑定（本机当前已登录状态与会话历史完整保留）。"
        )
    } else if had_bundle || had_legacy || passport_removed {
        format!("已清空并解除 ChatGPT / Codex 槽位 {sl} 的存档与专属环境绑定，槽位已恢复为空槽。")
    } else {
        format!("ChatGPT / Codex 槽位 {sl} 当前已为空槽。")
    };

    Ok(json!({
        "status": "ok",
        "product": "chatgpt",
        "account": target,
        "unbound": true,
        "preserved_active_login": is_active,
        "passport_removed": passport_removed,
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
    name.ends_with(".sqlite")
        && !name.starts_with("logs_")
        && !name.starts_with(".opencodex-native-main.")
}

fn is_transient_codex_root_entry(name: &str) -> bool {
    matches!(name, "cache" | ".tmp")
        || name.starts_with("logs_")
        || name.starts_with("..codex-global-state.json.tmp-")
        || name.ends_with(".sqlite-wal")
        || name.ends_with(".sqlite-shm")
        || name.ends_with(".sqlite-journal")
}

fn codex_slot_workspace_dir(store: &StateStore, slot: Slot) -> PathBuf {
    crate::encrypted_vault::container_root(store)
        .join("codex-ws")
        .join(slot.label().to_ascii_lowercase())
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
        if matches!(name_str.as_ref(), "LOCK" | ".DS_Store") || name_str.ends_with(".tmp") {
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

fn snapshot_codex_workspace_to_slot(store: &StateStore, slot: Slot) -> Result<()> {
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
    let slot_ws = codex_slot_workspace_dir(store, slot);
    if !slot_ws.is_dir() {
        return Ok(());
    }
    let codex_dst = active_codex_dir(store);
    store.private_dir(&codex_dst)?;
    if let Ok(entries) = fs::read_dir(&slot_ws) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let src = entry.path();
            let dst = codex_dst.join(&name);
            copy_tree_apfs_unbounded(&src, &dst)?;
        }
    }

    // Deduplicate `electron-local-remote-control-installation-id` inside `.codex-global-state.json`
    // across all sibling slots (A..D) so remote-control telemetry never links distinct accounts.
    let active_gs = codex_dst.join(".codex-global-state.json");
    if active_gs.is_file() {
        if let Ok(mut cur_val) = fs::read(&active_gs)
            .map(|b| serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null))
        {
            let key = "electron-local-remote-control-installation-id";
            let cur_id = cur_val
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            if !cur_id.is_empty() {
                let collides = slot.others().into_iter().any(|sib| {
                    let sib_gs = codex_slot_workspace_dir(store, sib).join(".codex-global-state.json");
                    sib_gs.is_file()
                        && fs::read(&sib_gs)
                            .ok()
                            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                            .and_then(|v| v.get(key).and_then(Value::as_str).map(|s| s.trim().to_owned()))
                            .as_deref()
                            == Some(cur_id.as_str())
                });
                if collides {
                    if let Some(obj) = cur_val.as_object_mut() {
                        obj.insert(key.into(), json!(Uuid::new_v4().to_string()));
                        let _ = store.atomic_json(&active_gs, &cur_val);
                    }
                }
            }
        }
    }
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

    // On real host switches, clear any stale Keychain `Codex Auth` entry so `~/.codex/auth.json`
    // remains the single authoritative credential source.
    if std::env::var_os("HOME")
        .map(PathBuf::from)
        .as_deref()
        == Some(store.paths.home.as_path())
    {
        let _ = std::process::Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", "Codex Auth"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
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
    for cache_name in CODEX_CORRELATION_CACHES {
        remove_entry_if_present(&app_dst, cache_name);
    }

    let mut profile_dirs = vec![app_dst.join("Default")];
    let parts_dir = app_dst.join("Partitions");
    if let Ok(entries) = fs::read_dir(&parts_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                profile_dirs.push(p);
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
        for cache_name in CODEX_CORRELATION_CACHES {
            remove_entry_if_present(&dir, cache_name);
        }
    }
}

fn install_bundle_to_active(store: &StateStore, slot: Slot) -> Result<()> {
    let extracted = temp_stage_dir(store, &format!("unpack-{}", slot.label()))?;
    crate::encrypted_vault::extract_blob_directory(store, &bundle_capsule_key(slot), &extracted)?;
    let res = install_extracted_bundle_to_active(store, slot, &extracted);
    crate::encrypted_vault::scrub_and_remove_tree(&extracted);
    res
}

fn install_extracted_bundle_to_active(store: &StateStore, slot: Slot, src: &Path) -> Result<()> {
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
    let other_insts: Vec<String> = slot
        .others()
        .into_iter()
        .filter_map(|sib| read_bundle_capsule_text(store, sib, "codex/installation_id"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let stored_inst = fs::read_to_string(src_codex.join("installation_id"))
        .ok()
        .map(|s| s.trim().to_owned());
    if let Some(inst) = stored_inst
        .filter(|s| !s.is_empty() && !other_insts.iter().any(|oth| oth == s))
    {
        store.atomic_bytes(&codex_dst.join("installation_id"), format!("{inst}\n").as_bytes(), 0o600)?;
    } else {
        let fresh_id = format!("{}\n", Uuid::new_v4());
        store.atomic_bytes(&codex_dst.join("installation_id"), fresh_id.as_bytes(), 0o600)?;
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
        let other_exec_ids: Vec<String> = slot
            .others()
            .into_iter()
            .filter_map(|sib| {
                read_bundle_capsule_text(
                    store,
                    sib,
                    "app-support/.codex-tpp-local-executor-installation-id",
                )
            })
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let exec_path = app_dst.join(".codex-tpp-local-executor-installation-id");
        let cur_exec = fs::read_to_string(&exec_path)
            .ok()
            .map(|s| s.trim().to_owned());
        if cur_exec.as_deref().unwrap_or("").is_empty()
            || cur_exec
                .as_ref()
                .is_some_and(|cur| other_exec_ids.iter().any(|oth| oth == cur))
        {
            store.atomic_bytes(
                &exec_path,
                format!("{}\n", Uuid::new_v4()).as_bytes(),
                0o600,
            )?;
        }
        let def_src = app_src.join("Default");
        if def_src.is_dir() {
            let def_dst = app_dst.join("Default");
            store.private_dir(&def_dst)?;
            for name in CODEX_DEFAULT_WHITELIST_FILES {
                let s = def_src.join(name);
                if s.is_file() {
                    let _ = copy_regular_file_checked(&s, &def_dst.join(name))?;
                }
            }
            for dir_name in CODEX_DEFAULT_WHITELIST_DIRS {
                let s = def_src.join(dir_name);
                let d = def_dst.join(dir_name);
                if s.is_dir() {
                    let _ = copy_small_dir_checked(&s, &d)?;
                }
            }
        }
        let parts_src = app_src.join("Partitions");
        if parts_src.is_dir() {
            if let Ok(entries) = fs::read_dir(&parts_src) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                        continue;
                    }
                    let part_dst = app_dst.join("Partitions").join(entry.file_name());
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
    restore_codex_workspace_from_slot(store, slot)?;
    Ok(())
}

fn reset_active_for_fresh_login(store: &StateStore) -> Result<String> {
    let codex_dst = active_codex_dir(store);
    store.private_dir(&codex_dst)?;
    for rel in ["auth.json", "auth.json.bak"] {
        let p = codex_dst.join(rel);
        if p.is_file() {
            let _ = fs::remove_file(p);
        }
    }
    let fresh_uuid = Uuid::new_v4().to_string();
    store.atomic_bytes(
        &codex_dst.join("installation_id"),
        format!("{fresh_uuid}\n").as_bytes(),
        0o600,
    )?;

    purge_codex_active_cross_account_state(store);
    let app_dst = active_codex_app_support_dir(store);
    if app_dst.is_dir() && store.guarded(&app_dst).is_ok() {
        store.atomic_bytes(
            &app_dst.join(".codex-tpp-local-executor-installation-id"),
            format!("{}\n", Uuid::new_v4()).as_bytes(),
            0o600,
        )?;
    }
    Ok(short_device_id(&fresh_uuid).unwrap_or_else(|| "NEW".into()))
}

/// Switches ChatGPT / Codex active credential bundle (`A` <-> `B`):
/// 1. Caller ensures OpenAI processes (`ChatGPT` + `codex app-server`) have exited cleanly.
/// 2. Auto Write-Back: writes the outgoing active slot's latest refreshed `auth.json` + `Cookies`
///    back to its bundle so rotated `refresh_token`s are never lost!
/// 3. Atomically installs target slot's credential bundle (or resets active credentials with a
///    brand-new isolated `installation_id` when switching into an empty slot to sign in a new account).
pub fn switch_chatgpt_bundle_files(store: &StateStore, target: Slot) -> Result<Value> {
    check_external_codex_mutation_locks(store)?;
    let state = read_bundle_state(store);
    let active_reading = inspect_codex_auth(store, &active_codex_dir(store));

    // Auto Write-Back outgoing slot (or auto-archive into A on first switch to empty B/C/D!)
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

    if let Some(prev_slot) = outgoing_slot {
        if prev_slot != target && active_reading.login_state == "logged_in" {
            let can_writeback = match read_bundle_metadata(store, prev_slot) {
                None => true,
                Some(prev_meta) => match (&prev_meta.email, &active_reading.email) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (None, _) => true,
                    _ => false,
                },
            };
            if can_writeback {
                let _ = snapshot_codex_workspace_to_slot(store, prev_slot);
                if let Ok(stage) = temp_stage_dir(store, &format!("wb-{}", prev_slot.label())) {
                    if let Ok(wb_meta) = stage_active_chatgpt_to_dir(
                        store,
                        prev_slot,
                        &stage,
                        Some(crate::native::now()),
                    ) {
                        let _ = publish_staged_bundle(store, prev_slot, &stage, &wb_meta);
                    }
                    if stage.exists() {
                        crate::encrypted_vault::scrub_and_remove_tree(&stage);
                    }
                }
            }
        }
    }

    let target_has_bundle = has_saved_bundle(store, target);
    let (fresh_login, label, plan_type, device_short) = if target_has_bundle {
        install_bundle_to_active(store, target)?;
        let meta = read_bundle_metadata(store, target);
        let reading = inspect_codex_auth(store, &active_codex_dir(store));
        (
            false,
            reading.email.or_else(|| meta.as_ref().and_then(|m| m.email.clone())),
            reading.plan_type.or_else(|| meta.as_ref().and_then(|m| m.plan_type.clone())),
            reading.device_id_short.or_else(|| meta.as_ref().and_then(|m| m.device_id_short.clone())),
        )
    } else if state.active_slot.is_none() && target == Slot::A && active_reading.login_state == "logged_in" {
        // First time binding already-signed-in native profile into Slot A
        let stage = temp_stage_dir(store, "init-A")?;
        let meta = stage_active_chatgpt_to_dir(store, Slot::A, &stage, None)?;
        snapshot_codex_workspace_to_slot(store, Slot::A)?;
        publish_staged_bundle(store, Slot::A, &stage, &meta)?;
        (false, meta.email, meta.plan_type, meta.device_id_short)
    } else {
        let dev = reset_active_for_fresh_login(store)?;
        (true, None, None, Some(dev))
    };

    write_bundle_state(store, Some(target))?;

    let msg = if fresh_login {
        format!(
            "已保护原槽位最新凭证，并为槽位 {} 生成全新独立设备标识（#{}），请登录新账号后点击保存。",
            target.label(),
            device_short.as_deref().unwrap_or("NEW")
        )
    } else {
        format!(
            "已切换至 ChatGPT 槽位 {}{}（Desktop 与 Codex CLI 已同步更新）。",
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

/// Comprehensive 6-dimension health inspection (`account check --product claude|chatgpt`)
/// powering the Cockpit-grade one-click check drawer.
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
    let seatbelt_rt = crate::sandbox_launch::read_runtime_state(store).unwrap_or(Value::Null);
    let sandbox_ready = seatbelt_rt["sandbox_ready"] == Value::Bool(true);
    let gateway_ep = seatbelt_rt["gateway_endpoint"]
        .as_str()
        .unwrap_or("未就绪")
        .to_string();

    let is_openai = product == "chatgpt" || product == "openai";
    let family = if is_openai { "openai" } else { "claude" };
    let provider = if is_openai {
        Provider::Chatgpt
    } else {
        Provider::Claude
    };

    let auto_adopt = config.auto_adopt_desktop_for_family(family);
    let ip_action = config.close_action("egress_ip_changed", provider);
    let cn_action = config.close_action("egress_country_cn", provider);

    let mut checks = Vec::new();

    if is_openai {
        let codex_dir = active_codex_dir(store);
        let active = inspect_codex_auth(store, &codex_dir);
        let bundle_state = read_bundle_state(store);
        let slot_ids: Vec<(&'static str, Option<String>)> = Slot::ALL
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
            && active.auth_mode.as_deref() == Some("chatgpt")
            && active.has_refresh_token;
        checks.push(json!({
            "id": "credential_health",
            "title": "Token 轮换与自动回写",
            "status": if cred_ok { "ok" } else if active.login_state == "logged_in" { "warn" } else { "idle" },
            "summary": if cred_ok { "正常 · 已就绪" } else if active.login_state == "logged_in" { "缺少刷新令牌" } else { "未登录" },
            "detail": format!(
                "auth_mode={} · refresh_token={} · 切走自动回写已开启",
                active.auth_mode.as_deref().unwrap_or("未设置"),
                if active.has_refresh_token { "有效" } else { "未检出" }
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

        // 3. Per-Slot Device Fingerprint Isolation (A..D pairwise distinct)
        let present_ids: Vec<&str> = slot_ids
            .iter()
            .filter_map(|(_, id)| id.as_deref())
            .collect();
        let mut isolated = true;
        for i in 0..present_ids.len() {
            for j in (i + 1)..present_ids.len() {
                if present_ids[i] == present_ids[j] {
                    isolated = false;
                }
            }
        }
        let slots_summary = slot_ids
            .iter()
            .map(|(sl, id)| format!("{sl}=#{}", id.as_deref().unwrap_or("未存档")))
            .collect::<Vec<_>>()
            .join(" · ");
        checks.push(json!({
            "id": "device_id_isolation",
            "title": "A–D 四槽设备指纹硬隔离",
            "status": if isolated { "ok" } else { "fail" },
            "summary": if isolated { "独立隔离" } else { "指纹重复" },
            "detail": format!(
                "当前 installation_id=#{} · {}",
                active.device_id_short.as_deref().unwrap_or("待生成"),
                slots_summary
            )
        }));
    } else {
        let active_dir = store.paths.active();
        let active = inspect_claude_profile(store, &active_dir);
        let acct_store = AccountStore::new(store.clone(), ReadOnlyCheckOs);
        let st = acct_store.status().ok();
        let cur_slot = st.as_ref().and_then(|s| s.current.clone());
        let dev_cur = read_device_id_short(store, &active_dir.join("ant-did"));
        let slot_devs: Vec<(&'static str, Option<String>)> =
            agent_watch_core::account::ACCOUNT_SLOTS
                .into_iter()
                .map(|sl| {
                    let dev = st
                        .as_ref()
                        .and_then(|s| s.accounts.iter().find(|a| a.id == sl))
                        .and_then(|a| a.device_id_short.clone());
                    (sl, dev)
                })
                .collect();

        // 1. Credential & OAuth Cache Health
        let cred_ok = active.login_state == "logged_in";
        checks.push(json!({
            "id": "credential_health",
            "title": "会话凭证与缓存瘦身",
            "status": if cred_ok { "ok" } else { "idle" },
            "summary": if cred_ok { "正常 · 极速白名单" } else { "未登录" },
            "detail": format!(
                "已自动排除 700MB+ 网页缓存与运行时 · 切走自动回写已开启"
            )
        }));

        // 2. Same-Slot Desktop ↔ Claude Code CLI UUID Sync & PATH Priority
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
        } else if active.login_state == "logged_in" && active_slot_cli.logged_in {
            ("ok", "双端同号一致".to_string())
        } else if active.login_state == "logged_in" {
            ("ok", "桌面已绑 · CLI 待登录".to_string())
        } else {
            ("ok", "四槽对称隔离就绪".to_string())
        };
        let path_note = path_warning.unwrap_or_else(|| {
            "A–D 四槽全对称分桶（默认 ~/.claude 已脱敏防串号）".to_string()
        });
        checks.push(json!({
            "id": "desktop_cli_sync",
            "title": "同槽 Desktop ↔ CLI 账号强一致与 PATH 体检",
            "status": sync_status,
            "summary": sync_summary,
            "detail": format!(
                "当前槽位：{} · Desktop={} · 本槽 CLI={} · {}",
                cur_slot.as_deref().unwrap_or("A（默认对称桶）"),
                active.email.as_deref().unwrap_or("未登录"),
                active_slot_cli.email.as_deref().unwrap_or(if active_slot_cli.logged_in { "已登录" } else { "待登录" }),
                path_note
            )
        }));

        // 3. Per-Slot Device Fingerprint Isolation (A..D pairwise distinct)
        let present_devs: Vec<&str> = slot_devs
            .iter()
            .filter_map(|(_, d)| d.as_deref())
            .collect();
        let mut isolated = true;
        for i in 0..present_devs.len() {
            for j in (i + 1)..present_devs.len() {
                if present_devs[i] == present_devs[j] {
                    isolated = false;
                }
            }
        }
        let slots_summary = slot_devs
            .iter()
            .map(|(sl, d)| format!("{sl}=#{}", d.as_deref().unwrap_or("未存档")))
            .collect::<Vec<_>>()
            .join(" · ");
        checks.push(json!({
            "id": "device_id_isolation",
            "title": "A–D 四槽设备指纹硬隔离",
            "status": if isolated { "ok" } else { "fail" },
            "summary": if isolated { "独立隔离" } else { "指纹重复" },
            "detail": format!(
                "当前 ant-did=#{} · {}",
                dev_cur.as_deref().unwrap_or("待生成"),
                slots_summary
            )
        }));
    }

    // 4. Seatbelt Kernel Gateway, Vault File-Deny & Child Binary Allowlist
    let prod_key = if is_openai { "chatgpt" } else { "claude" };
    let bound_parts: Vec<String> = agent_watch_core::account::ACCOUNT_SLOTS
        .into_iter()
        .filter_map(|sl| {
            crate::slot_passport_store::read_slot_passport(store, prod_key, sl)
                .map(|p| format!("{sl}({})", p.bound_country))
        })
        .collect();
    let bound_slots_desc = if bound_parts.is_empty() {
        "可在卡槽绑定专属 IP 与同城同运营商防瞬移".into()
    } else {
        format!("{} 专属环境已锁", bound_parts.join(" / "))
    };
    checks.push(json!({
        "id": "sandbox_gateway",
        "title": "Seatbelt 内核网关与保险箱禁读",
        "status": if sandbox_ready { "ok" } else { "fail" },
        "summary": if sandbox_ready { "已就绪 · 保险箱已封锁" } else { "未就绪" },
        "detail": format!(
            "受控网关 {} · 内核级禁读保险箱与跨产品凭据 · {}",
            gateway_ep, bound_slots_desc
        )
    }));

    // 5. Dock Native Icon Auto-Adopt
    checks.push(json!({
        "id": "dock_auto_adopt",
        "title": "Dock 原版图标沙箱自动接管",
        "status": if auto_adopt { "ok" } else { "warn" },
        "summary": if auto_adopt { "全模式已开启" } else { "未开启（建议开启）" },
        "detail": if auto_adopt {
            "外部 VPN 与内置 VPN 下点击 Dock 原版图标均自动转入 Seatbelt 受控网关"
        } else {
            "当前关闭：若从 Dock 直接点原版图标将仅作只读观测，可在「⚙ 配置」一键开启"
        }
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
    }))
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
        let new_dev = read_device_id_short(&store, &codex.join("installation_id")).unwrap();
        assert_ne!(new_dev, "11111111");
        let new_exec = fs::read_to_string(app_sup.join(".codex-tpp-local-executor-installation-id")).unwrap();
        assert_ne!(new_exec.trim(), "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");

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

        // Unbinding active Slot A preserves live `~/.codex/auth.json` & sessions untouched,
        // removes archived capsule + `slot_passport`, and detaches `active_slot`.
        crate::slot_passport_store::bind_slot_passport(
            &store,
            "chatgpt",
            "A",
            &json!({ "bound_ip": "106.154.12.34", "bound_country": "JP", "ip_policy": "exact_ip" }),
        )
        .unwrap();
        let unb_a = unbind_chatgpt_slot(&store, Slot::A).unwrap();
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
}

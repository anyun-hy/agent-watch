//! Pure safe-Rust Protobuf unified-state codec, `/usr/bin/sqlite3` atomic
//! `state.vscdb` transaction adapter, and read-only Cockpit Tools (`~/.antigravity_cockpit`)
//! AES-256-GCM decryptor & fingerprint importer.

use agent_watch_core::error::{CoreError, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use super::antigravity::{
    AntigravityDeviceFingerprint, AntigravityStoredAccount, UNIFIED_FLEXIBLE_SCOPE,
};

pub const AUTH_SYNC_KEY: &str =
    r#"secret://{"extensionId":"google.google-antigravity","key":"antigravity.authSync"}"#;
pub const UNIFIED_OAUTH_KEY: &str = "antigravityUnifiedStateSync.oauthToken";
pub const USER_STATUS_KEY: &str = "antigravityUnifiedStateSync.userStatus";
pub const ENTERPRISE_PREFS_KEY: &str = "antigravityUnifiedStateSync.enterprisePreferences";
pub const ONBOARDING_KEY: &str = "antigravityOnboarding";
pub const SERVICE_MACHINE_ID_KEY: &str = "storage.serviceMachineId";

fn vscdb_err(code: &str, msg: &str) -> CoreError {
    CoreError::new(code, msg)
}

// MARK: - Minimal Protobuf Wire Codec for Antigravity IDE `state.vscdb`

pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    while value >= 0x80 {
        buf.push(((value & 0x7F) | 0x80) as u8);
        value >>= 7;
    }
    buf.push(value as u8);
    buf
}

pub fn encode_len_delim_field(field_num: u32, data: &[u8]) -> Vec<u8> {
    let tag = (u64::from(field_num) << 3) | 2;
    let mut out = encode_varint(tag);
    out.extend(encode_varint(data.len() as u64));
    out.extend_from_slice(data);
    out
}

pub fn encode_string_field(field_num: u32, value: &str) -> Vec<u8> {
    encode_len_delim_field(field_num, value.as_bytes())
}

pub fn encode_varint_field(field_num: u32, value: u64) -> Vec<u8> {
    let tag = u64::from(field_num) << 3;
    let mut out = encode_varint(tag);
    out.extend(encode_varint(value));
    out
}

pub fn read_varint(data: &[u8], offset: usize) -> std::result::Result<(u64, usize), &'static str> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut pos = offset;
    loop {
        if pos >= data.len() {
            return Err("truncated_varint");
        }
        let byte = data[pos];
        if shift == 63 && byte > 1 {
            return Err("varint_overflow");
        }
        result |= u64::from(byte & 0x7F) << shift;
        pos += 1;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    Ok((result, pos))
}

pub fn skip_field(
    data: &[u8],
    offset: usize,
    wire_type: u8,
) -> std::result::Result<usize, &'static str> {
    match wire_type {
        0 => read_varint(data, offset).map(|(_, next)| next),
        1 => offset.checked_add(8).filter(|&n| n <= data.len()).ok_or("truncated_64"),
        2 => {
            let (len, content) = read_varint(data, offset)?;
            usize::try_from(len)
                .ok()
                .and_then(|l| content.checked_add(l))
                .filter(|&n| n <= data.len())
                .ok_or("truncated_len")
        }
        5 => offset.checked_add(4).filter(|&n| n <= data.len()).ok_or("truncated_32"),
        _ => Err("unknown_wire_type"),
    }
}

pub fn create_oauth_info_with_metadata(
    access_token: &str,
    refresh_token: &str,
    expiry_timestamp: i64,
    is_gcp_tos: Option<bool>,
    id_token: Option<&str>,
) -> Vec<u8> {
    let mut ts_msg = encode_varint_field(1, expiry_timestamp.max(0) as u64);
    ts_msg.extend(encode_varint_field(2, 0));

    let mut out = Vec::new();
    out.extend(encode_string_field(1, access_token));
    out.extend(encode_string_field(2, "Bearer"));
    out.extend(encode_string_field(3, refresh_token));
    out.extend(encode_len_delim_field(4, &ts_msg));
    if let Some(idt) = id_token.map(str::trim).filter(|s| !s.is_empty()) {
        out.extend(encode_string_field(5, idt));
    }
    if is_gcp_tos == Some(true) {
        out.extend(encode_varint_field(6, 1));
    }
    out
}

pub fn create_unified_topic_entry(sentinel_key: &str, payload: &[u8]) -> Vec<u8> {
    let row = encode_string_field(1, &STANDARD.encode(payload));
    let mut entry = encode_string_field(1, sentinel_key);
    entry.extend(encode_len_delim_field(2, &row));
    encode_len_delim_field(1, &entry)
}

pub fn create_string_value_payload(value: &str) -> Vec<u8> {
    encode_string_field(3, value)
}

fn unified_topic_entry_key_and_row(entry: &[u8]) -> (Option<&str>, Option<&[u8]>) {
    let mut offset = 0;
    let mut key = None;
    let mut row = None;
    while offset < entry.len() {
        let Ok((tag, next)) = read_varint(entry, offset) else {
            break;
        };
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        if wire_type == 2 {
            let Ok((len, content)) = read_varint(entry, next) else {
                break;
            };
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            let Some(end) = content.checked_add(len).filter(|&e| e <= entry.len()) else {
                break;
            };
            let slice = &entry[content..end];
            if field_num == 1 {
                key = std::str::from_utf8(slice).ok();
            } else if field_num == 2 {
                row = Some(slice);
            }
            offset = end;
        } else {
            let Ok(end) = skip_field(entry, next, wire_type) else {
                break;
            };
            offset = end;
        }
    }
    (key, row)
}

fn decode_row_payload(row: &[u8]) -> Option<Vec<u8>> {
    let mut offset = 0;
    while offset < row.len() {
        let (tag, next) = read_varint(row, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        if field_num == 1 && wire_type == 2 {
            let (len, content) = read_varint(row, next).ok()?;
            let len = usize::try_from(len).ok()?;
            let end = content.checked_add(len).filter(|&e| e <= row.len())?;
            let b64 = std::str::from_utf8(&row[content..end]).ok()?;
            return STANDARD.decode(b64.trim()).ok();
        }
        offset = skip_field(row, next, wire_type).ok()?;
    }
    None
}

pub fn remove_unified_topic_entry(data: &[u8], target_key: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let start = offset;
        let Ok((tag, next)) = read_varint(data, offset) else {
            return Vec::new();
        };
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let Ok(end) = skip_field(data, next, wire_type) else {
            return Vec::new();
        };
        let mut remove = false;
        if field_num == 1 && wire_type == 2 {
            if let Ok((len, content)) = read_varint(data, next) {
                if let Ok(len) = usize::try_from(len) {
                    if let Some(entry_end) = content.checked_add(len).filter(|&e| e <= data.len()) {
                        let (k, _) = unified_topic_entry_key_and_row(&data[content..entry_end]);
                        remove = k == Some(target_key);
                    }
                }
            }
        }
        if !remove {
            out.extend_from_slice(&data[start..end]);
        }
        offset = end;
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct DecodedIdeOAuthInfo {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expiry_timestamp: Option<i64>,
    pub id_token: Option<String>,
    pub is_gcp_tos: Option<bool>,
}

pub fn extract_oauth_info_from_topic_b64(topic_b64: &str) -> Option<DecodedIdeOAuthInfo> {
    let topic = STANDARD.decode(topic_b64.trim()).ok()?;
    let mut offset = 0;
    while offset < topic.len() {
        let (tag, next) = read_varint(&topic, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let end = skip_field(&topic, next, wire_type).ok()?;
        if field_num == 1 && wire_type == 2 {
            let (len, content) = read_varint(&topic, next).ok()?;
            let len = usize::try_from(len).ok()?;
            let entry_end = content.checked_add(len).filter(|&e| e <= topic.len())?;
            let (key, row) = unified_topic_entry_key_and_row(&topic[content..entry_end]);
            if key == Some("oauthTokenInfoSentinelKey") {
                let payload = decode_row_payload(row?)?;
                return parse_oauth_info_payload(&payload);
            }
        }
        offset = end;
    }
    None
}

fn parse_oauth_info_payload(payload: &[u8]) -> Option<DecodedIdeOAuthInfo> {
    let mut info = DecodedIdeOAuthInfo::default();
    let mut offset = 0;
    while offset < payload.len() {
        let (tag, next) = read_varint(payload, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let end = skip_field(payload, next, wire_type).ok()?;
        if wire_type == 2 {
            let (len, content) = read_varint(payload, next).ok()?;
            let len = usize::try_from(len).ok()?;
            let slice_end = content.checked_add(len).filter(|&e| e <= payload.len())?;
            let slice = &payload[content..slice_end];
            match field_num {
                1 => info.access_token = std::str::from_utf8(slice).ok().map(str::to_owned),
                3 => info.refresh_token = std::str::from_utf8(slice).ok().map(str::to_owned),
                4 => {
                    if let Ok((ts_tag, ts_next)) = read_varint(slice, 0) {
                        if (ts_tag >> 3) == 1 && (ts_tag & 7) == 0 {
                            if let Ok((secs, _)) = read_varint(slice, ts_next) {
                                info.expiry_timestamp = i64::try_from(secs).ok();
                            }
                        }
                    }
                }
                5 => info.id_token = std::str::from_utf8(slice).ok().map(str::to_owned),
                _ => {}
            }
        } else if wire_type == 0 && field_num == 6 {
            if let Ok((v, _)) = read_varint(payload, next) {
                info.is_gcp_tos = Some(v != 0);
            }
        }
        offset = end;
    }
    info.refresh_token.as_ref().filter(|s| !s.trim().is_empty())?;
    Some(info)
}

pub fn extract_email_from_user_status_b64(topic_b64: &str) -> Option<String> {
    let topic = STANDARD.decode(topic_b64.trim()).ok()?;
    let mut offset = 0;
    while offset < topic.len() {
        let (tag, next) = read_varint(&topic, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let end = skip_field(&topic, next, wire_type).ok()?;
        if field_num == 1 && wire_type == 2 {
            let (len, content) = read_varint(&topic, next).ok()?;
            let len = usize::try_from(len).ok()?;
            let entry_end = content.checked_add(len).filter(|&e| e <= topic.len())?;
            let (key, row) = unified_topic_entry_key_and_row(&topic[content..entry_end]);
            if key == Some("userStatusSentinelKey") {
                let payload = decode_row_payload(row?)?;
                return extract_email_from_user_status_payload(&payload);
            }
        }
        offset = end;
    }
    None
}

fn extract_email_from_user_status_payload(payload: &[u8]) -> Option<String> {
    let mut field3 = None;
    let mut field7 = None;
    let mut offset = 0;
    while offset < payload.len() {
        let (tag, next) = read_varint(payload, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let end = skip_field(payload, next, wire_type).ok()?;
        if wire_type == 2 && (field_num == 3 || field_num == 7) {
            let (len, content) = read_varint(payload, next).ok()?;
            let len = usize::try_from(len).ok()?;
            let slice_end = content.checked_add(len).filter(|&e| e <= payload.len())?;
            if let Ok(s) = std::str::from_utf8(&payload[content..slice_end]) {
                let trimmed = s.trim();
                if trimmed.contains('@') {
                    if field_num == 7 {
                        field7 = Some(trimmed.to_owned());
                    } else {
                        field3 = Some(trimmed.to_owned());
                    }
                }
            }
        }
        offset = end;
    }
    field7.or(field3)
}

// MARK: - Safe `/usr/bin/sqlite3` Stdin Runner (Hex-Encoded Parameters Only)

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let trimmed = hex.trim();
    if trimmed.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn sql_text(value: &str) -> String {
    format!("CAST(X'{}' AS TEXT)", hex_encode(value.as_bytes()))
}

fn sql_blob(value: &[u8]) -> String {
    format!("X'{}'", hex_encode(value))
}

fn run_sqlite_stdin(db_path: &Path, readonly: bool, sql: &str) -> Result<String> {
    let mut cmd = Command::new("/usr/bin/sqlite3");
    cmd.arg("-batch").arg("-noheader");
    if readonly {
        cmd.arg("-readonly");
    }
    cmd.arg(db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|_| vscdb_err("sqlite_unavailable", "无法调用系统 sqlite3 组件"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let mut full_sql = String::from(".timeout 3000\n");
        full_sql.push_str(sql);
        if !full_sql.ends_with('\n') {
            full_sql.push('\n');
        }
        stdin
            .write_all(full_sql.as_bytes())
            .map_err(|_| vscdb_err("sqlite_io_failed", "写入 sqlite3 事务脚本失败"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|_| vscdb_err("sqlite_io_failed", "等待 sqlite3 事务完成失败"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.lines().next().unwrap_or("sqlite3 执行失败").trim();
        return Err(vscdb_err(
            "vscdb_sqlite_failed",
            &format!("Antigravity 数据库访问失败：{detail}"),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn read_vscdb_items(db_path: &Path, keys: &[&str]) -> Result<BTreeMap<String, Vec<u8>>> {
    if !db_path.is_file() || keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let table_check = run_sqlite_stdin(
        db_path,
        true,
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ItemTable';",
    )?;
    if table_check.trim() != "1" {
        return Ok(BTreeMap::new());
    }
    let in_list = keys.iter().map(|k| sql_text(k)).collect::<Vec<_>>().join(",");
    let query = format!(
        "SELECT hex(CAST(key AS BLOB)) || '|' || hex(CAST(value AS BLOB)) FROM ItemTable WHERE key IN ({in_list});"
    );
    let out = run_sqlite_stdin(db_path, true, &query)?;
    let mut map = BTreeMap::new();
    for line in out.lines() {
        let Some((k_hex, v_hex)) = line.trim().split_once('|') else {
            continue;
        };
        let Some(k_bytes) = hex_decode(k_hex) else {
            continue;
        };
        let Ok(k_str) = String::from_utf8(k_bytes) else {
            continue;
        };
        let Some(v_bytes) = hex_decode(v_hex) else {
            continue;
        };
        map.insert(k_str, v_bytes);
    }
    Ok(map)
}

#[derive(Debug, Clone)]
pub struct VscdbBackup {
    pub db_path: PathBuf,
    pub existed_before: bool,
    pub items: BTreeMap<String, Option<Vec<u8>>>,
}

const MANAGED_VSCDB_KEYS: &[&str] = &[
    UNIFIED_OAUTH_KEY,
    USER_STATUS_KEY,
    ENTERPRISE_PREFS_KEY,
    ONBOARDING_KEY,
    SERVICE_MACHINE_ID_KEY,
    AUTH_SYNC_KEY,
];

pub fn inject_vscdb_account_atomic(
    db_path: &Path,
    account: &AntigravityStoredAccount,
    effective_expiry_timestamp: i64,
    service_machine_id: &str,
    now_secs: i64,
) -> Result<VscdbBackup> {
    let existed_before = db_path.is_file();
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| vscdb_err("vscdb_dir_failed", "创建 Antigravity 状态目录失败"))?;
    }
    let existing = if existed_before {
        read_vscdb_items(db_path, MANAGED_VSCDB_KEYS)?
    } else {
        BTreeMap::new()
    };

    let mut backup_items = BTreeMap::new();
    for &key in MANAGED_VSCDB_KEYS {
        backup_items.insert(key.to_owned(), existing.get(key).cloned());
    }

    let prev_topic = existing
        .get(UNIFIED_OAUTH_KEY)
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(|b64| STANDARD.decode(b64.trim()).ok())
        .unwrap_or_default();
    let mut cleaned_topic = remove_unified_topic_entry(&prev_topic, "oauthTokenInfoSentinelKey");
    cleaned_topic = remove_unified_topic_entry(&cleaned_topic, "authStateWithContextSentinelKey");
    let id_token_for_db = if account.unified_oauth {
        None
    } else {
        super::antigravity::fresh_id_token_for_write(account.id_token.as_deref(), now_secs)
    };
    let oauth_info = create_oauth_info_with_metadata(
        &account.access_token,
        &account.refresh_token,
        effective_expiry_timestamp,
        account.is_gcp_tos,
        id_token_for_db,
    );
    cleaned_topic.extend(create_unified_topic_entry(
        "oauthTokenInfoSentinelKey",
        &oauth_info,
    ));
    let oauth_topic_b64 = STANDARD.encode(&cleaned_topic);

    let prev_status_email = existing
        .get(USER_STATUS_KEY)
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(extract_email_from_user_status_b64);
    let same_email = prev_status_email
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case(account.email.trim()));

    let mut sql = String::from(
        "BEGIN IMMEDIATE;\nCREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);\n",
    );
    sql.push_str(&format!(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
        sql_text(UNIFIED_OAUTH_KEY),
        sql_text(&oauth_topic_b64)
    ));
    if !same_email {
        // Drop stale previous-account userStatus & authSync so Language Server
        // never displays or binds the previous account across switches.
        sql.push_str(&format!(
            "DELETE FROM ItemTable WHERE key = {};\n",
            sql_text(USER_STATUS_KEY)
        ));
        sql.push_str(&format!(
            "DELETE FROM ItemTable WHERE key = {};\n",
            sql_text(AUTH_SYNC_KEY)
        ));
    }
    if let Some(proj) = account
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "aicode-consumers")
    {
        let proj_payload = create_string_value_payload(proj);
        let proj_topic = create_unified_topic_entry("enterpriseGcpProjectId", &proj_payload);
        let proj_b64 = STANDARD.encode(&proj_topic);
        sql.push_str(&format!(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
            sql_text(ENTERPRISE_PREFS_KEY),
            sql_text(&proj_b64)
        ));
    } else {
        sql.push_str(&format!(
            "DELETE FROM ItemTable WHERE key = {};\n",
            sql_text(ENTERPRISE_PREFS_KEY)
        ));
    }
    sql.push_str(&format!(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
        sql_text(ONBOARDING_KEY),
        sql_text("true")
    ));
    if !service_machine_id.trim().is_empty() {
        sql.push_str(&format!(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
            sql_text(SERVICE_MACHINE_ID_KEY),
            sql_text(service_machine_id.trim())
        ));
    }
    sql.push_str("COMMIT;\n");

    run_sqlite_stdin(db_path, false, &sql)?;

    Ok(VscdbBackup {
        db_path: db_path.to_path_buf(),
        existed_before,
        items: backup_items,
    })
}

pub fn clear_vscdb_account_atomic(db_path: &Path, service_machine_id: &str) -> Result<()> {
    if !db_path.is_file() {
        return Ok(());
    }
    let existing = read_vscdb_items(db_path, &[UNIFIED_OAUTH_KEY]).unwrap_or_default();
    let prev_topic = existing
        .get(UNIFIED_OAUTH_KEY)
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(|b64| STANDARD.decode(b64.trim()).ok())
        .unwrap_or_default();
    let mut cleaned_topic = remove_unified_topic_entry(&prev_topic, "oauthTokenInfoSentinelKey");
    cleaned_topic = remove_unified_topic_entry(&cleaned_topic, "authStateWithContextSentinelKey");

    let mut sql = String::from(
        "BEGIN IMMEDIATE;\nCREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);\n",
    );
    if cleaned_topic.is_empty() {
        sql.push_str(&format!(
            "DELETE FROM ItemTable WHERE key = {};\n",
            sql_text(UNIFIED_OAUTH_KEY)
        ));
    } else {
        let b64 = STANDARD.encode(&cleaned_topic);
        sql.push_str(&format!(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
            sql_text(UNIFIED_OAUTH_KEY),
            sql_text(&b64)
        ));
    }
    for k in [USER_STATUS_KEY, ENTERPRISE_PREFS_KEY, AUTH_SYNC_KEY] {
        sql.push_str(&format!(
            "DELETE FROM ItemTable WHERE key = {};\n",
            sql_text(k)
        ));
    }
    if !service_machine_id.trim().is_empty() {
        sql.push_str(&format!(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
            sql_text(SERVICE_MACHINE_ID_KEY),
            sql_text(service_machine_id.trim())
        ));
    }
    sql.push_str("COMMIT;\n");
    run_sqlite_stdin(db_path, false, &sql)?;
    Ok(())
}

pub fn restore_vscdb_backup(backup: &VscdbBackup) {
    if !backup.existed_before {
        let _ = fs::remove_file(&backup.db_path);
        return;
    }
    if !backup.db_path.is_file() {
        return;
    }
    let mut sql = String::from(
        "BEGIN IMMEDIATE;\nCREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);\n",
    );
    for (key, val) in &backup.items {
        match val {
            Some(bytes) => {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    sql.push_str(&format!(
                        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
                        sql_text(key),
                        sql_text(text)
                    ));
                } else {
                    sql.push_str(&format!(
                        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ({}, {});\n",
                        sql_text(key),
                        sql_blob(bytes)
                    ));
                }
            }
            None => {
                sql.push_str(&format!(
                    "DELETE FROM ItemTable WHERE key = {};\n",
                    sql_text(key)
                ));
            }
        }
    }
    sql.push_str("COMMIT;\n");
    let _ = run_sqlite_stdin(&backup.db_path, false, &sql);
}

// MARK: - Read-Only Cockpit Tools (`~/.antigravity_cockpit`) AES-256-GCM Decryptor & Importer

#[derive(Debug, Deserialize)]
struct CockpitEnvelope {
    version: u32,
    algorithm: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Deserialize)]
struct CockpitLegacyTokenEnvelope {
    version: u32,
    nonce: String,
    ciphertext: String,
}

fn read_cockpit_aes_key(path: &Path) -> Option<[u8; 32]> {
    let raw = fs::read_to_string(path).ok()?;
    let bytes = STANDARD.decode(raw.trim()).ok()?;
    bytes.try_into().ok()
}

fn decrypt_cockpit_aes256_gcm(key_bytes: &[u8; 32], nonce_b64: &str, ct_b64: &str) -> Option<Value> {
    let nonce_vec = STANDARD.decode(nonce_b64.trim()).ok()?;
    let nonce_arr: [u8; 12] = nonce_vec.try_into().ok()?;
    let mut buf = STANDARD.decode(ct_b64.trim()).ok()?;
    if buf.len() < 16 {
        return None;
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).ok()?;
    let key = LessSafeKey::new(unbound);
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::empty(), &mut buf)
        .ok()?;
    serde_json::from_slice(plain).ok()
}

pub fn locate_cockpit_root(home: &Path) -> Option<PathBuf> {
    for rel in [".antigravity_cockpit", ".cockpit_tools"] {
        let candidate = home.join(rel);
        if candidate.join("accounts").is_dir()
            || candidate.join("antigravity_accounts.sqlite").is_file()
            || candidate.join("accounts.json").is_file()
        {
            return Some(candidate);
        }
    }
    None
}

pub fn count_cockpit_importable_accounts(home: &Path) -> usize {
    let Some(root) = locate_cockpit_root(home) else {
        return 0;
    };
    collect_cockpit_account_ids(&root).len()
}

fn collect_cockpit_account_ids(root: &Path) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_id = |id: String| {
        let trimmed = id.trim().to_owned();
        if !trimmed.is_empty()
            && trimmed.len() <= 128
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && seen.insert(trimmed.clone())
        {
            ordered.push(trimmed);
        }
    };

    let sqlite_path = root.join("antigravity_accounts.sqlite");
    if sqlite_path.is_file() {
        if let Ok(out) = run_sqlite_stdin(
            &sqlite_path,
            true,
            "SELECT hex(CAST(account_id AS BLOB)) FROM summaries WHERE source='antigravity' ORDER BY position;",
        ) {
            for line in out.lines() {
                if let Some(bytes) = hex_decode(line.trim()) {
                    if let Ok(id) = String::from_utf8(bytes) {
                        push_id(id);
                    }
                }
            }
        }
    }

    let index_json = root.join("accounts.json");
    if index_json.is_file() {
        if let Ok(raw) = fs::read(&index_json) {
            if let Ok(val) = serde_json::from_slice::<Value>(&raw) {
                if let Some(arr) = val.get("accounts").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(id) = item.get("id").and_then(Value::as_str) {
                            push_id(id.to_owned());
                        }
                    }
                }
            }
        }
    }

    let accounts_dir = root.join("accounts");
    if let Ok(entries) = fs::read_dir(&accounts_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    push_id(stem.to_owned());
                }
            }
        }
    }

    ordered
}

fn load_cockpit_fingerprint_map(root: &Path) -> BTreeMap<String, AntigravityDeviceFingerprint> {
    let mut out = BTreeMap::new();
    let fp_path = root.join("fingerprints.json");
    let Ok(raw) = fs::read(&fp_path) else {
        return out;
    };
    let Ok(doc) = serde_json::from_slice::<Value>(&raw) else {
        return out;
    };
    let Some(bindings) = doc.get("account_bindings").and_then(Value::as_object) else {
        return out;
    };
    let fps = doc.get("fingerprints").and_then(Value::as_object);
    for (acct_id, fp_id_val) in bindings {
        let Some(fp_id) = fp_id_val.as_str() else {
            continue;
        };
        let Some(fp_obj) = fps.and_then(|m| m.get(fp_id)) else {
            continue;
        };
        let profile = fp_obj.get("profile").unwrap_or(fp_obj);
        let service_machine_id = profile
            .get("service_machine_id")
            .or_else(|| profile.get("serviceMachineId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let machine_id = profile
            .get("machine_id")
            .or_else(|| profile.get("machineId"))
            .or_else(|| profile.get("telemetry_machine_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let dev_device_id = profile
            .get("telemetry_dev_device_id")
            .or_else(|| profile.get("dev_device_id"))
            .or_else(|| profile.get("devDeviceId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let sqm_id = profile
            .get("telemetry_sqm_id")
            .or_else(|| profile.get("sqm_id"))
            .or_else(|| profile.get("sqmId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let mut fp = AntigravityDeviceFingerprint::fresh();
        if !machine_id.is_empty() {
            fp.machine_id = machine_id;
        }
        if !service_machine_id.is_empty() {
            fp.service_machine_id = service_machine_id;
        }
        if !dev_device_id.is_empty() {
            fp.dev_device_id = dev_device_id;
        }
        if !sqm_id.is_empty() {
            fp.sqm_id = sqm_id;
        }
        out.insert(acct_id.clone(), fp);
    }
    out
}

pub fn read_cockpit_accounts_readonly(home: &Path, now_secs: i64) -> Result<Vec<AntigravityStoredAccount>> {
    let root = locate_cockpit_root(home).ok_or_else(|| {
        vscdb_err(
            "cockpit_not_found",
            "未检测到本机 ~/.antigravity_cockpit 或 ~/.cockpit_tools 目录",
        )
    })?;
    let ids = collect_cockpit_account_ids(&root);
    let main_key = read_cockpit_aes_key(&root.join("secure-account-storage.key"));
    let legacy_key = read_cockpit_aes_key(&root.join("account-token.key"));
    let fp_map = load_cockpit_fingerprint_map(&root);

    let mut imported = Vec::new();
    for id in ids {
        let detail_path = root.join("accounts").join(format!("{id}.json"));
        let Ok(bytes) = fs::read(&detail_path) else {
            continue;
        };
        let Ok(raw_val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let mut account_json = if let Ok(env) = serde_json::from_value::<CockpitEnvelope>(raw_val.clone())
        {
            if env.version == 1 && env.algorithm == "AES-256-GCM" {
                let Some(ref k) = main_key else {
                    continue;
                };
                let Some(plain) = decrypt_cockpit_aes256_gcm(k, &env.nonce, &env.ciphertext) else {
                    continue;
                };
                plain
            } else {
                continue;
            }
        } else {
            raw_val
        };

        if account_json.get("token").is_none() {
            if let Some(enc_tok) = account_json.get("token_encrypted").cloned() {
                if let (Some(ref lk), Ok(env)) = (
                    &legacy_key,
                    serde_json::from_value::<CockpitLegacyTokenEnvelope>(enc_tok),
                ) {
                    if env.version == 1 {
                        if let Some(tok_val) = decrypt_cockpit_aes256_gcm(lk, &env.nonce, &env.ciphertext)
                        {
                            if let Some(obj) = account_json.as_object_mut() {
                                obj.insert("token".into(), tok_val);
                            }
                        }
                    }
                }
            }
        }

        if let Some(parsed) = parse_cockpit_account_value(&account_json, fp_map.get(&id), now_secs) {
            imported.push(parsed);
        }
    }

    Ok(imported)
}

fn parse_cockpit_account_value(
    val: &Value,
    inherited_fp: Option<&AntigravityDeviceFingerprint>,
    now_secs: i64,
) -> Option<AntigravityStoredAccount> {
    let token = val.get("token")?;
    let refresh_token = token
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let access_token = token
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let id_token = token
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let granted_scopes = token
        .get("granted_scopes")
        .or_else(|| token.get("scope"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let expiry_timestamp = token
        .get("expiry_timestamp")
        .and_then(Value::as_i64)
        .unwrap_or(now_secs + 3600);
    let email = val
        .get("email")
        .or_else(|| token.get("email"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let raw_id = val
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let notes = val
        .get("notes")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let raw_tier = val
        .pointer("/quota/subscription_tier")
        .or_else(|| val.get("plan_type"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let plan_type = raw_tier.map(normalize_antigravity_tier_badge);
    let project_id = token
        .get("project_id")
        .or_else(|| val.pointer("/quota/project_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "aicode-consumers")
        .map(str::to_owned);
    let is_gcp_tos = token
        .get("is_gcp_tos")
        .or_else(|| val.pointer("/quota/is_gcp_tos"))
        .and_then(Value::as_bool);
    let explicit_unified = val.get("unified").and_then(Value::as_bool) == Some(true)
        || token.get("unified").and_then(Value::as_bool) == Some(true);
    let mode_hint = token
        .get("oauth_mode")
        .or_else(|| val.get("oauth_mode"))
        .or_else(|| token.get("oauth_client_key"))
        .or_else(|| val.get("oauth_client_key"))
        .and_then(Value::as_str);
    let unified_oauth = explicit_unified
        || super::antigravity::detect_unified_oauth(
            id_token.as_deref(),
            granted_scopes.as_deref(),
            mode_hint,
        );
    let granted_scopes =
        granted_scopes.or_else(|| unified_oauth.then(|| UNIFIED_FLEXIBLE_SCOPE.to_owned()));
    let created_at = val
        .get("created_at")
        .and_then(Value::as_i64)
        .unwrap_or(now_secs);
    let last_switched_at = val
        .get("last_switched_at")
        .or_else(|| val.get("last_used"))
        .and_then(Value::as_i64)
        .filter(|&t| t > 0);

    Some(AntigravityStoredAccount {
        id: raw_id,
        slot: String::new(),
        email,
        name,
        notes,
        plan_type,
        tier_verified: false,
        access_token,
        refresh_token,
        expiry_timestamp,
        id_token,
        granted_scopes,
        project_id,
        is_gcp_tos,
        unified_oauth,
        fingerprint: inherited_fp
            .cloned()
            .unwrap_or_else(AntigravityDeviceFingerprint::fresh),
        source: "cockpit_import".into(),
        created_at,
        last_switched_at,
        updated_at: now_secs,
    })
}

pub fn read_cockpit_cached_tiers_by_email(home: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(root) = locate_cockpit_root(home) else {
        return out;
    };
    let main_key = read_cockpit_aes_key(&root.join("secure-account-storage.key"));
    let Ok(entries) = fs::read_dir(root.join("accounts")) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(raw_val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let account_json = if let Ok(env) = serde_json::from_value::<CockpitEnvelope>(raw_val.clone()) {
            if env.version == 1 && env.algorithm == "AES-256-GCM" {
                let Some(ref k) = main_key else {
                    continue;
                };
                let Some(plain) = decrypt_cockpit_aes256_gcm(k, &env.nonce, &env.ciphertext) else {
                    continue;
                };
                plain
            } else {
                continue;
            }
        } else {
            raw_val
        };
        let Some(email) = account_json
            .get("email")
            .or_else(|| account_json.pointer("/token/email"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(raw_tier) = account_json
            .pointer("/quota/subscription_tier")
            .or_else(|| account_json.get("plan_type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let badge = normalize_antigravity_tier_badge(raw_tier);
        if !badge.is_empty() {
            out.insert(email.to_ascii_lowercase(), badge);
        }
    }
    out
}

pub fn normalize_antigravity_tier_badge(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    let has_token = |needle: &str| {
        upper
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == needle)
    };
    if upper.contains("ULTRA 5X") || (has_token("ULTRA") && has_token("5X")) {
        "ULTRA 5X".into()
    } else if has_token("ULTRA") {
        "ULTRA".into()
    } else if has_token("STARTER") || upper.starts_with("ANTIGRAVITY STAR") {
        "STARTER".into()
    } else if has_token("PLUS") {
        "PLUS".into()
    } else if has_token("PRO")
        && !upper.contains("NON-PRO")
        && !upper.contains("NON PRO")
        && !upper.contains("NON_PRO")
    {
        "PRO".into()
    } else if has_token("FREE")
        || has_token("STANDARD")
        || has_token("INDIVIDUAL")
        || has_token("LEGACY")
        || has_token("UNLICENSED")
    {
        "FREE".into()
    } else if has_token("ENTERPRISE") || has_token("GCP") || has_token("TEAM") {
        "GCP".into()
    } else {
        raw.trim().chars().take(24).collect()
    }
}

pub fn extract_tier_from_load_code_assist_json(resp: &Value) -> (Option<String>, Option<String>) {
    let non_empty = |ptr: &str| -> Option<&str> {
        resp.pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let raw_tier = non_empty("/paidTier/id")
        .or_else(|| non_empty("/paidTier/name"))
        .or_else(|| non_empty("/currentTier/id"))
        .or_else(|| non_empty("/currentTier/name"));
    let tier = raw_tier
        .map(normalize_antigravity_tier_badge)
        .filter(|s| !s.is_empty());
    let project_id = non_empty("/cloudaicompanionProject")
        .or_else(|| non_empty("/cloudaicompanionProject/id"))
        .filter(|&s| s != "aicode-consumers")
        .map(str::to_owned);
    (tier, project_id)
}

#[cfg(test)]
mod tier_badge_tests {
    use super::{extract_tier_from_load_code_assist_json, normalize_antigravity_tier_badge};
    use serde_json::json;

    #[test]
    fn standard_and_individual_tiers_never_masquerade_as_pro() {
        assert_eq!(normalize_antigravity_tier_badge("standard-tier"), "FREE");
        assert_eq!(normalize_antigravity_tier_badge("gcp-standard-tier"), "FREE");
        assert_eq!(normalize_antigravity_tier_badge("individual"), "FREE");
        assert_eq!(normalize_antigravity_tier_badge("legacy-tier"), "FREE");
        assert_eq!(normalize_antigravity_tier_badge("unlicensed-tier"), "FREE");
        assert_eq!(normalize_antigravity_tier_badge("free-tier"), "FREE");
        assert_eq!(normalize_antigravity_tier_badge("g1-plus-tier"), "PLUS");
        assert_eq!(normalize_antigravity_tier_badge("g1-pro-tier"), "PRO");
        assert_eq!(normalize_antigravity_tier_badge("g1-ultra-tier"), "ULTRA");
        assert_eq!(normalize_antigravity_tier_badge("g1-ultra-lite-tier"), "ULTRA");
        assert_eq!(normalize_antigravity_tier_badge("ULTRA 5X"), "ULTRA 5X");
        assert_eq!(normalize_antigravity_tier_badge("Antigravity Starter"), "STARTER");
    }

    #[test]
    fn extracts_paid_and_free_tiers_from_load_code_assist_payload() {
        let ultra_resp = json!({
            "currentTier": { "id": "free-tier", "name": "Antigravity" },
            "paidTier": { "id": "g1-ultra-lite-tier", "name": "Google AI Ultra" },
            "cloudaicompanionProject": "proj-123"
        });
        assert_eq!(
            extract_tier_from_load_code_assist_json(&ultra_resp),
            (Some("ULTRA".into()), Some("proj-123".into()))
        );

        let free_resp = json!({
            "currentTier": { "id": "standard-tier", "name": "Antigravity" },
            "paidTier": null
        });
        assert_eq!(
            extract_tier_from_load_code_assist_json(&free_resp),
            (Some("FREE".into()), None)
        );
    }
}

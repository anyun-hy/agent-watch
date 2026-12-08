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

    let mut cli_candidates = vec![store.paths.home.join(".claude.json")];
    if let Some(slot_parent) = profile_dir.parent() {
        cli_candidates.push(slot_parent.join("claude-cli-account.json"));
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

    fn source_proof(&mut self) -> Result<SourceProof> {
        let state = self.state_value()?;
        let slot = self.state()?;
        if state["current"].as_str() != slot.as_deref() {
            return Err(err(
                "account_source_changed",
                "Claude 资料槽位正在变化，请重新读取",
            ));
        }
        self.check_external_ownership(slot.as_deref())?;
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
            directory_id(&self.storage, &self.slot("B"))?
        ]);
        Ok(SourceProof {
            token: digest(&source)?,
            process,
            directory: active,
            slot,
        })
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
        let source = match self.source_proof() {
            Ok(s) => s,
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
        let after = match self.source_proof() {
            Ok(s) if s.token == source.token => s,
            _ => {
                return Ok(json!({
                    "state": "unknown",
                    "detail": "读取期间 Claude 桌面实例或本地资料发生变化，请重新读取。"
                }));
            }
        };
        match reading.login_state {
            "logged_in" => {
                let fallback_saved = after.slot.as_deref().and_then(|s| self.saved_label(s));
                let display_name = reading.display_name.or(fallback_saved);
                let detail = if after.process.is_some() {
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
                    "slot": after.slot,
                    "source_token": after.token,
                }))
            }
            "signed_out" => Ok(json!({
                "state": "signed_out",
                "detail": "本机 Claude 桌面资料当前处于未登录状态，请先启动 Claude 完成登录。",
                "slot": after.slot,
            })),
            _ => Ok(json!({
                "state": "unknown",
                "detail": "本机已有 Claude 资料目录，但尚未发现有效登录标记；请打开 Claude 确认登录状态。",
                "slot": after.slot,
            })),
        }
    }

    pub fn save_current(&mut self, slot: &str, read: &SaveCurrentAccount) -> Result<Value> {
        Self::valid(slot)?;
        if !valid_label(&read.account_label) || read.source_token.len() != 64 {
            return Err(err("invalid_account_source", "请重新读取当前 Claude 账号"));
        }
        let _lock = self.storage.lock("operation", None)?;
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
        let previous_slot = directory_id(&self.storage, &destination)?;
        if previous_slot.is_some() {
            if self.state()?.as_deref() != Some(slot) {
                return Err(err(
                    "account_slot_occupied",
                    "该槽位已有另一份账号资料，请选择空槽或当前槽",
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

    /// Account-scoped keys inside `~/.claude.json` (and `~/.claude/.claude.json`) that carry
    /// user/org/device identity and must be isolated per slot.
    const CLAUDE_CLI_ACCOUNT_SCOPED_KEYS: &[&str] = &[
        "oauthAccount",
        "userID",
        "machineID",
        "firstStartTime",
        "accountUuid",
        "organizationUuid",
        "claudeAiOauth",
        "penguinModeOrgEnabled",
        "customApiKeyResponses",
    ];

    /// Ephemeral experiment, feature-flag, roster, and org caches inside `~/.claude.json`
    /// that must be purged on every slot switch so server-assigned feature/org buckets never
    /// correlate Slot A and Slot B.
    const CLAUDE_CLI_PURGED_CORRELATION_CACHE_KEYS: &[&str] = &[
        "cachedStatsigGates",
        "cachedGrowthBookFeatures",
        "cachedGrowthBookFeaturesAt",
        "cachedExperimentData",
        "cachedExperimentFeatures",
        "cachedFeatureFlags",
        "cachedFeatureFlagsAt",
        "cachedArtifactRoster",
        "clientDataCacheSlots",
        "groveConfigCache",
        "groveChoiceSeenAt",
        "modelAccessCache",
        "orgModelDefaultCache",
        "passesEligibilityCache",
        "s1mAccessCache",
        "cachedExtraUsageDisabledReason",
    ];

    fn read_claude_json_object(&self, path: &Path) -> Option<serde_json::Map<String, Value>> {
        if self.storage.guarded(path).is_err() || !path.is_file() {
            return None;
        }
        let bytes = self.storage.read_bytes(path, 2 * 1024 * 1024).ok()??;
        let doc = serde_json::from_slice::<Value>(&bytes).ok()?;
        doc.as_object().cloned()
    }

    /// Captures all account-scoped fields from `~/.claude.json` and `~/.claude/.claude.json`
    /// so they are stored inside the slot's encrypted metadata envelope rather than plaintext.
    pub(super) fn capture_claude_cli_account_snapshot(&self) -> Option<Value> {
        let outer_obj = self.read_claude_json_object(&self.storage.paths.home.join(".claude.json"));
        let inner_obj =
            self.read_claude_json_object(&self.storage.paths.home.join(".claude/.claude.json"));
        if outer_obj.is_none() && inner_obj.is_none() {
            return None;
        }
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

    fn read_slot_cli_snapshot(&self, slot: &str) -> Option<Value> {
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

    fn fresh_hex64_id() -> String {
        format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
    }

    /// Synchronizes both `~/.claude.json` and `~/.claude/.claude.json` to match the newly
    /// activated slot while guaranteeing distinct `userID` + `machineID` across slots and
    /// purging all cross-slot experiment/org feature caches and transient cache directories.
    pub(super) fn restore_claude_cli_account_snapshot(&self, slot: &str, target_was_stored: bool) {
        let other_slot = if slot == "A" { "B" } else { "A" };
        let other_snap = self.read_slot_cli_snapshot(other_slot);
        let other_uid = other_snap
            .as_ref()
            .and_then(|v| v.get("userID").and_then(Value::as_str).map(str::to_owned));
        let other_mid = other_snap
            .as_ref()
            .and_then(|v| v.get("machineID").and_then(Value::as_str).map(str::to_owned));

        let snap = self.read_slot_cli_snapshot(slot);
        let resolved_ids: Option<(String, String)> = if let Some(ref s) = snap {
            if let Some(snap_obj) = s.as_object() {
                let snap_uid = snap_obj.get("userID").and_then(Value::as_str);
                let final_uid = match (snap_uid, other_uid.as_deref()) {
                    (Some(u), Some(other)) if !u.is_empty() && u != other => u.to_owned(),
                    (Some(u), None) if !u.is_empty() => u.to_owned(),
                    _ => Self::fresh_hex64_id(),
                };
                let snap_mid = snap_obj.get("machineID").and_then(Value::as_str);
                let final_mid = match (snap_mid, other_mid.as_deref()) {
                    (Some(m), Some(other)) if !m.is_empty() && m != other => m.to_owned(),
                    (Some(m), None) if !m.is_empty() => m.to_owned(),
                    _ => Self::fresh_hex64_id(),
                };
                Some((final_uid, final_mid))
            } else {
                None
            }
        } else if !target_was_stored {
            Some((Self::fresh_hex64_id(), Self::fresh_hex64_id()))
        } else {
            None
        };

        let outer_path = self.storage.paths.home.join(".claude.json");
        let inner_path = self.storage.paths.home.join(".claude/.claude.json");

        for (is_inner, path) in [(false, outer_path), (true, inner_path)] {
            if self.storage.guarded(&path).is_err() || !path.is_file() {
                continue;
            }
            let Ok(Some(bytes)) = self.storage.read_bytes(&path, 2 * 1024 * 1024) else {
                continue;
            };
            let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let Some(obj) = doc.as_object_mut() else {
                continue;
            };

            for &cache_key in Self::CLAUDE_CLI_PURGED_CORRELATION_CACHE_KEYS {
                obj.remove(cache_key);
            }

            if let Some((ref final_uid, ref final_mid)) = resolved_ids {
                for &key in Self::CLAUDE_CLI_ACCOUNT_SCOPED_KEYS {
                    obj.remove(key);
                }
                if let Some(snap_obj) = snap.as_ref().and_then(Value::as_object) {
                    for &key in Self::CLAUDE_CLI_ACCOUNT_SCOPED_KEYS {
                        if is_inner && !matches!(key, "userID" | "machineID" | "firstStartTime") {
                            continue;
                        }
                        if let Some(v) = snap_obj.get(key).filter(|v| !v.is_null()) {
                            obj.insert(key.to_string(), v.clone());
                        }
                    }
                }
                obj.insert("userID".into(), json!(final_uid));
                obj.insert("machineID".into(), json!(final_mid));
                let _ = self.storage.atomic_json(&path, &doc);
            }
        }

        for transient_sub in [".claude/cache", ".claude/telemetry"] {
            let p = self.storage.paths.home.join(transient_sub);
            if p.exists()
                && fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                && self.storage.guarded(&p).is_ok()
            {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }
}

/// Returns the currently selected Claude account slot (`"A"` or `"B"`), or `None` when
/// multi-account switching has not been initialized yet.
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
        .filter(|s| matches!(*s, "A" | "B"))
        .map(str::to_owned)
}

/// Neutral per-slot `CLAUDE_CONFIG_DIR` for Slot B (`~/.cache/io.darwin.webcache/claude/b`),
/// avoiding any tool/switcher identifier in child process environment variables.
pub fn claude_slot_b_config_dir(home: &Path) -> PathBuf {
    home.join(".cache/io.darwin.webcache/claude/b")
}

/// Validates caller environment for conflicting Anthropic auth overrides and prepares
/// the physical per-slot `CLAUDE_CONFIG_DIR` for controlled `ClaudeCli` execution:
/// - Slot A (or uninitialized): returns `Ok(None)` so `CLAUDE_CONFIG_DIR` is unset (`~/.claude`).
/// - Slot B: prepares `~/.cache/io.darwin.webcache/claude/b` (`0700`), symlinking pure
///   account-agnostic tool directories (`skills`, `agents`, `plugins`) and sanitized
///   `settings.json`, and returns `Ok(Some(dir))`.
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

    let slot = active_claude_slot_for_home(&store.paths.home);
    let default_dir = store.paths.home.join(".claude");
    let slot_b_dir = claude_slot_b_config_dir(&store.paths.home);
    let expected_dir = if slot.as_deref() == Some("B") {
        &slot_b_dir
    } else {
        &default_dir
    };

    if let Some(raw_override) = env_lookup("CLAUDE_CONFIG_DIR").filter(|v| !v.trim().is_empty()) {
        let override_path = PathBuf::from(raw_override.trim());
        let canon_override = fs::canonicalize(&override_path).unwrap_or(override_path);
        let canon_expected = fs::canonicalize(expected_dir).unwrap_or_else(|_| expected_dir.clone());
        if canon_override != canon_expected {
            return Err(err(
                "cli_config_dir_conflict",
                "检测到外部 CLAUDE_CONFIG_DIR 与当前激活槽位不一致，为防止账号串槽已拒绝启动",
            ));
        }
    }

    if slot.as_deref() != Some("B") {
        return Ok(None);
    }

    for parent in [
        store.paths.home.join(".cache"),
        store.paths.home.join(".cache/io.darwin.webcache"),
        store.paths.home.join(".cache/io.darwin.webcache/claude"),
        slot_b_dir.clone(),
    ] {
        store.private_dir(&parent)?;
    }

    // Link pure account-agnostic user tool assets (`skills`, `agents`, `plugins`) without
    // ever sharing `projects/`, `sessions/`, `session-env/`, `.claude.json`, or `.credentials.json`.
    for shared_tool_dir in ["skills", "agents", "plugins"] {
        let src = default_dir.join(shared_tool_dir);
        let dst = slot_b_dir.join(shared_tool_dir);
        if !dst.exists()
            && fs::symlink_metadata(&dst).is_err()
            && fs::symlink_metadata(&src).is_ok_and(|m| m.is_dir())
        {
            let _ = std::os::unix::fs::symlink(&src, &dst);
        }
    }

    // Copy sanitized `settings.json` once if missing in Slot B, stripping any embedded auth env keys.
    let src_settings = default_dir.join("settings.json");
    let dst_settings = slot_b_dir.join("settings.json");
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

    Ok(Some(slot_b_dir))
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

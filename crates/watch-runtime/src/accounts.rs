//! Recoverable A/B Claude-profile storage.  This module deliberately has no
//! concrete process implementation: callers must inject application control.
use crate::storage::StateStore;
use agent_watch_core::{
    account::{
        evaluate_account_ownership, is_distinct_account_identity, is_same_account_identity,
        is_valid_account_slot, AccountOwnershipObservation, AccountOwnershipState,
        LegacySwitcherAnchor, ACCOUNT_SLOTS,
    },
    config::Config,
    error::{CoreError, Result},
};
use serde_json::{json, Value};
use sha2::Digest;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub mod antigravity;
pub mod antigravity_oauth;
pub mod antigravity_vscdb;
pub mod chatgpt;
pub mod chatgpt_bundle;
mod commit_recovery;
mod manual_save;
pub use manual_save::{
    active_claude_slot_for_home, claude_slot_a_config_dir, claude_slot_b_config_dir,
    claude_slot_config_dir, ensure_claude_slot_cli_bucket_prepared, evaluate_claude_slot_cli_sync,
    inspect_claude_profile, inspect_claude_slot_cli, observe_claude_source,
    observe_claude_source_optional, prepare_claude_cli_slot_environment,
    verify_claude_slot_desktop_cli_consistency, ClaudeLocalProfileReading, ClaudeSlotCliReading,
    SaveCurrentAccount,
};

/// Per-slot fetched browser/network/render caches (`Cache.noindex`, `Shared Dictionary`,
/// `Code Cache`, `Service Worker`, QUIC/HSTS state, GPU caches, plus per-slot `Claude Extensions`
/// and `vm_bundles`). Excluded from slow ZIP encryption in `c0.dat`, and instead preserved
/// losslessly per slot in `switcher/runtime-cache/claude/<A..D>/` via O(1) `fs::rename`
/// (or APFS `clonefile` when importing read-only from `~/.claude-switcher`).
const PER_SLOT_RUNTIME_CACHE_BASES: &[&str] = &[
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
    "Service Worker",
    "Shared Dictionary",
    "WebStorage",
    "Network Persistent State",
    "Reporting and Nel",
    "TransportSecurity",
    "VideoDecodeStats",
    "Dictionaries",
    "fcache",
    "blob_storage",
    "Extensions Update Cache",
    "marketplace-plugin-assets",
    "Claude Extensions",
    "vm_bundles",
];

/// Pure Apple-signed / SHA256-verified official Anthropic/Astral engine binary bundles
/// confirmed via `app.asar` audit to carry zero account identity. Preserved in-place across
/// slots via O(1) `fs::rename` so binary `inode + ctime` stays intact (avoiding `303 MB`
/// re-downloads and `codesign` re-checks while saving `2.4+ GB` across 4 slots).
/// Note: `claude_desktop_config.json`, `Claude Extensions*`, and `vm_bundles` are intentionally
/// NOT shared across slots so custom MCP tool schemas and Cowork VM session disks never correlate accounts.
const SHARED_ENGINE_BINARIES: &[&str] = &[
    "claude-code",
    "claude-code-fixed",
    "claude-code-vm",
    "ssh-cli-cache",
    "uv-runtime",
];

/// Purely ephemeral IPC locks, crash dumps, journals, and staging markers that are neither
/// sealed into `c0.dat` nor carried in `runtime-cache`.
const DISCARDED_TRANSIENT_ENTRIES: &[&str] = &[
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    "LOCK",
    ".DS_Store",
    "Crashpad",
    "sentry",
    "claude-code-spare",
    "claude-ssh-remote",
    "coder-shell",
    "cowork-vm-service",
    "downloads-under-way",
    "dxt-staging",
    "venv",
    ".venv",
    "__pycache__",
    "Cookies-shm",
    "DIPS-shm",
    "declarative_performance_observer.db",
    "declarative_performance_observer.db-journal",
    "config.json.journal",
    "logs",
    "main.log",
];
const MANIFEST_LIMIT: usize = 8_000_000;

pub(crate) fn is_per_slot_runtime_cache_name(name: &str) -> bool {
    let base = name.strip_suffix(".noindex").unwrap_or(name);
    PER_SLOT_RUNTIME_CACHE_BASES.contains(&base)
}

fn should_skip_profile_entry(name: &str) -> bool {
    is_per_slot_runtime_cache_name(name)
        || SHARED_ENGINE_BINARIES.contains(&name)
        || DISCARDED_TRANSIENT_ENTRIES.contains(&name)
        || name.starts_with("config.json.tmp-")
        || name.starts_with("mark-")
        || name.ends_with(".tmp")
        || name.ends_with(".unused.noindex")
}
fn err(code: &str, message: &str) -> CoreError {
    CoreError::new(code, message)
}
fn io(_: std::io::Error) -> CoreError {
    err("account_io_failed", "账号资料文件操作失败")
}

/// Safe runtime wrapper around macOS APFS copy-on-write file cloning.
/// Returns `Ok(false)` when COW is unavailable so `copy_dir` falls back to byte copy.
pub fn clone_regular_file(source: &Path, target: &Path) -> Result<bool> {
    agent_watch_system::anchored_files::clone_regular_file(source, target).map_err(io)
}

/// Application and COW authority is injected by the eventual dispatcher.
pub trait AccountOs {
    fn current_desktop(&mut self) -> Result<agent_watch_core::processes::Identity> {
        Err(err("source_unavailable", "无法核对当前 Claude 桌面实例"))
    }
    fn current_desktop_optional(&mut self) -> Result<Option<agent_watch_core::processes::Identity>> {
        self.current_desktop().map(Some)
    }
    fn claude_version(&mut self) -> Result<Option<String>>;
    fn quit_claude(&mut self) -> Result<()>;
    fn claude_running(&mut self) -> Result<bool>;
    fn launch_claude(&mut self) -> Result<()>;
    fn launch_claude_with_receipt(&mut self) -> Result<Value> {
        self.launch_claude()?;
        Ok(json!({"status": "ok", "launched": true}))
    }
    fn preflight(&mut self) -> Result<()>;
    /// Controlled launch bound to the switch target before `accounts.json` is committed.
    fn launch_claude_for_slot(&mut self, _slot: &str) -> Result<()> {
        self.launch_claude()
    }
    fn launch_claude_for_slot_with_receipt(&mut self, slot: &str) -> Result<Value> {
        self.launch_claude_for_slot(slot)?;
        Ok(json!({"status": "ok", "launched": true}))
    }
    /// Pre-quit launch preflight that also checks the target slot's environment passport.
    fn preflight_for_slot(&mut self, slot: &str) -> Result<()> {
        self.preflight()?;
        self.verify_quiet_switch_passport(slot)
    }
    fn active_cli_pids(&mut self) -> Result<Vec<u32>> {
        Ok(Vec::new())
    }
    fn active_standalone_cli_pids(&mut self) -> Result<Vec<u32>> {
        self.active_cli_pids()
    }
    fn verify_quiet_switch_passport(&mut self, _target: &str) -> Result<()> {
        Ok(())
    }
    fn clone_file(&mut self, _source: &Path, _target: &Path) -> Result<bool> {
        Ok(false)
    }
    fn checkpoint(&mut self, _stage: &str) -> Result<()> {
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountStatus {
    pub id: String,
    pub stored: bool,
    pub current: bool,
    pub profile_state: String,
    pub login_state: String,
    pub account_label: Option<String>,
    pub plan_type: Option<String>,
    pub device_id_short: Option<String>,
    pub slot_passport: Option<Value>,
    pub cli_sync_state: String,
    pub cli_account_label: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub current: Option<String>,
    pub recovery_required: bool,
    pub accounts: Vec<AccountStatus>,
    pub legacy_conflict: Option<Value>,
    pub active_unassigned: Option<Value>,
    pub importable_legacy_slots: Vec<Value>,
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CopyMetrics {
    pub cloned_files: u64,
    pub copied_files: u64,
    pub strategy: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchResult {
    pub current: String,
    pub copied: Vec<CopyMetrics>,
    pub login_verified: bool,
    pub launched: bool,
    pub fresh_slot: Option<String>,
    pub launch_receipt: Option<Value>,
}
impl Status {
    pub fn value(&self) -> Value {
        json!({
            "schema": 1,
            "current": self.current,
            "recovery_required": self.recovery_required,
            "accounts": self.accounts.iter().map(|x| json!({
                "id": x.id,
                "stored": x.stored,
                "current": x.current,
                "profile_state": x.profile_state,
                "login_state": x.login_state,
                "account_label": x.account_label,
                "plan_type": x.plan_type,
                "device_id_short": x.device_id_short,
                "slot_passport": x.slot_passport,
                "cli_sync_state": x.cli_sync_state,
                "cli_account_label": x.cli_account_label
            })).collect::<Vec<_>>(),
            "legacy_conflict": self.legacy_conflict,
            "active_unassigned": self.active_unassigned,
            "importable_legacy_slots": self.importable_legacy_slots,
            "login_verified": false,
            "detail": "账号槽位表示本地资料目录，不证明远端账号身份或钥匙串隔离"
        })
    }
}
impl SwitchResult {
    pub fn value(&self) -> Value {
        let mut out = json!({"status":"ok","account":self.current,"launched":self.launched,"fresh_slot":self.fresh_slot,"login_verified":self.login_verified,"elapsed_seconds":0.0,"engine":"rust-transaction","upstream_commit":null,"source_sha256":null,"archive_method":"rust-transaction","message":"本地资料切换完成；不证明远端登录或钥匙串隔离","copies":self.copied.iter().map(|x|json!({"cloned_files":x.cloned_files,"copied_files":x.copied_files,"strategy":x.strategy})).collect::<Vec<_>>()});
        if let (Some(obj), Some(receipt)) = (out.as_object_mut(), self.launch_receipt.as_ref()) {
            if let Some(pid) = receipt.get("pid") {
                obj.insert("pid".into(), pid.clone());
            }
            if let Some(exec) = receipt.get("launch_execution") {
                obj.insert("launch_execution".into(), exec.clone());
            }
            obj.insert("launch_receipt".into(), receipt.clone());
        }
        out
    }
}

/// Called only after uninstall's explicit data-removal check, with operation held.
pub(crate) fn purge_saved_accounts(store: &StateStore, _operation: &crate::storage::OperationLock) -> Result<()> {
    for path in [
        store.paths.accounts(),
        crate::encrypted_vault::container_root(store),
        store.paths.base().join("ip-history.json"),
        store.paths.base().join("accounts.json"),
    ] {
        store.guarded(&path)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(&path),
            Ok(meta) if meta.is_file() => fs::remove_file(&path),
            Ok(_) => return Err(CoreError::new("unsafe_path", "账号库路径类型无效，未清理")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => Err(e),
        }
        .map_err(|_| {
            CoreError::new(
                "account_cleanup_failed",
                "工具账号库清理未完成；当前 Claude 登录目录保留",
            )
        })?;
    }
    Ok(())
}

const CLAUDE_CAPSULE_AAD: &str = "claude:capsule:v1";
const CLAUDE_META_AAD: &str = "claude:meta:v1";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct SlotMetaEnvelope {
    pub schema: u32,
    pub manifest: Value,
    pub login_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id_short: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_snapshot: Option<Value>,
}

pub struct AccountStore<O> {
    pub storage: StateStore,
    pub os: O,
}
impl<O: AccountOs> AccountStore<O> {
    pub fn new(storage: StateStore, os: O) -> Self {
        Self { storage, os }
    }
    fn state_path(&self) -> PathBuf {
        self.storage.paths.base().join("accounts.json")
    }
    fn slot(&self, id: &str) -> PathBuf {
        self.storage.paths.accounts().join(id)
    }
    fn profile(&self, id: &str) -> PathBuf {
        self.slot(id).join("profile")
    }
    fn capsule_file(&self, id: &str) -> PathBuf {
        self.slot(id).join("c0.dat")
    }
    fn meta_file(&self, id: &str) -> PathBuf {
        self.slot(id).join("m0.dat")
    }
    pub(crate) fn has_stored_slot(&self, id: &str) -> bool {
        self.capsule_file(id).is_file() || self.profile(id).is_dir()
    }
    pub(crate) fn has_encrypted_capsule(&self, id: &str) -> bool {
        self.capsule_file(id).is_file()
    }
    pub(crate) fn inspect_slot_capsule(
        &self,
        id: &str,
        sample_paths: &[&str],
    ) -> Result<Option<crate::encrypted_vault::CapsuleArchiveInspection>> {
        Self::valid(id)?;
        let cap = self.capsule_file(id);
        if !cap.is_file() {
            return Ok(None);
        }
        crate::encrypted_vault::inspect_capsule_archive(
            &self.storage,
            &cap,
            CLAUDE_CAPSULE_AAD,
            sample_paths,
        )
    }
    pub(crate) fn read_slot_meta(&self, id: &str) -> Result<Option<SlotMetaEnvelope>> {
        let mpath = self.meta_file(id);
        if !mpath.is_file() {
            return Ok(None);
        }
        let Some(bytes) = crate::encrypted_vault::open_file_at(
            &self.storage,
            &mpath,
            CLAUDE_META_AAD,
            16 * 1024 * 1024,
        )
        .map_err(|_| err("snapshot_corrupt", "账号存档校验失败"))?
        else {
            return Ok(None);
        };
        let parsed: SlotMetaEnvelope = serde_json::from_slice(&bytes)
            .map_err(|_| err("snapshot_corrupt", "账号存档元数据损坏"))?;
        Ok(Some(parsed))
    }
    pub(crate) fn seal_staged_slot(
        &self,
        slot_id: &str,
        stage_dir: &Path,
        staged_profile_dir: &Path,
        files_manifest: &Value,
        source: &str,
        explicit_label: Option<String>,
    ) -> Result<()> {
        let manifest_val = json!({"schema": 1, "files": files_manifest, "source": source});
        let raw_manifest = serde_json::to_vec(&manifest_val)
            .map_err(|_| err("invalid_state", "账号清单无法序列化"))?;
        if raw_manifest.len() + 1 > MANIFEST_LIMIT {
            return Err(err(
                "oversize_account_manifest",
                "账号文件清单过大，未替换活动资料",
            ));
        }
        let reading = inspect_claude_profile(&self.storage, staged_profile_dir);
        let resolved_label = explicit_label.or_else(|| reading.public_label());
        let live_cli_snap = self.capture_claude_cli_account_snapshot_matching(
            Some(slot_id),
            reading.account_uuid.as_deref(),
        );
        let prior_cli_snap = self.read_slot_cli_snapshot(slot_id).filter(|prev| {
            let prev_uuid = prev
                .get("oauthAccount")
                .and_then(|oa| oa.get("accountUuid"))
                .or_else(|| prev.get("accountUuid"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (
                reading
                    .account_uuid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                prev_uuid,
            ) {
                (Some(exp), Some(act)) => exp.eq_ignore_ascii_case(act),
                _ => true,
            }
        });
        let cli_snap = match (live_cli_snap, prior_cli_snap) {
            (Some(live), Some(prior)) => {
                let live_has_oauth = live
                    .get("oauthAccount")
                    .and_then(Value::as_object)
                    .is_some_and(|oa| !oa.is_empty());
                let prior_has_oauth = prior
                    .get("oauthAccount")
                    .and_then(Value::as_object)
                    .is_some_and(|oa| !oa.is_empty());
                if !live_has_oauth && prior_has_oauth {
                    Some(prior)
                } else {
                    Some(live)
                }
            }
            (Some(live), None) => Some(live),
            (None, prior) => prior,
        };
        let meta = SlotMetaEnvelope {
            schema: 1,
            manifest: manifest_val,
            login_state: reading.login_state.to_string(),
            account_label: resolved_label,
            account_uuid: reading.account_uuid,
            email: reading.email,
            plan_type: reading.plan_type,
            device_id_short: reading.device_id_short,
            cli_snapshot: cli_snap,
        };
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|_| err("invalid_state", "账号元数据无法序列化"))?;
        crate::encrypted_vault::seal_directory_to_file(
            &self.storage,
            staged_profile_dir,
            &stage_dir.join("c0.dat"),
            CLAUDE_CAPSULE_AAD,
        )?;
        crate::encrypted_vault::seal_file_at(
            &self.storage,
            &stage_dir.join("m0.dat"),
            CLAUDE_META_AAD,
            &meta_bytes,
        )?;
        crate::encrypted_vault::scrub_and_remove_tree(staged_profile_dir);
        Ok(())
    }
    /// Reads one relative file from a stored slot (decrypting `c0.dat` in memory, or falling back
    /// to legacy `profile/` if not yet migrated).
    pub fn read_slot_file_decrypted(&self, id: &str, relative_path: &str) -> Result<Option<Vec<u8>>> {
        Self::valid(id)?;
        let cap = self.capsule_file(id);
        if cap.is_file() {
            return crate::encrypted_vault::read_single_file_from_capsule(
                &self.storage,
                &cap,
                CLAUDE_CAPSULE_AAD,
                relative_path,
            );
        }
        let legacy = self.profile(id).join(relative_path.trim_start_matches('/'));
        if legacy.is_file() {
            return fs::read(legacy).map(Some).map_err(io);
        }
        Ok(None)
    }
    pub(crate) fn slot_profile_fingerprint(&self, id: &str) -> Result<Option<String>> {
        if let Some(meta) = self.read_slot_meta(id)? {
            if let Some(files) = meta.manifest.get("files") {
                let raw = serde_json::to_vec(files)
                    .map_err(|_| err("invalid_state", "清单无法编码"))?;
                return Ok(Some(hex_digest(sha2::Sha256::digest(raw).as_slice())));
            }
        }
        fingerprint_path(&self.profile(id))
    }
    /// Dispatcher-facing read-only location for a stored slot; account id is validated.
    pub fn profile_path(&self, id: &str) -> Result<PathBuf> {
        Self::valid(id)?;
        Ok(self.profile(id))
    }
    fn valid(id: &str) -> Result<()> {
        if is_valid_account_slot(id) {
            Ok(())
        } else {
            Err(err("invalid_account", "仅接受有效大写字母槽位（A、B、C…）"))
        }
    }

    pub(crate) fn stored_slot_ids(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for sl in ACCOUNT_SLOTS {
            if self.has_stored_slot(sl) {
                out.push(sl);
            }
        }
        if let Ok(entries) = fs::read_dir(self.storage.paths.accounts()) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with('.') {
                        continue;
                    }
                    if let Some(canon) = agent_watch_core::account::canonical_account_slot(name) {
                        if !out.contains(&canon) && self.has_stored_slot(canon) {
                            out.push(canon);
                        }
                    }
                }
            }
        }
        agent_watch_core::account::sorted_unique_slot_labels(out)
    }
    fn state(&self) -> Result<Option<String>> {
        let v = self
            .storage
            .read_json(&self.state_path(), json!({"schema":1,"current":null}))?;
        let c = v.get("current").and_then(Value::as_str).map(str::to_owned);
        if v["schema"] != json!(1) || c.as_deref().is_some_and(|x| !is_valid_account_slot(x)) {
            Err(err("invalid_account_state", "账号状态损坏；需要人工核对"))
        } else {
            Ok(c)
        }
    }
    fn active_directory_ino(&self) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(self.storage.paths.active())
            .ok()
            .filter(|m| m.is_dir() && !m.file_type().is_symlink())
            .map(|m| m.ino())
    }
    fn save_state(
        &self,
        current: Option<&str>,
        token: Option<&str>,
        legacy_anchor: Option<&LegacySwitcherAnchor>,
    ) -> Result<()> {
        let prev = self
            .storage
            .read_json(&self.state_path(), json!({"schema":1,"current":null}))
            .unwrap_or_else(|_| json!({"schema":1,"current":null}));
        let prev_epoch = prev
            .get("ownership_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let prev_active_ino = prev.get("active_dir_ino").and_then(Value::as_u64);
        let mut v = json!({
            "schema": 1,
            "current": current,
            "ownership_epoch": if token.is_some() { prev_epoch + 1 } else { prev_epoch.max(1) }
        });
        if let Some(x) = token {
            v["transaction_id"] = json!(x);
            if let Some(ino) = self.active_directory_ino() {
                v["active_dir_ino"] = json!(ino);
            }
        } else if prev_active_ino.is_some() {
            if let Some(ino) = self.active_directory_ino() {
                v["active_dir_ino"] = json!(ino);
            }
        }
        if let Some(a) = legacy_anchor {
            if let Some(c) = &a.current {
                v["legacy_current_observed"] = json!(c);
            }
            if let Some(m) = a.mtime_ns {
                v["legacy_current_mtime_ns"] = json!(m);
            }
            if let Some(i) = a.ino {
                v["legacy_current_ino"] = json!(i);
            }
        }
        self.storage.atomic_json(&self.state_path(), &v)
    }
    fn legacy_switcher_dir(&self) -> PathBuf {
        self.storage.paths.home.join(".claude-switcher")
    }
    fn legacy_lock_file(&self) -> PathBuf {
        self.legacy_switcher_dir().join("cli-operation.lock")
    }
    fn legacy_current_file(&self) -> PathBuf {
        self.legacy_switcher_dir().join("current")
    }
    fn observe_legacy_switcher(&self) -> Result<(bool, Option<LegacySwitcherAnchor>)> {
        let lock_path = self.legacy_lock_file();
        let external_locked = match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                self.storage.guarded(&lock_path)?;
                if meta.file_type().is_symlink() {
                    return Err(err("symlink_rejected", "原版切换器锁文件禁止符号链接"));
                }
                // Read-only observation: never delete the external switcher's lock file.
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(io(e)),
        };

        let current_path = self.legacy_current_file();
        if !current_path.exists() {
            return Ok((external_locked, None));
        }
        self.storage.guarded(&current_path)?;
        let meta = fs::symlink_metadata(&current_path).map_err(io)?;
        if meta.file_type().is_symlink() {
            return Err(err("symlink_rejected", "原版切换器状态文件禁止符号链接"));
        }
        use std::os::unix::fs::MetadataExt;
        let mtime_ns = ((meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128)) as u64;
        let ino = meta.ino();
        let content = fs::read_to_string(&current_path).map_err(io)?;
        let trimmed = content.trim().to_string();

        Ok((
            external_locked,
            Some(LegacySwitcherAnchor {
                current: if trimmed.is_empty() { None } else { Some(trimmed) },
                mtime_ns: Some(mtime_ns),
                ino: Some(ino),
            }),
        ))
    }
    fn read_recorded_ownership_anchors(&self) -> Result<(Option<LegacySwitcherAnchor>, bool)> {
        let v = self
            .storage
            .read_json(&self.state_path(), json!({"schema":1,"current":null}))?;
        let current = v
            .get("legacy_current_observed")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mtime_ns = v.get("legacy_current_mtime_ns").and_then(Value::as_u64);
        let ino = v.get("legacy_current_ino").and_then(Value::as_u64);
        let recorded_anchor = if current.is_none() && mtime_ns.is_none() && ino.is_none() {
            None
        } else {
            Some(LegacySwitcherAnchor {
                current,
                mtime_ns,
                ino,
            })
        };
        let active_mutated = match v.get("active_dir_ino").and_then(Value::as_u64) {
            Some(expected_ino) => self.active_directory_ino() != Some(expected_ino),
            None => false,
        };
        Ok((recorded_anchor, active_mutated))
    }
    pub(crate) fn claude_runtime_cache_dir(&self, slot: &str) -> PathBuf {
        let dir = self.storage.paths.base().join("runtime-cache/claude").join(slot);
        crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(&self.storage, &dir);
        dir
    }

    /// Sweeps stale hidden staging directories (`.reconcile-*`, `.sync-*`, `.save-*`, `.transaction-*`)
    /// left behind in `switcher/accounts/` if an earlier process was terminated mid-operation,
    /// strictly only when `"operation"` lock is held and no active recovery `transaction.json` exists.
    pub(crate) fn sweep_orphan_account_staging_dirs(&self) {
        if self.storage.paths.journal().exists() {
            return;
        }
        let accounts_dir = self.storage.paths.accounts();
        if self.storage.guarded(&accounts_dir).is_err() || !accounts_dir.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(&accounts_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let is_orphan = name.starts_with(".reconcile-")
                || name.starts_with(".sync-active-")
                || name.starts_with(".sync-leg-")
                || name.starts_with(".save-")
                || name.starts_with(".transaction-");
            if !is_orphan {
                continue;
            }
            let path = entry.path();
            if self.storage.guarded(&path).is_ok()
                && fs::symlink_metadata(&path)
                    .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                // Never delete an orphaned backup directory that still holds encrypted archives;
                // preserve it so a crashed reconcile/sync without a journal cannot permanently lose user data.
                let has_archive = path.join("c0.dat").is_file()
                    || path.join("m0.dat").is_file()
                    || path.join("profile").is_dir();
                if has_archive {
                    continue;
                }
                let _ = fs::remove_dir_all(&path);
            }
        }
    }

    fn active_positively_matches_stored_slot(
        &self,
        slot: &str,
        active_reading: Option<&ClaudeLocalProfileReading>,
    ) -> bool {
        if !self.has_stored_slot(slot) {
            return false;
        }
        let Some(r) = active_reading else {
            return false;
        };
        if r.login_state != "logged_in" {
            return false;
        }
        let (stored_uuid, stored_email) = self.stored_slot_identity(slot);
        is_same_account_identity(
            stored_uuid.as_deref(),
            stored_email.as_deref(),
            r.account_uuid.as_deref(),
            r.email.as_deref(),
        )
    }

    fn resolve_ownership_with_identity(
        &self,
        raw_state: AccountOwnershipState,
        _watch_current: Option<&str>,
        _active_reading: Option<&ClaudeLocalProfileReading>,
    ) -> AccountOwnershipState {
        // Keep SplitBrainConflict and UntrackedActiveMutation visible so external
        // switcher changes are never silently washed into AlignedCoexistence.
        raw_state
    }

    fn check_external_ownership(
        &self,
        watch_current: Option<&str>,
    ) -> Result<AccountOwnershipState> {
        let (external_locked, current_anchor) = self.observe_legacy_switcher()?;
        let (recorded_anchor, active_mutated) = self.read_recorded_ownership_anchors()?;
        let obs = AccountOwnershipObservation {
            watch_current: watch_current.map(str::to_owned),
            recorded_anchor,
            current_anchor,
            external_locked,
            active_mutated,
        };
        let raw_state = evaluate_account_ownership(&obs);
        let state = if matches!(
            raw_state,
            AccountOwnershipState::SplitBrainConflict { .. }
                | AccountOwnershipState::UntrackedActiveMutation
        ) {
            let active_dir = self.storage.paths.active();
            let active_reading = active_dir
                .is_dir()
                .then(|| inspect_claude_profile(&self.storage, &active_dir));
            self.resolve_ownership_with_identity(raw_state, watch_current, active_reading.as_ref())
        } else {
            raw_state
        };
        match &state {
            AccountOwnershipState::ExternalLocked => Err(err(
                "external_switcher_locked",
                "检测到原版切换器正在执行操作，未切换账号",
            )),
            AccountOwnershipState::SplitBrainConflict { .. } => Err(err(
                "external_switcher_conflict",
                "原版切换器当前账号与 Agent Watch 不一致，为防止资料错槽覆盖已阻断切换",
            )),
            AccountOwnershipState::UntrackedActiveMutation => Err(err(
                "external_change",
                "活动资料已被外部修改，未覆盖",
            )),
            AccountOwnershipState::ExclusiveWatch
            | AccountOwnershipState::AlignedCoexistence => Ok(state),
        }
    }
    /// Extracts the archived account identity (`(account_uuid, email)`) from a stored slot
    /// without ever reading or mixing the live active profile directory.
    pub(crate) fn stored_slot_identity(&self, id: &str) -> (Option<String>, Option<String>) {
        if !self.has_stored_slot(id) {
            return (None, None);
        }
        let extract_email_from_label = |lbl: Option<&str>| -> Option<String> {
            let s = lbl?.trim();
            for token in s.split(['·', ' ', '(', ')', '（', '）']) {
                let t = token.trim();
                if let Some((local, domain)) = t.split_once('@') {
                    if !local.is_empty() && domain.contains('.') && !domain.contains('@') {
                        return Some(t.to_owned());
                    }
                }
            }
            None
        };

        if let Ok(Some(meta)) = self.read_slot_meta(id) {
            let mut uuid = meta.account_uuid.filter(|s| !s.trim().is_empty());
            if uuid.is_none() {
                uuid = meta
                    .cli_snapshot
                    .as_ref()
                    .and_then(|snap| {
                        snap.pointer("/oauthAccount/accountUuid")
                            .or_else(|| snap.get("accountUuid"))
                    })
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            if uuid.is_none() {
                if let Ok(Some(cfg_bytes)) = self.read_slot_file_decrypted(id, "config.json") {
                    if let Ok(val) = serde_json::from_slice::<Value>(&cfg_bytes) {
                        uuid = val
                            .get("lastKnownAccountUuid")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                    }
                }
            }
            let mut email = meta.email.filter(|s| !s.trim().is_empty());
            if email.is_none() {
                email = meta
                    .cli_snapshot
                    .as_ref()
                    .and_then(|snap| snap.pointer("/oauthAccount/emailAddress"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            if email.is_none() {
                email = extract_email_from_label(meta.account_label.as_deref())
                    .or_else(|| extract_email_from_label(self.saved_label(id).as_deref()));
            }
            return (uuid, email);
        }

        if self.profile(id).is_dir() {
            let r = inspect_claude_profile(&self.storage, &self.profile(id));
            return (
                r.account_uuid,
                r.email
                    .or_else(|| extract_email_from_label(self.saved_label(id).as_deref())),
            );
        }
        (None, None)
    }

    pub(crate) fn active_differs_from_stored_slot(
        &self,
        id: &str,
        active: &ClaudeLocalProfileReading,
    ) -> bool {
        if !self.has_stored_slot(id) || active.login_state != "logged_in" {
            return false;
        }
        let (stored_uuid, stored_email) = self.stored_slot_identity(id);
        is_distinct_account_identity(
            stored_uuid.as_deref(),
            stored_email.as_deref(),
            active.account_uuid.as_deref(),
            active.email.as_deref(),
        )
    }

    /// Finds an existing stored slot (`A..D`, optionally excluding `exclude_slot`) whose
    /// archived identity positively matches `reading` (`account_uuid` or `email`).
    pub(crate) fn find_matching_stored_slot(
        &self,
        reading: &ClaudeLocalProfileReading,
        exclude_slot: Option<&str>,
    ) -> Option<&'static str> {
        if reading.login_state != "logged_in" {
            return None;
        }
        for sl in self.stored_slot_ids() {
            if exclude_slot == Some(sl) {
                continue;
            }
            let (stored_uuid, stored_email) = self.stored_slot_identity(sl);
            if is_same_account_identity(
                stored_uuid.as_deref(),
                stored_email.as_deref(),
                reading.account_uuid.as_deref(),
                reading.email.as_deref(),
            ) {
                return Some(sl);
            }
        }
        None
    }

    /// Read-only scan of `~/.claude-switcher/accounts/{A..D}` discovering signed-in accounts
    /// that are not yet archived in any Agent Watch slot and can be losslessly merged into empty slots.
    fn discover_importable_legacy_slots(
        &self,
        _current: Option<&str>,
        detached_active: bool,
        active_reading: Option<&ClaudeLocalProfileReading>,
    ) -> Vec<Value> {
        let stored_ids = self.stored_slot_ids();
        let mut known_identities: Vec<(Option<String>, Option<String>)> =
            Vec::with_capacity(stored_ids.len() + 1);
        for &sl in &stored_ids {
            known_identities.push(self.stored_slot_identity(sl));
        }
        if let Some(act) = active_reading.filter(|r| r.login_state == "logged_in" && !detached_active) {
            known_identities.push((act.account_uuid.clone(), act.email.clone()));
        }

        let mut planned_occupied: Vec<&'static str> = stored_ids;
        let mut out = Vec::new();
        for leg_slot in ACCOUNT_SLOTS {
            let leg_dir = self.legacy_switcher_dir().join("accounts").join(leg_slot);
            if self.storage.guarded(&leg_dir).is_err()
                || !fs::symlink_metadata(&leg_dir)
                    .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                continue;
            }
            let r = inspect_claude_profile(&self.storage, &leg_dir);
            if r.login_state != "logged_in" || (r.account_uuid.is_none() && r.email.is_none()) {
                continue;
            }
            let already_present = known_identities.iter().any(|(ku, ke)| {
                is_same_account_identity(
                    ku.as_deref(),
                    ke.as_deref(),
                    r.account_uuid.as_deref(),
                    r.email.as_deref(),
                )
            });
            if already_present {
                continue;
            }
            let target_slot = if !planned_occupied.contains(&leg_slot) {
                planned_occupied.push(leg_slot);
                leg_slot
            } else {
                let next = agent_watch_core::account::next_free_slot_label(
                    planned_occupied.iter().copied(),
                );
                planned_occupied.push(next);
                next
            };
            known_identities.push((r.account_uuid.clone(), r.email.clone()));
            out.push(json!({
                "legacy_slot": leg_slot,
                "target_slot": target_slot,
                "account_label": r.public_label(),
                "email": r.email,
                "plan_type": r.plan_type,
                "device_id_short": r.device_id_short,
            }));
        }
        out
    }

    fn stored_slot_presentation(
        &self,
        id: &str,
        saved: Option<String>,
    ) -> (String, String, Option<String>, Option<String>, Option<String>) {
        if let Ok(Some(meta)) = self.read_slot_meta(id) {
            let (stored_uuid, stored_email) = self.stored_slot_identity(id);
            let fallback_uuid_label = stored_uuid.as_deref().map(|u| {
                let short: String = u.chars().take(8).collect();
                format!("Claude 已存档账号 ({short})")
            });
            let label = saved
                .or(meta.account_label)
                .or(stored_email)
                .or(fallback_uuid_label);
            let mut dev_short = meta.device_id_short;
            let needs_redecode = dev_short
                .as_deref()
                .map_or(true, |s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()));
            if needs_redecode {
                if let Ok(Some(did_bytes)) = self.read_slot_file_decrypted(id, "ant-did") {
                    if let Ok(raw_did) = std::str::from_utf8(&did_bytes) {
                        if let Some(fresh_hex) =
                            crate::accounts::chatgpt_bundle::short_device_id(raw_did)
                        {
                            dev_short = Some(fresh_hex);
                        }
                    }
                }
            }
            let state = if meta.login_state == "unknown" && label.is_some() {
                "logged_in".into()
            } else {
                meta.login_state
            };
            (
                "present".into(),
                state,
                label,
                meta.plan_type,
                dev_short,
            )
        } else {
            let r = inspect_claude_profile(&self.storage, &self.profile(id));
            let label = saved.or_else(|| r.public_label());
            (
                "present".into(),
                r.login_state.into(),
                label,
                r.plan_type,
                r.device_id_short,
            )
        }
    }

    pub fn status(&self) -> Result<Status> {
        let current = self.state()?;
        let (external_locked, current_anchor) =
            self.observe_legacy_switcher().unwrap_or((false, None));
        let (recorded_anchor, active_mutated) =
            self.read_recorded_ownership_anchors().unwrap_or((None, false));
        let legacy_current_slot = current_anchor
            .as_ref()
            .and_then(|a| a.current.clone())
            .filter(|s| is_valid_account_slot(s));
        let obs = AccountOwnershipObservation {
            watch_current: current.clone(),
            recorded_anchor,
            current_anchor,
            external_locked,
            active_mutated,
        };
        let active_dir = self.storage.paths.active();
        let active_reading = active_dir
            .is_dir()
            .then(|| inspect_claude_profile(&self.storage, &active_dir));

        let raw_ownership_state = evaluate_account_ownership(&obs);
        let ownership_state = self.resolve_ownership_with_identity(
            raw_ownership_state,
            current.as_deref(),
            active_reading.as_ref(),
        );
        let legacy_conflict = match ownership_state {
            AccountOwnershipState::ExternalLocked => Some(json!({
                "code": "external_switcher_locked",
                "message": "检测到原版切换器正在执行操作"
            })),
            AccountOwnershipState::SplitBrainConflict { watch_current, legacy_current } => Some(json!({
                "code": "external_switcher_conflict",
                "watch_current": watch_current,
                "legacy_current": legacy_current,
                "message": "原版切换器当前账号与 Agent Watch 不一致"
            })),
            AccountOwnershipState::UntrackedActiveMutation => Some(json!({
                "code": "external_change",
                "watch_current": current,
                "message": "活动资料目录已被外部整体替换"
            })),
            _ => None,
        };

        let in_place_changed = legacy_conflict.is_none()
            && current.as_deref().is_some_and(|cur_id| {
                active_reading
                    .as_ref()
                    .is_some_and(|r| self.active_differs_from_stored_slot(cur_id, r))
            });
        let detached_active = legacy_conflict.is_some() || in_place_changed;

        let unarchived_live = current.is_none()
            && legacy_conflict.is_none()
            && active_reading
                .as_ref()
                .is_some_and(|r| r.login_state == "logged_in");

        let active_unassigned = if detached_active || unarchived_live {
            let matching_existing_slot = active_reading
                .as_ref()
                .and_then(|r| self.find_matching_stored_slot(r, None));
            let stored_ids = self.stored_slot_ids();
            let empty_slot = Some(
                agent_watch_core::account::next_free_slot_label(stored_ids.iter().copied())
                    .to_owned(),
            );
            let recommended_slot = matching_existing_slot
                .map(str::to_owned)
                .or_else(|| {
                    legacy_current_slot
                        .clone()
                        .filter(|s| !self.has_stored_slot(s))
                })
                .or_else(|| empty_slot.clone())
                .or_else(|| legacy_current_slot.clone())
                .unwrap_or_else(|| "A".to_owned());
            let mut candidate_legacy_slots: Vec<&str> = Vec::with_capacity(4);
            if let Some(cur) = current.as_deref().filter(|&s| s != recommended_slot) {
                candidate_legacy_slots.push(cur);
            }
            for s in ACCOUNT_SLOTS {
                if s != recommended_slot && !candidate_legacy_slots.contains(&s) {
                    candidate_legacy_slots.push(s);
                }
            }
            let legacy_backup_slot = candidate_legacy_slots.into_iter().find(|s| {
                let legacy_other_dir = self.legacy_switcher_dir().join("accounts").join(s);
                self.storage.guarded(&legacy_other_dir).is_ok()
                    && fs::symlink_metadata(&legacy_other_dir)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                    && inspect_claude_profile(&self.storage, &legacy_other_dir).login_state
                        == "logged_in"
            });
            let r = active_reading.as_ref();
            let reason = if legacy_conflict.is_some() {
                "legacy_switcher_conflict"
            } else if unarchived_live {
                "unarchived_local_login"
            } else {
                "in_place_account_change"
            };
            let prev_stored_label = current.as_deref().and_then(|cur_id| {
                self.stored_slot_presentation(cur_id, self.saved_label(cur_id)).2
            });
            Some(json!({
                "reason": reason,
                "login_state": r.map_or("signed_out", |x| x.login_state),
                "account_label": r.and_then(|x| x.public_label()),
                "email": r.and_then(|x| x.email.clone()),
                "account_uuid_short": r
                    .and_then(|x| x.account_uuid.as_deref())
                    .map(|u| u.chars().take(8).collect::<String>()),
                "plan_type": r.and_then(|x| x.plan_type.clone()),
                "device_id_short": r.and_then(|x| x.device_id_short.clone()),
                "previous_slot": current,
                "previous_slot_label": prev_stored_label,
                "recommended_slot": recommended_slot,
                "matching_existing_slot": matching_existing_slot,
                "empty_slot": empty_slot,
                "legacy_current": legacy_current_slot,
                "legacy_backup_slot": legacy_backup_slot,
            }))
        } else {
            None
        };
        let importable_legacy_slots = self.discover_importable_legacy_slots(
            current.as_deref(),
            detached_active,
            active_reading.as_ref(),
        );

        let visible_slots = {
            let mut occupied: Vec<&str> = self.stored_slot_ids();
            if let Some(cur_str) = current.as_deref().filter(|_| !detached_active) {
                if !occupied.contains(&cur_str) {
                    occupied.push(cur_str);
                }
            }
            agent_watch_core::account::dynamic_display_slots(occupied)
        };

        Ok(Status {
            recovery_required: self.storage.paths.journal().exists(),
            accounts: visible_slots
                .iter()
                .map(|id| {
                    let stored = self.has_stored_slot(id);
                    let is_current = current.as_deref() == Some(*id) && !detached_active;
                    let saved = self.saved_label(id);
                    let (profile_state, login_state, account_label, plan_type, device_id_short) = if is_current {
                        let r = active_reading.as_ref();
                        let state = r.map_or("unknown", |x| x.login_state);
                        let label = saved.or_else(|| r.and_then(|x| x.public_label()));
                        (
                            "present".into(),
                            state.into(),
                            label,
                            r.and_then(|x| x.plan_type.clone()),
                            r.and_then(|x| x.device_id_short.clone()),
                        )
                    } else if stored {
                        self.stored_slot_presentation(id, saved)
                    } else {
                        ("absent".into(), "uninitialized".into(), saved, None, None)
                    };
                    let (desktop_uuid, desktop_email) = if is_current {
                        (
                            active_reading.as_ref().and_then(|r| r.account_uuid.clone()),
                            active_reading.as_ref().and_then(|r| r.email.clone()),
                        )
                    } else if stored {
                        self.stored_slot_identity(id)
                    } else {
                        (None, None)
                    };
                    let cli_reading = inspect_claude_slot_cli(
                        &self.storage,
                        id,
                        self.read_slot_cli_snapshot(id).as_ref(),
                    );
                    let (cli_sync_state, cli_account_label) = evaluate_claude_slot_cli_sync(
                        login_state == "logged_in",
                        desktop_uuid.as_deref(),
                        desktop_email.as_deref(),
                        &cli_reading,
                    );
                    AccountStatus {
                        id: (*id).into(),
                        stored,
                        current: is_current,
                        profile_state,
                        login_state,
                        account_label,
                        plan_type,
                        device_id_short,
                        slot_passport: crate::slot_passport_store::read_slot_passport_value(
                            &self.storage,
                            "claude",
                            id,
                        ),
                        cli_sync_state: cli_sync_state.into(),
                        cli_account_label,
                    }
                })
                .collect(),
            current,
            legacy_conflict,
            active_unassigned,
            importable_legacy_slots,
        })
    }
    pub fn import_legacy(&mut self, legacy: &Path, apply: bool) -> Result<Status> {
        self.storage.guarded(legacy)?;
        let ids: Vec<_> = ACCOUNT_SLOTS
            .iter()
            .filter(|id| legacy.join("accounts").join(id).is_dir())
            .copied()
            .collect();
        if !apply {
            return Ok(Status {
                current: None,
                recovery_required: false,
                accounts: ACCOUNT_SLOTS
                    .iter()
                    .map(|id| {
                        let stored = ids.contains(id);
                        AccountStatus {
                            id: (*id).into(),
                            stored,
                            current: false,
                            profile_state: if stored { "present".into() } else { "absent".into() },
                            login_state: if stored { "unknown".into() } else { "uninitialized".into() },
                            account_label: None,
                            plan_type: None,
                            device_id_short: None,
                            slot_passport: None,
                            cli_sync_state: "empty".into(),
                            cli_account_label: None,
                        }
                    })
                    .collect(),
                legacy_conflict: None,
                active_unassigned: None,
                importable_legacy_slots: Vec::new(),
            });
        }
        let _guard = self.storage.lock("operation", None)?;
        self.storage.initialize()?;
        if self.storage.paths.journal().exists()
            || fs::read_dir(self.storage.paths.accounts())
                .map_err(io)?
                .next()
                .is_some()
        {
            return Err(err("import_conflict", "新账号库非空或存在未完成事务"));
        }
        let cf = legacy.join("current");
        self.storage.guarded(&cf)?;
        let current = if cf.exists() {
            Some(fs::read_to_string(&cf).map_err(io)?.trim().to_owned())
        } else {
            None
        };
        if current.as_deref().is_some_and(|x| !is_valid_account_slot(x)) {
            return Err(err("invalid_legacy_state", "旧账号状态无效"));
        }
        let mut done = vec![];
        let res = (|| {
            for id in ids {
                let slot = self.slot(id);
                fs::create_dir(&slot).map_err(io)?;
                fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).map_err(io)?;
                done.push(slot.clone());
                let stage_prof = slot.join("profile");
                let leg_slot_dir = legacy.join("accounts").join(id);
                self.copy_tree(&leg_slot_dir, &stage_prof)?;
                let m = tree_manifest(&stage_prof)?;
                self.seal_staged_slot(id, &slot, &stage_prof, &m, "legacy", None)?;
                if current.as_deref() != Some(id) {
                    clone_claude_profile_runtime_caches_readonly(
                        &self.storage,
                        &leg_slot_dir,
                        &self.claude_runtime_cache_dir(id),
                    );
                }
            }
            let (_, legacy_anchor) = self.observe_legacy_switcher().unwrap_or((false, None));
            self.save_state(current.as_deref(), None, legacy_anchor.as_ref())
        })();
        if res.is_err() {
            for p in done {
                let _ = fs::remove_dir_all(p);
            }
        }
        res?;
        if let Some(ref cur) = current {
            self.restore_claude_cli_account_snapshot(cur, true);
        }
        self.status()
    }
    /// Unbinds an archived Claude account slot (`"A"` or `"B"`) and its linked
    /// `SlotEnvironmentPassport` without ever modifying or signing out the user's
    /// currently active local Claude Desktop / CLI profile on disk.
    pub fn unbind_slot(&mut self, target: &str) -> Result<Value> {
        self.unbind_slot_with_options(target, false)
    }

    pub fn clear_unassigned_live_login(&mut self) -> Result<Value> {
        let _guard = self.storage.lock("operation", None)?;
        self.storage.initialize()?;
        if self.os.claude_running()? {
            return Err(err(
                "claude_running",
                "请先退出正在运行的 Claude 桌面端，再清空本机未归槽登录态",
            ));
        }
        let active_cli = self.os.active_cli_pids()?;
        if !active_cli.is_empty() {
            let pids_str = active_cli
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(err(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先退出后再清空登录态"
                ),
            ));
        }
        // §4.1, R13, R36: Verify live login is genuinely unassigned by checking EVERY archived slot's
        // real profile identity (not just `self.state()` slot marker!), and fail closed if active profile is unreadable.
        let active_dir = self.storage.paths.active();
        if active_dir.is_dir() {
            let live_reading = inspect_claude_profile(&self.storage, &active_dir);
            if live_reading.login_state == "logged_in" {
                if let Some(matched_slot) = self.find_matching_stored_slot(&live_reading, None) {
                    return Err(err(
                        "live_login_is_archived_slot",
                        &format!(
                            "本机当前 Claude 登录实测归属已保存槽位 {matched_slot}，不属于未归槽登录；已保护归档登录不被清除"
                        ),
                    ));
                }
                let cur = self.state()?;
                if let Some(ref cur_slot) = cur {
                    if self.has_stored_slot(cur_slot)
                        && !self.active_differs_from_stored_slot(cur_slot, &live_reading)
                    {
                        return Err(err(
                            "live_login_is_archived_slot",
                            &format!(
                                "本机当前 Claude 登录已归属已保存槽位 {cur_slot}，不属于未归槽登录；已保护归档登录不被清除"
                            ),
                        ));
                    }
                }
            } else if live_reading.login_state != "logged_out"
                && live_reading.login_state != "uninitialized"
                && fs::read_dir(&active_dir)
                    .map(|mut d| d.next().is_some())
                    .unwrap_or(false)
            {
                return Err(err(
                    "live_identity_unverified",
                    "无法核实当前本机 Claude 实际登录身份，已暂停清除登录凭证",
                ));
            }
        }
        self.scrub_active_claude_login_unlocked(None)?;
        let (_, legacy_anchor) = self.observe_legacy_switcher().unwrap_or((false, None));
        self.save_state(None, None, legacy_anchor.as_ref())?;
        Ok(json!({
            "status": "ok",
            "product": "claude",
            "cleared_live_login": true,
            "message": "已安全退出并清空本机未归槽的 Claude 登录凭证（所有已归档槽位与本地 projects 代码历史完整保留）。",
        }))
    }

    fn scrub_active_claude_login_unlocked(&self, target_slot: Option<&str>) -> Result<()> {
        let active_dir = self.storage.paths.active();
        if self.storage.guarded(&active_dir).is_ok() && active_dir.exists() {
            crate::encrypted_vault::scrub_and_remove_tree(&active_dir);
            let _ = self.storage.private_dir(&active_dir);
        }
        purge_claude_external_http_storages(&self.storage);
        if let Some(slot) = target_slot {
            self.purge_slot_cli_credentials_for_overwrite(slot);
        }
        let global_cli_creds = self.storage.paths.home.join(".claude/.credentials.json");
        if self.storage.guarded(&global_cli_creds).is_ok()
            && fs::symlink_metadata(&global_cli_creds)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            crate::encrypted_vault::scrub_and_remove_file(&global_cli_creds);
        }
        let global_claude_json = self.storage.paths.home.join(".claude.json");
        if global_claude_json.is_file() && self.storage.guarded(&global_claude_json).is_ok() {
            if let Ok(Some(bytes)) = self.storage.read_bytes(&global_claude_json, 2 * 1024 * 1024) {
                if let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(obj) = doc.as_object_mut() {
                        obj.retain(|k, _| !manual_save::is_purged_claude_cli_cache_key(k));
                        for &k in manual_save::CLAUDE_CLI_SCOPED_IDENTITY_KEYS {
                            obj.remove(k);
                        }
                        let _ = self.storage.atomic_json(&global_claude_json, &doc);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn unbind_slot_with_options(
        &mut self,
        target: &str,
        purge_live_login: bool,
    ) -> Result<Value> {
        Self::valid(target)?;
        let _guard = self.storage.lock("operation", None)?;
        crate::current_review::record_pre_reset_egress_snapshot(&self.storage, "claude", target, "unbind");
        self.storage.initialize()?;
        if self.storage.paths.journal().exists() {
            return Err(err("recovery_required", "先恢复未完成的账号切换"));
        }
        self.sweep_orphan_account_staging_dirs();
        let current = self.state()?;
        let is_current = current.as_deref() == Some(target);
        if (is_current || purge_live_login) && self.os.claude_running()? {
            return Err(err(
                "claude_running",
                "请先退出正在运行的 Claude，再解绑或移除当前生效槽位",
            ));
        }
        if is_current && purge_live_login {
            let active_cli = self.os.active_cli_pids()?;
            if !active_cli.is_empty() {
                let pids_str = active_cli
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(err(
                    "cli_still_running",
                    &format!(
                        "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先退出后再彻底移除当前账号"
                    ),
                ));
            }
        }
        let slot_dir = self.slot(target);
        self.storage.guarded(&slot_dir)?;
        let had_stored = self.has_stored_slot(target) || slot_dir.exists();

        // §4.2, R13, R36: Positively verify actual live login identity BEFORE deleting `slot_dir`
        // or scrubbing `active_dir` — `is_current` slot marker alone can NEVER justify wiping live login!
        let active_dir = self.storage.paths.active();
        let mut live_matches_target = false;
        let mut preserved_distinct_live = false;
        if purge_live_login && active_dir.is_dir() {
            let live_reading = inspect_claude_profile(&self.storage, &active_dir);
            if live_reading.login_state == "logged_in" {
                if self.active_differs_from_stored_slot(target, &live_reading) {
                    preserved_distinct_live = true;
                } else if self.find_matching_stored_slot(&live_reading, None) == Some(target) {
                    live_matches_target = true;
                } else {
                    return Err(err(
                        "live_identity_unverified",
                        "无法证实当前本机 Claude 登录属于待删除槽位，已暂停清除活动登录态",
                    ));
                }
            } else if !matches!(live_reading.login_state, "logged_out" | "uninitialized")
                && fs::read_dir(&active_dir)
                    .map(|mut d| d.next().is_some())
                    .unwrap_or(false)
            {
                return Err(err(
                    "live_identity_unverified",
                    "无法读取当前本机 Claude 实际登录身份，已拒绝清除活动登录凭证",
                ));
            }
        }

        if slot_dir.exists() {
            crate::encrypted_vault::scrub_and_remove_tree(&slot_dir);
        }
        if !is_current || purge_live_login {
            purge_product_slot_runtime_cache_preserving_history(&self.storage, "claude", target);
            self.purge_slot_cli_credentials_for_overwrite(target);
        }
        let mut actually_purged_live = false;
        if purge_live_login && live_matches_target {
            self.scrub_active_claude_login_unlocked(Some(target))?;
            actually_purged_live = true;
        }
        if is_current || actually_purged_live {
            let (_, legacy_anchor) = self.observe_legacy_switcher().unwrap_or((false, None));
            self.save_state(None, None, legacy_anchor.as_ref())?;
        }
        crate::controlled_browser::purge_slot_browser_profile(&self.storage, "claude", target);
        let message = if actually_purged_live {
            format!(
                "已彻底移除 Claude 槽位 {target} 存档并退出本机当前匹配的登录态（本地 projects 代码历史完整保留）。"
            )
        } else if preserved_distinct_live {
            format!(
                "已移除 Claude 槽位 {target} 存档；检测到本机当前登录属于另一账号，已安全保留当前登录态不被误删。"
            )
        } else if is_current {
            format!(
                "已解除 Claude 槽位 {target} 的归档与专属环境绑定（本机当前已登录状态与会话记录完整保留）。"
            )
        } else if had_stored {
            format!("已清空并解除 Claude 槽位 {target} 的存档与专属环境绑定，槽位已恢复为空槽。")
        } else {
            format!("Claude 槽位 {target} 当前已为空槽。")
        };
        Ok(json!({
            "status": "ok",
            "product": "claude",
            "account": target,
            "unbound": true,
            "preserved_active_login": (is_current && !purge_live_login) || preserved_distinct_live,
            "preserved_distinct_live_login": preserved_distinct_live,
            "purged_live_login": actually_purged_live,
            "message": message,
        }))
    }

    pub(super) fn delete_slot_cli_keychain_if_live_host(&self, slot_cli_dir: &Path) {
        if std::env::var_os("HOME")
            .map(PathBuf::from)
            .as_deref()
            != Some(self.storage.paths.home.as_path())
        {
            return;
        }
        for svc in manual_save::claude_cli_keychain_service_names(slot_cli_dir) {
            let _ = std::process::Command::new("/usr/bin/security")
                .args(["delete-generic-password", "-s", &svc])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    /// Evicts stale CLI OAuth tokens, Keychain credentials, and scoped identity keys
    /// from `slot`'s CLI bucket before overwriting `slot` with a distinct account
    /// (or resetting `slot` to a signed-out empty state).
    fn purge_slot_cli_credentials_for_overwrite(&self, slot: &str) {
        let Some(slot_cli) = claude_slot_config_dir(&self.storage.paths.home, slot) else {
            return;
        };
        crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(&self.storage, &slot_cli);
        self.delete_slot_cli_keychain_if_live_host(&slot_cli);
        let creds = slot_cli.join(".credentials.json");
        if self.storage.guarded(&creds).is_ok()
            && fs::symlink_metadata(&creds)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            crate::encrypted_vault::scrub_and_remove_file(&creds);
        }
        let cli_json = slot_cli.join(".claude.json");
        if cli_json.is_file() && self.storage.guarded(&cli_json).is_ok() {
            if let Ok(Some(bytes)) = self.storage.read_bytes(&cli_json, 2 * 1024 * 1024) {
                if let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(obj) = doc.as_object_mut() {
                        obj.retain(|k, _| !manual_save::is_purged_claude_cli_cache_key(k));
                        for &k in manual_save::CLAUDE_CLI_SCOPED_IDENTITY_KEYS {
                            obj.remove(k);
                        }
                        let _ = self.storage.atomic_json(&cli_json, &doc);
                    }
                }
            }
        }
        for transient in ["cache", "ide", "telemetry", "statsig"] {
            let p = slot_cli.join(transient);
            if p.exists()
                && fs::symlink_metadata(&p)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                && self.storage.guarded(&p).is_ok()
            {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }

    /// Resets ONLY the CLI OAuth login state (`.claude.json` `oauthAccount`, `.credentials.json`,
    /// and the slot's hashed macOS Keychain item) for `target` (`A..D`) while keeping `target`'s
    /// Claude Desktop session and local `projects/` history 100% intact.
    pub fn reset_slot_cli_login(&mut self, target: &str) -> Result<Value> {
        Self::valid(target)?;
        let _guard = self.storage.lock("operation", None)?;
        crate::current_review::record_pre_reset_egress_snapshot(&self.storage, "claude", target, "reset_cli");
        self.storage.initialize()?;
        let active_cli = self.os.active_cli_pids()?;
        if !active_cli.is_empty() {
            let pids_str = active_cli
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(err(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先退出后再重置本槽 CLI 登录"
                ),
            ));
        }
        if let Some(slot_cli) = claude_slot_config_dir(&self.storage.paths.home, target) {
            crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(&self.storage, &slot_cli);
            self.delete_slot_cli_keychain_if_live_host(&slot_cli);
            let creds = slot_cli.join(".credentials.json");
            if self.storage.guarded(&creds).is_ok()
                && fs::symlink_metadata(&creds)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                crate::encrypted_vault::scrub_and_remove_file(&creds);
            }
            let cli_json = slot_cli.join(".claude.json");
            if cli_json.is_file() && self.storage.guarded(&cli_json).is_ok() {
                if let Ok(Some(bytes)) = self.storage.read_bytes(&cli_json, 2 * 1024 * 1024) {
                    if let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(obj) = doc.as_object_mut() {
                            obj.retain(|k, _| !manual_save::is_purged_claude_cli_cache_key(k));
                            for &k in manual_save::CLAUDE_CLI_SCOPED_IDENTITY_KEYS {
                                if !matches!(k, "userID" | "machineID" | "remoteControlMachineId") {
                                    obj.remove(k);
                                }
                            }
                            let _ = self.storage.atomic_json(&cli_json, &doc);
                        }
                    }
                }
            }
        }
        if let Ok(Some(mut meta)) = self.read_slot_meta(target) {
            if let Some(Value::Object(ref mut snap_map)) = meta.cli_snapshot {
                snap_map.retain(|k, _| !manual_save::is_purged_claude_cli_cache_key(k));
                for &k in manual_save::CLAUDE_CLI_SCOPED_IDENTITY_KEYS {
                    if !matches!(k, "userID" | "machineID" | "remoteControlMachineId") {
                        snap_map.remove(k);
                    }
                }
                if let Ok(meta_bytes) = serde_json::to_vec(&meta) {
                    let _ = crate::encrypted_vault::seal_file_at(
                        &self.storage,
                        &self.meta_file(target),
                        CLAUDE_META_AAD,
                        &meta_bytes,
                    );
                }
            }
        }
        manual_save::scrub_default_unscoped_claude_credentials(&self.storage);
        let updated = self.status()?;
        Ok(json!({
            "status": "ok",
            "product": "claude",
            "account": target,
            "reset_cli": true,
            "message": format!("已重置槽位 {target} 的 Claude CLI 登录态（桌面端登录与历史会话完整保留），现在可启动受控 CLI 重新登录同号。"),
            "accounts": updated.value(),
        }))
    }

    /// Atomically reconciles an external `claude-switcher` switch or an in-place new Claude login
    /// into `target` (`"A"` or `"B"`), keeping `~/.claude-switcher` strictly read-only while:
    /// 1. Optionally syncing the sibling slot's fresher backup from `~/.claude-switcher/accounts/<other>`
    ///    (capturing its matching CLI snapshot before scrubbing `~/.claude.json`),
    /// 2. Purging external `~/Library/HTTPStorages/com.anthropic.claudefordesktop*` correlation caches
    ///    and deduplicating `ant-did`, `ccd-ids.json`, and `ant-device-registry.json` against the sibling slot,
    /// 3. Sealing the active profile into `target` (when signed in) and updating `accounts.json` anchors
    ///    plus isolated CLI `userID`/`machineID` state.
    pub fn reconcile_active_account(
        &mut self,
        target: &str,
        allow_overwrite: bool,
        sync_legacy_backup: bool,
    ) -> Result<Value> {
        Self::valid(target)?;
        let _guard = self.storage.lock("operation", None)?;
        self.storage.initialize()?;
        if self.storage.paths.journal().exists() {
            return Err(err("recovery_required", "先恢复未完成的账号切换"));
        }
        self.sweep_orphan_account_staging_dirs();
        let (external_locked, _) = self.observe_legacy_switcher()?;
        if external_locked {
            return Err(err(
                "external_switcher_locked",
                "检测到原版切换器正在执行操作，请等待完成后再同步",
            ));
        }
        if self.os.claude_running()? {
            return Err(err(
                "claude_still_running",
                "请先退出 Claude 桌面端后再执行槽位同步，以确保设备标识与外围缓存彻底隔离",
            ));
        }
        let active_cli = self.os.active_cli_pids()?;
        if !active_cli.is_empty() {
            let pids_str = active_cli
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(err(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先退出后再同步槽位"
                ),
            ));
        }

        let active_dir = self.storage.paths.active();
        let initial_reading = active_dir
            .is_dir()
            .then(|| inspect_claude_profile(&self.storage, &active_dir));
        if let Some(ref r) = initial_reading {
            if r.login_state == "logged_in" {
                if let Some(dup_slot) = self.find_matching_stored_slot(r, Some(target)) {
                    let dup_label = self
                        .stored_slot_presentation(dup_slot, self.saved_label(dup_slot))
                        .2
                        .unwrap_or_else(|| format!("槽位 {dup_slot}"));
                    return Err(err(
                        "duplicate_account_across_slots",
                        &format!(
                            "当前登录账号已存在于槽位 {dup_slot}（{dup_label}），为防止同一账号重复占用多个卡槽已拦截；请直接对齐至槽位 {dup_slot}"
                        ),
                    ));
                }
            }
        }
        let target_stored = self.has_stored_slot(target);
        let replacing_distinct_account = target_stored
            && match initial_reading.as_ref() {
                Some(r) if r.login_state == "logged_in" => {
                    self.active_differs_from_stored_slot(target, r)
                        || (allow_overwrite
                            && !self.active_positively_matches_stored_slot(target, Some(r)))
                }
                _ => allow_overwrite,
            };
        if target_stored && !allow_overwrite {
            let same_account = initial_reading
                .as_ref()
                .is_some_and(|r| {
                    r.login_state == "logged_in"
                        && self.active_positively_matches_stored_slot(target, Some(r))
                });
            if !same_account {
                return Err(err(
                    "account_slot_occupied",
                    &format!("槽位 {target} 已有其他存档账号，请确认替换或选择空槽"),
                ));
            }
        }
        if target != "A"
            && !claude_slot_a_config_dir(&self.storage.paths.home)
                .join(".migrated_v1")
                .exists()
        {
            let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, "A");
        }

        let mut synced_legacy_slots: Vec<String> = Vec::new();

        // 1. Read-only sync of sibling backups from `~/.claude-switcher/accounts/{A..D}` if requested
        //    and positively identity-matched or assignable to an empty slot (never modifies `~/.claude-switcher`).
        if sync_legacy_backup {
            for leg_slot in ACCOUNT_SLOTS {
                let legacy_other_dir = self.legacy_switcher_dir().join("accounts").join(leg_slot);
                if self.storage.guarded(&legacy_other_dir).is_err()
                    || !fs::symlink_metadata(&legacy_other_dir)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                {
                    continue;
                }
                let leg_reading = inspect_claude_profile(&self.storage, &legacy_other_dir);
                if leg_reading.login_state != "logged_in"
                    || (leg_reading.account_uuid.is_none() && leg_reading.email.is_none())
                {
                    continue;
                }
                let same_as_active_target = initial_reading
                    .as_ref()
                    .filter(|r| r.login_state == "logged_in")
                    .is_some_and(|r| {
                        is_same_account_identity(
                            r.account_uuid.as_deref(),
                            r.email.as_deref(),
                            leg_reading.account_uuid.as_deref(),
                            leg_reading.email.as_deref(),
                        )
                    });
                if same_as_active_target {
                    continue;
                }
                let dst_slot_opt: Option<&'static str> =
                    if let Some(existing_match) = self.find_matching_stored_slot(&leg_reading, Some(target)) {
                        Some(existing_match)
                    } else if self.find_matching_stored_slot(&leg_reading, None).is_some() {
                        None
                    } else if leg_slot != target && !self.has_stored_slot(leg_slot) {
                        Some(leg_slot)
                    } else {
                        let mut occ = self.stored_slot_ids();
                        if !occ.contains(&target) {
                            occ.push(target);
                        }
                        Some(agent_watch_core::account::next_free_slot_label(occ))
                    };
                let Some(other) = dst_slot_opt else {
                    continue;
                };

                let sync_work = self
                    .storage
                    .paths
                    .accounts()
                    .join(format!(".reconcile-other-{}", Uuid::new_v4().simple()));
                let stage_slot = sync_work.join("slot");
                let stage_prof = stage_slot.join("profile");
                let sync_res = (|| -> Result<()> {
                    self.storage.private_dir(&stage_slot)?;
                    self.copy_tree(&legacy_other_dir, &stage_prof)?;
                    // Read-only supervision mode: preserve native client device & install IDs verbatim.
                    let manifest = tree_manifest(&stage_prof)?;
                    let prev_label = self.saved_label(other);
                    self.seal_staged_slot(
                        other,
                        &stage_slot,
                        &stage_prof,
                        &manifest,
                        "legacy-sync",
                        prev_label,
                    )?;
                    let dst_other = self.slot(other);
                    let backup_other = sync_work.join("prev-other");
                    if dst_other.exists() {
                        fs::rename(&dst_other, &backup_other).map_err(io)?;
                    }
                    if let Err(e) = fs::rename(&stage_slot, &dst_other) {
                        if backup_other.exists() {
                            let _ = fs::rename(&backup_other, &dst_other);
                        }
                        return Err(io(e));
                    }
                    if backup_other.exists() {
                        crate::encrypted_vault::scrub_and_remove_tree(&backup_other);
                    }
                    Ok(())
                })();
                if sync_work.exists() {
                    crate::encrypted_vault::scrub_and_remove_tree(&sync_work);
                }
                sync_res?;
                clone_claude_profile_runtime_caches_readonly(
                    &self.storage,
                    &legacy_other_dir,
                    &self.claude_runtime_cache_dir(other),
                );
                self.restore_claude_cli_account_snapshot(other, true);
                let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, other);
                synced_legacy_slots.push(other.to_owned());
            }
        }
        let synced_legacy_other = !synced_legacy_slots.is_empty();

        // 2. Purge external macOS URLSession HTTPStorages. Native device/install IDs are preserved untouched.
        purge_claude_external_http_storages(&self.storage);

        // 3. Seal active signed-in profile into `target` (or align empty slot if signed out).
        let final_reading = active_dir
            .is_dir()
            .then(|| inspect_claude_profile(&self.storage, &active_dir));
        let signed_in = final_reading
            .as_ref()
            .is_some_and(|r| r.login_state == "logged_in");

        if replacing_distinct_account || !signed_in {
            if replacing_distinct_account {
                retire_claude_slot_projects_for_distinct_account(&self.storage, target, "replaced")?;
            }
            self.purge_slot_cli_credentials_for_overwrite(target);
            crate::controlled_browser::purge_slot_browser_profile(&self.storage, "claude", target);
            purge_product_slot_runtime_cache(&self.storage, "claude", target);
        }

        if signed_in {
            let work = self
                .storage
                .paths
                .accounts()
                .join(format!(".reconcile-{}", Uuid::new_v4().simple()));
            let stage_slot = work.join("slot");
            let stage_prof = stage_slot.join("profile");
            let preserve_existing_label = target_stored
                && final_reading
                    .as_ref()
                    .is_some_and(|r| !self.active_differs_from_stored_slot(target, r));
            let explicit_label = if preserve_existing_label {
                self.saved_label(target)
            } else {
                None
            };
            let seal_res = (|| -> Result<()> {
                self.storage.private_dir(&stage_slot)?;
                self.copy_tree(&active_dir, &stage_prof)?;
                crate::ai_versions::prune_claude_code_dir(&stage_prof);
                let manifest = tree_manifest(&stage_prof)?;
                self.seal_staged_slot(
                    target,
                    &stage_slot,
                    &stage_prof,
                    &manifest,
                    "reconcile",
                    explicit_label,
                )?;
                let dst_target = self.slot(target);
                let backup_target = work.join("prev-target");
                if dst_target.exists() {
                    fs::rename(&dst_target, &backup_target).map_err(io)?;
                }
                if let Err(e) = fs::rename(&stage_slot, &dst_target) {
                    if backup_target.exists() {
                        let _ = fs::rename(&backup_target, &dst_target);
                    }
                    return Err(io(e));
                }
                if backup_target.exists() {
                    crate::encrypted_vault::scrub_and_remove_tree(&backup_target);
                }
                Ok(())
            })();
            if work.exists() {
                crate::encrypted_vault::scrub_and_remove_tree(&work);
            }
            seal_res?;
        } else if allow_overwrite && self.slot(target).exists() {
            crate::encrypted_vault::scrub_and_remove_tree(&self.slot(target));
        }

        // 4. Commit updated ownership state & legacy switcher anchor, then isolate CLI `userID`/`machineID`.
        let token = Uuid::new_v4().simple().to_string();
        let (_, latest_anchor) = self.observe_legacy_switcher()?;
        self.save_state(Some(target), Some(&token), latest_anchor.as_ref())?;
        self.restore_claude_cli_account_snapshot(target, self.has_stored_slot(target));
        let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, target);

        let (self_check_ok, self_check_summary, slot_audits) =
            crate::accounts::chatgpt_bundle::audit_claude_slots(&self.storage);
        let updated_status = self.status()?;
        let label = final_reading
            .as_ref()
            .and_then(|r| r.public_label())
            .unwrap_or_else(|| format!("槽位 {target}"));
        let base_message = if signed_in {
            if synced_legacy_other {
                let synced_str = synced_legacy_slots.join("/");
                format!(
                    "已将当前账号（{label}）安全归入槽位 {target}，同步刷新槽位 {synced_str} 备份，并完成 CLI 与外围缓存隔离。"
                )
            } else {
                format!(
                    "已将当前账号（{label}）安全归入槽位 {target}，并完成 CLI 与外围缓存隔离。"
                )
            }
        } else {
            format!("已对齐当前生效状态至空槽 {target}（其余已存档槽位完好保留），可直接受控启动登录新账号。")
        };
        let message = format!("{base_message} 自检：{self_check_summary}");

        Ok(json!({
            "status": "ok",
            "product": "claude",
            "account": target,
            "current": target,
            "signed_in": signed_in,
            "synced_legacy_other": synced_legacy_other,
            "synced_legacy_slots": synced_legacy_slots,
            "self_check_passed": self_check_ok,
            "self_check_summary": self_check_summary,
            "slot_audits": slot_audits,
            "message": message,
            "accounts": updated_status.value(),
        }))
    }

    /// Losslessly merges any unimported signed-in accounts from `~/.claude-switcher/accounts/{A..D}`
    /// (plus an unarchived active Claude Desktop session if `current` is `None`) into available empty
    /// Agent Watch slots (`A..D`), deduplicating all 5 device/CLI identifiers and immediately running
    /// the 4-slot profile integrity self-check.
    pub fn sync_legacy_slots(&mut self) -> Result<Value> {
        let _guard = self.storage.lock("operation", None)?;
        self.storage.initialize()?;
        if self.storage.paths.journal().exists() {
            return Err(err("recovery_required", "先恢复未完成的账号切换"));
        }
        self.sweep_orphan_account_staging_dirs();
        let (external_locked, latest_anchor) = self.observe_legacy_switcher()?;
        if external_locked {
            return Err(err(
                "external_switcher_locked",
                "检测到原版切换器正在执行操作，请等待完成后再导入",
            ));
        }
        if self.os.claude_running()? {
            return Err(err(
                "claude_still_running",
                "请先退出 Claude 桌面端后再导入卡槽，以确保设备标识与外围缓存彻底隔离",
            ));
        }
        let active_cli = self.os.active_cli_pids()?;
        if !active_cli.is_empty() {
            let pids_str = active_cli
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(err(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先退出后再导入卡槽"
                ),
            ));
        }

        if !claude_slot_a_config_dir(&self.storage.paths.home)
            .join(".migrated_v1")
            .exists()
        {
            let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, "A");
        }

        let mut current = self.state()?;
        let active_dir = self.storage.paths.active();
        let mut imported_slots: Vec<String> = Vec::new();

        // 1. If `current` is uninitialized and `active/` holds a signed-in account not yet in any slot,
        //    archive it into its matching empty slot (`legacy_current` or `"A"`) first.
        if current.is_none() && active_dir.is_dir() && self.storage.guarded(&active_dir).is_ok() {
            let act_reading = inspect_claude_profile(&self.storage, &active_dir);
            if act_reading.login_state == "logged_in"
                && self.find_matching_stored_slot(&act_reading, None).is_none()
            {
                let preferred = latest_anchor
                    .as_ref()
                    .and_then(|a| a.current.as_deref())
                    .and_then(agent_watch_core::account::canonical_account_slot)
                    .filter(|s| !self.has_stored_slot(s))
                    .or_else(|| {
                        Some(agent_watch_core::account::next_free_slot_label(
                            self.stored_slot_ids(),
                        ))
                    });
                if let Some(act_slot) = preferred {
                    let work = self
                        .storage
                        .paths
                        .accounts()
                        .join(format!(".sync-active-{}", Uuid::new_v4().simple()));
                    let stage_slot = work.join("slot");
                    let stage_prof = stage_slot.join("profile");
                    let res = (|| -> Result<()> {
                        self.storage.private_dir(&stage_slot)?;
                        self.copy_tree(&active_dir, &stage_prof)?;
                        crate::ai_versions::prune_claude_code_dir(&stage_prof);
                        let manifest = tree_manifest(&stage_prof)?;
                        self.seal_staged_slot(
                            act_slot,
                            &stage_slot,
                            &stage_prof,
                            &manifest,
                            "sync-active",
                            None,
                        )?;
                        fs::rename(&stage_slot, self.slot(act_slot)).map_err(io)
                    })();
                    if work.exists() {
                        crate::encrypted_vault::scrub_and_remove_tree(&work);
                    }
                    res?;
                    let tok = Uuid::new_v4().simple().to_string();
                    self.save_state(Some(act_slot), Some(&tok), latest_anchor.as_ref())?;
                    self.restore_claude_cli_account_snapshot(act_slot, true);
                    let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, act_slot);
                    current = Some(act_slot.to_owned());
                    imported_slots.push(act_slot.to_owned());
                }
            }
        }

        // 1b. If `current` is already initialized and positively matches the active account (`State ①`),
        //     refresh `current`'s core capsule and ownership anchor in-place (preserving `active`'s live
        //     `Cache.noindex` / `Shared Dictionary` untouched) so latest plan/cookie updates are persisted.
        if let Some(ref cur_id) = current {
            if active_dir.is_dir() && self.storage.guarded(&active_dir).is_ok() {
                let act_r = inspect_claude_profile(&self.storage, &active_dir);
                if self.active_positively_matches_stored_slot(cur_id, Some(&act_r)) {
                    let (rec_anchor, act_mut) = self
                        .read_recorded_ownership_anchors()
                        .unwrap_or((None, false));
                    if rec_anchor != latest_anchor || act_mut {
                        let work = self
                            .storage
                            .paths
                            .accounts()
                            .join(format!(".sync-active-{}", Uuid::new_v4().simple()));
                        let stage_slot = work.join("slot");
                        let stage_prof = stage_slot.join("profile");
                        let prev_lbl = self.saved_label(cur_id);
                        let refresh_res = (|| -> Result<()> {
                            self.storage.private_dir(&stage_slot)?;
                            self.copy_tree(&active_dir, &stage_prof)?;
                            let manifest = tree_manifest(&stage_prof)?;
                            self.seal_staged_slot(
                                cur_id,
                                &stage_slot,
                                &stage_prof,
                                &manifest,
                                "sync-refresh",
                                prev_lbl,
                            )?;
                            let dst_cur = self.slot(cur_id);
                            let backup_cur = work.join("prev-cur");
                            if dst_cur.exists() {
                                fs::rename(&dst_cur, &backup_cur).map_err(io)?;
                            }
                            if let Err(e) = fs::rename(&stage_slot, &dst_cur) {
                                if backup_cur.exists() {
                                    let _ = fs::rename(&backup_cur, &dst_cur);
                                }
                                return Err(io(e));
                            }
                            if backup_cur.exists() {
                                crate::encrypted_vault::scrub_and_remove_tree(&backup_cur);
                            }
                            Ok(())
                        })();
                        if work.exists() {
                            crate::encrypted_vault::scrub_and_remove_tree(&work);
                        }
                        refresh_res?;
                        let tok = Uuid::new_v4().simple().to_string();
                        self.save_state(Some(cur_id), Some(&tok), latest_anchor.as_ref())?;
                        self.restore_claude_cli_account_snapshot(cur_id, true);
                        let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, cur_id);
                    }
                }
            }
        }

        // 2. Import all remaining signed-in accounts from `~/.claude-switcher/accounts/{A..D}`
        //    into non-colliding empty slots, cloning their per-slot `runtime-cache` (`Cache.noindex`,
        //    `Shared Dictionary`, etc.) losslessly via APFS `clonefile`.
        let active_reading = active_dir
            .is_dir()
            .then(|| inspect_claude_profile(&self.storage, &active_dir));
        for leg_slot in ACCOUNT_SLOTS {
            let leg_dir = self.legacy_switcher_dir().join("accounts").join(leg_slot);
            if self.storage.guarded(&leg_dir).is_err()
                || !fs::symlink_metadata(&leg_dir)
                    .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                continue;
            }
            let leg_reading = inspect_claude_profile(&self.storage, &leg_dir);
            if leg_reading.login_state != "logged_in"
                || (leg_reading.account_uuid.is_none() && leg_reading.email.is_none())
            {
                continue;
            }
            if self.find_matching_stored_slot(&leg_reading, None).is_some() {
                continue;
            }
            let matches_unarchived_active = current.is_none()
                && active_reading
                    .as_ref()
                    .filter(|r| r.login_state == "logged_in")
                    .is_some_and(|r| {
                        is_same_account_identity(
                            r.account_uuid.as_deref(),
                            r.email.as_deref(),
                            leg_reading.account_uuid.as_deref(),
                            leg_reading.email.as_deref(),
                        )
                    });
            if matches_unarchived_active {
                continue;
            }
            let target_slot = if !self.has_stored_slot(leg_slot) {
                Some(leg_slot)
            } else {
                Some(agent_watch_core::account::next_free_slot_label(
                    self.stored_slot_ids(),
                ))
            };
            let Some(dst_id) = target_slot else {
                break;
            };

            let work = self
                .storage
                .paths
                .accounts()
                .join(format!(".sync-leg-{}", Uuid::new_v4().simple()));
            let stage_slot = work.join("slot");
            let stage_prof = stage_slot.join("profile");
            let res = (|| -> Result<()> {
                self.storage.private_dir(&stage_slot)?;
                self.copy_tree(&leg_dir, &stage_prof)?;
                crate::ai_versions::prune_claude_code_dir(&stage_prof);
                // Read-only supervision mode: preserve native client device & install IDs verbatim.
                let manifest = tree_manifest(&stage_prof)?;
                self.seal_staged_slot(
                    dst_id,
                    &stage_slot,
                    &stage_prof,
                    &manifest,
                    "legacy-merge",
                    self.saved_label(dst_id),
                )?;
                fs::rename(&stage_slot, self.slot(dst_id)).map_err(io)
            })();
            if work.exists() {
                crate::encrypted_vault::scrub_and_remove_tree(&work);
            }
            res?;
            clone_claude_profile_runtime_caches_readonly(
                &self.storage,
                &leg_dir,
                &self.claude_runtime_cache_dir(dst_id),
            );
            self.restore_claude_cli_account_snapshot(dst_id, true);
            let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, dst_id);
            imported_slots.push(dst_id.to_owned());
        }

        if let Some(ref cur) = current {
            if latest_anchor
                .as_ref()
                .and_then(|a| a.current.as_deref())
                == Some(cur.as_str())
            {
                let _ = self.save_state(Some(cur), None, latest_anchor.as_ref());
            }
        }

        let (self_check_ok, self_check_summary, slot_audits) =
            crate::accounts::chatgpt_bundle::audit_claude_slots(&self.storage);
        let updated_status = self.status()?;
        let message = if imported_slots.is_empty() {
            format!("未发现新的未导入外部卡槽账号。自检：{self_check_summary}")
        } else {
            format!(
                "已无损导入外部账号至槽位 {}，并完成设备指纹去重与 CLI 对称桶初始化。自检：{}",
                imported_slots.join(" / "),
                self_check_summary
            )
        };
        Ok(json!({
            "status": "ok",
            "product": "claude",
            "imported_slots": imported_slots,
            "self_check_passed": self_check_ok,
            "self_check_summary": self_check_summary,
            "slot_audits": slot_audits,
            "message": message,
            "accounts": updated_status.value(),
        }))
    }

    // Read-only supervision mode: native device & install IDs are observed only, never removed or altered.
    pub fn switch(
        &mut self,
        target: &str,
        config: &Config,
        acknowledge_unverified: bool,
    ) -> Result<SwitchResult> {
        self.switch_with_options(target, config, acknowledge_unverified, true)
    }
    pub fn switch_with_options(
        &mut self,
        target: &str,
        config: &Config,
        acknowledge_unverified: bool,
        launch_after: bool,
    ) -> Result<SwitchResult> {
        self.switch_with_stage_driver(target, config, acknowledge_unverified, launch_after, None)
    }

    pub fn switch_with_stage_driver(
        &mut self,
        target: &str,
        config: &Config,
        acknowledge_unverified: bool,
        launch_after: bool,
        mut driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
    ) -> Result<SwitchResult> {
        use crate::account_engine::AccountTxStage;
        Self::valid(target)?;
        let _guard = self.storage.lock("operation", None)?;
        self.storage.initialize()?;
        if self.storage.paths.journal().exists() {
            return Err(err("recovery_required", "先恢复未完成的账号切换"));
        }
        self.sweep_orphan_account_staging_dirs();
        let current = self.state()?;
        self.check_external_ownership(current.as_deref())?;
        // An already selected, initialized slot is a read-only idempotent
        // request.  In particular it must not start requiring a presently
        // observable Claude version merely to report that nothing changed.
        if current.as_deref() == Some(target) {
            return Ok(SwitchResult {
                current: target.into(),
                copied: vec![],
                login_verified: false,
                launched: false,
                fresh_slot: None,
                launch_receipt: None,
            });
        }
        let version = self
            .os
            .claude_version()?
            .ok_or_else(|| err("claude_missing", "未找到可确认版本的 Claude"))?;
        if config.require_verified_version_for_agent("claude")
            && !config
                .verified_claude_versions
                .iter()
                .any(|x| x == &version)
            && !acknowledge_unverified
        {
            return Err(err(
                "account_compatibility_unverified",
                "首次使用此 Claude 版本切换资料，需确认兼容性边界",
            ));
        }
        if launch_after {
            self.os.preflight_for_slot(target)?;
        } else {
            self.os.verify_quiet_switch_passport(target)?;
        }
        let pre_cli_pids = self.os.active_standalone_cli_pids()?;
        if !pre_cli_pids.is_empty() {
            let pids_str = pre_cli_pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(err(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先在终端退出或点击「强制结束 Claude」后再切换槽位"
                ),
            ));
        }
        let mut copies = vec![];
        let mut launched = false;
        let mut launch_receipt: Option<Value> = None;
        // A missing target is deliberately a fresh profile.  This is how the
        // upstream switcher enters B for the first time; it is not an error
        // after the live A directory has been safely archived.
        let target_was_stored = self.has_stored_slot(target);
        if target_was_stored {
            self.validate(target)?;
        }
        let mut archive_outgoing_profile = self.storage.paths.active().exists();
        if let Some(cur_id) = current.as_deref() {
            if self.has_stored_slot(cur_id) && self.storage.paths.active().is_dir() {
                let live_reading =
                    inspect_claude_profile(&self.storage, &self.storage.paths.active());
                if live_reading.login_state == "logged_in"
                    && self.find_matching_stored_slot(&live_reading, None) != Some(cur_id)
                {
                    return Err(err(
                        "active_account_mismatch",
                        &format!(
                            "检测到本机当前登录了新账号，与槽位 {cur_id} 已存档账号不一致；为防止覆盖原槽位旧号存档，请先在卡片提示条将当前新号存入空槽或选择替换槽位"
                        ),
                    ));
                }
                archive_outgoing_profile = live_reading.login_state == "logged_in";
            }
        }
        // Stage 2: Only after Stage-1 environment, passport, CLI conflict, and slot
        // integrity checks all pass, safely quit running Claude and swap credentials.
        if let Some(driver) = driver.as_deref_mut() {
            driver.record_intent("quit_claude")?;
        }
        self.os.quit_claude()?;
        if self.os.claude_running()? {
            return Err(err("claude_restarted", "Claude 尚在运行，未准备资料"));
        }
        let post_cli_pids = self.os.active_cli_pids()?;
        if !post_cli_pids.is_empty() {
            let pids_str = post_cli_pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(err(
                "cli_still_running",
                &format!(
                    "检测到仍有运行中的 Claude Code CLI 进程 (PID {pids_str})，请先退出后再切换槽位"
                ),
            ));
        }
        if let Some(driver) = driver.as_deref_mut() {
            driver.complete_stage(AccountTxStage::Quiesced, "claude_desktop_and_cli_stopped")?;
            driver.record_intent("prepare_claude_profile")?;
        }
        let token = Uuid::new_v4().simple().to_string();
        let work = self
            .storage
            .paths
            .accounts()
            .join(format!(".transaction-{token}"));
        fs::create_dir(&work).map_err(io)?;
        let state_existed = self.state_path().exists();
        let active_before = fingerprint_path(&self.storage.paths.active())?;
        let slot_before = current
            .as_deref()
            .map(|id| fingerprint_path(&self.slot(id)))
            .transpose()?
            .flatten();
        let mut j = json!({"schema":3,"token":token,"phase":"preparing","target":target,
            "previous":{"schema":1,"current":current},"state_existed":state_existed,"workspace":work,
            "records":{"active_before":active_before,"slot_before":slot_before,"slot":current}});
        self.storage
            .atomic_json(&self.storage.paths.journal(), &j)?;
        let res = (|| {
            self.os.checkpoint("prepared")?;
            let next = work.join("next");
            if self.has_stored_slot(target) {
                if self.capsule_file(target).is_file() {
                    let unpacked = work.join("unpacked-target");
                    crate::encrypted_vault::extract_directory_from_file(
                        &self.storage,
                        &self.capsule_file(target),
                        &unpacked,
                        CLAUDE_CAPSULE_AAD,
                    )
                    .map_err(|_| err("snapshot_corrupt", "账号存档校验失败"))?;
                    copies.push(self.copy_tree(&unpacked, &next)?);
                    crate::encrypted_vault::scrub_and_remove_tree(&unpacked);
                } else {
                    copies.push(self.copy_tree(&self.profile(target), &next)?);
                }
                // Read-only supervision mode: archive/restore native client device & telemetry IDs verbatim.
            } else if current.is_none() && target == "A" && self.storage.paths.active().exists() {
                // Upstream's first-save/same-target case restores A into DATA
                // before opening Claude, while retaining a separately staged A.
                copies.push(self.copy_tree(&self.storage.paths.active(), &next)?);
            } else {
                // Leave `next/ant-did` absent for a fresh slot so official Claude Desktop
                // natively creates its own authentic Base64 `ant-did` and hardware keypair.
                fs::create_dir(&next).map_err(io)?;
                fs::set_permissions(&next, fs::Permissions::from_mode(0o700)).map_err(io)?;
            }
            // Copy only after the confirmed quit.  For first use this becomes
            // A's snapshot even if the requested destination is B.
            if archive_outgoing_profile {
                copies
                    .push(self.copy_tree(&self.storage.paths.active(), &work.join("old-profile"))?);
            }
            // Keep only the latest embedded Claude Code CLI inside staged
            // profiles so older versions do not accumulate across A/B switches.
            crate::ai_versions::prune_claude_code_dir(&next);
            if work.join("old-profile").exists() {
                crate::ai_versions::prune_claude_code_dir(&work.join("old-profile"));
            }
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Staged, "claude_profile_copied")?;
                driver.record_intent("publish_claude_profile")?;
            }
            j["phase"] = json!("publishing");
            self.storage
                .atomic_json(&self.storage.paths.journal(), &j)?;
            self.check_external_ownership(current.as_deref())?;
            if self.os.claude_running()?
                || fingerprint_path(&self.storage.paths.active())? != active_before
            {
                return Err(err("external_change", "提交前活动资料发生变化，未覆盖"));
            }
            if let Some(id) = current.as_deref() {
                if fingerprint_path(&self.slot(id))? != slot_before {
                    return Err(err("external_change", "提交前账号存档发生变化，未覆盖"));
                }
            }
            if current.as_deref().unwrap_or("A") == "A"
                && !claude_slot_a_config_dir(&self.storage.paths.home)
                    .join(".migrated_v1")
                    .exists()
            {
                // Migrate legacy `~/.claude` + `~/.claude.json` into `claude/a` while `active`
                // still holds Slot A's profile so `restore_claude_cli_account_snapshot(target)`
                // can safely scrub default unscoped `~/.claude.json` before `launch_claude_for_slot`.
                let _ = ensure_claude_slot_cli_bucket_prepared(&self.storage, "A");
            }
            let outgoing_slot = current.as_deref().unwrap_or("A");
            if self.storage.paths.active().exists() {
                fs::rename(self.storage.paths.active(), work.join("previous-active")).map_err(io)?;
                let prev_active = work.join("previous-active");
                // 1. Preserve pure account-agnostic official engine binaries (`claude-code`,
                //    `claude-code-fixed`, `claude-code-vm`, `ssh-cli-cache`, `uv-runtime`) in-place
                //    via O(1) rename so `inode + ctime` signatures stay valid without re-downloading.
                for shared_name in SHARED_ENGINE_BINARIES {
                    let src_shared = prev_active.join(shared_name);
                    let dst_shared = next.join(shared_name);
                    if src_shared.exists() && !dst_shared.exists() {
                        let _ = fs::rename(&src_shared, &dst_shared);
                    }
                }
                crate::ai_versions::prune_claude_code_dir(&next);
                // 2. Stash outgoing slot's fetched browser/network/dictionary caches (`Cache.noindex`,
                //    `Shared Dictionary`, `Code Cache`, `Service Worker`, `Network Persistent State`,
                //    `Partitions/*/Cache*`, `Claude Extensions`, `vm_bundles`, plus external macOS
                //    `HTTPStorages`/`Caches`) into `switcher/runtime-cache/claude/<outgoing_slot>/` via O(1) rename.
                stash_claude_runtime_caches_by_rename(
                    &self.storage,
                    &prev_active,
                    &self.claude_runtime_cache_dir(outgoing_slot),
                    true,
                );
            } else {
                purge_claude_external_http_storages(&self.storage);
            }
            // 3. Restore target slot's own runtime caches + external macOS `HTTPStorages`/`Caches`
            //    into `next` via O(1) rename so target launches with 100% of its own assets & ETags!
            if target_was_stored || outgoing_slot == target {
                restore_claude_runtime_caches_by_rename(
                    &self.storage,
                    &self.claude_runtime_cache_dir(target),
                    &next,
                    true,
                );
            }
            self.os.checkpoint("old_moved")?;
            fs::rename(&next, self.storage.paths.active()).map_err(io)?;
            self.os.checkpoint("installed")?;
            j["phase"] = json!("installed");
            self.storage
                .atomic_json(&self.storage.paths.journal(), &j)?;
            if outgoing_slot != target && work.join("old-profile").exists() {
                self.sync_outgoing_claude_cli_bucket_before_scrub(
                    outgoing_slot,
                    &work.join("old-profile"),
                );
            }
            // Materialize `target`'s symmetric CLI bucket before launching Claude Desktop so
            // `verify_claude_slot_desktop_cli_consistency`, `CLAUDE_CONFIG_DIR`, and Seatbelt
            // rules all see `target`'s prepared bucket instead of the outgoing slot.
            self.restore_claude_cli_account_snapshot(target, target_was_stored);
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Applied, "claude_profile_and_cli_restored")?;
                driver.record_intent("finalize_claude_native_switch")?;
            }
            // Standalone callers keep their native rollback contract.
            if launch_after && driver.is_none() {
                if self.os.claude_running()? {
                    return Err(err("claude_restarted", "启动前 Claude 重新出现"));
                }
                j["phase"] = json!("launching");
                self.storage.atomic_json(&self.storage.paths.journal(), &j)?;
                let receipt = self.os.launch_claude_for_slot_with_receipt(target)?;
                self.os.checkpoint("launched")?;
                launched = true;
                launch_receipt = Some(receipt);
            }
            // Archive old DATA only after controlled launch (or quiet swap).  The explicit
            // previous-slot directory makes this reversible after a crash.
            if work.join("old-profile").exists() {
                let archive = current.as_deref().unwrap_or("A");
                // Persist archive ownership before either directory rename so
                // recovery can restore a slot interrupted mid-replacement.
                j["records"]["archive"] = json!(archive);
                self.storage
                    .atomic_json(&self.storage.paths.journal(), &j)?;
                self.replace_slot_in_transaction(
                    archive,
                    &work.join("old-profile"),
                    &work,
                    &version,
                )?;
                j["phase"] = json!("archived");
                self.storage
                    .atomic_json(&self.storage.paths.journal(), &j)?;
                self.os.checkpoint("archived")?;
            }
            j["commit_backups_v1"] = self.commit_backup_evidence(&work)?;
            self.storage.atomic_json(&self.storage.paths.journal(), &j)?;
            self.os.checkpoint("commit_prepared")?;
            if !self.state_matches(current.as_deref(), state_existed)? {
                return Err(err("external_change", "启动期间账号标记被外部修改"));
            }
            let (_, latest_anchor) = self.observe_legacy_switcher()?;
            self.save_state(Some(target), Some(&token), latest_anchor.as_ref())?;
            self.os.checkpoint("state_saved")?;
            j["phase"] = json!("committed");
            self.storage
                .atomic_json(&self.storage.paths.journal(), &j)?;
            self.os.checkpoint("committed")?;
            fs::remove_dir_all(&work).map_err(io)?;
            fs::remove_file(self.storage.paths.journal()).map_err(io)
        })();
        if let Err(e) = res {
            if self.os.claude_running().unwrap_or(false) {
                let _ = self.os.quit_claude();
            }
            let _ = self.recover_locked();
            return Err(e);
        }
        self.restore_claude_cli_account_snapshot(target, target_was_stored);
        if let Some(driver) = driver {
            if launch_after {
                if self.os.claude_running()? {
                    return Err(err("claude_restarted", "启动前 Claude 重新出现"));
                }
                driver.record_launch_intent("launch_claude_desktop")?;
                let receipt = self.os.launch_claude_for_slot_with_receipt(target)?;
                self.os.checkpoint("launched")?;
                launched = true;
                launch_receipt = Some(receipt);
            }
        }
        Ok(SwitchResult {
            current: target.into(),
            copied: copies,
            login_verified: false,
            launched,
            fresh_slot: (!target_was_stored).then(|| target.to_owned()),
            launch_receipt,
        })
    }
    pub fn recover(&mut self) -> Result<()> {
        let _guard = self.storage.lock("operation", Some("account"))?;
        self.recover_locked()
    }
    fn recover_locked(&mut self) -> Result<()> {
        let p = self.storage.paths.journal();
        if !p.exists() {
            return Ok(());
        }
        let j = self.storage.read_json(&p, json!({}))?;
        if j["kind"] == "save_current" {
            return self.recover_manual_save(&j);
        }
        if self.os.claude_running()? {
            return Err(err(
                "claude_still_running",
                "先退出 Claude，再恢复未完成事务",
            ));
        }
        let schema = j["schema"]
            .as_u64()
            .ok_or_else(|| err("invalid_journal", "恢复记录格式错误"))?;
        if !matches!(schema, 1..=3) {
            return Err(err("invalid_journal", "恢复记录版本不受支持"));
        }
        let token = j["token"]
            .as_str()
            .filter(|x| x.len() == 32 && x.bytes().all(|x| x.is_ascii_hexdigit()))
            .ok_or_else(|| err("invalid_journal", "恢复标识无效"))?;
        if schema < 3 {
            return self.recover_legacy(&j, token, &p);
        }
        // Early Rust schema-3 records predate state_existed/records.  Keep
        // their bounded, token-derived recovery path readable so an upgrade
        // does not strand an interrupted older transaction.
        if j.get("state_existed").is_none() {
            return self.recover_schema3_legacy(&j, token, &p);
        }
        let work = self
            .storage
            .paths
            .accounts()
            .join(format!(".transaction-{token}"));
        self.storage.guarded(&work)?;
        if j.get("workspace").and_then(Value::as_str) != Some(work.to_string_lossy().as_ref())
            || !matches!(
                j.get("phase").and_then(Value::as_str),
                Some(
                    "preparing"
                        | "publishing"
                        | "installed"
                        | "launching"
                        | "archived"
                        | "committed"
                )
            )
            || !j.get("target").and_then(Value::as_str).is_some_and(is_valid_account_slot)
        {
            return Err(err("invalid_journal", "恢复记录路径或阶段无效"));
        }
        let previous = j.pointer("/previous/current").and_then(Value::as_str);
        if previous.is_some_and(|x| !is_valid_account_slot(x)) {
            return Err(err("invalid_journal", "恢复账号无效"));
        }
        let state_existed = j
            .get("state_existed")
            .and_then(Value::as_bool)
            .ok_or_else(|| err("invalid_journal", "恢复状态记录不完整"))?;
        if self.recover_published_marker(&j, token, &work, &p)? {
            return Ok(());
        }
        if !self.state_matches(previous, state_existed)? {
            return Err(err("recovery_conflict", "账号标记发生外部变化，未覆盖"));
        }
        let old_slot = work.join("previous-slot");
        if old_slot.exists() {
            let archive = j
                .pointer("/records/archive")
                .and_then(Value::as_str)
                .ok_or_else(|| err("invalid_journal", "恢复存档记录不完整"))?;
            Self::valid(archive)?;
            let slot = self.slot(archive);
            if slot.exists() {
                let saved = self
                    .storage
                    .paths
                    .accounts()
                    .join(format!("recovered-slot-{token}"));
                if saved.exists() {
                    return Err(err("recovery_conflict", "恢复保存目录已存在"));
                }
                fs::rename(&slot, saved).map_err(io)?;
            }
            fs::rename(old_slot, slot).map_err(io)?;
        }
        let old = work.join("previous-active");
        if old.exists() {
            let current_active = self.storage.paths.active();
            let target_slot = j
                .get("target")
                .and_then(Value::as_str)
                .filter(|s| is_valid_account_slot(s));
            let restore_slot = previous.unwrap_or("A");
            if current_active.exists() {
                for shared_name in SHARED_ENGINE_BINARIES {
                    let moved_shared = current_active.join(shared_name);
                    let orig_shared = old.join(shared_name);
                    if moved_shared.exists() && !orig_shared.exists() {
                        let _ = fs::rename(&moved_shared, &orig_shared);
                    }
                }
                if let Some(t_slot) = target_slot {
                    stash_claude_runtime_caches_by_rename(
                        &self.storage,
                        &current_active,
                        &self.claude_runtime_cache_dir(t_slot),
                        true,
                    );
                }
                let save = self
                    .storage
                    .paths
                    .accounts()
                    .join(format!("recovered-{token}"));
                if save.exists() {
                    return Err(err("recovery_conflict", "恢复保存目录已存在"));
                }
                fs::rename(&current_active, save).map_err(io)?;
            }
            restore_claude_runtime_caches_by_rename(
                &self.storage,
                &self.claude_runtime_cache_dir(restore_slot),
                &old,
                true,
            );
            fs::rename(old, self.storage.paths.active()).map_err(io)?;
        }
        self.restore_state(previous, state_existed)?;
        if let Some(prev_slot) = previous {
            self.restore_claude_cli_account_snapshot(prev_slot, self.has_stored_slot(prev_slot));
        }
        if work.exists() {
            fs::remove_dir_all(work).map_err(io)?;
        }
        fs::remove_file(p).map_err(io)
    }
    fn state_matches(&self, current: Option<&str>, existed: bool) -> Result<bool> {
        Ok(self.state_path().exists() == existed && self.state()?.as_deref() == current)
    }
    fn restore_state(&self, current: Option<&str>, existed: bool) -> Result<()> {
        if existed {
            let (_, latest_anchor) = self.observe_legacy_switcher().unwrap_or((false, None));
            self.save_state(current, None, latest_anchor.as_ref())
        } else if self.state_path().exists() {
            fs::remove_file(self.state_path()).map_err(io)
        } else {
            Ok(())
        }
    }
    fn recover_legacy(&mut self, j: &Value, token: &str, journal: &Path) -> Result<()> {
        let parent = self
            .storage
            .paths
            .active()
            .parent()
            .ok_or_else(|| err("invalid_journal", "活动资料目录缺少父目录"))?
            .to_path_buf();
        let stage = parent.join(format!(".claude-watch-stage-{token}"));
        let old = parent.join(format!(".claude-watch-old-{token}"));
        for (key, expected) in [("stage", &stage), ("old", &old)] {
            if j.get(key).and_then(Value::as_str) != Some(expected.to_string_lossy().as_ref()) {
                return Err(err("invalid_journal", "旧恢复路径不属于此次事务"));
            }
            self.storage.guarded(expected)?;
        }
        let previous = j.pointer("/previous/current").and_then(Value::as_str);
        if previous.is_some_and(|x| !is_valid_account_slot(x)) {
            return Err(err("invalid_journal", "恢复账号无效"));
        }
        if j.get("phase").and_then(Value::as_str) != Some("committed") && old.exists() {
            if self.storage.paths.active().exists() {
                let saved = self
                    .storage
                    .paths
                    .accounts()
                    .join(format!("recovered-{token}"));
                if saved.exists() {
                    return Err(err("recovery_conflict", "恢复保存目录已存在"));
                }
                fs::rename(self.storage.paths.active(), saved).map_err(io)?;
            }
            fs::rename(&old, self.storage.paths.active()).map_err(io)?;
            let (_, latest_anchor) = self.observe_legacy_switcher().unwrap_or((false, None));
            self.save_state(previous, None, latest_anchor.as_ref())?;
        }
        for owned in [&stage, &old] {
            if owned.exists() {
                fs::remove_dir_all(owned).map_err(io)?;
            }
        }
        fs::remove_file(journal).map_err(io)
    }
    fn recover_schema3_legacy(&mut self, j: &Value, token: &str, journal: &Path) -> Result<()> {
        let work = self
            .storage
            .paths
            .accounts()
            .join(format!(".transaction-{token}"));
        self.storage.guarded(&work)?;
        if j.get("phase").and_then(Value::as_str) == Some("committed") {
            if work.exists() {
                fs::remove_dir_all(work).map_err(io)?;
            }
            return fs::remove_file(journal).map_err(io);
        }
        let previous = j.pointer("/previous/current").and_then(Value::as_str);
        if previous.is_some_and(|x| !is_valid_account_slot(x)) {
            return Err(err("invalid_journal", "恢复账号无效"));
        }
        let old = work.join("previous-active");
        if old.exists() {
            let current_active = self.storage.paths.active();
            let target_slot = j
                .get("target")
                .and_then(Value::as_str)
                .filter(|s| is_valid_account_slot(s));
            let restore_slot = previous.unwrap_or("A");
            if current_active.exists() {
                for shared_name in SHARED_ENGINE_BINARIES {
                    let moved_shared = current_active.join(shared_name);
                    let orig_shared = old.join(shared_name);
                    if moved_shared.exists() && !orig_shared.exists() {
                        let _ = fs::rename(&moved_shared, &orig_shared);
                    }
                }
                if let Some(t_slot) = target_slot {
                    stash_claude_runtime_caches_by_rename(
                        &self.storage,
                        &current_active,
                        &self.claude_runtime_cache_dir(t_slot),
                        true,
                    );
                }
                let save = self
                    .storage
                    .paths
                    .accounts()
                    .join(format!("recovered-{token}"));
                if save.exists() {
                    return Err(err("recovery_conflict", "恢复保存目录已存在"));
                }
                fs::rename(&current_active, save).map_err(io)?;
            }
            restore_claude_runtime_caches_by_rename(
                &self.storage,
                &self.claude_runtime_cache_dir(restore_slot),
                &old,
                true,
            );
            fs::rename(old, self.storage.paths.active()).map_err(io)?;
        }
        let (_, latest_anchor) = self.observe_legacy_switcher().unwrap_or((false, None));
        self.save_state(previous, None, latest_anchor.as_ref())?;
        if work.exists() {
            fs::remove_dir_all(work).map_err(io)?;
        }
        fs::remove_file(journal).map_err(io)
    }
    fn replace_slot_in_transaction(
        &mut self,
        id: &str,
        profile: &Path,
        work: &Path,
        version: &str,
    ) -> Result<()> {
        let stage = work.join("next-slot");
        fs::create_dir(&stage).map_err(io)?;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).map_err(io)?;
        let stage_prof = stage.join("profile");
        fs::rename(profile, &stage_prof).map_err(io)?;
        let m = tree_manifest(&stage_prof)?;
        let prev_label = self.saved_label(id);
        self.seal_staged_slot(id, &stage, &stage_prof, &m, version, prev_label)?;
        let slot = self.slot(id);
        if slot.exists() {
            fs::rename(&slot, work.join("previous-slot")).map_err(io)?;
        }
        fs::rename(stage, slot).map_err(io)
    }
    fn validate(&self, id: &str) -> Result<()> {
        let cap = self.capsule_file(id);
        let meta_path = self.meta_file(id);
        if cap.is_file() || meta_path.is_file() {
            if !cap.is_file() || !meta_path.is_file() {
                return Err(err("snapshot_corrupt", "账号存档校验失败"));
            }
            let meta = self
                .read_slot_meta(id)?
                .ok_or_else(|| err("snapshot_corrupt", "账号存档校验失败"))?;
            let verify_dir = crate::encrypted_vault::container_root(&self.storage)
                .join(format!(".vfy-{id}-{}", Uuid::new_v4().simple()));
            let unpack_res = crate::encrypted_vault::extract_directory_from_file(
                &self.storage,
                &cap,
                &verify_dir,
                CLAUDE_CAPSULE_AAD,
            );
            if unpack_res.is_err() {
                crate::encrypted_vault::scrub_and_remove_tree(&verify_dir);
                return Err(err("snapshot_corrupt", "账号存档校验失败"));
            }
            let actual = tree_manifest(&verify_dir);
            crate::encrypted_vault::scrub_and_remove_tree(&verify_dir);
            let actual = actual.map_err(|_| err("snapshot_corrupt", "账号存档校验失败"))?;
            if meta.manifest.get("files") != Some(&actual) {
                return Err(err("snapshot_corrupt", "账号存档校验失败"));
            }
            return Ok(());
        }
        let v = self
            .storage
            .read_json(&self.slot(id).join("manifest.json"), json!({}))?;
        if v.get("files") != Some(&tree_manifest(&self.profile(id))?) {
            Err(err("snapshot_corrupt", "账号存档校验失败"))
        } else {
            Ok(())
        }
    }
    fn copy_tree(&mut self, source: &Path, target: &Path) -> Result<CopyMetrics> {
        self.copy_verified_tree(source, target).map(|(metrics, _)| metrics)
    }
    fn copy_verified_tree(&mut self, source: &Path, target: &Path) -> Result<(CopyMetrics, Value)> {
        let before = tree_manifest(source)?;
        if target.exists() {
            return Err(err("copy_target_exists", "复制目标已存在"));
        }
        let mut m = CopyMetrics::default();
        copy_dir(source, target, &mut self.os, &mut m)?;
        if tree_manifest(source)? != before || tree_manifest(target)? != before {
            return Err(err(
                "copy_verification_failed",
                "复制校验失败或源数据发生变化",
            ));
        }
        m.strategy = if m.cloned_files > 0 && m.copied_files > 0 {
            "mixed"
        } else if m.cloned_files > 0 {
            "clone"
        } else {
            "copy"
        }
        .into();
        Ok((m, before))
    }
}
fn fingerprint_path(path: &Path) -> Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    let value = tree_manifest(path)?;
    let raw = serde_json::to_vec(&value).map_err(|_| err("invalid_state", "清单无法编码"))?;
    Ok(Some(hex_digest(sha2::Sha256::digest(raw).as_slice())))
}
fn tree_manifest(root: &Path) -> Result<Value> {
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    serde_json::to_value(out).map_err(|_| err("invalid_state", "清单无法编码"))
}
fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Value>) -> Result<()> {
    let meta = fs::symlink_metadata(dir).map_err(io)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(err("unsafe_path", "账号数据含链接或非目录"));
    }
    let mut es = fs::read_dir(dir)
        .map_err(io)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(io)?;
    es.sort_by_key(|x| x.file_name());
    for e in es {
        let n = e.file_name();
        if should_skip_profile_entry(n.to_string_lossy().as_ref()) {
            continue;
        }
        let p = e.path();
        let m = fs::symlink_metadata(&p).map_err(io)?;
        if m.file_type().is_symlink() {
            if is_inside_local_agent_sessions(root, &p) {
                continue;
            }
            return Err(err(
                "unsupported_account_entry",
                "账号数据含符号链接；停止复制",
            ));
        }
        if m.is_dir() {
            walk(root, &p, out)?
        } else if m.is_file() {
            let mut f = fs::File::open(&p).map_err(io)?;
            let mut h = sha2::Sha256::new();
            let mut b = [0; 65536];
            loop {
                let n = f.read(&mut b).map_err(io)?;
                if n == 0 {
                    break;
                }
                h.update(&b[..n]);
            }
            out.insert(
                p.strip_prefix(root)
                    .map_err(|_| err("unsafe_path", "复制路径越界"))?
                    .to_string_lossy()
                    .into_owned(),
                json!({"size":m.len(),"sha256":hex_digest(h.finalize().as_slice())}),
            );
        } else if {
            use std::os::unix::fs::FileTypeExt;
            m.file_type().is_socket()
        } {
            continue;
        } else {
            return Err(err(
                "unsupported_account_entry",
                "账号数据含特殊文件；停止复制",
            ));
        }
    }
    Ok(())
}
fn copy_dir<O: AccountOs>(s: &Path, t: &Path, os: &mut O, m: &mut CopyMetrics) -> Result<()> {
    let mut m_metrics = CopyMetrics::default();
    copy_dir_rooted(s, s, t, os, &mut m_metrics)?;
    *m = m_metrics;
    Ok(())
}
fn copy_dir_rooted<O: AccountOs>(
    root: &Path,
    s: &Path,
    t: &Path,
    os: &mut O,
    m: &mut CopyMetrics,
) -> Result<()> {
    let sm = fs::symlink_metadata(s).map_err(io)?;
    if sm.file_type().is_symlink() || !sm.is_dir() {
        return Err(err("unsupported_account_entry", "复制源不是普通目录"));
    }
    fs::create_dir(t).map_err(io)?;
    fs::set_permissions(t, fs::Permissions::from_mode(0o700)).map_err(io)?;
    for e in fs::read_dir(s).map_err(io)? {
        let e = e.map_err(io)?;
        let n = e.file_name();
        if should_skip_profile_entry(n.to_string_lossy().as_ref()) {
            continue;
        }
        let a = e.path();
        let b = t.join(&n);
        let x = fs::symlink_metadata(&a).map_err(io)?;
        if x.file_type().is_symlink() {
            if is_inside_local_agent_sessions(root, &a) {
                continue;
            }
            return Err(err(
                "unsupported_account_entry",
                "账号数据含符号链接；停止复制",
            ));
        }
        if x.is_dir() {
            copy_dir_rooted(root, &a, &b, os, m)?
        } else if x.is_file() {
            if os.clone_file(&a, &b)? {
                m.cloned_files += 1
            } else {
                let mut r = fs::File::open(&a).map_err(io)?;
                let mut w = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&b)
                    .map_err(io)?;
                std::io::copy(&mut r, &mut w).map_err(io)?;
                w.flush().map_err(io)?;
                m.copied_files += 1
            }
            fs::set_permissions(
                b,
                fs::Permissions::from_mode(0o600 | (x.permissions().mode() & 0o100)),
            )
            .map_err(io)?
        } else if {
            use std::os::unix::fs::FileTypeExt;
            x.file_type().is_socket()
        } {
            continue;
        } else {
            return Err(err(
                "unsupported_account_entry",
                "账号数据含特殊文件；停止复制",
            ));
        }
    }
    Ok(())
}

fn is_inside_local_agent_sessions(root: &Path, entry: &Path) -> bool {
    entry
        .strip_prefix(root)
        .ok()
        .and_then(|rel| rel.components().next())
        .is_some_and(|c| c.as_os_str() == "local-agent-mode-sessions")
}

pub(crate) fn purge_product_slot_runtime_cache(store: &StateStore, product: &str, slot: &str) {
    purge_product_slot_runtime_cache_preserving_history(store, product, slot);
}

pub(crate) fn purge_product_slot_runtime_cache_preserving_history(
    store: &StateStore,
    product: &str,
    slot: &str,
) {
    let dir = store.paths.base().join("runtime-cache").join(product).join(slot);
    crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &dir);
    if store.guarded(&dir).is_err()
        || !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    {
        return;
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Never delete conversation history (`projects`, `.claude/projects`, `conversations`) during unbind/cache cleanup (§7.3).
        if matches!(name_str.as_ref(), "projects" | "conversations") {
            continue;
        }
        let path = entry.path();
        if name_str == ".claude" && path.is_dir() {
            if let Ok(sub_entries) = fs::read_dir(&path) {
                for sub in sub_entries.flatten() {
                    if sub.file_name().to_string_lossy() == "projects" {
                        continue;
                    }
                    let sp = sub.path();
                    if sp.is_dir() {
                        let _ = fs::remove_dir_all(&sp);
                    } else {
                        let _ = fs::remove_file(&sp);
                    }
                }
            }
            continue;
        }
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Archives any existing Claude CLI `projects/` directory for `slot` under `retired-<tag>`
/// before a distinct new account takes over the reused slot letter (§3.1, §7.3, §8.1).
/// Fails closed if an existing `projects/` directory cannot be safely retired.
pub(crate) fn retire_claude_slot_projects_for_distinct_account(
    store: &StateStore,
    slot: &str,
    archive_tag: &str,
) -> Result<()> {
    let Some(slot_cli) = claude_slot_config_dir(&store.paths.home, slot) else {
        return Ok(());
    };
    crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(store, &slot_cli);
    let proj = slot_cli.join("projects");
    let Ok(meta) = fs::symlink_metadata(&proj) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(err(
            "workspace_retirement_failed",
            &format!("槽位 {slot} 历史会话目录存在非法符号链接，已拒绝复用该资料域"),
        ));
    }
    if !meta.is_dir() {
        return Ok(());
    }
    let safe_tag: String = archive_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(48)
        .collect();
    let suffix = if safe_tag.is_empty() {
        format!("{}", (crate::native::now() * 1000.0) as i64)
    } else {
        format!("{safe_tag}-{}", (crate::native::now() * 1000.0) as i64)
    };
    let retired_dir = store
        .paths
        .home
        .join(".cache/io.darwin.webcache/claude-retired-history")
        .join(format!("{slot}-{suffix}"))
        .join("projects");
    if !move_entry_replacing_nosymlink(&proj, &retired_dir) {
        return Err(err(
            "workspace_retirement_failed",
            &format!("无法将槽位 {slot} 的旧账号历史会话迁移至保留目录，已拒绝覆盖复用"),
        ));
    }
    Ok(())
}

pub(crate) fn move_entry_replacing_nosymlink(src: &Path, dst: &Path) -> bool {
    let Ok(src_meta) = fs::symlink_metadata(src) else {
        return false;
    };
    if src_meta.file_type().is_symlink() {
        return false;
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if dst_meta.file_type().is_symlink() {
            let _ = fs::remove_file(dst);
        } else if dst_meta.is_dir() {
            let _ = fs::remove_dir_all(dst);
        } else {
            let _ = fs::remove_file(dst);
        }
    }
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::rename(src, dst).is_ok()
}

fn clone_tree_best_effort_readonly(src: &Path, dst: &Path) {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if fs::create_dir_all(dst).is_err() {
            return;
        }
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
        let Ok(entries) = fs::read_dir(src) else {
            return;
        };
        for entry in entries.flatten() {
            clone_tree_best_effort_readonly(&entry.path(), &dst.join(entry.file_name()));
        }
    } else if meta.is_file() {
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if !clone_regular_file(src, dst).unwrap_or(false) {
            let _ = fs::copy(src, dst);
        }
        let mode = 0o600 | (meta.permissions().mode() & 0o100);
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode));
    }
}

fn claude_external_macos_cache_targets(store: &StateStore) -> [(&'static str, PathBuf); 3] {
    let http_root = store.paths.home.join("Library/HTTPStorages");
    let caches_root = store.paths.home.join("Library/Caches");
    [
        ("http_dir", http_root.join("com.anthropic.claudefordesktop")),
        (
            "http_cookies",
            http_root.join("com.anthropic.claudefordesktop.binarycookies"),
        ),
        // Isolate NSURLCache (`Cache.db` / `fsCachedData`) per slot while strictly leaving
        // sibling `com.anthropic.claudefordesktop.ShipIt` updater state untouched.
        ("nsurl_cache", caches_root.join("com.anthropic.claudefordesktop")),
    ]
}

fn stash_claude_runtime_caches_by_rename(
    store: &StateStore,
    profile_dir: &Path,
    cache_bucket: &Path,
    include_macos_ext: bool,
) {
    if store.guarded(cache_bucket).is_err() {
        return;
    }
    let profile_bucket = cache_bucket.join("profile");
    if fs::symlink_metadata(&profile_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        let _ = fs::remove_dir_all(&profile_bucket);
    }
    let _ = store.private_dir(&profile_bucket);

    if let Ok(entries) = fs::read_dir(profile_dir) {
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let src = entry.path();
            if is_per_slot_runtime_cache_name(&name) {
                let _ = move_entry_replacing_nosymlink(&src, &profile_bucket.join(&name));
            } else if name == "Partitions"
                && fs::symlink_metadata(&src)
                    .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                if let Ok(parts) = fs::read_dir(&src) {
                    for part in parts.flatten() {
                        let part_path = part.path();
                        if !fs::symlink_metadata(&part_path)
                            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                        {
                            continue;
                        }
                        let Ok(part_name) = part.file_name().into_string() else {
                            continue;
                        };
                        if let Ok(children) = fs::read_dir(&part_path) {
                            for child in children.flatten() {
                                let Ok(cname) = child.file_name().into_string() else {
                                    continue;
                                };
                                if is_per_slot_runtime_cache_name(&cname) {
                                    let dst = profile_bucket
                                        .join("Partitions")
                                        .join(&part_name)
                                        .join(&cname);
                                    let _ = move_entry_replacing_nosymlink(&child.path(), &dst);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if include_macos_ext {
        let ext_bucket = cache_bucket.join("_macos_ext");
        if fs::symlink_metadata(&ext_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            let _ = fs::remove_dir_all(&ext_bucket);
        }
        let _ = store.private_dir(&ext_bucket);
        for (tag, live_target) in claude_external_macos_cache_targets(store) {
            if store.guarded(&live_target).is_ok() && live_target.exists() {
                let _ = move_entry_replacing_nosymlink(&live_target, &ext_bucket.join(tag));
            }
        }
    }
}

fn restore_claude_runtime_caches_by_rename(
    store: &StateStore,
    cache_bucket: &Path,
    target_profile_dir: &Path,
    restore_macos_ext: bool,
) {
    if restore_macos_ext {
        purge_claude_external_http_storages(store);
    }
    if store.guarded(cache_bucket).is_err() {
        return;
    }
    let profile_bucket = cache_bucket.join("profile");
    if fs::symlink_metadata(&profile_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        if let Ok(entries) = fs::read_dir(&profile_bucket) {
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let src = entry.path();
                if name == "Partitions"
                    && fs::symlink_metadata(&src)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                {
                    if let Ok(parts) = fs::read_dir(&src) {
                        for part in parts.flatten() {
                            let part_path = part.path();
                            if !fs::symlink_metadata(&part_path)
                                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                            {
                                continue;
                            }
                            let Ok(part_name) = part.file_name().into_string() else {
                                continue;
                            };
                            if let Ok(children) = fs::read_dir(&part_path) {
                                for child in children.flatten() {
                                    let Ok(cname) = child.file_name().into_string() else {
                                        continue;
                                    };
                                    let dst = target_profile_dir
                                        .join("Partitions")
                                        .join(&part_name)
                                        .join(&cname);
                                    let _ = move_entry_replacing_nosymlink(&child.path(), &dst);
                                }
                            }
                        }
                    }
                } else if is_per_slot_runtime_cache_name(&name) {
                    let _ = move_entry_replacing_nosymlink(&src, &target_profile_dir.join(&name));
                }
            }
        }
    }

    if restore_macos_ext {
        let ext_bucket = cache_bucket.join("_macos_ext");
        if fs::symlink_metadata(&ext_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            for (tag, live_target) in claude_external_macos_cache_targets(store) {
                let stashed = ext_bucket.join(tag);
                if store.guarded(&live_target).is_ok() && stashed.exists() {
                    let _ = move_entry_replacing_nosymlink(&stashed, &live_target);
                }
            }
        }
    }
}

fn clone_claude_profile_runtime_caches_readonly(
    store: &StateStore,
    source_profile_dir: &Path,
    cache_bucket: &Path,
) {
    if store.guarded(cache_bucket).is_err() || store.guarded(source_profile_dir).is_err() {
        return;
    }
    let profile_bucket = cache_bucket.join("profile");
    if fs::symlink_metadata(&profile_bucket).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        let _ = fs::remove_dir_all(&profile_bucket);
    }
    if store.private_dir(&profile_bucket).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(source_profile_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let src = entry.path();
        if is_per_slot_runtime_cache_name(&name) {
            clone_tree_best_effort_readonly(&src, &profile_bucket.join(&name));
        } else if name == "Partitions"
            && fs::symlink_metadata(&src)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            if let Ok(parts) = fs::read_dir(&src) {
                for part in parts.flatten() {
                    let part_path = part.path();
                    if !fs::symlink_metadata(&part_path)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                    {
                        continue;
                    }
                    let Ok(part_name) = part.file_name().into_string() else {
                        continue;
                    };
                    if let Ok(children) = fs::read_dir(&part_path) {
                        for child in children.flatten() {
                            let Ok(cname) = child.file_name().into_string() else {
                                continue;
                            };
                            if is_per_slot_runtime_cache_name(&cname) {
                                let dst = profile_bucket
                                    .join("Partitions")
                                    .join(&part_name)
                                    .join(&cname);
                                clone_tree_best_effort_readonly(&child.path(), &dst);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn purge_claude_external_http_storages(store: &StateStore) {
    for (_, target) in claude_external_macos_cache_targets(store) {
        let Ok(meta) = fs::symlink_metadata(&target) else {
            continue;
        };
        if meta.file_type().is_symlink() || store.guarded(&target).is_err() {
            continue;
        };
        if meta.is_dir() {
            let _ = fs::remove_dir_all(&target);
        } else {
            let _ = fs::remove_file(&target);
        }
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 15) as usize] as char);
    }
    text
}

/// Real live-credential identity observer for `UnifiedSlotEngine` (R36, R38, R39).
/// Reads actual `active` Claude profile credentials on disk rather than trusting `state.json` slot markers alone.
pub(crate) fn observe_live_claude_identity_for_engine(
    store: &StateStore,
) -> crate::account_engine::LiveAccountObservation {
    struct NoopClaudeOs;
    impl AccountOs for NoopClaudeOs {
        fn claude_version(&mut self) -> Result<Option<String>> {
            Ok(None)
        }
        fn quit_claude(&mut self) -> Result<()> {
            Err(err("read_only", "只读身份核验"))
        }
        fn claude_running(&mut self) -> Result<bool> {
            Ok(false)
        }
        fn launch_claude(&mut self) -> Result<()> {
            Err(err("read_only", "只读身份核验"))
        }
        fn preflight(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let active_dir = store.paths.active();
    if !active_dir.is_dir() {
        return crate::account_engine::LiveAccountObservation::SignedOut;
    }
    let reading = inspect_claude_profile(store, &active_dir);
    if reading.login_state == "logged_in" {
        let acc_store = AccountStore::new(store.clone(), NoopClaudeOs);
        let matched_slot = acc_store
            .find_matching_stored_slot(&reading, None)
            .map(str::to_owned);
        let matched_archive_id = matched_slot.as_deref().and_then(|sl| {
            crate::account_engine::UnifiedSlotEngine::lookup_committed_archive_slot_readonly(
                store, "claude", sl,
            )
            .ok()
            .flatten()
            .filter(|entry| is_same_account_identity(
                entry.account_uid.as_deref(), entry.email.as_deref(),
                reading.account_uuid.as_deref(), reading.email.as_deref(),
            ))
            .map(|e| e.archive_id)
        });
        let Some(identity) = reading.account_uuid.or(reading.email) else {
            return crate::account_engine::LiveAccountObservation::Unreadable {
                reason: "claude_live_account_identity_missing".into(),
            };
        };
        let identity = crate::storage::sha256(identity.as_bytes());
        return crate::account_engine::LiveAccountObservation::SignedIn {
            identity,
            matched_slot,
            matched_archive_id,
        };
    }
    if matches!(reading.login_state, "logged_out" | "uninitialized") {
        return crate::account_engine::LiveAccountObservation::SignedOut;
    }
    let has_files = fs::read_dir(&active_dir)
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    if has_files {
        crate::account_engine::LiveAccountObservation::Unreadable {
            reason: format!("claude_active_profile_{}", reading.login_state),
        }
    } else {
        crate::account_engine::LiveAccountObservation::SignedOut
    }
}

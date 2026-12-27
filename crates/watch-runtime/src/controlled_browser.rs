//! Controlled isolated Chromium browser launcher (`watch-engine browser-launch`).
//!
//! Launches a verified local Chromium browser (`Google Chrome`, `Microsoft Edge`,
//! or `Brave Browser`) strictly inside the `nono` Seatbelt network sandbox,
//! routing 100% of browser traffic through `LocalTunnelEnforcer` and isolating
//! cookies/storage per `(product, slot)` under `~/.cache/io.darwin.webcache/<ns>/slot-<hmac16>`
//! without touching the user's personal host browser profile.

use crate::{
    audit_store::{AuditOptions, AuditStore, AuditSystem},
    channel_enforcer::registered_production_enforcer,
    config_store::{guard_policy_digest, policy_digest, ConfigStore},
    events::{EventFields, EventStore},
    managed_entry::DesktopManagedEntrySpec,
    managed_vpn,
    network_client::{NetworkClient, Transport},
    receipt_store::ReceiptStore,
    region_catalog::load_system_catalog,
    sandbox_launch,
    services::ServiceSystem,
    session_store::SessionStore,
    slot_passport_store::verify_launch_slot_passport_gate,
    storage::StateStore,
    target_discovery::select_controlled_browser,
};
use agent_watch_core::{
    channel::{BoundProcessToken, PolicyVersion},
    config::Config,
    controlled_launch::{
        loader_startup_input, ControlledLaunchRequest, ManagedInstanceState,
        ManagedLaunchInstance, ProxyAdaptationKind,
    },
    error::{CoreError, Result},
    processes::{LaunchTarget, ProcessRole},
    session::{self, Phase},
    vpn::VpnObservation,
    vpn_profile::VpnSourceMode,
};
use agent_watch_system::{inspect_process_identity, list_descendant_pids};
use ring::hmac;
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SLOT_KEY_LEN: usize = 32;

#[derive(Debug, Clone, Copy)]
struct ProductBrowserSpec {
    product: &'static str,
    family: &'static str,
    webcache_ns: &'static str,
    rep_target: LaunchTarget,
    default_url: &'static str,
}

fn resolve_product_spec(product: &str) -> Result<ProductBrowserSpec> {
    match product.trim() {
        "claude" => Ok(ProductBrowserSpec {
            product: "claude",
            family: "claude",
            webcache_ns: "claude",
            rep_target: LaunchTarget::ClaudeDesktop,
            default_url: "https://claude.ai",
        }),
        "chatgpt" => Ok(ProductBrowserSpec {
            product: "chatgpt",
            family: "openai",
            webcache_ns: "openai",
            rep_target: LaunchTarget::ChatgptDesktop,
            default_url: "https://chatgpt.com",
        }),
        "antigravity" => Ok(ProductBrowserSpec {
            product: "antigravity",
            family: "antigravity",
            webcache_ns: "antigravity",
            rep_target: LaunchTarget::AntigravityDesktop,
            default_url: "https://accounts.google.com",
        }),
        _ => Err(CoreError::new(
            "invalid_product",
            "受控浏览器产品参数须为 claude、chatgpt 或 antigravity",
        )),
    }
}

pub fn normalize_browser_slot(slot: &str) -> Result<&'static str> {
    match slot.trim() {
        "A" | "a" => Ok("A"),
        "B" | "b" => Ok("B"),
        "C" | "c" => Ok("C"),
        "D" | "d" => Ok("D"),
        _ => Err(CoreError::new(
            "invalid_slot",
            "受控浏览器槽位参数须为 A、B、C 或 D",
        )),
    }
}

pub fn normalize_browser_slot_for_ns(webcache_ns: &str, slot: &str) -> Result<String> {
    if webcache_ns == "antigravity" {
        let trimmed = slot.trim();
        if (1..=2).contains(&trimmed.len()) && trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return Ok(trimmed.to_ascii_uppercase());
        }
        return Err(CoreError::new(
            "invalid_slot",
            "Antigravity 受控浏览器槽位参数须为有效字母槽位（A–Z）",
        ));
    }
    normalize_browser_slot(slot).map(str::to_owned)
}

pub fn validate_browser_https_url(url_override: Option<&str>, default_url: &str) -> Result<String> {
    let raw = match url_override {
        Some(v) => v.trim(),
        None => default_url,
    };
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CoreError::new(
            "invalid_browser_url",
            "受控浏览器目标 URL 格式无效或长度超限",
        ));
    }
    let parsed = url::Url::parse(raw).map_err(|_| {
        CoreError::new("invalid_browser_url", "受控浏览器仅允许有效的 https:// URL")
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(CoreError::new(
            "invalid_browser_url",
            "受控浏览器仅允许不含内联凭据的 https:// URL",
        ));
    }
    Ok(parsed.to_string())
}

fn load_or_init_slot_hmac_key(storage: &StateStore) -> Result<[u8; SLOT_KEY_LEN]> {
    let state_dir = storage.paths.watch().join("state");
    storage.private_dir(&state_dir)?;
    let key_path = state_dir.join("webcache-slot-key.bin");
    if let Some(bytes) = storage.read_bytes(&key_path, 64)? {
        if bytes.len() == SLOT_KEY_LEN {
            let mut arr = [0u8; SLOT_KEY_LEN];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }
    let mut fresh = [0u8; SLOT_KEY_LEN];
    getrandom::fill(&mut fresh)
        .map_err(|_| CoreError::new("slot_rng_failed", "生成槽位容器隔离密钥失败"))?;
    storage.atomic_bytes(&key_path, &fresh, 0o600)?;
    Ok(fresh)
}

pub fn slot_profile_dir_path(
    storage: &StateStore,
    webcache_ns: &str,
    slot: &str,
) -> Result<PathBuf> {
    if !matches!(webcache_ns, "claude" | "openai" | "antigravity") {
        return Err(CoreError::new("invalid_product", "未知受控浏览器容器命名空间"));
    }
    let norm_slot = normalize_browser_slot_for_ns(webcache_ns, slot)?;
    let secret = load_or_init_slot_hmac_key(storage)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let msg = format!("io.darwin.webcache.slot.v1:{webcache_ns}:{norm_slot}");
    let tag = hmac::sign(&key, msg.as_bytes());
    let hex16: String = tag.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect();
    Ok(storage
        .paths
        .home
        .join(".cache/io.darwin.webcache")
        .join(webcache_ns)
        .join(format!("slot-{hex16}")))
}

pub fn slot_profile_dir_for_home(home: &Path, webcache_ns: &str, slot: &str) -> Option<PathBuf> {
    let paths = crate::storage::Paths::new(home).ok()?;
    let storage = StateStore::new(paths);
    slot_profile_dir_path(&storage, webcache_ns, slot).ok()
}

pub fn existing_slot_profile_dir_path(
    home: &Path,
    webcache_ns: &str,
    slot: &str,
) -> Option<PathBuf> {
    if !matches!(webcache_ns, "claude" | "openai" | "antigravity") {
        return None;
    }
    let norm_slot = normalize_browser_slot_for_ns(webcache_ns, slot).ok()?;
    let paths = crate::storage::Paths::new(home).ok()?;
    let storage = StateStore::new(paths);
    let key_path = storage.paths.watch().join("state/webcache-slot-key.bin");
    if !key_path.is_file() {
        return None;
    }
    let bytes = storage.read_bytes(&key_path, 64).ok()??;
    if bytes.len() != SLOT_KEY_LEN {
        return None;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
    let msg = format!("io.darwin.webcache.slot.v1:{webcache_ns}:{norm_slot}");
    let tag = hmac::sign(&key, msg.as_bytes());
    let hex16: String = tag.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect();
    Some(
        home.join(".cache/io.darwin.webcache")
            .join(webcache_ns)
            .join(format!("slot-{hex16}")),
    )
}

fn slot_browser_is_currently_running(storage: &StateStore, webcache_ns: &str, norm_slot: &str) -> bool {
    let entry_id = format!(
        "io.local.watchpanel.entry.{webcache_ns}-browser-slot-{}",
        norm_slot.to_ascii_lowercase()
    );
    let path = storage
        .paths
        .watch()
        .join("state/managed-launch-instances.json");
    let Ok(raw) = storage.read_json(&path, Value::Null) else {
        return false;
    };
    let Some(rows) = raw.as_array() else {
        return false;
    };
    for row in rows {
        let Ok(inst) = serde_json::from_value::<ManagedLaunchInstance>(row.clone()) else {
            continue;
        };
        if inst.entry_id != entry_id
            || matches!(
                inst.state,
                ManagedInstanceState::Exited | ManagedInstanceState::Failed
            )
        {
            continue;
        }
        if let Some(live) = inspect_process_identity(inst.pid) {
            if live.uid == inst.uid
                && live.start_seconds == inst.start_seconds
                && live.start_microseconds == inst.start_microseconds
            {
                return true;
            }
        }
    }
    false
}

/// Scrubs and removes the isolated controlled-browser profile directory for an
/// unbound or overwritten slot whenever no live controlled browser is actively using it,
/// without creating key files if never initialized.
pub fn purge_slot_browser_profile(storage: &StateStore, product: &str, slot: &str) {
    if !storage
        .paths
        .watch()
        .join("state/webcache-slot-key.bin")
        .is_file()
    {
        return;
    }
    let Ok(spec) = resolve_product_spec(product) else {
        return;
    };
    let Ok(norm_slot) = normalize_browser_slot_for_ns(spec.webcache_ns, slot) else {
        return;
    };
    if slot_browser_is_currently_running(storage, spec.webcache_ns, &norm_slot) {
        return;
    }
    let Ok(dir) = slot_profile_dir_path(storage, spec.webcache_ns, &norm_slot) else {
        return;
    };
    if storage.guarded(&dir).is_ok()
        && fs::symlink_metadata(&dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        crate::encrypted_vault::scrub_and_remove_tree(&dir);
    }
}

pub fn prepare_slot_profile_dir(
    storage: &StateStore,
    webcache_ns: &str,
    slot: &str,
) -> Result<PathBuf> {
    let profile_dir = slot_profile_dir_path(storage, webcache_ns, slot)?;
    let cache_parent = storage.paths.home.join(".cache");
    if !cache_parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .create_0700(&cache_parent)?;
    }
    let webcache_root = cache_parent.join("io.darwin.webcache");
    let ns_dir = webcache_root.join(webcache_ns);
    for dir in [&webcache_root, &ns_dir, &profile_dir] {
        ensure_private_dir_0700(dir)?;
    }
    let canon = fs::canonicalize(&profile_dir).unwrap_or(profile_dir);
    let s = canon.to_str().ok_or_else(|| {
        CoreError::new("invalid_profile_dir", "受控浏览器隔离目录路径编码无效")
    })?;
    if !s.starts_with('/') || s.chars().any(char::is_control) || s.contains(['"', '\\']) {
        return Err(CoreError::new(
            "invalid_profile_dir",
            "受控浏览器隔离目录包含非法字符",
        ));
    }
    Ok(canon)
}

trait DirBuilder0700Ext {
    fn create_0700(&mut self, path: &Path) -> Result<()>;
}

impl DirBuilder0700Ext for fs::DirBuilder {
    fn create_0700(&mut self, path: &Path) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        self.mode(0o700)
            .create(path)
            .map_err(|_| CoreError::new("profile_dir_create_failed", "无法创建受控浏览器隔离目录"))
    }
}

fn ensure_private_dir_0700(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CoreError::new(
                "unsafe_profile_dir",
                "受控浏览器隔离目录不能是符号链接或普通文件",
            ));
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| CoreError::new("profile_dir_create_failed", "无法创建受控浏览器隔离目录"))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn cleanup_stale_chromium_singleton_locks(profile_dir: &Path) {
    for name in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
        let candidate = profile_dir.join(name);
        if fs::symlink_metadata(&candidate).is_ok() {
            let _ = fs::remove_file(&candidate);
        }
    }
}

pub(crate) struct SeatbeltLaunchContext {
    pub(crate) launcher_bin: PathBuf,
    pub(crate) registration_socket: PathBuf,
    pub(crate) gateway_endpoint: String,
    pub(crate) executor_boot_id: String,
    pub(crate) policy_version: PolicyVersion,
    pub(crate) vpn_epoch: Option<agent_watch_core::vpn::VpnEpoch>,
}

fn resolve_sandbox_launcher_binary(storage: &StateStore) -> Result<PathBuf> {
    if let Some(override_bin) = std::env::var_os("CW_SANDBOX_LAUNCHER_BIN") {
        let p = PathBuf::from(override_bin);
        if let Ok(m) = fs::symlink_metadata(&p) {
            if p.is_absolute() && m.is_file() && !m.file_type().is_symlink() {
                return Ok(p);
            }
        }
    }
    let mut candidates = vec![storage.paths.watch().join("runtime/watch-sandbox-launcher")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("watch-sandbox-launcher"));
        }
    }
    for candidate in candidates {
        if let Ok(m) = fs::symlink_metadata(&candidate) {
            if candidate.is_absolute() && m.is_file() && !m.file_type().is_symlink() {
                return Ok(candidate);
            }
        }
    }
    Err(CoreError::new(
        "sandbox_launcher_missing",
        "缺少 watch-sandbox-launcher 受控沙箱启动组件",
    ))
}

pub(crate) fn resolve_seatbelt_context(
    storage: &StateStore,
    config: &Config,
) -> Result<SeatbeltLaunchContext> {
    if config.requires_backend_migration_setup() || !config.effective_network_backend().is_sandbox()
    {
        return Err(CoreError::new(
            "legacy_config_migration_required",
            "旧网络配置须先迁移为 Seatbelt，不能绕过受控入口启动浏览器",
        ));
    }
    let launcher_bin = resolve_sandbox_launcher_binary(storage)?;
    let rt = sandbox_launch::read_runtime_state(storage)?;
    if rt.is_null() {
        return Err(CoreError::new(
            "seatbelt_daemon_unavailable",
            "Seatbelt 监管后台尚未就绪，拒绝绕过沙箱直接启动浏览器",
        ));
    }
    if rt["sandbox_ready"] != Value::Bool(true) {
        return Err(CoreError::new(
            "seatbelt_identity_gate_blocked",
            "Seatbelt 生产身份门禁未通过，拒绝启用沙箱启动浏览器",
        ));
    }
    let gateway_endpoint = rt["gateway_endpoint"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CoreError::new("seatbelt_gateway_unavailable", "Seatbelt 受控网关地址未就绪"))?
        .to_string();
    let registration_socket = rt["registration_socket"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            CoreError::new(
                "seatbelt_registration_socket_unavailable",
                "Seatbelt 注册通道地址未就绪",
            )
        })?;
    let executor_boot_id = rt["executor_boot_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            CoreError::new("seatbelt_boot_id_unavailable", "Seatbelt 执行器 boot_id 未就绪")
        })?
        .to_string();
    let policy_version = PolicyVersion {
        policy_digest: policy_digest(&config.value()?)?,
        guard_policy_digest: guard_policy_digest(config)?,
    };
    let obs_path = storage.paths.base().join("vpn-observation.json");
    let vpn_epoch = storage
        .read_json(&obs_path, Value::Null)
        .ok()
        .and_then(|v| serde_json::from_value::<VpnObservation>(v).ok())
        .filter(|obs| obs.is_fresh(crate::native::now()) && obs.epoch.is_valid())
        .map(|obs| obs.epoch);
    Ok(SeatbeltLaunchContext {
        launcher_bin,
        registration_socket,
        gateway_endpoint,
        executor_boot_id,
        policy_version,
        vpn_epoch,
    })
}

pub(crate) fn sample_launch_egress<T: Transport>(
    storage: &StateStore,
    network: &NetworkClient<T>,
    config: &Config,
    audit: &Value,
    family: &str,
    now: f64,
) -> Value {
    if let Some(enforcer) = registered_production_enforcer(&storage.paths.watch()) {
        let context_id = audit["context_id"].as_str().unwrap_or("");
        if let Ok((receipt, evidence)) =
            enforcer.probe_via_controlled_diagnostic_channel(family, context_id, now, |ep| {
                let r = network.fast_egress_via(Some(ep));
                r.data.ok_or_else(|| CoreError::new("egress_probe_failed", "受控通道出口探测失败"))
            })
        {
            let mut data = receipt;
            data["via_controlled_path"] = json!(evidence.via_controlled_path);
            data["family"] = json!(evidence.family);
            data["upstream_endpoint"] = json!(evidence.upstream_endpoint);
            data["context_id"] = json!(evidence.context_id);
            data["policy_version"] = json!(evidence.policy_version);
            data["observed_at"] = json!(evidence.observed_at);
            data["backend"] = json!(evidence.backend);
            data["vpn_epoch"] = json!(evidence.vpn_epoch);
            data["executor_boot_id"] = json!(evidence.executor_boot_id);
            return data;
        }
    }

    let is_managed_mode = config.effective_vpn_source_mode() == VpnSourceMode::Managed;
    let resolved_proxy = if is_managed_mode {
        managed_vpn::active_upstream_endpoint(storage)
    } else {
        audit
            .pointer("/display_facts/local/verified_proxy_url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                (!config.proxy_url.trim().is_empty()).then(|| config.proxy_url.trim().to_string())
            })
    };

    if let Some(ref proxy) = resolved_proxy {
        let receipt = network.fast_egress_via(Some(proxy.as_str()));
        if let Some(mut data) = receipt.data {
            data["via_controlled_path"] = json!(false);
            data["upstream_endpoint"] = json!(proxy);
            return data;
        }
    }
    if is_managed_mode {
        return json!({
            "state": "unknown",
            "error": "managed_vpn_inactive",
            "observed_at": now,
            "via_controlled_path": false,
            "source": "managed-vpn（未启动，已拒绝本机直连回退）"
        });
    }

    let receipt = network.fast_egress();
    let mut data = receipt.data.unwrap_or_else(|| {
        json!({
            "state": "unknown",
            "error": receipt.error,
            "observed_at": now,
            "source": "Cloudflare trace（直连未受控）"
        })
    });
    data["via_controlled_path"] = json!(false);
    data
}

fn find_live_slot_browser_token(
    storage: &StateStore,
    entry_id: &str,
    expected_exe: &Path,
) -> Option<BoundProcessToken> {
    let path = storage
        .paths
        .watch()
        .join("state/managed-launch-instances.json");
    let raw = storage.read_json(&path, Value::Null).ok()?;
    let rows = raw.as_array()?;
    let canon_expected = fs::canonicalize(expected_exe)
        .unwrap_or_else(|_| expected_exe.to_path_buf())
        .to_string_lossy()
        .into_owned();
    for row in rows {
        let Ok(inst) = serde_json::from_value::<ManagedLaunchInstance>(row.clone()) else {
            continue;
        };
        if inst.entry_id != entry_id
            || matches!(
                inst.state,
                ManagedInstanceState::Exited | ManagedInstanceState::Failed
            )
        {
            continue;
        }
        let Some(live) = inspect_process_identity(inst.pid) else {
            continue;
        };
        let canon_live = fs::canonicalize(&live.executable_path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or(live.executable_path);
        if live.uid == inst.uid
            && live.start_seconds == inst.start_seconds
            && live.start_microseconds == inst.start_microseconds
            && canon_live == canon_expected
        {
            return Some(
                BoundProcessToken::with_system_identity(
                    live.pid,
                    live.uid,
                    live.start_seconds,
                    live.start_microseconds,
                    ProcessRole::DesktopMain,
                )
                .with_audit_token(live.audit_token),
            );
        }
    }
    None
}

fn collect_browser_tree_tokens(
    main_pid: u32,
    canon_browser_exe: &str,
    bundle_root: &Path,
) -> Option<Vec<BoundProcessToken>> {
    let main_id = inspect_process_identity(main_pid)?;
    let canon_main = fs::canonicalize(&main_id.executable_path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| main_id.executable_path.clone());
    if canon_main != canon_browser_exe {
        return None;
    }
    let mut tokens = vec![BoundProcessToken::with_system_identity(
        main_id.pid,
        main_id.uid,
        main_id.start_seconds,
        main_id.start_microseconds,
        ProcessRole::DesktopMain,
    )
    .with_audit_token(main_id.audit_token)];

    let canon_bundle = fs::canonicalize(bundle_root).unwrap_or_else(|_| bundle_root.to_path_buf());
    for child_pid in list_descendant_pids(&[main_pid], main_id.uid) {
        let Some(ck) = inspect_process_identity(child_pid) else {
            continue;
        };
        if ck.uid != main_id.uid {
            continue;
        }
        let canon_child = fs::canonicalize(&ck.executable_path)
            .unwrap_or_else(|_| PathBuf::from(&ck.executable_path));
        if canon_child.starts_with(&canon_bundle) {
            tokens.push(
                BoundProcessToken::with_system_identity(
                    ck.pid,
                    ck.uid,
                    ck.start_seconds,
                    ck.start_microseconds,
                    ProcessRole::Child,
                )
                .with_audit_token(ck.audit_token),
            );
        }
    }
    Some(tokens)
}

pub(crate) fn bind_or_begin_browser_session(
    storage: &StateStore,
    family: &'static str,
    receipts: &ReceiptStore,
    audit: &Value,
    egress: &Value,
    browser_tokens: &[BoundProcessToken],
    now: f64,
) -> Result<()> {
    let sessions = SessionStore::for_family(storage.clone(), family);
    {
        let locked = sessions.lock()?;
        if let Some(mut existing) = locked.load(now)? {
            let same_context = existing.state == Phase::Active
                && existing.context_id == audit["context_id"].as_str().unwrap_or("")
                && existing.baseline.ip == egress["ip"].as_str().unwrap_or("");
            if same_context {
                let mut merged = SessionStore::channel_processes(&existing)?.unwrap_or_default();
                if merged.is_empty() {
                    if let Ok(desktops) = existing.desktop_members() {
                        for d in desktops {
                            if let Some(live) = inspect_process_identity(d.pid) {
                                if live.start_seconds == d.start_seconds
                                    && live.start_microseconds == d.start_microseconds
                                {
                                    merged.push(
                                        BoundProcessToken::with_system_identity(
                                            live.pid,
                                            live.uid,
                                            live.start_seconds,
                                            live.start_microseconds,
                                            ProcessRole::DesktopMain,
                                        )
                                        .with_audit_token(live.audit_token),
                                    );
                                }
                            }
                        }
                    }
                }
                for tok in browser_tokens {
                    if !merged.iter().any(|m| m.same_verified_kernel_identity(tok)) {
                        merged.push(tok.clone());
                    }
                }
                existing
                    .extra
                    .insert("channel_processes_v1".into(), json!(merged));
                existing.desktop = None;
                existing.launcher = None;
                for key in [
                    session::GROUP_KEY,
                    session::GROUP_RECHECK_KEY,
                    session::GROUP_CONTINUITY_KEY,
                    crate::session_store::PREARMED_LAUNCH_AT_KEY,
                ] {
                    existing.extra.remove(key);
                }
                locked.persist_recovery(&existing)?;
                return Ok(());
            }
        }
    }
    let _ = sessions.begin_channel_verified(receipts, audit, egress, browser_tokens, now)?;
    Ok(())
}

/// Full preflight-gated, Seatbelt-isolated per-slot Chromium browser launch.
pub fn launch_controlled_browser<T, S>(
    storage: &StateStore,
    system: &mut S,
    network: &NetworkClient<T>,
    product: &str,
    slot: &str,
    url_override: Option<&str>,
) -> Result<Value>
where
    T: Transport,
    S: AuditSystem + ServiceSystem,
{
    let spec = resolve_product_spec(product)?;
    let norm_slot_owned = normalize_browser_slot_for_ns(spec.webcache_ns, slot)?;
    let norm_slot = norm_slot_owned.as_str();
    let target_url = validate_browser_https_url(url_override, spec.default_url)?;

    let _operation = storage.lock("operation", None)?;
    let _launch = storage.lock("launch", None)?;

    if !ServiceSystem::backend_healthy(system) {
        return Err(CoreError::new(
            "backend_unhealthy",
            "采集后台未有效运行，拒绝启动受控浏览器",
        ));
    }

    let config = (ConfigStore {
        storage: storage.clone(),
    })
    .load()?;
    let ctx = resolve_seatbelt_context(storage, &config)?;
    let browser = select_controlled_browser(&storage.paths.home)?;

    crate::setup_progress::emit(crate::setup_progress::Phase::CollectEvidence);
    let audit = AuditStore::new(storage.clone()).collect_target(
        system,
        &load_system_catalog(),
        spec.rep_target,
        AuditOptions {
            online: true,
            persist: true,
            launch: true,
        },
    )?;
    let now = AuditSystem::now(system);
    let egress = sample_launch_egress(storage, network, &config, &audit, spec.family, now);
    let receipts = ReceiptStore {
        storage: storage.clone(),
    };
    let risk = receipts.session_risk(
        audit["context_id"].as_str().unwrap_or(""),
        egress["ip"].as_str(),
        now,
    );
    crate::setup_progress::emit(crate::setup_progress::Phase::VerifyLaunchConditions);
    session::verify_launch(&audit, &egress, &risk, now, spec.rep_target)?;
    verify_launch_slot_passport_gate(storage, spec.rep_target, Some(norm_slot), &audit, &egress)?;
    if !ServiceSystem::backend_healthy(system) {
        return Err(CoreError::new(
            "launcher_context_changed",
            "预检期间后台健康状态发生变化，未启动受控浏览器",
        ));
    }

    let entry_id = format!(
        "io.local.watchpanel.entry.{}-browser-slot-{}",
        spec.webcache_ns,
        norm_slot.to_ascii_lowercase()
    );
    let profile_dir = prepare_slot_profile_dir(storage, spec.webcache_ns, norm_slot)?;
    let profile_dir_str = profile_dir.to_string_lossy().into_owned();

    if let Some(live_token) = find_live_slot_browser_token(storage, &entry_id, &browser.executable)
    {
        let canon_exe = fs::canonicalize(&browser.executable)
            .unwrap_or_else(|_| browser.executable.clone())
            .to_string_lossy()
            .into_owned();
        let tree_tokens =
            collect_browser_tree_tokens(live_token.pid, &canon_exe, &browser.bundle_path)
                .unwrap_or_else(|| vec![live_token.clone()]);
        bind_or_begin_browser_session(
            storage,
            spec.family,
            &receipts,
            &audit,
            &egress,
            &tree_tokens,
            AuditSystem::now(system),
        )?;
        crate::native::notify_channel_update();
        return Ok(json!({
            "status": "ok",
            "product": spec.product,
            "family": spec.family,
            "slot": norm_slot,
            "browser": browser.app_name,
            "bundle_id": browser.bundle_id,
            "pid": live_token.pid,
            "url": target_url,
            "already_running": true,
            "message": format!(
                "槽位 {} 的受控隔离浏览器（{}，PID {}）已在运行并处于受控网关保护下。",
                norm_slot, browser.app_name, live_token.pid
            ),
        }));
    }

    cleanup_stale_chromium_singleton_locks(&profile_dir);
    crate::browser_geolocation::enforce_chromium_profile_geolocation_disabled(&profile_dir)?;

    let mut deny_candidates: Vec<PathBuf> = Vec::with_capacity(24);
    for sib_slot in agent_watch_core::account::ACCOUNT_SLOTS {
        if sib_slot != norm_slot {
            deny_candidates.push(slot_profile_dir_path(storage, spec.webcache_ns, sib_slot)?);
        }
    }
    let ns_dir = storage
        .paths
        .home
        .join(".cache/io.darwin.webcache")
        .join(spec.webcache_ns);
    if let Ok(entries) = fs::read_dir(&ns_dir) {
        let active_dir_name = format!("slot-{}", norm_slot.to_ascii_lowercase());
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();
            if fname_str.starts_with("slot-") && fname_str != active_dir_name {
                let p = entry.path();
                if !deny_candidates.contains(&p) {
                    deny_candidates.push(p);
                }
            }
        }
    }
    deny_candidates.extend([
        storage
            .paths
            .home
            .join("Library/Application Support/Google/Chrome"),
        storage
            .paths
            .home
            .join("Library/Application Support/Microsoft Edge"),
        storage
            .paths
            .home
            .join("Library/Application Support/BraveSoftware"),
        storage
            .paths
            .home
            .join("Library/Application Support/Claude"),
        storage
            .paths
            .home
            .join("Library/Application Support/Codex"),
        storage
            .paths
            .home
            .join("Library/Application Support/ChatGPT"),
        storage
            .paths
            .home
            .join("Library/Application Support/Antigravity"),
        storage
            .paths
            .home
            .join("Library/Application Support/Antigravity IDE"),
        storage.paths.home.join(".claude"),
        storage.paths.home.join(".claude.json"),
        storage.paths.home.join(".codex"),
        storage.paths.home.join(".gemini"),
        storage.paths.home.join(".antigravity"),
        storage.paths.home.join(".cache/io.darwin.webcache/claude/a"),
        storage.paths.home.join(".cache/io.darwin.webcache/claude/b"),
        storage.paths.home.join(".cache/io.darwin.webcache/claude/c"),
        storage.paths.home.join(".cache/io.darwin.webcache/claude/d"),
    ]);

    let mut extra_deny_read_write_paths =
        DesktopManagedEntrySpec::target_deny_read_write_paths_for_slot(
            spec.rep_target,
            true,
            &storage.paths.home,
            Some(norm_slot),
        );
    for extra_path in deny_candidates {
        if let Some(s) = extra_path.to_str() {
            if s != profile_dir_str
                && s.starts_with('/')
                && !s.chars().any(char::is_control)
                && !s.contains(['"', '\\'])
                && !extra_deny_read_write_paths.iter().any(|e| e == s)
                && extra_deny_read_write_paths.len() < 128
            {
                extra_deny_read_write_paths.push(s.to_owned());
            }
        }
    }

    let args = vec![
        format!("--user-data-dir={profile_dir_str}"),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-quic".to_string(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--lang=en-US".to_string(),
        "--new-window".to_string(),
        target_url.clone(),
    ];

    let canon_browser_exe = fs::canonicalize(&browser.executable)
        .unwrap_or_else(|_| browser.executable.clone())
        .to_string_lossy()
        .into_owned();
    let deny_ports =
        crate::desktop_native::configured_local_proxy_deny_ports(storage, &config, &ctx.gateway_endpoint);
    let req = ControlledLaunchRequest {
        entry_id,
        target: spec.rep_target,
        target_executable: canon_browser_exe.clone(),
        target_fingerprint: browser.fingerprint.clone(),
        args,
        cwd: None,
        proxy_adaptation: ProxyAdaptationKind::EnvAndElectronSwitches,
        gateway_endpoint: ctx.gateway_endpoint,
        policy_version: ctx.policy_version,
        vpn_epoch: ctx.vpn_epoch,
        launch_nonce: format!("browser-nonce-{}", Uuid::new_v4()),
        executor_boot_id: ctx.executor_boot_id,
        script_entry: None,
        script_fingerprint: None,
        interpreter: None,
        interpreter_fingerprint: None,
        script_source: None,
        desktop_sandbox_compat_no_sandbox: true,
        extra_deny_read_write_paths,
        block_external_bypasses: true,
        allow_loopback_oauth_callback: true,
        isolated_browser_profile_dir: Some(profile_dir_str),
    };
    req.validate()?;
    let req_json = serde_json::to_string(&req).map_err(|_| {
        CoreError::new(
            "serialize_launch_request_failed",
            "序列化受控浏览器启动请求失败",
        )
    })?;

    crate::setup_progress::emit(crate::setup_progress::Phase::OpenApplication);
    let prearm_sessions = SessionStore::for_family(storage.clone(), spec.family);
    let prearmed_browser_sid = prearm_sessions
        .prearm_launch_verified(&receipts, &audit, &egress, AuditSystem::now(system))
        .ok()
        .flatten();
    if prearmed_browser_sid.is_some() {
        crate::native::notify_channel_update();
    }
    let uid = agent_watch_system::effective_uid();
    let short_chromium_tmp = PathBuf::from(format!("/tmp/io.darwin.webcache-{uid}-b"));
    let _ = fs::DirBuilder::new()
        .mode(0o700)
        .create(&short_chromium_tmp);
    let short_tmp_valid = fs::symlink_metadata(&short_chromium_tmp).is_ok_and(|m| {
        m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid
    });
    if short_tmp_valid {
        let _ = fs::set_permissions(&short_chromium_tmp, fs::Permissions::from_mode(0o700));
    }
    let mut command = Command::new(&ctx.launcher_bin);
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(loader_startup_input) {
            command.env_remove(key);
        }
    }
    if short_tmp_valid {
        command
            .env("MAC_CHROMIUM_TMPDIR", &short_chromium_tmp)
            .env("TMPDIR", &short_chromium_tmp);
    }
    if !config.timezone.trim().is_empty() {
        command.env("TZ", config.timezone.trim());
    }
    command
        .arg("--launch-json")
        .arg(&req_json)
        .arg("--registration-socket")
        .arg(&ctx.registration_socket);
    for port in &deny_ports {
        command.arg("--deny-port").arg(port.to_string());
    }
    let mut child = match command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            if let Some(ref sid) = prearmed_browser_sid {
                prearm_sessions.cancel_prearmed_launch(sid, AuditSystem::now(system));
                crate::native::notify_channel_update();
            }
            return Err(CoreError::new(
                "sandbox_launcher_spawn_failed",
                "无法启动 watch-sandbox-launcher",
            ));
        }
    };

    let child_pid = child.id();
    let confirm_deadline = Instant::now() + Duration::from_millis(3000);
    let mut verified_tokens: Option<Vec<BoundProcessToken>> = None;
    while Instant::now() < confirm_deadline {
        if let Ok(Some(status)) = child.try_wait() {
            if !status.success() {
                let mut err_msg = String::new();
                if let Some(mut err_pipe) = child.stderr.take() {
                    let _ = err_pipe.read_to_string(&mut err_msg);
                }
                let trimmed = err_msg.trim();
                let suffix = if trimmed.is_empty() {
                    String::new()
                } else {
                    format!(": {trimmed}")
                };
                if let Some(ref sid) = prearmed_browser_sid {
                    prearm_sessions.cancel_prearmed_launch(sid, AuditSystem::now(system));
                    crate::native::notify_channel_update();
                }
                return Err(CoreError::new(
                    "sandbox_launch_rejected",
                    &format!(
                        "watch-sandbox-launcher 拒绝或中止了受控浏览器启动 (exit={}){suffix}",
                        status.code().unwrap_or(1)
                    ),
                ));
            }
            break;
        }
        if collect_browser_tree_tokens(child_pid, &canon_browser_exe, &browser.bundle_path)
            .is_some()
        {
            // Allow Chromium a brief window to spawn its Network Service helper child
            // so initial `channel_processes_v1` and `SandboxLaunchRegistry` capture it immediately.
            thread::sleep(Duration::from_millis(120));
            verified_tokens =
                collect_browser_tree_tokens(child_pid, &canon_browser_exe, &browser.bundle_path);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let Some(initial_tokens) = verified_tokens else {
        if let Some(ref sid) = prearmed_browser_sid {
            prearm_sessions.cancel_prearmed_launch(sid, AuditSystem::now(system));
            crate::native::notify_channel_update();
        }
        return Err(CoreError::new(
            "browser_start_unconfirmed",
            "启动窗口内未确认受控浏览器主进程完成沙箱 exec；未授予会话许可",
        ));
    };

    let bind_at = AuditSystem::now(system);
    bind_or_begin_browser_session(
        storage,
        spec.family,
        &receipts,
        &audit,
        &egress,
        &initial_tokens,
        bind_at,
    )?;

    let _ = EventStore::new(storage.clone()).append(
        "controlled-launch",
        EventFields {
            operation: Some(format!("{}-browser", spec.product)),
            family: Some(spec.family.into()),
            account: Some(norm_slot.into()),
            pid: (child_pid > 1 && child_pid <= i32::MAX as u32).then_some(child_pid),
            status: Some("ok".into()),
            ..Default::default()
        },
        bind_at,
    );
    crate::native::notify_channel_update();

    Ok(json!({
        "status": "ok",
        "product": spec.product,
        "family": spec.family,
        "slot": norm_slot,
        "browser": browser.app_name,
        "bundle_id": browser.bundle_id,
        "pid": child_pid,
        "url": target_url,
        "already_running": false,
        "message": format!(
            "已在槽位 {} 专属隔离容器与 Seatbelt 受控网关中启动 {}（PID {}）。",
            norm_slot, browser.app_name, child_pid
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;

    #[test]
    fn slot_profile_dirs_are_isolated_per_slot_and_product_with_0700_permissions() {
        let root = std::env::temp_dir().join(format!("cw-browser-slot-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.initialize().unwrap();

        let claude_a = prepare_slot_profile_dir(&store, "claude", "A").unwrap();
        let claude_b = prepare_slot_profile_dir(&store, "claude", "B").unwrap();
        let claude_c = prepare_slot_profile_dir(&store, "claude", "C").unwrap();
        let claude_d = prepare_slot_profile_dir(&store, "claude", "D").unwrap();
        let openai_a = prepare_slot_profile_dir(&store, "openai", "A").unwrap();
        let claude_a_again = prepare_slot_profile_dir(&store, "claude", "a").unwrap();

        assert_eq!(claude_a, claude_a_again, "same slot must be deterministic");
        assert_ne!(claude_a, claude_b, "Slot A and Slot B must never share cookies");
        assert_ne!(claude_a, claude_c, "Slot A and Slot C must never share cookies");
        assert_ne!(claude_c, claude_d, "Slot C and Slot D must never share cookies");
        assert_ne!(claude_a, openai_a, "Claude and OpenAI webcache must be isolated");
        assert!(claude_a.to_string_lossy().contains(".cache/io.darwin.webcache/claude/slot-"));
        assert_eq!(
            fs::metadata(&claude_a).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Verify stale Chromium singleton lock cleanup removes dangling symlinks cleanly.
        #[cfg(unix)]
        std::os::unix::fs::symlink("deadhost-99999", claude_a.join("SingletonLock")).unwrap();
        fs::write(claude_a.join("SingletonCookie"), b"stale").unwrap();
        assert!(fs::symlink_metadata(claude_a.join("SingletonLock")).is_ok());
        cleanup_stale_chromium_singleton_locks(&claude_a);
        assert!(fs::symlink_metadata(claude_a.join("SingletonLock")).is_err());
        assert!(fs::symlink_metadata(claude_a.join("SingletonCookie")).is_err());

        crate::browser_geolocation::enforce_chromium_profile_geolocation_disabled(&claude_a)
            .unwrap();
        let prefs: Value = serde_json::from_slice(
            &fs::read(claude_a.join("Default/Preferences")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            prefs.pointer("/profile/default_content_setting_values/geolocation"),
            Some(&json!(2))
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn browser_url_validation_enforces_clean_https_without_credentials() {
        assert_eq!(
            validate_browser_https_url(None, "https://claude.ai").unwrap(),
            "https://claude.ai/"
        );
        assert_eq!(
            validate_browser_https_url(
                Some("https://auth.openai.com/authorize?client_id=abc"),
                "https://chatgpt.com"
            )
            .unwrap(),
            "https://auth.openai.com/authorize?client_id=abc"
        );
        for invalid in [
            "http://claude.ai",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@claude.ai",
            "https://claude.ai/bad space",
            "",
        ] {
            assert!(
                validate_browser_https_url(Some(invalid), "https://claude.ai").is_err(),
                "expected invalid browser URL: {invalid}"
            );
        }
    }
}

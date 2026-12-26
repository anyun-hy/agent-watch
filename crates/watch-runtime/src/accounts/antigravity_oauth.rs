//! Interactive Antigravity OAuth login session powered by isolated `agy login --no-browser`
//! and routed through the slot's Seatbelt-controlled Chromium browser.
//!
//! Security & Architecture Guarantees:
//! - Reuses `antigravity.rs` as the single authoritative vault writer and credential publisher.
//! - Runs `agy login --no-browser` inside a fresh `0700` temporary `HOME`/`GEMINI_HOME`/`TMPDIR`
//!   with `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` and `NO_BROWSER=1`, routing through the verified
//!   Watch gateway endpoint (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`).
//! - Never logs, prints, or returns raw authorization codes, callback query strings, or tokens.
//! - Automatically kills the child `agy` process and removes the `0700` temp directory on `Drop`.

use super::antigravity::{
    detect_unified_oauth, expected_email_for_slot, parse_rfc3339_approx,
    resolve_cli_binary_for_store, store_oauth_result, verified_email_from_jwt,
    AntigravityOAuthTokenResult, CLI_TOKEN_FILE, CLI_UNIFIED_TOKEN_FILE, UNIFIED_FLEXIBLE_SCOPE,
};
use crate::{
    audit_store::{AuditOptions, AuditStore, AuditSystem},
    commands::ReadRunner,
    config_store::ConfigStore,
    controlled_browser::{self, SeatbeltLaunchContext},
    desktop_native,
    macos::{Macos, Mutator},
    managed_entry::DesktopManagedEntrySpec,
    native,
    network_client::{NetworkClient, Transport},
    receipt_store::ReceiptStore,
    region_catalog::load_system_catalog,
    services::ServiceSystem,
    session_store::SessionStore,
    slot_passport_store::verify_launch_slot_passport_gate,
    storage::StateStore,
};
use agent_watch_core::{
    channel::BoundProcessToken,
    controlled_launch::{loader_startup_input, ControlledLaunchRequest, ProxyAdaptationKind},
    error::{CoreError, Result},
    processes::{LaunchTarget, ProcessRole},
    session,
};
use agent_watch_system::{inspect_process_identity, sha256_file_hex};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

const UNIFIED_LOGIN_MIN_VERSION: (u32, u32, u32) = (1, 5, 28);
const FORCE_FILE_TOKEN_STORAGE_ENV: &str = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE";
const AUTH_URL_PREFIX: &str = "https://accounts.google.com/o/oauth2/auth";
const AUTH_URL_V2_PREFIX: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const OUTPUT_LIMIT: usize = 256 * 1024;
const START_URL_TIMEOUT: Duration = Duration::from_secs(15);
const USER_INPUT_TIMEOUT: Duration = Duration::from_secs(300);
const FINISH_TIMEOUT: Duration = Duration::from_secs(45);
const STATUS_TIMEOUT: Duration = Duration::from_secs(15);
const VERSION_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthLoginMode {
    Unified,
    Legacy,
}

impl OAuthLoginMode {
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.map(str::trim).unwrap_or("unified") {
            "" | "unified" => Ok(Self::Unified),
            "legacy" => Ok(Self::Legacy),
            _ => Err(CoreError::new(
                "invalid_oauth_mode",
                "登录模式仅支持 unified 或 legacy",
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unified => "unified",
            Self::Legacy => "legacy",
        }
    }

    fn is_unified(self) -> bool {
        matches!(self, Self::Unified)
    }

    fn env_value(self) -> &'static str {
        if self.is_unified() {
            "1"
        } else {
            "0"
        }
    }
}

struct IsolatedTempHome {
    path: PathBuf,
}

impl IsolatedTempHome {
    fn create() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("watch-agy-oauth-{}", Uuid::new_v4()));
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(&dir).map_err(|_| {
            CoreError::new("oauth_temp_dir_failed", "创建 agy 临时隔离登录目录失败")
        })?;
        Ok(Self { path: dir })
    }
}

impl Drop for IsolatedTempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ManagedAgyChild {
    child: Option<Child>,
    _temp_home: Option<IsolatedTempHome>,
}

impl ManagedAgyChild {
    fn temp_home_path(&self) -> Option<&Path> {
        self._temp_home.as_ref().map(|h| h.path.as_path())
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(40));
            }
            let _ = child.wait();
        }
    }
}

impl Drop for ManagedAgyChild {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

enum StdinCommand {
    Submit(String),
    Cancel,
    Eof,
}

fn parse_version_triple(raw: &str) -> Option<(u32, u32, u32)> {
    for tok in raw.split_whitespace() {
        let cleaned = tok.trim_start_matches(['v', 'V']);
        let parts: Vec<&str> = cleaned.split('.').collect();
        if parts.len() >= 3 {
            let maj = parts[0].parse::<u32>().ok()?;
            let min = parts[1].parse::<u32>().ok()?;
            let pat_digits: String = parts[2]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if pat_digits.is_empty() {
                continue;
            }
            let pat = pat_digits.parse::<u32>().ok()?;
            return Some((maj, min, pat));
        }
    }
    None
}

fn run_command_bounded(mut cmd: Command, timeout: Duration) -> Result<(bool, Vec<u8>, Vec<u8>)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|_| CoreError::new("agy_spawn_failed", "启动 agy CLI 失败"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = thread::spawn(move || read_bounded_sync(stdout));
    let err_handle = thread::spawn(move || read_bounded_sync(stderr));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(CoreError::new("agy_timeout", "agy CLI 执行超时"));
                }
                thread::sleep(Duration::from_millis(35));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(CoreError::new("agy_wait_failed", "等待 agy CLI 退出失败"));
            }
        }
    };
    let out = out_handle.join().unwrap_or_default();
    let err = err_handle.join().unwrap_or_default();
    Ok((status.success(), out, err))
}

fn read_bounded_sync(pipe: Option<impl Read>) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < OUTPUT_LIMIT {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let keep = n.min(OUTPUT_LIMIT - buf.len());
                buf.extend_from_slice(&chunk[..keep]);
            }
            Err(_) => break,
        }
    }
    buf
}

fn verify_agy_version(binary: &Path) -> Result<()> {
    let temp = IsolatedTempHome::create()?;
    let mut cmd = Command::new(binary);
    cmd.arg("--version")
        .current_dir(&temp.path)
        .env("HOME", &temp.path)
        .env("USERPROFILE", &temp.path)
        .env("TMPDIR", &temp.path)
        .env("GEMINI_HOME", temp.path.join(".gemini"))
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .env("NO_BROWSER", "1")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9");
    let (ok, stdout, stderr) = run_command_bounded(cmd, VERSION_TIMEOUT)?;
    if !ok {
        return Err(CoreError::new(
            "agy_version_failed",
            "无法读取 agy CLI 版本，请确认安装完整",
        ));
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    let ver = parse_version_triple(&text).ok_or_else(|| {
        CoreError::new("agy_version_unrecognized", "未能识别 agy CLI 版本号")
    })?;
    if ver < UNIFIED_LOGIN_MIN_VERSION {
        return Err(CoreError::new(
            "agy_cli_outdated",
            "当前 agy CLI 版本低于 1.5.28，不支持 --no-browser 统一授权登录；请先升级 agy",
        ));
    }
    Ok(())
}

fn build_sandboxed_agy_command(
    storage: &StateStore,
    ctx: &SeatbeltLaunchContext,
    block_external_bypasses: bool,
    deny_ports: &[u16],
    canon_binary: &Path,
    binary_sha: &str,
    norm_slot: &str,
    temp_home: &Path,
    mode: OAuthLoginMode,
    args: &[&str],
) -> Result<Command> {
    let mut extra_deny_read_write_paths =
        DesktopManagedEntrySpec::target_deny_read_write_paths_for_slot(
            LaunchTarget::AntigravityCli,
            false,
            &storage.paths.home,
            Some(norm_slot),
        );
    for rel in super::antigravity::SHARED_CREDENTIAL_DENY_RELS {
        let candidate = storage.paths.home.join(rel);
        if canon_binary.starts_with(&candidate) {
            continue;
        }
        if let Some(s) = candidate.to_str() {
            if s.starts_with('/')
                && !s.chars().any(char::is_control)
                && !s.contains(['"', '\\'])
                && !extra_deny_read_write_paths.iter().any(|e| e == s)
            {
                extra_deny_read_write_paths.push(s.to_owned());
            }
        }
    }
    let req = ControlledLaunchRequest {
        entry_id: DesktopManagedEntrySpec::entry_bundle_id_for(LaunchTarget::AntigravityCli)
            .to_string(),
        target: LaunchTarget::AntigravityCli,
        target_executable: canon_binary.to_string_lossy().into_owned(),
        target_fingerprint: binary_sha.to_string(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        cwd: Some(temp_home.to_string_lossy().into_owned()),
        proxy_adaptation: ProxyAdaptationKind::EnvOnly,
        gateway_endpoint: ctx.gateway_endpoint.clone(),
        policy_version: ctx.policy_version.clone(),
        vpn_epoch: ctx.vpn_epoch.clone(),
        launch_nonce: format!("agy-oauth-nonce-{}", Uuid::new_v4()),
        executor_boot_id: ctx.executor_boot_id.clone(),
        script_entry: None,
        script_fingerprint: None,
        interpreter: None,
        interpreter_fingerprint: None,
        script_source: None,
        desktop_sandbox_compat_no_sandbox: false,
        extra_deny_read_write_paths,
        block_external_bypasses,
        allow_loopback_oauth_callback: true,
        isolated_browser_profile_dir: None,
    };
    req.validate()?;
    let req_json = serde_json::to_string(&req)
        .map_err(|_| CoreError::new("serialize_launch_request_failed", "序列化 agy 授权启动请求失败"))?;

    let mut cmd = Command::new(&ctx.launcher_bin);
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(loader_startup_input) {
            cmd.env_remove(key);
        }
    }
    let shim_oauth_dir = DesktopManagedEntrySpec::resolve_shim_oauth_profile_dir(
        LaunchTarget::AntigravityCli,
        &storage.paths.home,
        Some(norm_slot),
    );
    cmd.current_dir(temp_home)
        .env("HOME", temp_home)
        .env("USERPROFILE", temp_home)
        .env("TMPDIR", temp_home)
        .env("TMP", temp_home)
        .env("TEMP", temp_home)
        .env("GEMINI_HOME", temp_home.join(".gemini"))
        .env(FORCE_FILE_TOKEN_STORAGE_ENV, "1")
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .env("NO_BROWSER", "1")
        .env("AGY_UNIFIED_LOGIN", mode.env_value())
        .env_remove("GEMINI_API_KEY")
        .env_remove("GOOGLE_API_KEY")
        .env_remove("GOOGLE_APPLICATION_CREDENTIALS")
        .env_remove("AGY_ADC_AUTH")
        .env_remove("GOOGLE_GEMINI_BASE_URL")
        .env_remove("CLOUD_CODE_URL")
        .arg("--launch-json")
        .arg(&req_json)
        .arg("--registration-socket")
        .arg(&ctx.registration_socket);
    if let Some(ref oauth_dir) = shim_oauth_dir {
        cmd.arg("--shim-oauth-dir").arg(oauth_dir);
    }
    for port in deny_ports {
        cmd.arg("--deny-port").arg(port.to_string());
    }
    Ok(cmd)
}

fn confirm_exec_and_bind_agy_session(
    storage: &StateStore,
    receipts: &ReceiptStore,
    audit: &Value,
    egress: &Value,
    child: &mut Child,
    canon_binary: &Path,
    prearmed_sid: Option<&str>,
    now: f64,
    wait_window: Duration,
) -> Result<Option<BoundProcessToken>> {
    let canon_expected = canon_binary.to_string_lossy();
    let deadline = Instant::now() + wait_window;
    let pid = child.id();
    let mut verified_tok = None;
    while Instant::now() < deadline {
        if let Some(live) = inspect_process_identity(pid) {
            let canon_live = fs::canonicalize(&live.executable_path)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| live.executable_path.clone());
            if canon_live == canon_expected.as_ref() {
                verified_tok = Some(
                    BoundProcessToken::with_system_identity(
                        live.pid,
                        live.uid,
                        live.start_seconds,
                        live.start_microseconds,
                        ProcessRole::Cli,
                    )
                    .with_audit_token(live.audit_token),
                );
                break;
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(tok) = verified_tok {
        controlled_browser::bind_or_begin_browser_session(
            storage,
            "antigravity",
            receipts,
            audit,
            egress,
            std::slice::from_ref(&tok),
            now,
        )?;
        native::notify_channel_update();
        Ok(Some(tok))
    } else if let Some(sid) = prearmed_sid {
        SessionStore::for_family(storage.clone(), "antigravity").cancel_prearmed_launch(sid, now);
        native::notify_channel_update();
        Ok(None)
    } else {
        Ok(None)
    }
}

fn collect_agy_oauth_launch_evidence<R, T, P>(
    storage: &StateStore,
    host: &mut Macos<R, T, P>,
    network: &NetworkClient<T>,
    norm_slot: &str,
) -> Result<(Value, Value, f64)>
where
    R: ReadRunner,
    T: Transport,
    P: Mutator,
    Macos<R, T, P>: AuditSystem + ServiceSystem,
{
    if !ServiceSystem::backend_healthy(host) {
        return Err(CoreError::new(
            "backend_unhealthy",
            "采集后台未有效运行，拒绝启动隔离 agy 授权会话",
        ));
    }
    let config = (ConfigStore {
        storage: storage.clone(),
    })
    .load()?;
    let audit = AuditStore::new(storage.clone()).collect_target(
        host,
        &load_system_catalog(),
        LaunchTarget::AntigravityCli,
        AuditOptions {
            online: true,
            persist: true,
            launch: true,
        },
    )?;
    let now = AuditSystem::now(host);
    let egress = controlled_browser::sample_launch_egress(
        storage,
        network,
        &config,
        &audit,
        "antigravity",
        now,
    );
    let receipts = ReceiptStore {
        storage: storage.clone(),
    };
    let risk = receipts.session_risk(
        audit["context_id"].as_str().unwrap_or(""),
        egress["ip"].as_str(),
        now,
    );
    session::verify_launch(&audit, &egress, &risk, now, LaunchTarget::AntigravityCli)?;
    verify_launch_slot_passport_gate(
        storage,
        LaunchTarget::AntigravityCli,
        Some(norm_slot),
        &audit,
        &egress,
    )?;
    Ok((audit, egress, now))
}

fn run_sandboxed_agy_status_bounded<R, T, P>(
    storage: &StateStore,
    host: &mut Macos<R, T, P>,
    network: &NetworkClient<T>,
    ctx: &SeatbeltLaunchContext,
    block_external_bypasses: bool,
    deny_ports: &[u16],
    canon_binary: &Path,
    binary_sha: &str,
    norm_slot: &str,
    temp_home: &Path,
    mode: OAuthLoginMode,
    cached_audit: &Value,
    cached_egress: &Value,
    evidence_at: f64,
) -> Result<(bool, Vec<u8>, Vec<u8>)>
where
    R: ReadRunner,
    T: Transport,
    P: Mutator,
    Macos<R, T, P>: AuditSystem + ServiceSystem,
{
    let now = AuditSystem::now(host);
    let (audit, egress) = if now - evidence_at > 30.0 {
        let (a, e, _) = collect_agy_oauth_launch_evidence(storage, host, network, norm_slot)?;
        (a, e)
    } else {
        (cached_audit.clone(), cached_egress.clone())
    };
    let receipts = ReceiptStore {
        storage: storage.clone(),
    };
    let sessions = SessionStore::for_family(storage.clone(), "antigravity");
    let prearmed_sid = sessions
        .prearm_launch_verified(&receipts, &audit, &egress, now)
        .ok()
        .flatten();
    if prearmed_sid.is_some() {
        native::notify_channel_update();
    }

    let mut cmd = build_sandboxed_agy_command(
        storage,
        ctx,
        block_external_bypasses,
        deny_ports,
        canon_binary,
        binary_sha,
        norm_slot,
        temp_home,
        mode,
        &["login", "--status"],
    )?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            if let Some(ref sid) = prearmed_sid {
                sessions.cancel_prearmed_launch(sid, now);
                native::notify_channel_update();
            }
            return Err(CoreError::new("agy_spawn_failed", "启动受控 agy login --status 失败"));
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_handle = thread::spawn(move || read_bounded_sync(stdout));
    let err_handle = thread::spawn(move || read_bounded_sync(stderr));

    // Bind exec'd `agy` token immediately (3s window covers 300MB `agy` Mach-O hash + dyld load).
    let _ = confirm_exec_and_bind_agy_session(
        storage,
        &receipts,
        &audit,
        &egress,
        &mut child,
        canon_binary,
        prearmed_sid.as_deref(),
        now,
        Duration::from_secs(3),
    );

    let deadline = Instant::now() + STATUS_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(CoreError::new("agy_timeout", "agy login --status 执行超时"));
                }
                thread::sleep(Duration::from_millis(35));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(CoreError::new("agy_wait_failed", "等待 agy login --status 退出失败"));
            }
        }
    };
    let out = out_handle.join().unwrap_or_default();
    let err = err_handle.join().unwrap_or_default();
    Ok((status.success(), out, err))
}

fn extract_auth_url(output: &str) -> Option<String> {
    for token in output.split_whitespace() {
        let cleaned = token.trim_matches(|ch: char| {
            matches!(ch, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',')
        });
        if cleaned.starts_with(AUTH_URL_PREFIX) || cleaned.starts_with(AUTH_URL_V2_PREFIX) {
            if let Ok(parsed) = Url::parse(cleaned) {
                if parsed.scheme() == "https" && parsed.host_str() == Some("accounts.google.com") {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

fn extract_complete_auth_url(output: &str, eof: bool) -> Option<String> {
    if eof {
        return extract_auth_url(output);
    }
    let (head, _) = output.rsplit_once(char::is_whitespace)?;
    extract_auth_url(head)
}

fn sanitize_login_input(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return Err(CoreError::new(
            "oauth_code_rejected",
            "授权码或回调链接为空或长度无效",
        ));
    }
    let candidate = if trimmed.contains('\n') || trimmed.contains('\r') {
        let lines: Vec<&str> = trimmed
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if let Some(url_line) = lines.iter().copied().find(|l| {
            l.starts_with("https://") || l.starts_with("http://") || l.contains("code=")
        }) {
            url_line
        } else if lines.len() == 1 {
            lines[0]
        } else {
            return Err(CoreError::new(
                "oauth_code_rejected",
                "粘贴内容包含多行文本，请仅粘贴单行授权码或完整回调链接",
            ));
        }
    } else {
        trimmed
    };
    if candidate.is_empty() || candidate.chars().any(char::is_control) {
        return Err(CoreError::new(
            "oauth_code_rejected",
            "授权码或回调链接包含非法控制字符",
        ));
    }
    if candidate.starts_with("https://") || candidate.starts_with("http://") {
        let parsed = Url::parse(candidate).map_err(|_| {
            CoreError::new(
                "oauth_code_rejected",
                "回调链接格式无效，请点击 Google 网页中央的 Copy to clipboard 复制 4/0... 授权码后粘贴",
            )
        })?;
        let has_code = parsed
            .query_pairs()
            .any(|(k, v)| k == "code" && !v.trim().is_empty());
        if !has_code {
            return Err(CoreError::new(
                "oauth_callback_url_stripped",
                "浏览器地址栏已隐藏授权参数，请点击 Google 网页中央的 Copy to clipboard 复制 4/0... 授权码后粘贴",
            ));
        }
    }
    Ok(candidate.to_string())
}

fn status_email(stdout: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| CoreError::new("oauth_status_invalid", "无法解析 agy 登录状态输出"))?;
    let mut lines = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Signed in as "));
    let value = lines.next().ok_or_else(|| {
        CoreError::new("oauth_status_missing_email", "未能从 agy login --status 读取登录邮箱")
    })?;
    if lines.next().is_some() {
        return Err(CoreError::new(
            "oauth_status_ambiguous",
            "agy login --status 返回了多条冲突邮箱",
        ));
    }
    let email = value
        .split_once(" (")
        .map(|(mail, _)| mail)
        .unwrap_or(value)
        .trim()
        .trim_end_matches('.')
        .trim();
    let (local, domain) = email
        .split_once('@')
        .ok_or_else(|| CoreError::new("oauth_status_invalid_email", "登录邮箱格式无效"))?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || email.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(CoreError::new(
            "oauth_status_invalid_email",
            "登录邮箱格式无效",
        ));
    }
    Ok(email.to_string())
}

fn parse_cli_token_file(
    raw: &str,
    from_unified_file: bool,
    now_secs: i64,
) -> Result<(AntigravityOAuthTokenResult, Option<String>)> {
    let payload: Value = serde_json::from_str(raw)
        .map_err(|_| CoreError::new("oauth_token_parse_failed", "解析 agy 登录凭据失败"))?;
    let token_obj = payload
        .get("token")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::new("oauth_token_missing", "agy 凭据缺少 token 字段"))?;
    let access_token = token_obj
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::new("oauth_access_token_missing", "agy 凭据缺少 access_token"))?
        .to_string();
    let refresh_token = token_obj
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::new("oauth_refresh_token_missing", "agy 凭据缺少 refresh_token"))?
        .to_string();
    let expiry_timestamp = token_obj
        .get("expiry")
        .and_then(Value::as_str)
        .map(|s| parse_rfc3339_approx(s, 0))
        .filter(|&ts| ts > now_secs)
        .unwrap_or_else(|| {
            let expires_in = token_obj
                .get("expires_in")
                .and_then(Value::as_i64)
                .filter(|&secs| secs > 0)
                .unwrap_or(3600);
            now_secs + expires_in
        });
    let id_token = payload
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let jwt_email = verified_email_from_jwt(id_token.as_deref()).or_else(|| {
        payload
            .get("id_token_email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    let raw_scope = token_obj
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let unified = from_unified_file
        || payload.get("unified").and_then(Value::as_bool) == Some(true)
        || detect_unified_oauth(id_token.as_deref(), raw_scope.as_deref(), None);
    let granted_scopes = raw_scope.or_else(|| unified.then(|| UNIFIED_FLEXIBLE_SCOPE.to_string()));
    Ok((
        AntigravityOAuthTokenResult {
            email: jwt_email.clone().unwrap_or_default(),
            access_token,
            refresh_token,
            expiry_timestamp,
            id_token,
            granted_scopes,
            unified_oauth: unified,
            onboarding_incomplete: false,
        },
        jwt_email,
    ))
}

fn validate_single_email_token(raw: &str) -> Option<String> {
    let email = raw
        .split_once(" (")
        .map(|(mail, _)| mail)
        .unwrap_or(raw)
        .trim()
        .trim_end_matches(['.', ':', ',', ';'])
        .trim();
    let (local, domain) = email.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.contains('@')
        || email.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    Some(email.to_string())
}

fn extract_authenticated_email_from_agy_output(output: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        for prefix in [
            "Signed in as ",
            "Select a plan for ",
            "Already authenticated as ",
            "Successfully authenticated as ",
        ] {
            let candidate = if let Some(rest) = trimmed.strip_prefix(prefix) {
                Some(rest)
            } else if let Some((_, rest)) = trimmed.split_once("authenticated successfully as ") {
                Some(rest)
            } else {
                None
            };
            if let Some(raw_mail) = candidate.and_then(validate_single_email_token) {
                if let Some(ref prev) = found {
                    if !prev.eq_ignore_ascii_case(&raw_mail) {
                        return None;
                    }
                } else {
                    found = Some(raw_mail);
                }
            }
        }
    }
    found
}

fn is_onboarding_plan_selection_output(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("incomplete unified onboarding")
        || lower.contains("no plan selected")
        || lower.contains("select a plan")
        || lower.contains("awaiting plan selection")
        || lower.contains("plan selection")
}

fn is_hard_terminal_oauth_rejection(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("not currently available in your location")
        || lower.contains("not eligible for antigravity")
        || lower.contains("state mismatch")
        || lower.contains("invalid or missing state")
        || lower.contains("did not contain an authorization code")
        || lower.contains("missing authorization code")
        || lower.contains("invalid_grant")
        || lower.contains("invalid authorization code")
        || lower.contains("access_denied")
}

fn is_transient_status_gateway_failure(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("forbidden")
        || lower.contains("403")
        || lower.contains("502")
        || lower.contains("bad gateway")
        || lower.contains("channel or upstream blocked")
        || lower.contains("eof")
        || lower.contains("proxyconnect")
        || lower.contains("dial tcp")
        || lower.contains("context deadline exceeded")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
}

fn classify_login_failure(output: &str) -> (&'static str, &'static str) {
    let lower = output.to_ascii_lowercase();
    if lower.contains("not currently available in your location")
        || lower.contains("not eligible for antigravity")
    {
        (
            "oauth_region_blocked",
            "当前账号或出口地区不符合 Antigravity 使用资格",
        )
    } else if lower.contains("state mismatch")
        || lower.contains("invalid or missing state")
        || lower.contains("did not contain an authorization code")
        || lower.contains("missing authorization code")
    {
        (
            "oauth_callback_url_stripped",
            "回调链接缺少授权参数或与当轮会话不匹配，请点击网页 Copy to clipboard 复制 4/0... 授权码重试",
        )
    } else if lower.contains("invalid_grant") || lower.contains("invalid authorization code") {
        (
            "oauth_code_rejected",
            "授权码无效或已过期，请重新获取授权链接并重试",
        )
    } else if lower.contains("access_denied") {
        ("oauth_denied", "Google 授权被取消或拒绝")
    } else if is_onboarding_plan_selection_output(output) {
        (
            "oauth_plan_selection_pending",
            "账号已完成认证，但需先在受控客户端或终端完成首次套餐确认（Plan Selection）",
        )
    } else if lower.contains("token exchange returned no refresh token") {
        (
            "oauth_refresh_token_missing",
            "Google 未签发离线刷新令牌（refresh_token），请重新获取授权链接并确认勾选全部权限",
        )
    } else if lower.contains("forbidden")
        || lower.contains("403")
        || lower.contains("502")
        || lower.contains("bad gateway")
        || lower.contains("channel or upstream blocked")
        || lower.contains("eof")
        || lower.contains("proxyconnect")
        || lower.contains("dial tcp")
        || lower.contains("context deadline exceeded")
        || lower.contains("connection refused")
        || lower.contains("network")
    {
        (
            "oauth_network_failed",
            "通过受控网关换取或校验 Google 令牌失败，请检查代理节点连通性后重试",
        )
    } else {
        ("oauth_failed", "agy OAuth 授权未完成，请重试或检查网关状态")
    }
}

fn emit_event(out: &mut dyn Write, value: Value) {
    if let Ok(line) = serde_json::to_string(&value) {
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

fn spawn_stdin_reader() -> mpsc::Receiver<StdinCommand> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(StdinCommand::Eof);
                    break;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    match parsed.get("action").and_then(Value::as_str) {
                        Some("submit") => {
                            let input = parsed
                                .get("input")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let _ = tx.send(StdinCommand::Submit(input));
                            break;
                        }
                        Some("cancel") => {
                            let _ = tx.send(StdinCommand::Cancel);
                            break;
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    let _ = tx.send(StdinCommand::Eof);
                    break;
                }
            }
        }
    });
    rx
}

/// Runs an interactive JSONL OAuth login session for an Antigravity letter slot.
/// Streams `auth_url`, `browser_launched`, and terminal `completed` / `cancelled` / `error` events.
pub fn run_interactive_oauth_login<R, T, P, G>(
    storage: &StateStore,
    host: &mut Macos<R, T, P>,
    network: &NetworkClient<T>,
    slot: &str,
    mode: OAuthLoginMode,
    auto_open_isolated_browser: bool,
    gate_check: G,
    out: &mut dyn Write,
) -> Result<()>
where
    R: ReadRunner,
    T: Transport,
    P: Mutator,
    Macos<R, T, P>: AuditSystem + ServiceSystem,
    G: FnOnce() -> Result<()>,
{
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let _signal_guard = crate::daemon::shutdown_signals(cancel_flag.clone()).ok();
    let norm_slot = slot.trim().to_ascii_uppercase();
    let expected_slot_email = expected_email_for_slot(storage, &norm_slot)?;
    gate_check()?;

    let binary = resolve_cli_binary_for_store(storage).ok_or_else(|| {
        CoreError::new(
            "agy_cli_missing",
            "未检测到官方 agy CLI，请先安装 Antigravity CLI 或配置路径",
        )
    })?;
    verify_agy_version(&binary)?;
    let canon_binary = fs::canonicalize(&binary).map_err(|_| {
        CoreError::new("agy_cli_missing", "无法解析官方 agy CLI 实际路径")
    })?;
    let binary_sha = sha256_file_hex(&canon_binary).ok_or_else(|| {
        CoreError::new("agy_fingerprint_failed", "无法读取 agy CLI 文件指纹")
    })?;
    let config = (ConfigStore {
        storage: storage.clone(),
    })
    .load()?;
    let ctx = controlled_browser::resolve_seatbelt_context(storage, &config)?;
    let deny_ports =
        desktop_native::configured_local_proxy_deny_ports(storage, &config, &ctx.gateway_endpoint);
    let (audit, egress, evidence_at) =
        collect_agy_oauth_launch_evidence(storage, host, network, &norm_slot)?;
    let receipts = ReceiptStore {
        storage: storage.clone(),
    };
    let sessions = SessionStore::for_family(storage.clone(), "antigravity");
    let prearmed_sid = sessions
        .prearm_launch_verified(&receipts, &audit, &egress, evidence_at)
        .ok()
        .flatten();
    if prearmed_sid.is_some() {
        native::notify_channel_update();
    }

    let temp_home = match IsolatedTempHome::create() {
        Ok(dir) => dir,
        Err(err) => {
            if let Some(ref sid) = prearmed_sid {
                sessions.cancel_prearmed_launch(sid, evidence_at);
                native::notify_channel_update();
            }
            return Err(err);
        }
    };

    let mut cmd = match build_sandboxed_agy_command(
        storage,
        &ctx,
        config.block_external_bypasses,
        &deny_ports,
        &canon_binary,
        &binary_sha,
        &norm_slot,
        &temp_home.path,
        mode,
        &["login", "--no-browser"],
    ) {
        Ok(c) => c,
        Err(err) => {
            if let Some(ref sid) = prearmed_sid {
                sessions.cancel_prearmed_launch(sid, evidence_at);
                native::notify_channel_update();
            }
            return Err(err);
        }
    };
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            if let Some(ref sid) = prearmed_sid {
                sessions.cancel_prearmed_launch(sid, evidence_at);
                native::notify_channel_update();
            }
            return Err(CoreError::new(
                "agy_spawn_failed",
                "无法通过 watch-sandbox-launcher 启动受控 agy login --no-browser",
            ));
        }
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::new("agy_pipe_failed", "无法读取 agy 标准输出"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| CoreError::new("agy_pipe_failed", "无法读取 agy 标准错误"))?;

    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let out_reader = thread::spawn(move || {
        let mut r = stdout;
        let mut chunk = [0u8; 1024];
        let mut total = 0usize;
        let mut acc = Vec::new();
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if total < OUTPUT_LIMIT {
                        let keep = n.min(OUTPUT_LIMIT - total);
                        total += keep;
                        acc.extend_from_slice(&chunk[..keep]);
                        let _ = out_tx.send(chunk[..keep].to_vec());
                    }
                }
                Err(_) => break,
            }
        }
        acc
    });
    let err_reader = thread::spawn(move || read_bounded_sync(Some(stderr)));

    let mut managed = ManagedAgyChild {
        child: Some(child),
        _temp_home: Some(temp_home),
    };

    // Confirm `watch-sandbox-launcher` applied Seatbelt, registered with the daemon,
    // and exec'd into `canon_binary`, then bind the live `BoundProcessToken` into the
    // `antigravity` channel session BEFORE token exchange runs over `:1023`.
    let bound_agy = {
        let child_ref = managed
            .child
            .as_mut()
            .ok_or_else(|| CoreError::new("agy_spawn_failed", "受控 agy 进程已提前退出"))?;
        confirm_exec_and_bind_agy_session(
            storage,
            &receipts,
            &audit,
            &egress,
            child_ref,
            &canon_binary,
            prearmed_sid.as_deref(),
            evidence_at,
            Duration::from_secs(3),
        )?
    };
    if bound_agy.is_none() {
        managed.kill_and_wait();
        let _ = out_reader.join();
        let err_bytes = err_reader.join().unwrap_or_default();
        let err_text = String::from_utf8_lossy(&err_bytes);
        let trimmed = err_text.trim();
        let suffix = if trimmed.is_empty() {
            String::new()
        } else {
            format!(": {trimmed}")
        };
        return Err(CoreError::new(
            "sandbox_launch_rejected",
            &format!("未能确认受控 agy 登录进程完成 Seatbelt 沙箱启动与登记{suffix}"),
        ));
    }

    // Phase 1: Extract Google OAuth URL from stdout (bounded 15s)
    let mut url_buf = Vec::new();
    let deadline = Instant::now() + START_URL_TIMEOUT;
    let auth_url = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(CoreError::new(
                "oauth_url_timeout",
                "等待 agy login 生成 Google 授权链接超时",
            ));
        }
        match out_rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(bytes) => {
                url_buf.extend_from_slice(&bytes);
                let text = String::from_utf8_lossy(&url_buf);
                if let Some(url) = extract_complete_auth_url(&text, false) {
                    break url;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let text = String::from_utf8_lossy(&url_buf);
                if let Some(url) = extract_complete_auth_url(&text, true) {
                    break url;
                }
                managed.kill_and_wait();
                let _ = out_reader.join();
                let err_bytes = err_reader.join().unwrap_or_default();
                let combined = format!("{text}\n{}", String::from_utf8_lossy(&err_bytes));
                let (code, msg) = classify_login_failure(&combined);
                return Err(CoreError::new(code, msg));
            }
        }
    };

    emit_event(
        out,
        json!({
            "event": "auth_url",
            "slot": norm_slot,
            "mode": mode.as_str(),
            "url": auth_url,
            "expected_email": expected_slot_email,
        }),
    );

    // Phase 2: Optionally auto-open inside this slot's Seatbelt-isolated Chromium browser
    // when requested; interactive UI callers pass `--no-browser` so the user can freely
    // choose between Copy Link, Isolated Browser, or any External Browser.
    if auto_open_isolated_browser {
        let browser_res = controlled_browser::launch_controlled_browser(
            storage,
            host,
            network,
            "antigravity",
            &norm_slot,
            Some(&auth_url),
        );
        match browser_res {
            Ok(receipt) => {
                emit_event(
                    out,
                    json!({
                        "event": "browser_launched",
                        "ok": true,
                        "already_running": receipt["already_running"].as_bool().unwrap_or(false),
                        "browser": receipt["browser"],
                        "message": receipt["message"],
                    }),
                );
            }
            Err(err) => {
                emit_event(
                    out,
                    json!({
                        "event": "browser_launched",
                        "ok": false,
                        "code": err.code,
                        "error": err.message,
                    }),
                );
            }
        }
    }

    // Phase 3: Wait for Submit(code/url), Cancel, EOF, SIGTERM, or 5m timeout
    let stdin_rx = spawn_stdin_reader();
    let input_deadline = Instant::now() + USER_INPUT_TIMEOUT;
    let raw_input = loop {
        if cancel_flag.load(Ordering::Relaxed) {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            emit_event(out, json!({"event": "cancelled"}));
            return Ok(());
        }
        let remaining = input_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(CoreError::new(
                "oauth_timeout",
                "等待输入授权码超时，已取消本次登录会话",
            ));
        }
        match stdin_rx.recv_timeout(remaining.min(Duration::from_millis(120))) {
            Ok(StdinCommand::Submit(input)) => break input,
            Ok(StdinCommand::Cancel) | Ok(StdinCommand::Eof) => {
                managed.kill_and_wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                emit_event(out, json!({"event": "cancelled"}));
                return Ok(());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                managed.kill_and_wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                emit_event(out, json!({"event": "cancelled"}));
                return Ok(());
            }
        }
    };

    let sanitized = match sanitize_login_input(&raw_input) {
        Ok(v) => v,
        Err(e) => {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(e);
        }
    };

    // Phase 4: Feed authorization code into `agy`'s stdin and await completion
    emit_event(out, json!({"event": "verifying"}));
    {
        let child = managed
            .child
            .as_mut()
            .ok_or_else(|| CoreError::new("oauth_failed", "agy 登录进程已提前退出"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!("{sanitized}\n");
            let _ = stdin.write_all(line.as_bytes());
            let _ = stdin.flush();
        }
    }

    let finish_deadline = Instant::now() + FINISH_TIMEOUT;
    let status = loop {
        if cancel_flag.load(Ordering::Relaxed) {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            emit_event(out, json!({"event": "cancelled"}));
            return Ok(());
        }
        let child = managed
            .child
            .as_mut()
            .ok_or_else(|| CoreError::new("oauth_failed", "agy 登录进程已提前退出"))?;
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= finish_deadline {
                    managed.kill_and_wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(CoreError::new(
                        "oauth_finish_timeout",
                        "等待 agy 换取 Google 令牌超时，请重试",
                    ));
                }
                thread::sleep(Duration::from_millis(45));
            }
            Err(_) => {
                managed.kill_and_wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(CoreError::new("oauth_wait_failed", "等待 agy 登录结束失败"));
            }
        }
    };
    let rest_stdout = out_reader.join().unwrap_or_default();
    let stderr_bytes = err_reader.join().unwrap_or_default();
    let _ = managed.child.take();

    let phase4_output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&rest_stdout),
        String::from_utf8_lossy(&stderr_bytes)
    );
    if !status.success() && is_hard_terminal_oauth_rejection(&phase4_output) {
        let (code, msg) = classify_login_failure(&phase4_output);
        return Err(CoreError::new(code, msg));
    }

    let temp_home_path = managed
        .temp_home_path()
        .ok_or_else(|| CoreError::new("oauth_temp_dir_missing", "临时隔离目录已失效"))?;
    let profile_dir = temp_home_path.join(".gemini").join("antigravity-cli");
    let unified_path = profile_dir.join(CLI_UNIFIED_TOKEN_FILE);
    let token_on_disk = match fs::read_to_string(&unified_path) {
        Ok(s) => Some((s, true)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => fs::read_to_string(profile_dir.join(CLI_TOKEN_FILE))
            .ok()
            .map(|s| (s, false)),
        Err(_) => {
            return Err(CoreError::new(
                "oauth_token_read_failed",
                "读取 agy 生成的登录凭据文件失败",
            ));
        }
    };

    if !status.success() {
        let allow_onboarding_fallback =
            token_on_disk.is_some() && is_onboarding_plan_selection_output(&phase4_output);
        if !allow_onboarding_fallback {
            let (code, msg) = classify_login_failure(&phase4_output);
            return Err(CoreError::new(code, msg));
        }
    }

    let (raw_token, from_unified_file) = token_on_disk.ok_or_else(|| {
        CoreError::new(
            "oauth_token_file_missing",
            "未在临时隔离目录找到 agy 生成的登录凭据文件",
        )
    })?;

    let now_secs = native::now() as i64;
    let (mut parsed_token, jwt_email) = parse_cli_token_file(&raw_token, from_unified_file, now_secs)?;
    if parsed_token.unified_oauth != mode.is_unified() || parsed_token.expiry_timestamp <= now_secs {
        return Err(CoreError::new(
            "oauth_mode_mismatch",
            "agy 返回的授权模式或有效期不符合本次登录请求，未写入槽位",
        ));
    }

    let mut status_ok = false;
    let mut status_stdout = Vec::new();
    let mut status_stderr = Vec::new();
    for attempt in 0..3u8 {
        if cancel_flag.load(Ordering::Relaxed) {
            emit_event(out, json!({"event": "cancelled"}));
            return Ok(());
        }
        let (ok, out_bytes, err_bytes) = run_sandboxed_agy_status_bounded(
            storage,
            host,
            network,
            &ctx,
            config.block_external_bypasses,
            &deny_ports,
            &canon_binary,
            &binary_sha,
            &norm_slot,
            temp_home_path,
            mode,
            &audit,
            &egress,
            evidence_at,
        )?;
        status_ok = ok;
        status_stdout = out_bytes;
        status_stderr = err_bytes;
        if status_ok {
            break;
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&status_stdout),
            String::from_utf8_lossy(&status_stderr)
        );
        if attempt < 2 && is_transient_status_gateway_failure(&combined) {
            thread::sleep(Duration::from_millis(if attempt == 0 { 350 } else { 700 }));
            continue;
        }
        break;
    }

    let verified_email = if status_ok {
        let mail = status_email(&status_stdout)?;
        if let Some(ref expected) = jwt_email {
            if !expected.trim().eq_ignore_ascii_case(mail.trim()) {
                return Err(CoreError::new(
                    "oauth_email_mismatch",
                    "授权令牌邮箱与 agy 状态邮箱不一致，已拒绝入槽",
                ));
            }
        }
        mail
    } else {
        let status_combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&status_stdout),
            String::from_utf8_lossy(&status_stderr)
        );
        if is_onboarding_plan_selection_output(&status_combined)
            || is_onboarding_plan_selection_output(&phase4_output)
        {
            let token_mail = jwt_email.as_deref().and_then(validate_single_email_token);
            let prompt_mail = extract_authenticated_email_from_agy_output(&phase4_output)
                .or_else(|| extract_authenticated_email_from_agy_output(&status_combined));
            if let (Some(ref tm), Some(ref pm)) = (&token_mail, &prompt_mail) {
                if !tm.eq_ignore_ascii_case(pm) {
                    return Err(CoreError::new(
                        "oauth_email_mismatch",
                        "授权令牌邮箱与 agy 输出邮箱不一致，已拒绝入槽",
                    ));
                }
            }
            let Some(resolved) = token_mail.or(prompt_mail) else {
                return Err(CoreError::new(
                    "oauth_status_missing_email",
                    "该账号尚未完成套餐选择且凭据中缺少可验证邮箱，请先在客户端完成首次套餐选择后再导入",
                ));
            };
            parsed_token.onboarding_incomplete = true;
            resolved
        } else {
            let (code, msg) = classify_login_failure(&status_combined);
            return Err(CoreError::new(code, msg));
        }
    };
    if let Some(ref expected) = expected_slot_email {
        if !expected.trim().eq_ignore_ascii_case(verified_email.trim()) {
            return Err(CoreError::new(
                "oauth_account_mismatch",
                &format!(
                    "授权邮箱与槽位 {norm_slot} 原存档不一致，未覆盖原存档；请在对应槽位重新授权。"
                ),
            ));
        }
    }
    parsed_token.email = verified_email;

    // Phase 6: Persist encrypted vault (and live-sync only if this slot is currently active)
    let saved = store_oauth_result(storage, &norm_slot, parsed_token)?;
    emit_event(
        out,
        json!({
            "event": "completed",
            "status": "ok",
            "result": saved,
        }),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_google_oauth_url_and_ignores_incomplete_prefix() {
        assert!(extract_complete_auth_url(
            "Open https://accounts.google.com/o/oauth2/auth?client_id=abc",
            false
        )
        .is_none());
        assert_eq!(
            extract_complete_auth_url(
                "Open https://accounts.google.com/o/oauth2/auth?client_id=abc\nPaste code:",
                false
            )
            .as_deref(),
            Some("https://accounts.google.com/o/oauth2/auth?client_id=abc")
        );
        assert!(extract_complete_auth_url(
            "https://evil.example.com/o/oauth2/auth?x=1\n",
            false
        )
        .is_none());
    }

    #[test]
    fn parses_agy_version_and_status_email() {
        assert_eq!(parse_version_triple("1.6.1\n"), Some((1, 6, 1)));
        assert_eq!(parse_version_triple("agy v1.5.28-beta\n"), Some((1, 5, 28)));
        assert_eq!(
            status_email(b"Signed in as user@example.com (Google OAuth).\n").unwrap(),
            "user@example.com"
        );
        assert_eq!(
            status_email(b"Signed in as user@example.com.\n").unwrap(),
            "user@example.com"
        );
        assert!(status_email(b"Signed in as a@b.com\nSigned in as c@d.com\n").is_err());
        assert_eq!(
            sanitize_login_input("  https://antigravity.google/oauth-callback?code=abc&state=xyz \n").unwrap(),
            "https://antigravity.google/oauth-callback?code=abc&state=xyz"
        );
        assert_eq!(
            sanitize_login_input("Authorization code:\nhttps://antigravity.google/oauth-callback?code=abc\n").unwrap(),
            "https://antigravity.google/oauth-callback?code=abc"
        );
        assert!(sanitize_login_input("https://antigravity.google/oauth-callback").is_err());
        assert_eq!(
            classify_login_failure("Error: oauth callback state mismatch").0,
            "oauth_callback_url_stripped"
        );
        assert_eq!(
            classify_login_failure("Error: could not verify saved credentials: Forbidden").0,
            "oauth_network_failed"
        );
        assert_eq!(
            classify_login_failure("HTTP/1.1 502 Bad Gateway (Channel Or Upstream Blocked)").0,
            "oauth_network_failed"
        );
        assert_eq!(
            classify_login_failure(
                "Error: not signed in (incomplete unified onboarding); run 'agy login' to sign in"
            )
            .0,
            "oauth_plan_selection_pending"
        );
        assert_eq!(
            extract_authenticated_email_from_agy_output("Select a plan for xdwyzroot@gmail.com:\n")
                .as_deref(),
            Some("xdwyzroot@gmail.com")
        );
    }
}

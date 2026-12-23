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
    audit_store::AuditSystem,
    commands::ReadRunner,
    controlled_browser,
    macos::{Macos, Mutator},
    native,
    network_client::{NetworkClient, Transport},
    sandbox_launch,
    services::ServiceSystem,
    storage::StateStore,
};
use agent_watch_core::error::{CoreError, Result};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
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
    let mut cmd = Command::new(binary);
    cmd.arg("--version");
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

fn resolve_verified_gateway_proxy_url(storage: &StateStore) -> Result<String> {
    let rt = sandbox_launch::read_runtime_state(storage)?;
    if rt.is_null() || rt["sandbox_ready"] != Value::Bool(true) {
        return Err(CoreError::new(
            "seatbelt_daemon_unavailable",
            "Seatbelt 监管后台尚未就绪，拒绝脱离受控网关发起 Google 授权",
        ));
    }
    let endpoint = rt["gateway_endpoint"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                "seatbelt_gateway_unavailable",
                "Seatbelt 受控网关地址未就绪，请先确认后台守护运行正常",
            )
        })?;
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        Ok(endpoint.to_string())
    } else {
        Ok(format!("http://{endpoint}"))
    }
}

fn build_isolated_agy_command(
    binary: &Path,
    temp_home: &Path,
    proxy_url: &str,
    mode: OAuthLoginMode,
) -> Command {
    let mut cmd = Command::new(binary);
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
        .env("HTTP_PROXY", proxy_url)
        .env("HTTPS_PROXY", proxy_url)
        .env("ALL_PROXY", proxy_url)
        .env("http_proxy", proxy_url)
        .env("https_proxy", proxy_url)
        .env("all_proxy", proxy_url)
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("no_proxy", "localhost,127.0.0.1,::1")
        .env_remove("GEMINI_API_KEY")
        .env_remove("GOOGLE_API_KEY")
        .env_remove("GOOGLE_APPLICATION_CREDENTIALS")
        .env_remove("AGY_ADC_AUTH")
        .env_remove("GOOGLE_GEMINI_BASE_URL")
        .env_remove("CLOUD_CODE_URL");
    cmd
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
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::new(
            "oauth_code_rejected",
            "授权码或回调链接包含非法控制字符",
        ));
    }
    Ok(trimmed.to_string())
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
        .filter(|&ts| ts > 0)
        .unwrap_or_else(|| {
            let expires_in = token_obj
                .get("expires_in")
                .and_then(Value::as_i64)
                .unwrap_or(0);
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
        },
        jwt_email,
    ))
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
    } else if lower.contains("invalid_grant") || lower.contains("invalid authorization code") {
        (
            "oauth_code_rejected",
            "授权码无效或已过期，请重新复制授权链接并重试",
        )
    } else if lower.contains("access_denied") {
        ("oauth_denied", "Google 授权被取消或拒绝")
    } else if lower.contains("dial tcp")
        || lower.contains("context deadline exceeded")
        || lower.contains("connection refused")
        || lower.contains("network")
    {
        (
            "oauth_network_failed",
            "通过受控网关换取 Google 令牌失败，请检查代理节点连通性",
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
    let proxy_url = resolve_verified_gateway_proxy_url(storage)?;
    let temp_home = IsolatedTempHome::create()?;

    let mut cmd = build_isolated_agy_command(&binary, &temp_home.path, &proxy_url, mode);
    cmd.args(["login", "--no-browser"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|_| CoreError::new("agy_spawn_failed", "启动 agy login --no-browser 失败"))?;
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

    // Phase 2: Auto-open inside this slot's Seatbelt-isolated Chromium browser.
    // Failure does not abort the flow because the UI still exposes Copy & manual paste.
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

    // Phase 3: Wait for Submit(code/url), Cancel, EOF, or 5m timeout
    let stdin_rx = spawn_stdin_reader();
    let raw_input = match stdin_rx.recv_timeout(USER_INPUT_TIMEOUT) {
        Ok(StdinCommand::Submit(input)) => input,
        Ok(StdinCommand::Cancel) | Ok(StdinCommand::Eof) => {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            emit_event(out, json!({"event": "cancelled"}));
            return Ok(());
        }
        Err(_) => {
            managed.kill_and_wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(CoreError::new(
                "oauth_timeout",
                "等待输入授权码超时，已取消本次登录会话",
            ));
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

    if !status.success() {
        let combined = format!(
            "{}\n{}\n{}",
            String::from_utf8_lossy(&url_buf),
            String::from_utf8_lossy(&rest_stdout),
            String::from_utf8_lossy(&stderr_bytes)
        );
        let (code, msg) = classify_login_failure(&combined);
        return Err(CoreError::new(code, msg));
    }

    // Phase 5: Read generated token file from isolated HOME and verify email via `agy login --status`
    let temp_home_path = managed
        .temp_home_path()
        .ok_or_else(|| CoreError::new("oauth_temp_dir_missing", "临时隔离目录已失效"))?;
    let profile_dir = temp_home_path.join(".gemini").join("antigravity-cli");
    let unified_path = profile_dir.join(CLI_UNIFIED_TOKEN_FILE);
    let (raw_token, from_unified_file) = match fs::read_to_string(&unified_path) {
        Ok(s) => (s, true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => (
            fs::read_to_string(profile_dir.join(CLI_TOKEN_FILE)).map_err(|_| {
                CoreError::new(
                    "oauth_token_file_missing",
                    "未在临时隔离目录找到 agy 生成的登录凭据文件",
                )
            })?,
            false,
        ),
        Err(_) => {
            return Err(CoreError::new(
                "oauth_token_read_failed",
                "读取 agy 生成的登录凭据文件失败",
            ));
        }
    };

    let now_secs = native::now() as i64;
    let (mut parsed_token, jwt_email) = parse_cli_token_file(&raw_token, from_unified_file, now_secs)?;
    if parsed_token.unified_oauth != mode.is_unified() || parsed_token.expiry_timestamp <= now_secs {
        return Err(CoreError::new(
            "oauth_mode_mismatch",
            "agy 返回的授权模式或有效期不符合本次登录请求，未写入槽位",
        ));
    }

    let mut status_cmd = build_isolated_agy_command(&binary, temp_home_path, &proxy_url, mode);
    status_cmd.args(["login", "--status"]);
    let (status_ok, status_stdout, status_stderr) =
        run_command_bounded(status_cmd, STATUS_TIMEOUT)?;
    if !status_ok {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&status_stdout),
            String::from_utf8_lossy(&status_stderr)
        );
        let (code, msg) = classify_login_failure(&combined);
        return Err(CoreError::new(code, msg));
    }
    let verified_email = status_email(&status_stdout)?;
    if let Some(ref expected) = jwt_email {
        if !expected.trim().eq_ignore_ascii_case(verified_email.trim()) {
            return Err(CoreError::new(
                "oauth_email_mismatch",
                "授权令牌邮箱与 agy 状态邮箱不一致，已拒绝入槽",
            ));
        }
    }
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
        assert!(status_email(b"Signed in as a@b.com\nSigned in as c@d.com\n").is_err());
    }
}

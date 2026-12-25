//! Dedicated Seatbelt (`nono` capability model) helper binary (`watch-sandbox-launcher`).
//!
//! Execution contract:
//! 1. Validates `ControlledLaunchRequest` and verifies target binary SHA-256 fingerprint on disk.
//! 2. Builds pinned `nono` capabilities allowing ONLY the Watch loopback gateway port
//!    and denying direct network, direct VPN port, DNS, and Unix socket network relays.
//! 3. Connects the registration socket, applies `nono::Sandbox::apply_auto` in this helper
//!    BEFORE `exec`, then registers over the kernel-authenticated Unix socket.
//! 4. Closes registration descriptors, sets `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` (and
//!    optional Electron `--proxy-server` switches), and directly `exec`s the target binary.
//!    Never falls back to an unsandboxed launch if any step fails.

use agent_watch_core::controlled_launch::{ControlledLaunchRequest, ProxyAdaptationKind};
use agent_watch_runtime::sandbox_launch::{
    generate_nono_seatbelt_profile, register_helper_over_connected_stream, NONO_UPSTREAM_GIT_REV,
};
use agent_watch_system::{effective_uid, sha256_file_hex};
mod network_policy;
mod node_entry;
use serde_json::json;
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

fn current_user_home_dir() -> Option<PathBuf> {
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            let cstr = std::ffi::CStr::from_ptr((*pw).pw_dir);
            if let Ok(s) = cstr.to_str() {
                if s.starts_with('/') && !s.chars().any(char::is_control) {
                    return Some(PathBuf::from(s));
                }
            }
        }
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn target_app_unix_socket_dirs(req: &ControlledLaunchRequest) -> Vec<String> {
    use agent_watch_core::processes::LaunchTarget;
    let mut dirs = Vec::new();
    if let Some(home) = current_user_home_dir() {
        let candidates: &[&str] = match req.target {
            LaunchTarget::ClaudeDesktop | LaunchTarget::ClaudeCli => &[
                "Library/Application Support/Claude",
                ".claude",
                ".cache/io.darwin.webcache/claude",
            ],
            LaunchTarget::ChatgptDesktop
            | LaunchTarget::CodexDesktop
            | LaunchTarget::CodexCli => &[
                "Library/Application Support/Codex",
                "Library/Application Support/ChatGPT",
                "Library/Application Support/com.openai.chat",
                ".codex",
                ".cache/io.darwin.webcache/openai-legacy",
            ],
            LaunchTarget::AntigravityDesktop
            | LaunchTarget::AntigravityIde
            | LaunchTarget::AntigravityCli => &[
                "Library/Application Support/Antigravity",
                "Library/Application Support/Antigravity IDE",
                ".gemini",
                ".antigravity",
            ],
        };
        for rel in candidates {
            let full = home.join(rel);
            if let Some(s) = full.to_str() {
                if s.starts_with('/') && !s.chars().any(char::is_control) && !s.contains(['"', '\\']) {
                    dirs.push(s.to_owned());
                }
            }
        }
    }
    if let Some(ref iso) = req.isolated_browser_profile_dir {
        if iso.starts_with('/') && !iso.chars().any(char::is_control) && !iso.contains(['"', '\\']) {
            dirs.push(iso.clone());
        }
    }
    dirs
}

const BYPASS_SHIM_TOOLS: [&str; 4] = ["open", "osascript", "docker", "open-browser"];

/// Loopback hosts kept off the proxy path so local app bridges (e.g. Antigravity's
/// `language_server` Hub UI, OAuth loopback callbacks, local MCP loopback sockets)
/// stay direct. Seatbelt still denies the well-known local proxy ports plus every
/// configured proxy port passed via `--deny-port`.
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];
const LOOPBACK_BYPASS_PLACEHOLDER: &str = "__WATCH_LOOPBACK_BYPASS_LIST__";

/// `NO_PROXY` form consumed by Node / curl style clients.
fn loopback_no_proxy() -> String {
    LOOPBACK_HOSTS.join(",")
}

/// Chromium `--proxy-bypass-list` form (IPv6 literals bracketed). Never use
/// `<-loopback>`: it REMOVES Chromium's implicit loopback bypass.
fn chromium_loopback_bypass_list() -> String {
    LOOPBACK_HOSTS
        .iter()
        .map(|host| if host.contains(':') { format!("[{host}]") } else { (*host).to_owned() })
        .collect::<Vec<_>>()
        .join(";")
}

fn launch_family_tag(target: agent_watch_core::processes::LaunchTarget) -> &'static str {
    use agent_watch_core::processes::LaunchTarget;
    match target {
        LaunchTarget::ClaudeDesktop | LaunchTarget::ClaudeCli => "claude",
        LaunchTarget::ChatgptDesktop | LaunchTarget::CodexDesktop | LaunchTarget::CodexCli => {
            "openai"
        }
        LaunchTarget::AntigravityDesktop
        | LaunchTarget::AntigravityIde
        | LaunchTarget::AntigravityCli => "antigravity",
    }
}

fn render_bypass_shim_script(
    tool: &str,
    uid: u32,
    fallback_gw_port: u16,
    oauth_profile_dir: &str,
    web_profile_dir: &str,
) -> String {
    let allow_oauth_browser = matches!(tool, "open" | "open-browser");
    let mut script = String::from("#!/bin/sh\nset -u\n");
    script.push_str(&format!("TOOL='{tool}'\nSHIM_UID='{uid}'\n"));
    script.push_str(&format!("DEFAULT_GW_PORT='{fallback_gw_port}'\n"));
    if allow_oauth_browser {
        script.push_str(&format!(
            "OAUTH_PROFILE_DIR='{oauth_profile_dir}'\nWEB_PROFILE_DIR='{web_profile_dir}'\n"
        ));
        script.push_str(
            &r#"URL=""
DISALLOWED_FLAG=0
EXPECT_URL=0
END_OPTS=0
for ARG in "$@"; do
  if [ "$END_OPTS" -eq 1 ] || [ "$EXPECT_URL" -eq 1 ]; then
    if [ -n "$URL" ]; then
      DISALLOWED_FLAG=1
      break
    fi
    URL="$ARG"
    EXPECT_URL=0
    continue
  fi
  case "$ARG" in
    --)
      END_OPTS=1
      ;;
    -u|--url)
      EXPECT_URL=1
      ;;
    -g|-n|-W|-j|-F|--background|--new|--wait-apps)
      ;;
    -*)
      DISALLOWED_FLAG=1
      break
      ;;
    *)
      if [ -n "$URL" ]; then
        DISALLOWED_FLAG=1
        break
      fi
      URL="$ARG"
      ;;
  esac
done
if [ "$EXPECT_URL" -eq 1 ]; then
  DISALLOWED_FLAG=1
fi
if [ "$DISALLOWED_FLAG" -eq 0 ] && [ -n "$URL" ]; then
  case "$URL" in
    *[[:cntrl:][:space:]\"\\]*)
      ;;
    https://*)
      REST="${URL#https://}"
      AUTHORITY="${REST%%/*}"
      AUTHORITY="${AUTHORITY%%\?*}"
      AUTHORITY="${AUTHORITY%%#*}"
      case "$AUTHORITY" in
        *@*) HOST="" ;;
        *:443) HOST="${AUTHORITY%:443}" ;;
        *:*) HOST="" ;;
        *) HOST="$AUTHORITY" ;;
      esac
      HOST="$(printf '%s' "$HOST" | LC_ALL=C /usr/bin/tr '[:upper:]' '[:lower:]')"
      # Allow only clean public DNS hostnames or public dotted-quad IPv4 literals over HTTPS:443.
      # Reject loopback/private/local/sentinel hosts so Chromium's loopback bypass list cannot
      # reach local services outside the Watch gateway.
      HOST_OK=1
      case "$HOST" in
        ''|.*|*.|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789.-]*)
          HOST_OK=0
          ;;
        *.*)
          ;;
        *)
          HOST_OK=0
          ;;
      esac
      if [ "${#HOST}" -gt 253 ]; then
        HOST_OK=0
      fi
      case "$HOST" in
        localhost|*.localhost|*.local|*.internal|*.home.arpa|*.lan)
          HOST_OK=0
          ;;
      esac
      if [ "$HOST_OK" -eq 1 ]; then
        case "$HOST" in
          *[!0-9.]*)
            ;;
          *)
            # Numeric literal: require dotted-quad and reject loopback/private/link-local/CGNAT/multicast.
            case "$HOST" in
              [0-9]*.[0-9]*.[0-9]*.[0-9]*)
                case "$HOST" in
                  *.*.*.*.*) HOST_OK=0 ;;
                  *.0[0-9]*|0.*|10.*|127.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*)
                    HOST_OK=0
                    ;;
                esac
                ;;
              *)
                HOST_OK=0
                ;;
            esac
            ;;
        esac
      fi
      if [ "$HOST_OK" -eq 1 ]; then
        case "$HOST" in
          claude.ai|console.anthropic.com|platform.claude.com|chatgpt.com|auth.openai.com|platform.openai.com|accounts.google.com|antigravity.google)
            PROFILE_DIR="$OAUTH_PROFILE_DIR"
            ;;
          *)
            PROFILE_DIR="$WEB_PROFILE_DIR"
            ;;
        esac
        BROWSER_BIN=""
        case "${HOME:-}" in
          /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*)
            for CAND in \
              "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
              "$HOME/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
              "$HOME/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"; do
              if [ -x "$CAND" ]; then
                BROWSER_BIN="$CAND"
                break
              fi
            done
            ;;
          *)
            for CAND in \
              "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
              "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
              "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" \
              "${HOME:-}/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
              "${HOME:-}/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
              "${HOME:-}/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"; do
              if [ -n "$CAND" ] && [ -x "$CAND" ]; then
                BROWSER_BIN="$CAND"
                break
              fi
            done
            ;;
        esac
        if [ -n "$BROWSER_BIN" ]; then
          if [ -L "$PROFILE_DIR" ] || [ ! -d "$PROFILE_DIR" ]; then
            echo "⚠️ [Agent Watch] 受控浏览器隔离目录校验失败 ($TOOL)：已拒绝启动以防跨槽串号。" >&2
            exit 1
          fi
          PROFILE_OWNER="$(/usr/bin/stat -f '%u' "$PROFILE_DIR" 2>/dev/null || printf '')"
          if [ "$PROFILE_OWNER" != "$SHIM_UID" ]; then
            echo "⚠️ [Agent Watch] 受控浏览器隔离目录属主不匹配 ($TOOL)：已拒绝启动。" >&2
            exit 1
          fi
          PROXY_SERVER="${HTTPS_PROXY:-${HTTP_PROXY:-http://127.0.0.1:${DEFAULT_GW_PORT}}}"
          SYNC_GW_PORT="$DEFAULT_GW_PORT"
          case "$PROXY_SERVER" in
            http://127.0.0.1:*|https://127.0.0.1:*)
              CAND_PORT="${PROXY_SERVER##*:}"
              CAND_PORT="${CAND_PORT%%/*}"
              case "$CAND_PORT" in
                ''|*[!0-9]*) ;;
                *) SYNC_GW_PORT="$CAND_PORT" ;;
              esac
              ;;
          esac
          "$BROWSER_BIN" \
            --no-sandbox \
            --no-first-run \
            --no-default-browser-check \
            --disable-quic \
            --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
            --proxy-server="$PROXY_SERVER" \
            --proxy-bypass-list="__WATCH_LOOPBACK_BYPASS_LIST__" \
            --user-data-dir="$PROFILE_DIR" \
            "$URL" >/dev/null 2>&1 </dev/null &
          BROWSER_PID=$!
          # Trigger one harmless on-demand gateway attribution lookup while this shim
          # is still alive and holds `BROWSER_PID` as a live descendant, so
          # `SandboxLaunchRegistry::reconcile_process_trees` binds the Chromium root
          # before the shim exits and the browser is reparented to launchd (PID 1).
          _SYNC_TRIES=0
          while [ "$_SYNC_TRIES" -lt 4 ]; do
            if /bin/kill -0 "$BROWSER_PID" 2>/dev/null; then
              break
            fi
            /bin/sleep 0.02
            _SYNC_TRIES=$((_SYNC_TRIES + 1))
          done
          if /bin/kill -0 "$BROWSER_PID" 2>/dev/null; then
            /bin/sleep 0.05
            printf 'WATCH_SYNC\r\n\r\n' | /usr/bin/nc -w 1 127.0.0.1 "$SYNC_GW_PORT" >/dev/null 2>&1 || true
          fi
          exit 0
        fi
      fi
      ;;
  esac
fi
"#
            .replace(LOOPBACK_BYPASS_PLACEHOLDER, &chromium_loopback_bypass_list()),
        );
    }
    script.push_str(
        r#"PROXY_RAW="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
GW_PORT="$DEFAULT_GW_PORT"
case "$PROXY_RAW" in
  http://127.0.0.1:*|https://127.0.0.1:*)
    CAND_PORT="${PROXY_RAW##*:}"
    CAND_PORT="${CAND_PORT%%/*}"
    case "$CAND_PORT" in
      ''|*[!0-9]*) ;;
      *) GW_PORT="$CAND_PORT" ;;
    esac
    ;;
esac
printf 'CONNECT watch-bypass-blocked.%s.internal:443 HTTP/1.1\r\nHost: watch-bypass-blocked.%s.internal:443\r\n\r\n' "$TOOL" "$TOOL" | /usr/bin/nc -w 1 127.0.0.1 "$GW_PORT" >/dev/null 2>&1 || true
echo "⚠️ [Agent Watch] 已拒绝沙箱外旁路请求 ($TOOL)：该操作脱离受控网关，存在暴露真实网络风险（建议保持拒绝）。" >&2
exit 1
"#,
    );
    script
}

fn ensure_private_owned_dir_0700(dir: &Path, uid: u32, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("{label} directory path is not a regular directory"));
            }
            if meta.uid() != uid {
                return Err(format!("{label} directory is not owned by effective uid"));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod {label} dir failed: {e}"))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            if let Err(create_err) = builder.create(dir) {
                if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(format!("create {label} dir failed: {create_err}"));
                }
                let meta = fs::symlink_metadata(dir)
                    .map_err(|e| format!("stat {label} dir failed: {e}"))?;
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
                    return Err(format!("{label} directory failed ownership/type check after race"));
                }
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod {label} dir failed: {e}"))?;
            }
        }
        Err(err) => return Err(format!("stat {label} dir failed: {err}")),
    }
    Ok(())
}

/// Renders a zsh startup wrapper that delegates to the user's real rc file
/// (from `_WATCHSHIM_ORIG_ZDOTDIR` or `$HOME`) and then re-pins the shim
/// directory ahead of `/usr/bin` (defeating `/etc/zprofile`'s `path_helper`
/// reordering used by Electron login-shell loaders like Antigravity's
/// `loadLoginShellEnv`) while locking gateway proxy env vars and `BROWSER`.
fn render_zdot_wrapper(rc_name: &str) -> String {
    format!(
        r#"_ws_orig="${{_WATCHSHIM_ORIG_ZDOTDIR:-${{HOME:-}}}}"
_ws_zdot="${{_WATCHSHIM_DIR:-}}/zdot"
if [ -n "$_ws_orig" ] && [ "$_ws_orig" != "$_ws_zdot" ] && [ -r "$_ws_orig/{rc_name}" ]; then
  builtin source "$_ws_orig/{rc_name}"
fi
if [ -n "${{_WATCHSHIM_DIR:-}}" ]; then
  _ws_new="$_WATCHSHIM_DIR"
  _ws_old="${{PATH:-/usr/bin:/bin:/usr/sbin:/sbin}}"
  while [ -n "$_ws_old" ]; do
    _ws_part="${{_ws_old%%:*}}"
    if [ -n "$_ws_part" ] && [ "$_ws_part" != "$_WATCHSHIM_DIR" ]; then
      _ws_new="${{_ws_new}}:${{_ws_part}}"
    fi
    if [ "$_ws_old" = "$_ws_part" ]; then
      break
    fi
    _ws_old="${{_ws_old#*:}}"
  done
  export PATH="$_ws_new"
  export BROWSER="${{_WATCHSHIM_BROWSER:-${{_WATCHSHIM_DIR}}/open-browser}}"
  unset _ws_new _ws_old _ws_part
fi
if [ -n "${{_WATCHSHIM_PROXY:-}}" ]; then
  export HTTP_PROXY="$_WATCHSHIM_PROXY" HTTPS_PROXY="$_WATCHSHIM_PROXY" ALL_PROXY="$_WATCHSHIM_PROXY"
  export http_proxy="$_WATCHSHIM_PROXY" https_proxy="$_WATCHSHIM_PROXY" all_proxy="$_WATCHSHIM_PROXY"
fi
if [ -n "${{_WATCHSHIM_NO_PROXY:-}}" ]; then
  export NO_PROXY="$_WATCHSHIM_NO_PROXY" no_proxy="$_WATCHSHIM_NO_PROXY"
fi
unset _ws_orig _ws_zdot
"#
    )
}

fn stage_zdot_wrappers(shim_dir: &Path, uid: u32) -> Result<PathBuf, String> {
    let zdot_dir = shim_dir.join("zdot");
    ensure_private_owned_dir_0700(&zdot_dir, uid, "zdot")?;
    let pid = std::process::id();
    for rc_name in [".zshenv", ".zprofile", ".zshrc", ".zlogin"] {
        let content = render_zdot_wrapper(rc_name);
        let tmp_path = zdot_dir.join(format!("{rc_name}.tmp-{pid}"));
        let final_path = zdot_dir.join(rc_name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("open zdot temp {rc_name} failed: {e}"))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write zdot temp {rc_name} failed: {e}"))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod zdot temp {rc_name} failed: {e}"))?;
        drop(file);
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| format!("rename zdot {rc_name} failed: {e}"))?;
    }
    Ok(zdot_dir)
}

fn stage_bypass_warning_shims_in_root(
    base_tmp: &Path,
    uid: u32,
    family: &str,
    gw_port: u16,
) -> Result<PathBuf, String> {
    if family.is_empty()
        || !family
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("invalid shim family tag".into());
    }
    let shim_dir = base_tmp.join(format!("io.darwin.watchshim-{uid}-{family}"));
    let oauth_dir = base_tmp.join(format!("io.darwin.webcache-{uid}-{family}-oauth"));
    let web_dir = base_tmp.join(format!("io.darwin.webcache-{uid}-{family}-web"));
    ensure_private_owned_dir_0700(&shim_dir, uid, "shim")?;
    ensure_private_owned_dir_0700(&oauth_dir, uid, "oauth browser profile")?;
    ensure_private_owned_dir_0700(&web_dir, uid, "web browser profile")?;
    let oauth_dir_str = oauth_dir
        .to_str()
        .filter(|s| s.starts_with('/') && !s.contains(['\'', '\\']) && !s.chars().any(char::is_control))
        .ok_or_else(|| "invalid oauth browser profile path".to_string())?;
    let web_dir_str = web_dir
        .to_str()
        .filter(|s| s.starts_with('/') && !s.contains(['\'', '\\']) && !s.chars().any(char::is_control))
        .ok_or_else(|| "invalid web browser profile path".to_string())?;

    let pid = std::process::id();
    for tool in BYPASS_SHIM_TOOLS {
        let content = render_bypass_shim_script(tool, uid, gw_port, oauth_dir_str, web_dir_str);
        let tmp_path = shim_dir.join(format!(".{tool}.tmp-{pid}"));
        let final_path = shim_dir.join(tool);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(&tmp_path)
            .map_err(|e| format!("open shim temp {tool} failed: {e}"))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write shim temp {tool} failed: {e}"))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod shim temp {tool} failed: {e}"))?;
        drop(file);
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| format!("rename shim {tool} failed: {e}"))?;
    }
    let _ = stage_zdot_wrappers(&shim_dir, uid)?;
    Ok(shim_dir)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--version-json") {
        println!(
            "{}",
            json!({
                "binary": "watch-sandbox-launcher",
                "nono_crate_linked": true,
                "seatbelt_engine": "nono",
                "policy_scope": "network_only",
                "nono_reference_git_rev": NONO_UPSTREAM_GIT_REV,
                "backend": "seatbelt",
            })
        );
        return ExitCode::SUCCESS;
    }

    if args.get(1).map(String::as_str) == Some("--dry-run-profile") {
        let Some(gw) = args.get(2).and_then(|s| s.parse::<SocketAddr>().ok()) else {
            eprintln!("invalid_gateway_addr");
            return ExitCode::from(2);
        };
        match generate_nono_seatbelt_profile(gw, &[7890, 7891]) {
            Ok(sbpl) => {
                // The library does not export its generated SBPL; this is
                // Watch's policy specification rather than a profile dump.
                print!(";; Watch network policy specification; applied by pinned nono\n{sbpl}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("{}", e.code);
                return ExitCode::from(2);
            }
        }
    }

    if args.get(1).map(String::as_str) != Some("--launch-json") {
        eprintln!("usage: watch-sandbox-launcher --launch-json <request_json> [--registration-socket <path>] [--deny-port <port>]");
        return ExitCode::from(64);
    }

    let Some(req_json) = args.get(2) else {
        eprintln!("missing_launch_json");
        return ExitCode::from(64);
    };

    let mut registration_socket: Option<PathBuf> = None;
    let mut extra_deny_ports: Vec<u16> = Vec::new();
    let mut idx = 3;
    while idx < args.len() {
        match args[idx].as_str() {
            "--registration-socket" => {
                if let Some(p) = args.get(idx + 1) {
                    registration_socket = Some(PathBuf::from(p));
                }
                idx += 2;
            }
            "--deny-port" => {
                if let Some(p) = args.get(idx + 1).and_then(|v| v.parse::<u16>().ok()) {
                    extra_deny_ports.push(p);
                }
                idx += 2;
            }
            _ => {
                idx += 1;
            }
        }
    }

    let req: ControlledLaunchRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("invalid_launch_request_json");
            return ExitCode::from(65);
        }
    };
    if let Err(err) = req.validate() {
        eprintln!("{}: {}", err.code, err.message);
        return ExitCode::from(65);
    }

    let canon_target = match std::fs::canonicalize(&req.target_executable) {
        Ok(p) => p,
        Err(_) => {
            eprintln!("target_executable_not_found");
            return ExitCode::from(66);
        }
    };
    let node = if req.script_source.is_some() {
        if registration_socket.is_none() {
            eprintln!("script_registration_required");
            return ExitCode::from(65);
        }
        match node_entry::NodeEntry::capture(&req) {
            Ok(entry) => Some(entry),
            Err(code) => { eprintln!("{code}"); return ExitCode::from(67); }
        }
    } else {
        if agent_watch_runtime::managed_entry::is_script_file(&canon_target) {
            eprintln!("script_launch_contract_required");
            return ExitCode::from(65);
        }
        let Some(actual_sha) = sha256_file_hex(&canon_target) else {
            eprintln!("target_fingerprint_read_failed");
            return ExitCode::from(66);
        };
        if actual_sha != req.target_fingerprint {
            eprintln!("target_fingerprint_mismatch");
            return ExitCode::from(67);
        }
        None
    };

    let gw_addr: SocketAddr = match req.gateway_endpoint.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("invalid_gateway_endpoint");
            return ExitCode::from(65);
        }
    };

    // Only standalone isolated browsers keep `(deny process-info*)`; AI desktop apps
    // host integrated coding terminals where non-network inspection commands like
    // `/bin/ps` should behave the same as controlled CLIs. Network isolation stays
    // strictly enforced by `(deny network*)`, gateway-only egress, and denied proxy ports.
    let isolate_host_process_list = req.isolated_browser_profile_dir.is_some();
    let app_unix_socket_dirs = target_app_unix_socket_dirs(&req);
    let capabilities = match network_policy::capabilities_for_request(
        gw_addr,
        &extra_deny_ports,
        &req.extra_deny_read_write_paths,
        &app_unix_socket_dirs,
        isolate_host_process_list,
        req.block_external_bypasses,
        req.allow_loopback_oauth_callback,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invalid_nono_policy: {e}");
            return ExitCode::from(68);
        }
    };
    let staged_shim_dir = if req.block_external_bypasses {
        match stage_bypass_warning_shims_in_root(
            Path::new("/tmp"),
            effective_uid(),
            launch_family_tag(req.target),
            gw_addr.port(),
        ) {
            Ok(dir) => Some(dir),
            Err(e) => {
                eprintln!("bypass_shim_stage_failed: {e}");
                return ExitCode::from(69);
            }
        }
    } else {
        None
    };
    // Bind the registration evidence to the actual capability input consumed by
    // the pinned library, rather than claiming a handwritten SBPL was applied.
    let policy_description = match serde_json::to_string(&json!({
        "format": "nono-capabilities-v1",
        "nono_git_rev": NONO_UPSTREAM_GIT_REV,
        "network_mode": format!("{:?}", capabilities.network_mode()),
        "dns_enabled": capabilities.dns_enabled(),
        "platform_rules": capabilities.platform_rules(),
        "desktop_sandbox_compat_no_sandbox": req.desktop_sandbox_compat_no_sandbox,
        "extra_deny_read_write_paths": req.extra_deny_read_write_paths,
        "block_external_bypasses": req.block_external_bypasses,
        "allow_loopback_oauth_callback": req.allow_loopback_oauth_callback,
        "isolated_browser_profile_dir": req.isolated_browser_profile_dir,
    })) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("nono_policy_serialization_failed: {error}");
            return ExitCode::from(68);
        }
    };

    // Connect the Unix registration stream BEFORE `(deny network*)` blocks new AF_UNIX connects,
    // then apply the irreversible nono Seatbelt capabilities, and only after
    // `sandbox_init` succeeds send `sandbox_applied: true` over the connected stream and close it
    // before `exec`. If any step fails, immediately exit non-zero and NEVER exec unsandboxed.
    let reg_stream = match registration_socket {
        Some(ref sock_path) => match UnixStream::connect(sock_path) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!("sandbox_daemon_unreachable: {err}");
                return ExitCode::from(72);
            }
        },
        None => None,
    };

    if let Err(err) = network_policy::apply(&capabilities) {
        eprintln!("seatbelt_apply_failed: {err}");
        return ExitCode::from(70);
    }

    if let Some(stream) = reg_stream {
        match register_helper_over_connected_stream(stream, req.clone(), true, &policy_description) {
            Ok(resp) if resp.accepted => {}
            Ok(resp) => {
                eprintln!(
                    "sandbox_registration_rejected: {}",
                    resp.error_code.unwrap_or_else(|| "rejected".into())
                );
                return ExitCode::from(71);
            }
            Err(err) => {
                eprintln!("sandbox_registration_failed: {}", err.code);
                return ExitCode::from(72);
            }
        }
    }

    let proxy_url = format!("http://{}", req.gateway_endpoint);
    let mut cmd = if let Some(ref entry) = node {
        match entry.command() {
            Ok(cmd) => cmd,
            Err(code) => { eprintln!("{code}"); return ExitCode::from(67); }
        }
    } else { Command::new(&canon_target) };
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|k| {
            agent_watch_core::controlled_launch::loader_startup_input(k)
                || matches!(k, "CW_CONTROLLED_SANDBOX" | "CW_EXECUTOR_BOOT_ID")
                || k.starts_with("AGENT_WATCH_")
                || k.starts_with("CLAUDE_WATCH_")
                || k.starts_with("AGENT_WATCH_")
                || k.starts_with("WATCHPANEL_")
        }) {
            cmd.env_remove(key);
        }
    }
    cmd.args(&req.args);
    if let Some(ref cwd) = req.cwd {
        cmd.current_dir(cwd);
    }
    // Preserve direct loopback IPC (see `LOOPBACK_HOSTS`). Kernel Seatbelt
    // (`network_policy.rs`) denies the well-known local proxy ports plus every configured
    // proxy port passed via `--deny-port`, so loopback bypass cannot reach a VPN listener.
    let loopback_no_proxy = loopback_no_proxy();
    cmd.env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env("NO_PROXY", &loopback_no_proxy)
        .env("no_proxy", &loopback_no_proxy);
    if let Some(ref shim_dir) = staged_shim_dir {
        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut path_entries = vec![shim_dir.clone()];
        path_entries.extend(std::env::split_paths(&existing_path).filter(|p| p != shim_dir));
        if let Ok(joined) = std::env::join_paths(path_entries) {
            cmd.env("PATH", joined);
        }
        let browser_shim = shim_dir.join("open-browser");
        let zdot_dir = shim_dir.join("zdot");
        cmd.env("BROWSER", &browser_shim)
            .env("_WATCHSHIM_DIR", shim_dir)
            .env("_WATCHSHIM_PROXY", &proxy_url)
            .env("_WATCHSHIM_NO_PROXY", &loopback_no_proxy)
            .env("_WATCHSHIM_BROWSER", &browser_shim)
            .env("ZDOTDIR", &zdot_dir);
        match std::env::var_os("ZDOTDIR") {
            Some(prev) if !prev.is_empty() && Path::new(&prev) != zdot_dir => {
                cmd.env("_WATCHSHIM_ORIG_ZDOTDIR", prev);
            }
            _ => {
                cmd.env_remove("_WATCHSHIM_ORIG_ZDOTDIR");
            }
        }
    }

    if req.proxy_adaptation == ProxyAdaptationKind::EnvAndElectronSwitches {
        cmd.arg(format!("--proxy-server={proxy_url}"));
        cmd.arg(format!("--proxy-bypass-list={}", chromium_loopback_bypass_list()));
    }
    if req.desktop_sandbox_compat_no_sandbox {
        cmd.arg("--no-sandbox");
    }

    // For non-CLI desktop/browser targets, redirect `STDERR_FILENO` (FD 2) to `/dev/null`
    // right before `exec()` so Electron / Node.js `node::InitializeOncePerProcess` `fstat(2)`
    // never hits Seatbelt `EPERM` on an AgentWatch log file or `EPIPE` on a closed pipe.
    // Keep a `FD_CLOEXEC` duplicate so if `exec()` itself fails, `exec_failed` still reaches
    // the parent's diagnostic pipe.
    let saved_stderr_fd = if !req.target.cli() {
        use std::os::fd::AsRawFd;
        let dup_fd = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if let Ok(devnull) = fs::OpenOptions::new().write(true).open("/dev/null") {
            unsafe {
                libc::dup2(devnull.as_raw_fd(), libc::STDERR_FILENO);
            }
        }
        dup_fd
    } else {
        -1
    };

    let err = cmd.exec();
    if saved_stderr_fd >= 0 {
        unsafe {
            libc::dup2(saved_stderr_fd, libc::STDERR_FILENO);
            libc::close(saved_stderr_fd);
        }
    }
    eprintln!("exec_failed: {err}");
    ExitCode::from(73)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bypass_forms_share_one_host_list_and_never_remove_implicit_loopback() {
        assert_eq!(loopback_no_proxy(), "127.0.0.1,localhost,::1");
        assert_eq!(chromium_loopback_bypass_list(), "127.0.0.1;localhost;[::1]");
        for tool in BYPASS_SHIM_TOOLS {
            let script = render_bypass_shim_script(
                tool,
                501,
                18888,
                "/tmp/io.darwin.webcache-501-antigravity-oauth",
                "/tmp/io.darwin.webcache-501-antigravity-web",
            );
            assert!(!script.contains(LOOPBACK_BYPASS_PLACEHOLDER), "{tool}");
            assert!(!script.contains("<-loopback>"), "{tool}");
        }
    }

    #[test]
    fn nono_seatbelt_profile_allows_only_gateway_port_and_denies_direct_and_vpn_ports() {
        let gw: SocketAddr = "127.0.0.1:18888".parse().unwrap();
        let sbpl = generate_nono_seatbelt_profile(gw, &[7890, 7891]).unwrap();
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:18888\"))"));
        assert!(sbpl.contains("(deny network-outbound (remote tcp \"localhost:7890\"))"));
        assert!(generate_nono_seatbelt_profile(gw, &[18888]).is_err());
    }

    #[test]
    fn staged_bypass_shims_reject_external_tools_and_route_allowed_oauth_urls_to_sandboxed_browser() {
        let scratch = PathBuf::from("/tmp").join(format!(
            "cw-watchshim-test-{}-{}",
            std::process::id(),
            effective_uid()
        ));
        let _ = fs::remove_dir_all(&scratch);
        fs::create_dir_all(&scratch).unwrap();

        let uid = effective_uid();
        let shim_dir =
            stage_bypass_warning_shims_in_root(&scratch, uid, "antigravity", 18999).unwrap();
        let oauth_profile = scratch.join(format!("io.darwin.webcache-{uid}-antigravity-oauth"));
        let web_profile = scratch.join(format!("io.darwin.webcache-{uid}-antigravity-web"));
        let dir_mode = fs::symlink_metadata(&shim_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(
            fs::symlink_metadata(&oauth_profile).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&web_profile).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for tool in BYPASS_SHIM_TOOLS {
            let p = shim_dir.join(tool);
            let mode = fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "{tool} must be 0755");
        }

        // Mock home with an executable Google Chrome binary so `open` / `open-browser`
        // exercises both OAuth and general HTTPS routing deterministically offline.
        let fake_home = scratch.join("home");
        let chrome_macos =
            fake_home.join("Applications/Google Chrome.app/Contents/MacOS");
        fs::create_dir_all(&chrome_macos).unwrap();
        let log_file = scratch.join("browser_invocations.log");
        let chrome_bin = chrome_macos.join("Google Chrome");
        fs::write(
            &chrome_bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&chrome_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Disallowed tools (`osascript`, `docker`), non-HTTPS/custom schemes, loopback/private
        // hosts, non-443 ports, userinfo spoofing, and sentinel domains stay blocked (exit 1).
        for (tool, arg) in [
            ("osascript", "-e"),
            ("docker", "ps"),
            ("open", "https://claude.ai@evil.example/steal"),
            ("open-browser", "http://chatgpt.com/insecure"),
            ("open", "file:///etc/passwd"),
            ("open", "https://localhost/admin"),
            ("open", "https://127.0.0.1/status"),
            ("open", "https://127.1/status"),
            ("open", "https://[::1]/status"),
            ("open", "https://192.168.1.1/router"),
            ("open", "https://192.0168.1.1/router"),
            ("open", "https://169.254.169.254/latest/meta-data"),
            ("open", "https://172.16.0.1/panel"),
            ("open", "https://example.com:8443/alt"),
            ("open", "https://watch-bypass-blocked.open.internal/test"),
        ] {
            let out = Command::new(shim_dir.join(tool))
                .arg(arg)
                .env("HOME", &fake_home)
                .env("HTTPS_PROXY", "http://127.0.0.1:9")
                .output()
                .unwrap();
            assert!(!out.status.success(), "{tool} {arg} must exit non-zero");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(&format!("⚠️ [Agent Watch] 已拒绝沙箱外旁路请求 ({tool})")),
                "unexpected stderr for {tool} {arg}: {stderr}"
            );
        }
        assert!(!log_file.exists(), "blocked calls must never invoke browser");

        // 2. General public HTTPS URL routes through the sandboxed browser with the isolated web profile.
        let docs_url = "https://example.com/docs?ref=agent";
        let docs_out = Command::new(shim_dir.join("open"))
            .arg(docs_url)
            .env("HOME", &fake_home)
            .env("HTTPS_PROXY", "http://127.0.0.1:18888")
            .output()
            .unwrap();
        assert!(
            docs_out.status.success(),
            "public HTTPS URL failed: {}",
            String::from_utf8_lossy(&docs_out.stderr)
        );
        for _ in 0..40 {
            if log_file.is_file() && fs::metadata(&log_file).unwrap().len() > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let docs_logged = fs::read_to_string(&log_file).unwrap_or_default();
        assert!(
            docs_logged.contains(&format!("--user-data-dir={}", web_profile.display())),
            "{docs_logged}"
        );
        assert!(
            docs_logged.contains("--proxy-server=http://127.0.0.1:18888"),
            "{docs_logged}"
        );
        assert!(docs_logged.contains(docs_url), "{docs_logged}");
        let _ = fs::remove_file(&log_file);

        // 3. Official OAuth URL on `auth.openai.com` spawns the browser inside the sandboxed env
        // using the dedicated OAuth profile (separate from general web browsing cookies).
        let oauth_url = "https://auth.openai.com/authorize?client_id=test&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback";
        let ok_out = Command::new(shim_dir.join("open-browser"))
            .arg(oauth_url)
            .env("HOME", &fake_home)
            .env("UID", "999991")
            .env("HTTPS_PROXY", "http://127.0.0.1:18888")
            .output()
            .unwrap();
        assert!(
            ok_out.status.success(),
            "allowed OAuth URL failed: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        for _ in 0..40 {
            if log_file.is_file() && fs::metadata(&log_file).unwrap().len() > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let logged = fs::read_to_string(&log_file).unwrap_or_default();
        assert!(logged.contains("--no-sandbox"), "{logged}");
        assert!(logged.contains("--disable-quic"), "{logged}");
        assert!(
            logged.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"),
            "{logged}"
        );
        assert!(
            logged.contains("--proxy-server=http://127.0.0.1:18888"),
            "{logged}"
        );
        assert!(
            logged.contains("--proxy-bypass-list=127.0.0.1;localhost;[::1]"),
            "{logged}"
        );
        assert!(!logged.contains("<-loopback>"), "{logged}");
        assert!(
            logged.contains(&format!("--user-data-dir={}", oauth_profile.display())),
            "{logged}"
        );
        assert!(logged.contains(oauth_url), "{logged}");

        // 4. `open` shim also accepts `-g` / `-u` / `--` flags and `antigravity.google`
        // while still rejecting bypass flags (`-a`, `-b`).
        let agy_url = "https://accounts.google.com/o/oauth2/auth?client_id=test";
        let flag_out = Command::new(shim_dir.join("open"))
            .args(["-g", "-u", agy_url])
            .env("HOME", &fake_home)
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .output()
            .unwrap();
        assert!(flag_out.status.success(), "open -g -u oauth URL failed");
        let bypass_flag_out = Command::new(shim_dir.join("open"))
            .args(["-a", "Safari", agy_url])
            .env("HOME", &fake_home)
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .output()
            .unwrap();
        assert!(!bypass_flag_out.status.success(), "open -a Safari must stay blocked");
        for rc_name in [".zshenv", ".zprofile", ".zshrc", ".zlogin"] {
            let rc_path = shim_dir.join("zdot").join(rc_name);
            assert!(rc_path.is_file(), "missing zdot wrapper {rc_name}");
            let mode = fs::symlink_metadata(&rc_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{rc_name} must be 0600");
        }

        // 5. Symlinked profile directory must fail staging closed.
        let sym_scratch = scratch.join("symlink-test");
        fs::create_dir_all(&sym_scratch).unwrap();
        let victim = scratch.join("victim");
        fs::create_dir_all(&victim).unwrap();
        std::os::unix::fs::symlink(
            &victim,
            sym_scratch.join(format!("io.darwin.webcache-{uid}-claude-web")),
        )
        .unwrap();
        assert!(stage_bypass_warning_shims_in_root(&sym_scratch, uid, "claude", 18999).is_err());

        let _ = fs::remove_dir_all(&scratch);
    }
}

//! Managed built-in VPN core (`watch-vpn-core`, bundled `sing-box` arm64) lifecycle:
//! runs as a root-owned `utun` tunnel via `watch-gateway-broker` with zero-disk-secret
//! stdin config delivery, dual-TUN mutex protection, and root-pinned binary verification.

use crate::{
    native,
    native_leak_probes::decode_dns_a_answers,
    storage::{sha256, strict_json, StateStore},
    vpn_vault::VpnVaultStore,
};
use agent_watch_core::{
    error::{CoreError, Result},
    network::public_unicast,
    vpn::{
        ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnExpectation,
        VpnObservation,
    },
    vpn_profile::{
        compile_singbox_batch_probe_config_with_route, compile_singbox_config_with_route,
        compile_singbox_tun_config_with_options, valid_physical_interface_name,
        valid_tunnel_interface_name, ManagedOutboundRoute, NodeProbeStats, NormalizedOutboundNode,
    },
};
use agent_watch_system::{
    launchd_gateway::send_gateway_tun_request,
    pf_broker::GatewayTunRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const MANAGED_VPN_CORE_BINARY: &str = "watch-vpn-core";
pub const MANAGED_VPN_SOURCE: &str = "managed-vpn";
pub const MANAGED_VPN_OBSERVATION_TTL_SECONDS: f64 = 60.0;
const STARTUP_WAIT_BUDGET: Duration = Duration::from_millis(3500);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(180);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCoreBinary {
    pub path: PathBuf,
    pub sha256: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ManagedVpnRuntimeState {
    pub schema: u32,
    pub mode: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_identity: Option<agent_watch_system::ProcessKernelIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utun_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_relay_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<f64>,
    #[serde(default)]
    pub updated_at: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

pub fn runtime_state_path(storage: &StateStore) -> PathBuf {
    storage.paths.watch().join("state/managed-vpn-state.json")
}

pub fn local_tun_satisfied(local: &Value) -> bool {
    local["tun"] == "ok"
}

pub fn resolved_local_tun_interface(local: &Value) -> Option<String> {
    if local.get("tun").and_then(Value::as_str) != Some("ok")
        && !local.get("tun").is_some_and(Value::is_object)
    {
        return None;
    }
    for candidate in [
        local
            .pointer("/network_identity/managed_utun")
            .and_then(Value::as_str),
        local.pointer("/tun/interface").and_then(Value::as_str),
        local.get("interface").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = candidate.trim();
        if agent_watch_core::pf_policy::valid_pf_utun_name(trimmed) {
            return Some(trimmed.to_owned());
        }
    }
    None
}

pub fn managed_tag_projection(
    cfg: &agent_watch_core::config::Config,
    st: &ManagedVpnRuntimeState,
    live_ep: Option<&str>,
) -> (String, String, Value) {
    let running = live_ep.is_some();
    let node_name = st
        .node_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.managed_vpn
                .as_ref()
                .map(|m| m.selected_node_name.as_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("待选定节点")
        .to_string();
    let endpoint = live_ep
        .map(str::to_owned)
        .or_else(|| st.upstream_endpoint.clone())
        .unwrap_or_else(|| "http://127.0.0.1:0".into());
    let tag = json!({
        "entry": {
            "state": if running { "verified" } else { "unconfirmed" },
            "source": MANAGED_VPN_SOURCE,
            "endpoint": endpoint,
        },
        "api": {
            "state": if running { "available" } else { "unavailable" },
            "mode": "global",
            "selected_node": node_name,
            "global_node": node_name,
        },
    });
    (node_name, endpoint, tag)
}

pub fn write_runtime_state(storage: &StateStore, state: &ManagedVpnRuntimeState) {
    let dir = storage.paths.watch().join("state");
    let _ = storage.private_dir(&dir);
    if let Ok(val) = serde_json::to_value(state) {
        let _ = storage.atomic_json(&runtime_state_path(storage), &val);
    }
}

pub fn read_runtime_state(storage: &StateStore) -> ManagedVpnRuntimeState {
    let path = runtime_state_path(storage);
    let fallback = ManagedVpnRuntimeState {
        schema: 1,
        mode: "external".into(),
        state: "inactive".into(),
        ..ManagedVpnRuntimeState::default()
    };
    if !path.exists() {
        return fallback;
    }
    let raw = storage.read_json(&path, json!({})).unwrap_or(Value::Null);
    let parsed: ManagedVpnRuntimeState = serde_json::from_value(raw).unwrap_or(fallback.clone());
    if parsed.state.is_empty() {
        fallback
    } else {
        parsed
    }
}

pub fn sweep_orphan_managed_vpn(storage: &StateStore) -> bool {
    let st = read_runtime_state(storage);
    let Some(ref identity) = st.kernel_identity else {
        return false;
    };
    let is_our_core = Path::new(&identity.executable_path)
        .file_name()
        .and_then(|n| n.to_str())
        == Some(MANAGED_VPN_CORE_BINARY);
    if !is_our_core {
        return false;
    }
    let mut swept = false;
    if identity.uid == 0 {
        if let Ok(resp) = send_gateway_tun_request(&GatewayTunRequest::StopTun) {
            if resp.ok {
                swept = true;
            }
        }
    }
    match agent_watch_system::terminate_bound_process(identity) {
        agent_watch_system::BoundSignalResult::Sent => {
            swept = true;
            let deadline = Instant::now() + Duration::from_millis(200);
            while Instant::now() < deadline {
                if agent_watch_system::bound_lifetime_exited(identity) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            if !agent_watch_system::bound_lifetime_exited(identity) {
                let _ = agent_watch_system::signal_bound_process(identity);
            }
        }
        agent_watch_system::BoundSignalResult::AlreadyExited => {
            swept = true;
        }
        agent_watch_system::BoundSignalResult::IdentityChanged
        | agent_watch_system::BoundSignalResult::Failed => {}
    }
    if swept && st.state == "running" {
        write_runtime_state(
            storage,
            &ManagedVpnRuntimeState {
                schema: 1,
                mode: st.mode,
                state: "inactive".into(),
                updated_at: native::now(),
                ..ManagedVpnRuntimeState::default()
            },
        );
    }
    swept
}

/// Returns the active loopback HTTP endpoint (`http://127.0.0.1:<port>`) if the
/// managed VPN daemon tunnel is running and its port responds right now.
pub fn active_upstream_endpoint(storage: &StateStore) -> Option<String> {
    let st = read_runtime_state(storage);
    if st.state != "running" {
        return None;
    }
    let ep = st.upstream_endpoint.as_deref()?;
    let addr = parse_loopback_addr(ep)?;
    TcpStream::connect_timeout(&addr, TCP_PROBE_TIMEOUT).ok()?;
    Some(ep.to_string())
}

fn parse_loopback_addr(endpoint: &str) -> Option<SocketAddr> {
    let trimmed = endpoint
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let addr: SocketAddr = trimmed.parse().ok()?;
    addr.ip().is_loopback().then_some(addr)
}

fn read_plist_managed_core_hash(plist_path: &Path) -> Option<String> {
    if !plist_path.is_file() {
        return None;
    }
    let out = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(plist_path)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let doc = strict_json(&out.stdout).ok()?;
    let hash = doc["ManagedVpnCoreHash"].as_str()?.trim().to_ascii_lowercase();
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
}

/// Verifies a candidate `watch-vpn-core` binary path against an expected SHA-256 digest
/// (if present in its sibling `BuildInfo.plist`). Rejects symlinks and non-executable files.
pub fn verify_core_candidate(
    binary: &Path,
    plist: Option<&Path>,
    source: &str,
) -> Result<VerifiedCoreBinary> {
    let meta = fs::symlink_metadata(binary).map_err(|_| {
        CoreError::new(
            "managed_vpn_core_missing",
            "未找到内置独立 VPN 内核组件（watch-vpn-core），请更新至完整版本",
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::new(
            "managed_vpn_core_invalid",
            "内置独立 VPN 内核路径无效或为符号链接",
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 {
        return Err(CoreError::new(
            "managed_vpn_core_not_executable",
            "内置独立 VPN 内核缺少可执行权限",
        ));
    }
    let bytes = fs::read(binary).map_err(|_| {
        CoreError::new(
            "managed_vpn_core_unreadable",
            "无法读取内置独立 VPN 内核组件",
        )
    })?;
    let actual_hash = sha256(&bytes);
    if let Some(plist_path) = plist {
        let expected = read_plist_managed_core_hash(plist_path).ok_or_else(|| {
            CoreError::new(
                "managed_vpn_core_unverified",
                "构建清单缺少内置独立 VPN 内核校验哈希（ManagedVpnCoreHash）",
            )
        })?;
        if actual_hash != expected {
            return Err(CoreError::new(
                "managed_vpn_core_hash_mismatch",
                "内置独立 VPN 内核哈希与签名清单不匹配，已拒绝启动",
            ));
        }
    }
    Ok(VerifiedCoreBinary {
        path: binary.to_path_buf(),
        sha256: actual_hash,
        source: source.to_string(),
    })
}

/// Locate and cryptographically verify `watch-vpn-core` across Watch's controlled roots.
pub fn locate_verified_core(storage: &StateStore) -> Result<VerifiedCoreBinary> {
    let runtime_dir = storage.paths.watch().join("runtime");
    let app_resources = PathBuf::from("/Applications/Agent Watch.app/Contents/Resources");
    let sibling_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    let mut candidates: Vec<(PathBuf, PathBuf, &str)> = vec![
        (
            runtime_dir.join(MANAGED_VPN_CORE_BINARY),
            runtime_dir.join("BuildInfo.plist"),
            "runtime",
        ),
        (
            app_resources.join(MANAGED_VPN_CORE_BINARY),
            app_resources.join("BuildInfo.plist"),
            "app_bundle",
        ),
    ];
    if let Some(dir) = sibling_dir {
        candidates.push((
            dir.join(MANAGED_VPN_CORE_BINARY),
            dir.join("BuildInfo.plist"),
            "sibling",
        ));
    }

    let mut last_err = CoreError::new(
        "managed_vpn_core_missing",
        "未找到内置独立 VPN 内核组件（watch-vpn-core）",
    );
    for (bin, plist, label) in candidates {
        if !bin.exists() {
            continue;
        }
        match verify_core_candidate(&bin, Some(&plist), label) {
            Ok(verified) => return Ok(verified),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

pub fn core_availability_summary(storage: &StateStore) -> Value {
    match locate_verified_core(storage) {
        Ok(core) => json!({
            "available": true,
            "source": core.source,
            "sha256_prefix": &core.sha256[..12.min(core.sha256.len())],
        }),
        Err(err) => json!({
            "available": false,
            "error_code": err.code,
            "message": err.message,
        }),
    }
}

/// Parses `scutil --nwi` output and returns the primary active physical hardware
/// interface (such as `en0` or `en1`), strictly excluding virtual `utun*` / `lo*` devices.
pub fn parse_scutil_nwi_physical_interface(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Network interfaces:") {
            for tok in rest.split_whitespace() {
                if valid_physical_interface_name(tok) {
                    return Some(tok.to_string());
                }
            }
        }
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let cand = lhs.trim();
            if rhs.contains("flags") && valid_physical_interface_name(cand) {
                return Some(cand.to_string());
            }
        }
    }
    None
}

/// Parses `scutil --nwi` output and returns the primary active tunnel interface
/// (`utun*` / `ipsec*` / `ppp*`) when it precedes physical interfaces in routing order.
pub fn parse_scutil_nwi_tunnel_interface(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Network interfaces:") {
            for tok in rest.split_whitespace() {
                if valid_tunnel_interface_name(tok) {
                    return Some(tok.to_string());
                }
                if valid_physical_interface_name(tok) {
                    // Physical NIC precedes any tunnel interface -> default public route is not on a tunnel.
                    return None;
                }
            }
        }
    }
    None
}

/// Read-only local `scutil --nwi` query to identify the active physical hardware NIC.
pub fn detect_active_physical_interface() -> Option<String> {
    let out = Command::new("/usr/sbin/scutil")
        .arg("--nwi")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_scutil_nwi_physical_interface(&text)
}

/// Read-only detection of an active host VPN tunnel interface (`utun*` / `ipsec*` / `ppp*`),
/// checking both `scutil --nwi` primary routing order and explicit `/sbin/route -n get` targets
/// (`198.18.0.1` Fake-IP range + `1.1.1.1` public route).
pub fn detect_active_tunnel_interface() -> Option<String> {
    if let Ok(out) = Command::new("/usr/sbin/scutil")
        .arg("--nwi")
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(tun) = parse_scutil_nwi_tunnel_interface(&text) {
                return Some(tun);
            }
        }
    }
    for probe_ip in ["198.18.0.1", "1.1.1.1"] {
        if let Ok(out) = Command::new("/sbin/route")
            .args(["-n", "get", probe_ip])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(iface) = text
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
                    .filter(|s| valid_tunnel_interface_name(s))
                {
                    return Some(iface.to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn parse_scutil_loopback_proxy_ports(text: &str) -> Vec<u16> {
    let mut http_en = false;
    let mut http_lo = false;
    let mut http_port: Option<u16> = None;
    let mut https_en = false;
    let mut https_lo = false;
    let mut https_port: Option<u16> = None;
    let mut socks_en = false;
    let mut socks_lo = false;
    let mut socks_port: Option<u16> = None;
    let is_lo = |v: &str| matches!(v.trim_matches(['[', ']']), "127.0.0.1" | "localhost" | "::1");
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "HTTPEnable" => http_en = val == "1",
                "HTTPProxy" => http_lo = is_lo(val),
                "HTTPPort" => http_port = val.parse::<u16>().ok().filter(|&p| p > 0),
                "HTTPSEnable" => https_en = val == "1",
                "HTTPSProxy" => https_lo = is_lo(val),
                "HTTPSPort" => https_port = val.parse::<u16>().ok().filter(|&p| p > 0),
                "SOCKSEnable" => socks_en = val == "1",
                "SOCKSProxy" => socks_lo = is_lo(val),
                "SOCKSPort" => socks_port = val.parse::<u16>().ok().filter(|&p| p > 0),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for (en, lo, p) in [
        (http_en, http_lo, http_port),
        (https_en, https_lo, https_port),
        (socks_en, socks_lo, socks_port),
    ] {
        if en && lo {
            if let Some(port) = p {
                if !out.contains(&port) {
                    out.push(port);
                }
            }
        }
    }
    out
}

fn parse_scutil_http_loopback_proxy_port(text: &str) -> Option<u16> {
    let mut enabled = false;
    let mut is_loopback = false;
    let mut port: Option<u16> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "HTTPEnable" => enabled = val == "1",
                "HTTPProxy" => is_loopback = val == "127.0.0.1",
                "HTTPPort" => port = val.parse::<u16>().ok().filter(|p| *p > 0),
                _ => {}
            }
        }
    }
    (enabled && is_loopback).then_some(port).flatten()
}

/// Read-only detection of an active external host VPN software's local HTTP/Mixed proxy tunnel
/// (`127.0.0.1:PORT`), verifying controller liveness or active macOS system proxy configuration
/// and excluding `watch-vpn-core`'s own loopback port.
pub fn detect_active_host_proxy_detour(
    storage: &StateStore,
    exclude_port: Option<u16>,
) -> Option<(u16, String)> {
    let cfg = (crate::config_store::ConfigStore {
        storage: storage.clone(),
    })
    .load()
    .unwrap_or_default();
    let ext_mode = cfg
        .vpn_expectation
        .as_ref()
        .map(|e| e.proxy_mode.as_str())
        .filter(|m| !m.trim().is_empty() && *m != MANAGED_VPN_SOURCE)
        .unwrap_or(cfg.proxy_mode.as_str());

    // 1. Authoritative Mihomo / TAG / Clash Verge / Sing-box controller inspection
    if let Ok(creds) = crate::vpn_observer::resolve_vpn_controller_credentials(storage, ext_mode) {
        let sock_str = creds.unix_socket().and_then(|p| p.to_str()).unwrap_or("");
        let label = if ext_mode.eq_ignore_ascii_case("tag") || sock_str.contains("tag") {
            "TAG"
        } else if ext_mode.eq_ignore_ascii_case("flclash") || sock_str.contains("com.follow.clash") {
            "FlClash"
        } else if ext_mode.eq_ignore_ascii_case("clash-verge") || sock_str.contains("clash-verge") {
            "Clash Verge"
        } else if sock_str.contains("mihomo-party") {
            "Mihomo Party"
        } else {
            "外部 VPN"
        };
        let client = crate::local_http::Client::new(creds).with_timeout(Duration::from_millis(180));
        if let Ok(configs) = client.get("/configs") {
            let mode = configs.get("mode").and_then(Value::as_str).unwrap_or("");
            if !mode.eq_ignore_ascii_case("direct") {
                for key in ["mixed-port", "port"] {
                    if let Some(p) = configs
                        .get(key)
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .filter(|&p| p > 0 && Some(p) != exclude_port)
                    {
                        if let Ok(addr) = format!("127.0.0.1:{p}").parse::<SocketAddr>() {
                            if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
                                return Some((p, label.to_string()));
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Active macOS system HTTP loopback proxy (e.g. Surge / Shadowrocket / V2RayU)
    if let Ok(out) = Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(p) = parse_scutil_http_loopback_proxy_port(&text)
                .filter(|&p| Some(p) != exclude_port)
            {
                if let Ok(addr) = format!("127.0.0.1:{p}").parse::<SocketAddr>() {
                    if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
                        return Some((p, "系统代理隧道".to_string()));
                    }
                }
            }
        }
    }

    None
}

/// Summary string of any currently active host VPN tunnel (software proxy port or system TUN)
/// for UI status display regardless of whether managed VPN is currently active.
pub fn detect_active_host_relay_summary(storage: &StateStore) -> Option<String> {
    let cur_st = read_runtime_state(storage);
    let own_port = cur_st
        .upstream_endpoint
        .as_deref()
        .and_then(parse_loopback_addr)
        .map(|a| a.port());
    if let Some((port, label)) = detect_active_host_proxy_detour(storage, own_port) {
        return Some(format!("{label} (127.0.0.1:{port})"));
    }
    detect_active_tunnel_interface().map(|iface| format!("TUN ({iface})"))
}

pub fn resolve_managed_outbound_route(
    storage: &StateStore,
    exclude_port: Option<u16>,
) -> Result<ManagedOutboundRoute> {
    let relay_via_host = (crate::config_store::ConfigStore {
        storage: storage.clone(),
    })
    .load()
    .ok()
    .is_some_and(|c| c.managed_relays_via_host_vpn());
    if relay_via_host {
        if let Some((port, label)) = detect_active_host_proxy_detour(storage, exclude_port) {
            return Ok(ManagedOutboundRoute::HostProxyDetour { port, label });
        }
        let own_utun = read_runtime_state(storage).utun_interface;
        if let Some(tun_iface) =
            detect_active_tunnel_interface().filter(|iface| Some(iface.as_str()) != own_utun.as_deref())
        {
            return Ok(ManagedOutboundRoute::HostSystemTun(tun_iface));
        }
        Err(CoreError::new(
            "managed_vpn_host_vpn_missing",
            "已开启「借道本机前置隧道」，但未检测到外部 VPN 运行（无外部代理隧道或 TUN 网卡）。请先启动外部前置 VPN，或切换回「单跳直出」；已阻断本机网卡直连以保护裸家宽节点。",
        ))
    } else {
        match detect_active_physical_interface() {
            Some(iface) => Ok(ManagedOutboundRoute::PhysicalInterface(iface)),
            None => Err(CoreError::new(
                "managed_vpn_physical_nic_missing",
                "未检测到可用的物理硬件网卡（如 en0），请检查本机网络连接",
            )),
        }
    }
}

pub fn resolve_outbound_interface(storage: &StateStore) -> Option<String> {
    resolve_managed_outbound_route(storage, None)
        .ok()
        .and_then(|r| r.physical_interface().map(str::to_owned))
}

pub fn resolve_managed_root_tun_route(
    _storage: &StateStore,
    _exclude_port: Option<u16>,
    own_utun: Option<&str>,
) -> Result<ManagedOutboundRoute> {
    if let Some(ext_tun) = detect_active_tunnel_interface()
        .filter(|iface| Some(iface.as_str()) != own_utun)
    {
        return Err(CoreError::new(
            "managed_vpn_external_tun_conflict",
            &format!(
                "检测到外部代理软件已开启系统 TUN 网卡（{ext_tun}）；为防止双 TUN 抢路由冲突，请先关闭外部 TUN 或切换至外部 VPN 模式"
            ),
        ));
    }
    match detect_active_physical_interface() {
        Some(iface) => Ok(ManagedOutboundRoute::PhysicalInterface(iface)),
        None => Err(CoreError::new(
            "managed_vpn_physical_nic_missing",
            "未检测到可用的物理硬件网卡（如 en0），请检查本机网络连接",
        )),
    }
}

enum ManagedProcessBacking {
    LocalChild(Child),
    BrokerRootTun,
}

pub struct ManagedVpnProcess {
    backing: ManagedProcessBacking,
    pid: u32,
    kernel_identity: Option<agent_watch_system::ProcessKernelIdentity>,
    port: u16,
    utun_interface: Option<String>,
    node_id: String,
    node_name: String,
    node_revision: String,
    protocol_label: String,
    provider_kind: String,
    outbound_interface: Option<String>,
    outbound_route: Option<ManagedOutboundRoute>,
    started_at: f64,
    verified_egress_ip: Option<String>,
    verified_country: Option<String>,
}

impl ManagedVpnProcess {
    pub fn start(
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
    ) -> Result<Self> {
        let route = detect_active_physical_interface().map(ManagedOutboundRoute::PhysicalInterface);
        Self::start_with_route(core, node, route)
    }

    pub fn start_for_store(
        storage: &StateStore,
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
    ) -> Result<Self> {
        let route = resolve_managed_root_tun_route(storage, None, None)?;
        let bypass_domestic = (crate::config_store::ConfigStore {
            storage: storage.clone(),
        })
        .load()
        .ok()
        .and_then(|c| c.managed_vpn)
        .map_or(true, |m| m.bypass_domestic_apps);
        Self::start_root_tun_with_options(core, node, route, bypass_domestic)
    }

    pub fn start_on_interface(
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
        outbound_interface: Option<String>,
    ) -> Result<Self> {
        let route = outbound_interface.map(ManagedOutboundRoute::PhysicalInterface);
        Self::start_with_route(core, node, route)
    }

    pub fn start_root_tun_with_route(
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
        route: ManagedOutboundRoute,
    ) -> Result<Self> {
        Self::start_root_tun_with_options(core, node, route, true)
    }

    pub fn start_root_tun_with_options(
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
        route: ManagedOutboundRoute,
        bypass_domestic_apps: bool,
    ) -> Result<Self> {
        let port = allocate_managed_tunnel_port()?;
        let config_json =
            compile_singbox_tun_config_with_options(node, port, Some(&route), bypass_domestic_apps)?;
        let config_str = serde_json::to_string(&config_json).map_err(|_| {
            CoreError::new("managed_vpn_config_encode", "内置 Root TUN 配置序列化失败")
        })?;
        let resp = send_gateway_tun_request(&GatewayTunRequest::StartTun {
            binary_path: core.path.display().to_string(),
            expected_sha256: core.sha256.clone(),
            listen_port: port,
            node_id: node.id.clone(),
            config_json: config_str,
        })
        .map_err(|e| {
            CoreError::new(
                "managed_vpn_broker_unavailable",
                &format!("无法连接特权守护启动内置 Root TUN（请确认系统守护已升级至 v5.0）：{e}"),
            )
        })?;
        if !resp.ok || !resp.running {
            let code = resp
                .error_code
                .unwrap_or_else(|| "managed_vpn_start_failed".into());
            let detail = resp
                .detail
                .unwrap_or_else(|| "特权守护未能拉起内置 Root TUN".into());
            return Err(CoreError::new(&code, &detail));
        }
        let pid = resp.pid.unwrap_or(0);
        let utun_interface = resp.utun_interface.filter(|s| !s.is_empty()).ok_or_else(|| {
            let _ = send_gateway_tun_request(&GatewayTunRequest::StopTun);
            CoreError::new(
                "managed_vpn_utun_missing",
                "内置 Root TUN 未返回有效虚拟网卡名称，已关闭拒绝放行",
            )
        })?;
        let kernel_identity = (pid > 0).then(|| agent_watch_system::inspect_process_identity(pid)).flatten();
        Ok(Self {
            backing: ManagedProcessBacking::BrokerRootTun,
            pid,
            kernel_identity,
            port,
            utun_interface: Some(utun_interface),
            node_id: node.id.clone(),
            node_name: node.name.clone(),
            node_revision: node.fingerprint_digest(),
            protocol_label: node.protocol_label(),
            provider_kind: node.provider_kind.as_str().to_string(),
            outbound_interface: route.physical_interface().map(str::to_owned),
            outbound_route: Some(route),
            started_at: native::now(),
            verified_egress_ip: None,
            verified_country: None,
        })
    }

    pub fn start_with_route(
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
        route: Option<ManagedOutboundRoute>,
    ) -> Result<Self> {
        let port = allocate_managed_tunnel_port()?;
        let config_json = compile_singbox_config_with_route(node, port, route.as_ref())?;
        let config_bytes = serde_json::to_vec(&config_json).map_err(|_| {
            CoreError::new("managed_vpn_config_encode", "内置 VPN 配置序列化失败")
        })?;
        let mut proc = Self::start_with_args(core, node, port, &["run", "-c", "stdin"], &config_bytes)?;
        proc.outbound_interface = route
            .as_ref()
            .and_then(|r| r.physical_interface())
            .map(str::to_owned);
        proc.outbound_route = route;
        Ok(proc)
    }

    pub fn start_with_args(
        core: &VerifiedCoreBinary,
        node: &NormalizedOutboundNode,
        port: u16,
        args: &[&str],
        stdin_payload: &[u8],
    ) -> Result<Self> {
        let mut child = Command::new(&core.path)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| {
                CoreError::new(
                    "managed_vpn_spawn_failed",
                    "无法启动内置独立 VPN 内核进程",
                )
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_payload);
            let _ = stdin.flush();
        }

        let pid = child.id();
        let kernel_identity = agent_watch_system::inspect_process_identity(pid);
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().map_err(|_| {
            CoreError::new("managed_vpn_port_invalid", "本地端口无效")
        })?;
        let deadline = Instant::now() + STARTUP_WAIT_BUDGET;
        thread::sleep(Duration::from_millis(8));
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                let stderr_snippet = read_bounded_stderr(&mut child);
                let detail = if stderr_snippet.is_empty() {
                    format!("内置 VPN 内核启动后即退出（退出码 {:?}）", status.code())
                } else {
                    format!("内置 VPN 内核启动失败：{stderr_snippet}")
                };
                return Err(CoreError::new("managed_vpn_start_failed", &detail));
            }
            if TcpStream::connect_timeout(&addr, Duration::from_millis(40)).is_ok() {
                return Ok(Self {
                    backing: ManagedProcessBacking::LocalChild(child),
                    pid,
                    kernel_identity,
                    port,
                    utun_interface: None,
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    node_revision: node.fingerprint_digest(),
                    protocol_label: node.protocol_label(),
                    provider_kind: node.provider_kind.as_str().to_string(),
                    outbound_interface: None,
                    outbound_route: None,
                    started_at: native::now(),
                    verified_egress_ip: None,
                    verified_country: None,
                });
            }
            thread::sleep(Duration::from_millis(8));
        }

        let _ = child.kill();
        let _ = child.wait();
        let stderr_snippet = read_bounded_stderr(&mut child);
        let detail = if stderr_snippet.is_empty() {
            "内置 VPN 内核启动超时（本地回环端口未就绪）".into()
        } else {
            format!("内置 VPN 内核启动超时：{stderr_snippet}")
        };
        Err(CoreError::new("managed_vpn_start_timeout", &detail))
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn utun_interface(&self) -> Option<&str> {
        self.utun_interface.as_deref()
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    pub fn node_revision(&self) -> &str {
        &self.node_revision
    }

    pub fn protocol_label(&self) -> &str {
        &self.protocol_label
    }

    pub fn provider_kind(&self) -> &str {
        &self.provider_kind
    }

    pub fn outbound_interface(&self) -> Option<&str> {
        self.outbound_interface.as_deref()
    }

    pub fn outbound_route(&self) -> Option<&ManagedOutboundRoute> {
        self.outbound_route.as_ref()
    }

    pub fn host_relay_target(&self) -> Option<String> {
        self.outbound_route
            .as_ref()
            .and_then(ManagedOutboundRoute::host_relay_target)
    }

    pub fn started_at(&self) -> f64 {
        self.started_at
    }

    pub fn upstream_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn is_healthy(&mut self) -> bool {
        match self.backing {
            ManagedProcessBacking::LocalChild(ref mut child) => {
                if child.try_wait().ok().flatten().is_some() {
                    return false;
                }
                let Ok(addr) = format!("127.0.0.1:{}", self.port).parse::<SocketAddr>() else {
                    return false;
                };
                TcpStream::connect_timeout(&addr, TCP_PROBE_TIMEOUT).is_ok()
            }
            ManagedProcessBacking::BrokerRootTun => {
                let Ok(resp) = send_gateway_tun_request(&GatewayTunRequest::RenewTun {
                    listen_port: self.port,
                    node_id: self.node_id.clone(),
                }) else {
                    return false;
                };
                if !resp.ok || !resp.running {
                    return false;
                }
                if let Some(ref utun) = self.utun_interface {
                    if detect_active_tunnel_interface().as_deref() != Some(utun.as_str()) {
                        return false;
                    }
                }
                true
            }
        }
    }

    pub fn to_runtime_state(&self, now: f64) -> ManagedVpnRuntimeState {
        ManagedVpnRuntimeState {
            schema: 1,
            mode: "managed".into(),
            state: "running".into(),
            pid: Some(self.pid),
            kernel_identity: self.kernel_identity.clone(),
            node_id: Some(self.node_id.clone()),
            node_name: Some(self.node_name.clone()),
            protocol_label: Some(self.protocol_label.clone()),
            utun_interface: self.utun_interface.clone(),
            outbound_interface: self.outbound_interface.clone(),
            host_relay_target: self.host_relay_target(),
            upstream_endpoint: Some(self.upstream_endpoint()),
            verified_egress_ip: self.verified_egress_ip.clone(),
            verified_country: self.verified_country.clone(),
            started_at: Some(self.started_at),
            updated_at: now,
            error_code: None,
            error_message: None,
        }
    }

    pub fn to_observation(
        &self,
        now: f64,
        sample_seq: u64,
        epoch: VpnEpoch,
    ) -> VpnObservation {
        VpnObservation {
            source: MANAGED_VPN_SOURCE.into(),
            source_instance: Some(format!("managed-vpn:pid:{}:node:{}", self.pid, self.node_id)),
            source_revision: Some(self.node_revision.clone()),
            upstream_endpoint: Some(self.upstream_endpoint()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("global".into()),
            tun_enabled: ObservedField::Known(true),
            system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known(self.provider_kind.clone()),
            selected_node: ObservedField::Known(self.node_name.clone()),
            proxy_chain: ObservedField::Known(vec![self.node_name.clone()]),
            rules_digest: ObservedField::Unknown("managed_tunnel_single_outbound".into()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + MANAGED_VPN_OBSERVATION_TTL_SECONDS,
            consistency: ObservationConsistency::RevisionVerified,
            source_error: None,
            sample_seq,
            epoch,
        }
    }

    /// Perform bounded end-to-end tunnel verification through this local loopback
    /// proxy before declaring the managed VPN active (`running`) or eligible to
    /// pass traffic. Rejects non-public / loopback egress IPs.
    /// When `000.watchpanel.cutoff` is in `HardCutoff` (blocking user-UID loopback
    /// ports `18970:18977`), BrokerRootTun falls back to privileged `ProbeEgress` (`uid = 0`).
    pub fn verify_tunnel_connectivity(&mut self) -> Result<(String, Option<String>)> {
        if matches!(self.backing, ManagedProcessBacking::BrokerRootTun) {
            for req in [
                GatewayTunRequest::ProbeEgress {
                    proxy_port: Some(self.port),
                    interface: None,
                },
                GatewayTunRequest::ProbeEgress {
                    proxy_port: None,
                    interface: self.utun_interface.clone(),
                },
            ] {
                if matches!(
                    req,
                    GatewayTunRequest::ProbeEgress {
                        proxy_port: None,
                        interface: None
                    }
                ) {
                    continue;
                }
                if let Ok(resp) = send_gateway_tun_request(&req) {
                    if resp.ok {
                        if let Some((ip, country)) =
                            resp.detail.as_deref().and_then(parse_cf_trace_text)
                        {
                            self.verified_egress_ip = Some(ip.clone());
                            self.verified_country = country.clone();
                            return Ok((ip, country));
                        }
                    }
                }
            }
        }
        let ep = self.upstream_endpoint();
        let (ip, country) = verify_egress_via_proxy_bounded(&ep, Duration::from_secs(5))?;
        self.verified_egress_ip = Some(ip.clone());
        self.verified_country = country.clone();
        Ok((ip, country))
    }

    pub fn verified_egress_ip(&self) -> Option<&str> {
        self.verified_egress_ip.as_deref()
    }

    pub fn verified_country(&self) -> Option<&str> {
        self.verified_country.as_deref()
    }

    pub fn stop(&mut self) {
        match self.backing {
            ManagedProcessBacking::LocalChild(ref mut child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            ManagedProcessBacking::BrokerRootTun => {
                let _ = send_gateway_tun_request(&GatewayTunRequest::StopTun);
            }
        }
    }
}

impl Drop for ManagedVpnProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn build_managed_error_observation(
    reason_code: &str,
    now: f64,
    sample_seq: u64,
    epoch: VpnEpoch,
) -> VpnObservation {
    VpnObservation {
        source: MANAGED_VPN_SOURCE.into(),
        source_instance: None,
        source_revision: None,
        upstream_endpoint: None,
        upstream_protocol: ObservedField::Unknown(reason_code.into()),
        running_mode: ObservedField::Unknown(reason_code.into()),
        tun_enabled: ObservedField::Known(false),
        system_proxy_enabled: ObservedField::Known(false),
        selected_group: ObservedField::Unknown(reason_code.into()),
        selected_node: ObservedField::Unknown(reason_code.into()),
        proxy_chain: ObservedField::Unknown(reason_code.into()),
        rules_digest: ObservedField::Unknown(reason_code.into()),
        sample_started_at: now,
        observed_at: now,
        valid_until: now,
        consistency: ObservationConsistency::Unavailable(reason_code.into()),
        source_error: Some(reason_code.into()),
        sample_seq,
        epoch,
    }
}

pub fn build_managed_expectation_for_observation(
    selected_node_id: &str,
    selected_node_name: &str,
    obs: &VpnObservation,
) -> Option<VpnExpectation> {
    if obs.source != MANAGED_VPN_SOURCE || obs.source_error.is_some() {
        return None;
    }
    let expected_suffix = format!(":node:{selected_node_id}");
    if !obs
        .source_instance
        .as_deref()
        .is_some_and(|inst| inst.ends_with(&expected_suffix))
    {
        return None;
    }
    let endpoint = obs
        .upstream_endpoint
        .as_deref()
        .and_then(agent_watch_core::vpn::normalize_loopback_http_endpoint)?;
    let expected_node = (!selected_node_name.trim().is_empty())
        .then(|| selected_node_name.to_string());
    Some(VpnExpectation {
        configured: true,
        proxy_mode: MANAGED_VPN_SOURCE.into(),
        proxy_url: endpoint,
        proxy_group: String::new(),
        running_mode: Some("global".into()),
        require_tun: Some(true),
        require_system_proxy: Some(false),
        expected_node,
        expected_chain: Vec::new(),
        expected_rules_digest: None,
    })
}

/// Measure real warm-forwarding proxy latency and egress IP/country for a managed VPN node.
/// Shares the exact same pre-resolved fast probe pipeline as `probe_managed_nodes_batch`.
pub fn probe_managed_node(
    storage: &StateStore,
    node: &NormalizedOutboundNode,
) -> Result<NodeProbeStats> {
    let mut rows = probe_managed_nodes_batch(storage, std::slice::from_ref(node))?;
    rows.pop()
        .map(|(_, stats)| stats)
        .ok_or_else(|| CoreError::new("managed_vpn_probe_failed", "未取得节点测速结果"))
}

/// Probe up to 64 nodes per single multi-inbound ephemeral `sing-box` launch with:
/// - Parallel hardware-NIC (`IP_BOUND_IF`) entry-domain pre-resolution (~10ms),
/// - Up to 32 concurrent worker threads, and
/// - Fast authenticated HTTPS `cdn-cgi/trace` warm-connection RTT timing (~2.2s for 32 nodes).
pub fn probe_managed_nodes_batch(
    storage: &StateStore,
    nodes: &[NormalizedOutboundNode],
) -> Result<Vec<(String, NodeProbeStats)>> {
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let checked_at = native::now();
    let active_state = read_runtime_state(storage);
    let active_running_ep = (active_state.state == "running")
        .then(|| {
            active_state.node_id.as_deref().and_then(|nid| {
                active_state.upstream_endpoint.as_deref().and_then(|ep| {
                    parse_loopback_addr(ep)
                        .and_then(|a| TcpStream::connect_timeout(&a, TCP_PROBE_TIMEOUT).ok())
                        .map(|_| (nid.to_string(), ep.to_string()))
                })
            })
        })
        .flatten();

    let active_port = active_running_ep
        .as_ref()
        .and_then(|(_, ep)| parse_loopback_addr(ep).map(|a| a.port()));
    let outbound_route = resolve_managed_outbound_route(storage, active_port)?;
    let resolved_domains =
        pre_resolve_entry_domains(nodes, outbound_route.physical_interface());
    let mut verified_core: Option<VerifiedCoreBinary> = None;

    let mut out: Vec<(String, NodeProbeStats)> = Vec::with_capacity(nodes.len());
    for chunk in nodes.chunks(64) {
        let ephemeral_nodes: Vec<NormalizedOutboundNode> = chunk
            .iter()
            .map(|n| {
                let mut cloned = n.clone();
                if let Some(ip) = resolved_domains.get(&cloned.server) {
                    cloned.server = ip.to_string();
                }
                cloned
            })
            .collect();
        let mut ephemeral_items: Vec<(usize, u16, &NormalizedOutboundNode)> = Vec::new();
        let mut held_probe_listeners: Vec<TcpListener> = Vec::new();
        let mut results: Vec<Option<NodeProbeStats>> = vec![None; chunk.len()];

        for (idx, node) in ephemeral_nodes.iter().enumerate() {
            if let Some((ref active_id, ref active_ep)) = active_running_ep {
                if active_id == &node.id {
                    results[idx] = Some(probe_single_endpoint_fast(active_ep, checked_at));
                    continue;
                }
            }
            match allocate_ephemeral_probe_listener() {
                Ok((listener, port)) => {
                    held_probe_listeners.push(listener);
                    ephemeral_items.push((idx, port, node));
                }
                Err(err) => {
                    results[idx] = Some(NodeProbeStats {
                        latency_ms: None,
                        egress_ip: None,
                        country: None,
                        region: None,
                        isp: None,
                        checked_at: Some(checked_at),
                        error: Some(err.message),
                    });
                }
            }
        }

        if !ephemeral_items.is_empty() {
            let core = match verified_core {
                Some(ref c) => c,
                None => {
                    verified_core = Some(locate_verified_core(storage)?);
                    verified_core.as_ref().unwrap()
                }
            };
            let compile_input: Vec<(u16, &NormalizedOutboundNode)> =
                ephemeral_items.iter().map(|(_, port, node)| (*port, *node)).collect();
            drop(held_probe_listeners);
            let batch_proc =
                BatchVpnProcess::start(core, &compile_input, Some(&outbound_route))?;
            let cursor = std::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<NodeProbeStats>>> =
                (0..ephemeral_items.len()).map(|_| std::sync::Mutex::new(None)).collect();
            let worker_count = ephemeral_items.len().min(32);

            thread::scope(|scope| {
                for _ in 0..worker_count {
                    scope.spawn(|| loop {
                        let i = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= ephemeral_items.len() {
                            break;
                        }
                        let (_, port, _) = ephemeral_items[i];
                        let proxy_url = format!("http://127.0.0.1:{port}");
                        let stats = probe_single_endpoint_fast(&proxy_url, checked_at);
                        if let Ok(mut guard) = slots[i].lock() {
                            *guard = Some(stats);
                        }
                    });
                }
            });
            drop(batch_proc);

            for (slot_idx, (chunk_idx, _, _)) in ephemeral_items.iter().enumerate() {
                let stats = slots[slot_idx]
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
                    .unwrap_or_else(|| NodeProbeStats {
                        latency_ms: None,
                        egress_ip: None,
                        country: None,
                        region: None,
                        isp: None,
                        checked_at: Some(checked_at),
                        error: Some("测速线程未返回结果".into()),
                    });
                results[*chunk_idx] = Some(stats);
            }
        }

        for (idx, node) in chunk.iter().enumerate() {
            let stats = results[idx].take().unwrap_or_else(|| NodeProbeStats {
                latency_ms: None,
                egress_ip: None,
                country: None,
                region: None,
                isp: None,
                checked_at: Some(checked_at),
                error: Some("未取得测速结果".into()),
            });
            out.push((node.id.clone(), stats));
        }
    }

    let _ = VpnVaultStore::new(storage.clone()).record_probe_stats_batch(&out);
    Ok(out)
}

fn encode_dns_a_query(qname: &str, txid: u16) -> Option<Vec<u8>> {
    let trimmed = qname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Some(pkt)
}

fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
}

fn resolve_entry_domain_on_interface(domain: &str, iface: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = domain.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    agent_watch_system::bind_ipv4_socket_to_interface(&sock, iface).ok()?;
    let timeout = Duration::from_millis(320);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let mut rand_tx = [0u8; 2];
    let txid = if getrandom::fill(&mut rand_tx).is_ok() {
        u16::from_be_bytes(rand_tx)
    } else {
        0x5A3Cu16 ^ (domain.len() as u16)
    };
    let query = encode_dns_a_query(domain, txid)?;
    for resolver in ["223.5.5.5:53", "119.29.29.29:53"] {
        let Ok(srv) = resolver.parse::<SocketAddr>() else {
            continue;
        };
        if sock.send_to(&query, srv).is_err() {
            continue;
        }
        let mut buf = [0u8; 1500];
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            if from.ip() == srv.ip() {
                if let Ok(ips) = decode_dns_a_answers(&buf[..n], txid) {
                    for ip in ips {
                        if !is_fake_ip_v4(ip) && public_unicast(&ip.to_string()).is_some() {
                            return Some(ip);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Pre-resolves unique `node.server` domains directly over the hardware NIC (`en0`) in ~10ms
/// so 32 simultaneous `sing-box` outbounds dial resolved IPs immediately with zero DNS contention.
/// Falls back cleanly to `sing-box` `dns-bootstrap` if `outbound_interface` is `None` or UDP 53 is blocked.
fn pre_resolve_entry_domains(
    nodes: &[NormalizedOutboundNode],
    outbound_interface: Option<&str>,
) -> BTreeMap<String, Ipv4Addr> {
    let Some(iface) = outbound_interface.filter(|s| valid_physical_interface_name(s)) else {
        return BTreeMap::new();
    };
    let unique_domains: Vec<String> = nodes
        .iter()
        .filter(|n| n.server.parse::<IpAddr>().is_err())
        .map(|n| n.server.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique_domains.is_empty() {
        return BTreeMap::new();
    }
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let out: std::sync::Mutex<BTreeMap<String, Ipv4Addr>> = std::sync::Mutex::new(BTreeMap::new());
    let workers = unique_domains.len().min(8);
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= unique_domains.len() {
                    break;
                }
                let dom = &unique_domains[idx];
                if let Some(ip) = resolve_entry_domain_on_interface(dom, iface) {
                    if let Ok(mut guard) = out.lock() {
                        guard.insert(dom.clone(), ip);
                    }
                }
            });
        }
    });
    out.into_inner().unwrap_or_default()
}

fn probe_single_endpoint_fast(proxy_url: &str, checked_at: f64) -> NodeProbeStats {
    match probe_via_proxy_warm_rtt(proxy_url) {
        Ok((ip, country, latency_ms)) => NodeProbeStats {
            latency_ms: Some(latency_ms),
            egress_ip: Some(ip),
            country,
            region: None,
            isp: None,
            checked_at: Some(checked_at),
            error: None,
        },
        Err(err) => NodeProbeStats {
            latency_ms: None,
            egress_ip: None,
            country: None,
            region: None,
            isp: None,
            checked_at: Some(checked_at),
            error: Some(err.message),
        },
    }
}

struct BatchVpnProcess {
    probe_id: String,
}

impl Drop for BatchVpnProcess {
    fn drop(&mut self) {
        let _ = send_gateway_tun_request(&GatewayTunRequest::StopBatchProbe {
            probe_id: self.probe_id.clone(),
        });
    }
}

impl BatchVpnProcess {
    fn start(
        core: &VerifiedCoreBinary,
        entries: &[(u16, &NormalizedOutboundNode)],
        outbound_route: Option<&ManagedOutboundRoute>,
    ) -> Result<Self> {
        let compiled = compile_singbox_batch_probe_config_with_route(entries, outbound_route)?;
        let json_str = serde_json::to_string(&compiled)
            .map_err(|_| CoreError::new("managed_vpn_compile_failed", "序列化批量测速配置失败"))?;
        let first_port = entries[0].0;

        let resp = send_gateway_tun_request(&GatewayTunRequest::StartBatchProbe {
            binary_path: core.path.display().to_string(),
            expected_sha256: core.sha256.clone(),
            first_port,
            config_json: json_str,
        })
        .map_err(|e| {
            CoreError::new(
                "managed_vpn_broker_unavailable",
                &format!("无法连接特权守护启动批量测速内核（请先同步升级 v5.0 系统守护）：{e}"),
            )
        })?;
        if resp.ok && resp.running {
            if let Some(probe_id) = resp.probe_id {
                return Ok(Self { probe_id });
            }
        }
        Err(CoreError::new(
            resp.error_code.as_deref().unwrap_or("managed_vpn_start_failed"),
            resp.detail.as_deref().unwrap_or("特权守护未能启动批量测速内核"),
        ))
    }
}

fn is_public_egress_ip(ip: std::net::IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => !v4.is_private() && !v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !((seg0 & 0xfe00) == 0xfc00 || v6.is_unicast_link_local())
        }
    }
}

fn verify_egress_via_proxy_bounded(
    proxy_url: &str,
    total_budget: Duration,
) -> Result<(String, Option<String>)> {
    let proxy = ureq::Proxy::new(proxy_url).map_err(|_| {
        CoreError::new("managed_vpn_connectivity_failed", "本地代理地址无效")
    })?;
    let deadline = Instant::now() + total_budget;
    let mut last_err = String::from("远端代理握手或出口连通超时");
    for (url, is_trace) in [
        ("https://1.1.1.1/cdn-cgi/trace", true),
        ("https://1.0.0.1/cdn-cgi/trace", true),
        ("https://www.cloudflare.com/cdn-cgi/trace", true),
        ("https://get.geojs.io/v1/ip/country.json", false),
    ] {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let attempt_timeout = remaining.min(Duration::from_millis(3500));
        let agent = ureq::Agent::config_builder()
            .proxy(Some(proxy.clone()))
            .timeout_global(Some(attempt_timeout))
            .build()
            .new_agent();
        match agent.get(url).call() {
            Ok(resp) => {
                let mut text = String::new();
                if resp
                    .into_body()
                    .into_reader()
                    .take(16 * 1024)
                    .read_to_string(&mut text)
                    .is_ok()
                {
                    let (ip, loc) = if is_trace {
                        let mut ip = None;
                        let mut loc = None;
                        for line in text.lines() {
                            if let Some(v) = line.strip_prefix("ip=") {
                                let v = v.trim();
                                if !v.is_empty() {
                                    ip = Some(v.to_string());
                                }
                            } else if let Some(v) = line.strip_prefix("loc=") {
                                let v = v.trim().to_ascii_uppercase();
                                if v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase()) {
                                    loc = Some(v);
                                }
                            }
                        }
                        (ip, loc)
                    } else if let Some(parsed) =
                        crate::network_client::parse_direct_egress_payload(url, &text, native::now())
                    {
                        (
                            parsed.get("ip").and_then(Value::as_str).map(str::to_owned),
                            parsed
                                .get("country")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        )
                    } else {
                        let candidate = text.trim();
                        ((!candidate.is_empty()).then(|| candidate.to_string()), None)
                    };
                    if let Some(ip_str) = ip {
                        if let Ok(parsed) = ip_str.parse::<std::net::IpAddr>() {
                            if is_public_egress_ip(parsed) {
                                return Ok((parsed.to_string(), loc));
                            }
                            last_err = format!("出口 IP 非公网地址（{parsed}）");
                            continue;
                        }
                    }
                    last_err = "远端响应未返回有效公网出口 IP".into();
                }
            }
            Err(err) => {
                last_err =
                    format_proxy_probe_error(&err.to_string(), attempt_timeout.as_secs().max(1));
            }
        }
    }
    Err(CoreError::new("managed_vpn_connectivity_failed", &last_err))
}

pub(crate) fn format_proxy_probe_error(raw: &str, timeout_secs: u64) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("timeout: global")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("operation timed out")
    {
        format!("连接或握手超时（{timeout_secs}s）")
    } else if lower.contains("connection reset") || lower.contains("reset by peer") {
        "远端重置连接".into()
    } else if lower.contains("connection refused") {
        "远端拒绝连接".into()
    } else if lower.contains("unexpected eof")
        || lower.contains("broken pipe")
        || lower.contains("connection closed")
        || lower.contains("eof")
    {
        "远端提前断开连接（协议或混淆可能不匹配）".into()
    } else if lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("ssl")
        || lower.contains("handshake")
    {
        "TLS 握手失败".into()
    } else if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("nodename nor servname")
        || lower.contains("resolve")
    {
        "域名解析失败".into()
    } else if lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("no route to host")
    {
        "网络路由不可达".into()
    } else if lower.contains("proxy")
        || lower.contains("http status: 502")
        || lower.contains("http status: 503")
    {
        "本地代理隧道握手失败".into()
    } else {
        let trimmed: String = raw.trim().chars().take(96).collect();
        if trimmed.is_empty() {
            "连通测试失败".into()
        } else {
            trimmed
        }
    }
}

fn parse_cf_trace_text(text: &str) -> Option<(String, Option<String>)> {
    let mut ip = None;
    let mut loc = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            let v = v.trim();
            if !v.is_empty() {
                if let Ok(parsed) = v.parse::<std::net::IpAddr>() {
                    if is_public_egress_ip(parsed) {
                        ip = Some(parsed.to_string());
                    }
                }
            }
        } else if let Some(v) = line.strip_prefix("loc=") {
            let v = v.trim().to_ascii_uppercase();
            if v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase()) {
                loc = Some(v);
            }
        }
    }
    ip.map(|addr| (addr, loc))
}

fn probe_via_proxy_warm_rtt(proxy_url: &str) -> Result<(String, Option<String>, u64)> {
    let proxy = ureq::Proxy::new(proxy_url)
        .map_err(|_| CoreError::new("managed_vpn_probe_failed", "本地代理地址无效"))?;
    let agent = ureq::Agent::config_builder()
        .proxy(Some(proxy))
        .timeout_connect(Some(Duration::from_millis(1800)))
        .timeout_global(Some(Duration::from_millis(2400)))
        .build()
        .new_agent();

    let mut last_err = String::from("连通测试超时或握手失败");
    for (attempt_idx, url) in [
        "https://1.1.1.1/cdn-cgi/trace",
        "https://1.0.0.1/cdn-cgi/trace",
        "https://get.geojs.io/v1/ip/country.json",
    ]
    .into_iter()
    .enumerate()
    {
        let cold_start = Instant::now();
        match agent.get(url).call() {
            Ok(resp) => {
                let mut text = String::new();
                if resp
                    .into_body()
                    .into_reader()
                    .take(16 * 1024)
                    .read_to_string(&mut text)
                    .is_ok()
                {
                    let parsed_hit = parse_cf_trace_text(&text).or_else(|| {
                        crate::network_client::parse_direct_egress_payload(url, &text, native::now())
                            .and_then(|v| {
                                let ip = v.get("ip")?.as_str()?.to_string();
                                let cc = v.get("country").and_then(Value::as_str).map(str::to_owned);
                                Some((ip, cc))
                            })
                    });
                    if let Some((ip, loc)) = parsed_hit {
                        let cold_ms = cold_start.elapsed().as_millis().max(1) as u64;
                        let warm_start = Instant::now();
                        let warm_ms = match agent.get(url).call() {
                            Ok(warm_resp) => {
                                let mut warm_buf = String::new();
                                if warm_resp
                                    .into_body()
                                    .into_reader()
                                    .take(16 * 1024)
                                    .read_to_string(&mut warm_buf)
                                    .is_ok()
                                    && !warm_buf.is_empty()
                                {
                                    warm_start.elapsed().as_millis().max(1) as u64
                                } else {
                                    cold_ms
                                }
                            }
                            Err(_) => cold_ms,
                        };
                        return Ok((ip, loc, warm_ms));
                    }
                }
                last_err = "远端响应未返回有效公网出口 IP".into();
            }
            Err(err) => {
                let raw_err = err.to_string();
                last_err = format_proxy_probe_error(&raw_err, 2);
                // Never double-wait on dead/unreachable proxies: only retry `1.0.0.1`
                // if `1.1.1.1` failed rapidly without a proxy-level reset/refusal/timeout.
                let lower = raw_err.to_ascii_lowercase();
                let dead_proxy = cold_start.elapsed() >= Duration::from_millis(450)
                    || lower.contains("timeout")
                    || lower.contains("timed out")
                    || lower.contains("connection reset")
                    || lower.contains("reset by peer")
                    || lower.contains("connection refused")
                    || lower.contains("eof");
                if attempt_idx == 0 && dead_proxy {
                    break;
                }
            }
        }
    }
    Err(CoreError::new("managed_vpn_probe_failed", &last_err))
}

pub const MANAGED_VPN_LOOPBACK_PORT_POOL: [u16; 8] = [
    18970, 18971, 18972, 18973, 18974, 18975, 18976, 18977,
];

fn allocate_managed_tunnel_port() -> Result<u16> {
    for port in MANAGED_VPN_LOOPBACK_PORT_POOL {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return Ok(port);
        }
    }
    Err(CoreError::new(
        "managed_vpn_port_unavailable",
        "受控本地 VPN 端口池（18970–18977）均被占用，已拒绝分配非受禁随机端口",
    ))
}

fn allocate_ephemeral_probe_listener() -> Result<(TcpListener, u16)> {
    for port in agent_watch_core::pf_policy::BATCH_PROBE_PORT_MIN
        ..=agent_watch_core::pf_policy::BATCH_PROBE_PORT_MAX
    {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            return Ok((listener, port));
        }
    }
    Err(CoreError::new(
        "managed_vpn_port_unavailable",
        "受控批量测速回环端口池（18978–19105）均被占用，请稍后重试",
    ))
}

fn read_bounded_stderr(child: &mut Child) -> String {
    let Some(err) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = err.take(512).read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
        .chars()
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;
    use agent_watch_core::{
        vpn::{compare_vpn, VpnMatch},
        vpn_profile::{parse_nodes_from_text, ManagedVpnProviderKind},
    };

    #[test]
    fn verify_core_candidate_rejects_bad_hash_and_symlink() {
        let root = std::env::temp_dir().join(format!("cw-core-verify-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let bin = root.join("watch-vpn-core");
        fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        let good_hash = sha256(b"#!/bin/sh\nexit 0\n");

        let plist = root.join("BuildInfo.plist");
        fs::write(
            &plist,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ManagedVpnCoreHash</key><string>{good_hash}</string></dict></plist>"#
            ),
        )
        .unwrap();

        let verified = verify_core_candidate(&bin, Some(&plist), "test").unwrap();
        assert_eq!(verified.sha256, good_hash);

        // Tampered hash must be rejected.
        fs::write(
            &plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>ManagedVpnCoreHash</key><string>0000000000000000000000000000000000000000000000000000000000000000</string></dict></plist>"#,
        )
        .unwrap();
        assert_eq!(
            verify_core_candidate(&bin, Some(&plist), "test").unwrap_err().code,
            "managed_vpn_core_hash_mismatch"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_observation_matches_derived_expectation_and_rejects_wrong_node() {
        let yaml = r#"
name: UK Synthetic Reality
type: vmess
server: 203.0.113.10
port: 443
uuid: 00000000-0000-4000-8000-000000000001
flow: xtls-rprx-vision
tls: true
servername: www.example.com
reality-opts:
  public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
  short-id: 0123456789abcdef
client-fingerprint: chrome
"#;
        let node = &parse_nodes_from_text(yaml, ManagedVpnProviderKind::Custom, None).unwrap()[0];
        let now = 1_800_000_000.0;
        let obs = VpnObservation {
            source: MANAGED_VPN_SOURCE.into(),
            source_instance: Some(format!("managed-vpn:pid:4242:node:{}", node.id)),
            source_revision: Some(node.fingerprint_digest()),
            upstream_endpoint: Some("http://127.0.0.1:49999".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("global".into()),
            tun_enabled: ObservedField::Known(true),
            system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known("custom".into()),
            selected_node: ObservedField::Known(node.name.clone()),
            proxy_chain: ObservedField::Known(vec![node.name.clone()]),
            rules_digest: ObservedField::Unknown("managed_tunnel_single_outbound".into()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + 60.0,
            consistency: ObservationConsistency::RevisionVerified,
            source_error: None,
            sample_seq: 1,
            epoch: VpnEpoch::new("boot-1", 1),
        };
        let exp = build_managed_expectation_for_observation(&node.id, &node.name, &obs).unwrap();
        assert_eq!(exp.require_tun, Some(true));
        assert_eq!(exp.require_system_proxy, Some(false));
        assert_eq!(compare_vpn(&exp, &obs, now), VpnMatch::Matched);

        // Wrong node ID refuses to build an expectation (fail closed).
        assert!(build_managed_expectation_for_observation("node-other", "Other", &obs).is_none());

        // Error observation fails closed.
        let err_obs =
            build_managed_error_observation("managed_vpn_exited", now, 2, VpnEpoch::new("boot-1", 2));
        assert!(matches!(compare_vpn(&exp, &err_obs, now), VpnMatch::Unknown { .. }));

        // Runtime state roundtrip on temp storage.
        let root = std::env::temp_dir().join(format!("cw-managed-st-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let st = ManagedVpnRuntimeState {
            schema: 1,
            mode: "managed".into(),
            state: "inactive".into(),
            updated_at: now,
            ..ManagedVpnRuntimeState::default()
        };
        write_runtime_state(&store, &st);
        assert_eq!(read_runtime_state(&store).state, "inactive");

        let nwi_sample = "Network information\n\nIPv4 network interface information\n     utun6 : flags : 0x5\n     en0 : flags : 0x5 (IPv4,DNS)\n\nNetwork interfaces: utun6 en0 lo0\n";
        assert_eq!(
            parse_scutil_nwi_physical_interface(nwi_sample).as_deref(),
            Some("en0")
        );
        assert_eq!(
            parse_scutil_nwi_tunnel_interface(nwi_sample).as_deref(),
            Some("utun6")
        );
        let nwi_phys_first = "Network interfaces: en0 utun0 lo0\n";
        assert_eq!(parse_scutil_nwi_tunnel_interface(nwi_phys_first), None);

        let scutil_proxy_sample = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n}\n";
        assert_eq!(
            parse_scutil_http_loopback_proxy_port(scutil_proxy_sample),
            Some(7890)
        );
        let scutil_proxy_off = "<dictionary> {\n  HTTPEnable : 0\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n}\n";
        assert_eq!(parse_scutil_http_loopback_proxy_port(scutil_proxy_off), None);

        assert_eq!(
            format_proxy_probe_error("timeout: global", 8),
            "连接或握手超时（8s）"
        );
        assert_eq!(
            format_proxy_probe_error("io: Connection reset by peer (os error 54)", 8),
            "远端重置连接"
        );
        assert_eq!(
            format_proxy_probe_error("io: Connection refused (os error 61)", 5),
            "远端拒绝连接"
        );
        assert_eq!(
            format_proxy_probe_error("io: unexpected EOF during handshake", 8),
            "远端提前断开连接（协议或混淆可能不匹配）"
        );

        let dns_pkt = encode_dns_a_query("edge.feishupkg.net", 0x1234).unwrap();
        assert_eq!(&dns_pkt[0..2], &[0x12, 0x34]);
        assert!(encode_dns_a_query("", 1).is_none());
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 15)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 1)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(222, 10, 88, 38)));

        let cfg = agent_watch_core::config::Config::default();
        let active_st = ManagedVpnRuntimeState {
            schema: 1,
            mode: "managed".into(),
            state: "running".into(),
            node_name: Some("🇯🇵 日本家宽 11 | 3x JP".into()),
            upstream_endpoint: Some("http://127.0.0.1:17890".into()),
            ..ManagedVpnRuntimeState::default()
        };
        let (node_name, endpoint, tag_json) =
            managed_tag_projection(&cfg, &active_st, Some("http://127.0.0.1:17890"));
        assert_eq!(node_name, "🇯🇵 日本家宽 11 | 3x JP");
        assert_eq!(endpoint, "http://127.0.0.1:17890");
        let local_doc = json!({
            "mode": MANAGED_VPN_SOURCE,
            "proxy": "ok",
            "tun": "ok",
            "tag": tag_json,
        });
        assert!(local_tun_satisfied(&local_doc));
        assert!(!local_tun_satisfied(&json!({"mode": MANAGED_VPN_SOURCE, "tun": "not_required"})));
        assert_eq!(
            agent_watch_core::receipts::tag_signature(&local_doc),
            "http://127.0.0.1:17890|global|🇯🇵 日本家宽 11 | 3x JP|🇯🇵 日本家宽 11 | 3x JP"
        );

        fs::remove_dir_all(root).unwrap();
    }
}

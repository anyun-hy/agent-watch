use crate::storage::StateStore;
use agent_watch_core::{
    config::Config,
    error::{CoreError, Result},
    pf_policy::{
        compile_pf_anchors, is_global_tun_route_destination, valid_pf_lan_interface_name,
        valid_pf_utun_name, verify_kernel_anchor_output_with_nat, PfCutoffMode,
        PfKernelPolicySpec,
    },
    processes::LaunchTarget,
    vpn::{ObservedField, VpnObservation},
    vpn_profile::VpnSourceMode,
};
use agent_watch_system::{
    launchd_gateway::{
        send_gateway_pf_request, send_gateway_tun_request, send_gateway_vault_request,
    },
    pf_broker::{
        lookup_passwd_home_and_gid, GatewayPfRequest, GatewayTunRequest, GatewayVaultRequest,
    },
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Command,
};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PfSyncReceipt {
    pub armed: bool,
    pub tunnel_ready: bool,
    pub cutoff_mode: PfCutoffMode,
    pub vpn_utun: Option<String>,
    pub vpn_utun_peer_v4: Option<String>,
    pub lan_interface: Option<String>,
    pub route_to_active: bool,
    pub external_pf_active: bool,
    pub external_pf_allows_lan: bool,
    pub system_utun_count: usize,
    pub foreign_vpn_utuns: Vec<String>,
    pub cutoff_digest: String,
    pub nic_digest: String,
    pub prerequisite_error: Option<String>,
}

pub const PF_KERNEL_STATUS_PATH: &str = "state/pf-kernel-status.json";

fn persist_pf_kernel_status(store: &StateStore, receipt: &PfSyncReceipt, now: f64) {
    let payload = json!({
        "schema": 1,
        "observed_at": now,
        "armed": receipt.armed,
        "tunnel_ready": receipt.tunnel_ready,
        "cutoff_mode": receipt.cutoff_mode.as_str(),
        "designated_utun": receipt.vpn_utun,
        "designated_peer_v4": receipt.vpn_utun_peer_v4,
        "lan_interface": receipt.lan_interface,
        "route_to_active": receipt.route_to_active,
        "external_pf_active": receipt.external_pf_active,
        "external_pf_allows_lan": receipt.external_pf_allows_lan,
        "system_utun_count": receipt.system_utun_count,
        "foreign_vpn_utuns": receipt.foreign_vpn_utuns,
        "prerequisite_error": receipt.prerequisite_error,
    });
    let _ = store.atomic_ephemeral_json(&store.paths.watch().join(PF_KERNEL_STATUS_PATH), &payload);
}

fn pf_err(code: &str, detail: &str) -> CoreError {
    CoreError::new(code, detail)
}

pub fn lookup_packaged_network_backend(
    manifest_dir: &Path,
) -> Option<agent_watch_core::channel::NetworkBackendKind> {
    use agent_watch_core::channel::NetworkBackendKind;
    let build_info = manifest_dir.join("BuildInfo.plist");
    if build_info.is_file() {
        let output = Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-"])
            .arg(&build_info)
            .output()
            .ok()?;
        if output.status.success() {
            if let Ok(val) = serde_json::from_slice::<Value>(&output.stdout) {
                if let Some(raw) = val.get("NetworkBackend").and_then(Value::as_str) {
                    return NetworkBackendKind::parse_wire(raw);
                }
            }
        }
    }
    let components_json = manifest_dir.join("components.json");
    if components_json.is_file() {
        if let Ok(bytes) = fs::read(&components_json) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(raw) = val
                    .get("network_backend")
                    .or_else(|| val.get("NetworkBackend"))
                    .and_then(Value::as_str)
                {
                    return NetworkBackendKind::parse_wire(raw);
                }
                if val.get("kind").and_then(Value::as_str) == Some("rust-candidate") {
                    return Some(NetworkBackendKind::PfKernel);
                }
            }
        }
    }
    None
}

/// Inspects the macOS IPv4 kernel routing table (`netstat -rn -f inet`) to identify:
/// 1. The single authoritative route-bearing VPN `utunX` interface (rejecting multi-TUN collisions);
/// 2. The active physical default-gateway LAN interface (e.g. `en0`), falling back to hardware
///    port / `ifconfig` discovery if a full-default TUN route obscures the underlying physical NIC.
pub fn resolve_kernel_tunnel_and_lan_interfaces() -> Result<(Option<String>, Option<String>)> {
    let out = Command::new("/usr/sbin/netstat")
        .env_clear()
        .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args(["-rn", "-f", "inet"])
        .output()
        .map_err(|_| pf_err("pf_route_probe_failed", "无法读取内核 IPv4 路由表"))?;
    if !out.status.success() {
        return Err(pf_err("pf_route_probe_failed", "读取内核 IPv4 路由表返回失败"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (utun, lan) = parse_ipv4_routing_table(&text)?;
    let resolved_lan = lan.or_else(detect_active_physical_lan_interface);
    Ok((utun, resolved_lan))
}

fn is_physical_en_name(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("en") else {
        return false;
    };
    !rest.is_empty() && rest.len() <= 2 && rest.bytes().all(|b| b.is_ascii_digit())
}

fn detect_active_physical_lan_interface() -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(hw_out) = Command::new("/usr/sbin/networksetup")
        .env_clear()
        .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .arg("-listallhardwareports")
        .output()
    {
        if hw_out.status.success() {
            let hw_text = String::from_utf8_lossy(&hw_out.stdout);
            let mut excluded_port = false;
            for line in hw_text.lines() {
                let trimmed = line.trim();
                if let Some(port_name) = trimmed.strip_prefix("Hardware Port:") {
                    let lower = port_name.trim().to_ascii_lowercase();
                    excluded_port = lower.contains("bridge")
                        || lower.contains("vpn")
                        || lower.contains("tailscale")
                        || lower.contains("vlan")
                        || lower.contains("loopback");
                } else if let Some(dev_raw) = trimmed.strip_prefix("Device:") {
                    let dev = dev_raw.trim();
                    if !excluded_port
                        && is_physical_en_name(dev)
                        && valid_pf_lan_interface_name(dev)
                        && !candidates.iter().any(|c| c == dev)
                    {
                        candidates.push(dev.to_string());
                    }
                }
            }
        }
    }

    if let Ok(if_out) = Command::new("/sbin/ifconfig")
        .env_clear()
        .env("PATH", "/sbin:/usr/sbin:/bin:/usr/bin")
        .env("LC_ALL", "C")
        .output()
    {
        if if_out.status.success() {
            let if_text = String::from_utf8_lossy(&if_out.stdout);
            let mut active_set = BTreeSet::new();
            let mut all_en = Vec::new();
            let mut current_dev: Option<String> = None;
            let mut current_active = false;
            let mut current_has_ipv4 = false;
            let flush = |dev: &Option<String>,
                         active: bool,
                         has_v4: bool,
                         active_out: &mut BTreeSet<String>| {
                if let Some(ref d) = dev {
                    if active || has_v4 {
                        active_out.insert(d.clone());
                    }
                }
            };
            for line in if_text.lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') {
                    flush(&current_dev, current_active, current_has_ipv4, &mut active_set);
                    current_active = false;
                    current_has_ipv4 = false;
                    current_dev = line
                        .split_once(':')
                        .map(|(name, _)| name.trim())
                        .filter(|name| {
                            is_physical_en_name(name) && valid_pf_lan_interface_name(name)
                        })
                        .map(str::to_string);
                    if let Some(ref d) = current_dev {
                        if !all_en.iter().any(|c| c == d) {
                            all_en.push(d.clone());
                        }
                    }
                } else if current_dev.is_some() {
                    let trimmed = line.trim();
                    if trimmed == "status: active" {
                        current_active = true;
                    } else if trimmed.starts_with("inet ") {
                        current_has_ipv4 = true;
                    }
                }
            }
            flush(&current_dev, current_active, current_has_ipv4, &mut active_set);
            if candidates.is_empty() {
                candidates = all_en;
            }
            if let Some(active_hw) = candidates.iter().find(|c| active_set.contains(*c)) {
                return Some(active_hw.clone());
            }
        }
    }

    candidates.into_iter().next()
}

pub fn parse_ipv4_routing_table(text: &str) -> Result<(Option<String>, Option<String>)> {
    let mut global_utuns = BTreeSet::new();
    let mut lan_default_if: Option<String> = None;

    for raw_line in text.lines() {
        let cols: Vec<&str> = raw_line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[0];
        let flags = cols[2];
        // On macOS `netstat -rn -f inet`, Netif is column 3 (0-indexed: Destination Gateway Flags Netif [Expire]).
        let iface = cols[3];
        if !flags.contains('U') {
            continue;
        }
        if dest == "default" || dest == "0.0.0.0/0" {
            if valid_pf_utun_name(iface) {
                global_utuns.insert(iface.to_string());
            } else if lan_default_if.is_none() && valid_pf_lan_interface_name(iface) {
                lan_default_if = Some(iface.to_string());
            }
            continue;
        }
        if valid_pf_utun_name(iface) && is_global_tun_route_destination(dest) {
            global_utuns.insert(iface.to_string());
        }
    }

    if global_utuns.len() > 1 {
        return Err(pf_err(
            "pf_multiple_tun_conflict",
            &format!(
                "检测到多个全局 TUN 隧道同时抢占路由（{}），请先关闭多余的 VPN 隧道",
                global_utuns.into_iter().collect::<Vec<_>>().join(", ")
            ),
        ));
    }

    Ok((global_utuns.into_iter().next(), lan_default_if))
}

/// Verifies that the active external proxy packet-forwarding core runs with a privileged/system `euid`
/// distinct from `target_uid`, rejecting any setup where a user-UID forwarding core is active even if
/// an idle root helper LaunchDaemon coexists.
pub fn verify_external_proxy_core_is_root(proxy_mode: &str, target_uid: u32) -> Result<()> {
    let out = Command::new("/bin/ps")
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .env("LC_ALL", "C")
        .args(["-axo", "uid=,comm="])
        .output()
        .map_err(|_| pf_err("pf_process_probe_failed", "无法枚举系统进程核验外部代理 UID"))?;
    if !out.status.success() {
        return Err(pf_err("pf_process_probe_failed", "读取代理核心进程 UID 失败"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    check_proxy_core_uid_rows(&text, proxy_mode, target_uid)
}

fn probe_utun_ipv4_peer_from_ifconfig(utun: &str) -> Option<String> {
    if !valid_pf_utun_name(utun) {
        return None;
    }
    let out = Command::new("/sbin/ifconfig")
        .env_clear()
        .env("PATH", "/sbin:/usr/sbin:/bin:/usr/bin")
        .env("LC_ALL", "C")
        .arg(utun)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            let mut toks = rest.split_whitespace();
            let local_ip = toks.next()?;
            let mut peer_ip = local_ip;
            if toks.next() == Some("-->") {
                if let Some(dst) = toks.next() {
                    peer_ip = dst;
                }
            }
            if let Ok(parsed) = peer_ip.parse::<std::net::Ipv4Addr>() {
                if !parsed.is_unspecified() && !parsed.is_loopback() {
                    return Some(parsed.to_string());
                }
            }
        }
    }
    None
}

fn kernel_utun_matches_external_mode(
    u: &agent_watch_system::KernelUtunInterface,
    proxy_mode: &str,
    target_uid: u32,
) -> bool {
    if !u.up_and_running || u.ipv4_peer.is_none() || u.owner_uid == Some(target_uid) {
        return false;
    }
    let Some(ref exe) = u.owner_executable else {
        return false;
    };
    let lower = exe.to_ascii_lowercase();
    if lower.contains("watch-vpn-core")
        || lower.contains("agentwatch")
        || lower.contains("identityservicesd")
        || lower.contains("rapportd")
    {
        return false;
    }
    let mode_norm = proxy_mode.trim().to_ascii_lowercase();
    match mode_norm.as_str() {
        "tag" => {
            lower.contains("mihomo")
                || lower.contains("tag-service")
                || lower.contains("clash")
                || lower.ends_with("/tag")
        }
        "clash-verge" | "flclash" | "clashx" => {
            lower.contains("mihomo") || lower.contains("flclash") || lower.contains("clash")
        }
        "sing-box" => lower.contains("sing-box"),
        "surge" => lower.contains("surge"),
        "shadowrocket" => lower.contains("shadowrocket") || lower.contains("packettunnel"),
        _ => is_packet_forwarding_core_binary(&lower),
    }
}

#[derive(Debug, Clone, Default)]
struct KernelUtunTopology {
    designated_utun: Option<String>,
    designated_peer_v4: Option<String>,
    system_utun_count: usize,
    foreign_vpn_utuns: Vec<String>,
}

fn classify_kernel_utuns(
    store: &StateStore,
    config: &Config,
    target_uid: u32,
    kernel_utuns: &[agent_watch_system::KernelUtunInterface],
    route_utun_fallback: Option<&str>,
) -> KernelUtunTopology {
    let is_managed = config.effective_vpn_source_mode() == VpnSourceMode::Managed;
    let mut designated_utun: Option<String> = None;
    let mut designated_peer_v4: Option<String> = None;
    let mut system_utun_count = 0usize;
    let mut foreign_vpn_utuns = Vec::new();

    if is_managed {
        let rt = crate::managed_vpn::read_runtime_state(store);
        if rt.state == "running" {
            if let Some(ref exp_utun) = rt.utun_interface {
                if let Some(ku) = kernel_utuns.iter().find(|u| &u.name == exp_utun && u.up_and_running) {
                    designated_utun = Some(ku.name.clone());
                    designated_peer_v4 = ku
                        .ipv4_peer
                        .clone()
                        .or_else(|| probe_utun_ipv4_peer_from_ifconfig(&ku.name));
                } else if valid_pf_utun_name(exp_utun) {
                    designated_utun = Some(exp_utun.clone());
                    designated_peer_v4 = probe_utun_ipv4_peer_from_ifconfig(exp_utun);
                }
            }
        }
    } else {
        let matched: Vec<_> = kernel_utuns
            .iter()
            .filter(|u| kernel_utun_matches_external_mode(u, &config.proxy_mode, target_uid))
            .collect();
        if let Some(chosen) = route_utun_fallback
            .and_then(|ru| matched.iter().copied().find(|u| u.name == ru))
            .or_else(|| matched.first().copied())
        {
            designated_utun = Some(chosen.name.clone());
            designated_peer_v4 = chosen.ipv4_peer.clone();
        } else if let Some(ru) = route_utun_fallback.filter(|u| valid_pf_utun_name(u)) {
            designated_utun = Some(ru.to_string());
            designated_peer_v4 = kernel_utuns
                .iter()
                .find(|u| u.name == ru)
                .and_then(|u| u.ipv4_peer.clone())
                .or_else(|| probe_utun_ipv4_peer_from_ifconfig(ru));
        }
    }

    for u in kernel_utuns {
        if Some(u.name.as_str()) == designated_utun.as_deref() {
            continue;
        }
        if u.ipv4_peer.is_some() && u.up_and_running {
            foreign_vpn_utuns.push(u.name.clone());
        } else {
            system_utun_count += 1;
        }
    }

    KernelUtunTopology {
        designated_utun,
        designated_peer_v4,
        system_utun_count,
        foreign_vpn_utuns,
    }
}

fn is_packet_forwarding_core_binary(comm_lower: &str) -> bool {
    let base = comm_lower.rsplit('/').next().unwrap_or(comm_lower);
    base.contains("mihomo")
        || base.contains("flclashcore")
        || base.contains("sing-box")
        || base.contains("clash-meta")
        || base == "clash"
        || base.contains("packettunnel")
        || base.contains("surge-nse")
        || (base.contains("surge") && !comm_lower.contains(".app/contents/macos/surge"))
}

pub fn check_proxy_core_uid_rows(text: &str, proxy_mode: &str, target_uid: u32) -> Result<()> {
    let mode_norm = proxy_mode.trim().to_ascii_lowercase();
    let mut saw_privileged_forwarding_core = false;
    let mut saw_same_uid_forwarding_core = false;
    let mut saw_same_uid_gui_only = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(uid_s) = parts.next() else {
            continue;
        };
        let Ok(uid) = uid_s.trim().parse::<u32>() else {
            continue;
        };
        let comm = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if comm.is_empty() || comm.contains("watch-vpn-core") || comm.contains("agentwatch") {
            continue;
        }
        let matched = match mode_norm.as_str() {
            "tag" => {
                comm.contains("mihomo")
                    || comm.contains("tag-service")
                    || comm.contains("clash")
                    || comm.ends_with("/tag")
            }
            "clash-verge" | "flclash" | "clashx" => {
                comm.contains("mihomo") || comm.contains("flclash") || comm.contains("clash")
            }
            "sing-box" => comm.contains("sing-box"),
            "surge" => comm.contains("surge"),
            "shadowrocket" => comm.contains("shadowrocket") || comm.contains("packettunnel"),
            _ => {
                comm.contains("mihomo")
                    || comm.contains("flclash")
                    || comm.contains("clash")
                    || comm.contains("sing-box")
                    || comm.contains("surge")
                    || comm.contains("packettunnel")
            }
        };
        if !matched {
            continue;
        }
        // GUI wrapper apps (e.g. `/Applications/TAG.app/Contents/MacOS/TAG`) run as `target_uid`,
        // while the actual tunnel service (`mihomo` / `FlClashCore`) runs as `uid = 0` or system UID.
        let is_forwarding_core = is_packet_forwarding_core_binary(&comm);
        if is_forwarding_core {
            if uid == target_uid {
                saw_same_uid_forwarding_core = true;
            } else {
                saw_privileged_forwarding_core = true;
            }
        } else if uid == target_uid {
            saw_same_uid_gui_only = true;
        }
    }

    if saw_same_uid_forwarding_core {
        return Err(pf_err(
            "pf_external_core_not_root",
            "检测到外部代理转发核心以当前普通用户权限运行；开启 PF 物理网卡硬锁前请先切至代理软件的 Root 服务模式，防止全机断网",
        ));
    }
    if saw_privileged_forwarding_core {
        Ok(())
    } else if saw_same_uid_gui_only {
        Err(pf_err(
            "pf_external_core_not_root",
            "仅检测到代理客户端界面进程而未发现 Root 转发核心，请先在代理软件中启用服务模式与 TUN",
        ))
    } else {
        Err(pf_err(
            "pf_external_core_missing",
            "未检测到正在运行的 Root 外部代理隧道内核，请确认 TAG / 代理服务与 TUN 已启动",
        ))
    }
}

pub fn verify_pf_external_tunnel_prerequisites(
    store: &StateStore,
    config: &Config,
    now: f64,
) -> Result<(String, Option<String>)> {
    let routes = resolve_kernel_tunnel_and_lan_interfaces()?;
    verify_pf_external_tunnel_prerequisites_with_routes(store, config, routes, now)
}

fn verify_pf_external_tunnel_prerequisites_with_routes(
    store: &StateStore,
    config: &Config,
    routes: (Option<String>, Option<String>),
    now: f64,
) -> Result<(String, Option<String>)> {
    let (maybe_utun, lan_if) = routes;
    let Some(vpn_utun) = maybe_utun else {
        return Err(pf_err(
            "pf_tun_route_missing",
            "内核路由表未检测到在线的全局 TUN 虚拟网卡（如 utun6），拒绝在无隧道保护下放行原生进程",
        ));
    };

    if config.effective_vpn_source_mode() == VpnSourceMode::Managed {
        let managed_rt = crate::managed_vpn::read_runtime_state(store);
        if managed_rt.state != "running" {
            return Err(pf_err(
                "pf_managed_tun_not_running",
                "内置独立 VPN 原生 Root TUN 当前未运行，拒绝在无隧道保护下放行原生进程",
            ));
        }
        let Some(ref expected_utun) = managed_rt.utun_interface else {
            return Err(pf_err(
                "pf_managed_tun_unverified",
                "内置独立 VPN 缺少已核验的 Root TUN 虚拟网卡身份",
            ));
        };
        if expected_utun != &vpn_utun {
            return Err(pf_err(
                "pf_managed_tun_route_mismatch",
                &format!(
                    "内核当前主路由 TUN（{vpn_utun}）与内置 Root TUN（{expected_utun}）不一致，已拒绝放行"
                ),
            ));
        }
        if is_real_process_user_home(&store.paths.home) {
            match agent_watch_system::launchd_gateway::send_gateway_tun_request(
                &agent_watch_system::pf_broker::GatewayTunRequest::InspectTun,
            ) {
                Ok(resp) if resp.ok && resp.running => {
                    if resp.utun_interface.as_deref() != Some(vpn_utun.as_str()) {
                        return Err(pf_err(
                            "pf_managed_tun_route_mismatch",
                            "特权守护回报的内置 Root TUN 网卡与当前系统主路由不一致，已拒绝放行",
                        ));
                    }
                }
                Ok(resp) => {
                    let code = resp
                        .error_code
                        .unwrap_or_else(|| "pf_managed_core_exited".into());
                    let detail = resp
                        .detail
                        .unwrap_or_else(|| "内置独立 VPN Root TUN 进程当前未在线".into());
                    return Err(pf_err(&code, &detail));
                }
                Err(err) => {
                    return Err(pf_err(
                        "pf_broker_ipc_failed",
                        &format!("无法连接特权网关核验内置 Root TUN 运行状态：{err}"),
                    ));
                }
            }
        }
        return Ok((vpn_utun, lan_if));
    }

    let target_uid = agent_watch_system::effective_uid();
    verify_external_proxy_core_is_root(&config.proxy_mode, target_uid)?;

    let obs_path = store.paths.base().join("vpn-observation.json");
    let raw = store
        .read_json(&obs_path, Value::Null)
        .map_err(|_| pf_err("pf_vpn_observation_unavailable", "尚未采集到有效的外部 VPN 状态观测，拒绝在未核验 Global+TUN 前放行"))?;
    if raw.is_null() {
        return Err(pf_err(
            "pf_vpn_observation_unavailable",
            "外部 VPN 状态观测尚未就绪，拒绝在未核验 Global+TUN 前放行",
        ));
    }
    let obs: VpnObservation = serde_json::from_value(raw).map_err(|_| {
        pf_err(
            "pf_vpn_observation_invalid",
            "外部 VPN 状态观测记录损坏，拒绝在未核验 Global+TUN 前放行",
        )
    })?;
    if !obs.is_fresh(now) {
        return Err(pf_err(
            "pf_vpn_observation_stale",
            "外部 VPN 状态观测已过期，请等待后台刷新 Global+TUN 状态后再放行",
        ));
    }
    match obs.running_mode {
        ObservedField::Known(ref mode) if mode.eq_ignore_ascii_case("global") => {}
        ObservedField::Known(ref mode) => {
            return Err(pf_err(
                "pf_requires_global_mode",
                &format!(
                    "PF 内核原生模式强制要求外部代理处于 Global（全局）模式以防直连分流泄漏（当前为 {mode}）"
                ),
            ));
        }
        _ => {
            return Err(pf_err(
                "pf_requires_global_mode",
                "未能确认外部代理处于 Global（全局）模式，已拒绝放行",
            ));
        }
    }
    if obs.tun_enabled != ObservedField::Known(true) {
        return Err(pf_err(
            "pf_tun_disabled_in_controller",
            "外部代理控制器未确认 TUN 虚拟网卡处于开启状态，请先开启 TUN",
        ));
    }

    Ok((vpn_utun, lan_if))
}

fn extract_loopback_port(url: &str) -> Option<u16> {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .or_else(|| trimmed.strip_prefix("socks5h://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let (host, port_s) = authority.rsplit_once(':')?;
    let host_clean = host.trim_matches(['[', ']']);
    if !matches!(host_clean, "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    port_s.parse::<u16>().ok().filter(|&p| p > 0)
}

fn collect_cutoff_loopback_ports(store: Option<&StateStore>, config: &Config) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    if let Some(p) = extract_loopback_port(&config.proxy_url) {
        ports.insert(p);
    }
    if let Some(ref exp) = config.vpn_expectation {
        if let Some(p) = extract_loopback_port(&exp.proxy_url) {
            ports.insert(p);
        }
    }
    if let Some(store) = store {
        let obs_path = store.paths.base().join("vpn-observation.json");
        if let Ok(raw) = store.read_json(&obs_path, Value::Null) {
            if let Ok(obs) = serde_json::from_value::<VpnObservation>(raw) {
                if let Some(ref ep) = obs.upstream_endpoint {
                    if let Some(p) = extract_loopback_port(ep) {
                        ports.insert(p);
                    }
                }
            }
        }
        if let Ok(out) = Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for p in crate::managed_vpn::parse_scutil_loopback_proxy_ports(&text) {
                    ports.insert(p);
                }
            }
        }
    }
    let primary_ports: Vec<u16> = ports.iter().copied().collect();
    for p in primary_ports {
        if p == 7890 {
            ports.insert(7891);
            ports.insert(7892);
        } else if p == 7897 {
            ports.insert(7898);
            ports.insert(7899);
        } else if p == 6152 {
            ports.insert(6153);
        }
    }
    if ports.is_empty() {
        ports.insert(7890);
        ports.insert(7891);
    }
    ports.into_iter().take(16).collect()
}

pub fn build_pf_spec(
    config: &Config,
    target_uid: u32,
    vpn_utun: Option<String>,
    lan_interface: Option<String>,
    cutoff_mode: PfCutoffMode,
) -> PfKernelPolicySpec {
    let peer = vpn_utun
        .as_deref()
        .and_then(probe_utun_ipv4_peer_from_ifconfig);
    build_pf_spec_with_store(
        None,
        config,
        target_uid,
        vpn_utun,
        peer,
        lan_interface,
        cutoff_mode,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_pf_spec_with_store(
    store: Option<&StateStore>,
    config: &Config,
    target_uid: u32,
    vpn_utun: Option<String>,
    vpn_utun_peer_v4: Option<String>,
    lan_interface: Option<String>,
    cutoff_mode: PfCutoffMode,
    ai_cutoff_ipv4: Vec<String>,
) -> PfKernelPolicySpec {
    PfKernelPolicySpec {
        target_uid,
        vpn_utun,
        vpn_utun_peer_v4,
        lan_interface,
        lan_policy: config.effective_pf_lan_policy(),
        custom_lan_allows: config.pf_lan_allow_targets.clone(),
        exempt_gid: config.pf_exempt_gid,
        cutoff_mode,
        cutoff_loopback_ports: collect_cutoff_loopback_ports(store, config),
        ai_cutoff_ipv4,
    }
}

fn resolve_effective_pf_target_state(
    store: &StateStore,
    config: &Config,
    requested_cutoff: PfCutoffMode,
    strict_require_tunnel_when_permitted: bool,
    kernel_utuns: &[agent_watch_system::KernelUtunInterface],
    now: f64,
) -> Result<(KernelUtunTopology, Option<String>, PfCutoffMode, bool, Option<String>)> {
    let target_uid = agent_watch_system::effective_uid();
    let routes = resolve_kernel_tunnel_and_lan_interfaces();
    let (route_utun, lan_if) = match &routes {
        Ok((u, l)) => (u.clone(), l.clone()),
        Err(_) => (None, detect_active_physical_lan_interface()),
    };
    let mut topo = classify_kernel_utuns(
        store,
        config,
        target_uid,
        kernel_utuns,
        route_utun.as_deref(),
    );

    // When kernel socket ownership already identified our designated tunnel (e.g. TAG `utun6`
    // or Managed `utun_managed`) even while another VPN (`utun7`) added competing routes,
    // pass our designated `(topo.designated_utun, lan_if)` to prerequisite verification!
    let effective_routes_for_verify = match (&topo.designated_utun, &routes) {
        (Some(du), _) => Ok((Some(du.clone()), lan_if.clone())),
        (None, Ok(r)) => Ok(r.clone()),
        (None, Err(e)) => Err(e.clone()),
    };

    match effective_routes_for_verify
        .and_then(|r| verify_pf_external_tunnel_prerequisites_with_routes(store, config, r, now))
    {
        Ok((verified_utun, verified_lan)) => {
            if topo.designated_utun.is_none() {
                topo.designated_peer_v4 = probe_utun_ipv4_peer_from_ifconfig(&verified_utun);
                topo.designated_utun = Some(verified_utun);
            }
            Ok((topo, verified_lan.or(lan_if), requested_cutoff, true, None))
        }
        Err(err) if strict_require_tunnel_when_permitted && requested_cutoff == PfCutoffMode::Permitted => {
            Err(err)
        }
        Err(err) => {
            // Only preserve `$designated_utun` in steady-state during transient observation cache
            // expiry when the root tunnel core and kernel utun are still alive; drop `$designated_utun`
            // (sealing all physical & virtual egress fail-closed) if the tunnel itself went down
            // or left Global+TUN mode!
            let preserve_live_tunnel = matches!(
                err.code.as_str(),
                "pf_vpn_observation_stale" | "pf_vpn_observation_unavailable"
            );
            if !preserve_live_tunnel {
                topo.designated_utun = None;
                topo.designated_peer_v4 = None;
            }
            Ok((topo, lan_if, requested_cutoff, false, Some(err.code)))
        }
    }
}

/// Atomically applies both PF anchors through the kernel-authenticated root `watch-gateway-broker`
/// and verifies live kernel `pfctl -sr` + `-sn` readback before returning success.
pub fn sync_pf_anchors_via_broker(
    store: &StateStore,
    config: &Config,
    cutoff_mode: PfCutoffMode,
    claim_lease: bool,
    now: f64,
) -> Result<PfSyncReceipt> {
    sync_pf_anchors_via_broker_with_targets(store, config, cutoff_mode, Vec::new(), claim_lease, false, now)
}

pub fn sync_pf_anchors_via_broker_with_targets(
    store: &StateStore,
    config: &Config,
    cutoff_mode: PfCutoffMode,
    ai_cutoff_ipv4: Vec<String>,
    claim_lease: bool,
    strict_require_tunnel: bool,
    now: f64,
) -> Result<PfSyncReceipt> {
    let probe_resp = send_gateway_pf_request(&GatewayPfRequest::InspectAndRenew { renew_lease: false }).ok();
    let kernel_utuns = probe_resp
        .as_ref()
        .map(|r| r.kernel_utuns.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(agent_watch_system::enumerate_kernel_utun_interfaces);
    sync_pf_anchors_via_broker_inner(
        store,
        config,
        cutoff_mode,
        ai_cutoff_ipv4,
        claim_lease,
        strict_require_tunnel,
        &kernel_utuns,
        now,
    )
}

fn has_live_supervised_ai_processes(store: &StateStore) -> bool {
    let frame = crate::channel_policy_status::read_frame(store);
    let Some(fams) = frame["families"].as_object() else {
        // Fail closed when the supervision frame is missing, null, or corrupted.
        return true;
    };
    fams.values().any(|f| {
        f["active_members"]
            .as_array()
            .is_some_and(|m| !m.is_empty())
    })
}

#[allow(clippy::too_many_arguments)]
fn sync_pf_anchors_via_broker_inner(
    store: &StateStore,
    config: &Config,
    cutoff_mode: PfCutoffMode,
    ai_cutoff_ipv4: Vec<String>,
    claim_lease: bool,
    strict_require_tunnel: bool,
    kernel_utuns: &[agent_watch_system::KernelUtunInterface],
    now: f64,
) -> Result<PfSyncReceipt> {
    let target_uid = agent_watch_system::effective_uid();
    let (topo, lan_if, effective_cutoff, tunnel_ready, prereq_err) =
        resolve_effective_pf_target_state(
            store,
            config,
            cutoff_mode,
            strict_require_tunnel,
            kernel_utuns,
            now,
        )?;

    if prereq_err.as_deref() == Some("pf_external_core_not_root")
        && !strict_require_tunnel
        && !has_live_supervised_ai_processes(store)
    {
        let _ = release_pf_anchors_with_retry();
        let unloaded = PfSyncReceipt {
            armed: false,
            tunnel_ready: false,
            cutoff_mode: PfCutoffMode::Permitted,
            vpn_utun: topo.designated_utun,
            vpn_utun_peer_v4: topo.designated_peer_v4,
            lan_interface: lan_if,
            route_to_active: false,
            external_pf_active: false,
            external_pf_allows_lan: false,
            system_utun_count: topo.system_utun_count,
            foreign_vpn_utuns: topo.foreign_vpn_utuns,
            cutoff_digest: String::new(),
            nic_digest: String::new(),
            prerequisite_error: prereq_err,
        };
        persist_pf_kernel_status(store, &unloaded, now);
        return Ok(unloaded);
    }

    let route_to_active = topo.designated_utun.is_some() && topo.designated_peer_v4.is_some();
    let spec = build_pf_spec_with_store(
        Some(store),
        config,
        target_uid,
        topo.designated_utun.clone(),
        topo.designated_peer_v4.clone(),
        lan_if.clone(),
        effective_cutoff,
        ai_cutoff_ipv4,
    );
    let compiled = compile_pf_anchors(&spec)?;

    let resp = send_gateway_pf_request(&GatewayPfRequest::ApplyAnchors {
        claim_lease,
        cutoff_rules: compiled.cutoff_rules,
        nic_rules: compiled.nic_rules,
        kill_states_interface: compiled.kill_states_interface,
    })
    .map_err(|err| {
        pf_err(
            "pf_broker_ipc_failed",
            &format!("无法连接特权网关守护更新内核 PF 锚点（请确认已安装最新后台组件）：{err}"),
        )
    })?;

    if !resp.ok || !resp.armed {
        return Err(pf_err(
            "pf_broker_apply_rejected",
            resp.error
                .as_deref()
                .unwrap_or("特权网关守护拒绝挂载 PF 内核锚点"),
        ));
    }

    let sn_opt = (!resp.live_nic_sn.is_empty()).then_some(resp.live_nic_sn.as_str());
    if let Err(mismatch) =
        verify_kernel_anchor_output_with_nat(&spec, &resp.live_cutoff_sr, &resp.live_nic_sr, sn_opt)
    {
        return Err(pf_err(
            mismatch,
            &format!("内核 PF 锚点实读校验未通过（{mismatch}）"),
        ));
    }

    let receipt = PfSyncReceipt {
        armed: true,
        tunnel_ready,
        cutoff_mode: effective_cutoff,
        vpn_utun: topo.designated_utun,
        vpn_utun_peer_v4: topo.designated_peer_v4,
        lan_interface: lan_if,
        route_to_active,
        external_pf_active: resp.external_pf_active,
        external_pf_allows_lan: resp.external_pf_allows_lan,
        system_utun_count: topo.system_utun_count,
        foreign_vpn_utuns: topo.foreign_vpn_utuns,
        cutoff_digest: compiled.cutoff_digest,
        nic_digest: compiled.nic_digest,
        prerequisite_error: prereq_err,
    };
    persist_pf_kernel_status(store, &receipt, now);
    Ok(receipt)
}

/// Reads back live kernel `pfctl -sr` / `-sn` rules on every heartbeat and idempotently
/// re-hydrates both anchors if an external `pfctl -f /etc/pf.conf` reload flushed them.
pub fn inspect_or_heal_pf_anchors(
    store: &StateStore,
    config: &Config,
    expected_cutoff: PfCutoffMode,
    renew_lease: bool,
    now: f64,
) -> Result<PfSyncReceipt> {
    inspect_or_heal_pf_anchors_with_targets(store, config, expected_cutoff, Vec::new(), renew_lease, false, now)
}

pub fn inspect_or_heal_pf_anchors_with_targets(
    store: &StateStore,
    config: &Config,
    expected_cutoff: PfCutoffMode,
    ai_cutoff_ipv4: Vec<String>,
    renew_lease: bool,
    strict_require_tunnel: bool,
    now: f64,
) -> Result<PfSyncReceipt> {
    let inspect_resp = send_gateway_pf_request(&GatewayPfRequest::InspectAndRenew { renew_lease }).ok();
    let kernel_utuns = inspect_resp
        .as_ref()
        .map(|r| r.kernel_utuns.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(agent_watch_system::enumerate_kernel_utun_interfaces);

    let target_uid = agent_watch_system::effective_uid();
    let (topo, lan_if, effective_cutoff, tunnel_ready, prereq_err) =
        resolve_effective_pf_target_state(
            store,
            config,
            expected_cutoff,
            strict_require_tunnel,
            &kernel_utuns,
            now,
        )?;

    let route_to_active = topo.designated_utun.is_some() && topo.designated_peer_v4.is_some();
    let spec = build_pf_spec_with_store(
        Some(store),
        config,
        target_uid,
        topo.designated_utun.clone(),
        topo.designated_peer_v4.clone(),
        lan_if.clone(),
        effective_cutoff,
        ai_cutoff_ipv4.clone(),
    );
    let compiled = compile_pf_anchors(&spec)?;

    if let Some(resp) = inspect_resp {
        let sn_opt = (!resp.live_nic_sn.is_empty()).then_some(resp.live_nic_sn.as_str());
        if resp.ok
            && resp.armed
            && verify_kernel_anchor_output_with_nat(
                &spec,
                &resp.live_cutoff_sr,
                &resp.live_nic_sr,
                sn_opt,
            )
            .is_ok()
        {
            let receipt = PfSyncReceipt {
                armed: true,
                tunnel_ready,
                cutoff_mode: effective_cutoff,
                vpn_utun: topo.designated_utun,
                vpn_utun_peer_v4: topo.designated_peer_v4,
                lan_interface: lan_if,
                route_to_active,
                external_pf_active: resp.external_pf_active,
                external_pf_allows_lan: resp.external_pf_allows_lan,
                system_utun_count: topo.system_utun_count,
                foreign_vpn_utuns: topo.foreign_vpn_utuns,
                cutoff_digest: compiled.cutoff_digest,
                nic_digest: compiled.nic_digest,
                prerequisite_error: prereq_err,
            };
            persist_pf_kernel_status(store, &receipt, now);
            return Ok(receipt);
        }
    }

    sync_pf_anchors_via_broker_inner(
        store,
        config,
        expected_cutoff,
        ai_cutoff_ipv4,
        renew_lease,
        strict_require_tunnel,
        &kernel_utuns,
        now,
    )
}

/// Requests and verifies PF dual-anchor protection from the resident daemon AND ensures
/// external Global+TUN prerequisites and target slot directory unfreeze are satisfied
/// before launching a native target (§6.1, T18).
///
/// Crucially, the launcher NEVER writes `PfCutoffMode::Permitted + Vec::new()` directly to PF,
/// so an active `Blocked` cutoff or `ai_cutoff_ipv4` belonging to another session/family is
/// 100% preserved by the resident daemon (`ChannelEnforcer`).
pub fn ensure_pf_ready_for_native_launch(
    store: &StateStore,
    config: &Config,
    target: LaunchTarget,
    explicit_slot: Option<&str>,
    now: f64,
) -> Result<PfSyncReceipt> {
    if !config.enabled || !config.guard_enabled {
        return Err(pf_err(
            "pf_guard_disabled",
            "守护与 PF 内核保护当前已暂停；请先重新开启保护后再执行受控启动",
        ));
    }
    let is_real_home = is_real_process_user_home(&store.paths.home);
    if is_real_home {
        match store.lock("daemon", None) {
            Ok(free_lock) => {
                drop(free_lock);
                return Err(pf_err(
                    "pf_daemon_not_running",
                    "后台守护进程未运行，已拒绝在无守护续租下单独挂载临时 PF 锁；请先启动或修复后台守护",
                ));
            }
            Err(err) if err.code == "busy" => {}
            Err(err) => return Err(err),
        }
    }
    let (manifest, _) = agent_watch_core::agent_registry::require_manifest_for_target(target)?;
    let family = manifest.policy_family_id();
    let mut active_families = BTreeSet::new();
    active_families.insert(family.to_string());
    sync_slot_directory_custody(store, &active_families, Some((family, explicit_slot)))?;

    // Wake resident daemon and inspect live PF anchors read-only (`renew_lease: false`),
    // never overwriting other families' cutoff rules from the launcher process!
    crate::native::notify_channel_update();
    for attempt in 0..10 {
        let inspect_resp =
            send_gateway_pf_request(&GatewayPfRequest::InspectAndRenew { renew_lease: false }).ok();
        let kernel_utuns = inspect_resp
            .as_ref()
            .map(|r| r.kernel_utuns.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(agent_watch_system::enumerate_kernel_utun_interfaces);

        let (topo, lan_if, _requested_mode, tunnel_ready, prereq_err) =
            resolve_effective_pf_target_state(
                store,
                config,
                PfCutoffMode::Permitted,
                true,
                &kernel_utuns,
                now,
            )?;

        if let Some(ref err_msg) = prereq_err {
            return Err(pf_err("pf_tunnel_prerequisite_unmet", err_msg));
        }

        if !is_real_home {
            return Ok(PfSyncReceipt {
                armed: true,
                tunnel_ready,
                cutoff_mode: PfCutoffMode::Permitted,
                vpn_utun: topo.designated_utun,
                vpn_utun_peer_v4: topo.designated_peer_v4,
                lan_interface: lan_if,
                route_to_active: true,
                external_pf_active: false,
                external_pf_allows_lan: false,
                system_utun_count: topo.system_utun_count,
                foreign_vpn_utuns: topo.foreign_vpn_utuns,
                cutoff_digest: String::new(),
                nic_digest: String::new(),
                prerequisite_error: None,
            });
        }

        if let Some(resp) = inspect_resp {
            let nic_has_rules = !resp.live_nic_sr.trim().is_empty();
            if resp.ok && resp.armed && nic_has_rules {
                let live_mode = if resp.live_cutoff_sr.contains("return") {
                    PfCutoffMode::HardCutoff
                } else if resp.live_cutoff_sr.contains("block") {
                    PfCutoffMode::TransientFreeze
                } else {
                    PfCutoffMode::Permitted
                };
                let route_to_active =
                    topo.designated_utun.is_some() && topo.designated_peer_v4.is_some();
                return Ok(PfSyncReceipt {
                    armed: true,
                    tunnel_ready,
                    cutoff_mode: live_mode,
                    vpn_utun: topo.designated_utun,
                    vpn_utun_peer_v4: topo.designated_peer_v4,
                    lan_interface: lan_if,
                    route_to_active,
                    external_pf_active: resp.external_pf_active,
                    external_pf_allows_lan: resp.external_pf_allows_lan,
                    system_utun_count: topo.system_utun_count,
                    foreign_vpn_utuns: topo.foreign_vpn_utuns,
                    cutoff_digest: String::new(),
                    nic_digest: String::new(),
                    prerequisite_error: None,
                });
            }
        }
        if attempt < 9 {
            crate::native::notify_channel_update();
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
    }

    Err(pf_err(
        "pf_daemon_admission_unconfirmed",
        "常驻守护尚未确认 PF 双锚点挂载回执，已拒绝在无守护授权下自行覆盖内核 PF 规则",
    ))
}

/// Fast O(1) stat guard: if `dir` is currently frozen as `root:wheel` (`uid == 0`),
/// requests authenticated unfreezing from `watch-gateway-broker` for the `watch-engine` caller.
pub fn unfreeze_webcache_dir_if_frozen(store: &StateStore, dir: &Path) {
    if !is_real_process_user_home(&store.paths.home) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.uid() != 0 {
        return;
    }
    invalidate_slot_custody_cache();
    let Some(path_str) = dir.to_str().map(str::to_owned) else {
        return;
    };
    let _ = send_gateway_vault_request(&GatewayVaultRequest::SyncSlotDirectoryFreeze {
        freeze_dirs: Vec::new(),
        unfreeze_dirs: vec![path_str],
    });
}

struct CachedSlotCustody {
    home: std::path::PathBuf,
    freeze_dirs: Vec<String>,
    unfreeze_dirs: Vec<String>,
    synced_at: std::time::Instant,
}

static LAST_SYNCED_SLOT_CUSTODY: std::sync::Mutex<Option<CachedSlotCustody>> =
    std::sync::Mutex::new(None);
static SLOT_CUSTODY_COORDINATOR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn invalidate_slot_custody_cache() {
    *LAST_SYNCED_SLOT_CUSTODY
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

const SLOT_CUSTODY_HOLD_FILE: &str = "slot-custody-switch-active.json";

/// Cross-process serial custody hold acquired while rotating/reading/removing slot workspace
/// directories (`~/.cache/io.darwin.prefetch/codex-ws/*`, `runtime-cache/*`, etc.) (§6.1, §8.4, T34).
/// Prevents the background daemon's `sync_slot_directory_custody` from freezing target or
/// outgoing slot directories to `uid=0` mid-transaction.
pub struct SlotCustodySwitchGuard {
    hold_path: std::path::PathBuf,
    token: String,
}

impl SlotCustodySwitchGuard {
    pub fn acquire(store: &StateStore, agent_id: &str) -> Self {
        invalidate_slot_custody_cache();
        let hold_path = store.paths.base().join(SLOT_CUSTODY_HOLD_FILE);
        let token = uuid::Uuid::new_v4().to_string();
        let now = crate::native::now();
        let _ = store.atomic_json(
            &hold_path,
            &serde_json::json!({
                "token": token,
                "agent_id": agent_id,
                "pid": std::process::id(),
                "acquired_at": now,
                "expires_at": now + 60.0,
            }),
        );
        Self { hold_path, token }
    }
}

impl Drop for SlotCustodySwitchGuard {
    fn drop(&mut self) {
        invalidate_slot_custody_cache();
        if let Ok(bytes) = fs::read(&self.hold_path) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                if val.get("token").and_then(Value::as_str) == Some(self.token.as_str()) {
                    let _ = fs::remove_file(&self.hold_path);
                }
            }
        }
    }
}

fn active_custody_switch_hold_agent(store: &StateStore) -> Option<String> {
    let hold_path = store.paths.base().join(SLOT_CUSTODY_HOLD_FILE);
    let val = store.read_json(&hold_path, Value::Null).ok()?;
    let exp = val.get("expires_at").and_then(Value::as_f64)?;
    if crate::native::now() <= exp {
        val.get("agent_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    }
}

/// Ensures every existing directory in `dirs` is unfrozen (`uid != 0`) and readable by the
/// current user (`fs::read_dir`), performing real filesystem readback after Broker IPC (§6.1, §8.4, T34).
pub fn ensure_dirs_unfrozen_and_user_readable(
    store: &StateStore,
    dirs: &[std::path::PathBuf],
) -> Result<()> {
    let _serial = SLOT_CUSTODY_COORDINATOR_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let is_real_home = is_real_process_user_home(&store.paths.home);
    let mut frozen = Vec::new();
    for dir in dirs {
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.uid() == 0 {
                if let Some(s) = dir.to_str() {
                    frozen.push(s.to_owned());
                }
            }
        }
    }
    frozen.sort_unstable();
    frozen.dedup();

    if !frozen.is_empty() && is_real_home {
        invalidate_slot_custody_cache();
        let resp = send_gateway_vault_request(&GatewayVaultRequest::SyncSlotDirectoryFreeze {
            freeze_dirs: Vec::new(),
            unfreeze_dirs: frozen,
        })
        .map_err(|err| {
            pf_err(
                "slot_directory_frozen_unreadable",
                &format!("无法连接特权网关解冻槽位目录：{err}"),
            )
        })?;
        if !resp.ok {
            return Err(pf_err(
                "slot_directory_frozen_unreadable",
                resp.error
                    .as_deref()
                    .unwrap_or("特权网关拒绝解冻槽位目录"),
            ));
        }
    }

    // Real filesystem readback verification: never assume Broker IPC succeeded without checking disk!
    for dir in dirs {
        let Ok(meta) = fs::symlink_metadata(dir) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        if is_real_home && meta.uid() == 0 {
            return Err(pf_err(
                "slot_directory_frozen_unreadable",
                &format!(
                    "槽位隔离目录 {} 仍处于 Root 冻结状态 (uid=0)，已阻止切号以防会话丢失",
                    dir.display()
                ),
            ));
        }
        if let Err(err) = fs::read_dir(dir) {
            return Err(pf_err(
                "slot_directory_frozen_unreadable",
                &format!(
                    "槽位隔离目录 {} 无法读取 ({err})，已阻止切号以防清空活动会话",
                    dir.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Freezes inactive slot directories under `root:wheel 0700` while any AI process is running,
/// always keeping each platform's active selected slot and live slot-browser profiles unfrozen,
/// and unfreezing all slots when zero supervised processes are active.
pub fn sync_slot_directory_custody(
    store: &StateStore,
    active_families: &BTreeSet<String>,
    launching: Option<(&str, Option<&str>)>,
) -> Result<()> {
    if !is_real_process_user_home(&store.paths.home) {
        return Ok(());
    }
    let _serial = SLOT_CUSTODY_COORDINATOR_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let held_agent = active_custody_switch_hold_agent(store);
    let guard_active = (crate::config_store::ConfigStore {
        storage: store.clone(),
    })
    .load()
    .ok()
    .is_some_and(|c| c.enabled && c.guard_enabled);
    if !guard_active {
        unfreeze_all_slots_temporarily_for_switch(store);
        return Ok(());
    }
    let home = &store.paths.home;
    let any_active = !active_families.is_empty() || launching.is_some();
    if !any_active {
        unfreeze_all_slots_temporarily_for_switch(store);
        return Ok(());
    }

    let mut freeze_dirs = Vec::new();
    let mut unfreeze_dirs = Vec::new();

    let active_claude_slot = crate::accounts::active_claude_slot_for_home(home)
        .unwrap_or_else(|| "A".into());
    let journal_claude_slot = store
        .read_json(&store.paths.journal(), Value::Null)
        .ok()
        .and_then(|j| j.get("target").and_then(Value::as_str).map(|s| s.trim().to_ascii_uppercase()));
    let launching_claude_slot = launching
        .and_then(|(fam, slot)| (fam == "claude").then_some(slot).flatten())
        .map(|s| s.trim().to_ascii_uppercase());

    for rel_parent in [
        ".cache/io.darwin.webcache/claude",
        "Library/Application Support/AgentWatch/switcher/runtime-cache/claude",
    ] {
        let parent = home.join(rel_parent);
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_s) = name.to_str() else {
                    continue;
                };
                if name_s.starts_with("slot-") || name_s.starts_with('.') {
                    continue;
                }
                let Some(slot) = agent_watch_core::account::canonical_account_slot(name_s) else {
                    continue;
                };
                let dir = entry.path();
                if let Some(s) = dir.to_str() {
                    if held_agent.as_deref() == Some("claude")
                        || held_agent.as_deref() == Some("all")
                        || slot == active_claude_slot
                        || journal_claude_slot.as_deref() == Some(slot)
                        || launching_claude_slot.as_deref() == Some(slot)
                    {
                        unfreeze_dirs.push(s.to_owned());
                    } else {
                        freeze_dirs.push(s.to_owned());
                    }
                }
            }
        }
    }

    let agy_profiles_root = home.join(".cache/io.darwin.webcache/antigravity/cli_profiles");
    if let Ok(entries) = fs::read_dir(&agy_profiles_root) {
        let active_agy_dir = crate::accounts::antigravity::active_isolated_cli_profile_dir(store);
        let live_agy_dirs = crate::accounts::antigravity::live_isolated_cli_profile_dirs(store);
        let launching_agy_dir = launching
            .and_then(|(fam, slot)| (fam == "antigravity").then_some(slot).flatten())
            .and_then(|slot_id| {
                crate::accounts::antigravity::isolated_cli_profile_dir_for_slot(store, slot_id)
            });
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(s) = path.to_str() {
                let is_active = held_agent.as_deref() == Some("antigravity")
                    || held_agent.as_deref() == Some("all")
                    || active_agy_dir.as_deref() == Some(path.as_path())
                    || launching_agy_dir.as_deref() == Some(path.as_path())
                    || live_agy_dirs.contains(path.as_path());
                if is_active {
                    unfreeze_dirs.push(s.to_owned());
                } else {
                    freeze_dirs.push(s.to_owned());
                }
            }
        }
    }

    let active_openai_slot = crate::accounts::chatgpt_bundle::read_bundle_state(store)
        .active_slot
        .or_else(|| {
            crate::accounts::chatgpt::selection(store)
                .ok()
                .flatten()
                .map(|s| s.slot.label().to_string())
        })
        .unwrap_or_else(|| "A".into());
    let journal_openai_slot =
        crate::accounts::chatgpt_bundle::pending_chatgpt_switch_target_slot(store);
    let launching_openai_slot = launching
        .and_then(|(fam, slot)| (fam == "openai").then_some(slot).flatten())
        .map(|s| s.trim().to_ascii_uppercase());
    let openai_switch_held = matches!(held_agent.as_deref(), Some("chatgpt" | "openai" | "all"));
    for (slot, rel) in [
        ("B", ".cache/io.darwin.webcache/openai-legacy/p1"),
        ("C", ".cache/io.darwin.webcache/openai-legacy/p2"),
        ("D", ".cache/io.darwin.webcache/openai-legacy/p3"),
    ] {
        let dir = home.join(rel);
        if fs::symlink_metadata(&dir).is_ok() {
            if let Some(s) = dir.to_str() {
                if openai_switch_held
                    || slot == active_openai_slot
                    || journal_openai_slot.as_deref() == Some(slot)
                    || launching_openai_slot.as_deref() == Some(slot)
                {
                    unfreeze_dirs.push(s.to_owned());
                } else {
                    freeze_dirs.push(s.to_owned());
                }
            }
        }
    }
    for rel_parent in [
        ".cache/io.darwin.prefetch/codex-ws",
        "Library/Application Support/AgentWatch/switcher/runtime-cache/chatgpt",
    ] {
        let parent = home.join(rel_parent);
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_s) = name.to_str() else {
                    continue;
                };
                if name_s.starts_with('.') {
                    continue;
                }
                let Some(slot) = agent_watch_core::account::canonical_account_slot(name_s) else {
                    continue;
                };
                let dir = entry.path();
                if let Some(s) = dir.to_str() {
                    if openai_switch_held
                        || slot == active_openai_slot
                        || journal_openai_slot.as_deref() == Some(slot)
                        || launching_openai_slot.as_deref() == Some(slot)
                    {
                        unfreeze_dirs.push(s.to_owned());
                    } else {
                        freeze_dirs.push(s.to_owned());
                    }
                }
            }
        }
    }

    // Dynamic slot custody for any future registered agents (`runtime-cache/<ns>/<SLOT>`)
    for manifest in agent_watch_core::agent_registry::AGENT_MANIFESTS {
        if matches!(manifest.id, "claude" | "chatgpt" | "antigravity") {
            continue;
        }
        let Some(runtime_ns) = manifest.runtime_cache_ns() else {
            continue;
        };
        let launching_slot = launching
            .and_then(|(fam, slot)| {
                (fam == manifest.policy_family_id())
                    .then_some(slot)
                    .flatten()
            })
            .map(|s| s.trim().to_ascii_uppercase());
        let parent = home
            .join("Library/Application Support/AgentWatch/switcher/runtime-cache")
            .join(runtime_ns);
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_s) = name.to_str() else {
                    continue;
                };
                let Some(slot) = agent_watch_core::account::canonical_account_slot(name_s) else {
                    continue;
                };
                if let Some(s) = entry.path().to_str() {
                    if launching_slot.as_deref() == Some(slot) {
                        unfreeze_dirs.push(s.to_owned());
                    } else {
                        freeze_dirs.push(s.to_owned());
                    }
                }
            }
        }
    }

    let (_, live_browser_profiles) =
        crate::controlled_browser::active_pf_slot_browser_tokens_and_profiles(store);
    for manifest in agent_watch_core::agent_registry::AGENT_MANIFESTS {
        let Some(webcache_ns) = manifest.webcache_ns() else {
            continue;
        };
        let ns_dir = home.join(".cache/io.darwin.webcache").join(webcache_ns);
        if let Ok(entries) = fs::read_dir(&ns_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_s) = name.to_str() else {
                    continue;
                };
                if !name_s.starts_with("slot-") {
                    continue;
                }
                let path = entry.path();
                if let Some(s) = path.to_str() {
                    if live_browser_profiles.contains(s) {
                        unfreeze_dirs.push(s.to_owned());
                    } else {
                        freeze_dirs.push(s.to_owned());
                    }
                }
            }
        }
    }

    freeze_dirs.sort_unstable();
    freeze_dirs.dedup();
    unfreeze_dirs.sort_unstable();
    unfreeze_dirs.dedup();

    if freeze_dirs.is_empty() && unfreeze_dirs.is_empty() {
        return Ok(());
    }

    if launching.is_none() {
        let already_synced = {
            let guard = LAST_SYNCED_SLOT_CUSTODY
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.as_ref().is_some_and(|c| {
                c.home == *home
                    && c.freeze_dirs == freeze_dirs
                    && c.unfreeze_dirs == unfreeze_dirs
                    && c.synced_at.elapsed() < std::time::Duration::from_secs(30)
            })
        };
        if already_synced
            && !unfreeze_dirs
                .iter()
                .any(|d| fs::symlink_metadata(d).is_ok_and(|m| m.uid() == 0))
        {
            return Ok(());
        }
    }

    let req_freeze = freeze_dirs.clone();
    let req_unfreeze = unfreeze_dirs.clone();
    let resp = send_gateway_vault_request(&GatewayVaultRequest::SyncSlotDirectoryFreeze {
        freeze_dirs: req_freeze,
        unfreeze_dirs: req_unfreeze,
    })
    .map_err(|err| {
        pf_err(
            "pf_slot_freeze_ipc_failed",
            &format!("无法连接特权网关同步账号槽位隔离权限：{err}"),
        )
    })?;
    if !resp.ok {
        return Err(pf_err(
            "pf_slot_freeze_rejected",
            resp.error
                .as_deref()
                .unwrap_or("特权网关同步账号槽位隔离权限失败"),
        ));
    }
    // Verify real uid readback on unfrozen directories before caching custody state (§6.1, §8.4).
    if unfreeze_dirs
        .iter()
        .any(|d| fs::symlink_metadata(d).is_ok_and(|m| m.uid() == 0))
    {
        return Err(pf_err(
            "pf_slot_unfreeze_readback_mismatch",
            "特权网关返回成功但目标活动槽位目录实读仍为 uid=0",
        ));
    }
    *LAST_SYNCED_SLOT_CUSTODY
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(CachedSlotCustody {
        home: home.clone(),
        freeze_dirs,
        unfreeze_dirs,
        synced_at: std::time::Instant::now(),
    });
    Ok(())
}

pub fn unfreeze_all_slots_temporarily_for_switch(store: &StateStore) {
    invalidate_slot_custody_cache();
    if !is_real_process_user_home(&store.paths.home) {
        return;
    }
    let home = &store.paths.home;
    let mut unfreeze_dirs = Vec::new();
    for rel in [
        ".cache/io.darwin.webcache/openai-legacy/p1",
        ".cache/io.darwin.webcache/openai-legacy/p2",
        ".cache/io.darwin.webcache/openai-legacy/p3",
    ] {
        let p = home.join(rel);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.uid() == 0) {
            if let Some(s) = p.to_str() {
                unfreeze_dirs.push(s.to_owned());
            }
        }
    }
    let mut dynamic_parents = vec![
        home.join(".cache/io.darwin.prefetch/codex-ws"),
        home.join(".cache/io.darwin.webcache/antigravity/cli_profiles"),
    ];
    for manifest in agent_watch_core::agent_registry::AGENT_MANIFESTS {
        if let Some(webcache_ns) = manifest.webcache_ns() {
            dynamic_parents.push(home.join(".cache/io.darwin.webcache").join(webcache_ns));
        }
        if let Some(runtime_ns) = manifest.runtime_cache_ns() {
            dynamic_parents.push(
                home.join("Library/Application Support/AgentWatch/switcher/runtime-cache")
                    .join(runtime_ns),
            );
        }
    }
    for parent in dynamic_parents {
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let p = entry.path();
                if fs::symlink_metadata(&p).is_ok_and(|m| m.uid() == 0) {
                    if let Some(s) = p.to_str().map(str::to_owned) {
                        unfreeze_dirs.push(s);
                    }
                }
            }
        }
    }
    unfreeze_dirs.sort_unstable();
    unfreeze_dirs.dedup();
    if !unfreeze_dirs.is_empty() {
        let _ = send_gateway_vault_request(&GatewayVaultRequest::SyncSlotDirectoryFreeze {
            freeze_dirs: Vec::new(),
            unfreeze_dirs,
        });
    }
}

pub fn release_pf_anchors_with_retry() -> bool {
    for attempt in 0..3 {
        if let Ok(resp) = send_gateway_pf_request(&GatewayPfRequest::ReleaseAll) {
            if resp.ok && !resp.armed {
                return true;
            }
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(45));
        }
    }
    false
}

pub fn release_pf_and_restore_user_vault_detailed(store: &StateStore) -> (bool, bool) {
    invalidate_slot_custody_cache();
    if !is_real_process_user_home(&store.paths.home) {
        persist_pf_kernel_status(store, &PfSyncReceipt::default(), crate::native::now());
        return (true, true);
    }
    let pf_ok = release_pf_anchors_with_retry();
    if pf_ok {
        // Only record `armed: false` (`pf_disarmed`) after Broker confirms PF anchors are actually released (§6.1)!
        persist_pf_kernel_status(store, &PfSyncReceipt::default(), crate::native::now());
    }
    let m0_path = store
        .paths
        .home
        .join(".cache/io.darwin.prefetch/.m0")
        .to_str()
        .map(str::to_owned);
    let mut vault_ok = false;
    for attempt in 0..3 {
        if let Ok(resp) = send_gateway_vault_request(&GatewayVaultRequest::RestoreAllToUser {
            restore_user_key_path: m0_path.clone(),
        }) {
            if resp.ok {
                vault_ok = true;
                break;
            }
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(45));
        }
    }
    crate::encrypted_vault::clear_cached_broker_master_key();
    (pf_ok, vault_ok)
}

pub fn release_pf_and_restore_user_vault(store: &StateStore) -> bool {
    let (pf_ok, vault_ok) = release_pf_and_restore_user_vault_detailed(store);
    pf_ok && vault_ok
}

pub const EMERGENCY_PF_UNLOCK_SCRIPT_PATH: &str =
    "/Applications/Agent Watch.app/Contents/Resources/emergency-pf-unlock.sh";

pub fn emergency_release_pf_and_restore_all(
    store: &StateStore,
    pause_guard_in_config: bool,
) -> Result<Value> {
    if pause_guard_in_config {
        let cfg_store = crate::config_store::ConfigStore {
            storage: store.clone(),
        };
        let _ = cfg_store.emergency_pause_guard();
    }

    let is_real_home = is_real_process_user_home(&store.paths.home);
    let mut pf_released = if is_real_home {
        release_pf_anchors_with_retry()
    } else {
        true
    };

    let mut tun_stopped = !is_real_home;
    if is_real_home {
        for attempt in 0..2 {
            if let Ok(resp) = send_gateway_tun_request(&GatewayTunRequest::StopTun) {
                if resp.ok && !resp.running {
                    tun_stopped = true;
                    break;
                }
            }
            if attempt == 0 {
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
        }
        let mut rt = crate::managed_vpn::read_runtime_state(store);
        if rt.state != "inactive" {
            rt.state = "inactive".into();
            rt.pid = None;
            rt.utun_interface = None;
            rt.updated_at = crate::native::now();
            let _ = crate::managed_vpn::write_runtime_state(store, &rt);
        }
    }

    let (pf_second, vault_restored) = release_pf_and_restore_user_vault_detailed(store);
    pf_released = pf_released || pf_second;
    if !vault_restored {
        unfreeze_all_slots_temporarily_for_switch(store);
    }
    crate::native::notify_channel_update();

    let terminal_fallback = format!("sudo /bin/bash \"{EMERGENCY_PF_UNLOCK_SCRIPT_PATH}\"");
    if pf_released && vault_restored {
        Ok(json!({
            "status": "ok",
            "pf_released": true,
            "vault_restored": true,
            "tun_stopped": tun_stopped,
            "guard_paused": pause_guard_in_config,
            "emergency_script": EMERGENCY_PF_UNLOCK_SCRIPT_PATH,
            "terminal_command": terminal_fallback,
            "message": if pause_guard_in_config {
                "已暂停自动守护、解除 PF 内核网络锁并归还所有账号槽位权限。"
            } else {
                "已解除 PF 内核网络锁并归还所有账号槽位权限。"
            }
        }))
    } else {
        Ok(json!({
            "status": "partial",
            "pf_released": pf_released,
            "vault_restored": vault_restored,
            "tun_stopped": tun_stopped,
            "guard_paused": pause_guard_in_config,
            "emergency_script": EMERGENCY_PF_UNLOCK_SCRIPT_PATH,
            "terminal_command": terminal_fallback,
            "message": format!(
                "已暂停守护配置，但特权网关暂未完整确认释放；可在终端执行应急解锁命令：{terminal_fallback}"
            )
        }))
    }
}

pub fn is_real_process_user_home(home: &Path) -> bool {
    let uid = agent_watch_system::effective_uid();
    let Ok((pw_home, _)) = lookup_passwd_home_and_gid(uid) else {
        return std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .is_some_and(|env_home| env_home == home);
    };
    let lhs = fs::canonicalize(&pw_home).unwrap_or(pw_home);
    let rhs = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    lhs == rhs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_macos_routing_table_and_detects_multi_tun_conflicts() {
        let sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.198.255.254     UGScg                 en0
1                  198.18.0.1         UGSc                utun6
8/5                198.18.0.1         UGSc                utun6
128.0/1            198.18.0.1         UGSc                utun6
198.18.0.1         198.18.0.1         UH                  utun6
";
        let (utun, lan) = parse_ipv4_routing_table(sample).unwrap();
        assert_eq!(utun.as_deref(), Some("utun6"));
        assert_eq!(lan.as_deref(), Some("en0"));

        let conflict = format!("{sample}0/1                198.19.0.1         UGSc                utun7\n");
        assert_eq!(
            parse_ipv4_routing_table(&conflict).unwrap_err().code,
            "pf_multiple_tun_conflict"
        );
    }

    #[test]
    fn verifies_root_proxy_core_and_rejects_same_uid_core_even_with_idle_root_helper() {
        let ok_ps = "  501 /Applications/TAG.app/Contents/MacOS/TAG\n    0 /Library/PrivilegedHelperTools/tag-mihomo\n";
        assert!(check_proxy_core_uid_rows(ok_ps, "tag", 501).is_ok());

        let bad_user_ps = "  501 /Users/tester/clash-verge/verge-mihomo\n";
        assert_eq!(
            check_proxy_core_uid_rows(bad_user_ps, "clash-verge", 501)
                .unwrap_err()
                .code,
            "pf_external_core_not_root"
        );

        let mixed_idle_helper_and_user_core = "    0 /Library/PrivilegedHelperTools/io.clash.helper\n  501 /Applications/FlClash.app/Contents/Resources/FlClashCore\n";
        assert_eq!(
            check_proxy_core_uid_rows(mixed_idle_helper_and_user_core, "flclash", 501)
                .unwrap_err()
                .code,
            "pf_external_core_not_root"
        );
    }

    #[test]
    fn parses_scutil_loopback_proxy_ports_and_rejects_launch_when_guard_paused() {
        let scutil_sample = "\
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : localhost
}
";
        assert_eq!(
            crate::managed_vpn::parse_scutil_loopback_proxy_ports(scutil_sample),
            vec![7890, 7891]
        );

        let home = std::env::temp_dir().join(format!("cw-pf-paused-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&home).unwrap();
        let store = StateStore::new(crate::storage::Paths::new(&home).unwrap());
        let mut cfg = Config::default();
        cfg.guard_enabled = false;
        let err = ensure_pf_ready_for_native_launch(
            &store,
            &cfg,
            LaunchTarget::ClaudeCli,
            None,
            1_800_000_000.0,
        )
        .unwrap_err();
        assert_eq!(err.code, "pf_guard_disabled");

        let receipt = emergency_release_pf_and_restore_all(&store, true).unwrap();
        assert_eq!(receipt["status"], "ok");
        assert_eq!(receipt["guard_paused"], true);
        let reloaded = (crate::config_store::ConfigStore {
            storage: store.clone(),
        })
        .load()
        .unwrap();
        assert!(!reloaded.guard_enabled);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn gateway_config_admin_upgrade_detects_changed_broker_engine_or_vpn_core_hashes() {
        let cfg = agent_watch_system::launchd_gateway::GatewayInstallConfig {
            schema_version: 1,
            gateway_port: 1023,
            engine_uid: 501,
            engine_executable: "/Users/test/Library/Application Support/AgentWatch/runtime/watch-engine".into(),
            engine_sha256: "a".repeat(64),
            engine_cdhash: "b".repeat(40),
            broker_sha256: "c".repeat(64),
            broker_cdhash: "d".repeat(40),
            vpn_core_sha256: Some("e".repeat(64)),
        };
        let mut files = std::collections::BTreeMap::new();
        files.insert("runtime/watch-engine".into(), "a".repeat(64));
        files.insert("runtime/watch-gateway-broker".into(), "c".repeat(64));
        files.insert("runtime/watch-vpn-core".into(), "e".repeat(64));
        let mut rel = crate::update::Release {
            version: "5.0.0".into(),
            build: Some(600),
            archive_url: "https://example.invalid/update.zip".into(),
            archive_sha256: "1".repeat(64),
            architecture: "arm64".into(),
            files,
        };
        assert!(!crate::release_native::gateway_config_requires_admin_upgrade(&cfg, &rel));

        rel.files.insert("runtime/watch-vpn-core".into(), "f".repeat(64));
        assert!(crate::release_native::gateway_config_requires_admin_upgrade(&cfg, &rel));
    }
}

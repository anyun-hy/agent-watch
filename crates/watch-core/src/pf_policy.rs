//! Anchor evaluation order inside `/etc/pf.conf` (`nat-anchor` + `anchor "com.apple/*"`):
//! 1. `com.apple/000.watchpanel.cutoff` — Surgical AI destination-IP / Fake-IP cutoff table
//!    (`<ai_cutoff_v4>`, never blocking `lo0:7890` or general `utun` traffic for non-AI apps).
//! 2. `com.apple/005.watchpanel.nic` — Reverse-hardening designated-path enforcement engine:
//!    passes `lo0` and the single kernel-verified designated `$vpn_utun`, blocks non-root plaintext
//!    DNS/DoT/mDNS across all non-designated interfaces above all LAN rules, optionally permits
//!    primary-NIC L2 SSH (`:22`) or subnet dev traffic, forcibly steers any off-path IPv4 user
//!    traffic (including competing `utun*` VPNs or `IP_BOUND_IF` sockets) back into `($vpn_utun $peer_ip)`
//!    via `nat` + `route-to`, and seals all remaining physical/virtual egress fail-closed.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

pub const PF_CUTOFF_ANCHOR: &str = "com.apple/000.watchpanel.cutoff";
pub const PF_NIC_ANCHOR: &str = "com.apple/005.watchpanel.nic";
pub const MACOS_LOCATIOND_UID: u32 = 205;
pub const MACOS_STAFF_GID: u32 = 20;
pub const MIN_DEDICATED_EXEMPT_GID: u32 = 590;
pub const DEFAULT_RESERVED_EXEMPT_GID: u32 = 599;
pub const MANAGED_TUN_PORT_MIN: u16 = 18970;
pub const MANAGED_TUN_PORT_MAX: u16 = 18977;
pub const BATCH_PROBE_PORT_MIN: u16 = 18978;
pub const BATCH_PROBE_PORT_MAX: u16 = 19105;
pub const CONTROLLED_LOOPBACK_PORT_MAX: u16 = BATCH_PROBE_PORT_MAX;

pub fn is_global_tun_route_destination(dest: &str) -> bool {
    matches!(
        dest,
        "default"
            | "0.0.0.0/0"
            | "0/1"
            | "128.0/1"
            | "1"
            | "1/8"
            | "2/7"
            | "4/6"
            | "8/5"
            | "16/4"
            | "32/3"
            | "64/2"
    )
}

fn invalid_pf(detail: &str) -> CoreError {
    CoreError::new("invalid_pf_policy", detail)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PfCutoffMode {
    #[default]
    Permitted,
    TransientFreeze,
    HardCutoff,
}

impl PfCutoffMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permitted => "permitted",
            Self::TransientFreeze => "transient_freeze",
            Self::HardCutoff => "hard_cutoff",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PfLanPolicy {
    StrictClosed,
    #[default]
    SshOnly,
    SubnetDev,
}

impl PfLanPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StrictClosed => "strict_closed",
            Self::SshOnly => "ssh_only",
            Self::SubnetDev => "subnet_dev",
        }
    }

    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict_closed" | "closed" | "none" | "off" => Some(Self::StrictClosed),
            "ssh_only" | "ssh" => Some(Self::SshOnly),
            "subnet_dev" | "subnet" | "lan" | "allow_lan" => Some(Self::SubnetDev),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfDirectAllowEntry {
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_tcp_proto")]
    pub protocol: String,
}

fn default_tcp_proto() -> String {
    "tcp".into()
}

impl PfDirectAllowEntry {
    pub fn canonical_cidr(&self) -> Result<String> {
        let trimmed = self.cidr.trim();
        let (ip_part, prefix_len) = match trimmed.split_once('/') {
            Some((ip_s, mask_s)) => {
                let mask: u8 = mask_s
                    .parse()
                    .map_err(|_| invalid_pf("局域网白名单掩码长度无效"))?;
                if !(8..=32).contains(&mask) {
                    return Err(invalid_pf("局域网白名单掩码必须在 /8 至 /32 之间"));
                }
                (ip_s, mask)
            }
            None => (trimmed, 32),
        };
        let ip: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| invalid_pf("局域网白名单地址必须为有效 IPv4 地址"))?;
        if !is_allowed_local_or_container_ipv4(ip, prefix_len) {
            return Err(invalid_pf(
                "局域网连接白名单仅允许 RFC1918 私网、链路本地或本地容器网段（198.19.248.0/21），严禁填入公网 IP",
            ));
        }
        if prefix_len == 32 {
            Ok(ip.to_string())
        } else {
            let mask_bits = !0u32 << (32 - prefix_len);
            let net = Ipv4Addr::from(u32::from(ip) & mask_bits);
            Ok(format!("{net}/{prefix_len}"))
        }
    }

    pub fn validate(&self) -> Result<()> {
        let _ = self.canonical_cidr()?;
        if let Some(p) = self.port {
            if p == 0 || matches!(p, 53 | 853 | 5353) {
                return Err(invalid_pf("局域网连接白名单禁止放行 0 或明文 DNS/mDNS 端口"));
            }
        }
        if !matches!(self.protocol.as_str(), "tcp" | "udp" | "both") {
            return Err(invalid_pf("局域网连接白名单协议必须为 tcp、udp 或 both"));
        }
        Ok(())
    }
}

/// Accepts RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`),
/// and OrbStack local Linux container bridge subnet (`198.19.248.0/21`).
/// Explicitly rejects Fake-IP (`198.18.0.0/15`) and all public internet space.
pub fn is_allowed_local_or_container_ipv4(ip: Ipv4Addr, prefix_len: u8) -> bool {
    let oct = ip.octets();
    if oct[0] == 10 && prefix_len >= 8 {
        return true;
    }
    if oct[0] == 172 && (16..=31).contains(&oct[1]) && prefix_len >= 12 {
        return true;
    }
    if oct[0] == 192 && oct[1] == 168 && prefix_len >= 16 {
        return true;
    }
    if oct[0] == 169 && oct[1] == 254 && prefix_len >= 16 {
        return true;
    }
    if oct[0] == 198 && oct[1] == 19 && oct[2] >= 248 && prefix_len >= 21 {
        return true;
    }
    false
}

pub fn valid_pf_utun_name(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("utun") else {
        return false;
    };
    !rest.is_empty() && rest.len() <= 4 && rest.bytes().all(|b| b.is_ascii_digit())
}

pub fn valid_pf_lan_interface_name(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > 15
        || raw == "lo0"
        || raw.starts_with("utun")
        || raw.starts_with("gif")
        || raw.starts_with("stf")
    {
        return false;
    }
    let mut chars = raw.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn is_permanently_forbidden_exempt_binary(executable_path: &str) -> bool {
    let lower = executable_path.trim().to_ascii_lowercase();
    if lower.is_empty() || !lower.starts_with('/') {
        return true;
    }
    const FORBIDDEN_TOKENS: [&str; 26] = [
        "claude",
        "codex",
        "chatgpt",
        "openai",
        "antigravity",
        "agy",
        "cursor",
        "windsurf",
        "chrome",
        "chromium",
        "safari",
        "firefox",
        "edgemac",
        "microsoft edge",
        "brave",
        "arc.app",
        "vivaldi",
        "opera",
        "/bash",
        "/zsh",
        "/sh",
        "/fish",
        "node",
        "python",
        "deno",
        "bun",
    ];
    FORBIDDEN_TOKENS.iter().any(|tok| lower.contains(tok))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PfKernelPolicySpec {
    pub target_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_utun: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_utun_peer_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_interface: Option<String>,
    #[serde(default)]
    pub lan_policy: PfLanPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_lan_allows: Vec<PfDirectAllowEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exempt_gid: Option<u32>,
    #[serde(default)]
    pub cutoff_mode: PfCutoffMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cutoff_loopback_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ai_cutoff_ipv4: Vec<String>,
}

pub fn is_safe_ai_cutoff_target_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast() || ip.is_link_local() {
        return false;
    }
    // Never block TUN gateway or Fake-IP DNS responder (`198.18.0.1`, `198.18.0.2`).
    if oct == [198, 18, 0, 1] || oct == [198, 18, 0, 2] {
        return false;
    }
    // Allow either specific Fake-IPs (`198.18.0.3+` .. `198.19.247.255`) or public unicast AI endpoints;
    // reject RFC1918 LAN and local container subnets (`198.19.248.0/21`).
    if is_allowed_local_or_container_ipv4(ip, 32) {
        return false;
    }
    true
}

impl PfKernelPolicySpec {
    pub fn normalized_extra_loopback_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .cutoff_loopback_ports
            .iter()
            .copied()
            .filter(|&p| {
                p > 0 && !(MANAGED_TUN_PORT_MIN..=CONTROLLED_LOOPBACK_PORT_MAX).contains(&p)
            })
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    pub fn normalized_ai_cutoff_ipv4(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in &self.ai_cutoff_ipv4 {
            if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
                if is_safe_ai_cutoff_target_ipv4(ip) {
                    out.push(ip.to_string());
                }
            }
        }
        out.sort();
        out.dedup();
        out.truncate(128);
        out
    }

    pub fn validate(&self) -> Result<()> {
        if self.target_uid == 0 || self.target_uid == MACOS_LOCATIOND_UID {
            return Err(invalid_pf("PF 保护目标 UID 必须为非 root 普通登录用户"));
        }
        if self.cutoff_loopback_ports.len() > 16 || self.cutoff_loopback_ports.contains(&0) {
            return Err(invalid_pf("PF 本地回环熔断端口配置无效"));
        }
        if let Some(ref utun) = self.vpn_utun {
            if !valid_pf_utun_name(utun) {
                return Err(invalid_pf("PF 隧道网卡名必须为合法 utun 编号"));
            }
        }
        if let Some(ref peer_s) = self.vpn_utun_peer_v4 {
            let Ok(peer_ip) = peer_s.trim().parse::<Ipv4Addr>() else {
                return Err(invalid_pf("PF 钦定隧道对端网关必须为有效 IPv4 地址"));
            };
            if peer_ip.is_unspecified() || peer_ip.is_loopback() || peer_ip.is_multicast() || peer_ip.is_broadcast() {
                return Err(invalid_pf("PF 钦定隧道对端网关 IPv4 地址非法"));
            }
            if self.vpn_utun.is_none() {
                return Err(invalid_pf("指定隧道对端网关时必须同时绑定钦定 utun 接口"));
            }
        }
        if self.ai_cutoff_ipv4.len() > 128 {
            return Err(invalid_pf("PF AI 目标熔断 IP 数量超出 128 条上限"));
        }
        for raw_ip in &self.ai_cutoff_ipv4 {
            let Ok(ip) = raw_ip.trim().parse::<Ipv4Addr>() else {
                return Err(invalid_pf("PF AI 目标熔断地址必须为有效 IPv4"));
            };
            if !is_safe_ai_cutoff_target_ipv4(ip) {
                return Err(invalid_pf("PF AI 目标熔断表严禁包含回环、局域网或 TUN 网关/DNS 地址"));
            }
        }
        if let Some(ref lan_if) = self.lan_interface {
            if !valid_pf_lan_interface_name(lan_if) {
                return Err(invalid_pf("PF 局域网绑定接口名称非法"));
            }
        }
        if self.custom_lan_allows.len() > 32 {
            return Err(invalid_pf("局域网自定义连接白名单超出 32 条上限"));
        }
        for entry in &self.custom_lan_allows {
            entry.validate()?;
        }
        if let Some(gid) = self.exempt_gid {
            if gid < MIN_DEDICATED_EXEMPT_GID || gid == MACOS_STAFF_GID || gid == self.target_uid {
                return Err(invalid_pf(
                    "反向应用豁免组 GID 必须为 >= 590 的独立专用组，严禁使用普通登录用户组、staff(20) 或 root(0)",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPfAnchors {
    pub cutoff_anchor: String,
    pub cutoff_rules: String,
    pub cutoff_digest: String,
    pub nic_anchor: String,
    pub nic_rules: String,
    pub nic_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_states_interface: Option<String>,
}

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

struct OrderedNicRuleset {
    tables: Vec<String>,
    nat_rules: Vec<String>,
    trusted_interfaces: Vec<String>,
    non_root_dns_blocks: Vec<String>,
    lan_passes: Vec<String>,
    route_to_steers: Vec<String>,
    egress_blocks: Vec<String>,
}

impl OrderedNicRuleset {
    fn render(&self) -> String {
        let mut out = String::with_capacity(1280);
        for section in [
            &self.tables,
            &self.nat_rules,
            &self.trusted_interfaces,
            &self.non_root_dns_blocks,
            &self.lan_passes,
            &self.route_to_steers,
            &self.egress_blocks,
        ] {
            for line in section {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }
}

pub fn compile_pf_anchors(spec: &PfKernelPolicySpec) -> Result<CompiledPfAnchors> {
    spec.validate()?;

    let mut cutoff = String::new();
    let uid = spec.target_uid;
    let cutoff_ips = spec.normalized_ai_cutoff_ipv4();
    if !cutoff_ips.is_empty() {
        match spec.cutoff_mode {
            PfCutoffMode::Permitted => {}
            PfCutoffMode::TransientFreeze => {
                cutoff.push_str(&format!(
                    "table <ai_cutoff_v4> const {{ {} }}\n\
                     block drop out quick inet proto {{ tcp, udp }} from any to <ai_cutoff_v4> user = {uid} no state\n",
                    cutoff_ips.join(", ")
                ));
            }
            PfCutoffMode::HardCutoff => {
                cutoff.push_str(&format!(
                    "table <ai_cutoff_v4> const {{ {} }}\n\
                     block return-rst out quick inet proto tcp from any to <ai_cutoff_v4> user = {uid} no state\n\
                     block drop out quick inet proto udp from any to <ai_cutoff_v4> user = {uid} no state\n",
                    cutoff_ips.join(", ")
                ));
            }
        }
    }

    let mut tables = vec!["table <lan_v6> const { fe80::/10, ff02::/16 }".to_string()];
    let mut nat_rules = Vec::new();
    let mut route_to_steers = Vec::new();
    if let (Some(ref utun), Some(ref raw_peer)) = (&spec.vpn_utun, &spec.vpn_utun_peer_v4) {
        let peer = raw_peer.trim();
        tables.push(
            "table <non_steerable_v4> const { 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.19.248.0/21, 224.0.0.0/4, 255.255.255.255/32 }"
                .to_string(),
        );
        nat_rules.push(format!(
            "nat on {utun} inet from ! ({utun}) to any -> ({utun})"
        ));
        if let Some(exempt_gid) = spec.exempt_gid {
            route_to_steers.push(format!(
                "pass out quick route-to ({utun} {peer}) inet proto {{ tcp, udp }} from any to ! <non_steerable_v4> user = {uid} group != {exempt_gid} keep state"
            ));
        } else {
            route_to_steers.push(format!(
                "pass out quick route-to ({utun} {peer}) inet proto {{ tcp, udp }} from any to ! <non_steerable_v4> user = {uid} keep state"
            ));
        }
    }

    let mut trusted_interfaces = vec!["pass quick on lo0 all no state".to_string()];
    if let Some(ref utun) = spec.vpn_utun {
        trusted_interfaces.push(format!("pass out quick on {utun} all no state"));
    }

    let mut non_root_dns_blocks = vec![
        "block drop out quick inet proto { tcp, udp } from any to any port { 53, 853 } user != 0"
            .to_string(),
        "block drop out quick inet6 proto { tcp, udp } from any to any port { 53, 853 } user != 0"
            .to_string(),
    ];
    if spec.lan_policy == PfLanPolicy::StrictClosed {
        non_root_dns_blocks.push(
            "block drop out quick inet proto { tcp, udp } from any to any port = 5353 user != 0"
                .to_string(),
        );
        non_root_dns_blocks.push(
            "block drop out quick inet6 proto { tcp, udp } from any to any port = 5353 user != 0"
                .to_string(),
        );
    } else {
        non_root_dns_blocks.push(format!(
            "block drop out quick inet proto {{ tcp, udp }} from any to any port = 5353 user {{ {uid}, {MACOS_LOCATIOND_UID} }}"
        ));
        non_root_dns_blocks.push(format!(
            "block drop out quick inet6 proto {{ tcp, udp }} from any to any port = 5353 user {{ {uid}, {MACOS_LOCATIOND_UID} }}"
        ));
    }

    let mut lan_passes = Vec::new();
    if let Some(ref lan_if) = spec.lan_interface {
        match spec.lan_policy {
            PfLanPolicy::StrictClosed => {}
            PfLanPolicy::SshOnly => {
                lan_passes.push(format!(
                    "pass out quick on {lan_if} inet proto tcp from ({lan_if}) to ({lan_if}:network) port = 22 no state"
                ));
            }
            PfLanPolicy::SubnetDev => {
                lan_passes.push(format!(
                    "pass out quick on {lan_if} inet from ({lan_if}) to ({lan_if}:network) no state"
                ));
            }
        }
    }
    for entry in &spec.custom_lan_allows {
        let cidr = entry.canonical_cidr()?;
        let proto_clause = match entry.protocol.as_str() {
            "udp" => "proto udp",
            "both" => "proto { tcp, udp }",
            _ => "proto tcp",
        };
        if let Some(port) = entry.port {
            lan_passes.push(format!(
                "pass out quick inet {proto_clause} from any to {cidr} port = {port} no state"
            ));
        } else {
            lan_passes.push(format!(
                "pass out quick inet {proto_clause} from any to {cidr} no state"
            ));
        }
    }
    if spec.lan_policy == PfLanPolicy::StrictClosed {
        lan_passes.push(
            "pass out quick inet6 proto ipv6-icmp from any to <lan_v6> no state".to_string(),
        );
    } else if let Some(ref lan_if) = spec.lan_interface {
        lan_passes.push(format!(
            "pass out quick on {lan_if} inet6 proto ipv6-icmp from any to <lan_v6> no state"
        ));
    }

    let mut egress_blocks = if let Some(exempt_gid) = spec.exempt_gid {
        vec![
            format!(
                "block drop out quick inet proto {{ tcp, udp }} from any to any user = {} group != {}",
                spec.target_uid, exempt_gid
            ),
            format!(
                "block drop out quick inet6 proto {{ tcp, udp }} from any to any user = {} group != {}",
                spec.target_uid, exempt_gid
            ),
            format!(
                "block drop out quick inet proto {{ tcp, udp }} from any to any user = {}",
                MACOS_LOCATIOND_UID
            ),
            format!(
                "block drop out quick inet6 proto {{ tcp, udp }} from any to any user = {}",
                MACOS_LOCATIOND_UID
            ),
        ]
    } else {
        vec![
            format!(
                "block drop out quick inet proto {{ tcp, udp }} from any to any user {{ {}, {} }}",
                spec.target_uid, MACOS_LOCATIOND_UID
            ),
            format!(
                "block drop out quick inet6 proto {{ tcp, udp }} from any to any user {{ {}, {} }}",
                spec.target_uid, MACOS_LOCATIOND_UID
            ),
        ]
    };
    egress_blocks.push(
        "block drop out quick inet proto icmp from any to any icmp-type echoreq".to_string(),
    );
    egress_blocks
        .push("block drop out quick inet6 proto ipv6-icmp from any to ! <lan_v6>".to_string());

    let nic = OrderedNicRuleset {
        tables,
        nat_rules,
        trusted_interfaces,
        non_root_dns_blocks,
        lan_passes,
        route_to_steers,
        egress_blocks,
    }
    .render();

    Ok(CompiledPfAnchors {
        cutoff_anchor: PF_CUTOFF_ANCHOR.into(),
        cutoff_digest: sha256_hex(&cutoff),
        cutoff_rules: cutoff,
        nic_anchor: PF_NIC_ANCHOR.into(),
        nic_digest: sha256_hex(&nic),
        nic_rules: nic,
        kill_states_interface: None,
    })
}

pub fn verify_kernel_anchor_output(
    spec: &PfKernelPolicySpec,
    live_cutoff_sr: &str,
    live_nic_sr: &str,
) -> std::result::Result<(), &'static str> {
    verify_kernel_anchor_output_with_nat(spec, live_cutoff_sr, live_nic_sr, None)
}

pub fn verify_kernel_anchor_output_with_nat(
    spec: &PfKernelPolicySpec,
    live_cutoff_sr: &str,
    live_nic_sr: &str,
    live_nic_sn: Option<&str>,
) -> std::result::Result<(), &'static str> {
    if spec.validate().is_err() {
        return Err("invalid_pf_policy_spec");
    }
    let cutoff_lines: Vec<&str> = live_cutoff_sr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("table <"))
        .collect();
    let uid = spec.target_uid;
    let cutoff_ips = spec.normalized_ai_cutoff_ipv4();
    if spec.cutoff_mode == PfCutoffMode::Permitted || cutoff_ips.is_empty() {
        if !cutoff_lines.is_empty() {
            return Err("pf_cutoff_anchor_unexpected_rules");
        }
    } else {
        match spec.cutoff_mode {
            PfCutoffMode::Permitted => {}
            PfCutoffMode::TransientFreeze => {
                let tcp = format!(
                    "block drop out quick inet proto tcp from any to <ai_cutoff_v4> user = {uid}"
                );
                let udp = format!(
                    "block drop out quick inet proto udp from any to <ai_cutoff_v4> user = {uid}"
                );
                if !cutoff_lines.contains(&tcp.as_str()) || !cutoff_lines.contains(&udp.as_str()) {
                    return Err("pf_cutoff_freeze_rule_missing");
                }
            }
            PfCutoffMode::HardCutoff => {
                let tcp = format!(
                    "block return-rst out quick inet proto tcp from any to <ai_cutoff_v4> user = {uid}"
                );
                let udp = format!(
                    "block drop out quick inet proto udp from any to <ai_cutoff_v4> user = {uid}"
                );
                if !cutoff_lines.contains(&tcp.as_str()) || !cutoff_lines.contains(&udp.as_str()) {
                    return Err("pf_cutoff_hard_rules_missing");
                }
            }
        }
    }

    let nic_lines: Vec<&str> = live_nic_sr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("table <") && !l.starts_with("nat "))
        .collect();
    if nic_lines.is_empty() {
        return Err("pf_nic_anchor_flushed");
    }

    if let Some(sn_text) = live_nic_sn {
        let nat_lines: Vec<&str> = sn_text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("nat "))
            .collect();
        if let (Some(ref utun), Some(_)) = (&spec.vpn_utun, &spec.vpn_utun_peer_v4) {
            let expected_nat =
                format!("nat on {utun} inet from ! ({utun}) to any -> ({utun}) round-robin");
            if nat_lines.as_slice() != [expected_nat.as_str()] {
                return Err("pf_nic_nat_rule_missing");
            }
        } else if !nat_lines.is_empty() {
            return Err("pf_nic_unexpected_nat_rule");
        }
    }

    let exact_pos = |expected: &str| nic_lines.iter().position(|l| *l == expected);

    if exact_pos("pass quick on lo0 all no state").is_none() {
        return Err("pf_nic_loopback_rule_missing");
    }

    for line in &nic_lines {
        let allowed_pass = *line == "pass quick on lo0 all no state"
            || line.starts_with("pass out quick on utun")
            || (line.starts_with("pass out quick on ") && line.contains(":network)"))
            || (line.starts_with("pass out quick inet proto ") && line.contains(" from any to "))
            || (line.starts_with("pass out quick ")
                && line.ends_with("inet6 proto ipv6-icmp from any to <lan_v6> no state"))
            || line.starts_with("pass out quick route-to (utun");
        if line.starts_with("pass ") && !allowed_pass {
            return Err("pf_nic_unexpected_pass_rule");
        }
    }

    let actual_utun_passes: Vec<&str> = nic_lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("pass out quick on utun"))
        .collect();
    match &spec.vpn_utun {
        Some(utun) => {
            let expected = format!("pass out quick on {utun} all no state");
            if actual_utun_passes.as_slice() != [expected.as_str()] {
                return Err("pf_nic_utun_pass_missing");
            }
        }
        None => {
            if !actual_utun_passes.is_empty() {
                return Err("pf_nic_utun_pass_leaked_during_cutoff");
            }
        }
    }

    let actual_steers: Vec<&str> = nic_lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("pass out quick route-to ("))
        .collect();
    if let (Some(ref utun), Some(ref raw_peer)) = (&spec.vpn_utun, &spec.vpn_utun_peer_v4) {
        let peer = raw_peer.trim();
        let gid_clause = spec
            .exempt_gid
            .map(|gid| format!(" group != {gid}"))
            .unwrap_or_default();
        let expected_tcp = format!(
            "pass out quick route-to ({utun} {peer}) inet proto tcp from any to ! <non_steerable_v4> user = {uid}{gid_clause} flags S/SA keep state"
        );
        let expected_udp = format!(
            "pass out quick route-to ({utun} {peer}) inet proto udp from any to ! <non_steerable_v4> user = {uid}{gid_clause} keep state"
        );
        if actual_steers.as_slice() != [expected_tcp.as_str(), expected_udp.as_str()] {
            return Err("pf_nic_route_to_steer_missing");
        }
    } else if !actual_steers.is_empty() {
        return Err("pf_nic_unexpected_route_to_steer");
    }

    let required_dns_v4 = [
        "block drop out quick inet proto udp from any to any port = 53 user != 0",
        "block drop out quick inet proto tcp from any to any port = 53 user != 0",
        "block drop out quick inet proto tcp from any to any port = 853 user != 0",
        "block drop out quick inet proto udp from any to any port = 853 user != 0",
    ];
    let required_dns_v6 = [
        "block drop out quick inet6 proto udp from any to any port = 53 user != 0",
        "block drop out quick inet6 proto tcp from any to any port = 53 user != 0",
        "block drop out quick inet6 proto tcp from any to any port = 853 user != 0",
        "block drop out quick inet6 proto udp from any to any port = 853 user != 0",
    ];
    let mut max_dns_idx: usize = 0;
    for rule in required_dns_v4 {
        let Some(idx) = exact_pos(rule) else {
            return Err("pf_nic_dns_v4_lock_missing");
        };
        max_dns_idx = max_dns_idx.max(idx);
    }
    for rule in required_dns_v6 {
        let Some(idx) = exact_pos(rule) else {
            return Err("pf_nic_dns_v6_lock_missing");
        };
        max_dns_idx = max_dns_idx.max(idx);
    }
    let strict_mdns_v4 = [
        "block drop out quick inet proto udp from any to any port = 5353 user != 0".to_string(),
        "block drop out quick inet proto tcp from any to any port = 5353 user != 0".to_string(),
    ];
    let scoped_mdns_v4 = [
        format!("block drop out quick inet proto udp from any to any port = 5353 user = {uid}"),
        format!("block drop out quick inet proto tcp from any to any port = 5353 user = {uid}"),
        format!("block drop out quick inet proto udp from any to any port = 5353 user = {MACOS_LOCATIOND_UID}"),
        format!("block drop out quick inet proto tcp from any to any port = 5353 user = {MACOS_LOCATIOND_UID}"),
    ];
    let strict_mdns_v6 = [
        "block drop out quick inet6 proto udp from any to any port = 5353 user != 0".to_string(),
        "block drop out quick inet6 proto tcp from any to any port = 5353 user != 0".to_string(),
    ];
    let scoped_mdns_v6 = [
        format!("block drop out quick inet6 proto udp from any to any port = 5353 user = {uid}"),
        format!("block drop out quick inet6 proto tcp from any to any port = 5353 user = {uid}"),
        format!("block drop out quick inet6 proto udp from any to any port = 5353 user = {MACOS_LOCATIOND_UID}"),
        format!("block drop out quick inet6 proto tcp from any to any port = 5353 user = {MACOS_LOCATIOND_UID}"),
    ];
    let (expected_mdns_v4, alt_mdns_v4): (&[String], &[String]) =
        if spec.lan_policy == PfLanPolicy::StrictClosed {
            (&strict_mdns_v4, &scoped_mdns_v4)
        } else {
            (&scoped_mdns_v4, &strict_mdns_v4)
        };
    let (expected_mdns_v6, alt_mdns_v6): (&[String], &[String]) =
        if spec.lan_policy == PfLanPolicy::StrictClosed {
            (&strict_mdns_v6, &scoped_mdns_v6)
        } else {
            (&scoped_mdns_v6, &strict_mdns_v6)
        };
    for rule in expected_mdns_v4 {
        let Some(idx) = exact_pos(rule) else {
            if alt_mdns_v4.iter().all(|r| exact_pos(r).is_some()) {
                return Err("pf_nic_lan_policy_mismatch");
            }
            return Err("pf_nic_dns_v4_lock_missing");
        };
        max_dns_idx = max_dns_idx.max(idx);
    }
    for rule in expected_mdns_v6 {
        let Some(idx) = exact_pos(rule) else {
            if alt_mdns_v6.iter().all(|r| exact_pos(r).is_some()) {
                return Err("pf_nic_lan_policy_mismatch");
            }
            return Err("pf_nic_dns_v6_lock_missing");
        };
        max_dns_idx = max_dns_idx.max(idx);
    }

    if let Some(lan_idx) = nic_lines.iter().position(|l| {
        l.starts_with("pass out quick")
            && !l.contains("on lo0")
            && !l.starts_with("pass out quick on utun")
    }) {
        if max_dns_idx >= lan_idx {
            return Err("pf_nic_dns_order_violated");
        }
    }

    let actual_iface_lan_passes: Vec<&str> = nic_lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("pass out quick on ") && l.contains(":network)"))
        .collect();
    match (&spec.lan_interface, spec.lan_policy) {
        (Some(lan_if), PfLanPolicy::SshOnly) => {
            let expected = format!(
                "pass out quick on {lan_if} inet proto tcp from ({lan_if}) to ({lan_if}:network) port = 22 no state"
            );
            if actual_iface_lan_passes.as_slice() != [expected.as_str()] {
                return Err("pf_nic_lan_policy_mismatch");
            }
        }
        (Some(lan_if), PfLanPolicy::SubnetDev) => {
            let expected = format!(
                "pass out quick on {lan_if} inet from ({lan_if}) to ({lan_if}:network) no state"
            );
            if actual_iface_lan_passes.as_slice() != [expected.as_str()] {
                return Err("pf_nic_lan_policy_mismatch");
            }
        }
        _ => {
            if !actual_iface_lan_passes.is_empty() {
                return Err("pf_nic_lan_policy_mismatch");
            }
        }
    }

    let mut expected_custom = std::collections::BTreeSet::new();
    for entry in &spec.custom_lan_allows {
        let Ok(cidr) = entry.canonical_cidr() else {
            return Err("invalid_pf_policy_spec");
        };
        let protos: &[&str] = match entry.protocol.as_str() {
            "udp" => &["udp"],
            "both" => &["tcp", "udp"],
            _ => &["tcp"],
        };
        let port_suffix = entry
            .port
            .map(|p| format!(" port = {p}"))
            .unwrap_or_default();
        for proto in protos {
            expected_custom.insert(format!(
                "pass out quick inet proto {proto} from any to {cidr}{port_suffix} no state"
            ));
        }
    }
    let actual_custom: std::collections::BTreeSet<String> = nic_lines
        .iter()
        .filter(|l| l.starts_with("pass out quick inet proto ") && l.contains(" from any to "))
        .map(|l| (*l).to_string())
        .collect();
    if actual_custom != expected_custom {
        return Err("pf_nic_custom_lan_mismatch");
    }

    let expected_lan_v6_rule: Option<String> = if spec.lan_policy == PfLanPolicy::StrictClosed {
        Some("pass out quick inet6 proto ipv6-icmp from any to <lan_v6> no state".into())
    } else {
        spec.lan_interface.as_ref().map(|lan_if| {
            format!("pass out quick on {lan_if} inet6 proto ipv6-icmp from any to <lan_v6> no state")
        })
    };
    if let Some(ref rule) = expected_lan_v6_rule {
        if !nic_lines.iter().any(|l| *l == rule.as_str()) {
            return Err("pf_nic_lan_policy_mismatch");
        }
    } else if nic_lines.iter().any(|l| l.contains(" to <lan_v6>")) {
        return Err("pf_nic_lan_policy_mismatch");
    }

    for fam in ["inet", "inet6"] {
        for proto in ["tcp", "udp"] {
            let uid_rule = if let Some(gid) = spec.exempt_gid {
                format!(
                    "block drop out quick {fam} proto {proto} all user = {} group != {}",
                    spec.target_uid, gid
                )
            } else {
                format!(
                    "block drop out quick {fam} proto {proto} all user = {}",
                    spec.target_uid
                )
            };
            let loc_rule = format!(
                "block drop out quick {fam} proto {proto} all user = {}",
                MACOS_LOCATIOND_UID
            );
            if !nic_lines.iter().any(|l| *l == uid_rule) {
                return Err("pf_nic_uid_lock_missing");
            }
            if !nic_lines.iter().any(|l| *l == loc_rule) {
                return Err("pf_nic_locationd_lock_missing");
            }
        }
    }
    if exact_pos("block drop out quick inet proto icmp all icmp-type echoreq").is_none()
        || exact_pos("block drop out quick inet6 proto ipv6-icmp from any to ! <lan_v6>").is_none()
    {
        return Err("pf_nic_icmp_lock_missing");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_default_ssh_only_and_sealed_offline_rules_with_dns_above_lan() {
        let spec = PfKernelPolicySpec {
            target_uid: 501,
            vpn_utun: Some("utun6".into()),
            vpn_utun_peer_v4: Some("198.18.0.1".into()),
            lan_interface: Some("en0".into()),
            lan_policy: PfLanPolicy::SshOnly,
            custom_lan_allows: Vec::new(),
            exempt_gid: None,
            cutoff_mode: PfCutoffMode::Permitted,
            cutoff_loopback_ports: vec![7890],
            ai_cutoff_ipv4: Vec::new(),
        };
        let compiled = compile_pf_anchors(&spec).unwrap();
        assert!(compiled.cutoff_rules.is_empty());
        let dns_pos = compiled.nic_rules.find("port { 53, 853 }").unwrap();
        let ssh_pos = compiled.nic_rules.find("port = 22 no state").unwrap();
        let steer_pos = compiled.nic_rules.find("route-to (utun6 198.18.0.1)").unwrap();
        let deny_pos = compiled.nic_rules.find("from any to any user { 501, 205 }").unwrap();
        assert!(dns_pos < ssh_pos);
        assert!(ssh_pos < steer_pos);
        assert!(steer_pos < deny_pos);
        assert!(compiled.nic_rules.contains("10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.19.248.0/21"));
        assert!(!compiled.nic_rules.contains("198.18.0.0"));
        assert!(compiled.nic_rules.contains("nat on utun6 inet from ! (utun6) to any -> (utun6)"));
        assert!(compiled.nic_rules.contains("pass out quick on utun6 all no state"));
        assert!(!compiled.nic_rules.contains("fc00::/7"));
        assert!(!compiled.nic_rules.contains("ff00::/8"));

        let mut cutoff_spec = spec.clone();
        cutoff_spec.cutoff_mode = PfCutoffMode::HardCutoff;
        cutoff_spec.ai_cutoff_ipv4 = vec!["198.18.0.101".into(), "198.18.0.48".into()];
        let hard = compile_pf_anchors(&cutoff_spec).unwrap();
        assert!(hard.cutoff_rules.contains("table <ai_cutoff_v4> const { 198.18.0.101, 198.18.0.48 }"));
        assert!(hard.cutoff_rules.contains("block return-rst out quick inet proto tcp from any to <ai_cutoff_v4> user = 501"));
        assert!(!hard.cutoff_rules.contains("port = 7890"));
        assert!(hard.nic_rules.contains("pass out quick on utun6 all no state"));
        assert!(hard.kill_states_interface.is_none());

        let mut offline_spec = spec;
        offline_spec.vpn_utun = None;
        offline_spec.vpn_utun_peer_v4 = None;
        let offline = compile_pf_anchors(&offline_spec).unwrap();
        assert!(!offline.nic_rules.contains("utun"));
        assert!(!offline.nic_rules.contains("route-to"));
        assert!(offline.nic_rules.contains("user { 501, 205 }"));

        assert!(!is_safe_ai_cutoff_target_ipv4("127.0.0.1".parse().unwrap()));
        assert!(!is_safe_ai_cutoff_target_ipv4("198.18.0.1".parse().unwrap()));
        assert!(!is_safe_ai_cutoff_target_ipv4("198.18.0.2".parse().unwrap()));
        assert!(is_safe_ai_cutoff_target_ipv4("198.18.0.101".parse().unwrap()));

        assert!(!is_global_tun_route_destination("198.18.0.1"));
        assert!(!is_global_tun_route_destination("198.18.0.0/15"));
        assert!(is_global_tun_route_destination("0/1"));
    }

    #[test]
    fn rejects_public_ips_fake_ip_and_ai_binaries_in_reserved_exemption_slots() {
        let bad_public = PfDirectAllowEntry {
            cidr: "8.8.8.8/32".into(),
            port: Some(443),
            protocol: "tcp".into(),
        };
        assert!(bad_public.validate().is_err());

        let bad_fakeip = PfDirectAllowEntry {
            cidr: "198.18.0.10/32".into(),
            port: Some(443),
            protocol: "tcp".into(),
        };
        assert!(bad_fakeip.validate().is_err());

        let ok_orbstack = PfDirectAllowEntry {
            cidr: "198.19.249.2/32".into(),
            port: Some(5432),
            protocol: "tcp".into(),
        };
        assert!(ok_orbstack.validate().is_ok());

        let bad_gid_spec = PfKernelPolicySpec {
            target_uid: 501,
            vpn_utun: Some("utun6".into()),
            vpn_utun_peer_v4: Some("198.18.0.1".into()),
            lan_interface: Some("en0".into()),
            lan_policy: PfLanPolicy::SshOnly,
            custom_lan_allows: Vec::new(),
            exempt_gid: Some(501),
            cutoff_mode: PfCutoffMode::Permitted,
            cutoff_loopback_ports: Vec::new(),
            ai_cutoff_ipv4: Vec::new(),
        };
        assert!(bad_gid_spec.validate().is_err());

        assert!(is_permanently_forbidden_exempt_binary("/Applications/Claude.app/Contents/MacOS/Claude"));
        assert!(is_permanently_forbidden_exempt_binary("/Applications/Codex.app/Contents/MacOS/Codex"));
        assert!(is_permanently_forbidden_exempt_binary("/Applications/Antigravity.app/Contents/MacOS/Electron"));
        assert!(is_permanently_forbidden_exempt_binary("/bin/zsh"));
        assert!(!is_permanently_forbidden_exempt_binary("/usr/bin/ssh"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pfctl_dry_run_matches_verify_kernel_anchor_output_across_all_cutoff_modes() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        if !std::path::Path::new("/sbin/pfctl").is_file() {
            return;
        }
        let expand = |rules: &str| -> String {
            if rules.trim().is_empty() {
                return String::new();
            }
            let mut child = Command::new("/sbin/pfctl")
                .args(["-o", "none", "-nvf", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(rules.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "pfctl -nvf - rejected rules:\n{rules}");
            String::from_utf8(out.stdout).unwrap()
        };

        for mode in [
            PfCutoffMode::Permitted,
            PfCutoffMode::TransientFreeze,
            PfCutoffMode::HardCutoff,
        ] {
            for (utun, peer) in [
                (Some("utun6".to_string()), Some("198.18.0.1".to_string())),
                (Some("utun6".to_string()), None),
                (None, None),
            ] {
                for lan_policy in [
                    PfLanPolicy::StrictClosed,
                    PfLanPolicy::SshOnly,
                    PfLanPolicy::SubnetDev,
                ] {
                    let spec = PfKernelPolicySpec {
                        target_uid: 501,
                        vpn_utun: utun.clone(),
                        vpn_utun_peer_v4: peer.clone(),
                        lan_interface: Some("en0".into()),
                        lan_policy,
                        custom_lan_allows: vec![
                            PfDirectAllowEntry {
                                cidr: "192.168.1.50/32".into(),
                                port: None,
                                protocol: "udp".into(),
                            },
                            PfDirectAllowEntry {
                                cidr: "10.0.0.5/24".into(),
                                port: Some(5432),
                                protocol: "both".into(),
                            },
                        ],
                        exempt_gid: None,
                        cutoff_mode: mode,
                        cutoff_loopback_ports: vec![7890, 18971],
                        ai_cutoff_ipv4: if mode == PfCutoffMode::Permitted {
                            Vec::new()
                        } else {
                            vec!["198.18.0.101".into(), "198.18.0.48".into()]
                        },
                    };
                    let compiled = compile_pf_anchors(&spec).unwrap();
                    let live_cutoff = expand(&compiled.cutoff_rules);
                    let live_nic = expand(&compiled.nic_rules);
                    verify_kernel_anchor_output_with_nat(
                        &spec,
                        &live_cutoff,
                        &live_nic,
                        Some(&live_nic),
                    )
                    .unwrap();

                    let mut drifted_policy = spec.clone();
                    drifted_policy.lan_policy = match lan_policy {
                        PfLanPolicy::StrictClosed => PfLanPolicy::SshOnly,
                        PfLanPolicy::SshOnly => PfLanPolicy::SubnetDev,
                        PfLanPolicy::SubnetDev => PfLanPolicy::StrictClosed,
                    };
                    assert_eq!(
                        verify_kernel_anchor_output(&drifted_policy, &live_cutoff, &live_nic),
                        Err("pf_nic_lan_policy_mismatch")
                    );

                    let mut drifted_custom = spec.clone();
                    drifted_custom.custom_lan_allows.pop();
                    assert_eq!(
                        verify_kernel_anchor_output(&drifted_custom, &live_cutoff, &live_nic),
                        Err("pf_nic_custom_lan_mismatch")
                    );
                }
            }
        }
    }
}

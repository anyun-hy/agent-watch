//! Pure managed-VPN node parser, validator, redactor, and minimal `sing-box` compiler.
//!
//! Zero I/O, zero unsafe code, zero direct-egress fallback. Supports:
//! - Clash / Mihomo YAML single-node snippets and `proxies:` subscriptions
//!   (including automatic normalization of Clash `type: vmess` metadata that carries
//!   `reality-opts` or `flow: xtls-rprx-*` into true `VLESS Reality`).
//! - Standard share URIs (`vless://`, `vmess://`, `trojan://`, `ss://`,
//!   `hysteria2://` / `hy2://`, `tuic://`, `socks5://`, `http(s)://`).
//! - Base64-encoded subscription payloads and structured JSON node manifests.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use url::Url;

const MAX_IMPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_IMPORT_NODES: usize = 256;
const ALLOWED_FINGERPRINTS: [&str; 9] = [
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
];

fn invalid(detail: impl Into<String>) -> CoreError {
    let msg = detail.into();
    CoreError::new("invalid_vpn_profile", &msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VpnSourceMode {
    /// Supervise an existing host VPN client (TAG / Clash / Surge) read-only.
    #[default]
    External,
    /// Run Watch's own isolated, non-TUN loopback VPN tunnel (`watch-vpn-core`).
    Managed,
}

impl VpnSourceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Managed => "managed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "external" => Ok(Self::External),
            "managed" => Ok(Self::Managed),
            _ => Err(invalid("VPN 通道模式必须为 external 或 managed")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ManagedVpnProviderKind {
    /// Provided by the operator's built-in remote VPN service endpoint.
    BuiltinService,
    /// User-imported custom node or subscription.
    #[default]
    Custom,
}

impl ManagedVpnProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BuiltinService => "builtin_service",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "builtin_service" | "builtin" | "service" => Ok(Self::BuiltinService),
            "custom" | "manual" => Ok(Self::Custom),
            _ => Err(invalid("节点来源必须为 builtin_service 或 custom")),
        }
    }
}

/// Non-sensitive managed VPN selection persisted inside `config.json`.
/// All secrets (UUIDs, passwords, Reality keys, subscription URLs/tokens) live
/// exclusively in `vpn-vault.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedVpnConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selected_node_name: String,
    #[serde(default)]
    pub provider_kind: ManagedVpnProviderKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_country: String,
    /// When false (default), `watch-vpn-core` binds directly to the active physical NIC
    /// (e.g. `en0`) with encrypted DoH bootstrap, bypassing any host `utun` tunnel for
    /// single-hop stability. Set true only when dialing a pure overseas residential node
    /// that requires host VPN transit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay_via_host_vpn: bool,
    /// When true (default), domestic daily apps (WeChat, QQ, DingTalk, Feishu/Lark, WeCom,
    /// NetEaseMusic) entering the mandatory Root TUN are routed directly on the physical NIC
    /// inside `watch-vpn-core` (for non-AI domains only) so they never consume overseas
    /// residential node bandwidth or suffer proxy latency.
    #[serde(default = "default_true")]
    pub bypass_domestic_apps: bool,
    /// Reserved extension slot for future per-AI-family independent egress routing.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_family_node_ids: BTreeMap<String, String>,
}

impl Default for ManagedVpnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            selected_node_id: None,
            selected_node_name: String::new(),
            provider_kind: ManagedVpnProviderKind::default(),
            expected_country: String::new(),
            relay_via_host_vpn: false,
            bypass_domestic_apps: true,
            per_family_node_ids: BTreeMap::new(),
        }
    }
}

impl ManagedVpnConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(ref id) = self.selected_node_id {
            if !valid_node_id(id) {
                return Err(invalid("内置 VPN 节点标识无效"));
            }
        }
        if self.selected_node_name.chars().count() > 256
            || self.selected_node_name.chars().any(char::is_control)
        {
            return Err(invalid("内置 VPN 节点名称无效"));
        }
        if !self.expected_country.is_empty()
            && (self.expected_country.len() != 2
                || !self.expected_country.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err(invalid("内置 VPN 预期国家必须为两位大写代码"));
        }
        if self.per_family_node_ids.len() > 16 {
            return Err(invalid("分家族节点绑定数量超出上限"));
        }
        for (family, id) in &self.per_family_node_ids {
            if family.is_empty()
                || family.len() > 32
                || !family.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                || !valid_node_id(id)
            {
                return Err(invalid("分家族节点绑定格式无效"));
            }
        }
        Ok(())
    }
}

pub fn valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundProtocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Socks5,
    Http,
}

impl OutboundProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "Shadowsocks",
            Self::Hysteria2 => "Hysteria2",
            Self::Tuic => "TUIC",
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TransportConfig {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedOutboundNode {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub provider_kind: ManagedVpnProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub protocol: OutboundProtocol,
    pub server: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub alter_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_opts: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_note: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeProbeStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Public, secret-free node summary safe for UI rendering, CLI JSON, and snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedNodeSummary {
    pub id: String,
    pub name: String,
    pub provider_kind: ManagedVpnProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub protocol: OutboundProtocol,
    pub protocol_label: String,
    pub server_masked: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    pub reality: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<NodeProbeStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SubscriptionQuota {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<u64>,
}

/// Parse Clash/Surge-compatible `Subscription-Userinfo` header (`upload=...; download=...; total=...; expire=...`).
pub fn parse_subscription_userinfo(raw: &str) -> SubscriptionQuota {
    let mut quota = SubscriptionQuota::default();
    for part in raw.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let Ok(num) = v.trim().parse::<u64>() else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => quota.upload_bytes = Some(num),
            "download" => quota.download_bytes = Some(num),
            "total" => quota.total_bytes = Some(num),
            "expire" => quota.expire_at = Some(num),
            _ => {}
        }
    }
    quota
}

/// Return true for informational pseudo-nodes injected by subscription providers (traffic quota, expiry, announcements).
pub fn is_informational_pseudo_node(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    const MARKERS: [&str; 12] = [
        "剩余流量",
        "套餐到期",
        "到期时间",
        "距离下次重置",
        "流量重置",
        "官方网站",
        "最新官网",
        "官网地址",
        "线路公告",
        "维护通知",
        "Expire:",
        "Traffic:",
    ];
    let lower = trimmed.to_ascii_lowercase();
    MARKERS
        .iter()
        .any(|m| trimmed.contains(m) || lower.contains(&m.to_ascii_lowercase()))
}

impl NormalizedOutboundNode {
    pub fn protocol_label(&self) -> String {
        let mut parts = vec![self.protocol.label().to_string()];
        if self.protocol == OutboundProtocol::Shadowsocks {
            if let Some(ref plugin) = self.plugin {
                match plugin.as_str() {
                    "obfs-local" => parts.push("Obfs".into()),
                    "v2ray-plugin" => parts.push("V2Ray".into()),
                    _ => {}
                }
            }
        }
        if let Some(ref tls) = self.tls {
            if tls.reality.is_some() {
                parts.push("Reality".into());
            } else if tls.enabled {
                parts.push("TLS".into());
            }
        }
        if let Some(ref flow) = self.flow {
            if flow.contains("vision") {
                parts.push("Vision".into());
            }
        }
        if let Some(ref tr) = self.transport {
            if !tr.kind.is_empty() && tr.kind != "tcp" {
                parts.push(tr.kind.to_ascii_uppercase());
            }
        }
        parts.join(" · ")
    }

    pub fn redacted_summary(&self, probe: Option<NodeProbeStats>) -> RedactedNodeSummary {
        let sni = self
            .tls
            .as_ref()
            .filter(|t| !t.server_name.is_empty())
            .map(|t| t.server_name.clone());
        let fingerprint = self.tls.as_ref().and_then(|t| t.fingerprint.clone());
        let reality = self.tls.as_ref().is_some_and(|t| t.reality.is_some());
        RedactedNodeSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            provider_kind: self.provider_kind,
            source_id: self.source_id.clone(),
            protocol: self.protocol,
            protocol_label: self.protocol_label(),
            server_masked: mask_server(&self.server, self.port),
            port: self.port,
            sni,
            fingerprint,
            flow: self.flow.clone(),
            reality,
            protocol_note: self.protocol_note.clone(),
            probe,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !valid_node_id(&self.id) {
            return Err(invalid("节点 ID 格式无效"));
        }
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
            return Err(invalid("节点名称无效"));
        }
        validate_remote_server(&self.server)?;
        if self.port == 0 {
            return Err(invalid("节点端口无效（必须为 1–65535）"));
        }
        match self.protocol {
            OutboundProtocol::Vless | OutboundProtocol::Vmess => {
                let uuid = self
                    .uuid
                    .as_deref()
                    .filter(|v| valid_uuid_like(v))
                    .ok_or_else(|| invalid("VLESS / VMess 节点缺少有效的 UUID"))?;
                if uuid.len() > 64 {
                    return Err(invalid("UUID 长度超限"));
                }
            }
            OutboundProtocol::Trojan | OutboundProtocol::Hysteria2 => {
                let pw = self.password.as_deref().unwrap_or("").trim();
                if pw.is_empty() || pw.len() > 256 || pw.chars().any(char::is_control) {
                    return Err(invalid("Trojan / Hysteria2 节点缺少有效密码"));
                }
            }
            OutboundProtocol::Shadowsocks => {
                let method = self.method.as_deref().unwrap_or("").trim();
                let pw = self.password.as_deref().unwrap_or("").trim();
                if method.is_empty()
                    || method.len() > 64
                    || !method
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(invalid("Shadowsocks 加密方式无效"));
                }
                if pw.is_empty() || pw.len() > 256 || pw.chars().any(char::is_control) {
                    return Err(invalid("Shadowsocks 密码无效"));
                }
            }
            OutboundProtocol::Tuic => {
                if !self.uuid.as_deref().is_some_and(valid_uuid_like) {
                    return Err(invalid("TUIC 节点缺少有效的 UUID"));
                }
                let pw = self.password.as_deref().unwrap_or("").trim();
                if pw.is_empty() || pw.len() > 256 || pw.chars().any(char::is_control) {
                    return Err(invalid("TUIC 节点缺少有效密码"));
                }
            }
            OutboundProtocol::Socks5 | OutboundProtocol::Http => {
                for field in [self.username.as_deref(), self.password.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    if field.len() > 256 || field.chars().any(char::is_control) {
                        return Err(invalid("代理账号或密码包含非法字符"));
                    }
                }
            }
        }
        if let Some(ref flow) = self.flow {
            if flow.len() > 64
                || !flow
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(invalid("flow 参数格式无效"));
            }
        }
        if let Some(ref tls) = self.tls {
            if !tls.server_name.is_empty() {
                validate_hostname(&tls.server_name)
                    .map_err(|_| invalid("TLS SNI / servername 格式无效"))?;
            }
            if let Some(ref fp) = tls.fingerprint {
                if !ALLOWED_FINGERPRINTS.contains(&fp.as_str()) {
                    return Err(invalid(format!("不支持的 uTLS 指纹：{fp}")));
                }
            }
            if let Some(ref reality) = tls.reality {
                if reality.public_key.len() < 20
                    || reality.public_key.len() > 128
                    || !reality
                        .public_key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'+' || b == b'/' || b == b'=')
                {
                    return Err(invalid("Reality public-key 格式无效"));
                }
                if !reality.short_id.is_empty()
                    && (reality.short_id.len() > 16
                        || !reality.short_id.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(invalid("Reality short-id 必须为不超过 16 位的十六进制字符串"));
                }
                if tls.server_name.is_empty() {
                    return Err(invalid("Reality 节点必须提供 SNI / servername"));
                }
            }
        }
        if let Some(ref tr) = self.transport {
            if !matches!(
                tr.kind.as_str(),
                "" | "tcp" | "ws" | "grpc" | "httpupgrade" | "h2" | "http"
            ) {
                return Err(invalid(format!("不支持的传输层类型：{}", tr.kind)));
            }
            for s in [&tr.path, &tr.host, &tr.service_name] {
                if s.len() > 512 || s.chars().any(char::is_control) {
                    return Err(invalid("传输层路径或主机名无效"));
                }
            }
        }
        if let Some(ref plugin) = self.plugin {
            if self.protocol != OutboundProtocol::Shadowsocks {
                return Err(invalid("仅 Shadowsocks 节点支持 plugin 配置"));
            }
            if !matches!(plugin.as_str(), "obfs-local" | "v2ray-plugin") {
                return Err(invalid(format!("不支持的 Shadowsocks 插件：{plugin}")));
            }
        }
        if let Some(ref opts) = self.plugin_opts {
            if self.plugin.is_none() {
                return Err(invalid("指定 plugin_opts 时必须同时提供 plugin"));
            }
            if opts.len() > 512 || opts.chars().count() > 512 || opts.chars().any(char::is_control) {
                return Err(invalid("Shadowsocks 插件参数过长或包含控制字符"));
            }
        }
        Ok(())
    }

    pub fn fingerprint_digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.protocol.label().as_bytes());
        h.update(b"|");
        h.update(self.server.as_bytes());
        h.update(b"|");
        h.update(self.port.to_string().as_bytes());
        h.update(b"|");
        h.update(self.name.as_bytes());
        if let Some(ref u) = self.uuid {
            h.update(b"|u:");
            h.update(u.as_bytes());
        }
        if let Some(ref p) = self.password {
            h.update(b"|p:");
            h.update(p.as_bytes());
        }
        if let Some(ref f) = self.flow {
            h.update(b"|f:");
            h.update(f.as_bytes());
        }
        if let Some(ref tls) = self.tls {
            h.update(b"|sni:");
            h.update(tls.server_name.as_bytes());
            if let Some(ref r) = tls.reality {
                h.update(b"|pbk:");
                h.update(r.public_key.as_bytes());
                h.update(b"|sid:");
                h.update(r.short_id.as_bytes());
            }
        }
        if let Some(ref plugin) = self.plugin {
            h.update(b"|plugin:");
            h.update(plugin.as_bytes());
        }
        if let Some(ref opts) = self.plugin_opts {
            h.update(b"|plugin_opts:");
            h.update(opts.as_bytes());
        }
        let digest = h.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }
}

pub fn mask_server(server: &str, port: u16) -> String {
    if let Ok(ip) = server.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.*.*:{port}", o[0], o[1])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}:*::*:{port}", s[0], s[1])
            }
        }
    } else {
        let labels: Vec<&str> = server.split('.').collect();
        if labels.len() >= 3 {
            format!("*.{}.{}:{port}", labels[labels.len() - 2], labels[labels.len() - 1])
        } else {
            format!("{server}:{port}")
        }
    }
}

fn validate_remote_server(server: &str) -> Result<()> {
    let trimmed = server.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.chars().any(char::is_control) {
        return Err(invalid("节点服务器地址为空或格式无效"));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let disallowed = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local()
                    || v4 == Ipv4Addr::new(0, 0, 0, 0)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6 == Ipv6Addr::LOCALHOST
            }
        };
        if disallowed {
            return Err(invalid("节点服务器地址不能为回环、广播或未指定地址"));
        }
        return Ok(());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return Err(invalid("节点服务器地址不能指向本机域名"));
    }
    validate_hostname(trimmed)
}

fn validate_hostname(host: &str) -> Result<()> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.contains("..") {
        return Err(invalid("域名格式无效"));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid("域名包含非法字符"));
        }
    }
    Ok(())
}

fn valid_uuid_like(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn make_node_id(protocol: OutboundProtocol, server: &str, port: u16, name: &str, secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(protocol.label().as_bytes());
    h.update(b":");
    h.update(server.as_bytes());
    h.update(b":");
    h.update(port.to_string().as_bytes());
    h.update(b":");
    h.update(name.as_bytes());
    h.update(b":");
    h.update(secret.as_bytes());
    let d = h.finalize();
    let mut hex = String::with_capacity(12);
    for b in &d[..6] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("node-{hex}")
}

pub fn valid_physical_interface_name(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 16
        && !s.starts_with("utun")
        && !s.starts_with("lo")
        && !s.starts_with("gif")
        && !s.starts_with("stf")
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn valid_tunnel_interface_name(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 16
        && (s.starts_with("utun") || s.starts_with("ipsec") || s.starts_with("ppp"))
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedOutboundRoute {
    /// Single-hop directly bound to a physical hardware NIC (e.g. `en0`), bypassing host VPN/TUN.
    PhysicalInterface(String),
    /// Chained dialer detour through the host VPN software's local HTTP/Mixed proxy port (`127.0.0.1:PORT`).
    HostProxyDetour { port: u16, label: String },
    /// Routed through an active host system TUN interface (`utun*` / `ipsec*` / `ppp*`).
    HostSystemTun(String),
}

impl ManagedOutboundRoute {
    pub fn physical_interface(&self) -> Option<&str> {
        match self {
            Self::PhysicalInterface(iface) => Some(iface.as_str()),
            _ => None,
        }
    }

    pub fn host_relay_target(&self) -> Option<String> {
        match self {
            Self::PhysicalInterface(_) => None,
            Self::HostProxyDetour { port, label } => Some(format!("{label} (127.0.0.1:{port})")),
            Self::HostSystemTun(iface) => Some(format!("TUN ({iface})")),
        }
    }
}

/// Compile a validated node into a minimal, non-TUN, zero-direct-client-route `sing-box` 1.11 JSON config.
pub fn compile_singbox_config(node: &NormalizedOutboundNode, listen_port: u16) -> Result<Value> {
    compile_singbox_config_with_route(node, listen_port, None)
}

/// Compile a validated node into `sing-box` 1.11 JSON config, optionally binding outbound
/// sockets directly to a verified physical hardware interface (such as `en0`) with dual
/// encrypted DoH bootstrap (`223.5.5.5` + `1.12.12.12`) so external `utun` tunnels and
/// FakeIP resolvers are completely bypassed in a single hop.
pub fn compile_singbox_config_with_interface(
    node: &NormalizedOutboundNode,
    listen_port: u16,
    physical_interface: Option<&str>,
) -> Result<Value> {
    let route = match physical_interface.map(str::trim).filter(|s| !s.is_empty()) {
        Some(iface) => {
            if !valid_physical_interface_name(iface) {
                return Err(invalid("物理网卡名称无效或属于虚拟隧道接口"));
            }
            Some(ManagedOutboundRoute::PhysicalInterface(iface.to_string()))
        }
        None => None,
    };
    compile_singbox_config_with_route(node, listen_port, route.as_ref())
}

pub fn compile_singbox_config_with_route(
    node: &NormalizedOutboundNode,
    listen_port: u16,
    route: Option<&ManagedOutboundRoute>,
) -> Result<Value> {
    node.validate()?;
    if listen_port == 0 {
        return Err(invalid("本地监听端口无效"));
    }
    let mut clean_iface: Option<&str> = None;
    let mut detour_port: Option<u16> = None;
    match route {
        Some(ManagedOutboundRoute::PhysicalInterface(iface)) => {
            let trimmed = iface.trim();
            if !valid_physical_interface_name(trimmed) {
                return Err(invalid("物理网卡名称无效或属于虚拟隧道接口"));
            }
            clean_iface = Some(trimmed);
        }
        Some(ManagedOutboundRoute::HostProxyDetour { port, .. }) => {
            if *port == 0 || *port == listen_port {
                return Err(invalid("前置代理隧道端口无效或与本地监听端口冲突"));
            }
            detour_port = Some(*port);
        }
        Some(ManagedOutboundRoute::HostSystemTun(tun_iface)) => {
            if !valid_tunnel_interface_name(tun_iface) {
                return Err(invalid("外部 TUN 网卡名称无效"));
            }
        }
        None => {}
    }

    let mut outbound = build_singbox_outbound(node)?;
    if let Some(obj) = outbound.as_object_mut() {
        obj.insert("connect_timeout".into(), json!("5s"));
        if let Some(iface) = clean_iface {
            obj.insert("bind_interface".into(), json!(iface));
        } else if detour_port.is_some() {
            obj.insert("detour".into(), json!("host-vpn-detour"));
        }
    }
    let server_is_ip = node.server.parse::<IpAddr>().is_ok();

    let dns_strategy = if clean_iface.is_some() {
        "ipv4_only"
    } else {
        "prefer_ipv4"
    };
    let mut outbounds = vec![outbound, json!({ "type": "block", "tag": "block" })];
    if let Some(port) = detour_port {
        outbounds.push(json!({
            "type": "http",
            "tag": "host-vpn-detour",
            "server": "127.0.0.1",
            "server_port": port,
            "connect_timeout": "3s"
        }));
    }
    let dns = if server_is_ip {
        json!({
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "proxy-out"
                }
            ],
            "final": "dns-remote",
            "strategy": dns_strategy
        })
    } else if detour_port.is_some() {
        json!({
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "proxy-out"
                },
                {
                    "tag": "dns-bootstrap",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "host-vpn-detour"
                }
            ],
            "rules": [
                {
                    "domain": [node.server],
                    "server": "dns-bootstrap"
                }
            ],
            "final": "dns-remote",
            "strategy": dns_strategy
        })
    } else if let Some(iface) = clean_iface {
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct-dns-bootstrap",
            "bind_interface": iface,
            "connect_timeout": "3s"
        }));
        json!({
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "proxy-out"
                },
                {
                    "tag": "dns-bootstrap",
                    "address": "udp://223.5.5.5",
                    "detour": "direct-dns-bootstrap"
                },
                {
                    "tag": "dns-bootstrap-secondary",
                    "address": "udp://119.29.29.29",
                    "detour": "direct-dns-bootstrap"
                },
                {
                    "tag": "dns-bootstrap-backup",
                    "address": "https://223.5.5.5/dns-query",
                    "detour": "direct-dns-bootstrap"
                }
            ],
            "rules": [
                {
                    "domain": [node.server],
                    "server": "dns-bootstrap"
                }
            ],
            "final": "dns-remote",
            "strategy": dns_strategy
        })
    } else {
        // Only used to resolve the remote proxy server's own hostname before tunneling.
        // Client traffic from `watch-in` can never reach `direct-dns-bootstrap`.
        outbounds.push(json!({ "type": "direct", "tag": "direct-dns-bootstrap" }));
        json!({
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "proxy-out"
                },
                {
                    "tag": "dns-bootstrap",
                    "address": "local",
                    "detour": "direct-dns-bootstrap"
                }
            ],
            "rules": [
                {
                    "domain": [node.server],
                    "server": "dns-bootstrap"
                }
            ],
            "final": "dns-remote",
            "strategy": dns_strategy
        })
    };

    Ok(json!({
        "log": {
            "level": "warn",
            "timestamp": false
        },
        "dns": dns,
        "inbounds": [
            {
                "type": "mixed",
                "tag": "watch-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
                "set_system_proxy": false
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {
                    "inbound": ["watch-in"],
                    "outbound": "proxy-out"
                }
            ],
            "final": "block"
        }
    }))
}

pub fn compile_singbox_tun_config_with_route(
    node: &NormalizedOutboundNode,
    listen_port: u16,
    route: Option<&ManagedOutboundRoute>,
) -> Result<Value> {
    compile_singbox_tun_config_with_options(node, listen_port, route, false)
}

pub const DOMESTIC_DAILY_APP_PATH_REGEX: &str =
    r"^/Applications/(WeChat|QQ|DingTalk|Feishu|Lark|WeCom|NeteaseMusic)\.app/";

pub fn compile_singbox_tun_config_with_options(
    node: &NormalizedOutboundNode,
    listen_port: u16,
    route: Option<&ManagedOutboundRoute>,
    bypass_domestic_apps: bool,
) -> Result<Value> {
    if let Some(ManagedOutboundRoute::HostSystemTun(tun_iface)) = route {
        return Err(CoreError::new(
            "managed_vpn_external_tun_conflict",
            &format!(
                "检测到外部代理软件已开启系统 TUN 网卡（{tun_iface}）；为防止双 TUN 抢路由冲突，请先关闭外部 TUN（可保留外部本地端口借道）或切换至外部 VPN 模式"
            ),
        ));
    }
    if route.is_none() {
        return Err(invalid("内置 Root TUN 必须绑定明确的物理出站网卡或前置回环端口以防路由回环"));
    }
    let mut base = compile_singbox_config_with_route(node, listen_port, route)?;
    let Some(root) = base.as_object_mut() else {
        return Err(invalid("内置 Root TUN 配置结构无效"));
    };
    root.insert(
        "inbounds".into(),
        json!([
            {
                "type": "mixed",
                "tag": "watch-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
                "set_system_proxy": false
            },
            {
                "type": "tun",
                "tag": "watch-tun",
                "address": ["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1400,
                "auto_route": true,
                "strict_route": true,
                "stack": "gvisor"
            }
        ]),
    );
    let mut route_rules = vec![
        json!({
            "inbound": ["watch-tun"],
            "action": "sniff"
        }),
        json!({
            "inbound": ["watch-tun"],
            "protocol": "dns",
            "action": "hijack-dns"
        }),
        json!({
            "inbound": ["watch-tun"],
            "port": 53,
            "action": "hijack-dns"
        }),
    ];
    if bypass_domestic_apps {
        if let Some(ManagedOutboundRoute::PhysicalInterface(iface)) = route {
            let trimmed_if = iface.trim();
            if valid_physical_interface_name(trimmed_if) {
                if let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) {
                    outbounds.push(json!({
                        "type": "direct",
                        "tag": "direct-domestic-apps",
                        "bind_interface": trimmed_if,
                        "connect_timeout": "5s"
                    }));
                }
                let mut protected_ai_suffixes: Vec<String> =
                    crate::tag_config::PINNED_RULE_DOMAINS
                        .iter()
                        .map(|d| d.trim_start_matches('.').to_ascii_lowercase())
                        .collect();
                protected_ai_suffixes.sort();
                protected_ai_suffixes.dedup();
                if let Some(dns_rules) = root
                    .get_mut("dns")
                    .and_then(Value::as_object_mut)
                    .and_then(|d| d.get_mut("rules"))
                    .and_then(Value::as_array_mut)
                {
                    dns_rules.push(json!({
                        "domain_suffix": protected_ai_suffixes.clone(),
                        "server": "dns-remote"
                    }));
                    dns_rules.push(json!({
                        "process_path_regex": [DOMESTIC_DAILY_APP_PATH_REGEX],
                        "server": "dns-bootstrap"
                    }));
                }
                // AI domains ALWAYS force `proxy-out` first, even inside an embedded WebView of a domestic app.
                route_rules.push(json!({
                    "inbound": ["watch-tun"],
                    "domain_suffix": protected_ai_suffixes,
                    "outbound": "proxy-out"
                }));
                route_rules.push(json!({
                    "inbound": ["watch-tun"],
                    "process_path_regex": [DOMESTIC_DAILY_APP_PATH_REGEX],
                    "outbound": "direct-domestic-apps"
                }));
            }
        }
    }
    route_rules.push(json!({
        "inbound": ["watch-in", "watch-tun"],
        "outbound": "proxy-out"
    }));
    root.insert(
        "route".into(),
        json!({
            "rules": route_rules,
            "final": "block"
        }),
    );
    Ok(base)
}

/// Compile one isolated, non-TUN, multi-inbound `sing-box` config for bounded batch node probing.
/// Each `(listen_port, node)` maps strictly 1:1 (`probe-in-i` -> `probe-out-i`), with `final: "block"`.
pub fn compile_singbox_batch_probe_config(entries: &[(u16, &NormalizedOutboundNode)]) -> Result<Value> {
    compile_singbox_batch_probe_config_with_route(entries, None)
}

pub fn compile_singbox_batch_probe_config_with_interface(
    entries: &[(u16, &NormalizedOutboundNode)],
    physical_interface: Option<&str>,
) -> Result<Value> {
    let route = match physical_interface.map(str::trim).filter(|s| !s.is_empty()) {
        Some(iface) => {
            if !valid_physical_interface_name(iface) {
                return Err(invalid("物理网卡名称无效或属于虚拟隧道接口"));
            }
            Some(ManagedOutboundRoute::PhysicalInterface(iface.to_string()))
        }
        None => None,
    };
    compile_singbox_batch_probe_config_with_route(entries, route.as_ref())
}

pub fn compile_singbox_batch_probe_config_with_route(
    entries: &[(u16, &NormalizedOutboundNode)],
    route: Option<&ManagedOutboundRoute>,
) -> Result<Value> {
    if entries.is_empty() || entries.len() > 64 {
        return Err(invalid("批量测速节点数量必须在 1–64 之间"));
    }
    let mut clean_iface: Option<&str> = None;
    let mut detour_port: Option<u16> = None;
    match route {
        Some(ManagedOutboundRoute::PhysicalInterface(iface)) => {
            let trimmed = iface.trim();
            if !valid_physical_interface_name(trimmed) {
                return Err(invalid("物理网卡名称无效或属于虚拟隧道接口"));
            }
            clean_iface = Some(trimmed);
        }
        Some(ManagedOutboundRoute::HostProxyDetour { port, .. }) => {
            if *port == 0 {
                return Err(invalid("前置代理隧道端口无效"));
            }
            detour_port = Some(*port);
        }
        Some(ManagedOutboundRoute::HostSystemTun(tun_iface)) => {
            if !valid_tunnel_interface_name(tun_iface) {
                return Err(invalid("外部 TUN 网卡名称无效"));
            }
        }
        None => {}
    }
    let mut used_ports = std::collections::BTreeSet::new();
    let mut inbounds = Vec::with_capacity(entries.len());
    let mut outbounds = Vec::with_capacity(entries.len() + 3);
    let mut rules = Vec::with_capacity(entries.len());
    let mut bootstrap_domains = Vec::new();
    let mut bootstrap_seen = std::collections::BTreeSet::new();

    for (idx, (port, node)) in entries.iter().enumerate() {
        if *port == 0 || detour_port == Some(*port) || !used_ports.insert(*port) {
            return Err(invalid("批量测速端口必须非零且互不重复"));
        }
        node.validate()?;
        let in_tag = format!("probe-in-{idx}");
        let out_tag = format!("probe-out-{idx}");
        inbounds.push(json!({
            "type": "mixed",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port,
            "set_system_proxy": false
        }));
        let mut outbound = build_singbox_outbound(node)?;
        if let Some(obj) = outbound.as_object_mut() {
            obj.insert("tag".into(), json!(out_tag));
            obj.insert("connect_timeout".into(), json!("2s"));
            if let Some(iface) = clean_iface {
                obj.insert("bind_interface".into(), json!(iface));
            } else if detour_port.is_some() {
                obj.insert("detour".into(), json!("host-vpn-detour"));
            }
        }
        outbounds.push(outbound);
        rules.push(json!({
            "inbound": [in_tag],
            "outbound": out_tag
        }));
        if node.server.parse::<IpAddr>().is_err() && bootstrap_seen.insert(node.server.clone()) {
            bootstrap_domains.push(node.server.clone());
        }
    }

    outbounds.push(json!({ "type": "block", "tag": "block" }));
    if let Some(port) = detour_port {
        outbounds.push(json!({
            "type": "http",
            "tag": "host-vpn-detour",
            "server": "127.0.0.1",
            "server_port": port,
            "connect_timeout": "3s"
        }));
    }
    let dns_strategy = if clean_iface.is_some() {
        "ipv4_only"
    } else {
        "prefer_ipv4"
    };
    // Batch probe never couples DNS to `probe-out-0` (which would create a single point of
    // failure if node 0 is offline). Probe requests hit pure-IP endpoints (`1.1.1.1` / `1.0.0.1`),
    // so only `bootstrap_domains` (`node.server` hostnames) require bootstrap resolution.
    let dns = if bootstrap_domains.is_empty() {
        json!({
            "servers": [
                {
                    "tag": "dns-block",
                    "address": "rcode://refused"
                }
            ],
            "final": "dns-block",
            "strategy": dns_strategy
        })
    } else if detour_port.is_some() {
        json!({
            "servers": [
                {
                    "tag": "dns-bootstrap",
                    "address": "https://1.1.1.1/dns-query",
                    "detour": "host-vpn-detour"
                },
                {
                    "tag": "dns-block",
                    "address": "rcode://refused"
                }
            ],
            "rules": [
                {
                    "domain": bootstrap_domains,
                    "server": "dns-bootstrap"
                }
            ],
            "final": "dns-block",
            "strategy": dns_strategy
        })
    } else if let Some(iface) = clean_iface {
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct-dns-bootstrap",
            "bind_interface": iface,
            "connect_timeout": "3s"
        }));
        json!({
            "servers": [
                {
                    "tag": "dns-bootstrap",
                    "address": "udp://223.5.5.5",
                    "detour": "direct-dns-bootstrap"
                },
                {
                    "tag": "dns-bootstrap-backup",
                    "address": "https://223.5.5.5/dns-query",
                    "detour": "direct-dns-bootstrap"
                },
                {
                    "tag": "dns-block",
                    "address": "rcode://refused"
                }
            ],
            "rules": [
                {
                    "domain": bootstrap_domains,
                    "server": "dns-bootstrap"
                }
            ],
            "final": "dns-block",
            "strategy": dns_strategy
        })
    } else {
        outbounds.push(json!({ "type": "direct", "tag": "direct-dns-bootstrap" }));
        json!({
            "servers": [
                {
                    "tag": "dns-bootstrap",
                    "address": "local",
                    "detour": "direct-dns-bootstrap"
                },
                {
                    "tag": "dns-block",
                    "address": "rcode://refused"
                }
            ],
            "rules": [
                {
                    "domain": bootstrap_domains,
                    "server": "dns-bootstrap"
                }
            ],
            "final": "dns-block",
            "strategy": dns_strategy
        })
    };

    Ok(json!({
        "log": {
            "level": "warn",
            "timestamp": false
        },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "block"
        }
    }))
}

fn build_singbox_outbound(node: &NormalizedOutboundNode) -> Result<Value> {
    let mut obj = Map::new();
    obj.insert("tag".into(), json!("proxy-out"));
    obj.insert("server".into(), json!(node.server));
    obj.insert("server_port".into(), json!(node.port));

    match node.protocol {
        OutboundProtocol::Vless => {
            obj.insert("type".into(), json!("vless"));
            obj.insert("uuid".into(), json!(node.uuid.clone().unwrap_or_default()));
            if let Some(ref flow) = node.flow {
                if !flow.is_empty() {
                    obj.insert("flow".into(), json!(flow));
                }
            }
            if node.udp {
                obj.insert("packet_encoding".into(), json!("xudp"));
            }
        }
        OutboundProtocol::Vmess => {
            obj.insert("type".into(), json!("vmess"));
            obj.insert("uuid".into(), json!(node.uuid.clone().unwrap_or_default()));
            obj.insert(
                "security".into(),
                json!(node.method.clone().unwrap_or_else(|| "auto".into())),
            );
            obj.insert("alter_id".into(), json!(node.alter_id));
        }
        OutboundProtocol::Trojan => {
            obj.insert("type".into(), json!("trojan"));
            obj.insert(
                "password".into(),
                json!(node.password.clone().unwrap_or_default()),
            );
        }
        OutboundProtocol::Shadowsocks => {
            obj.insert("type".into(), json!("shadowsocks"));
            obj.insert(
                "method".into(),
                json!(node.method.clone().unwrap_or_default()),
            );
            obj.insert(
                "password".into(),
                json!(node.password.clone().unwrap_or_default()),
            );
            if let Some(ref plugin) = node.plugin {
                if !plugin.is_empty() {
                    obj.insert("plugin".into(), json!(plugin));
                    if let Some(ref opts) = node.plugin_opts {
                        if !opts.is_empty() {
                            obj.insert("plugin_opts".into(), json!(opts));
                        }
                    }
                }
            }
        }
        OutboundProtocol::Hysteria2 => {
            obj.insert("type".into(), json!("hysteria2"));
            obj.insert(
                "password".into(),
                json!(node.password.clone().unwrap_or_default()),
            );
        }
        OutboundProtocol::Tuic => {
            obj.insert("type".into(), json!("tuic"));
            obj.insert("uuid".into(), json!(node.uuid.clone().unwrap_or_default()));
            obj.insert(
                "password".into(),
                json!(node.password.clone().unwrap_or_default()),
            );
            obj.insert("congestion_control".into(), json!("bbr"));
        }
        OutboundProtocol::Socks5 => {
            obj.insert("type".into(), json!("socks"));
            obj.insert("version".into(), json!("5"));
            if let Some(ref u) = node.username {
                if !u.is_empty() {
                    obj.insert("username".into(), json!(u));
                }
            }
            if let Some(ref p) = node.password {
                if !p.is_empty() {
                    obj.insert("password".into(), json!(p));
                }
            }
        }
        OutboundProtocol::Http => {
            obj.insert("type".into(), json!("http"));
            if let Some(ref u) = node.username {
                if !u.is_empty() {
                    obj.insert("username".into(), json!(u));
                }
            }
            if let Some(ref p) = node.password {
                if !p.is_empty() {
                    obj.insert("password".into(), json!(p));
                }
            }
        }
    }

    if let Some(ref tls) = node.tls {
        if tls.enabled || tls.reality.is_some() {
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".into(), json!(true));
            if !tls.server_name.is_empty() {
                tls_obj.insert("server_name".into(), json!(tls.server_name));
            }
            if tls.insecure {
                tls_obj.insert("insecure".into(), json!(true));
            }
            if !tls.alpn.is_empty() {
                tls_obj.insert("alpn".into(), json!(tls.alpn));
            }
            if let Some(ref fp) = tls.fingerprint {
                tls_obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            } else if tls.reality.is_some() {
                tls_obj.insert(
                    "utls".into(),
                    json!({ "enabled": true, "fingerprint": "chrome" }),
                );
            }
            if let Some(ref reality) = tls.reality {
                let mut r = Map::new();
                r.insert("enabled".into(), json!(true));
                r.insert("public_key".into(), json!(reality.public_key));
                if !reality.short_id.is_empty() {
                    r.insert("short_id".into(), json!(reality.short_id));
                }
                tls_obj.insert("reality".into(), Value::Object(r));
            }
            obj.insert("tls".into(), Value::Object(tls_obj));
        }
    }

    if let Some(ref tr) = node.transport {
        match tr.kind.as_str() {
            "ws" => {
                let mut ws = Map::new();
                ws.insert("type".into(), json!("ws"));
                if !tr.path.is_empty() {
                    ws.insert("path".into(), json!(tr.path));
                }
                if !tr.host.is_empty() {
                    ws.insert("headers".into(), json!({ "Host": tr.host }));
                }
                obj.insert("transport".into(), Value::Object(ws));
            }
            "grpc" => {
                let mut g = Map::new();
                g.insert("type".into(), json!("grpc"));
                if !tr.service_name.is_empty() {
                    g.insert("service_name".into(), json!(tr.service_name));
                }
                obj.insert("transport".into(), Value::Object(g));
            }
            "httpupgrade" => {
                let mut u = Map::new();
                u.insert("type".into(), json!("httpupgrade"));
                if !tr.path.is_empty() {
                    u.insert("path".into(), json!(tr.path));
                }
                if !tr.host.is_empty() {
                    u.insert("host".into(), json!(tr.host));
                }
                obj.insert("transport".into(), Value::Object(u));
            }
            "h2" | "http" => {
                let mut h = Map::new();
                h.insert("type".into(), json!("http"));
                if !tr.path.is_empty() {
                    h.insert("path".into(), json!(tr.path));
                }
                if !tr.host.is_empty() {
                    h.insert("host".into(), json!([tr.host]));
                }
                obj.insert("transport".into(), Value::Object(h));
            }
            _ => {}
        }
    }

    Ok(Value::Object(obj))
}

/// Parse one or more nodes from pasted text or subscription response body.
/// Automatically detects JSON, URI share links, Base64 subscriptions, and Clash YAML.
pub fn parse_nodes_from_text(
    raw: &str,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Result<Vec<NormalizedOutboundNode>> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(invalid("导入内容过大（上限 2 MB）"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid("导入内容为空"));
    }

    // 1. JSON manifest (built-in service API or structured export)
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
            let nodes = parse_json_nodes(&value, provider_kind, source_id)?;
            if !nodes.is_empty() {
                return finalize_nodes(nodes);
            }
        }
    }

    // 2. Direct URI lines
    let uri_nodes = parse_uri_lines(trimmed, provider_kind, source_id);
    if !uri_nodes.is_empty() {
        return finalize_nodes(uri_nodes);
    }

    // 3. Base64-encoded subscription body (commonly returned by remote subscription URLs)
    if !trimmed.contains(':') && !trimmed.contains("server:") && trimmed.len() >= 16 {
        if let Some(decoded) = decode_base64_utf8(trimmed) {
            let decoded_uris = parse_uri_lines(&decoded, provider_kind, source_id);
            if !decoded_uris.is_empty() {
                return finalize_nodes(decoded_uris);
            }
            let decoded_yaml = parse_clash_yaml(&decoded, provider_kind, source_id);
            if !decoded_yaml.is_empty() {
                return finalize_nodes(decoded_yaml);
            }
        }
    }

    // 4. Clash / Mihomo YAML (single node block or `proxies:` list)
    let yaml_nodes = parse_clash_yaml(trimmed, provider_kind, source_id);
    if !yaml_nodes.is_empty() {
        return finalize_nodes(yaml_nodes);
    }

    Err(invalid(
        "未能识别有效的节点配置；支持 Clash YAML 节点片段、vless/vmess/trojan/ss/hy2 链接、Base64 订阅或 JSON 节点清单",
    ))
}

fn finalize_nodes(nodes: Vec<NormalizedOutboundNode>) -> Result<Vec<NormalizedOutboundNode>> {
    if nodes.is_empty() {
        return Err(invalid("未解析到任何有效节点"));
    }
    let had_any = !nodes.is_empty();
    let mut real_nodes: Vec<NormalizedOutboundNode> = nodes
        .into_iter()
        .filter(|n| !is_informational_pseudo_node(&n.name))
        .collect();
    if real_nodes.is_empty() && had_any {
        return Err(invalid("订阅内容仅包含流量/公告提示，未发现可用代理节点"));
    }
    if real_nodes.len() > MAX_IMPORT_NODES {
        real_nodes.truncate(MAX_IMPORT_NODES);
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut valid = Vec::with_capacity(real_nodes.len());
    for node in real_nodes {
        node.validate()?;
        if seen_ids.insert(node.id.clone()) {
            valid.push(node);
        }
    }
    Ok(valid)
}

fn parse_json_nodes(
    value: &Value,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Result<Vec<NormalizedOutboundNode>> {
    if let Some(list) = value.as_array() {
        let mut out = Vec::new();
        for item in list {
            if let Some(node) = parse_json_node_item(item, provider_kind, source_id)? {
                out.push(node);
            }
        }
        return Ok(out);
    }
    if let Some(obj) = value.as_object() {
        for key in ["nodes", "proxies", "outbounds"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                let mut out = Vec::new();
                for item in arr {
                    if let Some(node) = parse_json_node_item(item, provider_kind, source_id)? {
                        out.push(node);
                    }
                }
                if !out.is_empty() {
                    return Ok(out);
                }
            }
        }
        if let Some(node) = parse_json_node_item(value, provider_kind, source_id)? {
            return Ok(vec![node]);
        }
    }
    Ok(Vec::new())
}

fn parse_json_node_item(
    item: &Value,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Result<Option<NormalizedOutboundNode>> {
    if let Some(uri) = item.as_str() {
        let parsed = parse_uri_lines(uri, provider_kind, source_id);
        return Ok(parsed.into_iter().next());
    }
    // Already NormalizedOutboundNode JSON
    if let Ok(mut node) = serde_json::from_value::<NormalizedOutboundNode>(item.clone()) {
        node.provider_kind = provider_kind;
        if source_id.is_some() {
            node.source_id = source_id.map(str::to_owned);
        }
        return Ok(Some(node));
    }
    // Clash-style or sing-box outbound JSON object
    if let Some(obj) = item.as_object() {
        let mut flat = BTreeMap::new();
        let mut nested = BTreeMap::new();
        for (k, v) in obj {
            match v {
                Value::String(s) => {
                    flat.insert(k.to_ascii_lowercase(), s.clone());
                }
                Value::Number(n) => {
                    flat.insert(k.to_ascii_lowercase(), n.to_string());
                }
                Value::Bool(b) => {
                    flat.insert(k.to_ascii_lowercase(), b.to_string());
                }
                Value::Object(sub) => {
                    let mut sub_map = BTreeMap::new();
                    for (sk, sv) in sub {
                        match sv {
                            Value::String(s) => {
                                sub_map.insert(sk.to_ascii_lowercase(), s.clone());
                            }
                            Value::Number(n) => {
                                sub_map.insert(sk.to_ascii_lowercase(), n.to_string());
                            }
                            Value::Bool(b) => {
                                sub_map.insert(sk.to_ascii_lowercase(), b.to_string());
                            }
                            Value::Object(deep) => {
                                for (dk, dv) in deep {
                                    if let Some(ds) = dv.as_str() {
                                        sub_map.insert(format!("{}.{}", sk.to_ascii_lowercase(), dk.to_ascii_lowercase()), ds.to_string());
                                    } else if let Some(db) = dv.as_bool() {
                                        sub_map.insert(format!("{}.{}", sk.to_ascii_lowercase(), dk.to_ascii_lowercase()), db.to_string());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    nested.insert(k.to_ascii_lowercase(), sub_map);
                }
                _ => {}
            }
        }
        return Ok(build_node_from_clash_maps(&flat, &nested, provider_kind, source_id));
    }
    Ok(None)
}

fn parse_uri_lines(
    text: &str,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Vec<NormalizedOutboundNode> {
    let mut nodes = Vec::new();
    for line in text.lines() {
        let token = line.trim();
        if token.is_empty() || token.starts_with('#') {
            continue;
        }
        if let Some(node) = parse_single_uri(token, provider_kind, source_id) {
            nodes.push(node);
        }
    }
    nodes
}

fn parse_single_uri(
    uri: &str,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Option<NormalizedOutboundNode> {
    if let Some(rest) = uri.strip_prefix("vmess://") {
        return parse_vmess_uri(rest, provider_kind, source_id);
    }
    if let Some(rest) = uri.strip_prefix("ss://") {
        return parse_ss_uri(rest, provider_kind, source_id);
    }
    let parsed = Url::parse(uri).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str()?.trim_matches(['[', ']']).to_string();
    let port = parsed.port().or_else(|| match scheme.as_str() {
        "https" | "vless" | "trojan" | "hysteria2" | "hy2" | "tuic" => Some(443),
        "http" => Some(80),
        "socks5" | "socks" => Some(1080),
        _ => None,
    })?;
    let query: BTreeMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}:{}", scheme.to_ascii_uppercase(), mask_server(&host, port)));

    match scheme.as_str() {
        "vless" => {
            let uuid = percent_decode(parsed.username());
            if uuid.is_empty() {
                return None;
            }
            let flow = query
                .get("flow")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let security = query.get("security").map(|s| s.to_ascii_lowercase());
            let sni = query
                .get("sni")
                .or_else(|| query.get("servername"))
                .cloned()
                .unwrap_or_default();
            let fp = query
                .get("fp")
                .or_else(|| query.get("client-fingerprint"))
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let pbk = query.get("pbk").or_else(|| query.get("public-key")).cloned();
            let sid = query
                .get("sid")
                .or_else(|| query.get("short-id"))
                .cloned()
                .unwrap_or_default();
            let insecure = matches!(
                query.get("allowinsecure").or_else(|| query.get("insecure")).map(String::as_str),
                Some("1" | "true")
            );
            let reality = pbk.filter(|v| !v.is_empty()).map(|public_key| RealityConfig {
                public_key,
                short_id: sid,
            });
            let tls_enabled = matches!(security.as_deref(), Some("tls" | "reality")) || reality.is_some();
            let tls = tls_enabled.then(|| TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                alpn: split_csv(query.get("alpn")),
                fingerprint: fp,
                reality,
            });
            let transport = parse_uri_transport(&query);
            let id = make_node_id(OutboundProtocol::Vless, &host, port, &name, &uuid);
            Some(NormalizedOutboundNode {
                id,
                name,
                provider_kind,
                source_id: source_id.map(str::to_owned),
                protocol: OutboundProtocol::Vless,
                server: host,
                port,
                uuid: Some(uuid),
                password: None,
                username: None,
                method: None,
                alter_id: 0,
                flow,
                udp: true,
                tls,
                transport,
                plugin: None,
                plugin_opts: None,
                protocol_note: None,
            })
        }
        "trojan" => {
            let password = percent_decode(parsed.username());
            if password.is_empty() {
                return None;
            }
            let sni = query
                .get("sni")
                .or_else(|| query.get("peer"))
                .cloned()
                .unwrap_or_else(|| host.clone());
            let fp = query
                .get("fp")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let insecure = matches!(
                query.get("allowinsecure").or_else(|| query.get("insecure")).map(String::as_str),
                Some("1" | "true")
            );
            let id = make_node_id(OutboundProtocol::Trojan, &host, port, &name, &password);
            Some(NormalizedOutboundNode {
                id,
                name,
                provider_kind,
                source_id: source_id.map(str::to_owned),
                protocol: OutboundProtocol::Trojan,
                server: host,
                port,
                uuid: None,
                password: Some(password),
                username: None,
                method: None,
                alter_id: 0,
                flow: None,
                udp: true,
                tls: Some(TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    alpn: split_csv(query.get("alpn")),
                    fingerprint: fp,
                    reality: None,
                }),
                transport: parse_uri_transport(&query),
                plugin: None,
                plugin_opts: None,
                protocol_note: None,
            })
        }
        "hysteria2" | "hy2" => {
            let password = percent_decode(parsed.username());
            if password.is_empty() {
                return None;
            }
            let sni = query
                .get("sni")
                .cloned()
                .unwrap_or_else(|| host.clone());
            let insecure = matches!(
                query.get("insecure").map(String::as_str),
                Some("1" | "true")
            );
            let id = make_node_id(OutboundProtocol::Hysteria2, &host, port, &name, &password);
            Some(NormalizedOutboundNode {
                id,
                name,
                provider_kind,
                source_id: source_id.map(str::to_owned),
                protocol: OutboundProtocol::Hysteria2,
                server: host,
                port,
                uuid: None,
                password: Some(password),
                username: None,
                method: None,
                alter_id: 0,
                flow: None,
                udp: true,
                tls: Some(TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    alpn: split_csv(query.get("alpn")),
                    fingerprint: None,
                    reality: None,
                }),
                transport: None,
                plugin: None,
                plugin_opts: None,
                protocol_note: None,
            })
        }
        "tuic" => {
            let uuid = percent_decode(parsed.username());
            let password = parsed.password().map(percent_decode).unwrap_or_default();
            if uuid.is_empty() || password.is_empty() {
                return None;
            }
            let sni = query.get("sni").cloned().unwrap_or_else(|| host.clone());
            let insecure = matches!(
                query.get("allow_insecure").or_else(|| query.get("insecure")).map(String::as_str),
                Some("1" | "true")
            );
            let id = make_node_id(OutboundProtocol::Tuic, &host, port, &name, &uuid);
            Some(NormalizedOutboundNode {
                id,
                name,
                provider_kind,
                source_id: source_id.map(str::to_owned),
                protocol: OutboundProtocol::Tuic,
                server: host,
                port,
                uuid: Some(uuid),
                password: Some(password),
                username: None,
                method: None,
                alter_id: 0,
                flow: None,
                udp: true,
                tls: Some(TlsConfig {
                    enabled: true,
                    server_name: sni,
                    insecure,
                    alpn: {
                        let a = split_csv(query.get("alpn"));
                        if a.is_empty() { vec!["h3".into()] } else { a }
                    },
                    fingerprint: None,
                    reality: None,
                }),
                transport: None,
                plugin: None,
                plugin_opts: None,
                protocol_note: None,
            })
        }
        "socks5" | "socks" | "http" | "https" => {
            let protocol = if scheme.starts_with("socks") {
                OutboundProtocol::Socks5
            } else {
                OutboundProtocol::Http
            };
            let username = (!parsed.username().is_empty()).then(|| percent_decode(parsed.username()));
            let password = parsed.password().map(percent_decode);
            let tls = (scheme == "https").then(|| TlsConfig {
                enabled: true,
                server_name: host.clone(),
                ..TlsConfig::default()
            });
            let id = make_node_id(
                protocol,
                &host,
                port,
                &name,
                username.as_deref().unwrap_or(""),
            );
            Some(NormalizedOutboundNode {
                id,
                name,
                provider_kind,
                source_id: source_id.map(str::to_owned),
                protocol,
                server: host,
                port,
                uuid: None,
                password,
                username,
                method: None,
                alter_id: 0,
                flow: None,
                udp: protocol == OutboundProtocol::Socks5,
                tls,
                transport: None,
                plugin: None,
                plugin_opts: None,
                protocol_note: None,
            })
        }
        _ => None,
    }
}

fn parse_vmess_uri(
    payload: &str,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Option<NormalizedOutboundNode> {
    let decoded = decode_base64_utf8(payload.trim())?;
    let v: Value = serde_json::from_str(&decoded).ok()?;
    let obj = v.as_object()?;
    let server = obj.get("add")?.as_str()?.trim().to_string();
    let port: u16 = match obj.get("port")? {
        Value::Number(n) => n.as_u64()?.try_into().ok()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    let uuid = obj.get("id")?.as_str()?.trim().to_string();
    let name = obj
        .get("ps")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("VMess {}", mask_server(&server, port)));
    let alter_id: u16 = match obj.get("aid") {
        Some(Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let method = obj
        .get("scy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_string();
    let tls_enabled = obj
        .get("tls")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("tls"));
    let sni = obj
        .get("sni")
        .or_else(|| obj.get("host"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let fp = obj
        .get("fp")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let net = obj
        .get("net")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let path = obj
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let host = obj
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let transport = if net != "tcp" && !net.is_empty() {
        Some(TransportConfig {
            kind: net.clone(),
            path: if net == "grpc" { String::new() } else { path.clone() },
            host,
            service_name: if net == "grpc" { path } else { String::new() },
        })
    } else {
        None
    };
    let id = make_node_id(OutboundProtocol::Vmess, &server, port, &name, &uuid);
    Some(NormalizedOutboundNode {
        id,
        name,
        provider_kind,
        source_id: source_id.map(str::to_owned),
        protocol: OutboundProtocol::Vmess,
        server,
        port,
        uuid: Some(uuid),
        password: None,
        username: None,
        method: Some(method),
        alter_id,
        flow: None,
        udp: true,
        tls: tls_enabled.then(|| TlsConfig {
            enabled: true,
            server_name: sni,
            insecure: false,
            alpn: Vec::new(),
            fingerprint: fp,
            reality: None,
        }),
        transport,
        plugin: None,
        plugin_opts: None,
        protocol_note: None,
    })
}

fn parse_ss_sip003_plugin(raw_decoded: &str) -> Result<(Option<String>, Option<String>)> {
    let trimmed = raw_decoded.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }
    let (raw_name, raw_opts) = match trimmed.split_once(';') {
        Some((n, o)) => (n.trim(), Some(o.trim())),
        None => (trimmed, None),
    };
    match raw_name.to_ascii_lowercase().as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => {
            let opts = match raw_opts.filter(|s| !s.is_empty()) {
                Some(o) => {
                    let mut mode: Option<String> = None;
                    let mut host: Option<String> = None;
                    let mut extras: Vec<String> = Vec::new();
                    for part in o.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = part.split_once('=') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim();
                            match kl.as_str() {
                                "obfs" | "mode" => {
                                    let ml = vt.to_ascii_lowercase();
                                    if matches!(ml.as_str(), "http" | "tls") {
                                        mode = Some(ml);
                                    }
                                }
                                "obfs-host" | "host" => {
                                    if !vt.is_empty() {
                                        host = Some(vt.to_string());
                                    }
                                }
                                _ => extras.push(format!("{kl}={vt}")),
                            }
                        } else {
                            extras.push(part.to_string());
                        }
                    }
                    let final_mode = mode.unwrap_or_else(|| "http".into());
                    let mut parts = vec![format!("obfs={final_mode}")];
                    if let Some(h) = host {
                        parts.push(format!("obfs-host={h}"));
                    }
                    parts.extend(extras);
                    Some(parts.join(";"))
                }
                None => Some("obfs=http".into()),
            };
            Ok((Some("obfs-local".into()), opts))
        }
        "v2ray-plugin" => {
            let opts = raw_opts
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Ok((Some("v2ray-plugin".into()), opts))
        }
        other => Err(invalid(format!("不支持的 Shadowsocks 插件：{other}"))),
    }
}

fn build_clash_ss_plugin(
    flat: &BTreeMap<String, String>,
    nested: &BTreeMap<String, BTreeMap<String, String>>,
) -> std::result::Result<(Option<String>, Option<String>), ()> {
    let Some(raw_plugin) = flat.get("plugin").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    // If `plugin` itself is a semicolon SIP003 string (e.g. JSON import), delegate directly.
    if raw_plugin.contains(';') {
        return parse_ss_sip003_plugin(raw_plugin).map_err(|_| ());
    }
    let opts_map = nested
        .get("plugin-opts")
        .or_else(|| nested.get("plugin_opts"));
    let flat_opts = flat
        .get("plugin_opts")
        .or_else(|| flat.get("plugin-opts"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    match raw_plugin.to_ascii_lowercase().as_str() {
        "obfs" | "obfs-local" | "simple-obfs" => {
            let plugin_opts = if let Some(opts) = opts_map {
                let mode = opts
                    .get("mode")
                    .or_else(|| opts.get("obfs"))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|m| matches!(m.as_str(), "http" | "tls"))
                    .unwrap_or_else(|| "http".into());
                let host = opts
                    .get("host")
                    .or_else(|| opts.get("obfs-host"))
                    .map(|s| s.trim())
                    .unwrap_or("");
                if host.is_empty() {
                    Some(format!("obfs={mode}"))
                } else {
                    Some(format!("obfs={mode};obfs-host={host}"))
                }
            } else if let Some(raw_opts) = flat_opts {
                parse_ss_sip003_plugin(&format!("obfs-local;{raw_opts}"))
                    .map_err(|_| ())?
                    .1
            } else {
                Some("obfs=http".into())
            };
            Ok((Some("obfs-local".into()), plugin_opts))
        }
        "v2ray-plugin" => {
            let plugin_opts = if let Some(opts) = opts_map {
                let mut parts = Vec::new();
                let mode = opts
                    .get("mode")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "websocket".into());
                parts.push(format!("mode={mode}"));
                if opts.get("tls").is_some_and(|v| parse_yaml_bool(v)) {
                    parts.push("tls".into());
                }
                if let Some(host) = opts.get("host").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    parts.push(format!("host={host}"));
                }
                if let Some(path) = opts.get("path").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    parts.push(format!("path={path}"));
                }
                if let Some(mux) = opts.get("mux") {
                    if !parse_yaml_bool(mux) {
                        parts.push("mux=0".into());
                    }
                }
                (!parts.is_empty()).then(|| parts.join(";"))
            } else {
                flat_opts.map(str::to_owned)
            };
            Ok((Some("v2ray-plugin".into()), plugin_opts))
        }
        _ => Err(()),
    }
}

fn parse_ss_uri(
    rest: &str,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Option<NormalizedOutboundNode> {
    let (main, fragment) = match rest.split_once('#') {
        Some((l, r)) => (l, Some(percent_decode(r))),
        None => (rest, None),
    };
    let (main, query_raw) = match main.split_once('?') {
        Some((l, q)) => (l, Some(q)),
        None => (main, None),
    };
    let (plugin, plugin_opts) = if let Some(q) = query_raw {
        let mut raw_plugin_val = None;
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim().eq_ignore_ascii_case("plugin") {
                    raw_plugin_val = Some(percent_decode(v));
                    break;
                }
            }
        }
        match raw_plugin_val {
            Some(decoded) => parse_ss_sip003_plugin(&decoded).ok()?,
            None => (None, None),
        }
    } else {
        (None, None)
    };
    let (userinfo_raw, hostport) = if let Some((l, r)) = main.rsplit_once('@') {
        let userinfo = decode_base64_utf8(l).unwrap_or_else(|| percent_decode(l));
        (userinfo, r.to_string())
    } else {
        let decoded = decode_base64_utf8(main)?;
        let (l, r) = decoded.rsplit_once('@')?;
        (l.to_string(), r.to_string())
    };
    let (method, password) = userinfo_raw.split_once(':')?;
    let (server, port_str) = split_host_port(&hostport)?;
    let port: u16 = port_str.parse().ok()?;
    let name = fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SS {}", mask_server(&server, port)));
    let id = make_node_id(OutboundProtocol::Shadowsocks, &server, port, &name, password);
    Some(NormalizedOutboundNode {
        id,
        name,
        provider_kind,
        source_id: source_id.map(str::to_owned),
        protocol: OutboundProtocol::Shadowsocks,
        server,
        port,
        uuid: None,
        password: Some(password.to_string()),
        username: None,
        method: Some(method.to_string()),
        alter_id: 0,
        flow: None,
        udp: true,
        tls: None,
        transport: None,
        plugin,
        plugin_opts,
        protocol_note: None,
    })
}

fn parse_uri_transport(query: &BTreeMap<String, String>) -> Option<TransportConfig> {
    let kind = query
        .get("type")
        .or_else(|| query.get("network"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if kind.is_empty() || kind == "tcp" || kind == "none" {
        return None;
    }
    Some(TransportConfig {
        kind,
        path: query.get("path").cloned().unwrap_or_default(),
        host: query.get("host").cloned().unwrap_or_default(),
        service_name: query
            .get("servicename")
            .or_else(|| query.get("service-name"))
            .cloned()
            .unwrap_or_default(),
    })
}

fn insert_flow_nested_map(
    cur_nested: &mut BTreeMap<String, BTreeMap<String, String>>,
    key: String,
    sub_flat: BTreeMap<String, String>,
    sub_nested: BTreeMap<String, BTreeMap<String, String>>,
) {
    let entry = cur_nested.entry(key).or_default();
    for (sk, sv) in sub_flat {
        entry.insert(sk, sv);
    }
    for (nk, nmap) in sub_nested {
        for (sk, sv) in nmap {
            entry.insert(format!("{nk}.{sk}"), sv);
        }
    }
}

/// Parse Clash / Mihomo YAML either as a full subscription (`proxies:`) or as a
/// standalone pasted single-node block (even with an optional decorative header line).
fn parse_clash_yaml(
    text: &str,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Vec<NormalizedOutboundNode> {
    let mut blocks: Vec<(BTreeMap<String, String>, BTreeMap<String, BTreeMap<String, String>>)> =
        Vec::new();
    let lines: Vec<&str> = text.lines().collect();

    // Check if there is an explicit `proxies:` top-level section.
    let start_idx = lines
        .iter()
        .position(|line| {
            let stripped = strip_yaml_comment(line).trim();
            stripped == "proxies:"
        })
        .map(|idx| idx + 1);

    if let Some(start) = start_idx {
        let mut cur_flat: BTreeMap<String, String> = BTreeMap::new();
        let mut cur_nested: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut active_nested: Option<String> = None;
        let mut item_indent: Option<usize> = None;

        for raw_line in &lines[start..] {
            let cleaned = strip_yaml_comment(raw_line);
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.chars().take_while(|c| *c == ' ').count();
            // Next top-level section ends `proxies:`
            if indent == 0 && !trimmed.starts_with('-') && trimmed.ends_with(':') {
                break;
            }
            if let Some(after_dash) = trimmed.strip_prefix('-') {
                let after = after_dash.trim();
                if item_indent.is_none() || indent <= item_indent.unwrap_or(usize::MAX) {
                    if !cur_flat.is_empty() {
                        blocks.push((
                            std::mem::take(&mut cur_flat),
                            std::mem::take(&mut cur_nested),
                        ));
                    }
                    active_nested = None;
                    item_indent = Some(indent);
                    if after.starts_with('{') && after.ends_with('}') {
                        if let Some((f, n)) = parse_flow_yaml_map(after) {
                            blocks.push((f, n));
                        }
                        continue;
                    }
                    if let Some((k, v)) = split_yaml_kv(after) {
                        if v.is_empty() {
                            active_nested = Some(k);
                        } else if v.starts_with('{') && v.ends_with('}') {
                            if let Some((sf, sn)) = parse_flow_yaml_map(&v) {
                                insert_flow_nested_map(&mut cur_nested, k, sf, sn);
                            }
                        } else {
                            cur_flat.insert(k, v);
                        }
                    }
                    continue;
                }
            }
            if let Some((k, v)) = split_yaml_kv(trimmed) {
                let base_indent = item_indent.unwrap_or(0) + 2;
                if indent > base_indent {
                    if let Some(ref parent) = active_nested {
                        if v.starts_with('{') && v.ends_with('}') {
                            if let Some((sf, _)) = parse_flow_yaml_map(&v) {
                                let entry = cur_nested.entry(parent.clone()).or_default();
                                for (sk, sv) in sf {
                                    entry.insert(format!("{k}.{sk}"), sv);
                                }
                            }
                        } else {
                            cur_nested.entry(parent.clone()).or_default().insert(k, v);
                        }
                        continue;
                    }
                }
                if v.is_empty() {
                    active_nested = Some(k);
                } else if v.starts_with('{') && v.ends_with('}') {
                    active_nested = None;
                    if let Some((sf, sn)) = parse_flow_yaml_map(&v) {
                        insert_flow_nested_map(&mut cur_nested, k, sf, sn);
                    }
                } else {
                    active_nested = None;
                    cur_flat.insert(k, v);
                }
            }
        }
        if !cur_flat.is_empty() {
            blocks.push((cur_flat, cur_nested));
        }
    } else {
        // Standalone pasted single-node YAML snippet (with optional leading title line
        // or optional leading `- `).
        let mut cur_flat: BTreeMap<String, String> = BTreeMap::new();
        let mut cur_nested: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut active_nested: Option<String> = None;
        let mut base_indent: Option<usize> = None;

        for raw_line in &lines {
            let cleaned = strip_yaml_comment(raw_line);
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Some((f, n)) = parse_flow_yaml_map(trimmed) {
                    blocks.push((f, n));
                }
                continue;
            }
            let indent = raw_line.chars().take_while(|c| *c == ' ').count();
            let effective = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            let Some((k, v)) = split_yaml_kv(effective) else {
                // Ignore decorative title lines like `普通共享｜🇬🇧 ...` that contain no YAML key.
                continue;
            };
            if base_indent.is_none() {
                base_indent = Some(indent);
            }
            let root_indent = base_indent.unwrap_or(0);
            if indent > root_indent {
                if let Some(ref parent) = active_nested {
                    if v.starts_with('{') && v.ends_with('}') {
                        if let Some((sf, _)) = parse_flow_yaml_map(&v) {
                            let entry = cur_nested.entry(parent.clone()).or_default();
                            for (sk, sv) in sf {
                                entry.insert(format!("{k}.{sk}"), sv);
                            }
                        }
                    } else {
                        cur_nested.entry(parent.clone()).or_default().insert(k, v);
                    }
                    continue;
                }
            }
            if v.is_empty() {
                active_nested = Some(k);
            } else if v.starts_with('{') && v.ends_with('}') {
                active_nested = None;
                if let Some((sf, sn)) = parse_flow_yaml_map(&v) {
                    insert_flow_nested_map(&mut cur_nested, k, sf, sn);
                }
            } else {
                active_nested = None;
                cur_flat.insert(k, v);
            }
        }
        if !cur_flat.is_empty() {
            blocks.push((cur_flat, cur_nested));
        }
    }

    blocks
        .into_iter()
        .filter_map(|(flat, nested)| {
            build_node_from_clash_maps(&flat, &nested, provider_kind, source_id)
        })
        .collect()
}

fn build_node_from_clash_maps(
    flat: &BTreeMap<String, String>,
    nested: &BTreeMap<String, BTreeMap<String, String>>,
    provider_kind: ManagedVpnProviderKind,
    source_id: Option<&str>,
) -> Option<NormalizedOutboundNode> {
    let server = flat.get("server")?.trim().to_string();
    let port: u16 = flat
        .get("port")
        .or_else(|| flat.get("server_port"))?
        .trim()
        .parse()
        .ok()?;
    let raw_type = flat
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let flow = flat
        .get("flow")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let reality_opts = nested
        .get("reality-opts")
        .or_else(|| nested.get("reality_opts"))
        .or_else(|| nested.get("reality"));
    let reality_pbk = reality_opts
        .and_then(|m| m.get("public-key").or_else(|| m.get("public_key")))
        .or_else(|| {
            nested
                .get("tls")
                .and_then(|m| m.get("reality.public_key").or_else(|| m.get("reality.public-key")))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reality_sid = reality_opts
        .and_then(|m| m.get("short-id").or_else(|| m.get("short_id")))
        .or_else(|| {
            nested
                .get("tls")
                .and_then(|m| m.get("reality.short_id").or_else(|| m.get("reality.short-id")))
        })
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let reality = reality_pbk.map(|public_key| RealityConfig {
        public_key,
        short_id: reality_sid,
    });

    let mut protocol_note = None;
    let protocol = match raw_type.as_str() {
        "vless" => OutboundProtocol::Vless,
        "vmess" => {
            // Clash / Mihomo provider exports frequently tag VLESS Reality nodes as
            // `type: vmess` while carrying `flow: xtls-rprx-*` and `reality-opts`.
            let looks_like_vless_reality = reality.is_some()
                || flow
                    .as_deref()
                    .is_some_and(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-"));
            if looks_like_vless_reality {
                protocol_note = Some("已自动识别为 VLESS Reality（原配置标注 type: vmess）".into());
                OutboundProtocol::Vless
            } else {
                OutboundProtocol::Vmess
            }
        }
        "trojan" => OutboundProtocol::Trojan,
        "ss" | "shadowsocks" => OutboundProtocol::Shadowsocks,
        "hysteria2" | "hy2" => OutboundProtocol::Hysteria2,
        "tuic" => OutboundProtocol::Tuic,
        "socks5" | "socks" => OutboundProtocol::Socks5,
        "http" => OutboundProtocol::Http,
        "" if reality.is_some() => OutboundProtocol::Vless,
        _ => return None,
    };

    let name = flat
        .get("name")
        .or_else(|| flat.get("tag"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} {}", protocol.label(), mask_server(&server, port)));

    let uuid = flat
        .get("uuid")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let password = flat
        .get("password")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let username = flat
        .get("username")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let method = flat
        .get("cipher")
        .or_else(|| flat.get("method"))
        .or_else(|| flat.get("security"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let alter_id = flat
        .get("alterid")
        .or_else(|| flat.get("alter_id"))
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(0);
    let udp = flat
        .get("udp")
        .map(|s| parse_yaml_bool(s))
        .unwrap_or(true);

    let tls_flag = flat
        .get("tls")
        .map(|s| parse_yaml_bool(s))
        .or_else(|| nested.get("tls").and_then(|m| m.get("enabled")).map(|s| parse_yaml_bool(s)))
        .unwrap_or(matches!(
            protocol,
            OutboundProtocol::Trojan | OutboundProtocol::Hysteria2 | OutboundProtocol::Tuic
        ));
    let server_name = flat
        .get("servername")
        .or_else(|| flat.get("sni"))
        .or_else(|| nested.get("tls").and_then(|m| m.get("server_name")))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let insecure = flat
        .get("skip-cert-verify")
        .or_else(|| flat.get("insecure"))
        .or_else(|| nested.get("tls").and_then(|m| m.get("insecure")))
        .map(|s| parse_yaml_bool(s))
        .unwrap_or(false);
    let fingerprint = flat
        .get("client-fingerprint")
        .or_else(|| flat.get("fingerprint"))
        .or_else(|| nested.get("tls").and_then(|m| m.get("utls.fingerprint")))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let tls = (tls_flag || reality.is_some()).then(|| TlsConfig {
        enabled: true,
        server_name,
        insecure,
        alpn: Vec::new(),
        fingerprint,
        reality,
    });

    let network = flat
        .get("network")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let transport = match network.as_str() {
        "ws" => {
            let ws = nested.get("ws-opts");
            Some(TransportConfig {
                kind: "ws".into(),
                path: ws.and_then(|m| m.get("path")).cloned().unwrap_or_default(),
                host: ws
                    .and_then(|m| m.get("headers.host").or_else(|| m.get("host")))
                    .cloned()
                    .unwrap_or_default(),
                service_name: String::new(),
            })
        }
        "grpc" => {
            let grpc = nested.get("grpc-opts");
            Some(TransportConfig {
                kind: "grpc".into(),
                path: String::new(),
                host: String::new(),
                service_name: grpc
                    .and_then(|m| m.get("grpc-service-name").or_else(|| m.get("service_name")))
                    .cloned()
                    .unwrap_or_default(),
            })
        }
        "httpupgrade" | "h2" | "http" => Some(TransportConfig {
            kind: network,
            path: flat.get("path").cloned().unwrap_or_default(),
            host: flat.get("host").cloned().unwrap_or_default(),
            service_name: String::new(),
        }),
        _ => None,
    };

    let (plugin, plugin_opts) = if protocol == OutboundProtocol::Shadowsocks {
        build_clash_ss_plugin(flat, nested).ok()?
    } else {
        (None, None)
    };

    let secret_seed = uuid
        .as_deref()
        .or(password.as_deref())
        .or(username.as_deref())
        .unwrap_or("");
    let id = make_node_id(protocol, &server, port, &name, secret_seed);

    Some(NormalizedOutboundNode {
        id,
        name,
        provider_kind,
        source_id: source_id.map(str::to_owned),
        protocol,
        server,
        port,
        uuid,
        password,
        username,
        method,
        alter_id,
        flow,
        udp,
        tls,
        transport,
        plugin,
        plugin_opts,
        protocol_note,
    })
}

fn parse_flow_yaml_map(
    raw: &str,
) -> Option<(BTreeMap<String, String>, BTreeMap<String, BTreeMap<String, String>>)> {
    let inner = raw.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
    let mut flat = BTreeMap::new();
    let mut nested = BTreeMap::new();
    for part in split_top_level_commas(inner) {
        let Some((k, v)) = split_yaml_kv(part.trim()) else {
            continue;
        };
        if v.starts_with('{') && v.ends_with('}') {
            if let Some((sub, sub_nested)) = parse_flow_yaml_map(&v) {
                let mut merged = sub;
                for (nk, nmap) in sub_nested {
                    for (sk, sv) in nmap {
                        merged.insert(format!("{nk}.{sk}"), sv);
                    }
                }
                nested.insert(k, merged);
            }
        } else {
            flat.insert(k, v);
        }
    }
    (!flat.is_empty() || !nested.is_empty()).then_some((flat, nested))
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                '{' | '[' => depth += 1,
                '}' | ']' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    if start <= s.len() {
        out.push(&s[start..]);
    }
    out
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev_space = true;
    for (i, ch) in line.char_indices() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                prev_space = false;
            }
            Some(_) => prev_space = false,
            None => {
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    prev_space = false;
                } else if ch == '#' && prev_space {
                    return &line[..i];
                } else {
                    prev_space = ch.is_whitespace();
                }
            }
        }
    }
    line
}

fn split_yaml_kv(line: &str) -> Option<(String, String)> {
    let idx = line.find(':')?;
    let key = line[..idx].trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return None;
    }
    let val_raw = line[idx + 1..].trim();
    let val = unquote_yaml(val_raw);
    Some((key.to_ascii_lowercase(), val))
}

fn unquote_yaml(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        decode_yaml_unicode_escapes(&trimmed[1..trimmed.len() - 1])
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        decode_yaml_unicode_escapes(&trimmed[1..trimmed.len() - 1].replace("''", "'"))
    } else {
        decode_yaml_unicode_escapes(trimmed)
    }
}

/// Decodes YAML double-quoted escapes (`\UXXXXXXXX`, `\uXXXX`, `\xXX`, `\"`, `\\`, `\n`, `\t`)
/// and normalizes already-stored node names containing literal `\U0001F1ED` sequences.
pub fn normalize_node_display_name(raw: &str) -> String {
    decode_yaml_unicode_escapes(raw).trim().to_string()
}

fn decode_yaml_unicode_escapes(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'U' if i + 9 < chars.len() => {
                    let hex: String = chars[i + 2..i + 10].iter().collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i += 10;
                            continue;
                        }
                    }
                }
                'u' if i + 5 < chars.len() => {
                    let hex: String = chars[i + 2..i + 6].iter().collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                'x' if i + 3 < chars.len() => {
                    let hex: String = chars[i + 2..i + 4].iter().collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i += 4;
                            continue;
                        }
                    }
                }
                'n' => {
                    out.push(' ');
                    i += 2;
                    continue;
                }
                'r' => {
                    i += 2;
                    continue;
                }
                't' => {
                    out.push(' ');
                    i += 2;
                    continue;
                }
                '"' | '\\' | '/' => {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn parse_yaml_bool(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
}

fn split_csv(raw: Option<&String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn split_host_port(hp: &str) -> Option<(String, &str)> {
    if let Some(rest) = hp.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        Some((host.to_string(), port))
    } else {
        let (host, port) = hp.rsplit_once(':')?;
        Some((host.to_string(), port))
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Self-contained RFC 4648 base64 / base64url decoder (tolerant of whitespace and omitted padding).
fn decode_base64_utf8(input: &str) -> Option<String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4 + 2);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in cleaned {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_yaml_vmess_with_reality_and_vision_auto_normalizes_to_vless_reality() {
        let yaml = r#"
示例共享｜🇬🇧 UK Test Reality

name: 示例共享｜🇬🇧 UK Test Reality
type: vmess  # Clash metadata; actually VLESS Reality
server: 203.0.113.10
port: 443
uuid: 00000000-0000-4000-8000-000000000001
alterId: 0
cipher: auto
udp: true
flow: xtls-rprx-vision
tls: true
servername: www.example.com        # SNI
reality-opts:
  public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
  short-id: 0123456789abcdef
client-fingerprint: chrome
skip-cert-verify: false
encryption: none
"#;
        let nodes =
            parse_nodes_from_text(yaml, ManagedVpnProviderKind::Custom, Some("manual")).unwrap();
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.protocol, OutboundProtocol::Vless);
        assert_eq!(node.server, "203.0.113.10");
        assert_eq!(node.port, 443);
        assert_eq!(node.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(node.protocol_note.as_deref().unwrap().contains("VLESS Reality"));
        let tls = node.tls.as_ref().unwrap();
        assert!(tls.enabled);
        assert_eq!(tls.server_name, "www.example.com");
        assert_eq!(tls.fingerprint.as_deref(), Some("chrome"));
        let reality = tls.reality.as_ref().unwrap();
        assert_eq!(reality.public_key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(reality.short_id, "0123456789abcdef");

        let compiled = compile_singbox_config(node, 18999).unwrap();
        assert_eq!(compiled["inbounds"][0]["type"], "mixed");
        assert_eq!(compiled["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(compiled["inbounds"][0]["listen_port"], 18999);
        assert_eq!(compiled["inbounds"][0]["set_system_proxy"], false);
        assert_eq!(compiled["outbounds"][0]["type"], "vless");
        assert_eq!(compiled["outbounds"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(compiled["outbounds"][0]["tls"]["reality"]["enabled"], true);
        assert_eq!(compiled["outbounds"][0]["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(compiled["route"]["final"], "block");
        // IP literal server requires zero direct outbound and zero bind_interface.
        let text = compiled.to_string();
        assert!(!text.contains("\"tun\""));
        assert!(!text.contains("bind_interface"));
        assert!(!text.contains("\"direct\""));

        let summary = node.redacted_summary(None);
        let summary_json = serde_json::to_string(&summary).unwrap();
        assert_eq!(summary.server_masked, "203.0.*.*:443");
        assert!(!summary_json.contains("00000000-0000-4000-8000-000000000001"));
        assert!(!summary_json.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!summary_json.contains("0123456789abcdef"));
    }

    #[test]
    fn parses_vless_trojan_hy2_and_clash_proxies_list() {
        let uris = "\
vless://00000000-0000-4000-8000-000000000002@198.51.100.20:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.org&fp=chrome&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&sid=abcdef01#US%20Reality
trojan://test-secret-pw@edge.example.com:443?sni=edge.example.com#JP%20Trojan
hysteria2://hy2-secret-pw@198.51.100.21:8443?sni=hy2.example.com#SG%20HY2
";
        let nodes =
            parse_nodes_from_text(uris, ManagedVpnProviderKind::BuiltinService, Some("svc-1"))
                .unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].protocol, OutboundProtocol::Vless);
        assert_eq!(nodes[0].name, "US Reality");
        assert_eq!(nodes[1].protocol, OutboundProtocol::Trojan);
        assert_eq!(nodes[2].protocol, OutboundProtocol::Hysteria2);

        // Domain server gets a dedicated DNS-only bootstrap outbound, while all
        // watch-in client traffic routes strictly to proxy-out with final=block.
        let compiled_domain = compile_singbox_config(&nodes[1], 19001).unwrap();
        assert_eq!(compiled_domain["route"]["rules"][0]["inbound"][0], "watch-in");
        assert_eq!(compiled_domain["route"]["rules"][0]["outbound"], "proxy-out");
        assert_eq!(compiled_domain["route"]["final"], "block");
    }

    #[test]
    fn rejects_loopback_and_localhost_nodes() {
        let bad = "vless://00000000-0000-4000-8000-000000000002@127.0.0.1:443?security=tls&sni=example.com#Loop";
        assert!(parse_nodes_from_text(bad, ManagedVpnProviderKind::Custom, None).is_err());
        let bad_host = "trojan://pw@localhost:443#Local";
        assert!(parse_nodes_from_text(bad_host, ManagedVpnProviderKind::Custom, None).is_err());
    }

    #[test]
    fn parses_subscription_userinfo_filters_pseudo_nodes_and_compiles_batch() {
        let quota = parse_subscription_userinfo("upload=1024; download=2048; total=1048576; expire=1900000000");
        assert_eq!(quota.upload_bytes, Some(1024));
        assert_eq!(quota.download_bytes, Some(2048));
        assert_eq!(quota.total_bytes, Some(1048576));
        assert_eq!(quota.expire_at, Some(1900000000));

        let uris = "\
trojan://pw1@198.51.100.10:443#剩余流量：315.8 GB
trojan://pw2@198.51.100.11:443#套餐到期：2026-12-28
trojan://pw3@198.51.100.20:443?sni=uk.example.com#🇬🇧 UK Node 01
vless://00000000-0000-4000-8000-000000000009@edge.example.org:443?security=tls&sni=edge.example.org#🇺🇸 US Node 02
";
        let nodes =
            parse_nodes_from_text(uris, ManagedVpnProviderKind::Custom, Some("sub-123")).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "🇬🇧 UK Node 01");
        assert_eq!(nodes[1].name, "🇺🇸 US Node 02");

        let only_pseudo = "trojan://pw1@198.51.100.10:443#剩余流量：0 GB";
        assert!(parse_nodes_from_text(only_pseudo, ManagedVpnProviderKind::Custom, None).is_err());

        let batch = compile_singbox_batch_probe_config(&[(19101, &nodes[0]), (19102, &nodes[1])]).unwrap();
        assert_eq!(batch["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(batch["route"]["rules"][0]["inbound"][0], "probe-in-0");
        assert_eq!(batch["route"]["rules"][0]["outbound"], "probe-out-0");
        assert_eq!(batch["route"]["rules"][1]["inbound"][0], "probe-in-1");
        assert_eq!(batch["route"]["rules"][1]["outbound"], "probe-out-1");
        assert_eq!(batch["route"]["final"], "block");

        // Verify physical-interface single-hop compilation + rejection of utun interfaces
        assert!(valid_physical_interface_name("en0"));
        assert!(valid_physical_interface_name("en7"));
        assert!(!valid_physical_interface_name("utun6"));
        assert!(!valid_physical_interface_name("lo0"));
        assert!(compile_singbox_config_with_interface(&nodes[1], 19201, Some("utun6")).is_err());

        let single_hop =
            compile_singbox_config_with_interface(&nodes[1], 19201, Some("en0")).unwrap();
        assert_eq!(single_hop["outbounds"][0]["bind_interface"], "en0");
        assert_eq!(single_hop["outbounds"][0]["connect_timeout"], "5s");
        assert_eq!(single_hop["outbounds"][2]["tag"], "direct-dns-bootstrap");
        assert_eq!(single_hop["outbounds"][2]["bind_interface"], "en0");
        assert_eq!(
            single_hop["dns"]["servers"][1]["address"],
            "udp://223.5.5.5"
        );
        assert_eq!(
            single_hop["dns"]["servers"][2]["address"],
            "udp://119.29.29.29"
        );
        assert_eq!(
            single_hop["dns"]["servers"][3]["address"],
            "https://223.5.5.5/dns-query"
        );
        assert_eq!(single_hop["dns"]["strategy"], "ipv4_only");
        assert_eq!(single_hop["route"]["final"], "block");

        let batch_single_hop = compile_singbox_batch_probe_config_with_interface(
            &[(19101, &nodes[0]), (19102, &nodes[1])],
            Some("en0"),
        )
        .unwrap();
        assert_eq!(batch_single_hop["outbounds"][0]["connect_timeout"], "2s");
        assert_eq!(batch_single_hop["dns"]["strategy"], "ipv4_only");
        assert_eq!(batch_single_hop["dns"]["final"], "dns-block");
        assert!(!batch_single_hop["dns"].to_string().contains("probe-out-0"));
        assert_eq!(batch["dns"]["strategy"], "prefer_ipv4");
        assert!(!batch["dns"].to_string().contains("probe-out-0"));

        // Verify 64-node single-batch compilation succeeds and 65 rejects cleanly
        let sixty_four: Vec<(u16, &NormalizedOutboundNode)> =
            (0..64u16).map(|i| (20000 + i, &nodes[0])).collect();
        let compiled_64 =
            compile_singbox_batch_probe_config_with_interface(&sixty_four, Some("en0")).unwrap();
        assert_eq!(compiled_64["inbounds"].as_array().unwrap().len(), 64);
        let sixty_five: Vec<(u16, &NormalizedOutboundNode)> =
            (0..65u16).map(|i| (20100 + i, &nodes[0])).collect();
        assert!(compile_singbox_batch_probe_config_with_interface(&sixty_five, Some("en0")).is_err());
    }

    #[test]
    fn parses_and_compiles_shadowsocks_obfs_and_v2ray_plugin_across_clash_and_sip003() {
        let clash_yaml = r#"
proxies:
  - name: 🇯🇵 日本家宽 11丨3x JP
    type: ss
    server: jp-edge.example.com
    port: 18443
    cipher: aes-256-gcm
    password: ss-secret-password
    udp: true
    plugin: obfs
    plugin-opts: {mode: http, host: www.bing.com}
  - name: 🇸🇬 新加坡 V2Ray WS
    type: ss
    server: sg-edge.example.com
    port: 443
    cipher: chacha20-ietf-poly1305
    password: ss-v2-password
    plugin: v2ray-plugin
    plugin-opts: {mode: websocket, tls: true, host: cdn.example.com, path: /v2ws, mux: false}
  - name: 🇺🇸 美国多行 Obfs
    type: ss
    server: us-edge.example.com
    port: 8388
    cipher: aes-128-gcm
    password: ss-us-password
    plugin: simple-obfs
    plugin-opts:
      mode: tls
      obfs-host: cloudflare.com
"#;
        let nodes = parse_nodes_from_text(
            clash_yaml,
            ManagedVpnProviderKind::Custom,
            Some("sub-abcdef"),
        )
        .unwrap();
        assert_eq!(nodes.len(), 3);

        // 1. Inline `{mode: http, host: ...}` obfs
        assert_eq!(nodes[0].protocol, OutboundProtocol::Shadowsocks);
        assert_eq!(nodes[0].plugin.as_deref(), Some("obfs-local"));
        assert_eq!(
            nodes[0].plugin_opts.as_deref(),
            Some("obfs=http;obfs-host=www.bing.com")
        );
        assert_eq!(nodes[0].protocol_label(), "Shadowsocks · Obfs");

        let compiled_obfs =
            compile_singbox_config_with_interface(&nodes[0], 19301, Some("en0")).unwrap();
        assert_eq!(compiled_obfs["outbounds"][0]["type"], "shadowsocks");
        assert_eq!(compiled_obfs["outbounds"][0]["plugin"], "obfs-local");
        assert_eq!(
            compiled_obfs["outbounds"][0]["plugin_opts"],
            "obfs=http;obfs-host=www.bing.com"
        );
        assert_eq!(compiled_obfs["dns"]["strategy"], "ipv4_only");

        // 2. Inline `v2ray-plugin`
        assert_eq!(nodes[1].plugin.as_deref(), Some("v2ray-plugin"));
        assert_eq!(
            nodes[1].plugin_opts.as_deref(),
            Some("mode=websocket;tls;host=cdn.example.com;path=/v2ws;mux=0")
        );
        assert_eq!(nodes[1].protocol_label(), "Shadowsocks · V2Ray");

        // 3. Multi-line `simple-obfs`
        assert_eq!(nodes[2].plugin.as_deref(), Some("obfs-local"));
        assert_eq!(
            nodes[2].plugin_opts.as_deref(),
            Some("obfs=tls;obfs-host=cloudflare.com")
        );

        // Fingerprint digest changes when plugin/plugin_opts change, while node id stays stable.
        let mut plain_clone = nodes[0].clone();
        plain_clone.plugin = None;
        plain_clone.plugin_opts = None;
        assert_ne!(nodes[0].fingerprint_digest(), plain_clone.fingerprint_digest());

        // 4. SIP003 `ss://` URI with URL-encoded `?plugin=...`
        let ss_uris = "\
ss://YWVzLTI1Ni1nY206c3Mtc2VjcmV0LXBhc3N3b3Jk@jp-edge.example.com:18443?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.bing.com#JP%20SIP003
ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzcy12Mi1wYXNzd29yZA@sg-edge.example.com:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fv2ws#SG%20SIP003
";
        let uri_nodes =
            parse_nodes_from_text(ss_uris, ManagedVpnProviderKind::Custom, None).unwrap();
        assert_eq!(uri_nodes.len(), 2);
        assert_eq!(uri_nodes[0].plugin.as_deref(), Some("obfs-local"));
        assert_eq!(
            uri_nodes[0].plugin_opts.as_deref(),
            Some("obfs=http;obfs-host=www.bing.com")
        );
        assert_eq!(uri_nodes[0].protocol_label(), "Shadowsocks · Obfs");
        assert_eq!(uri_nodes[1].plugin.as_deref(), Some("v2ray-plugin"));
        assert_eq!(
            uri_nodes[1].plugin_opts.as_deref(),
            Some("mode=websocket;tls;host=cdn.example.com;path=/v2ws")
        );
        assert_eq!(uri_nodes[1].protocol_label(), "Shadowsocks · V2Ray");

        // 5. Validation strictly rejects arbitrary plugin binaries or control characters.
        let mut bad = nodes[0].clone();
        bad.plugin = Some("/bin/sh".into());
        assert!(bad.validate().is_err());

        let mut bad_opts = nodes[0].clone();
        bad_opts.plugin_opts = Some("obfs=http\nmalicious=1".into());
        assert!(bad_opts.validate().is_err());

        // 6. Chained host VPN proxy detour (`ManagedOutboundRoute::HostProxyDetour`)
        let detour_route = ManagedOutboundRoute::HostProxyDetour {
            port: 7890,
            label: "TAG".into(),
        };
        let compiled_detour =
            compile_singbox_config_with_route(&nodes[0], 19302, Some(&detour_route)).unwrap();
        assert_eq!(compiled_detour["outbounds"][0]["detour"], "host-vpn-detour");
        assert!(compiled_detour["outbounds"][0].get("bind_interface").is_none());
        assert_eq!(compiled_detour["outbounds"][2]["tag"], "host-vpn-detour");
        assert_eq!(compiled_detour["outbounds"][2]["server_port"], 7890);
        assert_eq!(
            compiled_detour["dns"]["servers"][1]["detour"],
            "host-vpn-detour"
        );
        // Rejects self-loop when listen_port == detour port
        assert!(compile_singbox_config_with_route(&nodes[0], 7890, Some(&detour_route)).is_err());

        let phys_route = ManagedOutboundRoute::PhysicalInterface("en0".into());
        let tun_cfg =
            compile_singbox_tun_config_with_route(&nodes[0], 18970, Some(&phys_route)).unwrap();
        assert_eq!(tun_cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(tun_cfg["inbounds"][1]["type"], "tun");
        assert_eq!(tun_cfg["inbounds"][1]["auto_route"], true);
        assert_eq!(tun_cfg["outbounds"][0]["bind_interface"], "en0");
        assert_eq!(tun_cfg["route"]["rules"][1]["action"], "hijack-dns");

        let conflict_route = ManagedOutboundRoute::HostSystemTun("utun6".into());
        let conflict_err =
            compile_singbox_tun_config_with_route(&nodes[0], 18970, Some(&conflict_route))
                .unwrap_err();
        assert_eq!(conflict_err.code, "managed_vpn_external_tun_conflict");
        assert!(compile_singbox_tun_config_with_route(&nodes[0], 18970, None).is_err());
    }
}

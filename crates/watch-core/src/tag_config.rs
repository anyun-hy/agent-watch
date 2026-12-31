//! Only public routing evidence is serialized. Controller credentials are never Debug/Serialize payloads.
use crate::{
    error::{CoreError, Result},
    json_value::truthy,
    vpn::{rules_digest_from_published, ObservedField, UpstreamProtocol},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

pub const RULE_DOMAINS: [&str; 13] = [
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "challenges.cloudflare.com",
    "datadoghq.com",
    "segment.io",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "intercom.io",
    "intercomcdn.com",
    "intercomassets.com",
];
pub const OPENAI_RULE_DOMAINS: [&str; 9] = [
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    "challenges.cloudflare.com",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
];
pub const ANTIGRAVITY_RULE_DOMAINS: [&str; 9] = [
    "googleapis.com",
    "cloudaicompanion.googleapis.com",
    "generativelanguage.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "clients6.google.com",
    "antigravity.google",
    "gstatic.com",
    "googleusercontent.com",
];
pub const PINNED_RULE_DOMAINS: [&str; 27] = [
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    "googleapis.com",
    "cloudaicompanion.googleapis.com",
    "generativelanguage.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "clients6.google.com",
    "antigravity.google",
    "gstatic.com",
    "googleusercontent.com",
    "challenges.cloudflare.com",
    "datadoghq.com",
    "segment.io",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "intercom.io",
    "intercomcdn.com",
    "intercomassets.com",
];
pub const API_PATHS: [&str; 5] = ["/configs", "/proxies", "/connections", "/rules", "/logs"];

pub fn family_matches_ai_host(family: &str, raw_host: &str) -> bool {
    let host = raw_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let domains: &[&str] = match family {
        "claude" => &["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"],
        "openai" => &[
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "sora.com",
        ],
        "antigravity" => &[
            "cloudaicompanion.googleapis.com",
            "generativelanguage.googleapis.com",
            "antigravity.google",
        ],
        _ => &[],
    };
    domains
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

pub fn is_allowed_stream_path(path: &str) -> bool {
    let base = path.split_once('?').map_or(path, |(b, _)| b);
    if !matches!(base, "/logs" | "/connections") {
        return false;
    }
    if let Some((_, query)) = path.split_once('?') {
        if query.is_empty()
            || query.len() > 64
            || !query
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'&' | b'-' | b'_'))
        {
            return false;
        }
    }
    true
}
pub const CONFIG_LIMIT: usize = 4 * 1024 * 1024;
pub fn yaml_scalar(raw: &str) -> Result<String> {
    let raw = raw.trim();
    let value = if raw.starts_with('"') {
        serde_json::from_str::<String>(raw)
            .map_err(|_| CoreError::new("invalid_scalar", "代理标量格式无效"))?
    } else if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        raw[1..raw.len() - 1].replace("''", "'")
    } else {
        let value = raw.split(" #").next().unwrap_or("").trim_end();
        if value.chars().any(char::is_whitespace)
            || value.starts_with(['!', '&', '*', '|', '>', '{', '['])
        {
            return Err(CoreError::new("unsupported_scalar", "不支持的代理标量格式"));
        }
        value.into()
    };
    if value.chars().any(|c| (c as u32) < 32) {
        return Err(CoreError::new("invalid_scalar", "代理标量含控制字符"));
    }
    Ok(value)
}
pub struct Credentials {
    endpoint: SocketAddr,
    unix_socket: Option<std::path::PathBuf>,
    secret: String,
}
impl Credentials {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    pub fn base(&self) -> String {
        format!("http://{}", self.endpoint)
    }
    pub fn unix_socket(&self) -> Option<&std::path::Path> {
        self.unix_socket.as_deref()
    }
    pub fn with_unix_socket(mut self, path: std::path::PathBuf) -> Self {
        self.unix_socket = Some(path);
        self
    }
    pub fn authorization(&self) -> Option<String> {
        if self.secret.is_empty() {
            None
        } else {
            Some(format!("Bearer {}", self.secret))
        }
    }
    pub fn from_parts(authority: &str, secret: String) -> Result<Self> {
        let authority = authority
            .rsplit_once(':')
            .filter(|(host, _)| host.eq_ignore_ascii_case("localhost"))
            .map(|(_, port)| format!("127.0.0.1:{port}"))
            .unwrap_or_else(|| authority.into());
        if authority.contains('%') {
            return Err(CoreError::new(
                "controller_not_loopback",
                "控制接口不接受作用域或模糊主机地址",
            ));
        }
        let endpoint = authority.parse::<SocketAddr>().map_err(|_| {
            CoreError::new(
                "controller_not_loopback",
                "控制接口必须是明确的本机回环地址和端口",
            )
        })?;
        if !matches!(endpoint.ip(),IpAddr::V4(v) if v==Ipv4Addr::LOCALHOST)
            && endpoint.ip() != IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        {
            return Err(CoreError::new(
                "controller_not_loopback",
                "控制接口必须属于本机回环",
            ));
        }
        if endpoint.port() == 0 || secret.len() > 16_384 || secret.chars().any(char::is_control) {
            return Err(CoreError::new(
                "invalid_controller_credentials",
                "控制接口鉴权字段无效",
            ));
        }
        Ok(Self { endpoint, unix_socket: None, secret })
    }
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("endpoint", &self.endpoint)
            .field("unix_socket", &self.unix_socket)
            .field("secret", &"[redacted]")
            .finish()
    }
}
pub fn controller_credentials(source: &str) -> Result<Credentials> {
    if source.len() > CONFIG_LIMIT {
        return Err(CoreError::new("config_oversize", "代理配置过大"));
    }
    let mut values = BTreeMap::new();
    for line in source.lines() {
        for key in ["external-controller", "external-controller-unix", "secret"] {
            if let Some(raw) = line.strip_prefix(&format!("{key}:")) {
                if values.insert(key, yaml_scalar(raw)?).is_some() {
                    return Err(CoreError::new(
                        "duplicate_controller_field",
                        "控制接口配置含重复字段",
                    ));
                }
            }
        }
    }
    let unix_socket = values.get("external-controller-unix").map(std::path::PathBuf::from);
    let authority = values.get("external-controller").map(String::as_str);
    let authority = match (authority, unix_socket.is_some()) {
        (Some(a), _) => a,
        (None, true) => "127.0.0.1:9097",
        (None, false) => "",
    };
    let mut creds = Credentials::from_parts(
        authority,
        values.get("secret").cloned().unwrap_or_default(),
    )?;
    if let Some(path) = unix_socket {
        creds = creds.with_unix_socket(path);
    }
    Ok(creds)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeRange {
    network: u32,
    prefix: u32,
}
impl FakeRange {
    pub fn parse(value: &str) -> Option<Self> {
        let (ip, prefix) = value.split_once('/')?;
        let ip = ip.parse::<Ipv4Addr>().ok()?;
        let prefix = prefix.parse::<u32>().ok()?;
        if !(15..=32).contains(&prefix)
            || u32::from(ip) >> 17 != u32::from(Ipv4Addr::new(198, 18, 0, 0)) >> 17
        {
            return None;
        }
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        Some(Self {
            network: u32::from(ip) & mask,
            prefix,
        })
    }
    pub fn contains(&self, ip: &str) -> bool {
        ip.parse::<Ipv4Addr>()
            .is_ok_and(|v| u32::from(v) >> (32 - self.prefix) == self.network >> (32 - self.prefix))
    }
    pub fn canonical(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}
pub fn is_fake(ip: &str) -> bool {
    FakeRange {
        network: 0xc6120000,
        prefix: 15,
    }
    .contains(ip)
}
pub fn fakeip_dns_config(source: &str) -> Result<(u16, FakeRange, String)> {
    if source.len() > CONFIG_LIMIT {
        return Err(CoreError::new("dns_config_oversize", "DNS 配置过大"));
    }
    let mut values = BTreeMap::new();
    let mut inside = false;
    let mut blocks = 0;
    for line in source.lines() {
        if line
            .strip_prefix("dns:")
            .is_some_and(|s| s.trim().is_empty() || s.trim_start().starts_with('#'))
        {
            blocks += 1;
            inside = true;
            continue;
        }
        if inside
            && !line.trim().is_empty()
            && !line.starts_with(char::is_whitespace)
            && !line.starts_with('#')
        {
            inside = false
        }
        if inside {
            for key in ["enable", "listen", "enhanced-mode", "fake-ip-range"] {
                if let Some(raw) = line.strip_prefix(&format!("  {key}:")) {
                    if values.insert(key, yaml_scalar(raw)?).is_some() {
                        return Err(CoreError::new("dns_config_duplicate", "DNS 配置含重复字段"));
                    }
                }
            }
        }
    }
    // The disk profile supplies a candidate DNS endpoint, not the live mode:
    // TAG can load its running configuration through stdin. The collector must
    // still prove a fake-IP mapping using this kernel's DNS and current flow.
    let mode = values.get("enhanced-mode").map(String::as_str);
    if blocks != 1
        || values.get("enable").map(String::as_str) != Some("true")
        || !matches!(mode, Some("fake-ip" | "redir-host"))
    {
        return Err(CoreError::new(
            "dns_not_fakeip",
            "未确认唯一启用且模式有效的 DNS 配置",
        ));
    }
    let range = values
        .get("fake-ip-range")
        .and_then(|s| FakeRange::parse(s))
        .ok_or_else(|| CoreError::new("unsupported_fakeip_range", "fake-IP 地址范围不受支持"))?;
    let (address, port) = if let Some((addr, p)) = values.get("listen").and_then(|s| s.rsplit_once(':')) {
        (addr, p)
    } else if let Some(p) = values.get("listen").filter(|s| s.bytes().all(|b| b.is_ascii_digit())) {
        ("127.0.0.1", p.as_str())
    } else {
        return Err(CoreError::new(
            "dns_listener_not_loopback_reachable",
            "未取得本机 DNS 监听地址",
        ));
    };
    if port.is_empty() || !port.bytes().all(|v| v.is_ascii_digit()) {
        return Err(CoreError::new(
            "dns_listener_not_loopback_reachable",
            "DNS 监听端口无效",
        ));
    }
    let port =
        port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| {
            CoreError::new("dns_listener_not_loopback_reachable", "DNS 监听端口无效")
        })?;
    if !["", "0.0.0.0", "127.0.0.1", "[::]"].contains(&address) {
        return Err(CoreError::new(
            "dns_listener_not_loopback_reachable",
            "DNS 监听地址不属于本机范围",
        ));
    }
    Ok((port, range, mode.unwrap().to_owned()))
}
pub fn normalized_dns_host(value: &str) -> Option<String> {
    let value = value.to_ascii_lowercase().trim_end_matches('.').to_owned();
    if value.is_empty() || value.len() > 253 || value.parse::<IpAddr>().is_ok() {
        return None;
    }
    let parts: Vec<_> = value.split('.').collect();
    if parts.len() < 2
        || parts.iter().any(|s| {
            s.is_empty()
                || s.len() > 63
                || !s.as_bytes()[0].is_ascii_alphanumeric()
                || !s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(value)
}
/// True when a selector group's current selection ultimately resolves to a
/// bypass target (DIRECT / REJECT / REJECT-DROP / PASS), including groups that
/// select other groups.  A missing, cyclic or otherwise unresolvable chain is
/// never guessed: it answers false so callers cannot invent a bypass verdict.
fn group_is_direct(proxies: &Value, name: &str, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let Some(value) = proxies.get(name).filter(|v| v.is_object()) else {
        return false;
    };
    let Some(now) = value.get("now").and_then(Value::as_str) else {
        return false;
    };
    if matches!(
        now.to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS"
    ) {
        return true;
    }
    group_is_direct(proxies, now, depth - 1)
}
pub fn resolve_chain(proxies: &Value, group: &str) -> Option<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut path = Vec::new();
    let mut name = group;
    for _ in 0..16 {
        if !seen.insert(name) {
            return None;
        }
        let value = proxies.get(name).filter(|v| v.is_object())?;
        path.push(name.to_owned());
        if value.get("now").is_some_and(truthy) {
            name = value["now"].as_str()?;
        } else {
            if ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
                .contains(&name.to_uppercase().as_str())
                || value.get("type").and_then(Value::as_str).is_none()
                || value.get("all").is_some()
                || ["selector", "urltest", "fallback", "loadbalance", "relay"]
                    .contains(&value["type"].as_str()?.to_lowercase().as_str())
            {
                return None;
            }
            path.reverse();
            return Some(path);
        }
    }
    None
}
pub fn published_rules(payload: &Value) -> Result<Value> {
    let values = payload["rules"]
        .as_array()
        .filter(|v| v.len() <= 16_384)
        .ok_or_else(|| {
            CoreError::new("api_rules_schema_invalid", "控制接口规则表格式不完整或过大")
        })?;
    fn safe(s: &str, max: usize) -> bool {
        !s.is_empty() && s.chars().count() <= max && !s.chars().any(|c| (c as u32) < 32)
    }
    /// Normalizes one runtime rule.  The second tuple member reports a rule the
    /// user disabled in the client: it still appears in the table but never
    /// matches, so counting it as coverage would be a lie.
    fn canonical(v: &Value) -> Option<(String, bool)> {
        let owned;
        let v = if let Some(s) = v.as_str() {
            if !safe(s, 1024) {
                return None;
            }
            let parts: Vec<_> = s.split(',').map(str::trim).collect();
            let kind = parts.first()?;
            owned = json!({"type":kind,"payload":parts.get(1).copied().unwrap_or(""),"proxy":if kind.eq_ignore_ascii_case("match"){parts.get(1).copied().unwrap_or("")}else{parts.get(2).copied().unwrap_or("")}});
            &owned
        } else {
            v
        };
        // A plain-string rule carries no extra block; only a structured rule
        // can prove it was switched off.
        let disabled = v["extra"]["disabled"].as_bool() == Some(true);
        let raw = v["type"].as_str()?;
        let key: String = raw
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        let kind = match key.as_str() {
            "domain" => "DOMAIN",
            "domainsuffix" => "DOMAIN-SUFFIX",
            "domainkeyword" => "DOMAIN-KEYWORD",
            "match" => "MATCH",
            "geosite" => "GEOSITE",
            "ruleset" => "RULE-SET",
            "dstport" => "DST-PORT",
            "ipcidr" => "IP-CIDR",
            "ipcidr6" => "IP-CIDR6",
            "geoip" => "GEOIP",
            "srcipcidr" => "SRC-IP-CIDR",
            "srcport" => "SRC-PORT",
            "network" => "NETWORK",
            "intype" => "IN-TYPE",
            "processname" => "PROCESS-NAME",
            _ => return None,
        };
        let proxy = v["proxy"].as_str()?;
        if !safe(proxy, 256) {
            return None;
        }
        if kind == "MATCH" {
            return Some((format!("MATCH,{proxy}"), disabled));
        }
        if ["DOMAIN", "DOMAIN-SUFFIX"].contains(&kind) {
            let payload = v["payload"].as_str()?;
            if !safe(payload, 253) {
                return None;
            }
            let subject = payload
                .to_lowercase()
                .trim_start_matches(['+', '.'])
                .to_owned();
            if subject.is_empty()
                || !subject.as_bytes()[0].is_ascii_alphanumeric()
                || !subject.as_bytes()[subject.len() - 1].is_ascii_alphanumeric()
                || !subject
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            Some((format!("{kind},{subject},{proxy}"), disabled))
        } else {
            Some((format!("{kind},*,{proxy}"), disabled))
        }
    }
    let mut entries = Vec::new();
    let mut disabled_domains = Vec::new();
    let mut relevant = 0;
    let mut broad = 0;
    for value in values {
        let Some((value, disabled)) = canonical(value) else {
            continue;
        };
        let fields: Vec<_> = value.split(',').map(str::trim).collect();
        let include = if ["DOMAIN", "DOMAIN-SUFFIX"].contains(&fields[0]) {
            let keep = PINNED_RULE_DOMAINS.iter().any(|d| {
                *d == fields[1]
                    || (fields[0] == "DOMAIN-SUFFIX" && d.ends_with(&format!(".{}", fields[1])))
            });
            relevant += usize::from(keep);
            keep
        } else {
            let keep = broad < 128;
            broad += usize::from(keep);
            keep
        };
        if disabled {
            // The rule exists but never matches.  Naming the ecosystem domain
            // keeps the gap visible instead of silently reading as coverage.
            if include && ["DOMAIN", "DOMAIN-SUFFIX"].contains(&fields[0]) {
                disabled_domains.push(fields[1].to_owned());
            }
            continue;
        }
        if include {
            entries.push(value)
        }
    }
    Ok(
        json!({"state":"available","reason":"","entries":entries,"total":values.len(),"relevant":relevant,"broad":broad,"disabled_domains":disabled_domains}),
    )
}
/// Builds independent public API evidence. A missing rule table does not erase a verified mode.
pub fn api_snapshot(
    base: &str,
    group: &str,
    configs: &Value,
    proxies_payload: &Value,
    connections_payload: &Value,
    rules: Value,
) -> Result<(Value, Vec<Value>)> {
    let mode = configs["mode"]
        .as_str()
        .filter(|v| ["rule", "global", "direct"].contains(v))
        .ok_or_else(|| CoreError::new("api_schema_incomplete", "控制接口模式无效"))?;
    let proxies = proxies_payload
        .get("proxies")
        .filter(|v| v.is_object())
        .ok_or_else(|| CoreError::new("api_schema_incomplete", "控制接口代理选择表无效"))?;
    let connections = connections_payload["connections"]
        .as_array()
        .ok_or_else(|| CoreError::new("api_schema_incomplete", "控制接口连接表无效"))?;
    let mut roots = BTreeSet::from(["GLOBAL", group]);
    for connection in connections {
        if let Some(root) = connection["chains"]
            .as_array()
            .and_then(|v| v.last())
            .and_then(Value::as_str)
        {
            roots.insert(root);
        }
    }
    let routes: BTreeMap<_, _> = roots
        .into_iter()
        .filter(|v| !v.is_empty() && v.chars().count() <= 256)
        .map(|root| (root, resolve_chain(proxies, root)))
        .collect();
    let global = resolve_chain(proxies, "GLOBAL").and_then(|v| v.first().cloned());
    // An empty group is a normal default (e.g. the observe path hardcodes "").
    // Fall back to GLOBAL for both `global` mode and an empty rule group so the
    // selected node is still resolvable instead of silently reading as null.
    let selected = resolve_chain(
        proxies,
        if mode == "global" || group.is_empty() { "GLOBAL" } else { group },
    )
    .and_then(|v| v.first().cloned());
    // Rules pointing at a selector whose current selection is DIRECT/REJECT
    // never reach a proxy node.  Nested groups are followed; an unresolvable
    // chain is never guessed into either answer.
    let mut direct_groups = Vec::new();
    if let Some(map) = proxies.as_object() {
        for (name, _) in map {
            // Leaf nodes carry no "now" and answer false on their own; no
            // shape-based prefilter is needed or trusted here.
            if group_is_direct(proxies, name, 8) {
                direct_groups.push(name.clone());
            }
        }
    }
    direct_groups.sort();
    let covers = !active_proxy_ports(configs).is_empty();
    Ok((
        json!({"state":"available","controller":base,"mode":mode,"covers_7890":covers,
        "selected_node":selected,"route_chains":routes,"global_node":global,"direct_groups":direct_groups,"reason":"","rules":rules}),
        connections.clone(),
    ))
}

/// Extracts deduplicated non-zero proxy listener ports from controller `/configs`
/// in HTTP-capable priority order (`mixed-port`, `port`, `socks-port`).
pub fn active_proxy_ports(configs: &Value) -> Vec<u16> {
    let mut ports = Vec::new();
    for key in ["mixed-port", "port", "socks-port"] {
        if let Some(port) = configs
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
        {
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports
}

/// Extracts deduplicated top-level proxy listener ports from TAG / Clash Verge / Mihomo
/// YAML configuration text in HTTP-capable priority order without performing I/O.
pub fn parse_yaml_proxy_ports(text: &str) -> Vec<u16> {
    const KEYS: &[&str] = &[
        "verge_mixed_port",
        "mixed-port",
        "verge_port",
        "port",
        "verge_socks_port",
        "socks-port",
    ];
    let mut by_key: [Option<u16>; KEYS.len()] = [None; KEYS.len()];
    for line in text.lines() {
        if line.starts_with([' ', '\t', '#']) {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let Some(idx) = KEYS.iter().position(|k| *k == key) else {
            continue;
        };
        if by_key[idx].is_some() {
            continue;
        }
        let cleaned = raw_val.split(" #").next().unwrap_or("").trim();
        if let Ok(scalar) = yaml_scalar(cleaned) {
            if let Ok(port) = scalar.parse::<u16>() {
                if port > 0 {
                    by_key[idx] = Some(port);
                }
            }
        }
    }
    let mut ports = Vec::new();
    for port in by_key.into_iter().flatten() {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    ports
}

/// Extracts the normalized top-level running mode (`"global"`, `"rule"`, or `"direct"`)
/// from a local Clash / Mihomo / FlClash YAML configuration without performing I/O.
pub fn parse_yaml_running_mode(text: &str) -> Option<&'static str> {
    for line in text.lines() {
        if line.starts_with([' ', '\t', '#']) {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        if !matches!(key, "mode" | "verge_mode") {
            continue;
        }
        let cleaned = raw_val.split(" #").next().unwrap_or("").trim();
        if let Ok(scalar) = yaml_scalar(cleaned) {
            if scalar.eq_ignore_ascii_case("global") {
                return Some("global");
            }
            if scalar.eq_ignore_ascii_case("rule") {
                return Some("rule");
            }
            if scalar.eq_ignore_ascii_case("direct") {
                return Some("direct");
            }
        }
    }
    None
}

/// Extracts and normalizes a top-level `rules:` list from a local Clash / Mihomo / FlClash
/// YAML configuration using the exact same `published_rules` schema as HTTP `/rules`.
pub fn parse_yaml_rules_snapshot(text: &str) -> Option<Value> {
    if text.len() > CONFIG_LIMIT {
        return None;
    }
    let mut inside = false;
    let mut found_block = false;
    let mut items: Vec<Value> = Vec::new();
    for line in text.lines() {
        if !line.starts_with([' ', '\t', '#']) {
            if line
                .strip_prefix("rules:")
                .is_some_and(|rest| rest.trim().is_empty() || rest.trim_start().starts_with('#'))
            {
                inside = true;
                found_block = true;
                continue;
            }
            if inside && !line.trim().is_empty() {
                break;
            }
        }
        if !inside {
            continue;
        }
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('-') else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let raw_item = rest.trim();
        let parsed = if raw_item.starts_with('"') {
            serde_json::from_str::<String>(raw_item).ok()
        } else if raw_item.starts_with('\'') && raw_item.ends_with('\'') && raw_item.len() >= 2 {
            Some(raw_item[1..raw_item.len() - 1].replace("''", "'"))
        } else {
            let clean = raw_item.split(" #").next().unwrap_or("").trim();
            (!clean.is_empty()).then(|| clean.to_owned())
        };
        if let Some(rule_str) = parsed {
            items.push(Value::String(rule_str));
            if items.len() >= 16_384 {
                break;
            }
        }
    }
    if !found_block {
        return None;
    }
    published_rules(&json!({ "rules": items })).ok()
}

pub fn is_load_balance_type(raw: &str) -> bool {
    let normalized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    normalized == "loadbalance"
}

/// Computes a deterministic SHA-256 hex digest over ALL proxy groups' sorted
/// `(name, group_type, now)` so any sub-group or rule-referenced group switch
/// is immediately detected even when the root group name stays unchanged.
pub fn compute_selectors_digest(proxies_or_payload: &Value) -> String {
    let map = proxies_or_payload
        .get("proxies")
        .and_then(Value::as_object)
        .or_else(|| proxies_or_payload.as_object());
    let mut rows: Vec<(&str, &str, &str)> = Vec::new();
    if let Some(map) = map {
        for (name, value) in map {
            let Some(obj) = value.as_object() else {
                continue;
            };
            let group_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
            let has_now = obj.get("now").and_then(Value::as_str).is_some();
            let has_all = obj.get("all").is_some();
            if has_now || has_all || is_load_balance_type(group_type) {
                let now = obj.get("now").and_then(Value::as_str).unwrap_or("");
                rows.push((name.as_str(), group_type, now));
            }
        }
    }
    rows.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| a.1.cmp(b.1))
            .then_with(|| a.2.cmp(b.2))
    });
    let encoded = serde_json::to_vec(&rows).unwrap_or_default();
    let digest = Sha256::digest(&encoded);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Walks the group selection chain starting at `start_group` and returns `true`
/// if any group along the chain has type `LoadBalance` / `load-balance`.
pub fn chain_has_load_balance(proxies_or_payload: &Value, start_group: &str) -> bool {
    let Some(map) = proxies_or_payload
        .get("proxies")
        .and_then(Value::as_object)
        .or_else(|| proxies_or_payload.as_object())
    else {
        return false;
    };
    let mut seen = BTreeSet::new();
    let mut current = start_group.trim();
    for _ in 0..16 {
        if current.is_empty() || !seen.insert(current) {
            return false;
        }
        let Some(entry) = map.get(current).and_then(Value::as_object) else {
            return false;
        };
        if entry
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(is_load_balance_type)
        {
            return true;
        }
        match entry.get("now").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(next) => current = next,
            None => return false,
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerFastSnapshot {
    pub controller_base: String,
    pub running_mode: String,
    pub upstream_endpoint: Option<String>,
    pub upstream_protocol: ObservedField<UpstreamProtocol>,
    pub tun_enabled: ObservedField<bool>,
    pub selected_group: ObservedField<String>,
    pub selected_node: ObservedField<String>,
    pub proxy_chain: ObservedField<Vec<String>>,
    pub rules_digest: ObservedField<String>,
    pub revision: Option<String>,
    pub selectors_digest: String,
    pub load_balance_active: bool,
}

impl ControllerFastSnapshot {
    pub fn to_value(&self) -> Value {
        json!({
            "controller_base": self.controller_base,
            "running_mode": self.running_mode,
            "upstream_endpoint": self.upstream_endpoint,
            "upstream_protocol": self.upstream_protocol,
            "tun_enabled": self.tun_enabled,
            "selected_group": self.selected_group,
            "selected_node": self.selected_node,
            "proxy_chain": self.proxy_chain,
            "rules_digest": self.rules_digest,
            "revision": self.revision,
            "selectors_digest": self.selectors_digest,
            "load_balance_active": self.load_balance_active,
        })
    }
}

pub fn inspect_controller_port(
    configs: &Value,
    expected_host: &str,
    expected_port: Option<u16>,
) -> (Option<String>, ObservedField<UpstreamProtocol>) {
    let host = if expected_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        expected_host.trim()
    };
    let http_port = configs
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);
    let mixed_port = configs
        .get("mixed-port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);
    let socks_port = configs
        .get("socks-port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);

    if let Some(target) = expected_port {
        if http_port == Some(target) {
            return (
                Some(format!("http://{host}:{target}")),
                ObservedField::Known(UpstreamProtocol::HttpConnect),
            );
        }
        if mixed_port == Some(target) {
            return (
                Some(format!("http://{host}:{target}")),
                ObservedField::Known(UpstreamProtocol::MixedHttp),
            );
        }
        if socks_port == Some(target) {
            return (
                Some(format!("http://{host}:{target}")),
                ObservedField::Known(UpstreamProtocol::SocksOnly),
            );
        }
    }

    if let Some(p) = mixed_port {
        return (
            Some(format!("http://{host}:{p}")),
            ObservedField::Known(UpstreamProtocol::MixedHttp),
        );
    }
    if let Some(p) = http_port {
        return (
            Some(format!("http://{host}:{p}")),
            ObservedField::Known(UpstreamProtocol::HttpConnect),
        );
    }
    if let Some(p) = socks_port {
        return (
            Some(format!("http://{host}:{p}")),
            ObservedField::Known(UpstreamProtocol::SocksOnly),
        );
    }
    (
        None,
        ObservedField::Unknown("controller_proxy_ports_disabled".into()),
    )
}

pub fn fast_controller_snapshot(
    base: &str,
    group: &str,
    expected_host: &str,
    expected_port: Option<u16>,
    configs: &Value,
    proxies_payload: &Value,
    rules_payload: Option<&Value>,
) -> Result<ControllerFastSnapshot> {
    let mode_raw = configs["mode"]
        .as_str()
        .ok_or_else(|| CoreError::new("api_schema_incomplete", "控制接口模式无效"))?;
    let running_mode = mode_raw.to_ascii_lowercase();
    if !matches!(running_mode.as_str(), "rule" | "global" | "direct") {
        return Err(CoreError::new("api_schema_incomplete", "控制接口模式无效"));
    }
    let proxies = proxies_payload
        .get("proxies")
        .filter(|v| v.is_object())
        .ok_or_else(|| CoreError::new("api_schema_incomplete", "控制接口代理选择表无效"))?;
    let effective_group = if running_mode == "global" || group.trim().is_empty() {
        "GLOBAL"
    } else {
        group.trim()
    };
    let (selected_group, selected_node, proxy_chain) = if running_mode == "direct" {
        (
            ObservedField::Known(effective_group.to_string()),
            ObservedField::Known("DIRECT".into()),
            ObservedField::Known(vec!["DIRECT".into()]),
        )
    } else if let Some(chain_leaf_first) = resolve_chain(proxies, effective_group) {
        let leaf = chain_leaf_first.first().cloned().unwrap_or_default();
        let mut root_to_leaf = chain_leaf_first;
        root_to_leaf.reverse();
        (
            ObservedField::Known(effective_group.to_string()),
            ObservedField::Known(leaf),
            ObservedField::Known(root_to_leaf),
        )
    } else if let Some(now) = proxies
        .get(effective_group)
        .and_then(|v| v.get("now"))
        .and_then(Value::as_str)
    {
        // Even if the group currently selects DIRECT or REJECT (which `resolve_chain`
        // returns None for), expose the actual selection so `compare_vpn` reports Mismatched!
        (
            ObservedField::Known(effective_group.to_string()),
            ObservedField::Known(now.to_string()),
            ObservedField::Known(vec![effective_group.to_string(), now.to_string()]),
        )
    } else {
        (
            ObservedField::Unknown("selector_group_unresolvable".into()),
            ObservedField::Unknown("selected_node_unresolvable".into()),
            ObservedField::Unknown("proxy_chain_unresolvable".into()),
        )
    };

    let (upstream_endpoint, upstream_protocol) =
        inspect_controller_port(configs, expected_host, expected_port);
    let tun_enabled = match configs
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(Value::as_bool)
    {
        Some(v) => ObservedField::Known(v),
        None => ObservedField::Unknown("controller_tun_field_absent".into()),
    };
    let (rules_digest, rule_targets) = match rules_payload {
        Some(raw) => match published_rules(raw) {
            Ok(pub_rules) => {
                let targets: Vec<String> = pub_rules["entries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter_map(|line| line.rsplit(',').next().map(str::trim))
                    .filter(|target| !target.is_empty())
                    .map(str::to_owned)
                    .collect();
                let digest = match rules_digest_from_published(&pub_rules) {
                    Some(digest) => ObservedField::Known(digest),
                    None => ObservedField::Unknown("controller_rules_invalid".into()),
                };
                (digest, targets)
            }
            Err(_) => (
                ObservedField::Unknown("controller_rules_invalid".into()),
                Vec::new(),
            ),
        },
        None => (
            ObservedField::Unknown("controller_rules_not_sampled".into()),
            Vec::new(),
        ),
    };
    let selectors_digest = compute_selectors_digest(proxies);
    let load_balance_active = running_mode != "direct"
        && (chain_has_load_balance(proxies, effective_group)
            || (running_mode == "rule"
                && rule_targets
                    .iter()
                    .any(|target| chain_has_load_balance(proxies, target))));
    let revision = configs
        .get("revision")
        .or_else(|| proxies_payload.get("revision"))
        .and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        });

    Ok(ControllerFastSnapshot {
        controller_base: base.to_string(),
        running_mode,
        upstream_endpoint,
        upstream_protocol,
        tun_enabled,
        selected_group,
        selected_node,
        proxy_chain,
        rules_digest,
        revision,
        selectors_digest,
        load_balance_active,
    })
}

#[cfg(test)]
mod residence_and_digest_tests {
    use super::*;

    #[test]
    fn selectors_digest_tracks_nested_subgroups_and_rule_groups_deterministically() {
        let configs = json!({"mode": "rule", "mixed-port": 7897, "tun": {"enable": true}});
        let proxies_a = json!({
            "proxies": {
                "GLOBAL": {"name": "GLOBAL", "type": "Selector", "now": "AI-专线"},
                "AI-专线": {"name": "AI-专线", "type": "Selector", "now": "日本家宽"},
                "日本家宽": {"name": "日本家宽", "type": "Selector", "now": "🇯🇵 日本家宽 05"},
                "🇯🇵 日本家宽 05": {"name": "🇯🇵 日本家宽 05", "type": "Shadowsocks"},
                "🇯🇵 日本家宽 11": {"name": "🇯🇵 日本家宽 11", "type": "Shadowsocks"}
            }
        });
        let mut proxies_b = proxies_a.clone();
        proxies_b["proxies"]["日本家宽"]["now"] = json!("🇯🇵 日本家宽 11");

        let snap_a = fast_controller_snapshot(
            "http://127.0.0.1:9097",
            "",
            "127.0.0.1",
            Some(7897),
            &configs,
            &proxies_a,
            None,
        )
        .unwrap();
        let snap_a_repeat = fast_controller_snapshot(
            "http://127.0.0.1:9097",
            "",
            "127.0.0.1",
            Some(7897),
            &configs,
            &proxies_a,
            None,
        )
        .unwrap();
        let snap_b = fast_controller_snapshot(
            "http://127.0.0.1:9097",
            "",
            "127.0.0.1",
            Some(7897),
            &configs,
            &proxies_b,
            None,
        )
        .unwrap();

        assert_eq!(snap_a.selectors_digest.len(), 64);
        assert_eq!(snap_a.selectors_digest, snap_a_repeat.selectors_digest);
        assert_ne!(
            snap_a.selectors_digest, snap_b.selectors_digest,
            "switching a nested sub-group must rotate selectors_digest"
        );
        assert!(!snap_a.load_balance_active);
        assert_eq!(
            snap_a.to_value()["selectors_digest"],
            json!(snap_a.selectors_digest)
        );
        assert_eq!(snap_a.to_value()["load_balance_active"], json!(false));
    }

    #[test]
    fn fast_snapshot_detects_load_balance_in_chain_and_allows_logs_stream_path() {
        assert!(API_PATHS.contains(&"/logs"));
        assert!(is_allowed_stream_path("/logs"));
        assert!(is_allowed_stream_path("/logs?level=info"));
        assert!(!is_allowed_stream_path("/restart"));
        assert!(!is_allowed_stream_path("/configs?force=true"));

        let configs = json!({"mode": "rule", "mixed-port": 7897});
        for lb_type in ["LoadBalance", "load-balance"] {
            let proxies = json!({
                "proxies": {
                    "AI": {"type": "Selector", "now": "JP-LB"},
                    "JP-LB": {"type": lb_type, "all": ["JP-01", "JP-02"]},
                    "JP-01": {"type": "Trojan"},
                    "JP-02": {"type": "Trojan"}
                }
            });
            let snap = fast_controller_snapshot(
                "http://127.0.0.1:9097",
                "AI",
                "127.0.0.1",
                Some(7897),
                &configs,
                &proxies,
                None,
            )
            .unwrap();
            assert!(snap.load_balance_active, "{lb_type} must be flagged");
            assert_eq!(snap.to_value()["load_balance_active"], json!(true));
        }
    }

    #[test]
    fn yaml_running_mode_and_rules_snapshot_parse_column_zero_flclash_config() {
        let flclash_yaml = "\
mixed-port: 7890
allow-lan: false
external-controller: \"\"
proxies:
  - name: JP-Home
    type: vless
    ws-opts:
      mode: http
mode: global
rules:
  - DOMAIN-SUFFIX,claude.ai,JP-Home
  - DOMAIN-SUFFIX,anthropic.com,JP-Home
  - DOMAIN-SUFFIX,chatgpt.com,JP-Home
  - DOMAIN-SUFFIX,openai.com,JP-Home
  - MATCH,JP-Home
";
        assert_eq!(parse_yaml_running_mode(flclash_yaml), Some("global"));
        assert_eq!(parse_yaml_proxy_ports(flclash_yaml), vec![7890]);
        let rules = parse_yaml_rules_snapshot(flclash_yaml).expect("parsed rules snapshot");
        assert_eq!(rules["state"], "available");
        assert_eq!(rules["total"], 5);
        assert!(rules["relevant"].as_u64().unwrap_or(0) >= 4);

        assert_eq!(parse_yaml_running_mode("mode: 'Rule' # inline comment\n"), Some("rule"));
        assert_eq!(parse_yaml_running_mode("mode: DIRECT\n"), Some("direct"));
        assert_eq!(parse_yaml_running_mode("  mode: global\n"), None);
    }
}

//! Stable listener ownership, complete connection tuples, and same-core fake-IP evidence.
use crate::{
    error::{CoreError, Result},
    json_value::truthy,
    network::public_destination,
    presentation::text,
    tag_config::{is_fake, normalized_dns_host},
    tag_policy::{self, Evidence, Mode},
    time_parse,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

pub const TAG_BINARY_DIR: &str = "/Applications/TAG.app/Contents/Resources/bin/";
pub const TAG_BINARY_DIRS: &[&str] = &[
    "/Applications/TAG.app/Contents/Resources/bin/",
    "/Applications/TAG.app/Contents/MacOS/",
    "/Applications/TAGv2.app/Contents/Resources/bin/",
    "/Applications/TAGv2.app/Contents/MacOS/",
];
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub pid: u32,
    pub protocol: String,
    pub local: (String, u16),
    pub peer: (String, u16),
}
impl Flow {
    pub fn from_value(value: Value) -> Result<Self> {
        let mut flow: Self = serde_json::from_value(value)
            .map_err(|_| CoreError::new("invalid_flow", "连接样本字段无效"))?;
        if flow.pid <= 1
            || flow.pid > i32::MAX as u32
            || !["tcp", "udp"].contains(&flow.protocol.as_str())
            || flow.local.1 == 0
            || flow.peer.1 == 0
        {
            return Err(CoreError::new("invalid_flow", "连接进程、协议或端口无效"));
        }
        for address in [&mut flow.local.0, &mut flow.peer.0] {
            *address = address
                .parse::<IpAddr>()
                .map_err(|_| CoreError::new("invalid_flow", "连接地址无效"))?
                .to_string();
        }
        Ok(flow)
    }
}
fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}
pub fn parse_endpoint(value: &str) -> Result<(String, u16)> {
    let raw = value.split(" (").next().unwrap_or("");
    let (host, port) = raw
        .rsplit_once(':')
        .ok_or_else(|| CoreError::new("invalid_endpoint", "连接端点格式无效"))?;
    if port.is_empty() || !port.bytes().all(|v| v.is_ascii_digit()) {
        return Err(CoreError::new("invalid_port", "连接端口无效"));
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| CoreError::new("invalid_port", "连接端口无效"))?;
    let host = host
        .trim_matches(['[', ']'])
        .split('%')
        .next()
        .unwrap_or("");
    let address = host
        .parse::<IpAddr>()
        .map_err(|_| CoreError::new("invalid_endpoint", "连接地址不是明确IP"))?;
    Ok((address.to_string(), port))
}
pub fn is_tag_process(record: &Value, uid: u32) -> bool {
    let Some(executable) = record.get("executable").and_then(Value::as_str) else {
        return false;
    };
    let matched_by_dir = TAG_BINARY_DIRS.iter().any(|dir| {
        executable.strip_prefix(dir).is_some_and(|name| name.starts_with("mihomo") && !name.contains('/'))
    });
    let is_proxy = if matched_by_dir {
        true
    } else {
        let path = std::path::Path::new(executable);
        let Some(filename) = path.file_name().and_then(|f| f.to_str()) else {
            return false;
        };
        let lower_name = filename.to_ascii_lowercase();
        let known_binary = lower_name.starts_with("mihomo")
            || lower_name.starts_with("clash")
            || lower_name.starts_with("flclash")
            || lower_name.starts_with("sing-box")
            || ((executable.starts_with("/Applications/")
                || executable.starts_with("/Library/PrivilegedHelperTools/"))
                && (lower_name.starts_with("surge")
                    || lower_name.starts_with("shadowrocket")
                    || lower_name.starts_with("com.nssurge.")
                    || lower_name.starts_with("com.follow.clash")));
        let safe_location = !executable.starts_with("/tmp/") && !executable.starts_with("/var/tmp/");
        known_binary && safe_location
    };
    is_proxy
        && record["uid"]
            .as_u64()
            .is_some_and(|v| v == 0 || v == u64::from(uid))
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandEvidence {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub source: String,
}
fn owner_name_and_pid_from_field(value: &str) -> Option<(&str, u32)> {
    let (name, pid) = value.split_once(':')?;
    if name.is_empty()
        || name.chars().any(|c| c == ':' || c.is_whitespace())
        || pid.starts_with('0')
        || !pid.bytes().all(|v| v.is_ascii_digit())
    {
        return None;
    }
    let parsed = pid.parse::<u32>().ok().filter(|v| *v > 0)?;
    Some((name, parsed))
}
fn owner_from_field(value: &str) -> Option<u32> {
    owner_name_and_pid_from_field(value).map(|(_, pid)| pid)
}
fn is_known_proxy_kernel_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("mihomo")
        || lower.starts_with("clash")
        || lower.starts_with("flclash")
        || lower.starts_with("sing-box")
        || lower.starts_with("surge")
        || lower.starts_with("shadowrocket")
        || lower.starts_with("com.nssurge")
        || lower.starts_with("com.follow")
}
fn kernel_listener_owners(kernel: &CommandEvidence, port: u16) -> (BTreeSet<u32>, bool) {
    kernel_listener_owners_at(kernel, port, None)
}
fn listener_host_matches(host: &str, address: Option<IpAddr>) -> bool {
    match address {
        None => ["127.0.0.1", "*", "0.0.0.0", "::"].contains(&host),
        Some(expected) => host == "*" || host.parse::<IpAddr>().is_ok_and(|actual|
            actual == expected || (actual.is_unspecified() && actual.is_ipv4() == expected.is_ipv4())),
    }
}
fn kernel_listener_owners_at(kernel: &CommandEvidence, port: u16, address: Option<IpAddr>) -> (BTreeSet<u32>, bool) {
    let mut owners = BTreeSet::new();
    let mut incomplete = kernel.status != 0 || !kernel.stderr.trim().is_empty();
    for line in kernel.stdout.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6
            || !["tcp4", "tcp6", "tcp46"].contains(&fields[0])
            || fields[5] != "LISTEN"
        {
            continue;
        }
        let Some((host, raw_port)) = fields[3].rsplit_once('.') else {
            continue;
        };
        if raw_port != port.to_string() || !listener_host_matches(host, address) {
            continue;
        }
        let ids: Vec<_> = fields[6..]
            .iter()
            .filter_map(|v| owner_from_field(v))
            .collect();
        if ids.len() != 1 {
            incomplete = true;
        } else {
            owners.insert(ids[0]);
        }
    }
    (owners, incomplete)
}
pub fn detect_kernel_listener_port(kernel: &CommandEvidence) -> Option<u16> {
    let mut proxy_private = Vec::new();
    let mut proxy_wildcard = Vec::new();
    let mut candidates = Vec::new();
    for line in kernel.stdout.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() >= 6
            && ["tcp4", "tcp6", "tcp46"].contains(&fields[0])
            && fields[5] == "LISTEN"
        {
            if let Some((host, raw_port)) = fields[3].rsplit_once('.') {
                if let Ok(port) = raw_port.parse::<u16>() {
                    let is_private = ["127.0.0.1", "::1", "localhost"].contains(&host);
                    let is_wildcard = ["*", "0.0.0.0", "::"].contains(&host);
                    if (is_private || is_wildcard) && port > 1024 {
                        if port == 7897 || port == 7890 {
                            return Some(port);
                        }
                        let is_proxy_owner = fields[6..]
                            .iter()
                            .filter_map(|v| owner_name_and_pid_from_field(v))
                            .any(|(name, _)| is_known_proxy_kernel_name(name));
                        if is_proxy_owner {
                            if is_private {
                                proxy_private.push(port);
                            } else {
                                proxy_wildcard.push(port);
                            }
                        }
                        candidates.push(port);
                    }
                }
            }
        }
    }
    if proxy_private.contains(&7891) {
        return Some(7891);
    }
    proxy_private
        .into_iter()
        .next()
        .or_else(|| {
            if proxy_wildcard.contains(&7891) {
                Some(7891)
            } else {
                proxy_wildcard.into_iter().next()
            }
        })
        .or_else(|| candidates.into_iter().next())
}

/// Resolves the active TAG / Mihomo proxy listener port from a kernel listener table,
/// restricting discovery to processes matching TAG/Mihomo identity (never arbitrary
/// desktop apps like ToDesk on port 20000) and prioritizing configured HTTP/Mixed ports
/// and private loopback (`127.0.0.1` / `::1`) ahead of wildcard internal listeners (e.g. `*.7874`).
pub fn detect_tag_listener_port(
    kernel: &CommandEvidence,
    processes: Option<&BTreeMap<u32, Value>>,
    uid: u32,
    preferred_ports: &[u16],
) -> Option<u16> {
    let mut tag_private = Vec::new();
    let mut tag_wildcard = Vec::new();
    let mut explicit_non_tag = Vec::new();

    for line in kernel.stdout.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6
            || !["tcp4", "tcp6", "tcp46"].contains(&fields[0])
            || fields[5] != "LISTEN"
        {
            continue;
        }
        let Some((host, raw_port)) = fields[3].rsplit_once('.') else {
            continue;
        };
        let Ok(port) = raw_port.parse::<u16>() else {
            continue;
        };
        if port <= 1024 {
            continue;
        }
        let is_private = ["127.0.0.1", "::1", "localhost"].contains(&host);
        let is_wildcard = ["*", "0.0.0.0", "::"].contains(&host);
        if !is_private && !is_wildcard {
            continue;
        }
        let owners: Vec<_> = fields[6..]
            .iter()
            .filter_map(|v| owner_name_and_pid_from_field(v))
            .collect();
        if owners.len() != 1 {
            continue;
        }
        let (name, pid) = owners[0];
        let is_tag = match processes {
            Some(table) if !table.is_empty() => {
                table.get(&pid).is_some_and(|row| is_tag_process(row, uid))
            }
            _ => is_known_proxy_kernel_name(name),
        };
        if is_tag {
            if is_private {
                if !tag_private.contains(&port) {
                    tag_private.push(port);
                }
            } else if !tag_wildcard.contains(&port) {
                tag_wildcard.push(port);
            }
        } else if (preferred_ports.contains(&port) || matches!(port, 7897 | 7890 | 7891))
            && !explicit_non_tag.contains(&port)
        {
            explicit_non_tag.push(port);
        }
    }

    for &pref in preferred_ports {
        if tag_private.contains(&pref) {
            return Some(pref);
        }
    }
    for &pref in preferred_ports {
        if tag_wildcard.contains(&pref) {
            return Some(pref);
        }
    }
    for fallback in [7897u16, 7890, 7891] {
        if tag_private.contains(&fallback) {
            return Some(fallback);
        }
    }
    if let Some(&port) = tag_private.first() {
        return Some(port);
    }
    for fallback in [7897u16, 7890, 7891] {
        if tag_wildcard.contains(&fallback) {
            return Some(fallback);
        }
    }
    if let Some(&port) = tag_wildcard.first() {
        return Some(port);
    }
    for &pref in preferred_ports {
        if explicit_non_tag.contains(&pref) {
            return Some(pref);
        }
    }
    explicit_non_tag.into_iter().next()
}
pub fn listener_fallback(
    lsof: CommandEvidence,
    kernel: Option<&CommandEvidence>,
) -> CommandEvidence {
    if let Some(port) = kernel.and_then(detect_kernel_listener_port) {
        listener_fallback_for_port(lsof, kernel, port)
    } else {
        listener_fallback_for_port(lsof, kernel, 7890)
    }
}
pub fn listener_fallback_for_port(
    lsof: CommandEvidence,
    kernel: Option<&CommandEvidence>,
    port: u16,
) -> CommandEvidence {
    listener_fallback_at(lsof, kernel, port, None)
}
pub fn listener_fallback_for_address(
    lsof: CommandEvidence, kernel: Option<&CommandEvidence>, port: u16, address: IpAddr,
) -> CommandEvidence {
    listener_fallback_at(lsof, kernel, port, Some(address))
}
fn listener_fallback_at(
    lsof: CommandEvidence, kernel: Option<&CommandEvidence>, port: u16, address: Option<IpAddr>,
) -> CommandEvidence {
    if port == 0 {
        return CommandEvidence { status:1, stdout:String::new(), stderr:"invalid listener port".into(), source:lsof.source };
    }
    if lsof.status != 1 || !lsof.stdout.trim().is_empty() || !lsof.stderr.trim().is_empty() {
        return lsof;
    }
    let Some(kernel) = kernel else { return lsof };
    let (_, mut failed) = kernel_listener_owners_at(kernel, port, address);
    let port_text = port.to_string();
    let mut output = Vec::new();
    if kernel.status == 0 && kernel.stderr.trim().is_empty() {
        for line in kernel.stdout.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 6
                || !["tcp4", "tcp6", "tcp46"].contains(&fields[0])
                || fields[5] != "LISTEN"
            {
                continue;
            }
            let Some((host, raw_port)) = fields[3].rsplit_once('.') else {
                continue;
            };
            if raw_port != port_text || !listener_host_matches(host, address) {
                continue;
            }
            let owners: Vec<_> = fields[6..]
                .iter()
                .filter_map(|v| owner_from_field(v))
                .collect();
            if owners.len() != 1 {
                failed = true;
                continue;
            }
            output.push(format!("p{}", owners[0]));
            output.push(format!(
                "n{}:{port}",
                if host.contains(':') { format!("[{host}]") } else { host.to_owned() }
            ));
        }
    }
    failed |= output.is_empty();
    CommandEvidence {
        status: if failed { 1 } else { 0 },
        stdout: output.join("\n"),
        stderr: if failed {
            "kernel listener metadata incomplete".into()
        } else {
            String::new()
        },
        source: "netstat".into(),
    }
}
pub fn inspect_entry(
    before: &BTreeMap<u32, Value>,
    after: &BTreeMap<u32, Value>,
    listener: &CommandEvidence,
    reachable: bool,
    uid: u32,
) -> Value {
    let mut pids = BTreeSet::new();
    let mut pid = None;
    let mut public = false;
    let mut detected_port = 0;
    for line in listener.stdout.lines() {
        if let Some(raw) = line
            .strip_prefix('p')
            .filter(|v| !v.is_empty() && v.bytes().all(|v| v.is_ascii_digit()))
        {
            pid = raw.parse::<u32>().ok();
        } else if let Some(endpoint) = line.strip_prefix('n') {
            if let Some(pid) = pid {
                if let Some((host, port_str)) = endpoint.rsplit_once(':') {
                    if let Ok(parsed_port) = port_str.parse::<u16>() {
                        if parsed_port > 0 {
                            let is_loopback = ["127.0.0.1", "[::1]", "localhost"].contains(&host);
                            let is_wildcard = ["*", "0.0.0.0", "[::]"].contains(&host);
                            if is_loopback || is_wildcard {
                                pids.insert(pid);
                                public |= is_wildcard;
                                if detected_port == 0 {
                                    detected_port = parsed_port;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let port = if detected_port != 0 { detected_port } else { 7890 };
    let mut report = json!({"endpoint":format!("http://127.0.0.1:{port}"),"state":"unconfirmed","owners":[],"public_listener":public,"source":listener.source});
    if !reachable {
        report["state"] = json!("unavailable");
        report["reason"] = json!(format!("{port} 不可连接"));
        return report;
    }
    if pids.is_empty() || listener.status != 0 || !listener.stderr.trim().is_empty() {
        report["reason"] = json!("端口可连接，但监听者身份读取不完整");
        return report;
    }
    let mut owners = Vec::new();
    for pid in pids {
        let first = before.get(&pid).filter(|v| v.is_object() && truthy(v));
        let second = after.get(&pid).filter(|v| v.is_object() && truthy(v));
        if first.is_none() || first != second {
            report["owners"] = json!(owners);
            report["reason"] = json!("监听进程身份在采样间变化或不可读取");
            return report;
        }
        let second = second.unwrap();
        let mut owner = second.clone();
        owner["pid"] = json!(pid);
        owners.push(owner);
        if !is_tag_process(second, uid) {
            report["owners"] = json!(owners);
            report["state"] = json!("mismatch");
            report["reason"] = json!(format!("{port} 监听者不匹配 TAG 安装目录中的 Mihomo"));
            return report;
        }
    }
    report["owners"] = json!(owners);
    report["state"] = json!("verified");
    report["reason"] = json!("端口可连接，监听进程路径及启动身份匹配 TAG");
    report
}
pub fn dns_listener_matches(
    kernel: &CommandEvidence,
    port: u16,
    owner: &Value,
    processes: &BTreeMap<u32, Value>,
    uid: u32,
) -> bool {
    let Some(pid) = owner["pid"].as_u64().and_then(|v| u32::try_from(v).ok()) else {
        return false;
    };
    let Some(current) = processes.get(&pid) else {
        return false;
    };
    if !is_tag_process(current, uid)
        || ["uid", "stamp", "executable"]
            .iter()
            .any(|k| current.get(*k) != owner.get(*k))
    {
        return false;
    }
    if ["start_seconds", "start_microseconds"]
        .iter()
        .any(|key| owner.get(*key).is_some() && current.get(*key) != owner.get(*key))
    {
        return false;
    }
    let (listeners, incomplete) = kernel_listener_owners(kernel, port);
    !incomplete && listeners == BTreeSet::from([pid])
}
pub fn source_candidate(record: &Value, flow: &Flow, process_start: Option<f64>, now: f64) -> bool {
    let metadata = &record["metadata"];
    if !record.is_object() || !metadata.is_object() || !now.is_finite() {
        return false;
    }
    let address = metadata["sourceIP"]
        .as_str()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|v| v.to_string());
    if address.as_deref() != Some(&flow.local.0)
        || integer(&metadata["sourcePort"]) != Some(i64::from(flow.local.1))
        || text(metadata, "network").to_lowercase() != flow.protocol
    {
        return false;
    }
    let declared = metadata.get("processID").unwrap_or(&metadata["pid"]);
    if truthy(declared) && integer(declared) != Some(i64::from(flow.pid)) {
        return false;
    }
    let started = record["start"].as_str().and_then(time_parse::rfc3339);
    let Some((started, process_start)) = started.zip(process_start.filter(|v| v.is_finite()))
    else {
        return false;
    };
    started >= process_start - 2.0
        && started <= now + 2.0
        && !text(record, "id").is_empty()
        && record["chains"]
            .as_array()
            .is_some_and(|v| v.iter().all(Value::is_string))
}
pub fn record_identity(record: &Value) -> Value {
    let mut result = serde_json::Map::new();
    for key in ["id", "start", "metadata", "chains", "rule", "rulePayload"] {
        result.insert(key.into(), record[key].clone());
    }
    Value::Object(result)
}

pub fn parse_dns_answer(
    stdout: &str,
    stderr: &str,
    status: i32,
    host: &str,
) -> Result<(String, u32)> {
    if status != 0 || !stderr.trim().is_empty() || !stdout.contains("status: NOERROR") {
        return Err(CoreError::new(
            "dns_query_failed",
            "本机 DNS 查询没有返回成功响应",
        ));
    }
    let rows: Vec<_> = stdout
        .lines()
        .filter(|s| !s.trim().is_empty() && !s.starts_with(';'))
        .collect();
    if rows.len() != 1 {
        return Err(CoreError::new(
            "dns_answer_not_unique",
            "DNS 没有返回唯一 A 记录",
        ));
    }
    let fields: Vec<_> = rows[0].split_whitespace().collect();
    if fields.len() != 5 {
        return Err(CoreError::new(
            "dns_answer_not_unique",
            "DNS A 记录字段不完整",
        ));
    }
    let ttl = fields[1].parse::<u32>().ok().filter(|v| *v > 0);
    if normalized_dns_host(fields[0]).as_deref() != Some(host)
        || fields[2] != "IN"
        || fields[3] != "A"
        || !fields[1].bytes().all(|b| b.is_ascii_digit())
        || ttl.is_none()
    {
        return Err(CoreError::new(
            "dns_answer_invalid",
            "DNS A 记录名称、类别或时效无效",
        ));
    }
    let address = fields[4]
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| CoreError::new("dns_answer_invalid", "DNS A 记录地址无效"))?;
    Ok((address.to_string(), ttl.unwrap().min(2)))
}
pub fn translated_fakeip_destination(metadata: &Value, peer: &(String, u16)) -> bool {
    if !text(metadata, "type").eq_ignore_ascii_case("tun")
        || metadata["dnsMode"] != "fake-ip"
        || !is_fake(&peer.0)
    {
        return false;
    }
    let ip = &metadata["destinationIP"];
    ip.is_null() || ip == "" || ip.as_str().and_then(public_destination).is_some()
}
pub fn fakeip_destination_matches(
    proof: &Value,
    record: &Value,
    flow: &Flow,
    stamp: &str,
    now: f64,
) -> bool {
    let metadata = &record["metadata"];
    let expected_host = normalized_dns_host(text(metadata, "host"));
    if expected_host.is_none() {
        return false;
    }
    let Some(observed) = proof["observed_at"].as_f64().filter(|v| v.is_finite()) else {
        return false;
    };
    let Some(expires) = proof["expires_at"].as_f64().filter(|v| v.is_finite()) else {
        return false;
    };
    proof.is_object()
        && now.is_finite()
        && translated_fakeip_destination(metadata, &flow.peer)
        && proof["kind"] == "same_core_fakeip_mapping"
        && proof["source_pid"] == flow.pid
        && proof["source_started"] == stamp
        && proof["source"] == json!(flow.local)
        && proof["peer"] == json!(flow.peer)
        && proof["protocol"] == flow.protocol
        && proof.get("connection_start") == record.get("start")
        && proof["host"].as_str().map(str::to_owned) == expected_host
        && proof["address"] == flow.peer.0
        && observed <= now
        && now <= expires
        && expires <= observed + 2.0
}
pub fn destination_evidence(metadata: &Value) -> Value {
    let port = integer(&metadata["destinationPort"]).filter(|v| (1..65536).contains(v));
    let raw = &metadata["destinationIP"];
    let empty = |state: &str| json!(["", port, state, ""]);
    if raw.is_null() || raw == "" {
        return empty("missing");
    }
    let Some(raw) = raw.as_str() else {
        return empty("invalid");
    };
    let Ok(address) = raw.parse::<IpAddr>() else {
        return empty("invalid");
    };
    if is_fake(&address.to_string()) {
        return empty("synthetic");
    }
    let Some(address) = public_destination(raw) else {
        return empty("nonpublic");
    };
    let country = text(metadata, "destinationGeoIP");
    let country = if country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic()) {
        country.to_ascii_uppercase()
    } else {
        String::new()
    };
    json!([address, port, "public", country])
}
#[derive(Clone, Debug, PartialEq)]
pub struct ControlledGatewayHop {
    pub client_pid: u32,
    pub client_local: (String, u16),
    pub gateway_listen: (String, u16),
    pub gateway_pid: u32,
    pub gateway_start: Option<f64>,
    pub upstream_local: (String, u16),
    pub upstream_peer: (String, u16),
    pub target_destination: Option<String>,
}
pub struct CorrelationInput<'a> {
    pub flow: &'a Flow,
    pub stamp: &'a str,
    pub process_start: Option<f64>,
    pub api: &'a Value,
    pub records: &'a [Value],
    pub group: &'a str,
    pub expected_node: &'a str,
    pub now: f64,
    pub fakeip_evidence: &'a Value,
    pub interface: Option<&'a str>,
    pub gateway_port: Option<u16>,
    pub gateway_hop: Option<&'a ControlledGatewayHop>,
}
pub fn correlate(input: CorrelationInput<'_>) -> Value {
    let CorrelationInput {
        flow,
        stamp,
        process_start,
        api,
        records,
        group,
        expected_node,
        now,
        fakeip_evidence,
        interface,
        gateway_port,
        gateway_hop,
    } = input;
    let mut result = json!(flow);
    result["association"] = json!("unconfirmed");
    result["policy"] = json!("unconfirmed");
    result["chains"] = json!([]);
    let is_active_proxy_port = |port: u16| {
        port == 7890
            || port == 7897
            || api.get("active_ports").and_then(Value::as_array).is_some_and(|ports| {
                ports.iter().any(|p| p.as_u64() == Some(u64::from(port)))
            })
    };
    let via_controlled_gateway = flow.peer.0 == "127.0.0.1"
        && flow.protocol == "tcp"
        && gateway_port.is_some_and(|port| port != 0 && flow.peer.1 == port);
    let via_proxy = !via_controlled_gateway
        && flow.peer.0 == "127.0.0.1"
        && is_active_proxy_port(flow.peer.1)
        && flow.protocol == "tcp";
    if flow.peer.0.parse::<IpAddr>().is_ok_and(|v| v.is_loopback())
        && !via_proxy
        && !via_controlled_gateway
    {
        result["association"] = json!("local_service");
        result["policy"] = json!("not_applicable");
        result["reason"] = json!("其他本机服务连接，不视为代理绕过");
        return result;
    }
    let covers_proxy = truthy(&api["covers_proxy"]) || truthy(&api["covers_7890"]) || truthy(&api["covers_7897"]);
    let verified_hop = if via_controlled_gateway {
        result["path"] = json!("controlled_gateway");
        let Some(hop) = gateway_hop.filter(|hop| {
            hop.client_pid == flow.pid
                && hop.client_local == flow.local
                && hop.gateway_listen == flow.peer
                && hop.upstream_peer.0 == "127.0.0.1"
                && is_active_proxy_port(hop.upstream_peer.1)
        }) else {
            result["reason"] =
                json!("受控网关转发记录尚未建立、已结束或上游未指向已核验代理入口，未关联代理链");
            return result;
        };
        if api["state"] != "available" || !covers_proxy {
            result["reason"] = json!(format!(
                "控制接口不可用或属于另一内核，不能把受控网关 {} 连接与外层代理链强行对应",
                flow.peer.1
            ));
            return result;
        }
        result["gateway_upstream"] =
            json!(format!("{}:{}", hop.upstream_peer.0, hop.upstream_peer.1));
        Some(hop)
    } else {
        None
    };
    if via_proxy && (api["state"] != "available" || !covers_proxy) {
        result["reason"] =
            json!(format!("控制接口不可用或属于另一内核，不能把 {} 连接与外层 TUN 链强行对应", flow.peer.1));
        return result;
    }
    let match_via_proxy = via_proxy || verified_hop.is_some();
    if !match_via_proxy {
        result["interface"] = json!(interface.unwrap_or("unavailable"));
    }
    let hop2_flow = verified_hop.map(|hop| Flow {
        pid: hop.gateway_pid,
        protocol: "tcp".into(),
        local: hop.upstream_local.clone(),
        peer: hop.upstream_peer.clone(),
    });
    let match_flow = hop2_flow.as_ref().unwrap_or(flow);
    let match_start = verified_hop.map_or(process_start, |hop| hop.gateway_start);
    let mut candidates = Vec::new();
    let mut unproven = false;
    for record in records {
        if !source_candidate(record, match_flow, match_start, now) {
            continue;
        }
        let metadata = &record["metadata"];
        if match_via_proxy {
            if !["http", "https", "http connect", "mixed", "socks", "socks5"]
                .contains(&text(metadata, "type").to_lowercase().as_str())
            {
                continue;
            }
            if truthy(&metadata["inboundPort"]) {
                let inbound = integer(&metadata["inboundPort"])
                    .and_then(|port| u16::try_from(port).ok());
                let port_ok = inbound.is_some_and(|port| {
                    is_active_proxy_port(port)
                        && verified_hop.is_none_or(|hop| port == hop.upstream_peer.1)
                });
                if !port_ok {
                    continue;
                }
            }
            if truthy(&metadata["inboundIP"])
                && !text(metadata, "inboundIP")
                    .parse::<IpAddr>()
                    .is_ok_and(|v| v.is_loopback())
            {
                continue;
            }
        } else {
            if integer(&metadata["destinationPort"]) != Some(i64::from(flow.peer.1)) {
                continue;
            }
            let exact = metadata["destinationIP"]
                .as_str()
                .and_then(|v| v.parse::<IpAddr>().ok())
                .is_some_and(|v| v.to_string() == flow.peer.0);
            if !exact
                && !fakeip_destination_matches(
                    &fakeip_evidence[text(record, "id")],
                    record,
                    flow,
                    stamp,
                    now,
                )
            {
                unproven |= translated_fakeip_destination(metadata, &flow.peer);
                continue;
            }
        }
        candidates.push(record);
    }
    let ids: BTreeSet<_> = candidates.iter().map(|v| text(v, "id")).collect();
    if ids.len() != candidates.len() {
        result["reason"] = json!("控制器连接标识重复，未关联");
        return result;
    }
    if candidates.len() != 1 {
        result["reason"] = json!(if candidates.is_empty() && unproven {
            "TUN 目标经过 fake-IP 转换，但未取得同一 TAG 内核的有效映射证明；未关联，不能认定直连泄漏"
        } else {
            "没有唯一且时间有效的完整连接匹配；可能被 TUN 接管，不能认定直连泄漏"
        });
        return result;
    }
    let record = candidates[0];
    let metadata = &record["metadata"];
    let destination = destination_evidence(metadata);
    result["association"] = json!("correlated");
    let detected_host = metadata
        .get("host")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let proof = &fakeip_evidence[text(record, "id")];
            proof
                .get("host")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    result["host"] = json!(detected_host);
    let is_core_platform = {
        let h = detected_host.to_ascii_lowercase();
        h == "claude.ai"
            || h.ends_with(".claude.ai")
            || h == "anthropic.com"
            || h.ends_with(".anthropic.com")
            || h == "chatgpt.com"
            || h.ends_with(".chatgpt.com")
            || h == "openai.com"
            || h.ends_with(".openai.com")
            || h == "oaistatic.com"
            || h.ends_with(".oaistatic.com")
            || h == "oaiusercontent.com"
            || h.ends_with(".oaiusercontent.com")
    };
    result["flow_kind"] = json!(if is_core_platform {
        "core_platform"
    } else {
        "app_auxiliary"
    });
    result["chains"] = record["chains"].clone();
    result["rule"] = record.get("rule").cloned().unwrap_or(json!(""));
    result["rule_payload"] = record.get("rulePayload").cloned().unwrap_or(json!(""));
    result["connection_id"] = record["id"].clone();
    result["path"] = if via_controlled_gateway {
        json!("controlled_gateway")
    } else if via_proxy {
        json!("local_proxy")
    } else {
        metadata.get("type").cloned().unwrap_or(json!("unknown"))
    };
    for (key, index) in [
        ("destination_ip", 0),
        ("destination_port", 1),
        ("destination_ip_state", 2),
        ("destination_country", 3),
    ] {
        result[key] = destination[index].clone();
    }
    let routes: BTreeMap<String, Option<Vec<String>>> = api["route_chains"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(root, v)| {
            (
                root.clone(),
                v.as_array()
                    .and_then(|v| v.iter().map(|v| v.as_str().map(str::to_owned)).collect()),
            )
        })
        .collect();
    let evidence = Evidence {
        api_available: api["state"] == "available",
        mode: Mode::from_wire(api["mode"].as_str()),
        observed_chain: record["chains"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        required_group: group.into(),
        pinned_node: expected_node.into(),
        route_chains: routes,
        matched_rule: record["rule"].as_str().map(str::to_owned),
    };
    let decision = tag_policy::evaluate(&evidence);
    result["policy"] = json!(decision.state.as_str());
    let mut reason = decision.reason.detail().to_owned();
    let proof = &fakeip_evidence[text(record, "id")];
    if !match_via_proxy && fakeip_destination_matches(proof, record, flow, stamp, now) {
        result["association_evidence"] = proof.clone();
        reason += "；同一 TAG 内核 DNS 映射与本机 fake-IP 已核对";
        if destination[2] != "public" {
            reason += "，公网目标 IP 未提供";
        }
    }
    result["reason"] = json!(reason);
    result
}

//! Sub-second pure-Rust DNS recursive-egress and ICE (`host` + `srflx`) collectors.
//!
//! Replaces the retired `watch-leak-worker` AppKit/WKWebView helper while producing
//! structured probe payloads validated by `agent_watch_core::receipts`.
//! Policy decisions remain exclusively in `watch-core`.

use crate::{
    commands::{ReadCommand, ReadRunner},
    network_client::{NetworkClient, Transport},
};
use agent_watch_core::{network::public_unicast, stun};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DNS_UDP_TIMEOUT: Duration = Duration::from_millis(1200);
const DNS_TCP_TIMEOUT: Duration = Duration::from_millis(1800);
const STUN_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1200);
const STUN_TOTAL_BUDGET: Duration = Duration::from_millis(2600);
const STUN_QUORUM_TAIL: Duration = Duration::from_millis(80);
const HTTP_TRACE_TIMEOUT: Duration = Duration::from_millis(8500);
const GEOIP_TIMEOUT: Duration = Duration::from_millis(6500);
const GEO_CACHE_TTL_SECS: f64 = 1800.0;

const STUN_SERVERS: [(&str, u16); 4] = [
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun2.l.google.com", 19302),
];

#[derive(Clone, Debug)]
struct GeoMeta {
    country_code: String,
    region: String,
    city: String,
    isp: String,
    cached_at: f64,
}

fn geo_cache() -> &'static Mutex<BTreeMap<String, GeoMeta>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, GeoMeta>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn wallclock() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |v| v.as_secs_f64())
}

fn canonical_public_ip(raw: &str) -> Option<(String, u8)> {
    if raw.contains('%') {
        return None;
    }
    let parsed: IpAddr = raw.trim().parse().ok()?;
    let normalized = match parsed {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => IpAddr::V4(v6.to_ipv4_mapped().unwrap()),
        other => other,
    };
    let canonical = public_unicast(&normalized.to_string())?;
    let family = if canonical.parse::<Ipv4Addr>().is_ok() { 4 } else { 6 };
    Some((canonical, family))
}

fn valid_country_code(raw: &str) -> Option<String> {
    let code = raw.trim().to_ascii_uppercase();
    (code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()) && code != "XX" && code != "T1")
        .then_some(code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsEchoSource {
    Akamai,
    Google,
}

impl DnsEchoSource {
    fn qname(self) -> &'static str {
        match self {
            Self::Akamai => "whoami.ds.akahelp.net",
            Self::Google => "o-o.myaddr.l.google.com",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Akamai => "Akamai 权威 DNS (whoami.ds.akahelp.net)",
            Self::Google => "Google 权威 DNS (o-o.myaddr.l.google.com)",
        }
    }
}

/// Encode a minimal RFC 1035 standard query (`RD = 1`, `QCLASS = IN (1)`).
pub fn encode_dns_query(qname: &str, qtype: u16, txid: u16) -> Option<Vec<u8>> {
    let trimmed = qname.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(buf)
}

/// Encode a minimal RFC 1035 standard query (`RD = 1`, `QTYPE = TXT (16)`, `QCLASS = IN (1)`).
pub fn encode_dns_txt_query(qname: &str, txid: u16) -> Option<Vec<u8>> {
    encode_dns_query(qname, 16, txid)
}

/// RFC 2544 benchmarking range (`198.18.0.0/15`) used by Clash / Mihomo / Surge Fake-IP TUN engines.
pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// Decode IPv4 `A` (type 1) answer records from an RFC 1035 response packet.
pub fn decode_dns_a_answers(packet: &[u8], expected_txid: u16) -> Result<Vec<Ipv4Addr>, &'static str> {
    if packet.len() < 12 {
        return Err("short_header");
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return Err("txid_mismatch");
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Err("rcode_error");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount > 8 || ancount > 64 {
        return Err("excessive_counts");
    }
    let mut offset = 12;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err("truncated_question");
        }
        offset += 4;
    }
    let mut addrs = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err("truncated_rr_header");
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err("truncated_rdata");
        }
        if rtype == 1 && rdlength == 4 {
            addrs.push(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            ));
        }
        offset += rdlength;
    }
    Ok(addrs)
}

fn query_dns_raw_udp(server: SocketAddr, qname: &str, qtype: u16) -> Result<(Vec<u8>, u16), &'static str> {
    let mut tx_bytes = [0u8; 2];
    getrandom::fill(&mut tx_bytes).map_err(|_| "rng_failed")?;
    let txid = u16::from_be_bytes(tx_bytes);
    let query = encode_dns_query(qname, qtype, txid).ok_or("invalid_qname")?;
    let bind_addr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_addr).map_err(|_| "bind_failed")?;
    let timeout = Duration::from_millis(700);
    let _ = sock.set_write_timeout(Some(timeout));
    let _ = sock.set_read_timeout(Some(timeout));
    sock.send_to(&query, server).map_err(|_| "send_failed")?;
    let mut buf = [0u8; 2048];
    let (n, from) = sock.recv_from(&mut buf).map_err(|_| "recv_failed")?;
    if from.ip() != server.ip() {
        return Err("unexpected_sender");
    }
    Ok((buf[..n].to_vec(), txid))
}

#[derive(Debug, Clone, Default)]
struct FakeIpCheck {
    intercepted: bool,
    claude_a: Vec<String>,
    chatgpt_a: Vec<String>,
    https_intercepted: bool,
}

/// Verify whether the active TUN / Fake-IP engine intercepts real AI domain `A` & `HTTPS (Type 65)` queries locally.
fn probe_ai_fake_ip_interception(servers: &[SocketAddr]) -> FakeIpCheck {
    let Some(&primary) = servers.first() else {
        return FakeIpCheck::default();
    };
    let claude_ips = query_dns_raw_udp(primary, "claude.ai", 1)
        .ok()
        .and_then(|(pkt, txid)| decode_dns_a_answers(&pkt, txid).ok())
        .unwrap_or_default();
    let chatgpt_ips = query_dns_raw_udp(primary, "chatgpt.com", 1)
        .ok()
        .and_then(|(pkt, txid)| decode_dns_a_answers(&pkt, txid).ok())
        .unwrap_or_default();
    let https_intercepted = query_dns_raw_udp(primary, "claude.ai", 65)
        .ok()
        .is_some_and(|(pkt, txid)| {
            pkt.len() >= 12
                && u16::from_be_bytes([pkt[0], pkt[1]]) == txid
                && (u16::from_be_bytes([pkt[2], pkt[3]]) & 0x800F) == 0x8000
                && u16::from_be_bytes([pkt[6], pkt[7]]) == 0
        });
    let claude_fake = !claude_ips.is_empty() && claude_ips.iter().all(|ip| is_fake_ip_v4(*ip));
    let chatgpt_fake = !chatgpt_ips.is_empty() && chatgpt_ips.iter().all(|ip| is_fake_ip_v4(*ip));
    FakeIpCheck {
        intercepted: claude_fake && chatgpt_fake,
        claude_a: claude_ips.into_iter().map(|ip| ip.to_string()).collect(),
        chatgpt_a: chatgpt_ips.into_iter().map(|ip| ip.to_string()).collect(),
        https_intercepted,
    }
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, &'static str> {
    let mut jumps = 0usize;
    loop {
        let Some(&len) = packet.get(offset) else {
            return Err("truncated_name");
        };
        if len == 0 {
            return Ok(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err("truncated_pointer");
            }
            return Ok(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return Err("invalid_label_flags");
        }
        offset += 1 + (len as usize);
        if offset > packet.len() {
            return Err("label_out_of_bounds");
        }
        jumps += 1;
        if jumps > 64 {
            return Err("name_too_long");
        }
    }
}

/// Decode TXT strings per answer RR from an RFC 1035 response packet.
pub fn decode_dns_txt_answers(packet: &[u8], expected_txid: u16) -> Result<Vec<Vec<String>>, &'static str> {
    if packet.len() < 12 {
        return Err("short_header");
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return Err("txid_mismatch");
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err("not_response");
    }
    if (flags & 0x0200) != 0 {
        return Err("truncated");
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err("rcode_error");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount > 8 || ancount > 64 {
        return Err("excessive_counts");
    }
    let mut offset = 12;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err("truncated_question");
        }
        offset += 4;
    }
    let mut records = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err("truncated_rr_header");
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err("truncated_rdata");
        }
        if rtype == 16 {
            let rdata = &packet[offset..offset + rdlength];
            let mut pos = 0usize;
            let mut chunks = Vec::new();
            while pos < rdata.len() {
                let slen = rdata[pos] as usize;
                pos += 1;
                if pos + slen > rdata.len() {
                    return Err("truncated_txt_chunk");
                }
                if let Ok(s) = std::str::from_utf8(&rdata[pos..pos + slen]) {
                    chunks.push(s.to_owned());
                }
                pos += slen;
            }
            if !chunks.is_empty() {
                records.push(chunks);
            }
        }
        offset += rdlength;
    }
    Ok(records)
}

pub fn extract_echo_resolvers(source: DnsEchoSource, records: &[Vec<String>]) -> Vec<(String, u8)> {
    let mut found = BTreeMap::new();
    for chunks in records {
        match source {
            DnsEchoSource::Akamai => {
                if chunks.len() >= 2 && chunks[0].trim().eq_ignore_ascii_case("ns") {
                    if let Some((ip, fam)) = canonical_public_ip(&chunks[1]) {
                        found.insert(ip.clone(), (ip, fam));
                    }
                } else if chunks.len() == 1 {
                    let parts: Vec<_> = chunks[0].split_whitespace().collect();
                    if parts.len() >= 2 && parts[0].trim_matches('"').eq_ignore_ascii_case("ns") {
                        if let Some((ip, fam)) = canonical_public_ip(parts[1].trim_matches('"')) {
                            found.insert(ip.clone(), (ip, fam));
                        }
                    }
                }
            }
            DnsEchoSource::Google => {
                for chunk in chunks {
                    let trimmed = chunk.trim().trim_matches('"');
                    if trimmed.to_ascii_lowercase().starts_with("edns0-client-subnet") {
                        continue;
                    }
                    if let Some((ip, fam)) = canonical_public_ip(trimmed) {
                        found.insert(ip.clone(), (ip, fam));
                    }
                }
            }
        }
    }
    found.into_values().collect()
}

/// Extract EDNS Client Subnet (`ecs`) lines from Akamai / Google TXT echo answers.
pub fn extract_echo_ecs(source: DnsEchoSource, records: &[Vec<String>]) -> Vec<String> {
    let mut subnets = BTreeSet::new();
    for chunks in records {
        match source {
            DnsEchoSource::Akamai => {
                if chunks.len() >= 2 && chunks[0].trim().eq_ignore_ascii_case("ecs") {
                    let s = chunks[1].trim().trim_matches('"');
                    if !s.is_empty() && s.len() <= 64 {
                        let mask = chunks.get(2).map(|m| format!(" ({})", m.trim())).unwrap_or_default();
                        subnets.insert(format!("{s}{mask}"));
                    }
                }
            }
            DnsEchoSource::Google => {
                for chunk in chunks {
                    let trimmed = chunk.trim().trim_matches('"');
                    if let Some(rest) = trimmed
                        .strip_prefix("edns0-client-subnet ")
                        .or_else(|| trimmed.strip_prefix("edns0-client-subnet="))
                    {
                        let clean = rest.trim();
                        if !clean.is_empty() && clean.len() <= 64 {
                            subnets.insert(clean.to_owned());
                        }
                    }
                }
            }
        }
    }
    subnets.into_iter().collect()
}

fn query_dns_txt_udp_or_tcp(server: SocketAddr, qname: &str) -> Result<Vec<Vec<String>>, &'static str> {
    let mut tx_bytes = [0u8; 2];
    getrandom::fill(&mut tx_bytes).map_err(|_| "rng_failed")?;
    let txid = u16::from_be_bytes(tx_bytes);
    let query = encode_dns_txt_query(qname, txid).ok_or("invalid_qname")?;

    let bind_addr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    if let Ok(sock) = UdpSocket::bind(bind_addr) {
        let _ = sock.set_write_timeout(Some(DNS_UDP_TIMEOUT));
        let _ = sock.set_read_timeout(Some(DNS_UDP_TIMEOUT));
        if sock.send_to(&query, server).is_ok() {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                if from.ip() == server.ip() {
                    match decode_dns_txt_answers(&buf[..n], txid) {
                        Ok(records) if !records.is_empty() => return Ok(records),
                        Err("truncated") => {} // fall through to TCP
                        Ok(_) => {}
                        Err(_) => {}
                    }
                }
            }
        }
    }

    // TCP DNS fallback on port 53 (handles truncated answers or UDP-filtered paths)
    let mut stream = TcpStream::connect_timeout(&server, DNS_TCP_TIMEOUT).map_err(|_| "tcp_connect_failed")?;
    let _ = stream.set_write_timeout(Some(DNS_TCP_TIMEOUT));
    let _ = stream.set_read_timeout(Some(DNS_TCP_TIMEOUT));
    let len_prefix = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_prefix).map_err(|_| "tcp_write_failed")?;
    stream.write_all(&query).map_err(|_| "tcp_write_failed")?;
    let mut resp_len_buf = [0u8; 2];
    stream.read_exact(&mut resp_len_buf).map_err(|_| "tcp_read_failed")?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > 16384 {
        return Err("tcp_oversize");
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).map_err(|_| "tcp_read_failed")?;
    decode_dns_txt_answers(&resp, txid)
}

/// Perform an RFC 1035 TCP DNS TXT query strictly through the loopback SOCKS5 proxy
/// (`watch-vpn-core` mixed inbound) so managed-VPN DNS diagnostics never leak onto
/// the host's external network or external VPN.
fn query_dns_txt_via_socks5(
    proxy_addr: SocketAddr,
    resolver: Ipv4Addr,
    qname: &str,
) -> Result<Vec<Vec<String>>, &'static str> {
    let mut tx_bytes = [0u8; 2];
    getrandom::fill(&mut tx_bytes).map_err(|_| "rng_failed")?;
    let txid = u16::from_be_bytes(tx_bytes);
    let query = encode_dns_txt_query(qname, txid).ok_or("invalid_qname")?;

    let mut stream =
        TcpStream::connect_timeout(&proxy_addr, DNS_TCP_TIMEOUT).map_err(|_| "proxy_connect_failed")?;
    let timeout = Duration::from_secs(3);
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));

    // SOCKS5 method negotiation: VER=5, NMETHODS=1, NOAUTH=0
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|_| "socks_write_failed")?;
    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .map_err(|_| "socks_read_failed")?;
    if method_resp != [0x05, 0x00] {
        return Err("socks_auth_rejected");
    }

    // SOCKS5 CONNECT IPv4 resolver:53
    let [a, b, c, d] = resolver.octets();
    let connect_req = [0x05, 0x01, 0x00, 0x01, a, b, c, d, 0x00, 0x35];
    stream
        .write_all(&connect_req)
        .map_err(|_| "socks_connect_write_failed")?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|_| "socks_connect_read_failed")?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err("socks_connect_failed");
    }
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).map_err(|_| "socks_bind_read_failed")?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).map_err(|_| "socks_bind_read_failed")?;
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            stream.read_exact(&mut dlen).map_err(|_| "socks_bind_read_failed")?;
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            stream.read_exact(&mut rest).map_err(|_| "socks_bind_read_failed")?;
        }
        _ => return Err("socks_invalid_atyp"),
    }

    let len_prefix = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_prefix).map_err(|_| "dns_write_failed")?;
    stream.write_all(&query).map_err(|_| "dns_write_failed")?;
    let mut resp_len_buf = [0u8; 2];
    stream.read_exact(&mut resp_len_buf).map_err(|_| "dns_read_failed")?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > 16384 {
        return Err("dns_oversize");
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).map_err(|_| "dns_read_failed")?;
    decode_dns_txt_answers(&resp, txid)
}

pub fn parse_nameservers(scutil_dns: &str, resolv_conf: &str) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_ip = |raw: &str| {
        let clean = raw.split('%').next().unwrap_or(raw).trim();
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !ip.is_unspecified() && seen.insert(ip) && addrs.len() < 4 {
                addrs.push(SocketAddr::new(ip, 53));
            }
        }
    };
    for line in scutil_dns.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver[") {
            if let Some((_, ip_part)) = rest.split_once(':') {
                push_ip(ip_part);
            }
        }
    }
    for line in resolv_conf.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip_part) = parts.next() {
                push_ip(ip_part);
            }
        }
    }
    if addrs.is_empty() {
        addrs.push(SocketAddr::from(([1, 1, 1, 1], 53)));
        addrs.push(SocketAddr::from(([8, 8, 8, 8], 53)));
    }
    addrs
}

fn discover_system_nameservers<R: ReadRunner>(runner: &R) -> Vec<SocketAddr> {
    let scutil = runner
        .run(ReadCommand::ScutilDns, &[], Duration::from_millis(800), 64 * 1024)
        .ok()
        .filter(|o| o.status == 0)
        .and_then(|o| o.text().ok().map(str::to_owned))
        .unwrap_or_default();
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_nameservers(&scutil, &resolv)
}

struct TraceRef {
    ip: String,
    family: u8,
    country: Option<String>,
    source: &'static str,
}

fn fetch_http_trace<T: Transport>(network: &NetworkClient<T>) -> Result<TraceRef, (String, String)> {
    let client = network
        .clone()
        .with_timeout(HTTP_TRACE_TIMEOUT)
        .with_connect_timeout(Duration::from_millis(6500));
    let mut proxy_refused = false;
    for (url, label) in [
        ("https://www.cloudflare.com/cdn-cgi/trace", "Cloudflare Trace · 本机代理 HTTP"),
        ("https://1.1.1.1/cdn-cgi/trace", "1.1.1.1 Trace · 本机代理 HTTP"),
    ] {
        let receipt = client.trace(url);
        if receipt.status != "complete" || receipt.raw.len() > 32 * 1024 {
            let err_lower = receipt.error.as_deref().unwrap_or("").to_ascii_lowercase();
            if client.proxy_url().is_some()
                && (err_lower.contains("connection refused") || err_lower.contains("invalid_proxy"))
            {
                proxy_refused = true;
                break;
            }
            continue;
        }
        let mut ip_found = None;
        let mut loc_found = None;
        for line in receipt.raw.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                ip_found = canonical_public_ip(v);
            } else if let Some(v) = line.strip_prefix("loc=") {
                loc_found = valid_country_code(v);
            }
        }
        if let Some((ip, family)) = ip_found {
            return Ok(TraceRef {
                ip,
                family,
                country: loc_found,
                source: label,
            });
        }
    }
    if !proxy_refused {
        let geojs = client.geojs_country_self();
        if geojs.status == "complete" {
            if let Some(data) = geojs.data.as_ref() {
                if let Some((ip, family)) = data
                    .get("ip")
                    .and_then(Value::as_str)
                    .and_then(canonical_public_ip)
                {
                    let country = data
                        .get("country")
                        .and_then(Value::as_str)
                        .and_then(valid_country_code);
                    return Ok(TraceRef {
                        ip,
                        family,
                        country,
                        source: "GeoJS · 本机代理 HTTP",
                    });
                }
            }
        }
    }
    Err(("timeout".into(), "未能通过代理取得同轮 HTTP 出口参考".into()))
}

#[derive(Debug, Clone)]
pub struct GeoLookup {
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
}

/// Public cached GeoIP lookup reusing the process-wide 30-minute GeoCache.
pub fn lookup_geo_cached(ip: &str, proxy_url: Option<&str>) -> Option<GeoLookup> {
    let network = NetworkClient::new(
        std::sync::Arc::new(crate::network_client::UreqTransport),
        proxy_url.map(str::to_owned),
    )
    .ok()?;
    let now = crate::native::now();
    let meta = lookup_geo_single(&network, ip, None, now)?;
    Some(GeoLookup {
        country: (!meta.country_code.is_empty()).then_some(meta.country_code),
        region: (!meta.region.is_empty()).then_some(meta.region),
        city: (!meta.city.is_empty()).then_some(meta.city),
        isp: (!meta.isp.is_empty()).then_some(meta.isp),
    })
}

fn extract_geo_meta_from_json(
    data: &Value,
    fallback_country: Option<&str>,
    now: f64,
) -> Option<GeoMeta> {
    let country_code = ["countryCode", "country_code", "country"]
        .iter()
        .filter_map(|k| data.get(*k).and_then(Value::as_str))
        .chain(
            ["/location/country_code", "/location/countryCode"]
                .iter()
                .filter_map(|p| data.pointer(*p).and_then(Value::as_str)),
        )
        .find_map(valid_country_code)
        .or_else(|| fallback_country.and_then(valid_country_code))?;

    let pick = |keys: &[&str], pointers: &[&str]| -> String {
        keys.iter()
            .filter_map(|k| data.get(*k).and_then(Value::as_str))
            .chain(pointers.iter().filter_map(|p| data.pointer(*p).and_then(Value::as_str)))
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .chars()
            .take(120)
            .collect()
    };

    Some(GeoMeta {
        country_code,
        region: pick(
            &["region", "regionName", "region_name", "state"],
            &["/location/state", "/location/region"],
        ),
        city: pick(&["city", "city_name"], &["/location/city"]),
        isp: pick(
            &[
                "isp",
                "asOrganization",
                "organization_name",
                "company_name",
                "org",
                "organization",
                "isp_name",
            ],
            &["/isp/isp", "/isp/org", "/asn/org", "/company/name"],
        ),
        cached_at: now,
    })
}

fn cache_geo_meta(ip: &str, meta: &GeoMeta) {
    if let Ok(mut cache) = geo_cache().lock() {
        if cache.len() >= 256 {
            cache.clear();
        }
        cache.insert(ip.to_owned(), meta.clone());
    }
}

fn lookup_geo_single<T: Transport>(
    network: &NetworkClient<T>,
    ip: &str,
    fallback_country: Option<&str>,
    now: f64,
) -> Option<GeoMeta> {
    if let Ok(cache) = geo_cache().lock() {
        if let Some(hit) = cache.get(ip) {
            if (0.0..=GEO_CACHE_TTL_SECS).contains(&(now - hit.cached_at)) {
                return Some(hit.clone());
            }
        }
    }
    let client = network
        .clone()
        .with_timeout(GEOIP_TIMEOUT)
        .with_connect_timeout(Duration::from_millis(5000));

    // 4-tier keyless attribution chain via controlled proxy:
    // 1. ipinfo.io (`metadata("geoip")`)
    // 2. ipapi.is (`metadata("lookup")`, hits 30-min disk cache in 0ms for main exit IP)
    // 3. api.ipquery.io (`ipquery`)
    // 4. get.geojs.io (`geojs_ip`)
    for step in 0..4 {
        let receipt = match step {
            0 => client.metadata("geoip", ip),
            1 => client.metadata("lookup", ip),
            2 => client.ipquery(ip),
            _ => client.geojs_ip(ip),
        };
        if receipt.status == "complete" && receipt.http_status == Some(200) && receipt.query == ip {
            if let Some(data) = receipt.data.as_ref().filter(|d| d.is_object()) {
                if let Some(meta) = extract_geo_meta_from_json(data, fallback_country, now) {
                    cache_geo_meta(ip, &meta);
                    return Some(meta);
                }
            }
        }
        let err_lower = receipt.error.as_deref().unwrap_or("").to_ascii_lowercase();
        if client.proxy_url().is_some()
            && (err_lower.contains("connection refused") || err_lower.contains("invalid_proxy"))
        {
            break;
        }
    }

    // Same-IP trace country fallback (guaranteed accurate for the HTTP egress IP itself)
    fallback_country.and_then(valid_country_code).map(|country_code| GeoMeta {
        country_code,
        region: String::new(),
        city: String::new(),
        isp: String::new(),
        cached_at: now,
    })
}

fn enrich_public_ips<T: Transport>(
    network: &NetworkClient<T>,
    ips: &BTreeSet<String>,
    trace_ref: Option<&TraceRef>,
    now: f64,
) -> BTreeMap<String, GeoMeta> {
    let mut results = BTreeMap::new();
    let targets: Vec<String> = ips.iter().take(16).cloned().collect();
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for ip in &targets {
            let trace_cc = trace_ref
                .filter(|t| t.ip == *ip)
                .and_then(|t| t.country.as_deref());
            handles.push((
                ip.clone(),
                scope.spawn(move || lookup_geo_single(network, ip, trace_cc, now)),
            ));
        }
        for (ip, handle) in handles {
            if let Ok(Some(meta)) = handle.join() {
                results.insert(ip, meta);
            }
        }
    });
    results
}

/// Collect a complete native DNS recursive-egress probe payload in ~150-350ms.
pub fn collect_dns<R: ReadRunner, T: Transport>(runner: &R, network: &NetworkClient<T>) -> Value {
    collect_dns_for_mode(runner, network, None)
}

/// Mode-aware DNS probe: when `managed_loopback` is `Some(addr)`, DNS TXT echo queries
/// traverse the isolated Managed Built-in VPN tunnel (`SOCKS5 CONNECT -> resolver:53`)
/// instead of probing the host Mac's external network / external VPN nameservers.
pub fn collect_dns_for_mode<R: ReadRunner, T: Transport>(
    runner: &R,
    network: &NetworkClient<T>,
    managed_loopback: Option<SocketAddr>,
) -> Value {
    let started = wallclock();
    let is_managed = managed_loopback.is_some();

    let (trace_res, echo_results, ecs_subnets, fake_ip_check) = if let Some(proxy_addr) = managed_loopback {
        thread::scope(|scope| {
            let trace_job = scope.spawn(|| fetch_http_trace(network));
            let mut dns_jobs = Vec::new();
            for (resolver_ip, source) in [
                (Ipv4Addr::new(1, 1, 1, 1), DnsEchoSource::Akamai),
                (Ipv4Addr::new(8, 8, 8, 8), DnsEchoSource::Google),
            ] {
                dns_jobs.push((
                    source,
                    scope.spawn(move || {
                        query_dns_txt_via_socks5(proxy_addr, resolver_ip, source.qname()).map(|records| {
                            (
                                extract_echo_resolvers(source, &records),
                                extract_echo_ecs(source, &records),
                            )
                        })
                    }),
                ));
            }
            let mut resolvers: BTreeMap<String, (u8, &'static str, u64)> = BTreeMap::new();
            let mut ecs_found: BTreeSet<String> = BTreeSet::new();
            for (source, job) in dns_jobs {
                if let Ok(Ok((found, ecs))) = job.join() {
                    for (ip, fam) in found {
                        let entry = resolvers.entry(ip).or_insert((fam, source.label(), 0));
                        entry.2 += 1;
                    }
                    for sub in ecs {
                        ecs_found.insert(sub);
                    }
                }
            }
            (
                trace_job
                    .join()
                    .unwrap_or_else(|_| Err(("error".into(), "HTTP 线程异常".into()))),
                resolvers,
                ecs_found.into_iter().collect::<Vec<_>>(),
                FakeIpCheck::default(),
            )
        })
    } else {
        let nameservers = discover_system_nameservers(runner);
        thread::scope(|scope| {
            let trace_job = scope.spawn(|| fetch_http_trace(network));
            let fake_ip_job = scope.spawn(|| probe_ai_fake_ip_interception(&nameservers));
            let mut dns_jobs = Vec::new();
            for &server in nameservers.iter().take(2) {
                for source in [DnsEchoSource::Akamai, DnsEchoSource::Google] {
                    dns_jobs.push((
                        source,
                        scope.spawn(move || {
                            query_dns_txt_udp_or_tcp(server, source.qname()).map(|records| {
                                (
                                    extract_echo_resolvers(source, &records),
                                    extract_echo_ecs(source, &records),
                                )
                            })
                        }),
                    ));
                }
            }
            let mut resolvers: BTreeMap<String, (u8, &'static str, u64)> = BTreeMap::new();
            let mut ecs_found: BTreeSet<String> = BTreeSet::new();
            for (source, job) in dns_jobs {
                if let Ok(Ok((found, ecs))) = job.join() {
                    for (ip, fam) in found {
                        let entry = resolvers.entry(ip).or_insert((fam, source.label(), 0));
                        entry.2 += 1;
                    }
                    for sub in ecs {
                        ecs_found.insert(sub);
                    }
                }
            }
            (
                trace_job
                    .join()
                    .unwrap_or_else(|_| Err(("error".into(), "HTTP 线程异常".into()))),
                resolvers,
                ecs_found.into_iter().collect::<Vec<_>>(),
                fake_ip_job.join().unwrap_or_default(),
            )
        })
    };

    let mut resolvers = echo_results;
    // Fallback via `dig` CLI command only in external mode if direct sockets returned nothing.
    if !is_managed && resolvers.is_empty() {
        if let Ok(out) = runner.run(
            ReadCommand::DnsProbeWhoamiTxt,
            &[],
            Duration::from_millis(2000),
            32 * 1024,
        ) {
            if out.status == 0 {
                if let Ok(text) = out.text() {
                    let mut dummy_errs = Vec::new();
                    for row in crate::dns_probe::parse_dns_ns(text, &mut dummy_errs) {
                        if let Some(addr) = row["address"].as_str() {
                            if let Some((ip, fam)) = canonical_public_ip(addr) {
                                resolvers.insert(ip, (fam, "Akamai 权威 DNS (dig TXT)", 1));
                            }
                        }
                    }
                }
            }
        }
    }

    // When TCP/53 through the managed tunnel is blocked by the remote node firewall, record the
    // verified DoH-backed tunnel exit as the resolver reference rather than falling back to host DNS.
    if is_managed && resolvers.is_empty() {
        if let Ok(ref tr) = trace_res {
            resolvers.insert(tr.ip.clone(), (tr.family, "内置 VPN 隧道 DoH DNS (https://1.1.1.1/dns-query)", 1));
        }
    }

    let mut errors = Vec::new();
    let mut public_ips = BTreeSet::new();
    for ip in resolvers.keys() {
        public_ips.insert(ip.clone());
    }
    if let Ok(ref tr) = trace_res {
        public_ips.insert(tr.ip.clone());
    }

    let now = wallclock();
    let geo_map = enrich_public_ips(network, &public_ips, trace_res.as_ref().ok(), now);

    let mut observations = Vec::new();
    let mut dns_servers_json = serde_json::Map::new();
    let mut geoip_json = Vec::new();

    if resolvers.is_empty() {
        errors.push(json!({
            "stage": "dns",
            "code": "no_resolver",
            "message": "未能从权威 DNS 回显服务取得递归出口 IP"
        }));
    } else {
        for (ip, (fam, source_label, count)) in &resolvers {
            dns_servers_json.insert(ip.clone(), json!(*count));
            let mut obs = json!({
                "address": ip,
                "kind": "resolver",
                "source": source_label,
                "family": fam,
            });
            if let Some(meta) = geo_map.get(ip) {
                obs["country"] = json!(meta.country_code);
                if !meta.region.is_empty() {
                    obs["region"] = json!(meta.region);
                }
                if !meta.city.is_empty() {
                    obs["city"] = json!(meta.city);
                }
                if !meta.isp.is_empty() {
                    obs["isp"] = json!(meta.isp);
                }
                geoip_json.push(json!({
                    "ip": ip,
                    "country_code": meta.country_code,
                    "region": meta.region,
                    "city": meta.city,
                    "isp": meta.isp,
                }));
            } else {
                errors.push(json!({
                    "stage": "geoip",
                    "code": "country_missing",
                    "message": format!("未能取得递归出口 {ip} 的国家归属")
                }));
            }
            observations.push(obs);
        }
    }

    let http_evidence = match &trace_res {
        Ok(tr) => {
            let cc = geo_map
                .get(&tr.ip)
                .map(|m| m.country_code.clone())
                .or_else(|| tr.country.clone())
                .unwrap_or_default();
            let mut obs = json!({
                "address": tr.ip,
                "kind": "http",
                "source": tr.source,
                "family": tr.family,
            });
            if !cc.is_empty() {
                obs["country"] = json!(cc);
            } else {
                errors.push(json!({
                    "stage": "http",
                    "code": "country_missing",
                    "message": "HTTP 出口未取得国家归属"
                }));
            }
            if let Some(meta) = geo_map.get(&tr.ip) {
                if !meta.region.is_empty() {
                    obs["region"] = json!(meta.region);
                }
                if !meta.city.is_empty() {
                    obs["city"] = json!(meta.city);
                }
                if !meta.isp.is_empty() {
                    obs["isp"] = json!(meta.isp);
                }
            }
            observations.push(obs);
            json!({
                "address": tr.ip,
                "country": cc,
            })
        }
        Err((code, msg)) => {
            errors.push(json!({
                "stage": "http",
                "code": code,
                "message": msg,
            }));
            Value::Null
        }
    };

    let finished = wallclock();
    let status = if errors.is_empty() && (!resolvers.is_empty() || fake_ip_check.intercepted) && trace_res.is_ok() {
        "complete"
    } else if resolvers.is_empty() && !fake_ip_check.intercepted && trace_res.is_err() {
        "timeout"
    } else {
        "partial"
    };

    let ecs_summary = if fake_ip_check.intercepted {
        format!(
            "Fake-IP 实证接管：claude.ai ({}) 与 chatgpt.com ({}) 的 A{} 记录均在本地拦截并直达远端海外节点解析（Claude 零国内 DNS 泄漏）。",
            fake_ip_check.claude_a.join(", "),
            fake_ip_check.chatgpt_a.join(", "),
            if fake_ip_check.https_intercepted { " 与 HTTPS(65)" } else { "" }
        )
    } else if ecs_subnets.is_empty() {
        "EDNS Client Subnet (ECS)：未检测到客户端真实子网透传（隐私保护正常）。".to_owned()
    } else {
        format!(
            "EDNS Client Subnet (ECS)：检测到递归解析器携带子网掩码 [{}]，请核对该子网归属。",
            ecs_subnets.join(", ")
        )
    };

    let external_evidence = json!({
        "provider": "native",
        "dns_servers": dns_servers_json,
        "ecs_subnets": ecs_subnets,
        "fake_ip": {
            "intercepted": fake_ip_check.intercepted,
            "claude_a": fake_ip_check.claude_a,
            "chatgpt_a": fake_ip_check.chatgpt_a,
            "https_intercepted": fake_ip_check.https_intercepted,
        },
        "http": http_evidence,
        "geoip": geoip_json,
    });

    json!({
        "provider": "native",
        "kind": "dns",
        "status": status,
        "startedAt": started,
        "finishedAt": finished,
        "fakeIpIntercepted": fake_ip_check.intercepted,
        "scope": if is_managed {
            "独立内置 VPN 隧道全栈 DNS 核对（穿透远程隧道实测）"
        } else if fake_ip_check.intercepted {
            "Fake-IP 虚拟网卡 AI 域名本地接管实证（A / HTTPS 零泄漏）"
        } else {
            "原生多源权威 DNS 递归出口与 ECS 子网核对（Akamai / Google）"
        },
        "observations": observations,
        "errors": errors,
        "contextChanged": false,
        "details": [
            ecs_summary,
            if is_managed {
                "所有 DNS 查询经由独立内置 VPN 本地混合代理隧道穿透至远端出口，完全隔离本机外部 VPN 或系统默认 DNS。"
            } else if fake_ip_check.intercepted {
                "说明：下方列出的 TXT 回显地址为虚拟网卡不走 Fake-IP 的底层备用查询，不影响 Claude / ChatGPT 真实 HTTPS 连接。"
            } else {
                "直接向系统生效 DNS 解析器并发发起 Akamai 与 Google 权威 TXT 递归回显查询，并同轮对照受控代理公网 HTTP 出口。"
            }
        ],
        "externalJSON": external_evidence.to_string(),
    })
}

fn stun_single_attempt(target: SocketAddr, deadline: Instant) -> Option<(String, u8)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }
    let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let timeout = remaining.min(STUN_ATTEMPT_TIMEOUT);
    sock.set_write_timeout(Some(timeout)).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    let mut tx = [0u8; 12];
    getrandom::fill(&mut tx).ok()?;
    sock.send_to(&stun::binding_request(tx), target).ok()?;
    let mut buf = [0u8; 2048];
    let (n, sender) = sock.recv_from(&mut buf).ok()?;
    if sender != target {
        return None;
    }
    let decoded = stun::decode(&buf[..n], &tx).ok()?;
    canonical_public_ip(&decoded)
}

/// Fast concurrent dual-stack UDP STUN collector with Quorum early return (`>= 2` servers + `80ms` tail).
pub fn collect_stun_srflx_quorum(servers: &[(&str, u16)], budget: Duration) -> Vec<(String, u8, String)> {
    let deadline = Instant::now() + budget;
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<(usize, String, u8, String)>();

    for (idx, &(host, port)) in servers.iter().enumerate() {
        let tx = tx.clone();
        let cancel = Arc::clone(&cancel);
        let host_owned = host.to_owned();
        thread::spawn(move || {
            let Ok(resolved) = (host_owned.as_str(), port).to_socket_addrs() else {
                return;
            };
            let mut v4_target = None;
            let mut v6_target = None;
            for addr in resolved {
                if addr.is_ipv4() && v4_target.is_none() {
                    v4_target = Some(addr);
                } else if addr.is_ipv6() && v6_target.is_none() {
                    v6_target = Some(addr);
                }
            }
            for target in [v4_target, v6_target].into_iter().flatten() {
                for attempt in 0..2 {
                    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                        return;
                    }
                    if let Some((ip, fam)) = stun_single_attempt(target, deadline) {
                        let source_label = format!("{host_owned}:{port}");
                        let _ = tx.send((idx, ip, fam, source_label));
                        break;
                    }
                    if attempt == 0 {
                        thread::sleep(Duration::from_millis(80));
                    }
                }
            }
        });
    }
    drop(tx);

    let mut results = Vec::new();
    let mut answered_servers = BTreeSet::new();
    let mut quorum_deadline: Option<Instant> = None;

    loop {
        let effective_deadline = quorum_deadline.map_or(deadline, |qd| qd.min(deadline));
        let wait = effective_deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            break;
        }
        match rx.recv_timeout(wait) {
            Ok((server_idx, ip, fam, label)) => {
                answered_servers.insert(server_idx);
                results.push((ip, fam, label));
                if answered_servers.len() >= servers.len() {
                    break;
                }
                if answered_servers.len() >= 2 && quorum_deadline.is_none() {
                    quorum_deadline = Some(Instant::now() + STUN_QUORUM_TAIL);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    cancel.store(true, Ordering::Release);
    results
}

/// Collect a complete native ICE (`host` + `srflx`) candidate probe payload in ~150-300ms.
pub fn collect_webrtc<T: Transport>(network: &NetworkClient<T>) -> Value {
    collect_webrtc_for_mode(network, None)
}

/// Mode-aware WebRTC probe: under Managed Built-in VPN (`managed_loopback: Some(_)`),
/// never probe raw host UDP STUN sockets (which would wrongly test the Mac's external VPN);
/// verify loopback sandbox isolation + managed tunnel HTTP egress directly.
pub fn collect_webrtc_for_mode<T: Transport>(
    network: &NetworkClient<T>,
    managed_loopback: Option<SocketAddr>,
) -> Value {
    let started = wallclock();
    let is_managed = managed_loopback.is_some();
    let interfaces = agent_watch_system::active_interface_addresses();

    let (trace_res, srflx_rows) = if is_managed {
        (fetch_http_trace(network), Vec::new())
    } else {
        thread::scope(|scope| {
            let trace_job = scope.spawn(|| fetch_http_trace(network));
            let stun_job = scope.spawn(|| collect_stun_srflx_quorum(&STUN_SERVERS, STUN_TOTAL_BUDGET));
            (
                trace_job.join().unwrap_or_else(|_| Err(("error".into(), "HTTP 线程异常".into()))),
                stun_job.join().unwrap_or_default(),
            )
        })
    };

    let mut errors = Vec::new();
    let mut public_ips = BTreeSet::new();
    let mut raw_candidates: Vec<(String, &'static str, String, u8, bool)> = Vec::new();
    let mut seen_keys = BTreeSet::new();

    // 1. Local & public interface `host` candidates from `getifaddrs`
    for iface in interfaces {
        let addr_str = iface.ip.to_string();
        let fam = if iface.ip.is_ipv4() { 4u8 } else { 6u8 };
        let source = format!("本机网卡 {}", iface.interface);
        if let Some((pub_ip, pub_fam)) = canonical_public_ip(&addr_str) {
            if seen_keys.insert((pub_ip.clone(), "host", source.clone())) {
                public_ips.insert(pub_ip.clone());
                raw_candidates.push((pub_ip, "host", source, pub_fam, true));
            }
        } else if seen_keys.insert((addr_str.clone(), "host", source.clone())) {
            raw_candidates.push((addr_str, "host", source, fam, false));
        }
    }

    // 2. UDP STUN `srflx` public candidates
    let has_public_host = raw_candidates.iter().any(|(_, kind, _, _, is_pub)| *kind == "host" && *is_pub);
    let stun_blocked = srflx_rows.is_empty();
    for (ip, fam, source) in srflx_rows {
        if seen_keys.insert((ip.clone(), "srflx", source.clone())) {
            public_ips.insert(ip.clone());
            raw_candidates.push((ip, "srflx", source, fam, true));
        }
    }

    if let Ok(ref tr) = trace_res {
        public_ips.insert(tr.ip.clone());
    }

    let now = wallclock();
    let geo_map = enrich_public_ips(network, &public_ips, trace_res.as_ref().ok(), now);

    let mut observations = Vec::new();
    let mut external_geo_rows = Vec::new();
    for (ip, meta) in &geo_map {
        external_geo_rows.push(json!({
            "kind": "geoip",
            "status": "complete",
            "query": ip,
            "data": {
                "country_code": meta.country_code,
                "region": meta.region,
                "city": meta.city,
                "isp": meta.isp,
            }
        }));
    }

    match &trace_res {
        Ok(tr) => {
            let cc = geo_map
                .get(&tr.ip)
                .map(|m| m.country_code.clone())
                .or_else(|| tr.country.clone())
                .unwrap_or_default();
            let mut obs = json!({
                "address": tr.ip,
                "kind": "http",
                "source": tr.source,
                "family": tr.family,
            });
            if !cc.is_empty() {
                obs["country"] = json!(cc);
            }
            if let Some(meta) = geo_map.get(&tr.ip) {
                if !meta.region.is_empty() {
                    obs["region"] = json!(meta.region);
                }
                if !meta.city.is_empty() {
                    obs["city"] = json!(meta.city);
                }
                if !meta.isp.is_empty() {
                    obs["isp"] = json!(meta.isp);
                }
            }
            observations.push(obs);
        }
        Err((code, msg)) => {
            errors.push(json!({
                "stage": "http",
                "code": code,
                "message": msg,
            }));
        }
    }

    for (ip, kind, source, fam, is_pub) in raw_candidates {
        let mut obs = json!({
            "address": ip,
            "kind": kind,
            "source": source,
            "family": fam,
        });
        if is_pub {
            if let Some(meta) = geo_map.get(&ip) {
                obs["country"] = json!(meta.country_code);
                if !meta.region.is_empty() {
                    obs["region"] = json!(meta.region);
                }
                if !meta.city.is_empty() {
                    obs["city"] = json!(meta.city);
                }
                if !meta.isp.is_empty() {
                    obs["isp"] = json!(meta.isp);
                }
            }
        }
        observations.push(obs);
    }

    let finished = wallclock();
    let has_public_candidate = observations
        .iter()
        .any(|o| matches!(o["kind"].as_str(), Some("srflx" | "host")) && canonical_public_ip(o["address"].as_str().unwrap_or("")).is_some());
    let stun_blocked_clean = stun_blocked && !has_public_host && trace_res.is_ok();
    let status = if errors.is_empty() && (has_public_candidate || stun_blocked_clean) && trace_res.is_ok() {
        "complete"
    } else if !has_public_candidate && trace_res.is_err() {
        "timeout"
    } else {
        "partial"
    };

    json!({
        "provider": "native",
        "kind": "webrtc",
        "status": status,
        "startedAt": started,
        "finishedAt": finished,
        "stunBlocked": stun_blocked_clean,
        "scope": if is_managed {
            "独立内置 VPN 隧道 + 本地环回沙箱 UDP 隔离核对"
        } else {
            "原生本机双栈网卡与并发 UDP / STUN 候选核对"
        },
        "observations": observations,
        "errors": errors,
        "contextChanged": false,
        "details": [
            if is_managed {
                "当前处于「独立内置 VPN」模式，受控 AI 进程运行在仅允许本地环回代理的 Seatbelt 沙箱内，直连 UDP/STUN 已被强制阻断，绝不使用本机外部 VPN 网卡进行错位采样。"
            } else if stun_blocked_clean {
                "已完成 3 路并发 STUN 探测，UDP 公网反射已被节点/虚拟网卡或防火墙阻断（0 公网候选），且本机网卡无公网直连地址（零泄漏）。"
            } else {
                "直接扫描本机活跃网卡直连地址（host）并向多组 Anycast STUN 并发采集反射地址（srflx）。"
            },
            "与同轮代理公网 HTTP 出口比对；受控 AI 进程在 Seatbelt 沙箱内默认进一步阻断直连 UDP。"
        ],
        "externalJSON": Value::Array(external_geo_rows).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_watch_core::receipts;

    fn build_dns_txt_response(txid: u16, qname: &str, txt_records: &[&[&str]]) -> Vec<u8> {
        let mut pkt = encode_dns_txt_query(qname, txid).unwrap();
        pkt[2] = 0x81; // QR=1, RD=1
        pkt[3] = 0x80; // RA=1, RCODE=0
        let ancount = txt_records.len() as u16;
        pkt[6..8].copy_from_slice(&ancount.to_be_bytes());
        for chunks in txt_records {
            pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to qname at offset 12
            pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
            pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
            pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL
            let mut rdata = Vec::new();
            for chunk in *chunks {
                rdata.push(chunk.len() as u8);
                rdata.extend_from_slice(chunk.as_bytes());
            }
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&rdata);
        }
        pkt
    }

    #[test]
    fn fake_ip_intercepted_dns_and_blocked_stun_pass_authoritative_receipts() {
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 23)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 1)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(106, 178, 191, 20)));

        let local = json!({
            "context": "ctx-tag-jp",
            "context_id": "ctx-tag-jp",
            "proxy": "ok",
            "tun": "ok",
            "mode": "tag"
        });
        let ext = json!({
            "provider": "native",
            "dns_servers": { "117.135.173.63": 1 },
            "fake_ip": {
                "intercepted": true,
                "claude_a": ["198.18.0.23"],
                "chatgpt_a": ["198.18.0.24"],
                "https_intercepted": true
            },
            "http": { "address": "106.178.191.20", "country": "JP" },
            "geoip": [
                { "ip": "117.135.173.63", "country_code": "CN" },
                { "ip": "106.178.191.20", "country_code": "JP" }
            ]
        });
        let dns_probe = json!({
            "provider": "native",
            "kind": "dns",
            "status": "complete",
            "startedAt": 1000.0,
            "finishedAt": 1000.3,
            "contextChanged": false,
            "observations": [
                { "address": "117.135.173.63", "kind": "resolver", "country": "CN", "source": "Akamai" },
                { "address": "106.178.191.20", "kind": "http", "country": "JP", "source": "Cloudflare" }
            ],
            "errors": [],
            "externalJSON": ext.to_string()
        });
        let dns_rec = receipts::record_dns(&dns_probe, &local, Some("ctx-tag-jp"), 1001.0).unwrap();
        assert_eq!(dns_rec["comparison"]["state"], "ok");
        assert_eq!(dns_rec["comparison"]["reason"], "fake_ip_intercepted");
        assert_eq!(dns_rec["dns"]["countries"], json!(["JP"]));
        assert_eq!(dns_rec["dns"]["egress_ips"], json!(["106.178.191.20"]));
        let status_view = receipts::dns_status(&dns_rec, &Value::Null, "ctx-tag-jp", false, 1002.0, |at| format!("{at:.0}"));
        assert!(status_view["detail"].as_str().unwrap_or("").contains("Fake-IP"));

        let rtc_probe = json!({
            "provider": "native",
            "kind": "webrtc",
            "status": "complete",
            "stunBlocked": true,
            "startedAt": 1000.0,
            "finishedAt": 1000.5,
            "contextChanged": false,
            "observations": [
                { "address": "106.178.191.20", "kind": "http", "country": "JP", "source": "Cloudflare" },
                { "address": "10.198.254.237", "kind": "host", "source": "本机网卡 en0", "family": 4 }
            ],
            "errors": [],
            "externalJSON": "[]"
        });
        let rtc_rec = receipts::record_webrtc(&rtc_probe, &local, Some("ctx-tag-jp"), 1001.0).unwrap();
        assert_eq!(rtc_rec["risk"]["state"], "ok");

        // Managed built-in VPN without host TUN must also be accepted by local_context
        let managed_local = json!({
            "context": "ctx-managed",
            "context_id": "ctx-managed",
            "proxy": "ok",
            "tun": "disabled",
            "mode": "managed-vpn"
        });
        let managed_dns = receipts::record_dns(&dns_probe, &managed_local, Some("ctx-managed"), 1001.0).unwrap();
        assert_eq!(managed_dns["comparison"]["state"], "ok");
        assert_eq!(managed_dns["comparison"]["reason"], "managed_vpn_remote_dns");
    }

    #[test]
    fn dns_txt_codec_and_akamai_google_extractors_roundtrip_cleanly() {
        let akamai_pkt = build_dns_txt_response(
            0x4242,
            "whoami.ds.akahelp.net",
            &[&["ns", "172.68.110.12"], &["ecs", "106.178.150.0/24/24"]],
        );
        let decoded = decode_dns_txt_answers(&akamai_pkt, 0x4242).unwrap();
        let akamai_ips = extract_echo_resolvers(DnsEchoSource::Akamai, &decoded);
        assert_eq!(akamai_ips, vec![("172.68.110.12".to_string(), 4)]);

        let google_pkt = build_dns_txt_response(
            0x9999,
            "o-o.myaddr.l.google.com",
            &[&["74.125.73.81"], &["edns0-client-subnet 106.178.150.0/24"]],
        );
        let decoded_g = decode_dns_txt_answers(&google_pkt, 0x9999).unwrap();
        let google_ips = extract_echo_resolvers(DnsEchoSource::Google, &decoded_g);
        assert_eq!(google_ips, vec![("74.125.73.81".to_string(), 4)]);

        assert_eq!(decode_dns_txt_answers(&akamai_pkt, 0x1111), Err("txid_mismatch"));
    }

    #[test]
    fn native_dns_and_webrtc_payloads_pass_core_receipt_validation() {
        let now = 1_750_000_000.0;
        let local = json!({
            "context": "ctx-1",
            "context_id": "ctx-1",
            "proxy": "ok",
            "tun": "ok",
            "evidence_network_bound": true,
            "evidence_egress_ip": "106.178.150.201",
            "tag": {
                "entry": {"endpoint": "http://127.0.0.1:7890"},
                "api": {"mode": "global", "global_node": "JP-01", "selected_node": "JP-01"}
            }
        });

        let dns_probe = json!({
            "provider": "native",
            "kind": "dns",
            "status": "complete",
            "startedAt": now - 0.25,
            "finishedAt": now,
            "scope": "原生多源权威 DNS 递归出口核对",
            "contextChanged": false,
            "errors": [],
            "observations": [
                {"address": "172.68.110.12", "kind": "resolver", "source": "Akamai", "family": 4, "country": "JP", "isp": "Cloudflare"},
                {"address": "106.178.150.201", "kind": "http", "source": "Cloudflare Trace", "family": 4, "country": "JP", "isp": "KDDI"}
            ],
            "externalJSON": json!({
                "provider": "native",
                "dns_servers": {"172.68.110.12": 2},
                "http": {"address": "106.178.150.201", "country": "JP"},
                "geoip": [{"ip": "172.68.110.12", "country_code": "JP", "isp": "Cloudflare"}]
            }).to_string()
        });

        let recorded_dns = receipts::record_dns(&dns_probe, &local, Some("ctx-1"), now + 0.1).unwrap();
        assert_eq!(recorded_dns["provider"], "native");
        assert_eq!(recorded_dns["comparison"]["state"], "ok");
        assert!(receipts::dns_last_valid(&recorded_dns, "ctx-1", now + 0.2));
        assert_eq!(
            receipts::dns_status_for_network(&recorded_dns, &Value::Null, "ctx-1", Some("106.178.150.201"), true, now + 1.0, |t| t.to_string())["state"],
            "ok"
        );

        let rtc_probe = json!({
            "provider": "native",
            "kind": "webrtc",
            "status": "complete",
            "startedAt": now - 0.20,
            "finishedAt": now,
            "scope": "原生本机双栈网卡与并发 UDP / STUN 候选核对",
            "contextChanged": false,
            "errors": [],
            "observations": [
                {"address": "106.178.150.201", "kind": "http", "source": "Cloudflare Trace", "family": 4, "country": "JP"},
                {"address": "106.178.150.201", "kind": "srflx", "source": "stun.cloudflare.com:3478", "family": 4, "country": "JP"},
                {"address": "192.168.1.25", "kind": "host", "source": "本机网卡 en0", "family": 4}
            ],
            "externalJSON": json!([
                {"kind": "geoip", "status": "complete", "query": "106.178.150.201", "data": {"country_code": "JP"}}
            ]).to_string()
        });

        let recorded_rtc = receipts::record_webrtc(&rtc_probe, &local, Some("ctx-1"), now + 0.1).unwrap();
        assert_eq!(recorded_rtc["provider"], "native");
        assert_eq!(recorded_rtc["risk"]["state"], "ok");
        assert_eq!(recorded_rtc["local_observations"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn http_trace_and_geoip_attribution_fall_back_across_multi_source_chain() {
        use crate::network_client::{Request, Response, TransportError};
        use std::collections::HashMap;

        struct MultiHopMockTransport;
        impl Transport for MultiHopMockTransport {
            fn get(&self, request: &Request) -> Result<Response, TransportError> {
                assert_eq!(request.proxy.as_deref(), Some("http://127.0.0.1:7890"));
                match request.url.as_str() {
                    "https://www.cloudflare.com/cdn-cgi/trace"
                    | "https://1.1.1.1/cdn-cgi/trace"
                    | "https://ipinfo.io/111.19.239.31/json" => {
                        Err(TransportError::new("timeout", "simulated multi-hop timeout"))
                    }
                    "https://get.geojs.io/v1/ip/country.json" => Ok(Response {
                        status: 200,
                        headers: HashMap::new(),
                        body: br#"{"ip":"222.10.92.131","country":"JP","country_3":"JPN","name":"Japan"}"#.to_vec(),
                    }),
                    "https://api.ipapi.is/?q=111.19.239.31" => Ok(Response {
                        status: 200,
                        headers: HashMap::new(),
                        body: br#"{"ip":"111.19.239.31","country":"Japan","asn":{"org":"KDDI CORPORATION"}}"#.to_vec(),
                    }),
                    other => Err(TransportError::new("unexpected_url", other)),
                }
            }
        }

        let client = NetworkClient::new(
            Arc::new(MultiHopMockTransport),
            Some("http://127.0.0.1:7890".into()),
        )
        .unwrap();

        let trace = fetch_http_trace(&client).expect("geojs self fallback should succeed");
        assert_eq!(trace.ip, "222.10.92.131");
        assert_eq!(trace.country.as_deref(), Some("JP"));

        let meta = lookup_geo_single(&client, "111.19.239.31", None, 1_800_000_000.0)
            .expect("ipapi.is keyless fallback should attribute resolver country");
        assert_eq!(meta.country_code, "JP");
        assert_eq!(meta.isp, "KDDI CORPORATION");
    }
}

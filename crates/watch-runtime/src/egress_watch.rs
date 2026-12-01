//! Event-driven authoritative exit-IP sentinel, pre-dial 0-byte `CONNECT` gate,
//! and `live_egress` snapshot builder.
//!
//! Replaces the retired `600s` periodic active-only guard recheck and eliminates
//! the idle blind spot when AI apps are closed:
//! 1. **0ms Local Event / Wake / Route Trigger**: Immediately probes a fresh 5-tuple
//!    `150B` `cdn-cgi/trace` through the active loopback proxy, enriching `(city, asn, is_hosting)`
//!    only when a new public IP is observed (cached across unchanged IPs).
//! 2. **Upstream Keep-Alive Sentinel (`~1 RTT` PPPoE / Tunnel Drop Detection)**:
//!    Holds 1 idle proxied keep-alive TCP connection (`CONNECT` -> `GET /cdn-cgi/trace`)
//!    so an unexpected upstream reset/EOF immediately invalidates the pre-dial gate
//!    and triggers a fresh trace check whether AI apps are running or closed.
//! 3. **Coalesced Pre-Dial Gate (`>5.0s` Idle Fresh-5-Tuple Verification)**:
//!    Before `LocalTunnelEnforcer` dials a target `CONNECT` after `>5.0s` without a
//!    fresh-socket verification on `(upstream_endpoint, vpn_epoch)`, concurrent `CONNECT`s
//!    coalesce onto a single `150B` `cdn-cgi/trace` check and block at `0 bytes` if
//!    exit IP or country drifted from the active session baseline.

use crate::{
    channel_enforcer::{PreDialCheckInput, PreDialDecision},
    network_client::{NetworkClient, Transport},
    storage::StateStore,
};
use claude_watch_core::{
    config::valid_loopback_proxy,
    error::{CoreError, Result},
    ip_intel::parse_cloudflare_trace,
    network::public_unicast,
    slot_passport::normalize_asn,
    vpn::VpnEpoch,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    os::fd::AsRawFd,
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

/// Maximum age of a verified fresh-socket exit-IP check before `LocalTunnelEnforcer`
/// performs a coalesced `150B` `cdn-cgi/trace` pre-dial verification on new `CONNECT`s.
pub const PRE_DIAL_EGRESS_FRESH_WINDOW_SECONDS: f64 = 5.0;

/// Minimum sentinel lifetime before treating a clean `Ok(0)` EOF as normal server
/// keep-alive recycling rather than an unexpected upstream tunnel drop.
const SENTINEL_CLEAN_KEEPALIVE_MIN_AGE: Duration = Duration::from_secs(45);

/// Authoritative live exit-IP projection published inside `state/channel-supervision.json`
/// (`"live_egress"`) for 0ms Swift UI push and cross-family supervision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveEgressSnapshot {
    pub ip: String,
    pub country: String,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub is_hosting: bool,
    pub observed_at: f64,
    pub vpn_mode: String,
    pub selected_node: Option<String>,
    pub proxy_chain: Vec<String>,
    pub context_id: Option<String>,
    pub vpn_epoch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshTraceSample {
    pub ip: String,
    pub country: String,
    pub observed_at_ms: u128,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpGeoMetadata {
    pub city: Option<String>,
    pub asn: Option<String>,
    pub is_hosting: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUpstreamTarget {
    pub upstream_endpoint: String,
    pub vpn_mode: String,
    pub selected_node: Option<String>,
    pub proxy_chain: Vec<String>,
    pub context_id: Option<String>,
    pub vpn_epoch: Option<VpnEpoch>,
}

pub fn format_vpn_epoch_id(epoch: Option<&VpnEpoch>) -> Option<String> {
    epoch
        .filter(|e| e.is_valid())
        .map(|e| format!("{}:{}", e.observer_boot_id, e.change_generation))
}

/// Parses `(city, asn, is_hosting)` from an `ipapi.is` (`lookup`) or `ipinfo.io` (`geoip`) JSON payload.
pub fn extract_geo_metadata_from_lookup(data: &Value) -> IpGeoMetadata {
    let city = data
        .pointer("/location/city")
        .or_else(|| data.get("city"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let raw_asn = data
        .pointer("/asn/asn")
        .and_then(|v| {
            v.as_u64()
                .map(|n| format!("AS{n}"))
                .or_else(|| v.as_str().map(str::to_owned))
        })
        .or_else(|| data.get("asn").and_then(Value::as_str).map(str::to_owned))
        .or_else(|| data.get("org").and_then(Value::as_str).map(str::to_owned));
    let asn = normalize_asn(raw_asn.as_deref());

    let asn_type_hosting = data
        .pointer("/asn/type")
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t.trim().to_ascii_lowercase().as_str(), "hosting" | "datacenter"));
    let company_type_hosting = data
        .pointer("/company/type")
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t.trim().to_ascii_lowercase().as_str(), "hosting" | "datacenter"));
    let is_hosting = data.get("is_datacenter") == Some(&Value::Bool(true))
        || data.get("is_hosting") == Some(&Value::Bool(true))
        || data.get("hosting") == Some(&Value::Bool(true))
        || data.get("is_proxy") == Some(&Value::Bool(true))
        || data.get("proxy") == Some(&Value::Bool(true))
        || data.get("is_vpn") == Some(&Value::Bool(true))
        || data.get("is_tor") == Some(&Value::Bool(true))
        || data.get("tor") == Some(&Value::Bool(true))
        || data.pointer("/privacy/hosting") == Some(&Value::Bool(true))
        || data.pointer("/privacy/proxy") == Some(&Value::Bool(true))
        || data.pointer("/privacy/vpn") == Some(&Value::Bool(true))
        || data.pointer("/privacy/tor") == Some(&Value::Bool(true))
        || asn_type_hosting
        || company_type_hosting;

    IpGeoMetadata {
        city,
        asn,
        is_hosting,
    }
}

/// Resolves `(city, asn, is_hosting)` for `ip`, reusing persisted `last-audit.json`
/// when bound to the same `ip` and querying `lookup` (`ipapi.is` / `ipinfo.io` fallback)
/// only on a genuinely new IP.
pub fn resolve_ip_geo_metadata<T: Transport>(
    storage: &StateStore,
    network: &NetworkClient<T>,
    proxy_url: Option<&str>,
    context_id: &str,
    ip: &str,
    observed_at: f64,
) -> IpGeoMetadata {
    if let Ok(audit) = storage.read_json(&storage.paths.base().join("last-audit.json"), Value::Null) {
        let audit_ip = audit
            .pointer("/egress_reference/ip")
            .or_else(|| audit.pointer("/display_facts/online/trace/ip"))
            .and_then(Value::as_str);
        if audit_ip == Some(ip) {
            if let Some(lookup_data) = audit
                .pointer("/display_facts/online/lookup/data")
                .filter(|v| v.is_object())
            {
                let meta = extract_geo_metadata_from_lookup(lookup_data);
                if meta.city.is_some() || meta.asn.is_some() {
                    return meta;
                }
            }
            let geo_city = audit
                .pointer("/display_facts/online/geo/city")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let geo_asn = normalize_asn(
                audit
                    .pointer("/display_facts/online/asn/asn")
                    .and_then(Value::as_str),
            );
            let geo_hosting = audit.pointer("/display_facts/online/geo/hosting") == Some(&Value::Bool(true))
                || audit.pointer("/display_facts/online/geo/is_datacenter") == Some(&Value::Bool(true));
            if geo_city.is_some() || geo_asn.is_some() {
                return IpGeoMetadata {
                    city: geo_city,
                    asn: geo_asn,
                    is_hosting: geo_hosting,
                };
            }
        }
    }

    let client = network
        .with_proxy(proxy_url.map(str::to_owned))
        .with_timeout(Duration::from_secs(4))
        .with_connect_timeout(Duration::from_secs(2));
    let ctx = if context_id.trim().is_empty() {
        "live-egress"
    } else {
        context_id
    };
    let lookup = client.metadata_for_context("lookup", ctx, ip, observed_at);
    if lookup.status == "complete" {
        if let Some(ref data) = lookup.data {
            let meta = extract_geo_metadata_from_lookup(data);
            if meta.city.is_some() || meta.asn.is_some() || meta.is_hosting {
                return meta;
            }
        }
    }
    let fallback = client.metadata_for_context("geoip", ctx, ip, observed_at);
    if fallback.status == "complete" {
        if let Some(ref data) = fallback.data {
            return extract_geo_metadata_from_lookup(data);
        }
    }
    IpGeoMetadata::default()
}

pub type FreshTraceProbeFn =
    Arc<dyn Fn(&str) -> Result<(String, String, f64)> + Send + Sync + 'static>;
pub type BaselineExpectationFn =
    Arc<dyn Fn(&str, Option<&str>) -> Option<(String, String)> + Send + Sync + 'static>;
pub type PreDialControllerCheckFn =
    Arc<dyn Fn(&PreDialCheckInput) -> std::result::Result<(), String> + Send + Sync + 'static>;
pub type PreDialDriftSinkFn =
    Arc<dyn Fn(&PreDialCheckInput, &str, &str, f64, &str) + Send + Sync + 'static>;

#[derive(Debug, Default)]
struct PreDialGateState {
    verified_endpoint: Option<String>,
    verified_epoch: Option<VpnEpoch>,
    verified_ip: Option<String>,
    verified_country: Option<String>,
    last_verified_at: Option<f64>,
    probe_in_flight: bool,
    flight_generation: u64,
    last_flight_decision: Option<(u64, PreDialDecision)>,
}

/// Coalesces concurrent `CONNECT` requests arriving after `>5.0s` of silence onto
/// a single fresh-5-tuple `150B` `cdn-cgi/trace` check and optionally verifies local
/// VPN controller state in `~1ms` before any byte is dialed toward Anthropic/OpenAI.
pub struct PreDialEgressGate {
    fresh_window_seconds: f64,
    state: Mutex<PreDialGateState>,
    condvar: Condvar,
    trace_probe: FreshTraceProbeFn,
    baseline_lookup: BaselineExpectationFn,
    controller_check: Option<PreDialControllerCheckFn>,
    drift_sink: Option<PreDialDriftSinkFn>,
}

impl PreDialEgressGate {
    pub fn new(
        trace_probe: FreshTraceProbeFn,
        baseline_lookup: BaselineExpectationFn,
    ) -> Arc<Self> {
        Arc::new(Self {
            fresh_window_seconds: PRE_DIAL_EGRESS_FRESH_WINDOW_SECONDS,
            state: Mutex::new(PreDialGateState::default()),
            condvar: Condvar::new(),
            trace_probe,
            baseline_lookup,
            controller_check: None,
            drift_sink: None,
        })
    }

    pub fn with_callbacks(
        trace_probe: FreshTraceProbeFn,
        baseline_lookup: BaselineExpectationFn,
        controller_check: Option<PreDialControllerCheckFn>,
        drift_sink: Option<PreDialDriftSinkFn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            fresh_window_seconds: PRE_DIAL_EGRESS_FRESH_WINDOW_SECONDS,
            state: Mutex::new(PreDialGateState::default()),
            condvar: Condvar::new(),
            trace_probe,
            baseline_lookup,
            controller_check,
            drift_sink,
        })
    }

    /// Marks the gate unverified immediately (e.g., on sentinel EOF/RST, route change,
    /// or watched config mutation) so the very next `CONNECT` must re-verify a fresh 5-tuple.
    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.last_verified_at = None;
            guard.verified_ip = None;
            guard.verified_country = None;
        }
    }

    /// Seeds or refreshes the verified fresh-socket stamp when `EgressWatch` completes
    /// an out-of-band fresh-5-tuple `cdn-cgi/trace` observation on `(endpoint, epoch)`.
    pub fn record_verified_sample(
        &self,
        upstream_endpoint: &str,
        vpn_epoch: Option<&VpnEpoch>,
        ip: &str,
        country: &str,
        observed_at: f64,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.verified_endpoint = Some(upstream_endpoint.to_string());
            guard.verified_epoch = vpn_epoch.cloned();
            guard.verified_ip = Some(ip.to_string());
            guard.verified_country = Some(country.to_string());
            guard.last_verified_at = Some(observed_at);
        }
    }

    fn evaluate_against_baseline(
        &self,
        family: &str,
        session_id: Option<&str>,
        ip: &str,
        country: &str,
    ) -> std::result::Result<(), String> {
        if country.eq_ignore_ascii_case("CN") {
            return Err("egress_country_cn".into());
        }
        if let Some((expected_ip, expected_country)) = (self.baseline_lookup)(family, session_id) {
            if !expected_country.trim().is_empty()
                && !country.eq_ignore_ascii_case(expected_country.trim())
            {
                return Err("egress_country_changed".into());
            }
            if !expected_ip.trim().is_empty() && ip != expected_ip.trim() {
                return Err("egress_ip_changed".into());
            }
        }
        Ok(())
    }

    pub fn verify_before_dial(&self, input: &PreDialCheckInput) -> PreDialDecision {
        if let Some(ref check) = self.controller_check {
            if let Err(reason) = check(input) {
                return PreDialDecision::Revoke {
                    reason_code: reason,
                };
            }
        }

        let my_generation = {
            let Ok(mut guard) = self.state.lock() else {
                return PreDialDecision::Hold {
                    reason_code: "pre_dial_gate_poisoned".into(),
                };
            };

            let key_matches = guard.verified_endpoint.as_deref()
                == Some(input.upstream_endpoint.as_str())
                && guard.verified_epoch == input.vpn_epoch;
            let is_fresh = key_matches
                && guard.last_verified_at.is_some_and(|at| {
                    input.checked_at >= at && (input.checked_at - at) <= self.fresh_window_seconds
                });
            if is_fresh {
                if let (Some(ip), Some(cc)) = (
                    guard.verified_ip.clone(),
                    guard.verified_country.clone(),
                ) {
                    return match self.evaluate_against_baseline(
                        &input.family,
                        input.session_id.as_deref(),
                        &ip,
                        &cc,
                    ) {
                        Ok(()) => PreDialDecision::Allow,
                        Err(reason_code) => PreDialDecision::Revoke { reason_code },
                    };
                }
            }

            if guard.probe_in_flight {
                let wait_gen = guard.flight_generation;
                let deadline = Instant::now() + Duration::from_secs(3);
                while guard.probe_in_flight && guard.flight_generation == wait_gen {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return PreDialDecision::Hold {
                            reason_code: "pre_dial_egress_timeout".into(),
                        };
                    }
                    let Ok((next_guard, _)) = self.condvar.wait_timeout(guard, remaining) else {
                        return PreDialDecision::Hold {
                            reason_code: "pre_dial_gate_poisoned".into(),
                        };
                    };
                    guard = next_guard;
                }
                if let Some((done_gen, ref decision)) = guard.last_flight_decision {
                    if done_gen == wait_gen {
                        return match decision {
                            PreDialDecision::Allow => {
                                if let (Some(ip), Some(cc)) =
                                    (guard.verified_ip.as_deref(), guard.verified_country.as_deref())
                                {
                                    match self.evaluate_against_baseline(
                                        &input.family,
                                        input.session_id.as_deref(),
                                        ip,
                                        cc,
                                    ) {
                                        Ok(()) => PreDialDecision::Allow,
                                        Err(reason_code) => PreDialDecision::Revoke { reason_code },
                                    }
                                } else {
                                    PreDialDecision::Allow
                                }
                            }
                            other => other.clone(),
                        };
                    }
                }
            }

            guard.probe_in_flight = true;
            guard.flight_generation = guard.flight_generation.saturating_add(1);
            guard.flight_generation
        };

        let probe_result = (self.trace_probe)(&input.upstream_endpoint);
        let decision = match probe_result {
            Ok((ip, country, observed_at)) => {
                let sample_at = observed_at.max(input.checked_at);
                match self.evaluate_against_baseline(
                    &input.family,
                    input.session_id.as_deref(),
                    &ip,
                    &country,
                ) {
                    Ok(()) => {
                        if let Ok(mut guard) = self.state.lock() {
                            guard.verified_endpoint = Some(input.upstream_endpoint.clone());
                            guard.verified_epoch = input.vpn_epoch.clone();
                            guard.verified_ip = Some(ip);
                            guard.verified_country = Some(country);
                            guard.last_verified_at = Some(sample_at);
                        }
                        PreDialDecision::Allow
                    }
                    Err(reason_code) => {
                        if let Ok(mut guard) = self.state.lock() {
                            guard.verified_endpoint = Some(input.upstream_endpoint.clone());
                            guard.verified_epoch = input.vpn_epoch.clone();
                            guard.verified_ip = Some(ip.clone());
                            guard.verified_country = Some(country.clone());
                            guard.last_verified_at = Some(sample_at);
                        }
                        if let Some(ref sink) = self.drift_sink {
                            sink(input, &ip, &country, sample_at, &reason_code);
                        }
                        PreDialDecision::Revoke { reason_code }
                    }
                }
            }
            Err(_) => PreDialDecision::Hold {
                reason_code: "pre_dial_egress_unconfirmed".into(),
            },
        };

        if let Ok(mut guard) = self.state.lock() {
            guard.probe_in_flight = false;
            guard.last_flight_decision = Some((my_generation, decision.clone()));
            self.condvar.notify_all();
        }
        decision
    }
}

/// Shared state handle allowing `ProductionChannelStack` and `NetworkEventWatcher`
/// to push active upstream targets and 0ms wake signals into `EgressWatch`.
pub struct EgressWatchHandle {
    state: Arc<Mutex<EgressWatchShared>>,
    wake_tx: UnixStream,
}

#[derive(Default)]
struct EgressWatchShared {
    target: Option<ActiveUpstreamTarget>,
    immediate_requested: bool,
    geo_cache: BTreeMap<String, IpGeoMetadata>,
}

impl EgressWatchHandle {
    pub fn update_target(&self, target: Option<ActiveUpstreamTarget>, request_probe: bool) {
        let mut wake = request_probe;
        if let Ok(mut guard) = self.state.lock() {
            if guard.target != target {
                guard.target = target;
                wake = true;
            }
            if wake {
                guard.immediate_requested = true;
            }
        }
        if wake {
            let _ = (&self.wake_tx).write(&[b'E']);
        }
    }

    pub fn request_immediate_probe(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.immediate_requested = true;
        }
        let _ = (&self.wake_tx).write(&[b'E']);
    }

    pub fn current_target(&self) -> Option<ActiveUpstreamTarget> {
        self.state.lock().ok().and_then(|g| g.target.clone())
    }

    pub fn cached_geo(&self, ip: &str) -> Option<IpGeoMetadata> {
        self.state.lock().ok().and_then(|g| g.geo_cache.get(ip).cloned())
    }

    pub fn cache_geo(&self, ip: String, meta: IpGeoMetadata) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.geo_cache.len() >= 64 {
                if let Some(first) = guard.geo_cache.keys().next().cloned() {
                    guard.geo_cache.remove(&first);
                }
            }
            guard.geo_cache.insert(ip, meta);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentinelOutcome {
    /// Sentinel opened cleanly and observed `(ip, country)` on the initial keep-alive response,
    /// then later closed gracefully after >= `SENTINEL_CLEAN_KEEPALIVE_MIN_AGE`.
    GracefulKeepAliveRecycle,
    /// Sentinel tunnel suffered an early EOF or TCP reset (`~1 RTT` PPPoE redial / proxy drop).
    UnexpectedTunnelDrop(String),
    /// Proxy `CONNECT` or sentinel setup failed.
    ConnectFailed(String),
    /// Woken by local target update or daemon stop.
    Interrupted,
}

fn parse_loopback_proxy_addr(proxy_url: &str) -> Option<SocketAddr> {
    if !valid_loopback_proxy(proxy_url) {
        return None;
    }
    let parsed = url::Url::parse(proxy_url).ok()?;
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    format!("{host}:{port}").parse().ok()
}

/// Opens 1 proxied HTTP keep-alive sentinel stream (`CONNECT` -> `GET /cdn-cgi/trace`)
/// to `sentinel_origin` (default `"1.1.1.1:80"`), invokes `on_established` if the
/// initial `150B` trace response returns a valid public `(ip, country)`, and blocks
/// at 0 bytes/sec until either `wake_rx` becomes readable, `stop` is set, or the
/// upstream tunnel drops (`EOF`/`RST`).
pub fn run_keepalive_sentinel_once<F>(
    proxy_addr: SocketAddr,
    sentinel_origin: &str,
    wake_rx: &UnixStream,
    stop: &AtomicBool,
    mut on_established: F,
) -> SentinelOutcome
where
    F: FnMut(String, String),
{
    let mut stream = match TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2)) {
        Ok(s) => s,
        Err(e) => return SentinelOutcome::ConnectFailed(format!("proxy_connect_failed:{e}")),
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let host_header = sentinel_origin
        .split(':')
        .next()
        .filter(|h| !h.is_empty())
        .unwrap_or("1.1.1.1");
    let connect_req = format!(
        "CONNECT {sentinel_origin} HTTP/1.1\r\nHost: {sentinel_origin}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    if stream.write_all(connect_req.as_bytes()).is_err() {
        let _ = stream.shutdown(Shutdown::Both);
        return SentinelOutcome::ConnectFailed("proxy_connect_write_failed".into());
    }

    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while header_buf.len() < 8192 {
        if stop.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return SentinelOutcome::Interrupted;
        }
        match stream.read(&mut byte) {
            Ok(0) => {
                let _ = stream.shutdown(Shutdown::Both);
                return SentinelOutcome::ConnectFailed("proxy_connect_eof".into());
            }
            Ok(_) => {
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => {
                let _ = stream.shutdown(Shutdown::Both);
                return SentinelOutcome::ConnectFailed(format!("proxy_connect_read_failed:{e}"));
            }
        }
    }
    let connect_head = String::from_utf8_lossy(&header_buf);
    let status_200 = connect_head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        == Some("200");
    if !status_200 {
        let _ = stream.shutdown(Shutdown::Both);
        return SentinelOutcome::ConnectFailed("proxy_connect_rejected".into());
    }

    let trace_req = format!(
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: WatchSentinel/1.0\r\nAccept: text/plain\r\nConnection: keep-alive\r\n\r\n"
    );
    if stream.write_all(trace_req.as_bytes()).is_err() {
        let _ = stream.shutdown(Shutdown::Both);
        return SentinelOutcome::UnexpectedTunnelDrop("sentinel_trace_write_failed".into());
    }

    // Read HTTP response headers + body (`Content-Length`) so the TCP stream rests cleanly
    // in HTTP/1.1 keep-alive idle state.
    let mut resp_head = Vec::with_capacity(512);
    while resp_head.len() < 8192 {
        match stream.read(&mut byte) {
            Ok(0) => {
                let _ = stream.shutdown(Shutdown::Both);
                return SentinelOutcome::UnexpectedTunnelDrop("sentinel_trace_header_eof".into());
            }
            Ok(_) => {
                resp_head.push(byte[0]);
                if resp_head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => {
                let _ = stream.shutdown(Shutdown::Both);
                return SentinelOutcome::UnexpectedTunnelDrop(format!("sentinel_trace_header_err:{e}"));
            }
        }
    }
    let head_str = String::from_utf8_lossy(&resp_head);
    let content_len = head_str.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    });
    if let Some(len) = content_len.filter(|&n| n <= 4096) {
        let mut body = vec![0u8; len];
        if stream.read_exact(&mut body).is_ok() {
            if let Ok(body_str) = std::str::from_utf8(&body) {
                if let Some(parsed) = parse_cloudflare_trace(body_str) {
                    if let Some(ip) = public_unicast(&parsed.ip) {
                        if parsed.country_code.len() == 2
                            && parsed.country_code.bytes().all(|b| b.is_ascii_uppercase())
                        {
                            on_established(ip, parsed.country_code);
                        }
                    }
                }
            }
        }
    }

    let established_at = Instant::now();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = wake_rx.set_nonblocking(true);
    let mut scratch = [0u8; 64];
    let mut wake_buf = [0u8; 64];

    while !stop.load(Ordering::Acquire) {
        if (&*wake_rx).read(&mut wake_buf).is_ok_and(|n| n > 0) {
            while (&*wake_rx).read(&mut wake_buf).is_ok_and(|n| n > 0) {}
            let _ = stream.shutdown(Shutdown::Both);
            return SentinelOutcome::Interrupted;
        }
        match stream.read(&mut scratch) {
            Ok(0) => {
                let _ = stream.shutdown(Shutdown::Both);
                if established_at.elapsed() >= SENTINEL_CLEAN_KEEPALIVE_MIN_AGE {
                    return SentinelOutcome::GracefulKeepAliveRecycle;
                }
                return SentinelOutcome::UnexpectedTunnelDrop("sentinel_early_eof".into());
            }
            Ok(_) => {
                // Drain unexpected trailing bytes (e.g. chunked terminator) and continue watching.
            }
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted
                ) =>
            {
                // Healthy silent keep-alive hold: 0 bytes on the wire.
                let _ = stream.as_raw_fd();
            }
            Err(e) => {
                let _ = stream.shutdown(Shutdown::Both);
                return SentinelOutcome::UnexpectedTunnelDrop(format!("sentinel_reset:{e}"));
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    SentinelOutcome::Interrupted
}

/// Spawns the single authoritative background `EgressWatch` worker (`watch-egress-sentinel`),
/// operating whether AI apps are open or closed.
#[allow(clippy::too_many_arguments)]
pub fn spawn_egress_watch_worker<P, M, O, D>(
    stop: Arc<AtomicBool>,
    sentinel_origin: Option<String>,
    probe_trace: P,
    enrich_meta: M,
    on_live_egress: O,
    mut on_unexpected_drop: D,
) -> Result<(EgressWatchHandle, thread::JoinHandle<()>)>
where
    P: Fn(&str) -> Result<(String, String, f64)> + Send + Sync + 'static,
    M: Fn(&ActiveUpstreamTarget, &str, f64) -> IpGeoMetadata + Send + Sync + 'static,
    O: Fn(LiveEgressSnapshot, &ActiveUpstreamTarget) + Send + Sync + 'static,
    D: FnMut(&str) + Send + 'static,
{
    let (wake_tx, wake_rx) = UnixStream::pair()
        .map_err(|_| CoreError::new("egress_watch_pipe_failed", "出口哨兵唤醒管道创建失败"))?;
    let _ = wake_rx.set_nonblocking(true);
    let shared = Arc::new(Mutex::new(EgressWatchShared::default()));
    let handle = EgressWatchHandle {
        state: shared.clone(),
        wake_tx: wake_tx
            .try_clone()
            .map_err(|_| CoreError::new("egress_watch_pipe_failed", "出口哨兵管道复制失败"))?,
    };
    let origin = sentinel_origin.unwrap_or_else(|| "1.1.1.1:80".to_string());

    let worker = thread::Builder::new()
        .name("watch-egress-sentinel".into())
        .spawn(move || {
            let mut backoff = Duration::from_millis(250);
            let mut last_sampled_target: Option<ActiveUpstreamTarget> = None;
            let mut last_sampled_ip: Option<String> = None;

            let sample_and_publish = |target: &ActiveUpstreamTarget,
                                      last_ip: &mut Option<String>,
                                      shared_ref: &Arc<Mutex<EgressWatchShared>>|
             -> bool {
                let Ok((ip, country, observed_at)) = probe_trace(&target.upstream_endpoint) else {
                    return false;
                };
                let cached = shared_ref
                    .lock()
                    .ok()
                    .and_then(|g| g.geo_cache.get(&ip).cloned());
                let meta = match cached {
                    Some(m) => m,
                    None => {
                        let fetched = enrich_meta(target, &ip, observed_at);
                        if let Ok(mut guard) = shared_ref.lock() {
                            guard.geo_cache.insert(ip.clone(), fetched.clone());
                        }
                        fetched
                    }
                };
                *last_ip = Some(ip.clone());
                let snap = LiveEgressSnapshot {
                    ip,
                    country,
                    city: meta.city,
                    asn: meta.asn,
                    is_hosting: meta.is_hosting,
                    observed_at,
                    vpn_mode: target.vpn_mode.clone(),
                    selected_node: target.selected_node.clone(),
                    proxy_chain: target.proxy_chain.clone(),
                    context_id: target.context_id.clone(),
                    vpn_epoch_id: format_vpn_epoch_id(target.vpn_epoch.as_ref()),
                };
                on_live_egress(snap, target);
                true
            };

            while !stop.load(Ordering::Acquire) {
                let (target, immediate) = {
                    let Ok(mut guard) = shared.lock() else {
                        break;
                    };
                    let imm = std::mem::take(&mut guard.immediate_requested);
                    (guard.target.clone(), imm)
                };

                let Some(active_target) = target else {
                    last_sampled_target = None;
                    // Park until woken when no VPN upstream endpoint is configured yet.
                    let mut buf = [0u8; 64];
                    let _ = wake_rx.set_nonblocking(false);
                    let _ = wake_rx.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = (&wake_rx).read(&mut buf);
                    let _ = wake_rx.set_nonblocking(true);
                    while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                    continue;
                };

                let target_changed = last_sampled_target.as_ref() != Some(&active_target);
                if immediate || target_changed || last_sampled_ip.is_none() {
                    if sample_and_publish(&active_target, &mut last_sampled_ip, &shared) {
                        last_sampled_target = Some(active_target.clone());
                        backoff = Duration::from_millis(250);
                    } else {
                        let mut buf = [0u8; 64];
                        let _ = wake_rx.set_nonblocking(false);
                        let _ = wake_rx.set_read_timeout(Some(backoff));
                        let _ = (&wake_rx).read(&mut buf);
                        let _ = wake_rx.set_nonblocking(true);
                        while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                        continue;
                    }
                }

                let Some(proxy_addr) = parse_loopback_proxy_addr(&active_target.upstream_endpoint) else {
                    let mut buf = [0u8; 64];
                    let _ = wake_rx.set_nonblocking(false);
                    let _ = wake_rx.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = (&wake_rx).read(&mut buf);
                    let _ = wake_rx.set_nonblocking(true);
                    while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                    continue;
                };

                let mut sentinel_saw_drift = false;
                let outcome = run_keepalive_sentinel_once(
                    proxy_addr,
                    &origin,
                    &wake_rx,
                    &stop,
                    |ip, country| {
                        if last_sampled_ip.as_deref() != Some(ip.as_str()) {
                            sentinel_saw_drift = true;
                            let observed_at = crate::native::now();
                            let meta = shared
                                .lock()
                                .ok()
                                .and_then(|g| g.geo_cache.get(&ip).cloned())
                                .unwrap_or_else(|| {
                                    let m = enrich_meta(&active_target, &ip, observed_at);
                                    if let Ok(mut g) = shared.lock() {
                                        g.geo_cache.insert(ip.clone(), m.clone());
                                    }
                                    m
                                });
                            last_sampled_ip = Some(ip.clone());
                            on_live_egress(
                                LiveEgressSnapshot {
                                    ip,
                                    country,
                                    city: meta.city,
                                    asn: meta.asn,
                                    is_hosting: meta.is_hosting,
                                    observed_at,
                                    vpn_mode: active_target.vpn_mode.clone(),
                                    selected_node: active_target.selected_node.clone(),
                                    proxy_chain: active_target.proxy_chain.clone(),
                                    context_id: active_target.context_id.clone(),
                                    vpn_epoch_id: format_vpn_epoch_id(
                                        active_target.vpn_epoch.as_ref(),
                                    ),
                                },
                                &active_target,
                            );
                        }
                    },
                );

                if stop.load(Ordering::Acquire) {
                    break;
                }

                match outcome {
                    SentinelOutcome::Interrupted => {
                        backoff = Duration::from_millis(250);
                    }
                    SentinelOutcome::GracefulKeepAliveRecycle => {
                        backoff = Duration::from_millis(250);
                        let _ = sentinel_saw_drift;
                    }
                    SentinelOutcome::UnexpectedTunnelDrop(reason) => {
                        // Upstream PPPoE redial or tunnel reset (`~1 RTT`): engage 0ms hold
                        // and immediately probe a fresh 5-tuple `150B` trace!
                        on_unexpected_drop(&reason);
                        let _ = sample_and_publish(&active_target, &mut last_sampled_ip, &shared);
                        let mut buf = [0u8; 64];
                        let _ = wake_rx.set_nonblocking(false);
                        let _ = wake_rx.set_read_timeout(Some(backoff));
                        let _ = (&wake_rx).read(&mut buf);
                        let _ = wake_rx.set_nonblocking(true);
                        while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                    }
                    SentinelOutcome::ConnectFailed(_) => {
                        // Plain `:80` CONNECT may be disabled on some proxies; wait bounded
                        // backoff or next wake without spinning CPU.
                        let mut buf = [0u8; 64];
                        let _ = wake_rx.set_nonblocking(false);
                        let _ = wake_rx.set_read_timeout(Some(backoff.max(Duration::from_secs(2))));
                        let _ = (&wake_rx).read(&mut buf);
                        let _ = wake_rx.set_nonblocking(true);
                        while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                    }
                }
            }
        })
        .map_err(|_| CoreError::new("egress_watch_spawn_failed", "出口哨兵线程启动失败"))?;

    Ok((handle, worker))
}

/// Converts a `LiveEgressSnapshot` into an enriched JSON egress value compatible with
/// `Egress::parse` and `ChannelSupervisor`'s city/ASN/hosting drift checks.
pub fn live_egress_to_evidence_json(snap: &LiveEgressSnapshot) -> Value {
    json!({
        "ip": snap.ip,
        "country": snap.country,
        "city": snap.city,
        "asn": snap.asn,
        "is_hosting": snap.is_hosting,
        "observed_at": snap.observed_at,
        "source": "EgressWatch trace",
        "context_id": snap.context_id,
    })
}

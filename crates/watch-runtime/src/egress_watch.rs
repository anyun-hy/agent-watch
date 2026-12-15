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
use agent_watch_core::{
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

/// Bounded client-side keep-alive recycle lifetime so idle connections rotate cleanly
/// before NAT/firewall silent drops and refresh `live_egress` / `PreDialEgressGate`.
const SENTINEL_CLIENT_MAX_LIFETIME: Duration = Duration::from_secs(240);

/// TTL for populated `(city, asn, is_hosting)` metadata in `EgressWatch` (`30 minutes`).
pub const GEO_METADATA_CACHE_TTL: Duration = Duration::from_secs(1800);

/// Short retry cooldown when geo enrichment fails or returns empty metadata, ensuring
/// transient startup timeouts never permanently cache an empty `IpGeoMetadata`.
const GEO_METADATA_EMPTY_RETRY_BACKOFF: Duration = Duration::from_secs(15);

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
        .or_else(|| data.pointer("/isp/asn").and_then(Value::as_str).map(str::to_owned))
        .or_else(|| data.get("asn").and_then(|v| {
            v.as_u64()
                .map(|n| format!("AS{n}"))
                .or_else(|| v.as_str().map(str::to_owned))
        }))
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
        || data.pointer("/risk/is_datacenter") == Some(&Value::Bool(true))
        || data.pointer("/risk/is_proxy") == Some(&Value::Bool(true))
        || data.pointer("/risk/is_vpn") == Some(&Value::Bool(true))
        || data.pointer("/risk/is_tor") == Some(&Value::Bool(true))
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
    for file_name in ["last-environment-detection.json", "last-audit.json"] {
        if let Ok(audit) = storage.read_json(&storage.paths.base().join(file_name), Value::Null) {
            let audit_ip = audit
                .pointer("/egress_reference/ip")
                .or_else(|| audit.pointer("/display_facts/online/trace/ip"))
                .and_then(Value::as_str);
            if audit_ip == Some(ip) {
                let geo_city = audit
                    .pointer("/display_facts/online/geo/city")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let raw_asn_str = audit
                    .pointer("/display_facts/online/asn/asn")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        audit
                            .pointer("/display_facts/online/asn/number")
                            .and_then(|v| {
                                v.as_u64()
                                    .filter(|n| *n > 0)
                                    .map(|n| format!("AS{n}"))
                                    .or_else(|| v.as_str().map(str::to_owned))
                            })
                    });
                let geo_asn = normalize_asn(raw_asn_str.as_deref());
                let geo_hosting =
                    audit.pointer("/display_facts/online/geo/hosting") == Some(&Value::Bool(true))
                        || audit.pointer("/display_facts/online/geo/is_datacenter")
                            == Some(&Value::Bool(true))
                        || audit.pointer("/display_facts/online/geo/proxy")
                            == Some(&Value::Bool(true))
                        || audit.pointer("/display_facts/online/geo/tor")
                            == Some(&Value::Bool(true));

                if let Some(lookup_data) = audit
                    .pointer("/display_facts/online/lookup/data")
                    .or_else(|| audit.pointer("/netcoffee_lookup/data"))
                    .filter(|v| v.is_object())
                {
                    let mut meta = extract_geo_metadata_from_lookup(lookup_data);
                    if meta.city.is_none() {
                        meta.city = geo_city.clone();
                    }
                    if meta.asn.is_none() {
                        meta.asn = geo_asn.clone();
                    }
                    meta.is_hosting |= geo_hosting;
                    if meta.city.is_some() || meta.asn.is_some() || meta.is_hosting {
                        return meta;
                    }
                }
                if geo_city.is_some() || geo_asn.is_some() || geo_hosting {
                    return IpGeoMetadata {
                        city: geo_city,
                        asn: geo_asn,
                        is_hosting: geo_hosting,
                    };
                }
            }
        }
    }

    let valid_proxy = proxy_url.filter(|p| valid_loopback_proxy(p));
    let client = network
        .with_proxy(valid_proxy.map(str::to_owned))
        .with_timeout(Duration::from_secs(if valid_proxy.is_some() { 4 } else { 2 }))
        .with_connect_timeout(Duration::from_millis(if valid_proxy.is_some() { 2000 } else { 1100 }));
    if valid_proxy.is_none() {
        // Direct host / pure-TUN fast enrichment: prefer keyless global `GeoJS` + `RIPEstat`
        // concurrently so Mainland China direct networks never stall 12s on blocked overseas APIs.
        let (geojs, netinfo) = thread::scope(|scope| {
            let c_ref = &client;
            let g_task = scope.spawn(move || c_ref.geojs_ip(ip));
            let r_task = scope.spawn(move || c_ref.ripe_network_info(ip));
            (g_task.join().ok(), r_task.join().ok())
        });
        let mut meta = IpGeoMetadata::default();
        if let Some(ref g) = geojs {
            if g.status == "complete" {
                if let Some(ref data) = g.data {
                    meta.city = data
                        .get("city")
                        .or_else(|| data.get("region"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let raw_asn = data
                        .get("asn")
                        .and_then(|v| {
                            v.as_u64()
                                .filter(|&n| n > 0)
                                .map(|n| format!("AS{n}"))
                                .or_else(|| v.as_str().map(str::to_owned))
                        })
                        .or_else(|| {
                            data.get("organization")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        });
                    meta.asn = normalize_asn(raw_asn.as_deref());
                }
            }
        }
        if meta.asn.is_none() {
            if let Some(ref ni) = netinfo {
                let (ripe_asn, _) = crate::network_client::extract_ripe_network_info(ni);
                if let Some(n) = ripe_asn {
                    meta.asn = Some(format!("AS{n}"));
                }
            }
        }
        if meta.city.is_some() || meta.asn.is_some() {
            return meta;
        }
    }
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
    } else if let Some(ref last_good) = lookup.last_good {
        if last_good.query == ip {
            if let Some(ref data) = last_good.data {
                let meta = extract_geo_metadata_from_lookup(data);
                if meta.city.is_some() || meta.asn.is_some() || meta.is_hosting {
                    return meta;
                }
            }
        }
    }
    let fallback = client.metadata_for_context("geoip", ctx, ip, observed_at);
    if fallback.status == "complete" {
        if let Some(ref data) = fallback.data {
            let meta = extract_geo_metadata_from_lookup(data);
            if meta.city.is_some() || meta.asn.is_some() || meta.is_hosting {
                return meta;
            }
        }
    }
    let ipq = client.ipquery(ip);
    if ipq.status == "complete" {
        if let Some(ref data) = ipq.data {
            let mut meta = extract_geo_metadata_from_lookup(data);
            if meta.asn.is_none() {
                let (ripe_asn, _) = crate::network_client::extract_ripe_network_info(
                    &client.ripe_network_info(ip),
                );
                if let Some(n) = ripe_asn {
                    meta.asn = Some(format!("AS{n}"));
                }
            }
            if meta.city.is_some() || meta.asn.is_some() || meta.is_hosting {
                return meta;
            }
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

#[derive(Clone)]
struct CachedGeoEntry {
    meta: IpGeoMetadata,
    cached_at: Instant,
}

impl CachedGeoEntry {
    fn is_populated(&self) -> bool {
        self.meta.city.is_some() || self.meta.asn.is_some() || self.meta.is_hosting
    }

    fn is_fresh(&self, now: Instant) -> bool {
        let ttl = if self.is_populated() {
            GEO_METADATA_CACHE_TTL
        } else {
            GEO_METADATA_EMPTY_RETRY_BACKOFF
        };
        now.saturating_duration_since(self.cached_at) < ttl
    }
}

#[derive(Default)]
struct EgressWatchShared {
    target: Option<ActiveUpstreamTarget>,
    immediate_requested: bool,
    geo_cache: BTreeMap<String, CachedGeoEntry>,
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
        let now = Instant::now();
        self.state.lock().ok().and_then(|g| {
            g.geo_cache
                .get(ip)
                .filter(|entry| entry.is_populated() && entry.is_fresh(now))
                .map(|entry| entry.meta.clone())
        })
    }

    pub fn cache_geo(&self, ip: String, meta: IpGeoMetadata) {
        if meta.city.is_none() && meta.asn.is_none() && !meta.is_hosting {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            if guard.geo_cache.len() >= 64 && !guard.geo_cache.contains_key(&ip) {
                if let Some(first) = guard.geo_cache.keys().next().cloned() {
                    guard.geo_cache.remove(&first);
                }
            }
            guard.geo_cache.insert(
                ip,
                CachedGeoEntry {
                    meta,
                    cached_at: Instant::now(),
                },
            );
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

trait SentinelStream: Read + Write {
    fn configure_initial_timeouts(&self);
    fn set_watch_read_timeout(&self, timeout: Option<Duration>);
    fn shutdown_both(&self);
    fn raw_fd_hint(&self) -> i32;
}

impl SentinelStream for TcpStream {
    fn configure_initial_timeouts(&self) {
        let _ = self.set_nodelay(true);
        let _ = self.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = self.set_write_timeout(Some(Duration::from_secs(2)));
    }
    fn set_watch_read_timeout(&self, timeout: Option<Duration>) {
        let _ = self.set_read_timeout(timeout);
    }
    fn shutdown_both(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
    fn raw_fd_hint(&self) -> i32 {
        self.as_raw_fd()
    }
}

impl SentinelStream for UnixStream {
    fn configure_initial_timeouts(&self) {
        let _ = self.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = self.set_write_timeout(Some(Duration::from_secs(2)));
    }
    fn set_watch_read_timeout(&self, timeout: Option<Duration>) {
        let _ = self.set_read_timeout(timeout);
    }
    fn shutdown_both(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
    fn raw_fd_hint(&self) -> i32 {
        self.as_raw_fd()
    }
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
    on_established: F,
) -> SentinelOutcome
where
    F: FnMut(String, String),
{
    run_keepalive_sentinel_with_connector(
        || TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2)),
        sentinel_origin,
        wake_rx,
        stop,
        on_established,
    )
}

fn run_keepalive_sentinel_with_connector<S, C, F>(
    mut connect_proxy: C,
    sentinel_origin: &str,
    wake_rx: &UnixStream,
    stop: &AtomicBool,
    mut on_established: F,
) -> SentinelOutcome
where
    S: SentinelStream,
    C: FnMut() -> std::io::Result<S>,
    F: FnMut(String, String),
{
    let mut stream = match connect_proxy() {
        Ok(s) => s,
        Err(e) => return SentinelOutcome::ConnectFailed(format!("proxy_connect_failed:{e}")),
    };
    stream.configure_initial_timeouts();

    let host_header = sentinel_origin
        .split(':')
        .next()
        .filter(|h| !h.is_empty())
        .unwrap_or("1.1.1.1");
    let connect_req = format!(
        "CONNECT {sentinel_origin} HTTP/1.1\r\nHost: {sentinel_origin}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    if stream.write_all(connect_req.as_bytes()).is_err() {
        stream.shutdown_both();
        return SentinelOutcome::ConnectFailed("proxy_connect_write_failed".into());
    }

    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while header_buf.len() < 8192 {
        if stop.load(Ordering::Acquire) {
            stream.shutdown_both();
            return SentinelOutcome::Interrupted;
        }
        match stream.read(&mut byte) {
            Ok(0) => {
                stream.shutdown_both();
                return SentinelOutcome::ConnectFailed("proxy_connect_eof".into());
            }
            Ok(_) => {
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => {
                stream.shutdown_both();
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
        stream.shutdown_both();
        // When plain `:80` CONNECT is disabled on an HTTP proxy (`SSL_ports` policy),
        // fall back to `:443` CONNECT tunnel watch so tunnel resets are still caught
        // at ~1 RTT and `PreDialEgressGate` stays fresh on bounded recycles.
        if sentinel_origin.ends_with(":80") {
            let https_origin = format!("{host_header}:443");
            return run_https_connect_fallback_with_connector(
                connect_proxy,
                &https_origin,
                wake_rx,
                stop,
            );
        }
        return SentinelOutcome::ConnectFailed("proxy_connect_rejected".into());
    }

    let trace_req = format!(
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: WatchSentinel/1.0\r\nAccept: text/plain\r\nConnection: keep-alive\r\n\r\n"
    );
    if stream.write_all(trace_req.as_bytes()).is_err() {
        stream.shutdown_both();
        return SentinelOutcome::UnexpectedTunnelDrop("sentinel_trace_write_failed".into());
    }

    // Read HTTP response headers + body (`Content-Length`) so the TCP stream rests cleanly
    // in HTTP/1.1 keep-alive idle state.
    let mut resp_head = Vec::with_capacity(512);
    while resp_head.len() < 8192 {
        match stream.read(&mut byte) {
            Ok(0) => {
                stream.shutdown_both();
                return SentinelOutcome::UnexpectedTunnelDrop("sentinel_trace_header_eof".into());
            }
            Ok(_) => {
                resp_head.push(byte[0]);
                if resp_head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => {
                stream.shutdown_both();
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
    stream.set_watch_read_timeout(Some(Duration::from_millis(250)));
    let _ = wake_rx.set_nonblocking(true);
    let mut scratch = [0u8; 64];
    let mut wake_buf = [0u8; 64];

    while !stop.load(Ordering::Acquire) {
        if established_at.elapsed() >= SENTINEL_CLIENT_MAX_LIFETIME {
            stream.shutdown_both();
            return SentinelOutcome::GracefulKeepAliveRecycle;
        }
        if (&*wake_rx).read(&mut wake_buf).is_ok_and(|n| n > 0) {
            while (&*wake_rx).read(&mut wake_buf).is_ok_and(|n| n > 0) {}
            stream.shutdown_both();
            return SentinelOutcome::Interrupted;
        }
        match stream.read(&mut scratch) {
            Ok(0) => {
                stream.shutdown_both();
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
                let _ = stream.raw_fd_hint();
            }
            Err(e) => {
                stream.shutdown_both();
                return SentinelOutcome::UnexpectedTunnelDrop(format!("sentinel_reset:{e}"));
            }
        }
    }
    stream.shutdown_both();
    SentinelOutcome::Interrupted
}

/// Fallback `:443` `CONNECT` tunnel sentinel used when a proxy rejects plain `:80` `CONNECT`.
/// Holds the `:443` TCP tunnel for a bounded window (`<= 4s`, well under pre-TLS server idle
/// cutoffs and inside `PRE_DIAL_EGRESS_FRESH_WINDOW_SECONDS`), returning `GracefulKeepAliveRecycle`
/// on normal window completion or `UnexpectedTunnelDrop` on early TCP reset.
fn run_https_connect_fallback_with_connector<S, C>(
    mut connect_proxy: C,
    https_origin: &str,
    wake_rx: &UnixStream,
    stop: &AtomicBool,
) -> SentinelOutcome
where
    S: SentinelStream,
    C: FnMut() -> std::io::Result<S>,
{
    const HTTPS_FALLBACK_HOLD_WINDOW: Duration = Duration::from_secs(4);
    let mut stream = match connect_proxy() {
        Ok(s) => s,
        Err(e) => return SentinelOutcome::ConnectFailed(format!("proxy_443_connect_failed:{e}")),
    };
    stream.configure_initial_timeouts();
    let connect_req = format!(
        "CONNECT {https_origin} HTTP/1.1\r\nHost: {https_origin}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    if stream.write_all(connect_req.as_bytes()).is_err() {
        stream.shutdown_both();
        return SentinelOutcome::ConnectFailed("proxy_443_connect_write_failed".into());
    }
    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while header_buf.len() < 8192 {
        if stop.load(Ordering::Acquire) {
            stream.shutdown_both();
            return SentinelOutcome::Interrupted;
        }
        match stream.read(&mut byte) {
            Ok(0) => {
                stream.shutdown_both();
                return SentinelOutcome::ConnectFailed("proxy_443_connect_eof".into());
            }
            Ok(_) => {
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => {
                stream.shutdown_both();
                return SentinelOutcome::ConnectFailed(format!("proxy_443_connect_read_failed:{e}"));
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
        stream.shutdown_both();
        return SentinelOutcome::ConnectFailed("proxy_443_connect_rejected".into());
    }

    let established_at = Instant::now();
    stream.set_watch_read_timeout(Some(Duration::from_millis(250)));
    let _ = wake_rx.set_nonblocking(true);
    let mut scratch = [0u8; 64];
    let mut wake_buf = [0u8; 64];
    while !stop.load(Ordering::Acquire) {
        if established_at.elapsed() >= HTTPS_FALLBACK_HOLD_WINDOW {
            stream.shutdown_both();
            return SentinelOutcome::GracefulKeepAliveRecycle;
        }
        if (&*wake_rx).read(&mut wake_buf).is_ok_and(|n| n > 0) {
            while (&*wake_rx).read(&mut wake_buf).is_ok_and(|n| n > 0) {}
            stream.shutdown_both();
            return SentinelOutcome::Interrupted;
        }
        match stream.read(&mut scratch) {
            Ok(0) => {
                stream.shutdown_both();
                if established_at.elapsed() >= Duration::from_secs(3) {
                    return SentinelOutcome::GracefulKeepAliveRecycle;
                }
                return SentinelOutcome::UnexpectedTunnelDrop("sentinel_443_early_eof".into());
            }
            Ok(_) => {}
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                stream.shutdown_both();
                return SentinelOutcome::UnexpectedTunnelDrop(format!("sentinel_443_reset:{e}"));
            }
        }
    }
    stream.shutdown_both();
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
    on_unexpected_drop: D,
) -> Result<(EgressWatchHandle, thread::JoinHandle<()>)>
where
    P: Fn(&str) -> Result<(String, String, f64)> + Send + Sync + 'static,
    M: Fn(&ActiveUpstreamTarget, &str, f64) -> IpGeoMetadata + Send + Sync + 'static,
    O: Fn(LiveEgressSnapshot, &ActiveUpstreamTarget) + Send + Sync + 'static,
    D: FnMut(&str) + Send + 'static,
{
    spawn_egress_watch_worker_with_clear(
        stop,
        sentinel_origin,
        probe_trace,
        enrich_meta,
        on_live_egress,
        |_| {},
        on_unexpected_drop,
    )
}

/// Extended `EgressWatch` constructor supporting `on_live_egress_cleared` when probing fails
/// (e.g. physical network offline) or when `target` is cleared to `None` (e.g. Managed VPN stopped).
#[allow(clippy::too_many_arguments)]
pub fn spawn_egress_watch_worker_with_clear<P, M, O, C, D>(
    stop: Arc<AtomicBool>,
    sentinel_origin: Option<String>,
    probe_trace: P,
    enrich_meta: M,
    on_live_egress: O,
    on_live_egress_cleared: C,
    mut on_unexpected_drop: D,
) -> Result<(EgressWatchHandle, thread::JoinHandle<()>)>
where
    P: Fn(&str) -> Result<(String, String, f64)> + Send + Sync + 'static,
    M: Fn(&ActiveUpstreamTarget, &str, f64) -> IpGeoMetadata + Send + Sync + 'static,
    O: Fn(LiveEgressSnapshot, &ActiveUpstreamTarget) + Send + Sync + 'static,
    C: Fn(&str) + Send + Sync + 'static,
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
            let mut last_published_at: Option<Instant> = None;

            let lookup_or_enrich_geo = |target: &ActiveUpstreamTarget,
                                        ip: &str,
                                        observed_at: f64,
                                        shared_ref: &Arc<Mutex<EgressWatchShared>>|
             -> IpGeoMetadata {
                let now_inst = Instant::now();
                let cached = shared_ref.lock().ok().and_then(|g| {
                    g.geo_cache
                        .get(ip)
                        .filter(|entry| entry.is_fresh(now_inst))
                        .map(|entry| entry.meta.clone())
                });
                match cached {
                    Some(m) => m,
                    None => {
                        let fetched = enrich_meta(target, ip, observed_at);
                        if let Ok(mut guard) = shared_ref.lock() {
                            if guard.geo_cache.len() >= 64 && !guard.geo_cache.contains_key(ip) {
                                if let Some(first) = guard.geo_cache.keys().next().cloned() {
                                    guard.geo_cache.remove(&first);
                                }
                            }
                            guard.geo_cache.insert(
                                ip.to_owned(),
                                CachedGeoEntry {
                                    meta: fetched.clone(),
                                    cached_at: Instant::now(),
                                },
                            );
                        }
                        fetched
                    }
                }
            };

            let sample_and_publish = |target: &ActiveUpstreamTarget,
                                      last_ip: &mut Option<String>,
                                      last_pub: &mut Option<Instant>,
                                      shared_ref: &Arc<Mutex<EgressWatchShared>>|
             -> bool {
                let Ok((ip, country, observed_at)) = probe_trace(&target.upstream_endpoint) else {
                    return false;
                };
                let meta = lookup_or_enrich_geo(target, &ip, observed_at, shared_ref);
                *last_ip = Some(ip.clone());
                *last_pub = Some(Instant::now());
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
                    if last_sampled_ip.take().is_some() || last_sampled_target.take().is_some() {
                        last_published_at = None;
                        on_live_egress_cleared("egress_target_inactive");
                    }
                    // Park until woken when Managed VPN is inactive / fail-closed.
                    let mut buf = [0u8; 64];
                    let _ = wake_rx.set_nonblocking(false);
                    let _ = wake_rx.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = (&wake_rx).read(&mut buf);
                    let _ = wake_rx.set_nonblocking(true);
                    while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                    continue;
                };

                let target_changed = last_sampled_target.as_ref() != Some(&active_target);
                let non_proxy_refresh_due = parse_loopback_proxy_addr(&active_target.upstream_endpoint)
                    .is_none()
                    && last_published_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(30));
                if immediate || target_changed || last_sampled_ip.is_none() || non_proxy_refresh_due {
                    if sample_and_publish(
                        &active_target,
                        &mut last_sampled_ip,
                        &mut last_published_at,
                        &shared,
                    ) {
                        last_sampled_target = Some(active_target.clone());
                        backoff = Duration::from_millis(250);
                    } else {
                        if target_changed || last_sampled_ip.take().is_some() {
                            last_sampled_target = None;
                            last_published_at = None;
                            on_live_egress_cleared("egress_probe_unreachable");
                        }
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
                    // Direct host (`direct://host`) or pure-TUN (`tun://utunX`): wait wakeably up to 30s
                    // (0ms instant wakeup on Darwin `network_change`, VPN start/stop, or policy update).
                    let mut buf = [0u8; 64];
                    let _ = wake_rx.set_nonblocking(false);
                    let _ = wake_rx.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = (&wake_rx).read(&mut buf);
                    let _ = wake_rx.set_nonblocking(true);
                    while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                    continue;
                };

                let mut sentinel_established_trace = false;
                let outcome = run_keepalive_sentinel_once(
                    proxy_addr,
                    &origin,
                    &wake_rx,
                    &stop,
                    |ip, country| {
                        sentinel_established_trace = true;
                        let refresh_due = last_published_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(180));
                        if last_sampled_ip.as_deref() != Some(ip.as_str()) || refresh_due {
                            let observed_at = crate::native::now();
                            let meta =
                                lookup_or_enrich_geo(&active_target, &ip, observed_at, &shared);
                            last_sampled_ip = Some(ip.clone());
                            last_published_at = Some(Instant::now());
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
                        // When `:443` fallback recycled (no plaintext trace on `:80`), refresh via HTTPS `probe_trace`
                        // so `PreDialEgressGate` and `live_egress` remain continuously verified!
                        if !sentinel_established_trace {
                            let _ = sample_and_publish(
                                &active_target,
                                &mut last_sampled_ip,
                                &mut last_published_at,
                                &shared,
                            );
                        }
                    }
                    SentinelOutcome::UnexpectedTunnelDrop(reason) => {
                        // Upstream PPPoE redial or tunnel reset (`~1 RTT`): engage 0ms hold
                        // and immediately probe a fresh 5-tuple `150B` trace!
                        on_unexpected_drop(&reason);
                        let _ = sample_and_publish(
                            &active_target,
                            &mut last_sampled_ip,
                            &mut last_published_at,
                            &shared,
                        );
                        let mut buf = [0u8; 64];
                        let _ = wake_rx.set_nonblocking(false);
                        let _ = wake_rx.set_read_timeout(Some(backoff));
                        let _ = (&wake_rx).read(&mut buf);
                        let _ = wake_rx.set_nonblocking(true);
                        while (&wake_rx).read(&mut buf).is_ok_and(|n| n > 0) {}
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                    }
                    SentinelOutcome::ConnectFailed(_) => {
                        // Proxy unavailable; wait bounded backoff or next wake without spinning CPU.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_client::{Request, Response, TransportError};
    use crate::storage::Paths;
    use std::collections::VecDeque;

    struct FailTransport;
    impl Transport for FailTransport {
        fn get(&self, _req: &Request) -> std::result::Result<Response, TransportError> {
            Err(TransportError::new("timeout", "offline"))
        }
    }

    #[test]
    fn resolve_ip_geo_metadata_reads_numeric_asn_and_proxy_tor_flags_from_persisted_audit() {
        let root = std::env::temp_dir().join(format!("cw-ew-geo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.initialize().unwrap();
        store
            .atomic_json(
                &store.paths.base().join("last-audit.json"),
                &json!({
                    "egress_reference": { "ip": "106.178.10.20", "country": "JP" },
                    "display_facts": {
                        "online": {
                            "geo": { "city": "Osaka", "proxy": true },
                            "asn": { "number": 2516, "organization": "KDDI" }
                        }
                    }
                }),
            )
            .unwrap();
        let net = NetworkClient::new(Arc::new(FailTransport), None).unwrap();
        let meta = resolve_ip_geo_metadata(&store, &net, None, "ctx-1", "106.178.10.20", 100.0);
        assert_eq!(meta.city.as_deref(), Some("Osaka"));
        assert_eq!(meta.asn.as_deref(), Some("AS2516"));
        assert!(meta.is_hosting, "proxy/tor flags must mark is_hosting risk");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn egress_watch_handle_never_permanently_caches_empty_geo_metadata() {
        let stop = Arc::new(AtomicBool::new(false));
        let (handle, worker) = spawn_egress_watch_worker(
            stop.clone(),
            None,
            |_ep| Err(CoreError::new("offline", "offline")),
            |_t, _ip, _at| IpGeoMetadata::default(),
            |_snap, _t| {},
            |_r| {},
        )
        .unwrap();
        handle.cache_geo("1.1.1.1".into(), IpGeoMetadata::default());
        assert_eq!(handle.cached_geo("1.1.1.1"), None);

        let populated = IpGeoMetadata {
            city: Some("Tokyo".into()),
            asn: Some("AS2516".into()),
            is_hosting: false,
        };
        handle.cache_geo("1.1.1.1".into(), populated.clone());
        assert_eq!(handle.cached_geo("1.1.1.1"), Some(populated));

        stop.store(true, Ordering::Release);
        handle.request_immediate_probe();
        let _ = worker.join();
    }

    #[test]
    fn sentinel_falls_back_to_443_connect_when_80_connect_is_disabled() {
        let (c1, mut s1) = UnixStream::pair().unwrap();
        let (c2, mut s2) = UnixStream::pair().unwrap();
        let mut client_streams = VecDeque::from([c1, c2]);
        let (wake_tx, wake_rx) = UnixStream::pair().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let wake_for_server = wake_tx.try_clone().unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            // 1st connection: reject CONNECT *:80 with 403
            let mut buf = [0u8; 512];
            let n1 = s1.read(&mut buf).unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.starts_with("CONNECT 1.1.1.1:80"));
            s1.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
            drop(s1);

            // 2nd connection: accept CONNECT *:443 with 200 and hold tunnel open while waking sentinel
            let n2 = s2.read(&mut buf).unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.starts_with("CONNECT 1.1.1.1:443"));
            s2.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            thread::sleep(Duration::from_millis(40));
            let _ = (&wake_for_server).write(&[b'W']);
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
            drop(s2);
        });

        let outcome = run_keepalive_sentinel_with_connector(
            || {
                client_streams
                    .pop_front()
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "exhausted"))
            },
            "1.1.1.1:80",
            &wake_rx,
            &stop,
            |_, _| {},
        );
        let _ = done_tx.send(());
        server.join().unwrap();
        assert_eq!(outcome, SentinelOutcome::Interrupted);
    }
}

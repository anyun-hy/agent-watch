//! Pure-Rust BGP routing topology & per-ASN WHOIS address collector (`bgp-topology`).
//!
//! Queries RIPEstat `bgp-state`, `network-info`, `as-overview`, and `whois` strictly
//! through the controlled loopback proxy tunnel, then delegates graph distillation and
//! RIR postal-address extraction to `agent_watch_core::bgp_topology`.

use crate::network_client::{extract_ripe_network_info, NetworkClient, Transport};
use agent_watch_core::{
    bgp_topology::{
        distill_bgp_topology, extract_topology_candidate_asns, parse_asn_whois_profile,
        AsnWhoisMetadata, BgpSnapshotOption,
    },
    ip_intel::parse_cloudflare_trace,
    network::public_unicast,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |v| v.as_secs_f64())
}

/// Convert Unix epoch seconds to UTC `YYYY-MM-DD` (Howard Hinnant civil-from-days algorithm).
fn epoch_secs_to_ymd_utc(secs: i64) -> String {
    let z = secs.div_euclid(86400) + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn build_snapshot_options(now_secs: f64, requested_date: Option<&str>) -> Vec<BgpSnapshotOption> {
    let base = (now_secs as i64).max(1_700_000_000);
    let today = epoch_secs_to_ymd_utc(base);
    let d7 = epoch_secs_to_ymd_utc(base - 7 * 86400);
    let d30 = epoch_secs_to_ymd_utc(base - 30 * 86400);
    let d90 = epoch_secs_to_ymd_utc(base - 90 * 86400);
    let req = requested_date.map(str::trim).filter(|s| !s.is_empty());

    vec![
        BgpSnapshotOption {
            id: "live".into(),
            label: "当前实时".into(),
            date: today,
            active: req.is_none(),
        },
        BgpSnapshotOption {
            id: "7d".into(),
            label: "7 天前".into(),
            date: d7.clone(),
            active: req == Some(d7.as_str()),
        },
        BgpSnapshotOption {
            id: "30d".into(),
            label: "30 天前".into(),
            date: d30.clone(),
            active: req == Some(d30.as_str()),
        },
        BgpSnapshotOption {
            id: "90d".into(),
            label: "90 天前".into(),
            date: d90.clone(),
            active: req == Some(d90.as_str()),
        },
    ]
}

fn discover_current_exit_ip<T: Transport>(network: &NetworkClient<T>) -> Result<String, String> {
    if network.proxy_url().is_none() {
        let direct = network.fast_egress_direct_race();
        if direct.status == "complete" {
            if let Some(ip) = direct
                .data
                .as_ref()
                .and_then(|d| d.get("ip"))
                .and_then(Value::as_str)
                .and_then(public_unicast)
            {
                return Ok(ip);
            }
        }
        return Err("未能读取当前本机直连网络的公网出口 IP，请检查网络连接".into());
    }
    let fast = network
        .clone()
        .with_timeout(Duration::from_secs(5))
        .with_connect_timeout(Duration::from_secs(3));
    for url in [
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://1.1.1.1/cdn-cgi/trace",
    ] {
        let receipt = fast.trace(url);
        if receipt.status == "complete" {
            if let Some(parsed) = parse_cloudflare_trace(&receipt.raw) {
                return Ok(parsed.ip);
            }
        }
    }
    let fallback = fast.fast_egress_via(network.proxy_url());
    if fallback.status == "complete" {
        if let Some(ip) = fallback
            .data
            .as_ref()
            .and_then(|d| d.get("ip"))
            .and_then(Value::as_str)
            .and_then(public_unicast)
        {
            return Ok(ip);
        }
    }
    Err("未能通过当前受控代理通道读取公网出口 IP，请检查代理或独立内置 VPN 是否运行".into())
}

pub fn collect_bgp_topology<T: Transport>(
    network: &NetworkClient<T>,
    requested_ip: Option<&str>,
    requested_date: Option<&str>,
) -> Value {
    let started = now();
    let trimmed_ip = requested_ip.map(str::trim).unwrap_or("");
    let clean_date = requested_date
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "live");

    let target_ip = if trimmed_ip.is_empty() {
        match discover_current_exit_ip(network) {
            Ok(ip) => ip,
            Err(err) => {
                return json!({
                    "schema": 1,
                    "status": "error",
                    "ip": "",
                    "queriedAt": started,
                    "finishedAt": now(),
                    "transport": network.proxy_description(),
                    "error": err,
                });
            }
        }
    } else {
        let Some(valid) = public_unicast(trimmed_ip) else {
            return json!({
                "schema": 1,
                "status": "error",
                "ip": trimmed_ip,
                "queriedAt": started,
                "finishedAt": now(),
                "transport": network.proxy_description(),
                "error": "输入的地址不是有效的公网单播 IP（已拦截内网、回环及保留段）",
            });
        };
        valid
    };

    let bgp_client = network
        .clone()
        .with_timeout(Duration::from_secs(12))
        .with_connect_timeout(Duration::from_secs(4));

    let mut bgp_receipt = bgp_client.ripe_bgp_state(&target_ip, clean_date);
    let has_routes = bgp_receipt
        .data
        .as_ref()
        .and_then(|v| v.pointer("/data/bgp_state"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

    // Fallback: if querying by single IP returned empty `bgp_state`, query `network-info`
    // to obtain the covering BGP prefix and retry `bgp-state` on that CIDR.
    if !has_routes {
        let net_info = bgp_client.ripe_network_info(&target_ip);
        if let (_, Some(prefix)) = extract_ripe_network_info(&net_info) {
            let retry = bgp_client.ripe_bgp_state(&prefix, clean_date);
            if retry.status == "complete" {
                bgp_receipt = retry;
            }
        }
    }

    let Some(bgp_data) = bgp_receipt.data.as_ref() else {
        let err_msg = bgp_receipt
            .error
            .clone()
            .unwrap_or_else(|| "请求 RIPE RIS 全局 BGP 路由表超时或不可达".into());
        return json!({
            "schema": 1,
            "status": "error",
            "ip": target_ip,
            "queriedAt": started,
            "finishedAt": now(),
            "transport": network.proxy_description(),
            "error": format!("未能拉取 BGP 路由表状态：{err_msg}"),
        });
    };

    let (primary_prefix, candidate_asns) = extract_topology_candidate_asns(bgp_data);
    let whois_client = network
        .clone()
        .with_timeout(Duration::from_secs(5))
        .with_connect_timeout(Duration::from_secs(3));

    let profiles_mutex: Mutex<BTreeMap<u32, AsnWhoisMetadata>> = Mutex::new(BTreeMap::new());
    // Concurrently enrich up to 15 topology ASNs in bounded chunks of 5 threads.
    for chunk in candidate_asns.chunks(5) {
        std::thread::scope(|s| {
            for &asn in chunk {
                let c = whois_client.clone();
                let p_ref = &profiles_mutex;
                let pfx_clone = primary_prefix.clone();
                s.spawn(move || {
                    let overview = c.ripe_as_overview(asn);
                    let whois = c.ripe_asn_whois(asn);
                    let mut meta =
                        parse_asn_whois_profile(asn, overview.data.as_ref(), whois.data.as_ref());
                    if meta.primary_prefix.is_none() {
                        meta.primary_prefix = pfx_clone;
                    }
                    if let Ok(mut guard) = p_ref.lock() {
                        guard.insert(asn, meta);
                    }
                });
            }
        });
    }

    let profiles = profiles_mutex.into_inner().unwrap_or_default();
    let snapshots = build_snapshot_options(started, clean_date);
    distill_bgp_topology(
        &target_ip,
        clean_date,
        snapshots,
        bgp_data,
        &profiles,
        started,
        now(),
        &network.proxy_description(),
    )
}

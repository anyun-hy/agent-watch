//! Display-only environment receipts.
//!
//! This module deliberately accepts an already collected audit and a session
//! snapshot.  It has no system adapter and therefore cannot make an online
//! request, change a policy, or turn historical presentation data into launch
//! evidence.
use crate::storage::StateStore;
use agent_watch_core::{error::Result, presentation};
use serde_json::{json, Value};

const CACHE: &str = "environment-valid-samples.json";
const DISPLAY_ROWS: [&str; 4] = ["egress", "timezone", "locale", "asn"];
/// Display caches explain a transient external-query failure. They are never
/// current evidence and may not outlive the same five-minute display window.
const DISPLAY_CACHE_TTL: f64 = 300.0;

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}
fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .filter(|value| value.is_finite() && *value >= 0.0)
}
fn row<'a>(rows: &'a mut [Value], id: &str) -> Option<&'a mut Value> {
    rows.iter_mut().find(|value| value["id"] == id)
}
fn query_error(online: &Value, keys: &[&str]) -> String {
    presentation::query_errors(online, keys)
}
fn source_time(online: &Value, key: &str, now: f64) -> f64 {
    number(&online["source_times"][key])
        .or_else(|| number(&online["asn"]["queried_at"]))
        .unwrap_or(now)
}
fn valid_ip(value: &Value) -> String {
    value
        .as_str()
        .filter(|value| agent_watch_core::network::public_unicast(value).is_some())
        .unwrap_or("")
        .to_owned()
}
fn local_snapshot(local: &Value, id: &str) -> Value {
    match id {
        "timezone" => json!({"timezone":local["timezone"]}),
        "locale" => json!({"locale":local["locale"],"date_format":local["date_format"]}),
        _ => json!({}),
    }
}
fn stable_context(audit: &Value) -> bool {
    let transition = audit["context_transition"]["state"]
        .as_str()
        .or_else(|| audit["display_facts"]["local"]["context_transition"]["state"].as_str());
    transition == Some("stable")
        && audit["display_facts"]["local"]["proxy"] == "ok"
        && crate::managed_vpn::local_tun_satisfied(&audit["display_facts"]["local"])
}

/// A temporary sampling gap is not proof of a changed network. A saved display
/// sample can be shown only when the caller retained the same context ID and
/// no newly observed egress fact disagrees with it. This does not make the
/// sample current, usable for policy, or eligible to refresh the cache.
fn cache_context_matches(
    saved: &Value,
    context: &str,
    ip: &str,
    country: &str,
    local: &Value,
    id: &str,
    now: f64,
) -> bool {
    let Some(sampled) = number(&saved["sampled_at"]) else {
        return false;
    };
    !context.is_empty()
        && (0.0..=DISPLAY_CACHE_TTL).contains(&(now - sampled))
        && saved["context"] == context
        && (ip.is_empty() || saved["egress_ip"] == ip)
        && (country.is_empty() || saved["country"] == country)
        && saved["local_value"] == local_snapshot(local, id)
        && saved["row"].is_object()
        && saved["row"]["state"] == "ok"
}
/// Regional-indicator flag for a 2-letter ISO country code; empty for
/// anything else so unknown or non-ISO values render unchanged.
fn flag_emoji(country: &str) -> String {
    let bytes = country.as_bytes();
    if bytes.len() == 2 && bytes.iter().all(|b| b.is_ascii_uppercase()) {
        let base = 0x1F1E6 - b'A' as u32;
        bytes
            .iter()
            .filter_map(|b| char::from_u32(base + *b as u32))
            .collect()
    } else {
        String::new()
    }
}

/// Country display with flag: "🇯🇵 JP"; falls back to the bare code when no
/// flag can be derived.
fn country_label(country: &str) -> String {
    let flag = flag_emoji(country);
    if flag.is_empty() {
        country.to_string()
    } else {
        format!("{flag} {country}")
    }
}

fn reference_conflict(online: &Value) -> bool {
    let trace_ip = valid_ip(&online["trace"]["ip"]);    let geo_ip = valid_ip(&online["geo"]["ip"]);
    let trace_country = text(&online["trace"], "loc");
    let geo_country = text(&online["geo"], "country");
    (!trace_ip.is_empty() && !geo_ip.is_empty() && trace_ip != geo_ip)
        || (!trace_country.is_empty() && !geo_country.is_empty() && trace_country != geo_country)
}

/// One line for the two endpoints of a service probe. Every service card uses
/// this, so the same measurement can never be worded two different ways.
fn service_probe_line(web: &Value, api: &Value) -> String {
    format!(
        "网页：{} · API：{}",
        presentation::probe_label(web),
        presentation::probe_label(api)
    )
}

/// Adds every optional field consumed by Swift's `EnvironmentCheckRow` and
/// supplies descriptive values from the single captured sample.
fn present_rows(audit: &Value) -> Vec<Value> {
    let mut rows = audit["rows"].as_array().cloned().unwrap_or_default();
    let local = &audit["display_facts"]["local"];
    let online = &audit["display_facts"]["online"];
    let now = number(&audit["observed_at"]).unwrap_or(0.0);
    let address = valid_ip(&online["trace"]["ip"]);
    let country = text(&online["geo"], "country");
    let timezone = text(&online["geo"], "timezone");
    let asn = &online["asn"];
    for value in &mut rows {
        let id = text(value, "id");
        // Preserve audit's gate states. `info`/`cached` only describe evidence
        // in this receipt and therefore never feed its copied policy preview.
        let (current, reference, source) = match id.as_str() {
            "proxy" => {
                let entry = &local["tag"]["entry"];
                let endpoint = text(entry, "endpoint");
                // The card names the verified kernel and entry only ("tag ·
                // http://127.0.0.1:7890"); node selection belongs to the
                // 代理模式 and IP 一致性 cards, not here.
                let current = if text(entry, "state") == "verified" && !endpoint.is_empty() {
                    format!("{} · {endpoint}", text(local, "mode"))
                } else {
                    text(local, "mode")
                };
                (
                    current,
                    "运行进程与监听者身份".into(),
                    "进程清单 / 后台新鲜样本 / 控制接口".into(),
                )
            }
            "tun" => (
                text(local, "interface"),
                "代理与 TUN 路由同时存在".into(),
                "ifconfig / route".into(),
            ),
            "egress" => (
                if country.is_empty() {
                    address.clone()
                } else {
                    format!("{address} / {}", country_label(&country))
                },
                "Cloudflare 与 Net.Coffee 本轮出口一致".into(),
                "Cloudflare trace + Net.Coffee lookup".into(),
            ),
            "ip_history" => {
                // IP 一致性 names the address, its country and the line the
                // proxy currently exits through (one node in global mode; the
                // selected node of the main group in rule mode).
                let mut current = if country.is_empty() {
                    address.clone()
                } else {
                    format!("{address} / {}", country_label(&country))
                };
                let api = &local["tag"]["api"];
                let node = if text(api, "mode") == "global" {
                    text(api, "global_node")
                } else {
                    text(api, "selected_node")
                };
                if !node.is_empty() {
                    current = format!("{current} · 线路 {node}");
                }
                (
                    current,
                    "48 小时检测历史，仅提示变化".into(),
                    "本轮出口 / 独立检测历史".into(),
                )
            }
            "timezone" => (
                text(local, "timezone"),
                if timezone.is_empty() {
                    "本轮出口时区未确认".into()
                } else {
                    timezone.clone()
                },
                "/etc/localtime / 本轮出口时区".into(),
            ),
            "locale" => (
                agent_watch_core::region::date_summary(local),
                "本轮出口国家的地区与日期格式".into(),
                "Foundation 日期模板 / AppleLocale / 本轮出口国家".into(),
            ),
            "location" => (
                match text(local, "location").as_str() {
                    "ok" => "已关闭".into(),
                    "fail" => "未关闭".into(),
                    _ => "未知".into(),
                },
                "关闭系统定位（阻断 Wi-Fi BSSID 定位与时区跳变）".into(),
                "CoreLocation CLLocationManager.locationServicesEnabled()".into(),
            ),
            "browser_location" => {
                let raw = &local["browser_location"];
                let cur = if raw.is_object() && !text(raw, "current").is_empty() {
                    text(raw, "current")
                } else {
                    let state_str = text(raw, "state");
                    match raw.as_str().unwrap_or(state_str.as_str()) {
                        "ok" => "已关闭".into(),
                        "fail" => "未关闭".into(),
                        _ => "未知".into(),
                    }
                };
                (
                    cur,
                    "禁止网站查看位置（geolocation = 2）".into(),
                    "已装浏览器 Preferences / Firefox prefs.js（受控浏览器自动锁死）".into(),
                )
            }
            "ipv6" => (
                match text(local, "ipv6").as_str() {
                    "ok" => "已关闭".into(),
                    "fail" => "未关闭".into(),
                    _ => "未知".into(),
                },
                "实际 IPv6 状态；不证明无泄漏".into(),
                format!(
                    "networksetup -getinfo {}",
                    text(&audit["display_facts"]["network"], "service")
                ),
            ),
            "dns" => {
                // `dns_row` already renders the authoritative card: resolver
                // exits, countries, http reference, sample time and the cached
                // fallback banner.  Prefer it over a bare `current` lookup that
                // reads a field the status value never carried.
                let rendered = agent_watch_core::receipts::dns_row(&online["dns"]);
                (
                    text(&rendered, "current"),
                    text(&rendered, "reference"),
                    text(&rendered, "source"),
                )
            }
            "stun" => {
                // The audit already computed the accepted public candidates and
                // the per-server detail.  Surface the candidate set as the card
                // current and keep the probe's own detail intact, rather than
                // blanking the row the way the old display path did.
                let candidates: Vec<String> = value["stun_probe"]["observations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|v| {
                        v["status"] == "ok"
                            && v["accepted"] != false
                            && v["deadline_exceeded"] != true
                    })
                    .filter_map(|v| {
                        v["address"]
                            .as_str()
                            .and_then(agent_watch_core::network::public_unicast)
                    })
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let managed_blocked = value["stun_probe"]["managed_sandbox_blocked"] == true
                    || text(local, "mode") == crate::managed_vpn::MANAGED_VPN_SOURCE;
                (
                    if candidates.is_empty() {
                        if managed_blocked {
                            "沙箱已阻断直连 UDP（零公网暴露）".into()
                        } else if value["state"] == "ok" {
                            "UDP 已关闭/阻断（零公网暴露）".into()
                        } else {
                            "未取得公网 UDP 候选".into()
                        }
                    } else {
                        candidates.join("、")
                    },
                    if address.is_empty() {
                        "本轮 HTTP 出口未确认".into()
                    } else {
                        address.clone()
                    },
                    "原生 UDP/STUN 逐台探针；用于 AI 受控启动网络检查，不等于 Claude 实际 socket 或 WebRTC".into(),
                )
            }
            "guard" => (
                match text(local, "guard_state").as_str() {
                    "disabled" => "保护未启用".into(),
                    "ok" => "心跳已确认".into(),
                    _ => "保护心跳暂未确认".into(),
                },
                "当前后台真实状态".into(),
                "保护心跳 / 已启用状态 / 后台身份".into(),
            ),
            "routing" => (
                text(&local["rules"], "current"),
                "当前代理规则覆盖".into(),
                text(&local["rules"], "source"),
            ),
            "language" => (
                agent_watch_core::audit::preferred_language(&local["language"])
                    .unwrap_or_else(|| "未取得".into()),
                "英文偏好；与国家分开判断".into(),
                "系统 AppleLanguages / 应用语言设置".into(),
            ),
            "asn" => (
                if let Some(number) = asn["number"].as_i64().filter(|value| *value > 0) {
                    format!(
                        "AS{number}{} · ASN 注册 {} · 出口 {}",
                        if text(asn, "organization").is_empty() {
                            String::new()
                        } else {
                            format!(" {}", text(asn, "organization"))
                        },
                        if text(asn, "registered_country").is_empty() {
                            "未取得".into()
                        } else {
                            text(asn, "registered_country")
                        },
                        if country.is_empty() {
                            "未取得".into()
                        } else {
                            country.clone()
                        }
                    )
                } else {
                    "未取得".into()
                },
                "ASN 注册国家与本轮出口国家".into(),
                "Net.Coffee lookup / RIPEstat RIR".into(),
            ),
            "reachability" => {
                // One card, one question: did each endpoint answer? Both
                // services render from the same helper so an identical
                // measurement can never read differently on two cards.
                let current = service_probe_line(
                    &value["service_responses"]["claude"],
                    &value["service_responses"]["api"],
                );
                (
                    current,
                    "只验证服务是否有 HTTP 响应；本轮请求不带账号凭据，响应码不代表登录或账号可用".into(),
                    "本轮无账号凭据的 HTTPS 请求".into(),
                )
            }
            "chatgpt_reachability" => {
                let current = service_probe_line(
                    &value["service_responses"]["chatgpt"],
                    &value["service_responses"]["openai_api"],
                );
                (
                    current,
                    "只验证服务是否有 HTTP 响应；本轮请求不带账号凭据，响应码不代表登录或账号可用".into(),
                    "本轮无账号凭据的 HTTPS 请求".into(),
                )
            }
            _ => (String::new(), String::new(), String::new()),
        };
        value["current"] = json!(current);
        value["reference"] = json!(reference);
        value["source"] = json!(source);
        if id == "egress" || id == "asn" {
            let lookup = &online["netcoffee_lookup"];
            let data = lookup.get("data").filter(|v| v.is_object()).unwrap_or(lookup);
            if data.is_object() {
                let isp = text(data, "isp");
                let org = text(data, "asOrganization");
                let company = text(data, "company_name");
                let nature = data.pointer("/ai_verdict/label").and_then(Value::as_str).unwrap_or("");
                let rdns = text(data, "rdns");
                let city = text(data, "city");
                let region = text(data, "region");
                let asn_num = data.get("asn").and_then(|v| {
                    v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from))
                }).unwrap_or_default();
                let asn_kind = text(data, "asn_kind");
                let asn_tbps = text(data, "asn_tbps");
                let asn_allocated = text(data, "asn_allocated");
                let asn_ipv4_count = data.get("asn_ipv4_count").and_then(Value::as_i64);
                let is_residential = data.get("isResidential").and_then(Value::as_bool);
                let is_datacenter = data.get("is_datacenter").and_then(Value::as_bool);
                let trust_score = data.get("trust_score").and_then(Value::as_i64);

                value["isp"] = json!(isp);
                value["company_name"] = json!(if !company.is_empty() { company.clone() } else { org.clone() });
                value["as_org"] = json!(org);
                value["nature"] = json!(nature);
                value["rdns"] = json!(rdns);
                let loc = format!("{} {}", region, city).trim().to_owned();
                value["location"] = json!(loc);
                if !asn_num.is_empty() { value["asn_num"] = json!(asn_num); }
                if !asn_kind.is_empty() { value["asn_kind"] = json!(asn_kind); }
                if !asn_tbps.is_empty() { value["asn_tbps"] = json!(asn_tbps); }
                if !asn_allocated.is_empty() { value["asn_allocated"] = json!(asn_allocated); }
                if let Some(count) = asn_ipv4_count { value["asn_ipv4_count"] = json!(count); }
                if let Some(res) = is_residential { value["is_residential"] = json!(res); }
                if let Some(dc) = is_datacenter { value["is_datacenter"] = json!(dc); }
                if let Some(score) = trust_score { value["trust_score"] = json!(score); }

                if id == "egress" && !isp.is_empty() {
                    let label = country_label(&country);
                    if !loc.is_empty() {
                        value["current"] = json!(format!("{address} / {label} · {loc} · {isp}"));
                    } else {
                        value["current"] = json!(format!("{address} / {label} · {isp}"));
                    }
                }
            }
        }
        if matches!(id.as_str(), "egress" | "timezone" | "locale") {
            value["sampled_at"] = json!(source_time(online, "geo", now));
        } else if id == "asn" {
            value["sampled_at"] = json!(source_time(online, "asn", now));
        } else if id == "dns" {
            // The DNS receipt carries its own sample time; keep it so the card
            // shows when the resolver observation was actually taken.
            if let Some(sampled) = number(&online["dns"]["display_receipt"]["finished_at"])
                .or_else(|| number(&online["dns"]["receipt"]["finished_at"]))
            {
                value["sampled_at"] = json!(sampled);
            }
        } else if id == "reachability" {
            // The audit already attached service_responses and sampled_at via
            // `p::services`; surface the sample time without overwriting it.
            let sampled = value["sampled_at"]
                .as_f64()
                .filter(|v| v.is_finite() && *v > 0.0)
                .or_else(|| number(&online["source_times"]["claude"]))
                .or_else(|| number(&online["source_times"]["api"]));
            if let Some(sampled) = sampled {
                value["sampled_at"] = json!(sampled);
            }
        } else if id == "chatgpt_reachability" {
            let sampled = value["sampled_at"]
                .as_f64()
                .filter(|v| v.is_finite() && *v > 0.0)
                .or_else(|| number(&online["source_times"]["chatgpt"]))
                .or_else(|| number(&online["source_times"]["openai_api"]));
            if let Some(sampled) = sampled {
                value["sampled_at"] = json!(sampled);
            }
        }
        // A confirmed disagreement is already `fail`; never disguise it as a
        // transient request failure.
        let keys: &[&str] = match id.as_str() {
            "egress" | "timezone" | "locale" => &["trace", "geo", "netcoffee"],
            "asn" => &["asn", "geo", "netcoffee"],
            "reachability" => &["claude", "api"],
            "chatgpt_reachability" => &["chatgpt", "openai_api"],
            "dns" => &["dns"],
            "stun" => &["stun"],
            _ => &[],
        };
        let failure = query_error(online, keys);
        // Mirror audit.rs: only unverified rows carry a query error. Attaching
        // one to ok/warn rows made the card read "已核对" plus "本次查询失败"
        // at the same time.
        if value["state"] == "unknown" && !failure.is_empty() {
            value["query_error"] = json!(failure);
        }
    }
    // A reused observation is a pass carrying an older timestamp — a STUN
    // receipt hit or a cached ASN query — not a fresh probe.  Marking it keeps
    // the row honest: the user reads "复用采样" instead of wondering why this
    // clock trails the rest of the page.  A fresh round finishes in seconds, so
    // anything older than 90 s was not probed in this round.
    for value in &mut rows {
        if value["state"] != "ok" {
            continue;
        }
        if let Some(sampled) = number(&value["sampled_at"]) {
            if now.is_finite() && now - sampled > 90.0 {
                value["sample_reused"] = json!(true);
            }
        }
    }
    rows
}

fn cache_rows(store: &StateStore, audit: &Value, rows: &mut [Value], persist: bool) -> Result<()> {
    let local = &audit["display_facts"]["local"];
    let online = &audit["display_facts"]["online"];
    let now = number(&audit["observed_at"]).unwrap_or(0.0);
    let ip = valid_ip(&online["trace"]["ip"]);
    let country = text(&online["trace"], "loc");
    let context = text(audit, "context_id");
    let path = store.paths.base().join(CACHE);
    let mut previous = store.read_json(&path, json!({"schema":1,"rows":{}}))?;
    if !previous["rows"].is_object() {
        previous["rows"] = json!({});
    }
    let write_eligible = stable_context(audit) && !ip.is_empty() && !reference_conflict(online);
    for id in DISPLAY_ROWS {
        let Some(value) = row(rows, id) else { continue };
        let failure = text(value, "query_error");
        if value["state"] == "ok" && write_eligible {
            let sampled = number(&value["sampled_at"]).unwrap_or(now);
            previous["rows"][id] = json!({"row":value,"sampled_at":sampled,"context":context,"egress_ip":ip,"country":country,"local_value":local_snapshot(local,id)});
            continue;
        }
        if value["state"] == "fail" || failure.is_empty() || reference_conflict(online) {
            continue;
        }
        // Local observations remain useful on an external-source failure.
        if id == "timezone" && !text(local, "timezone").is_empty() {
            value["state"] = json!("info");
            value["reference"] = json!("本机时区已读取；出口时区核对暂未完成");
        } else if id == "locale" && !text(local, "locale").is_empty() {
            value["state"] = json!("info");
            value["reference"] = json!("本机地区与日期已读取；出口地区核对暂未完成");
        } else if id == "egress" && !ip.is_empty() {
            value["state"] = json!("info");
            value["reference"] = json!("Cloudflare 已返回出口；交叉核对暂未完成");
        }
        let saved = previous["rows"][id].clone();
        if !cache_context_matches(&saved, &context, &ip, &country, local, id, now) {
            continue;
        }
        let sampled = number(&saved["sampled_at"]).expect("validated cache sample");
        value["current"] = saved["row"]["current"].clone();
        value["state"] = json!("cached");
        value["sampled_at"] = json!(sampled);
        value["reference"] = json!("上次有效结果");
        value["source"] = saved["row"]["source"].clone();
        value["detail"] = json!(format!(
            "本轮查询失败：{failure}。保留上次有效数据，仅供显示，不用于启动放行。\n{}",
            text(&saved["row"], "detail")
        ));
    }
    if persist && write_eligible {
        store.atomic_json(&path, &previous)?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct IpHistoryRun {
    ip: String,
    first_seen: f64,
    last_seen: f64,
}

#[derive(Default, Debug)]
struct IpHistoryTimeline {
    runs: Vec<IpHistoryRun>,
    current_run: Option<IpHistoryRun>,
    last_baseline_seen_at: Option<f64>,
    changed_detected_at: Option<f64>,
}

fn summarize_ip_history(store: &StateStore, address: &str, baseline: &str) -> IpHistoryTimeline {
    let raw = store
        .read_json(&store.paths.base().join("ip-history.json"), Value::Null)
        .unwrap_or(Value::Null);
    let mut runs: Vec<IpHistoryRun> = Vec::new();
    if let Some(items) = raw.as_array() {
        for item in items {
            let ip = valid_ip(&item["ip"]);
            let Some(at) = number(&item["time"]) else {
                continue;
            };
            if ip.is_empty() {
                continue;
            }
            if let Some(last) = runs.last_mut().filter(|r| r.ip == ip) {
                if at < last.first_seen {
                    last.first_seen = at;
                }
                if at > last.last_seen {
                    last.last_seen = at;
                }
            } else {
                runs.push(IpHistoryRun {
                    ip,
                    first_seen: at,
                    last_seen: at,
                });
            }
        }
    }
    let mut current_run = (!address.is_empty()).then(|| {
        runs.last()
            .filter(|r| r.ip == address)
            .cloned()
            .or_else(|| runs.iter().rev().find(|r| r.ip == address).cloned())
    }).flatten();
    if runs.len() <= 1 {
        if let Some(ref mut cur) = current_run {
            let recovered = crate::audit_store::recover_earliest_continuous_ip_from_events(
                store,
                address,
                cur.first_seen,
            );
            if recovered.is_finite() && recovered > 0.0 && recovered < cur.first_seen {
                cur.first_seen = recovered;
                if let Some(first_run) = runs.first_mut().filter(|r| r.ip == address) {
                    first_run.first_seen = first_run.first_seen.min(recovered);
                }
            }
        }
    }
    let last_baseline_seen_at = (!baseline.is_empty())
        .then(|| {
            runs.iter()
                .rev()
                .find(|r| r.ip == baseline)
                .map(|r| r.last_seen)
        })
        .flatten();
    let changed_detected_at = if !address.is_empty() && !baseline.is_empty() && address != baseline {
        if let Some(baseline_idx) = runs.iter().rposition(|r| r.ip == baseline) {
            runs.get(baseline_idx + 1..)
                .and_then(|after| after.iter().find(|r| r.ip == address).or_else(|| after.first()))
                .map(|r| r.first_seen)
        } else {
            current_run.as_ref().map(|r| r.first_seen)
        }
    } else {
        None
    };
    IpHistoryTimeline {
        runs,
        current_run,
        last_baseline_seen_at,
        changed_detected_at,
    }
}

fn normalize_session_for_display(mut session: Value) -> Value {
    if let Some(obj) = session.as_object_mut() {
        let state = obj.get("state").and_then(Value::as_str).unwrap_or("");
        let phase = obj.get("phase").and_then(Value::as_str).unwrap_or("");
        if state == "locked" || phase == "locked" {
            obj.insert("state".into(), json!("locked"));
            obj.insert("phase".into(), json!("locked"));
        }
    }
    session
}

fn apply_session_rows(
    store: &StateStore,
    rows: &mut [Value],
    session: &Value,
    address: &str,
) -> Option<String> {
    let state = text(session, "state");
    let phase = text(session, "phase");
    let is_locked = state == "locked" || phase == "locked";
    let mut policy_message = None;
    if state == "unmanaged" {
        let explanation = text(&session["reason"], "detail");
        let explanation = if explanation.is_empty() {
            "检测到从外部直接启动的客户端进程，未纳入 Seatbelt 受控沙箱".to_owned()
        } else {
            explanation
        };
        if let Some(row) = row(rows, "guard") {
            row["state"] = json!("warn");
            row["name"] = json!("会话保护");
            row["current"] = json!("外部启动 · 未纳入沙箱");
            row["detail"] = json!(format!("{explanation}；守护后台心跳本身正常。"));
            row["required"] = json!(true);
            row["reference"] = json!("受控启动或开启 Dock 自动进沙箱后全程受保护");
            row["source"] = json!("Seatbelt 通道监管状态");
        }
        policy_message = Some(explanation);
    } else if is_locked || matches!(state.as_str(), "unknown" | "pending") {
        let row_state = if is_locked { "fail" } else { "unknown" };
        let explanation = text(&session["reason"], "detail");
        let explanation = if explanation.is_empty() {
            if is_locked {
                "受控会话已因风险锁定停止，请核准当前出口基准以解锁".to_owned()
            } else {
                "受控会话尚在核验".to_owned()
            }
        } else {
            explanation
        };
        if let Some(row) = row(rows, "guard") {
            row["state"] = json!(row_state);
            row["name"] = json!("会话保护");
            row["current"] = json!(if row_state == "fail" {
                "已停止"
            } else {
                "正在核验"
            });
            row["detail"] = json!(format!("{explanation}；后台心跳与会话安全分别核对。"));
            row["required"] = json!(true);
            row["reference"] = json!("再次启动仍执行完整校验");
            row["source"] = json!("持久会话保护状态");
        }
        policy_message = Some(explanation);
    }
    let audit_ip_fail = row(rows, "ip_history")
        .filter(|r| r.get("state").and_then(Value::as_str) == Some("fail"))
        .map(|r| text(r, "detail"));
    let session_baseline = if !is_locked && matches!(state.as_str(), "idle" | "missing") {
        String::new()
    } else {
        text(&session["baseline"], "ip")
    };
    let confirmed_env = store
        .read_json(&store.paths.base().join("confirmed-environment.json"), Value::Null)
        .ok();
    let confirmed_ip = confirmed_env
        .as_ref()
        .and_then(|v| v.pointer("/values/ip"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let confirmed_node = confirmed_env
        .as_ref()
        .and_then(|v| v.pointer("/values/node"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let confirmed_at = confirmed_env.as_ref().and_then(|v| {
        number(&v["confirmed_at"])
            .or_else(|| number(&v["accepted_at"]))
            .or_else(|| number(&v["observed_at"]))
    });
    let is_confirmed_baseline = session_baseline.is_empty() && !confirmed_ip.is_empty();
    let baseline = if session_baseline.is_empty() {
        confirmed_ip.clone()
    } else {
        session_baseline
    };
    if baseline.is_empty() {
        return audit_ip_fail
            .filter(|s| !s.is_empty())
            .or(policy_message);
    }
    let locked_change = is_locked && text(&session["reason"], "code") == "egress_ip_changed";
    let different = !address.is_empty() && address != baseline;
    let timeline = summarize_ip_history(store, address, &baseline);
    let (row_state, detail, required) = if let Some(ref fail_detail) = audit_ip_fail {
        (
            "fail",
            if fail_detail.is_empty() {
                "近期出口 IP 频繁跳变触发熔断；请核准当前稳定出口基准后解锁启动。".to_owned()
            } else {
                fail_detail.clone()
            },
            true,
        )
    } else if is_confirmed_baseline && different && !is_locked {
        (
            "warn",
            format!("实测出口 {} 与已确认基准 {} 不一致；已拦截启动，等待主公确认。", address, baseline),
            true,
        )
    } else if is_locked {
        let reason_detail = text(&session["reason"], "detail");
        (
            "fail",
            if locked_change || reason_detail.is_empty() {
                "会话已因 IP 变化停止；再次启动必须完整核验并建立新基准。".to_owned()
            } else {
                format!("会话已因风险锁定（{reason_detail}）；请核准当前出口基准以解锁启动。")
            },
            true,
        )
    } else if different {
        ("fail", "当前出口 IP 与本次会话基准不同，保护正在处理。".to_owned(), true)
    } else if !address.is_empty() {
        ("ok", format!("当前出口 IP 与基准 {} 一致。", baseline), false)
    } else {
        ("unknown", "本轮公网 IP 尚未取得，保留会话基准。".to_owned(), false)
    };
    if let Some(row) = row(rows, "ip_history") {
        row["state"] = json!(row_state);
        row["current"] = json!(if address.is_empty() {
            "未取得"
        } else {
            address
        });
        row["reference"] = json!(format!(
            "{} {baseline}",
            if is_confirmed_baseline {
                "确认基准"
            } else {
                "会话基准"
            }
        ));
        row["detail"] = json!(detail);
        row["source"] = json!("本轮实测出口 / 系统已确认基准 (confirmed-environment.json)");
        row["required"] = json!(required);
        row["confirmed_ip"] = json!(baseline);
        row["baseline_changed"] = json!(different);
        if let Some(at) = confirmed_at {
            row["confirmed_at"] = json!(at);
        }
        if let Some(at) = timeline.last_baseline_seen_at {
            row["last_baseline_seen_at"] = json!(at);
        }
        if different {
            if let Some(at) = timeline.changed_detected_at {
                row["changed_detected_at"] = json!(at);
            }
        }
        let mut history_entries = Vec::new();
        if !address.is_empty() {
            let mut entry = json!({
                "ip": address,
                "role": "current",
                "label": "当前实测出口",
            });
            if let Some(run) = timeline.current_run.as_ref() {
                entry["first_seen"] = json!(run.first_seen);
                entry["last_seen"] = json!(run.last_seen);
            }
            history_entries.push(entry);
        }
        if !confirmed_ip.is_empty() {
            let mut entry = json!({
                "ip": confirmed_ip,
                "node": confirmed_node,
                "role": "confirmed_baseline",
                "label": "已确认基准",
            });
            if let Some(at) = confirmed_at {
                entry["confirmed_at"] = json!(at);
            }
            if let Some(run) = timeline.runs.iter().rev().find(|run| run.ip == confirmed_ip) {
                entry["first_seen"] = json!(run.first_seen);
                entry["last_seen"] = json!(run.last_seen);
            }
            history_entries.push(entry);
        }
        for run in timeline
            .runs
            .iter()
            .rev()
            .filter(|run| run.ip != address && run.ip != confirmed_ip)
            .take(5)
        {
            history_entries.push(json!({
                "ip": run.ip,
                "role": "history",
                "label": "历史出口",
                "first_seen": run.first_seen,
                "last_seen": run.last_seen,
            }));
        }
        row["history_entries"] = json!(history_entries);
    }
    if matches!(row_state, "fail" | "unknown") || (is_confirmed_baseline && different) {
        Some(detail)
    } else {
        policy_message
    }
}

/// Render the complete environment-page receipt from a single audit sample.
/// `audit` is retained untouched inside `policy_evaluation`; cache states and
/// source notices are display metadata and cannot make it ready.
pub fn receipt(store: &StateStore, audit: Value, session: Value, persist: bool) -> Result<Value> {
    let session = normalize_session_for_display(session);
    // Both display pages use the mature five-minute presentation window.
    // The original launch audit and its 30-second evidence window are not modified.
    let display_expires = number(&audit["observed_at"]).unwrap_or(0.0) + 300.0;
    let mut rows = present_rows(&audit);
    cache_rows(store, &audit, &mut rows, persist)?;
    let address = valid_ip(&audit["display_facts"]["online"]["trace"]["ip"]);
    let policy_message = apply_session_rows(store, &mut rows, &session, &address);
    let mut preview = audit.clone();
    preview["purpose"] = json!("launch_requirements_preview");
    preview["grants_launch_permission"] = json!(false);
    preview["expires_at"] = json!(display_expires);
    preview["session_guard"] = session.clone();
    let mut policy_rows = preview["rows"].as_array().cloned().unwrap_or_default();
    let policy_message =
        apply_session_rows(store, &mut policy_rows, &session, &address).or(policy_message);
    preview["rows"] = json!(policy_rows);
    if let Some(message) = policy_message {
        preview["ready"] = json!(false);
        let row_blocks: Vec<_> = ["guard", "ip_history"]
            .into_iter()
            .filter(|row| {
                preview["rows"]
                    .as_array()
                    .and_then(|rows| rows.iter().find(|value| value["id"] == *row))
                    .is_some_and(|value| {
                        matches!(value["state"].as_str(), Some("fail" | "unknown" | "warn"))
                            && value["required"] == true
                    })
            })
            .collect();
        if let Some(blocked) = preview["blocked"].as_array_mut() {
            for row in row_blocks {
                if !blocked.iter().any(|value| value == row) {
                    blocked.push(json!(row));
                }
            }
        }
        preview["message"] = json!(message);
    }
    preview.as_object_mut().map(|v| v.remove("display_facts"));
    let chatgpt_preview = audit["display_facts"]["chatgpt_preview"]
        .as_object()
        .map(|_| {
            let mut value = audit["display_facts"]["chatgpt_preview"].clone();
            value["purpose"] = json!("launch_requirements_preview");
            value["grants_launch_permission"] = json!(false);
            value["expires_at"] = json!(display_expires);
            value
        });
    let antigravity_preview = audit["display_facts"]["antigravity_preview"]
        .as_object()
        .map(|_| {
            let mut value = audit["display_facts"]["antigravity_preview"].clone();
            value["purpose"] = json!("launch_requirements_preview");
            value["grants_launch_permission"] = json!(false);
            value["expires_at"] = json!(display_expires);
            value
        });
    let mut output = audit;
    output["status"] = json!("ok");
    output["purpose"] = json!("environment_detection");
    output["grants_launch_permission"] = json!(false);
    // Protection must use the original audit deadline, not the display window.
    output["audit_expires_at"] = output["expires_at"].clone();
    output["expires_at"] = json!(display_expires);
    output["rows"] = json!(rows);
    // The native adapter already measured the running proxy candidates; expose
    // them instead of the hard-coded empty list that made the Swift
    // "多个运行中的代理候选" hint dead code.
    output["candidates"] = output["display_facts"]["local"]["candidates"].clone();
    output["session_guard"] = session;
    // Keep the same audit's current persisted receipts available to the
    // initialization gate without exposing the rest of display_facts.
    output["initialization_receipts"] = json!({
        "dns": {"state": output["display_facts"]["online"]["dns"]["state"],
                "network_state": output["display_facts"]["online"]["dns"]["network_state"],
                "context_id": output["display_facts"]["online"]["dns"]["receipt"]["context_id"],
                "sampled_at": output["display_facts"]["online"]["dns"]["receipt"]["finished_at"]},
        "webrtc": {"state": output["display_facts"]["online"]["webrtc"]["state"],
                   "network_state": output["display_facts"]["online"]["webrtc"]["network_state"],
                   "context_id": output["display_facts"]["online"]["webrtc"]["receipt"]["context_id"],
                   "sampled_at": output["display_facts"]["online"]["webrtc"]["receipt"]["sampled_at"]}
    });
    output["source_notices"] = presentation::source_notices(&output["display_facts"]["online"]);
    // Append an online-detection failure reason when one is known, mirroring the
    // Python footer that explains why the round fell back to local facts.
    let online_failure = query_error(&output["display_facts"]["online"], &["online", "egress"]);
    let mut message = "本轮实测结果；未知项保留未知。受控启动仍需独立预检。".to_owned();
    if !online_failure.is_empty() {
        message = format!("{message}\n{online_failure}");
    }
    output["message"] = json!(message);
    output["policy_evaluation"] = preview;
    if let Some(preview) = chatgpt_preview {
        output["chatgpt_policy_evaluation"] = preview;
    }
    if let Some(preview) = antigravity_preview {
        output["antigravity_policy_evaluation"] = preview;
    }
    // The environment page consumes a narrow subset of the captured sample:
    // rule/mode evidence (mode card, global-mode recommendation, summary
    // strip) and exit geo (flag, exit-local clock). Project exactly that and
    // keep the raw local snapshot — process lists, guard internals, connection
    // observations — out of the UI receipt.
    if output["display_facts"].is_object() {
        let facts = output["display_facts"].clone();
        output["display_facts"] = json!({
            "local": {
                "rules": facts["local"]["rules"],
                "tag": {"api": facts["local"]["tag"]["api"]},
            },
            "online": {
                "trace": facts["online"]["trace"],
                "geo": facts["online"]["geo"],
            },
        });
    } else {
        output.as_object_mut().map(|v| v.remove("display_facts"));
    }
    Ok(output)
}

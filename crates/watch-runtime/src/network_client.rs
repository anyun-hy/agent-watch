//! Bounded, credential-free egress and service observations.
//!
//! This deliberately does not use the TAG control client: a TAG server address is
//! a local control-plane destination, while these receipts describe the proxy
//! egress observed by public HTTPS origins.
#![forbid(unsafe_code)]

use crate::storage::{sha256, OperationLock, StateStore};
use agent_watch_core::{config::valid_loopback_proxy, network::public_unicast};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::Read,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const CACHE_TTL: Duration = Duration::from_secs(1800);
pub const MAX_BODY: usize = 512 * 1024;
pub const DEFAULT_PROXY: &str = "http://127.0.0.1:7890";
pub const DEFAULT_PROXY_7897: &str = "http://127.0.0.1:7897";

pub fn default_proxy_url() -> &'static str {
    use std::net::{SocketAddr, TcpStream};
    if let Ok(addr) = "127.0.0.1:7897".parse::<SocketAddr>() {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return DEFAULT_PROXY_7897;
        }
    }
    DEFAULT_PROXY
}
pub const FAST_EGRESS_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
pub const GEOJS_COUNTRY_URL: &str = "https://get.geojs.io/v1/ip/country.json";
pub const GEOJS_GEO_SELF_URL: &str = "https://get.geojs.io/v1/ip/geo.json";
pub const GEOJS_GEO_IP_BASE: &str = "https://get.geojs.io/v1/ip/geo/";
pub const BAIDU_GEO_SELF_URL: &str = "https://qifu-api.baidubce.com/ip/local/geo/v1/district";
pub const IPIP_GEO_SELF_URL: &str = "https://myip.ipip.net/json";
pub const CONTEXT_MAX_AGE: Duration = Duration::from_secs(30);
const IPAPI_IS_BASE: &str = "https://api.ipapi.is/?q=";
const IPINFO_BASE: &str = "https://ipinfo.io/";
const IPQUERY_BASE: &str = "https://api.ipquery.io/";
const DISK_SINGLEFLIGHT_WAIT: Duration = Duration::from_secs(5);

fn infer_cn_region_iso_code(country_zh: &str, region_zh: &str) -> Option<&'static str> {
    if region_zh.contains("香港") || country_zh.contains("香港") {
        Some("HK")
    } else if region_zh.contains("澳门") || country_zh.contains("澳门") {
        Some("MO")
    } else if region_zh.contains("台湾") || country_zh.contains("台湾") {
        Some("TW")
    } else if country_zh.contains("中国") || country_zh.eq_ignore_ascii_case("china") {
        Some("CN")
    } else if country_zh.contains("日本") || country_zh.eq_ignore_ascii_case("japan") {
        Some("JP")
    } else if country_zh.contains("美国") || country_zh.eq_ignore_ascii_case("united states") {
        Some("US")
    } else if country_zh.contains("新加坡") || country_zh.eq_ignore_ascii_case("singapore") {
        Some("SG")
    } else if country_zh.contains("韩国") || country_zh.eq_ignore_ascii_case("korea") {
        Some("KR")
    } else if country_zh.contains("英国") || country_zh.eq_ignore_ascii_case("united kingdom") {
        Some("GB")
    } else if country_zh.contains("德国") || country_zh.eq_ignore_ascii_case("germany") {
        Some("DE")
    } else {
        None
    }
}

/// Parses a keyless direct/fallback egress response from Cloudflare trace, GeoJS, Baidu Cloud Geo,
/// or IPIP.net into a normalized JSON object (`ip`, `country`, optional `city`, `region`, `isp`,
/// `asn`, `timezone`, `observed_at`, `source`).
pub fn parse_direct_egress_payload(source_url: &str, raw: &str, observed_at: f64) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with('{') {
        let mut ip = String::new();
        let mut country = String::new();
        for line in trimmed.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                ip = public_unicast(v.trim()).unwrap_or_default();
            } else if let Some(v) = line.strip_prefix("loc=") {
                let c = v.trim().to_ascii_uppercase();
                if c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) {
                    country = c;
                }
            }
        }
        if !ip.is_empty() && !country.is_empty() {
            return Some(json!({
                "ip": ip,
                "country": country,
                "observed_at": observed_at,
                "source": source_url,
            }));
        }
        return None;
    }

    let doc: Value = serde_json::from_str(trimmed).ok()?;
    // 1. GeoJS (`country.json` or `geo.json`)
    if let Some(raw_ip) = doc.get("ip").and_then(Value::as_str).and_then(public_unicast) {
        if let Some(cc) = doc
            .get("country_code")
            .or_else(|| doc.get("country"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
        {
            let city = doc
                .get("city")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let region = doc
                .get("region")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let tz = doc
                .get("timezone")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let isp = doc
                .get("organization_name")
                .or_else(|| doc.get("organization"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let asn = doc
                .get("asn")
                .and_then(Value::as_u64)
                .filter(|&n| n > 0)
                .map(|n| format!("AS{n}"));
            return Some(json!({
                "ip": raw_ip,
                "country": cc,
                "city": city,
                "region": region,
                "isp": isp,
                "asn": asn,
                "timezone": tz,
                "observed_at": observed_at,
                "source": source_url,
            }));
        }

        // 2. Baidu Cloud Geo (`{"code":"Success","data":{"country":"中国","prov":"上海市","city":"上海市","isp":"中国电信"},"ip":"..."}`)
        if let Some(data_obj) = doc.get("data").and_then(Value::as_object) {
            let country_zh = data_obj
                .get("country")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let prov = data_obj
                .get("prov")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let city = data_obj
                .get("city")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| (!prov.is_empty()).then_some(prov));
            let isp = data_obj
                .get("isp")
                .or_else(|| data_obj.get("owner"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(cc) = infer_cn_region_iso_code(country_zh, prov) {
                let tz = match cc {
                    "CN" => Some("Asia/Shanghai"),
                    "HK" => Some("Asia/Hong_Kong"),
                    "MO" => Some("Asia/Macau"),
                    "TW" => Some("Asia/Taipei"),
                    _ => None,
                };
                return Some(json!({
                    "ip": raw_ip,
                    "country": cc,
                    "city": city,
                    "region": (!prov.is_empty()).then_some(prov),
                    "isp": isp,
                    "timezone": tz,
                    "observed_at": observed_at,
                    "source": source_url,
                }));
            }
        }
    }

    // 3. IPIP.net (`{"ret":"ok","data":{"ip":"...","location":["中国","上海","上海","","电信"]}}`)
    if let Some(data_obj) = doc.get("data").and_then(Value::as_object) {
        if let Some(raw_ip) = data_obj
            .get("ip")
            .and_then(Value::as_str)
            .and_then(public_unicast)
        {
            if let Some(loc_arr) = data_obj.get("location").and_then(Value::as_array) {
                let country_zh = loc_arr.first().and_then(Value::as_str).map(str::trim).unwrap_or("");
                let prov = loc_arr.get(1).and_then(Value::as_str).map(str::trim).unwrap_or("");
                let city = loc_arr
                    .get(2)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!prov.is_empty()).then_some(prov));
                let isp = loc_arr
                    .get(4)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(cc) = infer_cn_region_iso_code(country_zh, prov) {
                    let tz = match cc {
                        "CN" => Some("Asia/Shanghai"),
                        "HK" => Some("Asia/Hong_Kong"),
                        "MO" => Some("Asia/Macau"),
                        "TW" => Some("Asia/Taipei"),
                        _ => None,
                    };
                    return Some(json!({
                        "ip": raw_ip,
                        "country": cc,
                        "city": city,
                        "region": (!prov.is_empty()).then_some(prov),
                        "isp": isp,
                        "timezone": tz,
                        "observed_at": observed_at,
                        "source": source_url,
                    }));
                }
            }
        }
    }
    None
}

fn ipapi_key_path(store: &StateStore) -> std::path::PathBuf {
    store.paths.base().join("ipapi-key.json")
}

fn valid_ipapi_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (8..=128)
        .contains(&trimmed.len())
        .then(|| {
            trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                .then(|| trimmed.to_owned())
        })
        .flatten()
}

pub fn mask_ipapi_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".into();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••{suffix}")
}

pub fn read_ipapi_key(store: &StateStore) -> Option<String> {
    let path = ipapi_key_path(store);
    store.guarded(&path).ok()?;
    let val = store.read_json(&path, Value::Null).ok()?;
    valid_ipapi_key(val.get("api_key")?.as_str()?)
}

fn purge_ipapi_disk_caches(store: &StateStore) {
    let base = store.paths.base();
    let Ok(entries) = std::fs::read_dir(&base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("network-meta-") || !name_str.ends_with(".json") {
            continue;
        }
        let path = entry.path();
        if let Ok(doc) = store.read_json(&path, Value::Null) {
            let is_ipapi = ["good", "failure"].iter().any(|side| {
                doc.get(*side)
                    .and_then(|r| r.get("kind"))
                    .and_then(Value::as_str)
                    .is_some_and(|k| matches!(k, "lookup" | "ipapi"))
            });
            if is_ipapi {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// Periodically sweeps expired `network-meta-<sha256>.json` cache files and orphaned
/// idle `netmeta-<prefix48>.lock` files from `switcher/` so long-uptime daemons do
/// not accumulate hundreds of stale files.
pub fn prune_stale_network_meta_caches(store: &StateStore, max_age: Duration) {
    const MAX_RETAINED_META_FILES: usize = 16;
    let base = store.paths.base();
    let Ok(entries) = std::fs::read_dir(&base) else {
        return;
    };
    let now_sys = std::time::SystemTime::now();
    let min_lock_idle = Duration::from_secs(60);
    let mut fresh_meta_files: Vec<(std::time::SystemTime, String, std::path::PathBuf)> = Vec::new();
    let mut lock_candidates: Vec<(String, String, std::path::PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if let Some(hex) = name_str
            .strip_prefix("network-meta-")
            .and_then(|s| s.strip_suffix(".json"))
        {
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mtime_opt = entry.metadata().ok().and_then(|m| m.modified().ok());
                let expired = mtime_opt
                    .and_then(|mtime| now_sys.duration_since(mtime).ok())
                    .is_some_and(|age| age > max_age);
                if expired {
                    let _ = std::fs::remove_file(&path);
                } else {
                    fresh_meta_files.push((
                        mtime_opt.unwrap_or(std::time::UNIX_EPOCH),
                        hex[..48].to_owned(),
                        path,
                    ));
                }
            }
        } else if let Some(prefix) = name_str
            .strip_prefix("netmeta-")
            .and_then(|s| s.strip_suffix(".lock"))
        {
            if prefix.len() == 48 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
                let idle_long_enough = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mtime| now_sys.duration_since(mtime).ok())
                    .is_some_and(|age| age > min_lock_idle);
                if idle_long_enough {
                    let stem = format!("netmeta-{prefix}");
                    lock_candidates.push((prefix.to_owned(), stem, path));
                }
            }
        }
    }

    fresh_meta_files.sort_by(|a, b| b.0.cmp(&a.0));
    let mut live_prefixes = std::collections::HashSet::new();
    for (idx, (_, prefix, path)) in fresh_meta_files.into_iter().enumerate() {
        if idx < MAX_RETAINED_META_FILES {
            live_prefixes.insert(prefix);
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }

    for (prefix, stem, path) in lock_candidates {
        if !live_prefixes.contains(&prefix) {
            if let Ok(_guard) = store.lock(&stem, None) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

pub fn ipapi_key_status(store: &StateStore) -> Value {
    let key = read_ipapi_key(store);
    json!({
        "status": "ok",
        "configured": key.is_some(),
        "masked": key.as_deref().map(mask_ipapi_key),
    })
}

pub fn save_ipapi_key(
    store: &StateStore,
    raw_key: &str,
) -> agent_watch_core::error::Result<Value> {
    let Some(clean) = valid_ipapi_key(raw_key) else {
        return Err(agent_watch_core::error::CoreError::new(
            "invalid_api_key",
            "ipapi.is API Key 格式无效（需为 8-128 位字母或数字）",
        ));
    };
    store.private_dir(&store.paths.base())?;
    let path = ipapi_key_path(store);
    store.atomic_json(&path, &json!({ "schema": 1, "api_key": clean }))?;
    purge_ipapi_disk_caches(store);
    Ok(json!({
        "status": "ok",
        "configured": true,
        "masked": mask_ipapi_key(&clean),
        "message": "已安全保存 ipapi.is 密钥并刷新缓存（存储权限 0600，绝不写入日志或导出包）。"
    }))
}

pub fn clear_ipapi_key(store: &StateStore) -> agent_watch_core::error::Result<Value> {
    let path = ipapi_key_path(store);
    store.guarded(&path)?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    purge_ipapi_disk_caches(store);
    Ok(json!({
        "status": "ok",
        "configured": false,
        "masked": Value::Null,
        "message": "已移除本机 ipapi.is 密钥，恢复免密钥多源模式。"
    }))
}

fn reverse_ptr_name(ip: &str) -> Option<String> {
    match ip.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            Some(format!("{d}.{c}.{b}.{a}.in-addr.arpa"))
        }
        std::net::IpAddr::V6(v6) => {
            let mut labels = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                labels.push(format!("{:x}", byte & 0x0f));
                labels.push(format!("{:x}", (byte >> 4) & 0x0f));
            }
            Some(format!("{}.ip6.arpa", labels.join(".")))
        }
    }
}

fn valid_cidr_prefix(prefix: &str) -> Option<String> {
    let (addr_str, len_str) = prefix.trim().split_once('/')?;
    let addr: std::net::IpAddr = addr_str.parse().ok()?;
    let mask: u8 = len_str.parse().ok()?;
    let max_mask = if addr.is_ipv4() { 32 } else { 128 };
    if mask == 0 || mask > max_mask {
        return None;
    }
    Some(format!("{addr}/{mask}"))
}

fn iso_country_code_from_english_name(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "japan" => Some("JP"),
        "united states" | "united states of america" | "usa" => Some("US"),
        "singapore" => Some("SG"),
        "hong kong" | "hong kong sar" => Some("HK"),
        "taiwan" | "taiwan, province of china" => Some("TW"),
        "macao" | "macau" | "macao sar" => Some("MO"),
        "china" | "people's republic of china" => Some("CN"),
        "south korea" | "republic of korea" | "korea, republic of" => Some("KR"),
        "united kingdom" | "great britain" => Some("GB"),
        "germany" => Some("DE"),
        "france" => Some("FR"),
        "australia" => Some("AU"),
        "canada" => Some("CA"),
        "netherlands" | "the netherlands" => Some("NL"),
        "switzerland" => Some("CH"),
        "sweden" => Some("SE"),
        "norway" => Some("NO"),
        "finland" => Some("FI"),
        "denmark" => Some("DK"),
        "iceland" => Some("IS"),
        "ireland" => Some("IE"),
        "italy" => Some("IT"),
        "spain" => Some("ES"),
        "portugal" => Some("PT"),
        "austria" => Some("AT"),
        "belgium" => Some("BE"),
        "luxembourg" => Some("LU"),
        "poland" => Some("PL"),
        "czechia" | "czech republic" => Some("CZ"),
        "slovakia" => Some("SK"),
        "hungary" => Some("HU"),
        "romania" => Some("RO"),
        "bulgaria" => Some("BG"),
        "greece" => Some("GR"),
        "croatia" => Some("HR"),
        "slovenia" => Some("SI"),
        "estonia" => Some("EE"),
        "latvia" => Some("LV"),
        "lithuania" => Some("LT"),
        "ukraine" => Some("UA"),
        "russia" | "russian federation" => Some("RU"),
        "turkey" | "turkiye" | "türkiye" => Some("TR"),
        "israel" => Some("IL"),
        "united arab emirates" => Some("AE"),
        "saudi arabia" => Some("SA"),
        "qatar" => Some("QA"),
        "india" => Some("IN"),
        "indonesia" => Some("ID"),
        "malaysia" => Some("MY"),
        "thailand" => Some("TH"),
        "vietnam" | "viet nam" => Some("VN"),
        "philippines" | "the philippines" => Some("PH"),
        "cambodia" => Some("KH"),
        "myanmar" => Some("MM"),
        "bangladesh" => Some("BD"),
        "pakistan" => Some("PK"),
        "kazakhstan" => Some("KZ"),
        "new zealand" => Some("NZ"),
        "brazil" => Some("BR"),
        "mexico" => Some("MX"),
        "argentina" => Some("AR"),
        "chile" => Some("CL"),
        "colombia" => Some("CO"),
        "peru" => Some("PE"),
        "south africa" => Some("ZA"),
        "egypt" => Some("EG"),
        "nigeria" => Some("NG"),
        "kenya" => Some("KE"),
        _ => None,
    }
}

fn enrich_lookup_top_level(data: &mut Value) {
    let Some(obj) = data.as_object_mut() else {
        return;
    };
    if let Some(loc) = obj.get("location").and_then(Value::as_object).cloned() {
        if !obj.contains_key("countryCode") {
            if let Some(cc) = loc.get("country_code").and_then(Value::as_str) {
                obj.insert("countryCode".into(), json!(cc));
            }
        }
        if !obj.contains_key("country") {
            if let Some(c) = loc.get("country").and_then(Value::as_str) {
                obj.insert("country".into(), json!(c));
            }
        }
        if !obj.contains_key("region") {
            if !loc.get("state").is_none_or(Value::is_null) {
                if let Some(r) = loc.get("state").and_then(Value::as_str) {
                    obj.insert("region".into(), json!(r));
                }
            }
        }
        if !obj.contains_key("city") {
            if let Some(c) = loc.get("city").and_then(Value::as_str) {
                obj.insert("city".into(), json!(c));
            }
        }
        if !obj.contains_key("timezone") {
            if let Some(tz) = loc.get("timezone").and_then(Value::as_str) {
                obj.insert("timezone".into(), json!(tz));
            }
        }
    }
    let has_valid_country_code = obj
        .get("countryCode")
        .or_else(|| obj.get("country_code"))
        .and_then(Value::as_str)
        .is_some_and(|cc| cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()));
    if !has_valid_country_code {
        // Keyless `ipapi.is` free-tier omits `location` / `countryCode` and returns
        // flat `"country": "Japan"` (or a 2-letter ISO code in `"country"`).
        let inferred = obj
            .get("country")
            .and_then(Value::as_str)
            .map(str::trim)
            .and_then(|c| {
                if c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()) {
                    let upper = c.to_ascii_uppercase();
                    (upper != "UK").then_some(upper)
                } else {
                    iso_country_code_from_english_name(c).map(str::to_owned)
                }
            });
        if let Some(cc) = inferred {
            obj.insert("countryCode".into(), json!(cc));
        }
    }
    if let Some(asn_meta) = obj.get("asn").and_then(Value::as_object).cloned() {
        if !obj.contains_key("asOrganization") {
            if let Some(org) = asn_meta.get("org").or_else(|| asn_meta.get("descr")).and_then(Value::as_str) {
                obj.insert("asOrganization".into(), json!(org));
            }
        }
        if !obj.contains_key("registered_country_code") {
            if let Some(rc) = asn_meta.get("country").and_then(Value::as_str) {
                obj.insert("registered_country_code".into(), json!(rc.to_ascii_uppercase()));
            }
        }
        if !obj.contains_key("cidr") {
            if let Some(rt) = asn_meta.get("route").and_then(Value::as_str) {
                obj.insert("cidr".into(), json!(rt));
            }
        }
    } else if let Some(asn_str) = obj.get("asn").and_then(Value::as_str).map(str::to_owned) {
        if let Some(rest) = asn_str.trim().strip_prefix("AS") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            let digits = parts.next().unwrap_or("");
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let org = parts.next().unwrap_or("").trim();
                if !org.is_empty() && !obj.contains_key("asOrganization") {
                    obj.insert("asOrganization".into(), json!(org));
                }
            }
        }
    }
    if let Some(comp) = obj.get("company").and_then(Value::as_object).cloned() {
        if !obj.contains_key("company_name") {
            if let Some(name) = comp.get("name").and_then(Value::as_str) {
                obj.insert("company_name".into(), json!(name));
            }
        }
        if !obj.contains_key("company_type") {
            if let Some(kind) = comp.get("type").and_then(Value::as_str) {
                obj.insert("company_type".into(), json!(kind));
            }
        }
    } else if let Some(comp_name) = obj.get("company").and_then(Value::as_str).map(str::to_owned) {
        let trimmed = comp_name.trim();
        if !trimmed.is_empty() && !obj.contains_key("company_name") {
            obj.insert("company_name".into(), json!(trimmed));
        }
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |v| v.as_secs_f64())
}
fn clip(s: impl AsRef<str>, n: usize) -> String {
    s.as_ref().chars().take(n).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    pub proxy: Option<String>,
    pub timeout: Duration,
    /// Bound only the connect/proxy-negotiation/TLS phase when a caller has a
    /// historical connect-time contract in addition to its total deadline.
    pub connect_timeout: Option<Duration>,
    /// Maximum response body bytes; zero reads only the status and headers.
    pub max_body: usize,
    /// Fixed, caller-owned protocol headers.  This is intentionally not a
    /// general user-input header surface.
    pub safe_headers: Vec<(String, String)>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    pub code: String,
    pub detail: String,
}
impl TransportError {
    pub fn new(code: &str, detail: &str) -> Self {
        Self {
            code: code.into(),
            detail: clip(detail, 240),
        }
    }
}
pub trait Transport: Send + Sync + 'static {
    fn get(&self, request: &Request) -> Result<Response, TransportError>;
}

/// The production transport. Redirects and proxy bypass are disabled.  HTTPS
/// requests require ureq's `rustls` feature; callers get a receipt error when
/// that capability was intentionally omitted from a build.
#[derive(Default)]
pub struct UreqTransport;
impl Transport for UreqTransport {
    fn get(&self, request: &Request) -> Result<Response, TransportError> {
        let mut config = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(request.timeout));
        if let Some(timeout) = request.connect_timeout {
            config = config.timeout_connect(Some(timeout));
        }
        if let Some(proxy) = &request.proxy {
            let proxy = ureq::Proxy::new(proxy)
                .map_err(|_| TransportError::new("invalid_proxy", "诊断代理格式无效"))?;
            config = config.proxy(Some(proxy));
        } else {
            config = config.proxy(None);
        }
        let agent: ureq::Agent = config.build().into();
        let mut call = agent
            .get(&request.url)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", "AgentWatch-Diagnostics/1.0")
            .header("Connection", "close");
        // ureq appends headers instead of replacing them. An explicit Accept
        // must replace the default so DNS JSON requests send exactly one.
        if !request
            .safe_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("Accept"))
        {
            call = call.header("Accept", "application/json, text/plain;q=0.9");
        }
        for (name, value) in &request.safe_headers {
            call = call.header(name, value);
        }
        let mut response = call.call().map_err(|e| {
            TransportError::new(
                if matches!(e, ureq::Error::Timeout(_)) {
                    "timeout"
                } else {
                    "transport"
                },
                &e.to_string(),
            )
        })?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        if request.max_body > 0 {
            response
                .body_mut()
                .with_config()
                .limit(request.max_body as u64 + 1)
                .reader()
                .take(request.max_body as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|e| {
                    let inner = e
                        .get_ref()
                        .and_then(|value| value.downcast_ref::<ureq::Error>());
                    let code = if e.kind() == std::io::ErrorKind::TimedOut
                        || matches!(inner, Some(ureq::Error::Timeout(_)))
                    {
                        "timeout"
                    } else if matches!(inner, Some(ureq::Error::BodyExceedsLimit(_))) {
                        "body_too_large"
                    } else {
                        "read_failed"
                    };
                    TransportError::new(code, &e.to_string())
                })?;
        }
        if body.len() > request.max_body {
            return Err(TransportError::new("body_too_large", "响应超过上限"));
        }
        let headers = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.to_string().to_ascii_lowercase(), v.to_string()))
            })
            .collect();
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Receipt {
    pub kind: String,
    pub query: String,
    pub source_url: String,
    pub queried_at: f64,
    pub finished_at: f64,
    pub status: String,
    pub http_status: Option<u16>,
    pub raw: String,
    pub data: Option<Value>,
    pub error: Option<String>,
    /// The caller's same-round egress measurement. Cached metadata is stamped
    /// with the new context, never silently reused as a fresh measurement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurement_at: Option<f64>,
    /// Only allowlisted protocol metadata; cookies and credentials are never kept.
    pub response_headers: HashMap<String, String>,
    pub transport: String,
    pub cache_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_age: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_good: Option<Box<Receipt>>,
}
impl Receipt {
    /// JSON shape consumed by the existing macOS `CoffeeReceipt` decoder.
    /// Internal persistence deliberately keeps Rust's snake_case serde schema;
    /// this is only the GUI-facing compatibility boundary.
    pub fn display_value(&self) -> Value {
        json!({
            "kind": self.kind,
            "query": self.query,
            "sourceURL": self.source_url,
            "queriedAt": self.queried_at,
            "finishedAt": self.finished_at,
            "status": self.status,
            "httpStatus": self.http_status,
            "raw": self.raw,
            "data": self.data,
            "error": self.error,
            "transport": self.transport,
            "cache_state": self.cache_state,
            "last_good": self.last_good.as_ref().map(|receipt| receipt.display_value()),
        })
    }
    fn error_with_transport(
        kind: &str,
        query: &str,
        url: &str,
        begun: f64,
        code: &str,
        message: &str,
        transport: String,
    ) -> Self {
        Self {
            kind: kind.into(),
            query: query.into(),
            source_url: url.into(),
            queried_at: begun,
            finished_at: now(),
            status: if code == "timeout" {
                "timeout"
            } else {
                "error"
            }
            .into(),
            http_status: None,
            raw: String::new(),
            data: None,
            error: Some(clip(message, 240)),
            context_id: None,
            measurement_at: None,
            response_headers: HashMap::new(),
            transport,
            cache_state: "miss".into(),
            cache_age: None,
            retry_after: None,
            last_good: None,
        }
    }
    pub(crate) fn error(kind: &str, query: &str, url: &str, begun: f64, code: &str, message: &str) -> Self {
        Self::error_with_transport(
            kind,
            query,
            url,
            begun,
            code,
            message,
            "Direct HTTPS (no loopback proxy)".into(),
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct CacheEntry {
    good: Option<Receipt>,
    failure: Option<Receipt>,
    retry_at: f64,
    attempt: u32,
    loading: bool,
}
#[derive(Default)]
struct Cache {
    entries: Mutex<HashMap<String, CacheEntry>>,
    wake: Condvar,
}

pub struct NetworkClient<T: Transport> {
    transport: Arc<T>,
    proxy: Option<String>,
    controlled_interface: Option<String>,
    timeout: Duration,
    connect_timeout: Option<Duration>,
    force_refresh: bool,
    cache: Arc<Cache>,
    storage: Option<StateStore>,
}
impl<T: Transport> Clone for NetworkClient<T> {
    fn clone(&self) -> Self {
        Self {
            transport: self.transport.clone(),
            proxy: self.proxy.clone(),
            controlled_interface: self.controlled_interface.clone(),
            timeout: self.timeout,
            connect_timeout: self.connect_timeout,
            force_refresh: self.force_refresh,
            cache: self.cache.clone(),
            storage: self.storage.clone(),
        }
    }
}
impl<T: Transport> NetworkClient<T> {
    /// Direct system-TUN diagnostic egress probe. It is intentionally uncached
    /// and separate from Claude/API reachability probes.
    pub fn fast_egress(&self) -> Receipt {
        self.fast_egress_via(None)
    }
    pub fn fast_egress_for_controlled_upstream(&self, endpoint: &str) -> Receipt {
        let ep = endpoint.trim();
        if let Some(utun) = ep.strip_prefix("tun://") {
            let mut direct = self.fast_egress_overseas_direct();
            if direct.status == "complete" {
                return direct;
            }
            match broker_privileged_egress_receipt(None, Some(utun.trim())) {
                Ok(via_broker) => return via_broker,
                Err(broker_err) => {
                    let prev = direct.error.unwrap_or_else(|| "tun_probe_failed".into());
                    direct.error = Some(format!("{prev} | broker:{broker_err}"));
                }
            }
            direct
        } else {
            let (mut via_proxy, local_proxy_refused) = self.fast_egress_via_inner(Some(ep), false);
            if via_proxy.status == "complete" {
                return via_proxy;
            }
            let mut broker_err_detail: Option<String> = None;
            if let Some(port) = parse_loopback_proxy_port(ep) {
                match broker_privileged_egress_receipt(Some(port), None) {
                    Ok(via_broker) => return via_broker,
                    Err(broker_err) => broker_err_detail = Some(broker_err),
                }
            }
            if !local_proxy_refused {
                let mut geojs_client = self.clone();
                geojs_client.proxy = Some(ep.to_owned());
                geojs_client.timeout = Duration::from_millis(2200);
                let geo_receipt = geojs_client.request("trace", "", GEOJS_COUNTRY_URL.into());
                if geo_receipt.status == "complete" {
                    if let Some(parsed) = parse_direct_egress_payload(
                        GEOJS_COUNTRY_URL,
                        &geo_receipt.raw,
                        geo_receipt.finished_at,
                    ) {
                        let mut out = geo_receipt;
                        out.data = Some(parsed);
                        return out;
                    }
                }
            }
            if let Some(broker_err) = broker_err_detail {
                let prev = via_proxy.error.unwrap_or_else(|| "proxy_probe_failed".into());
                via_proxy.error = Some(format!("{prev} | broker:{broker_err}"));
            }
            via_proxy
        }
    }
    pub fn fast_egress_via(&self, proxy: Option<&str>) -> Receipt {
        self.fast_egress_via_inner(proxy, true).0
    }
    fn fast_egress_via_inner(&self, proxy: Option<&str>, allow_geojs_fallback: bool) -> (Receipt, bool) {
        if proxy.is_some_and(|v| !valid_loopback_proxy(v)) {
            return (
                Receipt::error(
                    "trace",
                    "",
                    FAST_EGRESS_URL,
                    now(),
                    "invalid_proxy",
                    "CLI代理未通过受限回环校验",
                ),
                true,
            );
        }
        let mut client = self.clone();
        client.proxy = proxy.map(str::to_owned);
        client.timeout = Duration::from_secs(3);
        let mut last = Receipt::error(
            "trace",
            "",
            FAST_EGRESS_URL,
            now(),
            "timeout",
            "出口诊断未完成",
        );
        let mut local_proxy_refused = false;
        for attempt in 0..2 {
            let receipt = client.request("trace", "", FAST_EGRESS_URL.into());
            if receipt.status == "complete" {
                if let Some(parsed) =
                    parse_direct_egress_payload(FAST_EGRESS_URL, &receipt.raw, receipt.finished_at)
                {
                    let mut out = receipt;
                    out.data = Some(parsed);
                    return (out, false);
                }
                last = Receipt::error(
                    "trace",
                    "",
                    FAST_EGRESS_URL,
                    receipt.queried_at,
                    "invalid_egress",
                    "Cloudflare trace 未返回有效公网 IP/国家",
                );
            } else {
                let lower_err = receipt
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if proxy.is_some()
                    && (lower_err.contains("connection refused") || lower_err.contains("invalid_proxy"))
                {
                    local_proxy_refused = true;
                    last = receipt;
                    break;
                }
                last = receipt;
                if attempt == 0 && proxy.is_some() {
                    break;
                }
            }
        }
        // Overseas keyless fallback when the tunnel is alive (`!local_proxy_refused`)
        // but the exit ISP blocks `cloudflare.com` (zero domestic traffic sent over proxy).
        if allow_geojs_fallback && proxy.is_some() && !local_proxy_refused {
            let mut geojs_client = client.clone();
            geojs_client.timeout = Duration::from_millis(2200);
            let geo_receipt = geojs_client.request("trace", "", GEOJS_COUNTRY_URL.into());
            if geo_receipt.status == "complete" {
                if let Some(parsed) = parse_direct_egress_payload(
                    GEOJS_COUNTRY_URL,
                    &geo_receipt.raw,
                    geo_receipt.finished_at,
                ) {
                    let mut out = geo_receipt;
                    out.data = Some(parsed);
                    return (out, false);
                }
            }
        }
        (last, local_proxy_refused)
    }

    /// Overseas-only uncached direct socket probe for pure-TUN (`utun*`) external VPNs without a
    /// local HTTP proxy port. Tries Cloudflare trace first, then GeoJS, sending zero domestic requests.
    pub fn fast_egress_overseas_direct(&self) -> Receipt {
        let mut client = self.clone();
        client.proxy = None;
        client.timeout = Duration::from_millis(2500);
        client.connect_timeout = Some(Duration::from_millis(1400));
        let mut last = Receipt::error(
            "trace",
            "",
            FAST_EGRESS_URL,
            now(),
            "timeout",
            "纯 TUN 隧道出口探测未完成",
        );
        for url in [FAST_EGRESS_URL, GEOJS_COUNTRY_URL, GEOJS_GEO_SELF_URL] {
            let receipt = client.request("trace", "", url.into());
            if receipt.status == "complete" {
                if let Some(parsed) =
                    parse_direct_egress_payload(url, &receipt.raw, receipt.finished_at)
                {
                    let mut out = receipt;
                    out.data = Some(parsed);
                    return out;
                }
            }
            last = receipt;
        }
        last
    }
}

pub(crate) fn parse_loopback_proxy_port(raw: &str) -> Option<u16> {
    let without_scheme = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))?;
    let authority = without_scheme.split('/').next()?;
    let (host, port_s) = authority.rsplit_once(':')?;
    let host_clean = host.trim_matches(['[', ']']);
    if !matches!(host_clean, "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    port_s.parse::<u16>().ok().filter(|&p| p > 0)
}

pub(crate) fn broker_privileged_egress_receipt(
    proxy_port: Option<u16>,
    interface: Option<&str>,
) -> std::result::Result<Receipt, String> {
    let started = now();
    let resp = agent_watch_system::launchd_gateway::send_gateway_tun_request(
        &agent_watch_system::pf_broker::GatewayTunRequest::ProbeEgress {
            proxy_port,
            interface: interface.filter(|s| !s.is_empty()).map(str::to_owned),
        },
    )
    .map_err(|err| format!("ipc:{err}"))?;
    if !resp.ok {
        let code = resp.error_code.as_deref().unwrap_or("broker_rejected");
        let detail = resp.detail.as_deref().unwrap_or("");
        return Err(if detail.is_empty() {
            code.to_string()
        } else {
            format!("{code}:{detail}")
        });
    }
    let raw = resp
        .detail
        .ok_or_else(|| "broker_missing_detail".to_string())?;
    let finished = now();
    let mut parsed = parse_direct_egress_payload(FAST_EGRESS_URL, &raw, finished)
        .ok_or_else(|| "broker_invalid_egress_payload".to_string())?;
    if let Some(ref geo_str) = resp.geo_json {
        if let Ok(geo_val) = serde_json::from_str::<Value>(geo_str) {
            if geo_val.is_object() {
                parsed["broker_geoip"] = geo_val;
            }
        }
    }
    Ok(Receipt {
        kind: "trace".into(),
        query: String::new(),
        source_url: FAST_EGRESS_URL.into(),
        queried_at: started,
        finished_at: finished,
        status: "complete".into(),
        http_status: Some(200),
        raw,
        data: Some(parsed),
        error: None,
        context_id: None,
        measurement_at: Some(finished),
        response_headers: HashMap::new(),
        transport: "Privileged Broker Egress Probe".into(),
        cache_state: "miss".into(),
        cache_age: None,
        retry_after: None,
        last_good: None,
    })
}

pub fn broker_geoip_receipt_from_egress(egress: &Receipt, expected_ip: &str) -> Option<Receipt> {
    if expected_ip.is_empty() || egress.transport != "Privileged Broker Egress Probe" {
        return None;
    }
    let geo_obj = egress.data.as_ref()?.get("broker_geoip")?.clone();
    if !geo_obj.is_object() {
        return None;
    }
    let raw = serde_json::to_string(&geo_obj).ok()?;
    Some(Receipt {
        kind: "geoip".into(),
        query: expected_ip.to_string(),
        source_url: format!("https://ipinfo.io/{expected_ip}/json"),
        queried_at: egress.queried_at,
        finished_at: egress.finished_at,
        status: "complete".into(),
        http_status: Some(200),
        raw,
        data: Some(geo_obj),
        error: None,
        context_id: None,
        measurement_at: Some(egress.finished_at),
        response_headers: HashMap::new(),
        transport: "Privileged Broker GeoIP Probe".into(),
        cache_state: "miss".into(),
        cache_age: None,
        retry_after: None,
        last_good: None,
    })
}

pub fn broker_privileged_dns_echo_probe(
    proxy_port: Option<u16>,
    interface: Option<&str>,
) -> Option<(String, Option<String>)> {
    if proxy_port.is_none() && interface.filter(|s| !s.is_empty()).is_none() {
        return None;
    }
    let resp = agent_watch_system::launchd_gateway::send_gateway_tun_request(
        &agent_watch_system::pf_broker::GatewayTunRequest::ProbeDnsEcho {
            proxy_port,
            interface: interface.filter(|s| !s.is_empty()).map(str::to_owned),
        },
    )
    .ok()?;
    if !resp.ok {
        return None;
    }
    let raw = resp.detail?;
    let parsed: Value = serde_json::from_str(&raw).ok()?;
    let resolver_ip = parsed
        .get("resolver_ip")
        .and_then(Value::as_str)
        .and_then(agent_watch_core::network::public_unicast)?;
    let resolver_country = parsed
        .get("resolver_country")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
    Some((resolver_ip, resolver_country))
}

fn broker_privileged_service_probe_receipt(
    kind: &str,
    url: &str,
    proxy_port: Option<u16>,
    interface: Option<&str>,
) -> Option<Receipt> {
    if proxy_port.is_none() && interface.filter(|s| !s.is_empty()).is_none() {
        return None;
    }
    let started = now();
    let resp = agent_watch_system::launchd_gateway::send_gateway_tun_request(
        &agent_watch_system::pf_broker::GatewayTunRequest::ProbeServiceStatus {
            url: url.to_string(),
            proxy_port,
            interface: interface.filter(|s| !s.is_empty()).map(str::to_owned),
        },
    )
    .ok()?;
    if !resp.ok {
        return None;
    }
    let code = resp.http_status?;
    let finished = now();
    let mut response_headers = HashMap::new();
    if let Some(cf) = resp.cf_mitigated.filter(|s| !s.is_empty()) {
        response_headers.insert("cf-mitigated".into(), cf);
    }
    Some(Receipt {
        kind: kind.into(),
        query: String::new(),
        source_url: url.to_string(),
        queried_at: started,
        finished_at: finished,
        status: if code == 200 { "complete" } else { "error" }.into(),
        http_status: Some(code),
        raw: resp.detail.unwrap_or_default(),
        data: None,
        error: (code != 200).then(|| format!("HTTP {code}")),
        context_id: None,
        measurement_at: Some(finished),
        response_headers,
        transport: "Privileged Broker Service Probe".into(),
        cache_state: "miss".into(),
        cache_age: None,
        retry_after: None,
        last_good: None,
    })
}

impl<T: Transport> NetworkClient<T> {

    /// Parallel Happy-Eyeballs direct host egress probe (`30~80ms` on Mainland China direct networks
    /// and `15~45ms` overseas) used ONLY when all external VPNs are confirmed off (`DirectHost`).
    /// Returns immediately upon the first valid public IP + country response without waiting for
    /// timed-out overseas connections.
    pub fn fast_egress_direct_race(&self) -> Receipt {
        let started = now();
        let endpoints: [(&'static str, Duration); 4] = [
            (BAIDU_GEO_SELF_URL, Duration::from_millis(2000)),
            (IPIP_GEO_SELF_URL, Duration::from_millis(2000)),
            (GEOJS_GEO_SELF_URL, Duration::from_millis(2200)),
            (FAST_EGRESS_URL, Duration::from_millis(2200)),
        ];
        let (tx, rx) = std::sync::mpsc::channel::<Result<Receipt, Receipt>>();
        for (url, budget) in endpoints {
            let tx_worker = tx.clone();
            let transport = self.transport.clone();
            thread::spawn(move || {
                let req_started = now();
                let resp = transport.get(&Request {
                    url: url.to_string(),
                    proxy: None,
                    timeout: budget,
                    connect_timeout: Some(Duration::from_millis(1200)),
                    max_body: 32 * 1024,
                    safe_headers: Vec::new(),
                });
                let outcome = match resp {
                    Ok(r) if r.status == 200 => {
                        let finished = now();
                        let raw: String = String::from_utf8_lossy(&r.body).chars().take(32 * 1024).collect();
                        if let Some(parsed) = parse_direct_egress_payload(url, &raw, finished) {
                            Ok(Receipt {
                                kind: "trace".into(),
                                query: String::new(),
                                source_url: url.into(),
                                queried_at: req_started,
                                finished_at: finished,
                                status: "complete".into(),
                                http_status: Some(200),
                                raw,
                                data: Some(parsed),
                                error: None,
                                context_id: None,
                                measurement_at: None,
                                response_headers: HashMap::new(),
                                transport: "Direct HTTPS (no loopback proxy)".into(),
                                cache_state: "miss".into(),
                                cache_age: None,
                                retry_after: None,
                                last_good: None,
                            })
                        } else {
                            Err(Receipt::error(
                                "trace",
                                "",
                                url,
                                req_started,
                                "invalid_egress",
                                "直连出口源未返回有效公网 IP/地区",
                            ))
                        }
                    }
                    Ok(r) => Err(Receipt::error(
                        "trace",
                        "",
                        url,
                        req_started,
                        "http_error",
                        &format!("HTTP {}", r.status),
                    )),
                    Err(e) => Err(Receipt::error(
                        "trace",
                        "",
                        url,
                        req_started,
                        &e.code,
                        &e.detail,
                    )),
                };
                let _ = tx_worker.send(outcome);
            });
        }
        drop(tx);

        let deadline = Instant::now() + Duration::from_millis(2400);
        let mut last_err: Option<Receipt> = None;
        for _ in 0..endpoints.len() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining) {
                Ok(Ok(winner)) => return winner,
                Ok(Err(err_receipt)) => {
                    last_err = Some(err_receipt);
                }
                Err(_) => break,
            }
        }
        last_err.unwrap_or_else(|| {
            Receipt::error(
                "trace",
                "",
                BAIDU_GEO_SELF_URL,
                started,
                "timeout",
                "本机直连公网出口探测超时，请检查网络连接",
            )
        })
    }
    pub fn new(transport: Arc<T>, proxy: Option<String>) -> Result<Self, TransportError> {
        if proxy.as_deref().is_some_and(|p| !valid_loopback_proxy(p)) {
            return Err(TransportError::new(
                "invalid_proxy",
                "代理只允许明确的数字本机 HTTP 入口",
            ));
        }
        Ok(Self {
            transport,
            proxy,
            controlled_interface: None,
            timeout: Duration::from_secs(16),
            connect_timeout: Some(Duration::from_secs(5)),
            force_refresh: false,
            cache: Arc::default(),
            storage: None,
        })
    }
    /// Opt in to the runtime's private state store for reuse across processes.
    /// A corrupt, unavailable or unsafe entry is ignored rather than becoming
    /// an observation success.
    pub fn with_state_store(mut self, storage: StateStore) -> Self {
        self.storage = Some(storage);
        self
    }

    pub fn with_controlled_interface(&self, interface: Option<String>) -> Self {
        let mut next = self.clone();
        next.controlled_interface = interface
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        next
    }

    pub fn with_proxy(&self, proxy: Option<String>) -> Self {
        let mut next = self.clone();
        if let Some(p) = proxy.filter(|v| valid_loopback_proxy(v)) {
            next.proxy = Some(p);
            // Multi-hop residential proxy chains (e.g. 3x relay PPPoE) include
            // HTTP CONNECT + remote DNS + TLS inside ureq's `timeout_connect`
            // (~4.5s-6s under 6-way concurrent probing); allow 8s instead of 5s.
            if next.connect_timeout == Some(Duration::from_secs(5)) {
                next.connect_timeout = Some(Duration::from_secs(8));
            }
        } else {
            next.proxy = None;
        }
        next
    }
    pub fn proxy_url(&self) -> Option<&str> {
        self.proxy.as_deref()
    }
    pub fn with_force_refresh(&self, force: bool) -> Self {
        let mut next = self.clone();
        next.force_refresh = force;
        next
    }
    pub fn proxy_description(&self) -> String {
        match &self.proxy {
            Some(p) => format!("HTTPS CONNECT via {p}"),
            None => "Direct HTTPS (no loopback proxy)".into(),
        }
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_millis(100), Duration::from_secs(30));
        self
    }
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout.clamp(Duration::from_millis(1), self.timeout));
        self
    }
    fn cache_path(&self, key: &str) -> Option<std::path::PathBuf> {
        self.storage.as_ref().map(|store| {
            store
                .paths
                .base()
                .join(format!("network-meta-{}.json", sha256(key.as_bytes())))
        })
    }
    fn disk_entry(&self, key: &str) -> Option<CacheEntry> {
        let store = self.storage.as_ref()?;
        let path = self.cache_path(key)?;
        let mut entry: CacheEntry =
            serde_json::from_value(store.read_json(&path, Value::Null).ok()?).ok()?;
        if let Some(ref mut good) = entry.good {
            if matches!(good.kind.as_str(), "lookup" | "ipapi") {
                if let Some(ref mut data) = good.data {
                    enrich_lookup_top_level(data);
                }
            }
        }
        Some(entry)
    }
    fn save_disk_entry(&self, key: &str, entry: &CacheEntry) {
        let (Some(store), Some(path)) = (&self.storage, self.cache_path(key)) else {
            return;
        };
        let Ok(value) = serde_json::to_value(entry) else {
            return;
        };
        let _ = store.atomic_json(&path, &value);
    }
    fn disk_lock(&self, key: &str) -> Result<Option<OperationLock>, String> {
        let Some(store) = &self.storage else {
            return Ok(None);
        };
        // StateStore lock names are deliberately bounded. A SHA-256 prefix is
        // sufficient to separate keys while keeping this an internal filename.
        let hash = sha256(key.as_bytes());
        let name = format!("netmeta-{}", &hash[..48]);
        let deadline = Instant::now() + self.timeout.min(DISK_SINGLEFLIGHT_WAIT);
        loop {
            match store.lock(&name, None) {
                Ok(lock) => return Ok(Some(lock)),
                // Initial private-directory creation can race between freshly
                // launched processes; retry it under the same bounded budget.
                Err(error)
                    if matches!(error.code.as_str(), "busy" | "state_io_failed")
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) if matches!(error.code.as_str(), "busy" | "state_io_failed") => {
                    return Err("singleflight_wait_timeout".into())
                }
                Err(error) => return Err(format!("state_store_{}", error.code)),
            }
        }
    }
    fn cached_result(
        entry: &CacheEntry,
        now: f64,
        kind: &str,
        query: &str,
        url: &str,
    ) -> Option<Receipt> {
        if let Some(good) = &entry.good {
            let ttl = if matches!(
                kind,
                "ripe-asn"
                    | "peeringdb-asn"
                    | "ripe-as-overview"
                    | "ripe-asn-whois"
                    | "ripe-whois"
                    | "ripe-abuse"
                    | "ripe-netinfo"
                    | "ripe-network-info"
            ) {
                86400.0
            } else if kind == "ripe-bgp-state" {
                if url.contains("timestamp=") {
                    86400.0
                } else {
                    900.0
                }
            } else {
                CACHE_TTL.as_secs_f64()
            };
            if good.kind == kind
                && good.query == query
                && good.source_url == url
                && good.status == "complete"
                && (0.0..=ttl).contains(&(now - good.finished_at))
            {
                let mut value = good.clone();
                value.cache_state = "hit".into();
                value.cache_age = Some(now - good.finished_at);
                return Some(value);
            }
        }
        if now < entry.retry_at
            && entry
                .failure
                .as_ref()
                .is_none_or(|v| v.source_url == url && v.kind == kind && v.query == query)
        {
            let mut failed = entry.failure.clone().unwrap_or_else(|| {
                Receipt::error(kind, query, url, now, "backoff", "元数据查询冷却中")
            });
            failed.cache_state = "backoff".into();
            failed.retry_after = Some(entry.retry_at - now);
            failed.last_good = entry
                .good
                .as_ref()
                .filter(|v| v.source_url == url && v.kind == kind && v.query == query)
                .cloned()
                .map(Box::new);
            return Some(failed);
        }
        None
    }
    fn waiting_unknown(kind: &str, query: &str, url: &str, code: &str) -> Receipt {
        let mut value = Receipt::error(
            kind,
            query,
            url,
            now(),
            code,
            "元数据跨进程查询仍在等待；本轮结果未知",
        );
        value.status = "unknown".into();
        value.cache_state = "wait_timeout".into();
        value
    }
    fn request(&self, kind: &str, query: &str, url: String) -> Receipt {
        self.request_with_wire_url(kind, query, url.clone(), url, None, MAX_BODY)
    }
    fn request_limited(&self, kind: &str, query: &str, url: String, max_body: usize) -> Receipt {
        self.request_with_wire_url(kind, query, url.clone(), url, None, max_body)
    }
    fn request_with_wire_url(
        &self,
        kind: &str,
        query: &str,
        public_url: String,
        wire_url: String,
        redact_secret: Option<&str>,
        max_body: usize,
    ) -> Receipt {
        let started = now();
        let response = self.transport.get(&Request {
            url: wire_url,
            proxy: self.proxy.clone(),
            timeout: self.timeout,
            connect_timeout: self.connect_timeout,
            max_body,
            safe_headers: vec![],
        });
        let transport_desc = self.proxy_description();
        let mut out = match response {
            Err(e) => {
                let clean_detail = match redact_secret {
                    Some(secret) if !secret.is_empty() => e.detail.replace(secret, "[REDACTED]"),
                    _ => e.detail,
                };
                Receipt::error_with_transport(
                    kind,
                    query,
                    &public_url,
                    started,
                    &e.code,
                    &clean_detail,
                    transport_desc,
                )
            }
            Ok(r) => {
                let retry_after = r.headers.get("retry-after").and_then(|v| v.parse().ok());
                let response_headers = r
                    .headers
                    .into_iter()
                    .filter(|(key, _)| key == "cf-mitigated")
                    .collect();
                Receipt {
                    kind: kind.into(),
                    query: query.into(),
                    source_url: public_url,
                    queried_at: started,
                    finished_at: now(),
                    status: if r.status == 200 { "complete" } else { "error" }.into(),
                    http_status: Some(r.status),
                    raw: String::from_utf8_lossy(&r.body)
                        .chars()
                        .take(max_body)
                        .collect(),
                    data: None,
                    error: if r.status == 200 {
                        None
                    } else {
                        Some(format!("HTTP {}", r.status))
                    },
                    context_id: None,
                    measurement_at: None,
                    response_headers,
                    transport: transport_desc,
                    cache_state: "miss".into(),
                    cache_age: None,
                    retry_after,
                    last_good: None,
                }
            }
        };
        if out.status == "complete" && !matches!(kind, "trace" | "service") {
            match serde_json::from_str::<Value>(&out.raw) {
                Ok(mut v) if v.is_object() => {
                    if matches!(kind, "lookup" | "ipapi") {
                        enrich_lookup_top_level(&mut v);
                    } else if kind == "ripe-bgp-state" {
                        // Compact verbose RIPE RIS `community` arrays so disk cache stays <30 KB.
                        if let Some(arr) = v
                            .pointer_mut("/data/bgp_state")
                            .and_then(Value::as_array_mut)
                        {
                            for item in arr.iter_mut() {
                                if let Some(obj) = item.as_object_mut() {
                                    let pfx = obj.get("target_prefix").cloned().unwrap_or(Value::Null);
                                    let path = obj.get("path").cloned().unwrap_or(Value::Null);
                                    obj.clear();
                                    obj.insert("target_prefix".into(), pfx);
                                    obj.insert("path".into(), path);
                                }
                            }
                        }
                        out.raw = "{}".into();
                    }
                    out.data = Some(v);
                }
                _ => {
                    out.status = "error".into();
                    out.error = Some("JSON 对象格式无效".into())
                }
            }
        }
        if matches!(kind, "lookup" | "ipapi")
            && out.status == "complete"
            && out
                .data
                .as_ref()
                .and_then(|v| v.get("ip"))
                .and_then(Value::as_str)
                .and_then(public_unicast)
                .as_deref()
                != Some(query)
        {
            out.status = "error".into();
            out.error = Some("响应 IP 与请求出口不一致".into());
            out.data = None;
        }
        if matches!(kind, "geoip" | "ipquery" | "geojs")
            && out.status == "complete"
            && out
                .data
                .as_ref()
                .and_then(|v| v.get("ip"))
                .and_then(Value::as_str)
                .is_some_and(|returned| public_unicast(returned).as_deref() != Some(query))
        {
            out.status = "error".into();
            out.error = Some("响应 IP 与请求出口不一致".into());
            out.data = None;
        }
        out
    }
    fn cached(&self, key: String, kind: &str, query: &str, url: String) -> Receipt {
        self.cached_with_wire_url(key, kind, query, url.clone(), url, None)
    }
    fn cached_with_wire_url(
        &self,
        raw_key: String,
        kind: &str,
        query: &str,
        public_url: String,
        wire_url: String,
        redact_secret: Option<String>,
    ) -> Receipt {
        let proxy_scope = self.proxy.as_deref().unwrap_or("direct");
        let key = format!("proxy={proxy_scope}|{raw_key}");
        const MAX_CACHE_ENTRIES: usize = 256;

        struct CacheLoadingGuard<'a> {
            cache: &'a Cache,
            key: &'a str,
            active: bool,
        }
        impl Drop for CacheLoadingGuard<'_> {
            fn drop(&mut self) {
                if !self.active {
                    return;
                }
                let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = entries.get_mut(self.key) {
                    entry.loading = false;
                }
                self.cache.wake.notify_all();
            }
        }

        loop {
            let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
            let t = now();
            if !entries.contains_key(&key) && entries.len() >= MAX_CACHE_ENTRIES {
                let evict_key = entries
                    .iter()
                    .find(|(_, e)| !e.loading && e.retry_at <= t)
                    .or_else(|| {
                        entries
                            .iter()
                            .filter(|(_, e)| !e.loading)
                            .min_by(|a, b| a.1.retry_at.total_cmp(&b.1.retry_at))
                    })
                    .map(|(k, _)| k.clone());
                if let Some(ek) = evict_key {
                    entries.remove(&ek);
                }
            }
            let entry = entries.entry(key.clone()).or_insert(CacheEntry {
                good: None,
                failure: None,
                retry_at: 0.0,
                attempt: 0,
                loading: false,
            });
            if entry.good.is_none() && entry.failure.is_none() && !entry.loading {
                if let Some(mut disk) = self.disk_entry(&key) {
                    // `loading` is process-local and never persisted as true.
                    disk.loading = false;
                    *entry = disk;
                }
            }
            if !self.force_refresh {
                if let Some(value) = Self::cached_result(entry, t, kind, query, &public_url) {
                    return value;
                }
            }
            if entry.loading {
                drop(
                    self.cache
                        .wake
                        .wait(entries)
                        .unwrap_or_else(|e| e.into_inner()),
                );
                continue;
            }
            entry.loading = true;
            drop(entries);
            let mut loading_guard = CacheLoadingGuard {
                cache: &self.cache,
                key: &key,
                active: true,
            };
            let lock_wait_started = now();
            let disk_lock = self.disk_lock(&key);
            // The lock holder before us may have completed while we waited.
            // Re-read its durable success, failure or 429 cooling receipt before
            // deciding whether an HTTP request is still permitted.
            if let Some(mut disk) = self.disk_entry(&key) {
                disk.loading = false;
                if !self.force_refresh {
                    if let Some(value) = Self::cached_result(&disk, now(), kind, query, &public_url)
                    {
                        let mut entries =
                            self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(slot) = entries.get_mut(&key) {
                            *slot = disk;
                        }
                        loading_guard.active = false;
                        self.cache.wake.notify_all();
                        return value;
                    }
                } else if let Some(ref good) = disk.good {
                    let t_now = now();
                    if good.kind == kind
                        && good.query == query
                        && good.source_url == public_url
                        && good.status == "complete"
                        && good.finished_at > lock_wait_started
                        && (0.0..=2.0).contains(&(t_now - good.finished_at))
                    {
                        let mut entries =
                            self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(slot) = entries.get_mut(&key) {
                            *slot = disk.clone();
                        }
                        loading_guard.active = false;
                        self.cache.wake.notify_all();
                        let mut value = good.clone();
                        value.cache_state = "hit".into();
                        value.cache_age = Some(t_now - good.finished_at);
                        return value;
                    }
                }
            }
            let disk_lock = match disk_lock {
                Ok(lock) => lock,
                Err(code) => {
                    drop(loading_guard);
                    return Self::waiting_unknown(kind, query, &public_url, &code);
                }
            };
            let body_cap = if kind == "ripe-bgp-state" {
                2 * 1024 * 1024
            } else {
                MAX_BODY
            };
            let mut receipt = self.request_with_wire_url(
                kind,
                query,
                public_url.clone(),
                wire_url.clone(),
                redact_secret.as_deref(),
                body_cap,
            );
            let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
            let entry = entries.entry(key.clone()).or_insert(CacheEntry {
                good: None,
                failure: None,
                retry_at: 0.0,
                attempt: 0,
                loading: false,
            });
            entry.loading = false;
            if receipt.status == "complete" {
                entry.good = Some(receipt.clone());
                entry.failure = None;
                entry.attempt = 0;
                entry.retry_at = 0.0;
            } else {
                entry.attempt = entry.attempt.saturating_add(1);
                let delay = if receipt.http_status == Some(429) {
                    receipt.retry_after.unwrap_or(900.0).max(900.0)
                } else {
                    (15.0 * (2u32.pow(entry.attempt.saturating_sub(1).min(6)) as f64))
                        .clamp(15.0, 900.0)
                };
                entry.retry_at = now() + delay;
                entry.failure = Some(receipt.clone());
                receipt.last_good = entry.good.clone().map(Box::new);
            }
            self.save_disk_entry(&key, entry);
            loading_guard.active = false;
            self.cache.wake.notify_all();
            drop(disk_lock);
            return receipt;
        }
    }
    pub fn has_ipapi_key(&self) -> bool {
        self.storage.as_ref().and_then(read_ipapi_key).is_some()
    }
    pub fn metadata(&self, kind: &str, address: &str) -> Receipt {
        let Some(ip) = public_unicast(address) else {
            return Receipt::error(kind, address, "", now(), "invalid_ip", "仅允许公网出口 IP");
        };
        match kind {
            "lookup" | "ipapi" => {
                let public_url = format!("{IPAPI_IS_BASE}{ip}");
                if let Some(api_key) = self.storage.as_ref().and_then(read_ipapi_key) {
                    let key_tag = &sha256(api_key.as_bytes())[..12];
                    let wire_url = format!("{public_url}&key={api_key}");
                    self.cached_with_wire_url(
                        format!("{kind}:keyed:{key_tag}:{ip}"),
                        kind,
                        &ip,
                        public_url,
                        wire_url,
                        Some(api_key),
                    )
                } else {
                    self.cached(format!("{kind}:{ip}"), kind, &ip, public_url)
                }
            }
            "geoip" => {
                let url = format!("{IPINFO_BASE}{ip}/json");
                self.cached(format!("{kind}:{ip}"), kind, &ip, url)
            }
            _ => Receipt::error(
                kind,
                &ip,
                "",
                now(),
                "unsupported_kind",
                "不支持的元数据类型",
            ),
        }
    }

    /// Open risk & geolocation intelligence check via `api.ipquery.io` (zero API key required).
    pub fn ipquery(&self, address: &str) -> Receipt {
        let Some(ip) = public_unicast(address) else {
            return Receipt::error("ipquery", address, "", now(), "invalid_ip", "仅允许公网出口 IP");
        };
        let url = format!("{IPQUERY_BASE}{ip}");
        self.cached(format!("ipquery:{ip}"), "ipquery", &ip, url)
    }

    /// Keyless global geolocation & ASN lookup via `get.geojs.io` (30-min cached fallback when
    /// `ipapi.is` / `ipinfo.io` / `ipquery.io` are unreachable on direct domestic networks).
    pub fn geojs_ip(&self, address: &str) -> Receipt {
        let Some(ip) = public_unicast(address) else {
            return Receipt::error("geojs", address, "", now(), "invalid_ip", "仅允许公网出口 IP");
        };
        let url = format!("{GEOJS_GEO_IP_BASE}{ip}.json");
        self.cached(format!("geojs:{ip}"), "geojs", &ip, url)
    }

    /// Uncached same-round self-egress fallback via `get.geojs.io/v1/ip/country.json`,
    /// preserving the caller's configured proxy, timeout, and connect_timeout.
    pub fn geojs_country_self(&self) -> Receipt {
        let mut receipt = self.request("trace", "", GEOJS_COUNTRY_URL.into());
        if receipt.status == "complete" {
            if let Some(parsed) = parse_direct_egress_payload(
                GEOJS_COUNTRY_URL,
                &receipt.raw,
                receipt.finished_at,
            ) {
                receipt.data = Some(parsed);
                return receipt;
            }
            return Receipt::error_with_transport(
                "trace",
                "",
                GEOJS_COUNTRY_URL,
                receipt.queried_at,
                "invalid_egress",
                "GeoJS 未返回有效公网 IP/国家",
                self.proxy_description(),
            );
        }
        receipt
    }

    /// Official RIPEstat multi-RIR WHOIS record lookup (`inetnum`/`NetRange`, `netname`, `status`, `descr`, `authorities`).
    pub fn ripe_whois(&self, address: &str) -> Receipt {
        let Some(ip) = public_unicast(address) else {
            return Receipt::error("ripe-whois", address, "", now(), "invalid_ip", "仅允许公网出口 IP");
        };
        let url = format!("https://stat.ripe.net/data/whois/data.json?resource={ip}");
        self.cached(format!("ripe-whois:{ip}"), "ripe-whois", &ip, url)
    }

    /// Official RIPEstat authoritative RIR and abuse-contact lookup.
    pub fn ripe_abuse_contact(&self, address: &str) -> Receipt {
        let Some(ip) = public_unicast(address) else {
            return Receipt::error("ripe-abuse", address, "", now(), "invalid_ip", "仅允许公网出口 IP");
        };
        let url = format!("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={ip}");
        self.cached(format!("ripe-abuse:{ip}"), "ripe-abuse", &ip, url)
    }

    /// Official PeeringDB network registry lookup for ASN corporate website, IRR AS-SET, IX count, and peering policy.
    pub fn peeringdb_asn(&self, asn: u32) -> Receipt {
        if asn == 0 {
            return Receipt::error("peeringdb-asn", "0", "", now(), "invalid_asn", "ASN 无效");
        }
        let query = asn.to_string();
        let url = format!("https://www.peeringdb.com/api/net?asn={asn}");
        self.cached(format!("peeringdb-asn:{asn}"), "peeringdb-asn", &query, url)
    }

    /// Official RIPE NCC Routinator RPKI Route Origin Validation check.
    pub fn ripe_rpki(&self, asn: u32, prefix: &str) -> Receipt {
        if asn == 0 {
            return Receipt::error("ripe-rpki", prefix, "", now(), "invalid_asn", "ASN 无效");
        }
        let Some(cidr) = valid_cidr_prefix(prefix) else {
            return Receipt::error("ripe-rpki", prefix, "", now(), "invalid_prefix", "路由前缀格式无效");
        };
        let query = format!("AS{asn}:{cidr}");
        let url = format!(
            "https://stat.ripe.net/data/rpki-validation/data.json?resource=AS{asn}&prefix={cidr}"
        );
        self.cached(format!("ripe-rpki:{query}"), "ripe-rpki", &query, url)
    }

    /// Official RIPE RIS global BGP routing table state (`bgp-state`) for an IP or CIDR prefix,
    /// with optional historical UTC date (`YYYY-MM-DD`).
    pub fn ripe_bgp_state(&self, resource: &str, date_ymd: Option<&str>) -> Receipt {
        let clean_res = public_unicast(resource)
            .or_else(|| valid_cidr_prefix(resource))
            .unwrap_or_default();
        if clean_res.is_empty() {
            return Receipt::error(
                "ripe-bgp-state",
                resource,
                "",
                now(),
                "invalid_resource",
                "仅允许公网 IP 或合法 CIDR 前缀",
            );
        }
        let clean_date = date_ymd
            .map(str::trim)
            .filter(|d| !d.is_empty());
        if let Some(d) = clean_date {
            let valid = d.len() == 10
                && d.as_bytes()[4] == b'-'
                && d.as_bytes()[7] == b'-'
                && d.bytes()
                    .enumerate()
                    .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
            if !valid {
                return Receipt::error(
                    "ripe-bgp-state",
                    resource,
                    "",
                    now(),
                    "invalid_date",
                    "历史快照日期格式必须为 YYYY-MM-DD",
                );
            }
        }
        let (query, url) = match clean_date {
            Some(d) => (
                format!("{clean_res}@{d}"),
                format!(
                    "https://stat.ripe.net/data/bgp-state/data.json?resource={clean_res}&timestamp={d}T00:00:00"
                ),
            ),
            None => (
                clean_res.clone(),
                format!("https://stat.ripe.net/data/bgp-state/data.json?resource={clean_res}"),
            ),
        };
        self.cached(
            format!("ripe-bgp-state:{query}"),
            "ripe-bgp-state",
            &query,
            url,
        )
    }

    /// Official RIPEstat Autonomous System holder overview (`as-overview`).
    pub fn ripe_as_overview(&self, asn: u32) -> Receipt {
        if asn == 0 {
            return Receipt::error("ripe-as-overview", "0", "", now(), "invalid_asn", "ASN 无效");
        }
        let query = format!("AS{asn}");
        let url = format!("https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}");
        self.cached(
            format!("ripe-as-overview:{asn}"),
            "ripe-as-overview",
            &query,
            url,
        )
    }

    /// Official RIPEstat multi-RIR Autonomous System WHOIS record (`aut-num` / `ASNumber` postal address & RIR).
    pub fn ripe_asn_whois(&self, asn: u32) -> Receipt {
        if asn == 0 {
            return Receipt::error("ripe-asn-whois", "0", "", now(), "invalid_asn", "ASN 无效");
        }
        let query = format!("AS{asn}");
        let url = format!("https://stat.ripe.net/data/whois/data.json?resource=AS{asn}");
        self.cached(
            format!("ripe-asn-whois:{asn}"),
            "ripe-asn-whois",
            &query,
            url,
        )
    }

    /// Encrypted DNS-over-HTTPS PTR (`in-addr.arpa` / `ip6.arpa`) lookup through the active proxy.
    pub fn doh_ptr(&self, address: &str) -> Vec<String> {
        let Some(ip) = public_unicast(address) else {
            return Vec::new();
        };
        let Some(arpa) = reverse_ptr_name(&ip) else {
            return Vec::new();
        };
        let url = format!("https://1.1.1.1/dns-query?name={arpa}&type=PTR");
        let resp = self.transport.get(&Request {
            url,
            proxy: self.proxy.clone(),
            timeout: self.timeout.min(Duration::from_secs(4)),
            connect_timeout: self.connect_timeout,
            max_body: 16 * 1024,
            safe_headers: vec![("Accept".into(), "application/dns-json".into())],
        });
        let Ok(r) = resp else {
            return Vec::new();
        };
        if r.status != 200 {
            return Vec::new();
        }
        let Ok(val) = serde_json::from_slice::<Value>(&r.body) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(answers) = val.get("Answer").and_then(Value::as_array) {
            for ans in answers.iter().take(16) {
                if ans.get("type").and_then(Value::as_u64) == Some(12) {
                    if let Some(host) = ans.get("data").and_then(Value::as_str) {
                        let clean = host.trim().trim_end_matches('.');
                        if !clean.is_empty()
                            && clean.len() <= 253
                            && clean
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                            && !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(clean))
                        {
                            out.push(clean.to_owned());
                        }
                    }
                }
            }
        }
        out
    }
    /// Adds explicit same-IP, current-round provenance to a metadata receipt.
    /// `egress_ip` must be an independently observed public egress value, not a
    /// destination or local TAG-control address.
    pub fn metadata_for_context(
        &self,
        kind: &str,
        context_id: &str,
        egress_ip: &str,
        measured_at: f64,
    ) -> Receipt {
        if context_id.is_empty()
            || context_id.len() > 128
            || !context_id
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b'-' || b == b'_')
        {
            return Receipt::error(
                kind,
                egress_ip,
                "",
                now(),
                "invalid_context",
                "测量上下文标识无效",
            );
        }
        let age = now() - measured_at;
        if !measured_at.is_finite() || age < -1.0 || age > CONTEXT_MAX_AGE.as_secs_f64() {
            return Receipt::error(
                kind,
                egress_ip,
                "",
                now(),
                "stale_context",
                "出口测量不属于当前采样轮次",
            );
        }
        let mut receipt = self.metadata(kind, egress_ip);
        receipt.context_id = Some(context_id.into());
        receipt.measurement_at = Some(measured_at);
        receipt
    }
    pub fn ripe_asn(&self, asn: u32) -> Receipt {
        let query = asn.to_string();
        self.cached(
            format!("ripe-asn:{asn}"),
            "ripe-asn",
            &query,
            format!("https://stat.ripe.net/data/rir-stats-country/data.json?resource=AS{asn}"),
        )
    }

    /// Official RIPEstat BGP routing prefix & origin ASN lookup for an egress IP.
    pub fn ripe_network_info(&self, address: &str) -> Receipt {
        let Some(ip) = public_unicast(address) else {
            return Receipt::error("ripe-netinfo", address, "", now(), "invalid_ip", "仅允许公网出口 IP");
        };
        let url = format!("https://stat.ripe.net/data/network-info/data.json?resource={ip}");
        self.cached(format!("ripe-netinfo:{ip}"), "ripe-netinfo", &ip, url)
    }
    pub fn trace(&self, url: &str) -> Receipt {
        if !matches!(
            url,
            "https://1.1.1.1/cdn-cgi/trace"
                | "https://www.cloudflare.com/cdn-cgi/trace"
                | "https://claude.ai/cdn-cgi/trace"
                | "https://api.anthropic.com/v1/models"
                | "https://chatgpt.com/cdn-cgi/trace"
                | "https://api.openai.com/v1/models"
        ) {
            return Receipt::error(
                "trace",
                "",
                url,
                now(),
                "endpoint_not_allowed",
                "端点不在固定允许列表",
            );
        }
        self.request("trace", "", url.into())
    }
    /// A narrow compatibility boundary for the AI diagnostic collector.  The
    /// caller cannot provide an arbitrary origin: only the historical probe
    /// endpoints (and a public-IP-qualified ipinfo lookup) are admitted.
    /// These are uncached observations and retain HTTP 401/403 in the receipt.
    pub fn ai_probe(&self, url: &str) -> Receipt {
        let allowed = matches!(
            url,
            "https://claude.ai/cdn-cgi/trace"
                | "https://www.anthropic.com/cdn-cgi/trace"
                | "https://api.anthropic.com/v1/models"
                | "https://chatgpt.com/cdn-cgi/trace"
                | "https://api.openai.com/v1/models"
                | "https://1.1.1.1/cdn-cgi/trace"
        ) || url
            .strip_prefix("https://ipinfo.io/")
            .and_then(|path| path.strip_suffix("/json"))
            .and_then(agent_watch_core::network::public_unicast)
            .is_some();
        if !allowed {
            return Receipt::error(
                "ai_probe",
                "",
                url,
                now(),
                "endpoint_not_allowed",
                "端点不在 AI 诊断固定允许列表",
            );
        }
        self.request_limited("ai_probe", "", url.into(), 32 * 1024)
    }
    fn request_service_probe(&self, kind: &str, url: &str, max_body: usize) -> Receipt {
        let proxy_port = self
            .proxy
            .as_deref()
            .and_then(parse_loopback_proxy_port);
        let has_broker_route = proxy_port.is_some()
            || self
                .controlled_interface
                .as_deref()
                .is_some_and(|u| !u.is_empty());
        let first_timeout = if has_broker_route {
            Duration::from_secs(4)
        } else {
            Duration::from_secs(12)
        };
        let first_connect = if has_broker_route {
            Duration::from_millis(2500)
        } else {
            Duration::from_secs(9)
        };
        let client = self
            .clone()
            .with_timeout(first_timeout)
            .with_connect_timeout(first_connect);
        let mut result = client.request_limited(kind, "", url.into(), max_body);
        if result.http_status.is_none() && has_broker_route {
            if let Some(via_broker) = broker_privileged_service_probe_receipt(
                kind,
                url,
                proxy_port,
                client.controlled_interface.as_deref(),
            ) {
                return via_broker;
            }
        }
        if result.status == "timeout" && client.proxy.is_some() {
            let retry_client = self
                .clone()
                .with_timeout(Duration::from_secs(10))
                .with_connect_timeout(Duration::from_secs(7));
            result = retry_client.request_limited(kind, "", url.into(), max_body);
        }
        result
    }

    pub fn service_metadata(&self, service: &str) -> Receipt {
        match service {
            "claude" => self.request_service_probe("trace", "https://claude.ai/cdn-cgi/trace", MAX_BODY),
            "api" => self.request_service_probe("trace", "https://api.anthropic.com/v1/models", MAX_BODY),
            "chatgpt" => self.request_service_probe("trace", "https://chatgpt.com/cdn-cgi/trace", MAX_BODY),
            "openai_api" => self.request_service_probe("trace", "https://api.openai.com/v1/models", MAX_BODY),
            _ => Receipt::error(
                "service",
                service,
                "",
                now(),
                "unsupported_service",
                "不支持的服务",
            ),
        }
    }

    /// Observe the actual homepage without credentials or downloading its body.
    /// Egress sampling continues to use `service_metadata` and its trace URL.
    pub fn claude_homepage(&self) -> Receipt {
        self.request_service_probe("service", "https://claude.ai/", 0)
    }
    /// The ChatGPT / Codex counterpart of `claude_homepage`: the supervised
    /// service is asked about its own origin, never through the other family's
    /// endpoint.
    pub fn chatgpt_homepage(&self) -> Receipt {
        self.request_service_probe("service", "https://chatgpt.com/", 0)
    }
}

/// A RIPE country is accepted only when every accepted row names this exact ASN
/// and exactly one ISO country is present; an ASN prefix match is not enough.
pub fn ripe_registered_country(receipt: &Receipt, asn: u32) -> Option<String> {
    if receipt.status != "complete" {
        return None;
    }
    let rows = receipt
        .data
        .as_ref()?
        .pointer("/data/located_resources")?
        .as_array()?;
    if rows.len() > 64 {
        return None;
    };
    let mut countries = std::collections::BTreeSet::new();
    for row in rows {
        // RIPEstat returns the resource without the routing prefix
        // (`"2516"`); older caches and fixtures use `"AS2516"`.  Accept the
        // optional prefix instead of demanding it, otherwise every real
        // response is discarded and the registered country is never shown.
        let exact = row
            .get("resource")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| {
                let digits = s
                    .get(..2)
                    .filter(|p| p.eq_ignore_ascii_case("as"))
                    .map_or(s, |_| &s[2..]);
                !digits.is_empty()
                    && digits.bytes().all(|b| b.is_ascii_digit())
                    && digits == asn.to_string()
            });
        if !exact {
            continue;
        };
        let c = row.get("location").and_then(Value::as_str)?;
        if c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) {
            countries.insert(c.to_owned());
        }
    }
    (countries.len() == 1).then(|| countries.into_iter().next().unwrap())
}

/// Extract authoritative origin ASN and announced BGP CIDR prefix from RIPEstat
/// `network-info` receipt (`https://stat.ripe.net/data/network-info/data.json`).
pub fn extract_ripe_network_info(receipt: &Receipt) -> (Option<u32>, Option<String>) {
    if receipt.status != "complete" || receipt.http_status != Some(200) {
        return (None, None);
    }
    let Some(data) = receipt.data.as_ref() else {
        return (None, None);
    };
    let prefix = data
        .pointer("/data/prefix")
        .and_then(Value::as_str)
        .and_then(valid_cidr_prefix);
    let asn = data
        .pointer("/data/asns")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .or_else(|| {
                    v.as_str().and_then(|s| {
                        let t = s.trim();
                        let digits = t
                            .get(..2)
                            .filter(|p| p.eq_ignore_ascii_case("as"))
                            .map_or(t, |_| &t[2..]);
                        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                            .then_some(digits)
                            .and_then(|d| d.parse::<u32>().ok())
                    })
                })
        })
        .filter(|n| *n > 0);
    (asn, prefix)
}

/// Extract the operator organization name from an `ipapi.is` or `ipinfo.io` receipt.
pub fn lookup_organization(receipt: &Receipt) -> String {
    let Some(data) = receipt.data.as_ref() else {
        return String::new();
    };
    if let Some(org) = data
        .get("asOrganization")
        .or_else(|| data.pointer("/asn/org"))
        .or_else(|| data.get("asn_org"))
        .or_else(|| data.pointer("/isp/org"))
        .or_else(|| data.pointer("/isp/isp"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return org.to_owned();
    }
    if let Some(org) = data.get("org").and_then(Value::as_str).map(str::trim) {
        if let Some(rest) = org.strip_prefix("AS") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            let digits = parts.next().unwrap_or("");
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return parts.next().unwrap_or("").trim().to_owned();
            }
        }
        return org.to_owned();
    }
    String::new()
}

/// Extract an explicit `AS<number>` prefix only; organization text is not an
/// ASN and cannot be used to query RIPEstat.
pub fn lookup_asn(receipt: &Receipt) -> Option<u32> {
    fn parse_asn_token(raw: &str) -> Option<u32> {
        let trimmed = raw.trim();
        let rest = trimmed
            .get(..2)
            .filter(|p| p.eq_ignore_ascii_case("as"))
            .map_or(trimmed, |_| &trimmed[2..]);
        let digits = rest.split_whitespace().next()?;
        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .then_some(digits)
            .and_then(|d| d.parse::<u32>().ok())
    }
    let data = receipt.data.as_ref()?;
    let numeric = data.get("asn").and_then(|value| {
        value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .or_else(|| {
                value
                    .get("asn")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
            })
            .or_else(|| value.as_str().and_then(parse_asn_token))
    });
    numeric
        .or_else(|| {
            data.pointer("/isp/asn")
                .and_then(Value::as_str)
                .and_then(parse_asn_token)
        })
        .or_else(|| {
            let org = data.get("org")?.as_str()?.trim();
            org.strip_prefix("AS").and_then(parse_asn_token)
        })
        .filter(|number| *number > 0)
}

pub fn service_observation(service: &str, receipt: &Receipt) -> Value {
    let status = receipt.http_status;
    let reached = receipt.http_status.is_some();
    let cloudflare_challenge = matches!(
        receipt.source_url.as_str(),
        "https://claude.ai/"
            | "https://claude.ai/cdn-cgi/trace"
            | "https://chatgpt.com/"
            | "https://chatgpt.com/cdn-cgi/trace"
    ) && receipt
        .response_headers
        .get("cf-mitigated")
        .is_some_and(|v| v.eq_ignore_ascii_case("challenge"));
    let (access, challenge) = match (service, status) {
        ("api" | "openai_api", Some(401)) => ("authentication_required", Value::Null),
        ("claude" | "chatgpt", Some(403)) if cloudflare_challenge => (
            "challenge",
            json!({"provider":"cloudflare","mitigated":"challenge"}),
        ),
        _ => ("unknown", Value::Null),
    };
    json!({"source":receipt.source_url,"status":if reached{"ok"}else{"unknown"},"http_status":status,"transport_reached":reached,"access":access,"challenge":challenge,"queried_at":receipt.queried_at,"error":receipt.error})
}

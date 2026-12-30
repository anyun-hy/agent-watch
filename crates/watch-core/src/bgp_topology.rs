//! Pure-Rust BGP routing topology distillation, Tier-1 backbone classification,
//! and multi-RIR Autonomous System WHOIS network-address extraction.
//!
//! Zero I/O or network calls: consumes raw JSON payloads collected by `watch-runtime`
//! (`RIPEstat bgp-state`, `as-overview`, `whois`, `announced-prefixes`) and produces
//! deterministic 3-column topology models with per-node network address attribution.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Classic settlement-free global Tier-1 transit backbones.
pub const TIER1_ASNS: &[u32] = &[
    174,   // Cogent Communications
    701,   // Verizon Business (UUNET)
    1239,  // Sprintlink
    1299,  // Arelion Sweden AB (Twelve99 / Telia Carrier)
    2914,  // NTT America / Global IP Network
    3257,  // GTT Communications
    3320,  // Deutsche Telekom AG (DTAG)
    3356,  // Lumen Technologies (Level 3 Parent, LLC)
    3491,  // PCCW Global
    5511,  // Orange S.A. (OpenTransit)
    6453,  // Tata Communications
    6461,  // Zayo Bandwidth (Abovenet)
    6762,  // Telecom Italia Sparkle (Seabone)
    6830,  // Liberty Global (Aorta)
    7018,  // AT&T Services
    7922,  // Comcast Cable Communications
    12956, // Telxius Cable (Telefonica Global)
];

pub fn is_tier1_asn(asn: u32) -> bool {
    TIER1_ASNS.contains(&asn)
}

pub fn is_private_or_reserved_asn(asn: u32) -> bool {
    asn == 0
        || asn == 23456
        || (64496..=65551).contains(&asn)
        || (65536..=131071).contains(&asn)
        || asn >= 4_200_000_000
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnWhoisMetadata {
    pub asn: u32,
    pub holder: String,
    pub as_name: String,
    pub org_name: String,
    pub country_code: String,
    pub rir: String,
    pub registered_address: String,
    pub short_address: String,
    pub abuse_mailbox: Option<String>,
    pub primary_prefix: Option<String>,
    pub announced_v4_count: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BgpTopologyNode {
    pub asn: u32,
    pub asn_label: String,
    pub holder: String,
    pub as_name: String,
    pub org_name: String,
    pub role: String,
    pub is_tier1: bool,
    pub country_code: String,
    pub country_zh: String,
    pub rir: String,
    /// Concise 1-line network address badge rendered directly inside the topology node card.
    pub short_address: String,
    /// Full multi-part RIR WHOIS postal / headquarters address of the AS operator.
    pub registered_address: String,
    /// Human-readable scope summary (e.g. `Tier-1 国际骨干网 · 瑞典斯德哥尔摩` or `日本国家级宽带运营商 · 222.10.0.0/16`).
    pub network_scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abuse_mailbox: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BgpTopologyEdge {
    pub from_asn: u32,
    pub to_asn: u32,
    pub layer: u8,
    pub route_count: u32,
    pub share_percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BgpSnapshotOption {
    pub id: String,
    pub label: String,
    pub date: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
struct BuiltinCarrierInfo {
    holder: &'static str,
    as_name: &'static str,
    country_code: &'static str,
    rir: &'static str,
    short_address: &'static str,
    registered_address: &'static str,
}

fn builtin_carrier(asn: u32) -> Option<BuiltinCarrierInfo> {
    Some(match asn {
        174 => BuiltinCarrierInfo {
            holder: "Cogent Communications",
            as_name: "COGENT-174",
            country_code: "US",
            rir: "ARIN",
            short_address: "Washington, DC · US",
            registered_address: "2450 N Street NW, Washington, DC 20037, United States",
        },
        701 => BuiltinCarrierInfo {
            holder: "Verizon Business",
            as_name: "UUNET",
            country_code: "US",
            rir: "ARIN",
            short_address: "Ashburn, VA · US",
            registered_address: "22001 Loudoun County Pkwy, Ashburn, VA 20147, United States",
        },
        1239 => BuiltinCarrierInfo {
            holder: "Sprint",
            as_name: "SPRINTLINK",
            country_code: "US",
            rir: "ARIN",
            short_address: "Reston, VA · US",
            registered_address: "12502 Sunrise Valley Dr, Reston, VA 20196, United States",
        },
        1299 => BuiltinCarrierInfo {
            holder: "TWELVE99 Arelion Sweden AB",
            as_name: "TWELVE99",
            country_code: "SE",
            rir: "RIPE",
            short_address: "Solna, Stockholm · SE",
            registered_address: "Evenemangsgatan 2C, SE-169 79 Solna, Stockholm, Sweden",
        },
        2497 => BuiltinCarrierInfo {
            holder: "Internet Initiative Japan Inc.",
            as_name: "IIJ",
            country_code: "JP",
            rir: "APNIC",
            short_address: "Chiyoda-ku, Tokyo · JP",
            registered_address: "Iidabashi Grand Bloom, 2-10-2 Fujimi, Chiyoda-ku, Tokyo 102-0071, Japan",
        },
        2516 => BuiltinCarrierInfo {
            holder: "KDDI CORPORATION",
            as_name: "KDDI",
            country_code: "JP",
            rir: "APNIC",
            short_address: "Chiyoda-ku, Tokyo · JP",
            registered_address: "Garden Air Tower, 3-10-10 Iidabashi, Chiyoda-ku, Tokyo 102-8460, Japan",
        },
        2914 => BuiltinCarrierInfo {
            holder: "NTT America, Inc.",
            as_name: "NTT-LTD-2914",
            country_code: "US",
            rir: "ARIN",
            short_address: "Plano, TX · US",
            registered_address: "7500 Windrose Ave, Plano, TX 75024, United States",
        },
        3257 => BuiltinCarrierInfo {
            holder: "GTT Communications Inc.",
            as_name: "GTT-BACKBONE",
            country_code: "US",
            rir: "ARIN",
            short_address: "McLean, VA · US",
            registered_address: "7900 Tysons One Place, Suite 1450, McLean, VA 22102, United States",
        },
        3320 => BuiltinCarrierInfo {
            holder: "Deutsche Telekom AG",
            as_name: "DTAG",
            country_code: "DE",
            rir: "RIPE",
            short_address: "Bonn · DE",
            registered_address: "Friedrich-Ebert-Allee 140, 53113 Bonn, Germany",
        },
        3356 => BuiltinCarrierInfo {
            holder: "Level 3 Parent, LLC",
            as_name: "LEVEL3",
            country_code: "US",
            rir: "ARIN",
            short_address: "Monroe, LA / Broomfield, CO · US",
            registered_address: "100 CenturyLink Drive, Monroe, LA 71203 / 1025 Eldorado Blvd, Broomfield, CO, United States",
        },
        3462 => BuiltinCarrierInfo {
            holder: "Chunghwa Telecom Co., Ltd.",
            as_name: "HINET-NET",
            country_code: "TW",
            rir: "APNIC",
            short_address: "Taipei · TW",
            registered_address: "No. 21-3, Sec. 1, Xinyi Rd., Zhongzheng Dist., Taipei City 10048, Taiwan",
        },
        3491 => BuiltinCarrierInfo {
            holder: "PCCW Global, Inc.",
            as_name: "BTN-ASN",
            country_code: "HK",
            rir: "ARIN",
            short_address: "Quarry Bay · HK / Herndon, VA",
            registered_address: "PCCW Tower, Taikoo Place, 979 King's Road, Quarry Bay, Hong Kong",
        },
        4134 => BuiltinCarrierInfo {
            holder: "Chinanet (China Telecom)",
            as_name: "CHINANET-BACKBONE",
            country_code: "CN",
            rir: "APNIC",
            short_address: "Xicheng, Beijing · CN",
            registered_address: "31 Jinrong Street, Xicheng District, Beijing 100033, China",
        },
        4713 => BuiltinCarrierInfo {
            holder: "NTT Communications Corporation",
            as_name: "OCN",
            country_code: "JP",
            rir: "APNIC",
            short_address: "Otemachi, Tokyo · JP",
            registered_address: "Otemachi Place West Tower, 2-3-1 Otemachi, Chiyoda-ku, Tokyo 100-8019, Japan",
        },
        4766 => BuiltinCarrierInfo {
            holder: "Korea Telecom",
            as_name: "KORNET",
            country_code: "KR",
            rir: "APNIC",
            short_address: "Seongnam-si · KR",
            registered_address: "90 Buljeong-ro, Bundang-gu, Seongnam-si, Gyeonggi-do, South Korea",
        },
        4837 => BuiltinCarrierInfo {
            holder: "CHINA UNICOM China169 Backbone",
            as_name: "CHINA169-BACKBONE",
            country_code: "CN",
            rir: "APNIC",
            short_address: "Xicheng, Beijing · CN",
            registered_address: "No. 21 Financial Street, Xicheng District, Beijing 100033, China",
        },
        5511 => BuiltinCarrierInfo {
            holder: "Orange S.A.",
            as_name: "OPENTRANSIT",
            country_code: "FR",
            rir: "RIPE",
            short_address: "Issy-les-Moulineaux, Paris · FR",
            registered_address: "111 Quai du President Roosevelt, 92130 Issy-les-Moulineaux, Paris, France",
        },
        6453 => BuiltinCarrierInfo {
            holder: "TATA COMMUNICATIONS (AMERICA) INC",
            as_name: "AS6453",
            country_code: "US",
            rir: "ARIN",
            short_address: "Matawan, NJ · US",
            registered_address: "32 Avenue of the Americas, New York, NY / Matawan, NJ, United States",
        },
        6461 => BuiltinCarrierInfo {
            holder: "Zayo Bandwidth",
            as_name: "ZAYO-6461",
            country_code: "US",
            rir: "ARIN",
            short_address: "Boulder, CO · US",
            registered_address: "1821 30th Street, Unit A, Boulder, CO 80301, United States",
        },
        6762 => BuiltinCarrierInfo {
            holder: "Telecom Italia Sparkle S.p.A.",
            as_name: "SEABONE-NET",
            country_code: "IT",
            rir: "RIPE",
            short_address: "Rome · IT",
            registered_address: "Via di Macchia Palocco 223, 00125 Roma, Italy",
        },
        6830 => BuiltinCarrierInfo {
            holder: "Liberty Global B.V.",
            as_name: "AORTA",
            country_code: "NL",
            rir: "RIPE",
            short_address: "Schiphol-Rijk, Amsterdam · NL",
            registered_address: "Boeingavenue 53, 1119 PE Schiphol-Rijk, Netherlands",
        },
        6939 => BuiltinCarrierInfo {
            holder: "Hurricane Electric LLC",
            as_name: "HURRICANE",
            country_code: "US",
            rir: "ARIN",
            short_address: "Fremont, CA · US",
            registered_address: "760 Mission Court, Fremont, CA 94539, United States",
        },
        7018 => BuiltinCarrierInfo {
            holder: "AT&T Services, Inc.",
            as_name: "ATT-INTERNET4",
            country_code: "US",
            rir: "ARIN",
            short_address: "Dallas, TX · US",
            registered_address: "208 S. Akard St, Dallas, TX 75202, United States",
        },
        7922 => BuiltinCarrierInfo {
            holder: "Comcast Cable Communications, LLC",
            as_name: "COMCAST-7922",
            country_code: "US",
            rir: "ARIN",
            short_address: "Mount Laurel, NJ · US",
            registered_address: "1800 Bishops Gate Blvd, Mount Laurel, NJ 08054, United States",
        },
        9002 => BuiltinCarrierInfo {
            holder: "RETN Limited",
            as_name: "RETN-AS",
            country_code: "GB",
            rir: "RIPE",
            short_address: "Canary Wharf, London · GB",
            registered_address: "5 Harbour Exchange Square, London E14 9GE, United Kingdom",
        },
        9808 => BuiltinCarrierInfo {
            holder: "China Mobile Communications Group",
            as_name: "CMNET-GD",
            country_code: "CN",
            rir: "APNIC",
            short_address: "Xicheng, Beijing · CN",
            registered_address: "29 Jinrong Ave, Xicheng District, Beijing 100032, China",
        },
        12956 => BuiltinCarrierInfo {
            holder: "Telxius Cable",
            as_name: "TELXIUS",
            country_code: "ES",
            rir: "RIPE",
            short_address: "Madrid · ES",
            registered_address: "Ronda de la Comunicacion s/n, Distrito Telefonica, 28050 Madrid, Spain",
        },
        13335 => BuiltinCarrierInfo {
            holder: "Cloudflare, Inc.",
            as_name: "CLOUDFLARENET",
            country_code: "US",
            rir: "ARIN",
            short_address: "San Francisco, CA · US",
            registered_address: "101 Townsend St, San Francisco, CA 94107, United States",
        },
        17676 => BuiltinCarrierInfo {
            holder: "SoftBank Corp.",
            as_name: "GIGAINFRA",
            country_code: "JP",
            rir: "APNIC",
            short_address: "Minato-ku, Tokyo · JP",
            registered_address: "Tokyo Portcity Takeshiba, 1-7-1 Kaigan, Minato-ku, Tokyo 105-7529, Japan",
        },
        _ => return None,
    })
}

pub fn country_zh_name(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "JP" => "日本",
        "US" => "美国",
        "GB" | "UK" => "英国",
        "SE" => "瑞典",
        "DE" => "德国",
        "FR" => "法国",
        "NL" => "荷兰",
        "IT" => "意大利",
        "ES" => "西班牙",
        "CH" => "瑞士",
        "AT" => "奥地利",
        "SG" => "新加坡",
        "HK" => "中国香港",
        "TW" => "中国台湾",
        "KR" => "韩国",
        "CN" => "中国内地",
        "CA" => "加拿大",
        "AU" => "澳大利亚",
        "IE" => "爱尔兰",
        "FI" => "芬兰",
        "NO" => "挪威",
        "DK" => "丹麦",
        "BE" => "比利时",
        "PL" => "波兰",
        "CZ" => "捷克",
        "RU" => "俄罗斯",
        "UA" => "乌克兰",
        "VN" => "越南",
        "TH" => "泰国",
        "MY" => "马来西亚",
        "IN" => "印度",
        "BR" => "巴西",
        "EU" => "欧洲联盟",
        _ => "国际节点",
    }
}

/// Extract structured network registration & headquarters postal address from RIPEstat
/// `whois` + `as-overview` JSON responses for an Autonomous System (`AS<asn>`).
pub fn parse_asn_whois_profile(
    asn: u32,
    overview_json: Option<&Value>,
    whois_json: Option<&Value>,
) -> AsnWhoisMetadata {
    let mut holder = overview_json
        .and_then(|v| v.pointer("/data/holder"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let mut as_name = String::new();
    let mut org_name = String::new();
    let mut country_code = String::new();
    let mut rir = String::new();
    let mut addr_lines: Vec<String> = Vec::new();
    let mut city_field = String::new();
    let mut state_field = String::new();
    let mut abuse_mailbox: Option<String> = None;

    if let Some(w) = whois_json {
        if let Some(auths) = w.pointer("/data/authorities").and_then(Value::as_array) {
            if let Some(first) = auths.first().and_then(Value::as_str) {
                rir = first.trim().to_ascii_uppercase();
            }
        }
        for group_ptr in ["/data/records", "/data/irr_records"] {
            let Some(groups) = w.pointer(group_ptr).and_then(Value::as_array) else {
                continue;
            };
            for group in groups {
                let Some(items) = group.as_array() else {
                    continue;
                };
                for item in items {
                    let key = item
                        .get("key")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    let val = item
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if val.is_empty() {
                        continue;
                    }
                    match key.as_str() {
                        "as-name" | "asname" if as_name.is_empty() => {
                            as_name = val.to_string();
                        }
                        "org-name" | "orgname" | "owner" if org_name.is_empty() => {
                            org_name = val.to_string();
                        }
                        "descr" if holder.is_empty() => {
                            holder = val.to_string();
                        }
                        "country" if country_code.is_empty() && val.len() == 2 => {
                            country_code = val.to_ascii_uppercase();
                        }
                        "source" if rir.is_empty() => {
                            let up = val.to_ascii_uppercase();
                            if matches!(
                                up.as_str(),
                                "RIPE" | "ARIN" | "APNIC" | "LACNIC" | "AFRINIC"
                            ) {
                                rir = up;
                            }
                        }
                        "address" | "streetaddress" => {
                            if !val.contains('@')
                                && !val.to_ascii_lowercase().starts_with("phone")
                                && !val.to_ascii_lowercase().starts_with("fax")
                                && addr_lines.len() < 6
                                && !addr_lines
                                    .iter()
                                    .any(|existing| existing.eq_ignore_ascii_case(val))
                            {
                                addr_lines.push(val.to_string());
                            }
                        }
                        "city" if city_field.is_empty() => {
                            city_field = val.to_string();
                        }
                        "stateprov" | "state" if state_field.is_empty() => {
                            state_field = val.to_string();
                        }
                        "abuse-mailbox" | "orgabuseemail" if abuse_mailbox.is_none() => {
                            abuse_mailbox = Some(val.to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if let Some(fb) = builtin_carrier(asn) {
        if holder.is_empty() {
            holder = fb.holder.to_string();
        }
        if as_name.is_empty() {
            as_name = fb.as_name.to_string();
        }
        if org_name.is_empty() {
            org_name = fb.holder.to_string();
        }
        if country_code.is_empty() {
            country_code = fb.country_code.to_string();
        }
        if rir.is_empty() {
            rir = fb.rir.to_string();
        }
        if addr_lines.is_empty() && city_field.is_empty() {
            return AsnWhoisMetadata {
                asn,
                holder,
                as_name,
                org_name,
                country_code,
                rir,
                registered_address: fb.registered_address.to_string(),
                short_address: fb.short_address.to_string(),
                abuse_mailbox,
                primary_prefix: None,
                announced_v4_count: None,
            };
        }
    }

    // Sometimes RIPEstat `holder` has `ASNAME - Org Name, CC` format (e.g. `MEER-AS meerfarbig GmbH, DE`).
    if country_code.is_empty() {
        if let Some((_, tail)) = holder.rsplit_once(',') {
            let cc = tail.trim();
            if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()) {
                country_code = cc.to_ascii_uppercase();
            }
        }
    }
    if org_name.is_empty() && !holder.is_empty() {
        org_name = holder.clone();
    }
    if holder.is_empty() && !org_name.is_empty() {
        holder = org_name.clone();
    }
    if holder.is_empty() && !as_name.is_empty() {
        holder = as_name.clone();
    }
    if holder.is_empty() {
        holder = format!("AS{asn}");
    }

    let mut full_parts = addr_lines.clone();
    if !city_field.is_empty()
        && !full_parts
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(&city_field.to_ascii_lowercase()))
    {
        if !state_field.is_empty() {
            full_parts.push(format!("{city_field}, {state_field}"));
        } else {
            full_parts.push(city_field.clone());
        }
    }
    let registered_address = if !full_parts.is_empty() {
        full_parts.join(", ")
    } else if !country_code.is_empty() {
        format!(
            "{} ({})",
            country_zh_name(&country_code),
            if rir.is_empty() { "RIR" } else { &rir }
        )
    } else {
        "RIR 自治系统登记档案".to_string()
    };

    let short_address = if !city_field.is_empty() {
        if !state_field.is_empty() && state_field.len() <= 4 {
            format!(
                "{city_field}, {state_field}{}",
                if country_code.is_empty() {
                    String::new()
                } else {
                    format!(" · {country_code}")
                }
            )
        } else if !country_code.is_empty() {
            format!("{city_field} · {country_code}")
        } else {
            city_field
        }
    } else if let Some(locality) = summarize_locality_from_lines(&addr_lines) {
        if !country_code.is_empty() && !locality.ends_with(&country_code) {
            format!("{locality} · {country_code}")
        } else {
            locality
        }
    } else if !country_code.is_empty() {
        format!(
            "{} ({country_code}){}",
            country_zh_name(&country_code),
            if rir.is_empty() {
                String::new()
            } else {
                format!(" · {rir}")
            }
        )
    } else if !rir.is_empty() {
        format!("{rir} 登记网络")
    } else {
        "国际自治系统".to_string()
    };

    AsnWhoisMetadata {
        asn,
        holder,
        as_name,
        org_name,
        country_code,
        rir,
        registered_address,
        short_address,
        abuse_mailbox,
        primary_prefix: None,
        announced_v4_count: None,
    }
}

fn summarize_locality_from_lines(lines: &[String]) -> Option<String> {
    if lines.is_empty() {
        return None;
    }
    // Walk from the bottom of postal address lines (usually `City / Postal` + `Country`),
    // skipping pure 2-letter or pure country-name lines to find the city/region line.
    let known_countries = [
        "japan",
        "united states",
        "usa",
        "united kingdom",
        "germany",
        "sweden",
        "france",
        "italy",
        "netherlands",
        "spain",
        "switzerland",
        "singapore",
        "hong kong",
        "taiwan",
        "china",
        "republic of korea",
        "south korea",
        "canada",
        "australia",
    ];
    for line in lines.iter().rev() {
        let trimmed = line.trim().trim_matches(',');
        if trimmed.is_empty() || trimmed.len() <= 2 {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if known_countries.contains(&lower.as_str()) {
            continue;
        }
        // Strip leading postal codes like `SE-169 79 Solna` or `53113 Bonn` or `102-8460`.
        let cleaned = strip_postal_tokens(trimmed);
        if !cleaned.is_empty() {
            return Some(cleaned.chars().take(34).collect());
        }
    }
    lines.first().map(|s| s.chars().take(34).collect())
}

fn strip_postal_tokens(s: &str) -> String {
    let tokens: Vec<&str> = s.split_whitespace().collect();
    let kept: Vec<&str> = tokens
        .into_iter()
        .filter(|tok| {
            let t = tok.trim_matches(',');
            let digit_count = t.bytes().filter(|b| b.is_ascii_digit()).count();
            // Drop tokens like `102-8460`, `20037`, `SE-169`, `E14`, `9GE` if mostly numeric.
            !(digit_count >= 3 && digit_count * 2 >= t.len())
        })
        .collect();
    kept.join(" ").trim_matches(',').trim().to_string()
}

fn prefix_len(cidr: &str) -> u8 {
    cidr.split_once('/')
        .and_then(|(_, len)| len.trim().parse::<u8>().ok())
        .unwrap_or(0)
}

fn clean_as_path(raw_path: &[Value]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(raw_path.len());
    for item in raw_path {
        let asn_opt = item
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| item.as_str().and_then(|s| s.trim().trim_start_matches("AS").parse::<u32>().ok()));
        let Some(asn) = asn_opt else {
            continue;
        };
        if is_private_or_reserved_asn(asn) {
            continue;
        }
        if out.last().copied() != Some(asn) {
            out.push(asn);
        }
    }
    out
}

fn round1(val: f64) -> f64 {
    (val * 10.0).round() / 10.0
}

fn build_node(
    asn: u32,
    role: &str,
    route_count: Option<u32>,
    share_percent: Option<f64>,
    default_prefix: Option<&str>,
    profiles: &BTreeMap<u32, AsnWhoisMetadata>,
) -> BgpTopologyNode {
    let meta = profiles
        .get(&asn)
        .cloned()
        .unwrap_or_else(|| parse_asn_whois_profile(asn, None, None));
    let tier1 = is_tier1_asn(asn);
    let cc = meta.country_code.clone();
    let country_zh = if cc.is_empty() {
        "国际节点".to_string()
    } else {
        country_zh_name(&cc).to_string()
    };
    let primary_prefix = meta
        .primary_prefix
        .clone()
        .or_else(|| default_prefix.map(str::to_owned));
    let scope = if role == "origin" {
        match primary_prefix.as_deref() {
            Some(pfx) => format!("{country_zh}自治域源起点 · 宣告网段 {pfx}"),
            None => format!("{country_zh}自治域源起点"),
        }
    } else if tier1 {
        format!("Tier-1 全球免结算骨干网 · {}", meta.short_address)
    } else {
        format!("{country_zh}区域传输/上游自治域 · {}", meta.short_address)
    };
    let display_holder = if !meta.as_name.is_empty()
        && !meta
            .holder
            .to_ascii_uppercase()
            .starts_with(&meta.as_name.to_ascii_uppercase())
        && meta.holder != meta.as_name
    {
        format!("{} {}", meta.as_name, meta.holder)
    } else {
        meta.holder.clone()
    };
    BgpTopologyNode {
        asn,
        asn_label: format!("AS{asn}"),
        holder: display_holder,
        as_name: meta.as_name,
        org_name: meta.org_name,
        role: role.to_string(),
        is_tier1: tier1,
        country_code: cc,
        country_zh,
        rir: meta.rir,
        short_address: meta.short_address,
        registered_address: meta.registered_address,
        network_scope: scope,
        primary_prefix,
        route_count,
        share_percent,
        abuse_mailbox: meta.abuse_mailbox,
    }
}

/// Extract the candidate ASN set (origin + top-6 direct + top-8 second-hop upstreams)
/// from a RIPEstat `bgp-state` payload before running concurrent WHOIS enrichment.
pub fn extract_topology_candidate_asns(bgp_state_json: &Value) -> (Option<String>, Vec<u32>) {
    let Some(entries) = bgp_state_json
        .pointer("/data/bgp_state")
        .and_then(Value::as_array)
    else {
        return (None, Vec::new());
    };
    let mut best_prefix: Option<String> = None;
    let mut best_len: u8 = 0;
    for entry in entries {
        if let Some(pfx) = entry.get("target_prefix").and_then(Value::as_str) {
            let plen = prefix_len(pfx);
            if best_prefix.is_none() || plen > best_len {
                best_len = plen;
                best_prefix = Some(pfx.to_string());
            }
        }
    }
    let Some(target_prefix) = best_prefix else {
        return (None, Vec::new());
    };

    let mut cleaned_paths: Vec<Vec<u32>> = Vec::new();
    let mut origin_counts: BTreeMap<u32, u32> = BTreeMap::new();
    for entry in entries {
        if entry.get("target_prefix").and_then(Value::as_str) != Some(target_prefix.as_str()) {
            continue;
        }
        let Some(raw_path) = entry.get("path").and_then(Value::as_array) else {
            continue;
        };
        let path = clean_as_path(raw_path);
        if let Some(&origin) = path.last() {
            *origin_counts.entry(origin).or_insert(0) += 1;
            cleaned_paths.push(path);
        }
    }
    let Some((&origin_asn, _)) = origin_counts.iter().max_by_key(|(_, c)| *c) else {
        return (Some(target_prefix), Vec::new());
    };

    let mut direct_counts: BTreeMap<u32, u32> = BTreeMap::new();
    let mut second_counts: BTreeMap<u32, u32> = BTreeMap::new();
    for path in &cleaned_paths {
        if path.last().copied() != Some(origin_asn) || path.len() < 2 {
            continue;
        }
        let direct = path[path.len() - 2];
        if direct == origin_asn {
            continue;
        }
        *direct_counts.entry(direct).or_insert(0) += 1;
        if path.len() >= 3 {
            let second = path[path.len() - 3];
            if second != origin_asn && second != direct {
                *second_counts.entry(second).or_insert(0) += 1;
            }
        }
    }

    let mut direct_vec: Vec<(u32, u32)> = direct_counts.into_iter().collect();
    direct_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    direct_vec.truncate(6);

    let mut second_vec: Vec<(u32, u32)> = second_counts.into_iter().collect();
    second_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    second_vec.truncate(8);

    let mut set = BTreeSet::new();
    set.insert(origin_asn);
    for (asn, _) in direct_vec {
        set.insert(asn);
    }
    for (asn, _) in second_vec {
        set.insert(asn);
    }
    (Some(target_prefix), set.into_iter().collect())
}

/// Pure deterministic distillation of RIPE RIS global BGP state into a 3-column
/// topology graph (`Origin AS` -> `Direct Upstreams` -> `Deduplicated Tier-2/Tier-1 Upstreams`).
pub fn distill_bgp_topology(
    target_ip: &str,
    requested_date: Option<&str>,
    snapshots: Vec<BgpSnapshotOption>,
    bgp_state_json: &Value,
    profiles: &BTreeMap<u32, AsnWhoisMetadata>,
    queried_at: f64,
    finished_at: f64,
    transport: &str,
) -> Value {
    let query_time = bgp_state_json
        .pointer("/data/query_time")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let snapshot_date = if let Some(d) = requested_date.filter(|s| !s.trim().is_empty()) {
        d.trim().to_string()
    } else if query_time.len() >= 10 && query_time.is_char_boundary(10) {
        query_time[..10].to_string()
    } else {
        String::new()
    };

    let Some(entries) = bgp_state_json
        .pointer("/data/bgp_state")
        .and_then(Value::as_array)
    else {
        return json!({
            "schema": 1,
            "status": "error",
            "ip": target_ip,
            "error": "RIPE RIS 未返回有效的 BGP 路由状态表",
            "queriedAt": queried_at,
            "finishedAt": finished_at,
            "transport": transport,
        });
    };

    let mut best_prefix: Option<String> = None;
    let mut best_len: u8 = 0;
    for entry in entries {
        if let Some(pfx) = entry.get("target_prefix").and_then(Value::as_str) {
            let plen = prefix_len(pfx);
            if best_prefix.is_none() || plen > best_len {
                best_len = plen;
                best_prefix = Some(pfx.to_string());
            }
        }
    }

    let Some(target_prefix) = best_prefix else {
        return json!({
            "schema": 1,
            "status": "error",
            "ip": target_ip,
            "error": "该公网 IP 当前未在全局 BGP 路由表中观测到活跃宣告前缀",
            "queriedAt": queried_at,
            "finishedAt": finished_at,
            "transport": transport,
        });
    };

    let mut cleaned_paths: Vec<Vec<u32>> = Vec::new();
    let mut origin_counts: BTreeMap<u32, u32> = BTreeMap::new();
    for entry in entries {
        if entry.get("target_prefix").and_then(Value::as_str) != Some(target_prefix.as_str()) {
            continue;
        }
        let Some(raw_path) = entry.get("path").and_then(Value::as_array) else {
            continue;
        };
        let path = clean_as_path(raw_path);
        if let Some(&origin) = path.last() {
            *origin_counts.entry(origin).or_insert(0) += 1;
            cleaned_paths.push(path);
        }
    }

    let Some((&origin_asn, _)) = origin_counts.iter().max_by_key(|(_, c)| *c) else {
        return json!({
            "schema": 1,
            "status": "error",
            "ip": target_ip,
            "prefix": target_prefix,
            "error": "未能从 BGP AS_PATH 提取有效的源自治系统（Origin AS）",
            "queriedAt": queried_at,
            "finishedAt": finished_at,
            "transport": transport,
        });
    };

    let origin_paths: Vec<&Vec<u32>> = cleaned_paths
        .iter()
        .filter(|p| p.last().copied() == Some(origin_asn))
        .collect();
    let total_routes = origin_paths.len() as u32;

    let mut all_direct_counts: BTreeMap<u32, u32> = BTreeMap::new();
    let mut pair_counts: BTreeMap<(u32, u32), u32> = BTreeMap::new();
    for path in &origin_paths {
        if path.len() < 2 {
            continue;
        }
        let direct = path[path.len() - 2];
        if direct == origin_asn {
            continue;
        }
        *all_direct_counts.entry(direct).or_insert(0) += 1;
        if path.len() >= 3 {
            let second = path[path.len() - 3];
            if second != origin_asn && second != direct {
                *pair_counts.entry((direct, second)).or_insert(0) += 1;
            }
        }
    }

    let total_direct_upstreams = all_direct_counts.len() as u32;
    let mut direct_sorted: Vec<(u32, u32)> = all_direct_counts.into_iter().collect();
    direct_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    direct_sorted.truncate(6);

    let direct_index_map: BTreeMap<u32, usize> = direct_sorted
        .iter()
        .enumerate()
        .map(|(idx, (asn, _))| (*asn, idx))
        .collect();

    // Aggregate deduplicated second-hop upstreams connected to the displayed direct upstreams.
    let mut second_totals: BTreeMap<u32, u32> = BTreeMap::new();
    let mut second_weighted_row: BTreeMap<u32, f64> = BTreeMap::new();
    for ((direct_asn, second_asn), count) in &pair_counts {
        if let Some(&row_idx) = direct_index_map.get(direct_asn) {
            if !direct_index_map.contains_key(second_asn) {
                *second_totals.entry(*second_asn).or_insert(0) += *count;
                *second_weighted_row.entry(*second_asn).or_insert(0.0) +=
                    (row_idx as f64) * (*count as f64);
            }
        }
    }
    // If all second-hop ASNs also appeared in direct_index_map, allow them as second-hop too
    // (using distinct column placement) so sparse topologies still show full 2-hop transit.
    if second_totals.is_empty() {
        for ((direct_asn, second_asn), count) in &pair_counts {
            if let Some(&row_idx) = direct_index_map.get(direct_asn) {
                *second_totals.entry(*second_asn).or_insert(0) += *count;
                *second_weighted_row.entry(*second_asn).or_insert(0.0) +=
                    (row_idx as f64) * (*count as f64);
            }
        }
    }

    let mut second_candidates: Vec<(u32, u32, f64)> = second_totals
        .into_iter()
        .map(|(asn, total)| {
            let barycenter = second_weighted_row.get(&asn).copied().unwrap_or(0.0)
                / (total.max(1) as f64);
            (asn, total, barycenter)
        })
        .collect();
    // Take top-8 second-hop ASNs by route volume, then order vertically by barycenter!
    second_candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    second_candidates.truncate(8);
    second_candidates.sort_by(|a, b| {
        a.2.partial_cmp(&b.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.cmp(&a.1))
    });

    let displayed_second_set: BTreeSet<u32> =
        second_candidates.iter().map(|(asn, _, _)| *asn).collect();

    let origin_node = build_node(
        origin_asn,
        "origin",
        Some(total_routes),
        Some(100.0),
        Some(target_prefix.as_str()),
        profiles,
    );

    let mut direct_nodes: Vec<BgpTopologyNode> = Vec::with_capacity(direct_sorted.len());
    let mut edges: Vec<BgpTopologyEdge> = Vec::new();
    let denom = total_routes.max(1) as f64;

    for (asn, count) in &direct_sorted {
        let share = round1((*count as f64) * 100.0 / denom);
        direct_nodes.push(build_node(
            *asn,
            "direct_upstream",
            Some(*count),
            Some(share),
            None,
            profiles,
        ));
        edges.push(BgpTopologyEdge {
            from_asn: origin_asn,
            to_asn: *asn,
            layer: 1,
            route_count: *count,
            share_percent: share,
        });
    }

    let mut second_nodes: Vec<BgpTopologyNode> = Vec::with_capacity(second_candidates.len());
    for (asn, count, _) in &second_candidates {
        let share = round1((*count as f64) * 100.0 / denom);
        second_nodes.push(build_node(
            *asn,
            "second_upstream",
            Some(*count),
            Some(share),
            None,
            profiles,
        ));
    }

    for ((direct_asn, second_asn), count) in &pair_counts {
        if direct_index_map.contains_key(direct_asn) && displayed_second_set.contains(second_asn) {
            let share = round1((*count as f64) * 100.0 / denom);
            edges.push(BgpTopologyEdge {
                from_asn: *direct_asn,
                to_asn: *second_asn,
                layer: 2,
                route_count: *count,
                share_percent: share,
            });
        }
    }

    json!({
        "schema": 1,
        "status": "complete",
        "ip": target_ip,
        "prefix": target_prefix,
        "queryTime": query_time,
        "snapshotDate": snapshot_date,
        "isHistorical": requested_date.is_some_and(|s| !s.trim().is_empty()),
        "totalRoutes": total_routes,
        "totalDirectUpstreams": total_direct_upstreams,
        "snapshots": snapshots,
        "origin": origin_node,
        "directUpstreams": direct_nodes,
        "secondUpstreams": second_nodes,
        "edges": edges,
        "queriedAt": queried_at,
        "finishedAt": finished_at,
        "transport": transport,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distills_kddi_bgp_topology_deduplicating_zayo_and_attaching_whois_addresses() {
        let mut bgp_state = Vec::new();
        // Simulate 20 routes for 222.10.0.0/16 originated by AS2516 (KDDI):
        // - 8 via AS1299 -> AS9002 (5), AS34549 (3) (with prepending 2516, 2516)
        for _ in 0..5 {
            bgp_state.push(json!({"target_prefix": "222.10.0.0/16", "path": [9002, 1299, 2516, 2516]}));
        }
        for _ in 0..3 {
            bgp_state.push(json!({"target_prefix": "222.10.0.0/16", "path": [34549, 1299, 2516]}));
        }
        // - 6 via AS3356 -> AS2914 (3), AS6461 (3)
        for _ in 0..3 {
            bgp_state.push(json!({"target_prefix": "222.10.0.0/16", "path": [2914, 3356, 2516]}));
        }
        for _ in 0..3 {
            bgp_state.push(json!({"target_prefix": "222.10.0.0/16", "path": [6461, 3356, 2516]}));
        }
        // - 4 via AS174 -> AS6461 (4) (AS6461 reached from TWO direct upstreams — must be deduplicated!)
        for _ in 0..4 {
            bgp_state.push(json!({"target_prefix": "222.10.0.0/16", "path": [6461, 174, 65001, 2516]}));
        }
        // - 2 via AS3257 -> AS12779 (2)
        for _ in 0..2 {
            bgp_state.push(json!({"target_prefix": "222.10.0.0/16", "path": [12779, 3257, 2516]}));
        }
        // Less specific /12 must be ignored in favor of /16 LPM!
        bgp_state.push(json!({"target_prefix": "222.0.0.0/12", "path": [7018, 2516]}));

        let raw = json!({
            "data": {
                "query_time": "2026-09-15T00:00:00",
                "bgp_state": bgp_state
            }
        });

        let (pfx, candidates) = extract_topology_candidate_asns(&raw);
        assert_eq!(pfx.as_deref(), Some("222.10.0.0/16"));
        assert!(candidates.contains(&2516));
        assert!(candidates.contains(&6461));

        let whois_12779 = json!({
            "data": {
                "authorities": ["ripe"],
                "records": [[
                    {"key": "aut-num", "value": "AS12779"},
                    {"key": "as-name", "value": "ITGATE"},
                    {"key": "org-name", "value": "IT.Gate S.p.A."},
                    {"key": "address", "value": "Corso Unione Sovietica 612/3D"},
                    {"key": "address", "value": "10135 Torino"},
                    {"key": "address", "value": "Italy"},
                    {"key": "country", "value": "IT"}
                ]]
            }
        });
        let mut profiles = BTreeMap::new();
        profiles.insert(
            12779,
            parse_asn_whois_profile(12779, None, Some(&whois_12779)),
        );

        let out = distill_bgp_topology(
            "222.10.88.38",
            None,
            vec![BgpSnapshotOption {
                id: "live".into(),
                label: "当前实时".into(),
                date: "2026-09-15".into(),
                active: true,
            }],
            &raw,
            &profiles,
            100.0,
            101.0,
            "controlled-proxy",
        );

        assert_eq!(out["status"], "complete");
        assert_eq!(out["prefix"], "222.10.0.0/16");
        assert_eq!(out["totalRoutes"], 20);
        assert_eq!(out["totalDirectUpstreams"], 4);
        assert_eq!(out["origin"]["asn"], 2516);
        assert_eq!(out["origin"]["short_address"], "Chiyoda-ku, Tokyo · JP");
        assert_eq!(out["origin"]["is_tier1"], false);

        let directs = out["directUpstreams"].as_array().unwrap();
        assert_eq!(directs.len(), 4);
        assert_eq!(directs[0]["asn"], 1299);
        assert_eq!(directs[0]["share_percent"], 40.0);
        assert_eq!(directs[0]["is_tier1"], true);
        assert_eq!(directs[0]["short_address"], "Solna, Stockholm · SE");

        let seconds = out["secondUpstreams"].as_array().unwrap();
        let zayo_count = seconds.iter().filter(|n| n["asn"] == 6461).count();
        assert_eq!(zayo_count, 1, "AS6461 Zayo must be deduplicated in column 3");

        let retn = seconds.iter().find(|n| n["asn"] == 9002).unwrap();
        assert_eq!(retn["is_tier1"], false);
        assert_eq!(retn["short_address"], "Canary Wharf, London · GB");

        let itgate = seconds.iter().find(|n| n["asn"] == 12779).unwrap();
        assert_eq!(itgate["short_address"], "Torino · IT");
        assert!(itgate["registered_address"]
            .as_str()
            .unwrap()
            .contains("Torino"));
    }
}

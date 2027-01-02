//! Pure per-slot IP, ISP/ASN, city, VPN node, and system environment binding rules
//! (`SlotEnvironmentPassport`), enforcing:
//! 1. Per-slot dedicated environment binding while allowing multiple sibling slots (`A~D`) of the
//!    same product to share a trusted egress IP or VPN node (per-slot anti-correlation relies on
//!    isolated device fingerprints, IndexedDB, `ant-did`, and CLI `userID`).
//! 2. Two residential anti-ban IP verification policies:
//!    - `ExactIp`: Static residential / dedicated IP — requires bit-for-bit IP match.
//!    - `SameIspCity`: True dynamic home broadband reconnect — permits router redial IP changes
//!      (annotating `/24` or `/16` subnet continuity) ONLY when Country + City + ISP ASN all match,
//!      strictly blocking impossible travel (e.g. Tokyo -> Osaka) and ASN jumps (e.g. KDDI -> datacenter).

use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SlotIpPolicy {
    #[default]
    ExactIp,
    SameIspCity,
}

impl SlotIpPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExactIp => "exact_ip",
            Self::SameIspCity => "same_isp_city",
        }
    }

    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("same_isp_city") => Self::SameIspCity,
            _ => Self::ExactIp,
        }
    }
}

fn default_environment_mode() -> String {
    "dedicated".into()
}

fn default_environment_revision() -> u64 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotEnvironmentPassport {
    pub schema: u32,
    pub product: String,
    pub slot: String,
    /// Stable non-reusable `ArchiveId` (`arc-<uuid>`) owning this dedicated environment (§8.1, §8.3, T31).
    /// When a slot letter is unbound and reused for a new account, the new `ArchiveId` never inherits
    /// the retired archive's environment binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_id: Option<String>,
    /// `"dedicated"` when bound to a specific environment, or `"follow_global"` when explicitly following global.
    #[serde(default = "default_environment_mode")]
    pub environment_mode: String,
    /// Monotonic revision of this archive's environment binding (§4.6, §8.1).
    #[serde(default = "default_environment_revision")]
    pub environment_revision: u64,
    pub enabled: bool,
    #[serde(default)]
    pub ip_policy: SlotIpPolicy,
    pub bound_ip: Option<String>,
    pub bound_cidr24: Option<String>,
    pub bound_cidr16: Option<String>,
    pub bound_country: String,
    pub bound_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_region: Option<String>,
    pub bound_asn: Option<String>,
    pub bound_isp: Option<String>,
    pub bound_timezone: String,
    pub bound_locale: String,
    pub vpn_mode: String,
    pub bound_node_name: Option<String>,
    pub bound_managed_node_id: Option<String>,
    pub updated_at: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSlotObservation {
    pub egress_ip: Option<String>,
    pub egress_country: Option<String>,
    pub egress_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_region: Option<String>,
    pub egress_asn: Option<String>,
    #[serde(default)]
    pub is_hosting: bool,
    pub system_timezone: Option<String>,
    pub system_locale: Option<String>,
    pub vpn_mode: String,
    pub active_node_name: Option<String>,
    pub active_managed_node_id: Option<String>,
}

/// Canonical 5-state account environment verification verdict (Chapter 5, R40).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentVerificationState {
    /// Verified compliant with the bound dedicated environment.
    #[default]
    Passed,
    /// Verified non-compliant (country, IP, city, ASN, hosting, node, or timezone mismatch).
    Failed,
    /// Dedicated environment is configured, but required live observation facts (IP/country/city/ASN) are missing.
    Unknown,
    /// Proven not applicable (no dedicated passport configured / follows global environment, or agent has no accounts).
    NotApplicable,
    /// Passport vault, archive index, or configuration could not be read or verified; fail closed and preserve original state.
    Error,
}

impl EnvironmentVerificationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotPassportBlocker {
    pub code: String,
    pub field: String,
    pub expected: String,
    pub observed: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotPassportVerdict {
    pub configured: bool,
    pub passed: bool,
    #[serde(default)]
    pub state: EnvironmentVerificationState,
    pub ip_policy: String,
    pub subnet_note: Option<String>,
    pub blockers: Vec<SlotPassportBlocker>,
    pub summary: String,
}

pub fn ipv4_or_v6_prefixes(ip: &str) -> Option<(String, String)> {
    match ip.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some((
                format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
                format!("{}.{}.0.0/16", o[0], o[1]),
            ))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some((
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]),
                format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]),
            ))
        }
    }
}

pub fn normalize_asn(raw: Option<&str>) -> Option<String> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    let token = text
        .split(|c: char| c.is_whitespace() || c == '·' || c == ',')
        .find(|part| !part.is_empty())?;
    let digits = token
        .strip_prefix("AS")
        .or_else(|| token.strip_prefix("as"))
        .unwrap_or(token);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(format!("AS{digits}"))
    } else {
        None
    }
}

pub fn normalize_city_key(raw: Option<&str>) -> Option<String> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    let mut lower = text.to_lowercase();
    for suffix in [
        "-to",
        "-shi",
        "-si",
        "-ku",
        "-gu",
        "-fu",
        " special city",
        " metropolitan city",
        " city",
        " prefecture",
        " metropolis",
        " ward",
        " district",
        "都",
        "市",
        "府",
        "県",
        "县",
        "区",
    ] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            let trimmed = stripped.trim();
            if !trimmed.is_empty() {
                lower = trimmed.to_owned();
                break;
            }
        }
    }
    let compact: String = lower
        .chars()
        .filter(|c| c.is_alphanumeric() || ('\u{4e00}'..='\u{9fff}').contains(c))
        .collect();
    (!compact.is_empty()).then_some(compact)
}

fn is_tokyo_ward_or_neighborhood(compact_key: &str) -> bool {
    matches!(
        compact_key,
        "hatsudai"
            | "shibuya"
            | "shinjuku"
            | "nishishinjuku"
            | "kabukicho"
            | "minato"
            | "roppongi"
            | "akasaka"
            | "shinbashi"
            | "odaiba"
            | "chiyoda"
            | "marunouchi"
            | "otemachi"
            | "iidabashi"
            | "akihabara"
            | "kanda"
            | "chuo"
            | "ginza"
            | "nihonbashi"
            | "tsukiji"
            | "shinagawa"
            | "osaki"
            | "gotanda"
            | "meguro"
            | "ebisu"
            | "daikanyama"
            | "setagaya"
            | "shimokitazawa"
            | "sangenjaya"
            | "ota"
            | "kamata"
            | "haneda"
            | "nakano"
            | "suginami"
            | "koenji"
            | "ogikubo"
            | "toshima"
            | "ikebukuro"
            | "bunkyo"
            | "hongou"
            | "taito"
            | "ueno"
            | "asakusa"
            | "sumida"
            | "kinshicho"
            | "oshiage"
            | "koto"
            | "toyosu"
            | "ariake"
            | "kita"
            | "akabane"
            | "arakawa"
            | "nippori"
            | "itabashi"
            | "nerima"
            | "adachi"
            | "kitasenju"
            | "katsushika"
            | "edogawa"
            | "kasai"
            | "yoyogi"
            | "sasazuka"
            | "harajuku"
            | "omotesando"
            | "aoyama"
            | "kichijoji"
            | "mitaka"
            | "musashino"
    )
}

fn clean_municipality_display(raw: &str) -> String {
    let trimmed = raw.trim();
    for (suffix, keep) in [
        ("-to", ""),
        ("-shi", ""),
        ("-si", ""),
        (" Metropolis", ""),
        (" Prefecture", ""),
        (" Special City", ""),
        (" Metropolitan City", ""),
        (" City", ""),
    ] {
        if trimmed.len() > suffix.len()
            && trimmed.as_bytes()[trimmed.len() - suffix.len()..]
                .eq_ignore_ascii_case(suffix.as_bytes())
        {
            let base = trimmed[..trimmed.len() - suffix.len()].trim();
            if !base.is_empty() {
                return format!("{base}{keep}");
            }
        }
    }
    trimmed.to_owned()
}

/// Normalizes provider-specific GeoIP location fields into a canonical municipal/metropolitan
/// city name so micro-neighborhood/street labels from `ipapi.is` (e.g. `Hatsudai` inside
/// `state: Tokyo`) never masquerade as distinct cities or conflict with city-level providers
/// (`ipinfo.io` / `ipquery.io` returning `Tokyo`).
pub fn canonical_city(
    country_code: Option<&str>,
    region: Option<&str>,
    raw_city: Option<&str>,
) -> Option<String> {
    let cc = country_code
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let reg = region.map(str::trim).filter(|s| !s.is_empty());
    let city = raw_city.map(str::trim).filter(|s| !s.is_empty());

    match cc.as_deref() {
        Some("SG") => return Some("Singapore".into()),
        Some("HK") => return Some("Hong Kong".into()),
        Some("MO") => return Some("Macau".into()),
        _ => {}
    }

    let reg_key = normalize_city_key(reg);
    let city_key = normalize_city_key(city);

    match cc.as_deref() {
        Some("JP") => {
            if reg_key.as_deref() == Some("tokyo")
                || reg_key.as_deref() == Some("东京都")
                || reg_key.as_deref() == Some("東京")
                || city_key.as_deref().is_some_and(is_tokyo_ward_or_neighborhood)
            {
                return Some("Tokyo".into());
            }
            if reg_key.as_deref() == Some("osaka") {
                if let Some(ck) = city_key.as_deref() {
                    if matches!(
                        ck,
                        "osaka" | "umeda" | "namba" | "shinsaibashi" | "tennoji" | "yodogawa" | "naniwa"
                    ) {
                        return Some("Osaka".into());
                    }
                } else {
                    return Some("Osaka".into());
                }
            }
        }
        Some("KR") => {
            if let Some(rk) = reg_key.as_deref() {
                let metro = match rk {
                    "seoul" => Some("Seoul"),
                    "busan" => Some("Busan"),
                    "incheon" => Some("Incheon"),
                    "daegu" => Some("Daegu"),
                    "daejeon" => Some("Daejeon"),
                    "gwangju" => Some("Gwangju"),
                    "ulsan" => Some("Ulsan"),
                    _ => None,
                };
                if let Some(m) = metro {
                    return Some(m.into());
                }
            }
        }
        Some("TW") => {
            if let Some(rk) = reg_key.as_deref() {
                let metro = match rk {
                    "taipei" => Some("Taipei"),
                    "newtaipei" => Some("New Taipei"),
                    "taoyuan" => Some("Taoyuan"),
                    "taichung" => Some("Taichung"),
                    "tainan" => Some("Tainan"),
                    "kaohsiung" => Some("Kaohsiung"),
                    _ => None,
                };
                if let Some(m) = metro {
                    return Some(m.into());
                }
            }
        }
        _ => {}
    }

    if let Some(c) = city {
        return Some(clean_municipality_display(c));
    }
    None
}

/// Checks whether bound and observed city/region pairs belong to the same canonical city,
/// while strictly rejecting real cross-city jumps (`Tokyo` -> `Osaka`, `Los Angeles` -> `New York`).
pub fn geo_locations_compatible(
    bound_country: Option<&str>,
    bound_city: Option<&str>,
    bound_region: Option<&str>,
    obs_country: Option<&str>,
    obs_city: Option<&str>,
    obs_region: Option<&str>,
) -> bool {
    let bc = canonical_city(bound_country, bound_region, bound_city)
        .and_then(|s| normalize_city_key(Some(&s)));
    let Some(exp_city) = bc else {
        return true;
    };
    let oc = canonical_city(obs_country, obs_region, obs_city)
        .and_then(|s| normalize_city_key(Some(&s)));
    let Some(cur_city) = oc else {
        return false;
    };
    exp_city == cur_city
}

pub fn cities_or_regions_compatible(
    passport: &SlotEnvironmentPassport,
    obs: &LiveSlotObservation,
) -> bool {
    geo_locations_compatible(
        Some(passport.bound_country.as_str()),
        passport.bound_city.as_deref(),
        passport.bound_region.as_deref(),
        obs.egress_country.as_deref(),
        obs.egress_city.as_deref(),
        obs.egress_region.as_deref(),
    )
}

/// Sibling slots (`A`..`D`) of the same AI product are permitted to share the same egress IP
/// or VPN node; per-slot isolation is enforced by independent device/container fingerprints.
pub fn validate_no_sibling_collision(
    _candidate: &SlotEnvironmentPassport,
    _sibling: Option<&SlotEnvironmentPassport>,
) -> Result<()> {
    Ok(())
}

/// Sibling slots (`A / B / C / D`) of the same AI product are permitted to share the same
/// egress IP or VPN node.
pub fn validate_no_siblings_collision(
    candidate: &SlotEnvironmentPassport,
    siblings: &[SlotEnvironmentPassport],
) -> Result<()> {
    for sib in siblings {
        validate_no_sibling_collision(candidate, Some(sib))?;
    }
    Ok(())
}

/// Evaluates whether the current live network & host environment satisfies the slot's
/// dedicated `SlotEnvironmentPassport` before allowing controlled Desktop or CLI launch.
pub fn evaluate_slot_passport(
    passport: &SlotEnvironmentPassport,
    obs: &LiveSlotObservation,
    sibling: Option<&SlotEnvironmentPassport>,
) -> SlotPassportVerdict {
    let slice: Vec<SlotEnvironmentPassport> = sibling.cloned().into_iter().collect();
    evaluate_slot_passport_with_siblings(passport, obs, &slice)
}

pub fn evaluate_slot_passport_with_siblings(
    passport: &SlotEnvironmentPassport,
    obs: &LiveSlotObservation,
    _siblings: &[SlotEnvironmentPassport],
) -> SlotPassportVerdict {
    if !passport.enabled {
        return SlotPassportVerdict {
            configured: false,
            passed: true,
            state: EnvironmentVerificationState::NotApplicable,
            ip_policy: passport.ip_policy.as_str().into(),
            subnet_note: None,
            blockers: Vec::new(),
            summary: "未启用槽位专属绑定（沿用全局环境设置）".into(),
        };
    }

    let mut blockers = Vec::new();
    let mut subnet_note: Option<String> = None;

    let live_ip = obs.egress_ip.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let live_cc = obs
        .egress_country
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    // 1. Country hard gate
    let expected_cc = passport.bound_country.trim().to_ascii_uppercase();
    if !expected_cc.is_empty() {
        match live_cc.as_deref() {
            None => blockers.push(SlotPassportBlocker {
                code: "slot_country_unconfirmed".into(),
                field: "country".into(),
                expected: expected_cc.clone(),
                observed: "未采样".into(),
                detail: format!("尚未确认当前出口国家是否为槽位 {} 绑定的 {expected_cc}。", passport.slot),
            }),
            Some(cc) if cc != expected_cc => blockers.push(SlotPassportBlocker {
                code: "slot_country_mismatch".into(),
                field: "country".into(),
                expected: expected_cc.clone(),
                observed: cc.to_owned(),
                detail: format!(
                    "槽位 {} 绑定出口国家为 {expected_cc}，但当前实测出口为 {cc}，请切换至该槽位专属节点。",
                    passport.slot
                ),
            }),
            _ => {}
        }
    }

    // 2.5 Hosting / datacenter / non-residential hard gate
    if obs.is_hosting {
        blockers.push(SlotPassportBlocker {
            code: "slot_hosting_forbidden".into(),
            field: "asn".into(),
            expected: "真实家庭宽带 (ISP)".into(),
            observed: obs
                .egress_asn
                .clone()
                .unwrap_or_else(|| "云机房/数据中心/代理".into()),
            detail: "宿主网络异常：当前出口命中云机房/数据中心/代理标记，不符合真实家庭宽带常驻轨迹"
                .into(),
        });
    }

    // 3. IP / City / ASN residential broadband gate
    match live_ip {
        None => {
            blockers.push(SlotPassportBlocker {
                code: "slot_ip_unconfirmed".into(),
                field: "egress_ip".into(),
                expected: passport.bound_ip.clone().unwrap_or_else(|| "有效公网 IP".into()),
                observed: "未采样".into(),
                detail: "尚未取得当前实测出口公网 IP，请先完成实时预检。".into(),
            });
        }
        Some(cur_ip) => match passport.ip_policy {
            SlotIpPolicy::ExactIp => {
                if let Some(exp_ip) = passport.bound_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    if cur_ip != exp_ip {
                        blockers.push(SlotPassportBlocker {
                            code: "slot_exact_ip_mismatch".into(),
                            field: "egress_ip".into(),
                            expected: exp_ip.to_owned(),
                            observed: cur_ip.to_owned(),
                            detail: format!(
                                "槽位 {} 启用静态精确锁 IP（预期 {exp_ip}），当前实测为 {cur_ip}。",
                                passport.slot
                            ),
                        });
                    } else {
                        subnet_note = Some("静态专属 IP 精确吻合".into());
                    }
                }
            }
            SlotIpPolicy::SameIspCity => {
                // Always verify ASN continuity (distinguish missing ASN `Unknown` vs mismatched ASN `Failed`, R40)
                if let Some(exp_asn) = normalize_asn(passport.bound_asn.as_deref()) {
                    match normalize_asn(obs.egress_asn.as_deref()) {
                        None => blockers.push(SlotPassportBlocker {
                            code: "slot_asn_unconfirmed".into(),
                            field: "asn".into(),
                            expected: exp_asn,
                            observed: "未采样".into(),
                            detail: format!(
                                "尚未取得当前出口运营商 ASN（槽位 {} 要求验证固定宽带运营商），请先完成实时预检。",
                                passport.slot
                            ),
                        }),
                        Some(cur_asn) if cur_asn != exp_asn => blockers.push(SlotPassportBlocker {
                            code: "slot_asn_changed".into(),
                            field: "asn".into(),
                            expected: exp_asn.clone(),
                            observed: cur_asn.clone(),
                            detail: format!(
                                "宽带运营商变化阻断：槽位 {} 绑定运营商为 {}，当前为 {}（真实家庭重拨不会跨运营商）。",
                                passport.slot, exp_asn, cur_asn
                            ),
                        }),
                        _ => {}
                    }
                }
                // Always verify canonical City continuity (never skip city verification!)
                let exp_canonical = canonical_city(
                    Some(passport.bound_country.as_str()),
                    passport.bound_region.as_deref(),
                    passport.bound_city.as_deref(),
                );
                let cur_canonical = canonical_city(
                    obs.egress_country.as_deref(),
                    obs.egress_region.as_deref(),
                    obs.egress_city.as_deref(),
                );
                if let Some(ref exp_city) = exp_canonical {
                    match cur_canonical.as_deref() {
                        None => blockers.push(SlotPassportBlocker {
                            code: "slot_city_unconfirmed".into(),
                            field: "city".into(),
                            expected: exp_city.clone(),
                            observed: "未采样".into(),
                            detail: format!(
                                "尚未读取到当前出口所属城市（槽位 {} 要求固定于「{exp_city}」），请先完成实时预检。",
                                passport.slot
                            ),
                        }),
                        Some(cur_city) if !cities_or_regions_compatible(passport, obs) => {
                            blockers.push(SlotPassportBlocker {
                                code: "slot_city_impossible_travel".into(),
                                field: "city".into(),
                                expected: exp_city.clone(),
                                observed: cur_city.to_owned(),
                                detail: format!(
                                    "跨城瞬移阻断：槽位 {} 固定城市为「{exp_city}」，当前出口位于「{cur_city}」，禁止跨城跳变启动！",
                                    passport.slot
                                ),
                            });
                        }
                        _ => {}
                    }
                }
                // Subnet proximity note when all real checks pass
                if blockers.is_empty() {
                    if passport.bound_ip.as_deref().map(str::trim) == Some(cur_ip) {
                        subnet_note = Some("同城同运营商 · IP 未变".into());
                    } else if let Some((c24, c16)) = ipv4_or_v6_prefixes(cur_ip) {
                        if passport.bound_cidr24.as_deref() == Some(c24.as_str()) {
                            subnet_note = Some(format!("同 /24 局端网段正常重拨（{c24}）"));
                        } else if passport.bound_cidr16.as_deref() == Some(c16.as_str()) {
                            subnet_note = Some(format!("同 /16 运营商大段正常重拨（{c16}）"));
                        } else {
                            subnet_note = Some("同城同运营商局端地址池正常重拨".into());
                        }
                    }
                }
            }
        },
    }

    // 4. VPN Mode & Bound Node verification
    if !passport.vpn_mode.is_empty() && !obs.vpn_mode.is_empty() && passport.vpn_mode != obs.vpn_mode {
        blockers.push(SlotPassportBlocker {
            code: "slot_vpn_mode_mismatch".into(),
            field: "vpn_mode".into(),
            expected: passport.vpn_mode.clone(),
            observed: obs.vpn_mode.clone(),
            detail: format!(
                "槽位 {} 绑定通道模式为「{}」，当前处于「{}」。",
                passport.slot,
                if passport.vpn_mode == "managed" { "独立内置 VPN" } else { "复用外部 VPN" },
                if obs.vpn_mode == "managed" { "独立内置 VPN" } else { "复用外部 VPN" }
            ),
        });
    } else if passport.vpn_mode == "managed" {
        if let Some(exp_id) = passport.bound_managed_node_id.as_deref().filter(|s| !s.is_empty()) {
            if obs.active_managed_node_id.as_deref() != Some(exp_id) {
                let exp_name = passport.bound_node_name.as_deref().unwrap_or(exp_id);
                let cur_name = obs.active_node_name.as_deref().unwrap_or("未选定");
                blockers.push(SlotPassportBlocker {
                    code: "slot_managed_node_mismatch".into(),
                    field: "vpn_node".into(),
                    expected: exp_name.to_owned(),
                    observed: cur_name.to_owned(),
                    detail: format!(
                        "槽位 {} 绑定内置节点「{exp_name}」，当前激活为「{cur_name}」。",
                        passport.slot
                    ),
                });
            }
        }
    } else if let Some(exp_node) = passport.bound_node_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(cur_node) = obs.active_node_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !cur_node.eq_ignore_ascii_case(exp_node) {
                blockers.push(SlotPassportBlocker {
                    code: "slot_external_node_mismatch".into(),
                    field: "vpn_node".into(),
                    expected: exp_node.to_owned(),
                    observed: cur_node.to_owned(),
                    detail: format!(
                        "槽位 {} 绑定外部 VPN 节点「{exp_node}」，当前节点为「{cur_node}」。",
                        passport.slot
                    ),
                });
            }
        }
    }

    // 5. Host System Timezone alignment
    let exp_tz = passport.bound_timezone.trim();
    if !exp_tz.is_empty() {
        let cur_tz = obs.system_timezone.as_deref().map(str::trim).unwrap_or("");
        if !cur_tz.is_empty() && cur_tz != exp_tz {
            blockers.push(SlotPassportBlocker {
                code: "slot_timezone_mismatch".into(),
                field: "timezone".into(),
                expected: exp_tz.to_owned(),
                observed: cur_tz.to_owned(),
                detail: format!(
                    "槽位 {} 要求本机系统时区为 {exp_tz}，当前系统时区为 {cur_tz}（请同步系统环境后再启动）。",
                    passport.slot
                ),
            });
        }
    }

    let passed = blockers.is_empty();
    let state = if passed {
        EnvironmentVerificationState::Passed
    } else if blockers.iter().all(|b| {
        matches!(
            b.code.as_str(),
            "slot_country_unconfirmed"
                | "slot_ip_unconfirmed"
                | "slot_city_unconfirmed"
                | "slot_asn_unconfirmed"
        )
    }) {
        EnvironmentVerificationState::Unknown
    } else {
        EnvironmentVerificationState::Failed
    };
    let summary = if passed {
        format!(
            "槽位 {} 专属环境核验通过（{} · {}）",
            passport.slot,
            expected_cc,
            subnet_note.as_deref().unwrap_or("节点与时区一致")
        )
    } else {
        blockers[0].detail.clone()
    };

    SlotPassportVerdict {
        configured: true,
        passed,
        state,
        ip_policy: passport.ip_policy.as_str().into(),
        subnet_note,
        blockers,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_jp_passport(slot: &str, policy: SlotIpPolicy) -> SlotEnvironmentPassport {
        SlotEnvironmentPassport {
            schema: 2,
            product: "claude".into(),
            slot: slot.into(),
            archive_id: Some(format!("arc-test-{slot}")),
            environment_mode: "dedicated".into(),
            environment_revision: 1,
            enabled: true,
            ip_policy: policy,
            bound_ip: Some("106.154.12.34".into()),
            bound_cidr24: Some("106.154.12.0/24".into()),
            bound_cidr16: Some("106.154.0.0/16".into()),
            bound_country: "JP".into(),
            bound_city: Some("Tokyo".into()),
            bound_region: Some("Tokyo".into()),
            bound_asn: Some("AS2516".into()),
            bound_isp: Some("KDDI CORPORATION".into()),
            bound_timezone: "Asia/Tokyo".into(),
            bound_locale: "en_JP".into(),
            vpn_mode: "external".into(),
            bound_node_name: Some("🇯🇵 日本家宽 01".into()),
            bound_managed_node_id: None,
            updated_at: 1_800_000_000.0,
        }
    }

    #[test]
    fn allows_sibling_slots_sharing_same_ip_and_same_node() {
        let slot_a = sample_jp_passport("A", SlotIpPolicy::ExactIp);
        let mut slot_b = sample_jp_passport("B", SlotIpPolicy::ExactIp);
        assert!(validate_no_sibling_collision(&slot_b, Some(&slot_a)).is_ok());
        assert!(validate_no_siblings_collision(&slot_b, std::slice::from_ref(&slot_a)).is_ok());

        let mut managed_a = slot_a.clone();
        managed_a.vpn_mode = "managed".into();
        managed_a.bound_managed_node_id = Some("node-jp-01".into());
        let mut managed_b = slot_b.clone();
        managed_b.vpn_mode = "managed".into();
        managed_b.bound_managed_node_id = Some("node-jp-01".into());
        assert!(validate_no_sibling_collision(&managed_b, Some(&managed_a)).is_ok());
        assert!(
            validate_no_siblings_collision(&managed_b, std::slice::from_ref(&managed_a)).is_ok()
        );

        let shared_obs = LiveSlotObservation {
            egress_ip: Some("106.154.12.34".into()),
            egress_country: Some("JP".into()),
            egress_city: Some("Tokyo".into()),
            egress_region: Some("Tokyo".into()),
            egress_asn: Some("AS2516".into()),
            is_hosting: false,
            system_timezone: Some("Asia/Tokyo".into()),
            system_locale: Some("en_JP".into()),
            vpn_mode: "external".into(),
            active_node_name: Some("🇯🇵 日本家宽 01".into()),
            active_managed_node_id: None,
        };
        let verdict_b = evaluate_slot_passport(&slot_b, &shared_obs, Some(&slot_a));
        assert!(
            verdict_b.passed && verdict_b.blockers.is_empty(),
            "sibling slot B must pass on the same trusted node and egress IP as slot A: {verdict_b:?}"
        );
        let verdict_multi = evaluate_slot_passport_with_siblings(
            &slot_b,
            &shared_obs,
            std::slice::from_ref(&slot_a),
        );
        assert!(verdict_multi.passed && verdict_multi.blockers.is_empty());

        // Self-slot bound IP mismatch still enforces slot B's own ExactIp rule
        slot_b.bound_ip = Some("64.120.8.9".into());
        let mismatch = evaluate_slot_passport_with_siblings(
            &slot_b,
            &shared_obs,
            std::slice::from_ref(&slot_a),
        );
        assert!(!mismatch.passed);
        assert_eq!(mismatch.blockers[0].code, "slot_exact_ip_mismatch");
    }

    #[test]
    fn same_isp_city_allows_kddi_tokyo_redial_but_blocks_osaka_travel_and_asn_jump() {
        let passport = sample_jp_passport("A", SlotIpPolicy::SameIspCity);
        let mut obs = LiveSlotObservation {
            egress_ip: Some("106.154.88.201".into()), // rotated within /16
            egress_country: Some("JP".into()),
            egress_city: Some("Tokyo-to".into()), // spelling variant normalized cleanly
            egress_region: Some("Tokyo".into()),
            egress_asn: Some("2516".into()),      // normalized to AS2516
            is_hosting: false,
            system_timezone: Some("Asia/Tokyo".into()),
            system_locale: Some("en_JP".into()),
            vpn_mode: "external".into(),
            active_node_name: Some("🇯🇵 日本家宽 01".into()),
            active_managed_node_id: None,
        };
        let ok = evaluate_slot_passport(&passport, &obs, None);
        assert!(ok.passed, "same ISP + Tokyo redial should pass: {ok:?}");
        assert!(ok.subnet_note.unwrap().contains("/16"));

        // Impossible travel: Tokyo -> Osaka on same ISP MUST block!
        obs.egress_city = Some("Osaka".into());
        obs.egress_region = Some("Osaka".into());
        let osaka = evaluate_slot_passport(&passport, &obs, None);
        assert!(!osaka.passed);
        assert_eq!(osaka.blockers[0].code, "slot_city_impossible_travel");

        // ISP jump: KDDI AS2516 -> AWS AS16509 in Tokyo MUST block!
        obs.egress_city = Some("Tokyo".into());
        obs.egress_region = Some("Tokyo".into());
        obs.egress_asn = Some("AS16509".into());
        let aws = evaluate_slot_passport(&passport, &obs, None);
        assert!(!aws.passed);
        assert_eq!(aws.blockers[0].code, "slot_asn_changed");

        // ExactIp policy blocks even same-city redial until explicitly re-bound
        let strict = sample_jp_passport("A", SlotIpPolicy::ExactIp);
        obs.egress_asn = Some("AS2516".into());
        let strict_res = evaluate_slot_passport(&strict, &obs, None);
        assert!(!strict_res.passed);
        assert_eq!(strict_res.blockers[0].code, "slot_exact_ip_mismatch");

        // Hosting / datacenter flag blocks even when IP, city, and ASN match
        obs.egress_ip = Some("106.154.12.34".into());
        obs.is_hosting = true;
        let hosting_res = evaluate_slot_passport(&strict, &obs, None);
        assert!(!hosting_res.passed);
        assert_eq!(hosting_res.blockers[0].code, "slot_hosting_forbidden");
        assert_eq!(hosting_res.blockers[0].field, "asn");
    }

    #[test]
    fn canonical_city_normalizes_hatsudai_ward_to_tokyo_and_enforces_real_verification() {
        assert_eq!(
            canonical_city(Some("JP"), Some("Tokyo"), Some("Hatsudai")).as_deref(),
            Some("Tokyo")
        );
        assert_eq!(
            canonical_city(Some("JP"), None, Some("Hatsudai")).as_deref(),
            Some("Tokyo")
        );
        assert_eq!(
            canonical_city(Some("KR"), Some("Seoul"), Some("Gangnam-gu")).as_deref(),
            Some("Seoul")
        );
        assert_eq!(
            canonical_city(Some("TW"), Some("Taipei"), Some("Da'an")).as_deref(),
            Some("Taipei")
        );
        assert_eq!(
            canonical_city(Some("SG"), Some("Central Singapore"), Some("Queenstown")).as_deref(),
            Some("Singapore")
        );
        assert_eq!(
            canonical_city(Some("US"), Some("California"), Some("Los Angeles")).as_deref(),
            Some("Los Angeles")
        );

        let mut passport = sample_jp_passport("A", SlotIpPolicy::SameIspCity);
        passport.bound_ip = Some("222.10.88.38".into());
        passport.bound_cidr24 = Some("222.10.88.0/24".into());
        passport.bound_cidr16 = Some("222.10.0.0/16".into());
        passport.bound_city = Some("Hatsudai".into());
        passport.bound_region = None;

        let same_ip_obs = LiveSlotObservation {
            egress_ip: Some("222.10.88.38".into()),
            egress_country: Some("JP".into()),
            egress_city: Some("Tokyo".into()),
            egress_region: Some("Tokyo".into()),
            egress_asn: Some("AS2516".into()),
            is_hosting: false,
            system_timezone: Some("Asia/Tokyo".into()),
            system_locale: Some("en_JP".into()),
            vpn_mode: "external".into(),
            active_node_name: Some("🇯🇵 日本家宽 01".into()),
            active_managed_node_id: None,
        };
        let same_ip_verdict = evaluate_slot_passport(&passport, &same_ip_obs, None);
        assert!(
            same_ip_verdict.passed,
            "Hatsudai normalized to Tokyo with matching AS2516 must pass: {same_ip_verdict:?}"
        );
        assert_eq!(
            same_ip_verdict.subnet_note.as_deref(),
            Some("同城同运营商 · IP 未变")
        );

        // Missing ASN or missing City MUST NOT silently pass even when IP matches!
        let mut missing_city_obs = same_ip_obs.clone();
        missing_city_obs.egress_city = None;
        missing_city_obs.egress_region = None;
        let missing_city = evaluate_slot_passport(&passport, &missing_city_obs, None);
        assert!(!missing_city.passed);
        assert_eq!(missing_city.blockers[0].code, "slot_city_unconfirmed");

        let mut asn_mismatch_obs = same_ip_obs.clone();
        asn_mismatch_obs.egress_asn = Some("AS16509".into());
        let asn_mismatch = evaluate_slot_passport(&passport, &asn_mismatch_obs, None);
        assert!(!asn_mismatch.passed);
        assert_eq!(asn_mismatch.blockers[0].code, "slot_asn_changed");

        // Even if IP string were identical, cross-city observation (`Osaka`) MUST block!
        let mut same_ip_osaka = same_ip_obs.clone();
        same_ip_osaka.egress_city = Some("Osaka".into());
        same_ip_osaka.egress_region = Some("Osaka".into());
        let osaka_same_ip = evaluate_slot_passport(&passport, &same_ip_osaka, None);
        assert!(!osaka_same_ip.passed);
        assert_eq!(osaka_same_ip.blockers[0].code, "slot_city_impossible_travel");

        // Redialed IP `222.10.91.12` within Tokyo AS2516 passes cleanly
        passport.bound_region = Some("Tokyo".into());
        let redial_obs = LiveSlotObservation {
            egress_ip: Some("222.10.91.12".into()),
            egress_country: Some("JP".into()),
            egress_city: Some("Tokyo".into()),
            egress_region: None,
            egress_asn: Some("AS2516".into()),
            is_hosting: false,
            system_timezone: Some("Asia/Tokyo".into()),
            system_locale: Some("en_JP".into()),
            vpn_mode: "external".into(),
            active_node_name: Some("🇯🇵 日本家宽 01".into()),
            active_managed_node_id: None,
        };
        let redial_verdict = evaluate_slot_passport(&passport, &redial_obs, None);
        assert!(redial_verdict.passed);
        assert!(redial_verdict.subnet_note.unwrap().contains("/16"));

        // Reverse direction (`bound_city = "Tokyo"` vs `obs = Hatsudai, region = Tokyo`) passes!
        let mut reverse_passport = passport.clone();
        reverse_passport.bound_city = Some("Tokyo".into());
        reverse_passport.bound_region = None;
        let mut reverse_obs = redial_obs.clone();
        reverse_obs.egress_city = Some("Hatsudai".into());
        reverse_obs.egress_region = Some("Tokyo".into());
        assert!(evaluate_slot_passport(&reverse_passport, &reverse_obs, None).passed);

        // Real cross-city jump (`Los Angeles` -> `New York`) MUST block!
        let mut us_passport = passport.clone();
        us_passport.bound_country = "US".into();
        us_passport.bound_city = Some("Los Angeles".into());
        us_passport.bound_region = Some("California".into());
        us_passport.bound_asn = Some("AS7922".into());
        us_passport.bound_timezone = "America/Los_Angeles".into();
        let ny_obs = LiveSlotObservation {
            egress_ip: Some("73.15.22.99".into()),
            egress_country: Some("US".into()),
            egress_city: Some("New York".into()),
            egress_region: Some("New York".into()),
            egress_asn: Some("AS7922".into()),
            is_hosting: false,
            system_timezone: Some("America/Los_Angeles".into()),
            system_locale: Some("en_US".into()),
            vpn_mode: "external".into(),
            active_node_name: Some("🇯🇵 日本家宽 01".into()),
            active_managed_node_id: None,
        };
        let ny_verdict = evaluate_slot_passport(&us_passport, &ny_obs, None);
        assert!(!ny_verdict.passed);
        assert_eq!(ny_verdict.blockers[0].code, "slot_city_impossible_travel");
    }
}

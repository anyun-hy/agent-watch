//! Pure per-slot IP, ISP/ASN, city, VPN node, and system environment binding rules
//! (`SlotEnvironmentPassport`), enforcing:
//! 1. Cross-slot IP & VPN-node non-collision (Slot A and Slot B cannot share an egress IP or node).
//! 2. Two residential anti-ban IP verification policies:
//!    - `ExactIp`: Static residential / dedicated IP — requires bit-for-bit IP match.
//!    - `SameIspCity`: True dynamic home broadband reconnect — permits router redial IP changes
//!      (annotating `/24` or `/16` subnet continuity) ONLY when Country + City + ISP ASN all match,
//!      strictly blocking impossible travel (e.g. Tokyo -> Osaka) and ASN jumps (e.g. KDDI -> datacenter).

use crate::error::{CoreError, Result};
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotEnvironmentPassport {
    pub schema: u32,
    pub product: String,
    pub slot: String,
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
        "-ku",
        "-fu",
        " city",
        " prefecture",
        " metropolis",
        " ward",
        "都",
        "市",
        "府",
        "県",
        "县",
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

/// Checks whether bound and observed city/region pairs belong to the same city or
/// metropolitan region (e.g. ward `Hatsudai` within prefecture `Tokyo` vs `Tokyo`),
/// while strictly rejecting real cross-city jumps (`Tokyo` -> `Osaka`, `Los Angeles` -> `New York`).
pub fn geo_locations_compatible(
    bound_city: Option<&str>,
    bound_region: Option<&str>,
    obs_city: Option<&str>,
    obs_region: Option<&str>,
) -> bool {
    let bc = normalize_city_key(bound_city);
    let br = normalize_city_key(bound_region);
    if bc.is_none() && br.is_none() {
        return true;
    }
    let oc = normalize_city_key(obs_city);
    let or = normalize_city_key(obs_region);

    if let (Some(c1), Some(c2)) = (bc.as_deref(), oc.as_deref()) {
        if c1 == c2 {
            return true;
        }
    }
    if let (Some(r1), Some(r2)) = (br.as_deref(), or.as_deref()) {
        if r1 == r2 {
            return true;
        }
    }
    if let (Some(c2), Some(r1)) = (oc.as_deref(), br.as_deref()) {
        if c2 == r1 {
            return true;
        }
    }
    if let (Some(r2), Some(c1)) = (or.as_deref(), bc.as_deref()) {
        if r2 == c1 {
            return true;
        }
    }
    false
}

pub fn cities_or_regions_compatible(
    passport: &SlotEnvironmentPassport,
    obs: &LiveSlotObservation,
) -> bool {
    geo_locations_compatible(
        passport.bound_city.as_deref(),
        passport.bound_region.as_deref(),
        obs.egress_city.as_deref(),
        obs.egress_region.as_deref(),
    )
}

/// Rejects binding a slot to the same public IP or same VPN node already bound to the
/// sibling slot (`A` vs `B`) of the same AI product.
pub fn validate_no_sibling_collision(
    candidate: &SlotEnvironmentPassport,
    sibling: Option<&SlotEnvironmentPassport>,
) -> Result<()> {
    if !candidate.enabled {
        return Ok(());
    }
    let Some(other) = sibling.filter(|s| s.enabled && s.slot != candidate.slot) else {
        return Ok(());
    };
    if let (Some(a), Some(b)) = (
        candidate.bound_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        other.bound_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        if a == b {
            return Err(CoreError::new(
                "slot_ip_collision",
                &format!(
                    "防串号拦截：当前出口 IP（{a}）已绑定给槽位 {}！禁止两个账号槽位共用同一出口 IP，请先切换另一条 VPN 节点再绑定槽位 {}。",
                    other.slot, candidate.slot
                ),
            ));
        }
    }
    if candidate.vpn_mode == "managed" && other.vpn_mode == "managed" {
        if let (Some(na), Some(nb)) = (
            candidate.bound_managed_node_id.as_deref().filter(|s| !s.is_empty()),
            other.bound_managed_node_id.as_deref().filter(|s| !s.is_empty()),
        ) {
            if na == nb {
                return Err(CoreError::new(
                    "slot_node_collision",
                    &format!(
                        "防串号拦截：该内置 VPN 节点已绑定给槽位 {}！请为槽位 {} 选择另一条独立节点。",
                        other.slot, candidate.slot
                    ),
                ));
            }
        }
    } else if candidate.vpn_mode == "external" && other.vpn_mode == "external" {
        if let (Some(na), Some(nb)) = (
            candidate.bound_node_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            other.bound_node_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ) {
            if na.eq_ignore_ascii_case(nb) {
                return Err(CoreError::new(
                    "slot_node_collision",
                    &format!(
                        "防串号拦截：外部 VPN 节点「{na}」已绑定给槽位 {}！请先切换至另一条节点再绑定槽位 {}。",
                        other.slot, candidate.slot
                    ),
                ));
            }
        }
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
    if !passport.enabled {
        return SlotPassportVerdict {
            configured: false,
            passed: true,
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

    // 1. Sibling IP anti-collision hard gate
    if let (Some(cur_ip), Some(other)) = (live_ip, sibling.filter(|s| s.enabled && s.slot != passport.slot)) {
        if other.bound_ip.as_deref().map(str::trim) == Some(cur_ip) {
            blockers.push(SlotPassportBlocker {
                code: "sibling_slot_ip_active".into(),
                field: "egress_ip".into(),
                expected: passport.bound_ip.clone().unwrap_or_else(|| format!("非槽位 {} 的独立 IP", other.slot)),
                observed: cur_ip.to_owned(),
                detail: format!(
                    "当前实测出口 IP（{cur_ip}）属于槽位 {} 的专属 IP！您尚未切换 VPN 节点，已锁死启动以防串号关联。",
                    other.slot
                ),
            });
        }
    }

    // 2. Country hard gate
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
                let country_matched =
                    expected_cc.is_empty() || live_cc.as_deref() == Some(expected_cc.as_str());
                let same_ip_fast_pass = passport.bound_ip.as_deref().map(str::trim) == Some(cur_ip)
                    && country_matched
                    && !obs.is_hosting;

                if same_ip_fast_pass {
                    // Same-IP Identity Fast-Pass: public IP has not changed, country matches,
                    // and exit is non-hosting. Enforce ASN only when both ASNs are known and
                    // differ; never fail city on GeoIP ward-vs-city string variance.
                    if let (Some(exp_asn), Some(cur_asn)) = (
                        normalize_asn(passport.bound_asn.as_deref()),
                        normalize_asn(obs.egress_asn.as_deref()),
                    ) {
                        if cur_asn != exp_asn {
                            blockers.push(SlotPassportBlocker {
                                code: "slot_asn_changed".into(),
                                field: "asn".into(),
                                expected: exp_asn.clone(),
                                observed: cur_asn.clone(),
                                detail: format!(
                                    "宽带运营商变化阻断：槽位 {} 绑定运营商为 {}，当前为 {}（真实家庭重拨不会跨运营商）。",
                                    passport.slot, exp_asn, cur_asn
                                ),
                            });
                        }
                    }
                    if blockers.is_empty() {
                        subnet_note = Some("同城同运营商 · IP 未变".into());
                    }
                } else {
                    // Check ASN continuity (strictly forbid ISP / datacenter jumps)
                    if let Some(exp_asn) = normalize_asn(passport.bound_asn.as_deref()) {
                        let cur_asn = normalize_asn(obs.egress_asn.as_deref());
                        if cur_asn.as_deref() != Some(exp_asn.as_str()) {
                            blockers.push(SlotPassportBlocker {
                                code: "slot_asn_changed".into(),
                                field: "asn".into(),
                                expected: exp_asn.clone(),
                                observed: cur_asn.clone().unwrap_or_else(|| "未识别 ASN".into()),
                                detail: format!(
                                    "宽带运营商变化阻断：槽位 {} 绑定运营商为 {}，当前为 {}（真实家庭重拨不会跨运营商）。",
                                    passport.slot,
                                    exp_asn,
                                    cur_asn.unwrap_or_else(|| "未识别".into())
                                ),
                            });
                        }
                    }
                    // Check City / Region continuity (strictly forbid impossible travel, e.g. Tokyo -> Osaka)
                    if !cities_or_regions_compatible(passport, obs) {
                        let exp_display = passport
                            .bound_city
                            .as_deref()
                            .or(passport.bound_region.as_deref())
                            .unwrap_or("");
                        let cur_display = obs
                            .egress_city
                            .as_deref()
                            .or(obs.egress_region.as_deref())
                            .unwrap_or("未识别城市");
                        blockers.push(SlotPassportBlocker {
                            code: "slot_city_impossible_travel".into(),
                            field: "city".into(),
                            expected: exp_display.to_owned(),
                            observed: cur_display.to_owned(),
                            detail: format!(
                                "跨城瞬移阻断：槽位 {} 固定城市为「{exp_display}」，当前出口位于「{cur_display}」，禁止跨城跳变启动！",
                                passport.slot
                            ),
                        });
                    }
                    // Subnet proximity note when IP rotated cleanly within same ISP + City/Metro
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
            schema: 1,
            product: "claude".into(),
            slot: slot.into(),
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
    fn rejects_sibling_slot_sharing_same_ip_or_same_node() {
        let slot_a = sample_jp_passport("A", SlotIpPolicy::ExactIp);
        let mut slot_b = sample_jp_passport("B", SlotIpPolicy::ExactIp);
        assert_eq!(
            validate_no_sibling_collision(&slot_b, Some(&slot_a))
                .unwrap_err()
                .code,
            "slot_ip_collision"
        );
        slot_b.bound_ip = Some("64.120.8.9".into());
        assert_eq!(
            validate_no_sibling_collision(&slot_b, Some(&slot_a))
                .unwrap_err()
                .code,
            "slot_node_collision"
        );
        slot_b.bound_node_name = Some("🇺🇸 美国原生 02".into());
        slot_b.bound_country = "US".into();
        slot_b.bound_timezone = "America/Los_Angeles".into();
        assert!(validate_no_sibling_collision(&slot_b, Some(&slot_a)).is_ok());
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
    fn hatsudai_ward_vs_tokyo_same_ip_fast_pass_and_metro_redial_pass_while_cross_city_blocks() {
        // (a) Unchanged IP `222.10.88.38` with legacy `bound_city = "Hatsudai"` (`bound_region = None`)
        // and `obs.egress_city = "Tokyo"` MUST pass via Same-IP Identity Fast-Pass!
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
            egress_region: None,
            egress_asn: None, // even when ASN was not re-sampled on lightweight preflight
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
            "unchanged IP 222.10.88.38 must pass despite Hatsudai vs Tokyo: {same_ip_verdict:?}"
        );
        assert_eq!(
            same_ip_verdict.subnet_note.as_deref(),
            Some("同城同运营商 · IP 未变")
        );

        // If both ASNs are known on same IP and actually differ, ASN check still blocks!
        let mut asn_mismatch_obs = same_ip_obs.clone();
        asn_mismatch_obs.egress_asn = Some("AS16509".into());
        let asn_mismatch = evaluate_slot_passport(&passport, &asn_mismatch_obs, None);
        assert!(!asn_mismatch.passed);
        assert_eq!(asn_mismatch.blockers[0].code, "slot_asn_changed");

        // (b) Redialed IP `222.10.91.12` with `bound_city = "Hatsudai", bound_region = "Tokyo", bound_asn = "AS2516"`
        // and `obs = Tokyo / AS2516` MUST pass via Metro / Region Co-Verification!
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
        assert!(
            redial_verdict.passed,
            "redialed IP 222.10.91.12 within Tokyo AS2516 must pass: {redial_verdict:?}"
        );
        assert!(redial_verdict.subnet_note.unwrap().contains("/16"));

        // Reverse direction (`bound_city = "Tokyo"` vs `obs = Hatsudai, region = Tokyo`) also passes!
        let mut reverse_passport = passport.clone();
        reverse_passport.bound_city = Some("Tokyo".into());
        reverse_passport.bound_region = None;
        let mut reverse_obs = redial_obs.clone();
        reverse_obs.egress_city = Some("Hatsudai".into());
        reverse_obs.egress_region = Some("Tokyo".into());
        assert!(evaluate_slot_passport(&reverse_passport, &reverse_obs, None).passed);

        // (c) Real cross-city jump (`Tokyo` -> `Osaka` on same `AS2516`, or `Los Angeles` -> `New York`) MUST block!
        let mut osaka_obs = redial_obs.clone();
        osaka_obs.egress_city = Some("Osaka".into());
        osaka_obs.egress_region = Some("Osaka".into());
        let osaka_verdict = evaluate_slot_passport(&passport, &osaka_obs, None);
        assert!(!osaka_verdict.passed);
        assert_eq!(osaka_verdict.blockers[0].code, "slot_city_impossible_travel");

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

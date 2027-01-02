//! Complete shared preflight policy. Inputs are measured facts, never saved targets.
use crate::{
    config::Config,
    error::{CoreError, Result},
    json_value::truthy,
    network::public_unicast,
    observation::LOCAL_FIELDS,
    presentation::{self as p, text},
    region::{self, ZoneCatalog},
    risk,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const CHECKS: [(&str, &str); 18] = [
    ("desktop_compatibility", "桌面启动兼容性"),
    ("proxy", "代理内核"),
    ("tun", "TUN 网卡"),
    ("egress", "出口国家"),
    ("ip_history", "IP 一致性"),
    ("timezone", "时区"),
    ("locale", "地区与日期格式"),
    ("location", "系统地理定位"),
    ("browser_location", "浏览器定位服务"),
    ("ipv6", "IPv6 策略"),
    ("dns", "DNS"),
    ("stun", "UDP/STUN 出口"),
    ("guard", "保护后台"),
    ("routing", "代理规则覆盖"),
    ("language", "系统语言"),
    ("asn", "ASN 属性"),
    ("reachability", "Claude 服务"),
    ("chatgpt_reachability", "ChatGPT 服务"),
];
pub struct AuditInput<'a> {
    pub config: &'a Config,
    pub local: &'a Value,
    pub online: &'a Value,
    pub history: &'a [Value],
    pub zones: &'a ZoneCatalog,
    pub policy: &'a str,
    pub now: f64,
    pub confirmed_ip: Option<&'a str>,
}
fn row(id: &str, state: &str, detail: impl Into<String>, required: bool, scope: &str) -> Value {
    let name = CHECKS.iter().find(|v| v.0 == id).map(|v| v.1).unwrap_or(id);
    let state = if matches!(state, "ok" | "fail" | "warn" | "unknown") {
        state
    } else {
        "unknown"
    };
    json!({"id":id,"name":name,"state":state,"detail":detail.into(),"required":required,"scope":scope})
}
pub fn preferred_language(v: &Value) -> Option<String> {
    let value = v.as_str()?.trim();
    let value = if value.starts_with('(') && value.ends_with(')') {
        &value[1..value.len() - 1]
    } else {
        value
    };
    let items: Vec<_> = value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('"'))
        .collect();
    let valid = |s: &&str| {
        let parts: Vec<_> = s.split(['-', '_']).collect();
        (2..=3).contains(&parts[0].len())
            && parts[0].bytes().all(|v| v.is_ascii_alphabetic())
            && parts.iter().skip(1).all(|s| {
                !s.is_empty() && s.len() <= 8 && s.bytes().all(|v| v.is_ascii_alphanumeric())
            })
    };
    if items.is_empty() || !items.iter().all(valid) {
        None
    } else {
        Some(items[0].into())
    }
}

/// Only the child environment changes. App-owned overrides must agree with
/// the same measured loopback endpoint; no values or credentials are echoed.
pub fn cli_proxy_state(proxy: Option<&str>, overrides: &[Value]) -> Value {
    let Some(proxy) = proxy.filter(|p| crate::config::valid_loopback_proxy(p)) else {
        return json!({"state":"unknown","detail":"尚未识别支持CLI的已验证本地HTTP入口"});
    };
    let expected = url::Url::parse(proxy).ok();
    for settings in overrides {
        let Some(settings) = settings.as_object() else {
            return json!({"state":"unknown","detail":"CLI代理设置格式无法核实"});
        };
        for (key, value) in settings {
            let Some(value) = value.as_str() else {
                return json!({"state":"unknown","detail":"CLI代理设置类型无法核实"});
            };
            if value.is_empty() {
                continue;
            }
            if matches!(key.as_str(), "NO_PROXY" | "no_proxy") {
                if value
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .any(|v| !v.is_empty() && !matches!(v, "localhost" | "127.0.0.1" | "::1"))
                {
                    return json!({"state":"unknown","detail":"CLI设置含无法核实的代理绕过项"});
                }
            } else {
                let matches = url::Url::parse(value)
                    .ok()
                    .zip(expected.as_ref())
                    .is_some_and(|(u, e)| {
                        u.scheme() == "http"
                            && u.username().is_empty()
                            && u.password().is_none()
                            && matches!(u.path(), "" | "/")
                            && u.query().is_none()
                            && u.fragment().is_none()
                            && u.port() == e.port()
                            && (u.host_str() == e.host_str()
                                || u.host_str() == Some("localhost")
                                    && e.host_str() == Some("127.0.0.1"))
                    });
                if !matches {
                    return json!({"state":"fail","detail":"CLI自身代理覆盖与已验证入口不一致"});
                }
            }
        }
    }
    json!({"state":"ok","detail":"仅为新子进程使用已验证入口；实际流量仍按进程绑定证据判定"})
}

/// A scope changes collection and presentation, never the row policy or the
/// authority of a launch. Partial views deliberately contain no `ready` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Full,
    Proxy,
    Dns,
}
impl Scope {
    pub fn ids(self) -> &'static [&'static str] {
        match self {
            Self::Full => &[],
            Self::Proxy => &["proxy", "tun", "routing"],
            Self::Dns => &["dns"],
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Proxy => "proxy",
            Self::Dns => "dns",
        }
    }
}
pub fn project(scope: Scope, audit: Value, evidence: Value) -> Result<Value> {
    if scope == Scope::Full {
        return Ok(audit);
    }
    let rows = audit["rows"]
        .as_array()
        .ok_or_else(|| CoreError::new("invalid_audit", "检测回执缺少标准项目"))?
        .iter()
        .filter(|row| scope.ids().contains(&text(row, "id")))
        .cloned()
        .collect::<Vec<_>>();
    let state = if rows.iter().any(|r| r["state"] == "fail") {
        "fail"
    } else if rows.len() != scope.ids().len()
        || rows
            .iter()
            .any(|r| !matches!(text(r, "state"), "ok" | "warn"))
    {
        "unknown"
    } else if rows.iter().any(|r| r["state"] == "warn") {
        "warn"
    } else {
        "ok"
    };
    let mut result = json!({"schema":1,"scope":scope.name(),"purpose":"scoped_detection","state":state,
        "grants_launch_permission":false,"rows":rows,"evidence":evidence});
    for key in [
        "observed_at",
        "expires_at",
        "context_id",
        "observation_id",
        "policy",
        "context_transition",
        "network_identity",
    ] {
        if let Some(value) = audit.get(key) {
            result[key] = value.clone();
        }
    }
    Ok(result)
}
pub fn apply_risks(rows: &mut [Value], facts: &Value) {
    let require_stun = rows
        .iter()
        .find(|v| v["id"] == "stun")
        .is_some_and(|v| v["required"] == true);
    let require_residential_asn = rows
        .iter()
        .find(|v| v["id"] == "asn")
        .is_some_and(|v| v["required"] == true);
    apply_risks_with_policy(rows, facts, require_stun, require_residential_asn);
}

fn apply_risks_with_policy(
    rows: &mut [Value],
    facts: &Value,
    require_stun: bool,
    require_residential_asn: bool,
) {
    let is_cn_egress = text(&facts["measured"], "country").eq_ignore_ascii_case("CN")
        || facts["risks"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|r| text(r, "id") == "cn_egress");
    for risk in facts["risks"].as_array().into_iter().flatten() {
        let id = match text(risk, "source") {
            "dns" => "dns",
            "asn" => "asn",
            "webrtc" => "stun",
            _ => "egress",
        };
        if let Some(row) = rows.iter_mut().find(|v| v["id"] == id) {
            row["detail"] = risk["reason"].clone();
            match id {
                "dns" => {
                    // The dns row's required flag is owned by the require_dns config:
                    // an absolute probe verdict stays visible as fail without gating.
                    row["state"] = json!("fail");
                }
                "stun" => {
                    // Route WebRTC leak findings to `stun` instead of hijacking `guard` (Gate ②);
                    // gate launch only when `require_stun` is enabled.
                    if require_stun {
                        row["state"] = json!("fail");
                        row["required"] = json!(true);
                    } else {
                        if row["state"] != "fail" {
                            row["state"] = json!("warn");
                        }
                        row["required"] = json!(false);
                    }
                }
                "asn" => {
                    // CN egress stays hard-blocked via `egress`; overseas ASN registration hints
                    // warn by default and hard-block only when `require_residential_asn` is enabled.
                    if is_cn_egress || require_residential_asn {
                        row["state"] = json!("fail");
                        row["required"] = json!(true);
                    } else {
                        row["state"] = json!("warn");
                        row["required"] = json!(false);
                    }
                }
                _ => {
                    row["state"] = json!("fail");
                    row["required"] = json!(true);
                }
            }
        }
    }
}

fn config_locale_check(local: &Value, cfg_locale: &str, country: &str) -> &'static str {
    let cfg_locale = cfg_locale.trim();
    if cfg_locale.is_empty() {
        return "unknown";
    }
    let expected_region_stub = format!("en_{}", country.trim().to_ascii_uppercase());
    if !region::locale_region_matches(cfg_locale, &expected_region_stub) {
        return "fail";
    }
    let direct = region::locale_check(local, Some(cfg_locale));
    if direct == "ok" || direct == "fail" {
        return direct;
    }
    let Some(actual) = local
        .get("locale")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
    else {
        return "unknown";
    };
    if !region::locale_region_matches(actual, cfg_locale) {
        return "fail";
    }
    let Some(date) = local.get("date_format").filter(|v| v.is_object()) else {
        return "unknown";
    };
    if date.get("state").and_then(Value::as_str) != Some("available")
        || date.get("configured_locale") != local.get("locale")
    {
        return "unknown";
    }
    if date.get("has_custom_formats") == Some(&json!(true)) {
        return "fail";
    }
    let Some(actual_patterns) = date.get("patterns").and_then(Value::as_object) else {
        return "unknown";
    };
    if ["short", "medium", "long"].iter().any(|style| {
        actual_patterns
            .get(*style)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    }) {
        return "unknown";
    }
    "ok"
}
pub fn evaluate(input: AuditInput<'_>, stamp: impl Fn(f64) -> String) -> Result<Value> {
    evaluate_target(input, crate::processes::LaunchTarget::ClaudeDesktop, stamp)
}
pub fn evaluate_target(
    input: AuditInput<'_>,
    target: crate::processes::LaunchTarget,
    stamp: impl Fn(f64) -> String,
) -> Result<Value> {
    let AuditInput {
        config,
        local,
        online,
        history,
        zones,
        policy,
        now,
        confirmed_ip,
    } = input;
    if !now.is_finite() || !local.is_object() || !online.is_object() {
        return Err(CoreError::new(
            "invalid_audit_input",
            "预检时钟或采样对象无效",
        ));
    }
    let mut rows = Vec::with_capacity(14);
    let mode = text(local, "mode");
    let proxy_detail = if !text(local, "proxy_detail").is_empty() {
        text(local, "proxy_detail").into()
    } else if !mode.is_empty() {
        format!("已识别 {mode}")
    } else {
        "代理未运行、身份不完整或多个候选需明确选择".into()
    };
    rows.push(row(
        "proxy",
        text(local, "proxy"),
        proxy_detail,
        true,
        "本机环境",
    ));
    let managed_vpn_mode = mode == "managed-vpn"
        || config.effective_vpn_source_mode() == crate::vpn_profile::VpnSourceMode::Managed;
    let managed_relay_via_host = config.managed_relays_via_host_vpn()
        || local["network_identity"]["relay_via_host_vpn"] == true;
    let (tun_state, tun_detail, tun_required) = if managed_vpn_mode && managed_relay_via_host {
        let relay_target = local["network_identity"]["host_relay_target"]
            .as_str()
            .filter(|s| !s.is_empty());
        if text(local, "tun") == "ok" && text(local, "proxy") == "ok" {
            let summary = match relay_target {
                Some(t) => format!("借道本机前置隧道已就绪（{t}）"),
                None => "借道本机前置隧道已就绪".to_string(),
            };
            ("ok", summary, true)
        } else if text(local, "tun") == "fail" {
            (
                "fail",
                "已开启「借道本机前置隧道」，但外部前置 VPN 未启动（无本地代理隧道或 TUN 网卡）".to_string(),
                true,
            )
        } else {
            (
                "unknown",
                "正在核验外部前置 VPN 隧道与内置节点连通状态".to_string(),
                true,
            )
        }
    } else if managed_vpn_mode {
        if text(local, "tun") == "ok" && text(local, "proxy") == "ok" {
            (
                "ok",
                "独立内置 VPN 原生 Root TUN 虚拟网卡已就绪（内核 PF 双锚点护航）".to_string(),
                true,
            )
        } else if text(local, "tun") == "fail" {
            (
                "fail",
                "独立内置 VPN 原生 Root TUN 尚未就绪或与外部 TUN 冲突".to_string(),
                true,
            )
        } else {
            (
                "unknown",
                "正在核验独立内置 VPN 原生 Root TUN 虚拟网卡与出口连通状态".to_string(),
                true,
            )
        }
    } else {
        (
            text(local, "tun"),
            "接口与代理状态核对；不构成逐包出站保证".to_string(),
            true,
        )
    };
    rows.push(row(
        "tun",
        tun_state,
        &tun_detail,
        tun_required,
        "本机环境",
    ));
    let measured = region::reference(&online["trace"], &online["geo"], zones);
    let mut automatic = risk::extract_risks(online, &measured);
    automatic["measured"] = measured.clone();
    let address = online["trace"]["ip"]
        .as_str()
        .and_then(public_unicast)
        .unwrap_or_default();
    let country = text(&measured, "country");
    let risks: Vec<_> = automatic["risks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| matches!(text(v, "id"), "cn_egress" | "egress_conflict"))
        .collect();
    if !risks.is_empty() {
        rows.push(row(
            "egress",
            "fail",
            format!(
                "{}；{}",
                if address.is_empty() {
                    "未取得 IP"
                } else {
                    &address
                },
                risks
                    .iter()
                    .map(|v| text(v, "reason"))
                    .collect::<Vec<_>>()
                    .join("；")
            ),
            true,
            "诊断请求",
        ));
    } else if !truthy(&measured) {
        rows.push(row(
            "egress",
            "unknown",
            "本轮出口/国家未能交叉确认",
            true,
            "诊断请求",
        ));
    } else if !config.country.trim().is_empty()
        && !country.is_empty()
        && !country.eq_ignore_ascii_case(config.country.trim())
    {
        rows.push(row(
            "egress",
            "fail",
            format!(
                "跨国偏移阻断：常驻国预期 {}，当前实测 {}",
                config.country.trim().to_ascii_uppercase(),
                country
            ),
            true,
            "诊断请求",
        ));
    } else {
        rows.push(row(
            "egress",
            "ok",
            format!("{address} / {country}"),
            true,
            "诊断请求",
        ));
    }
    let history: Vec<_> = history
        .iter()
        .filter(|v| {
            v.is_object()
                && p::number(&v["time"]).is_some_and(|t| (0.0..=172800.0).contains(&(now - t)))
        })
        .collect();
    let mut addresses: BTreeSet<_> = history
        .iter()
        .filter_map(|v| v["ip"].as_str().and_then(public_unicast))
        .collect();
    let mut recent_2h_ips: BTreeSet<_> = history
        .iter()
        .filter(|v| p::number(&v["time"]).is_some_and(|t| (0.0..=7200.0).contains(&(now - t))))
        .filter_map(|v| v["ip"].as_str().and_then(public_unicast))
        .collect();
    let previous = history.last().map(|v| text(v, "ip")).unwrap_or("");
    if !address.is_empty() {
        addresses.insert(address.clone());
        recent_2h_ips.insert(address.clone());
    }
    let changed = !address.is_empty() && !previous.is_empty() && previous != address;
    let baseline_ip = confirmed_ip.unwrap_or("").trim();
    let baseline_changed = !baseline_ip.is_empty() && !address.is_empty() && address != baseline_ip;
    let (ip_history_state, ip_history_detail, ip_history_required) = if address.is_empty() {
        ("unknown", "实测出口 IP 未取得".into(), false)
    } else if recent_2h_ips.len() >= 3 && baseline_ip != address {
        (
            "fail",
            format!(
                "2 小时内观测到 {} 个不同出口 IP，疑似代理池乱跳而非正常家庭光猫重拨；已熔断锁死启动",
                recent_2h_ips.len()
            ),
            true,
        )
    } else if baseline_changed {
        (
            "warn",
            format!("出口已由基准 {} 变动为 {}；已拦截启动，等待确认", baseline_ip, address),
            true,
        )
    } else if !baseline_ip.is_empty() {
        ("ok", format!("出口与确认基准 {} 一致", baseline_ip), false)
    } else if changed || addresses.len() >= 3 {
        ("warn", format!("48 小时内观测到 {} 个出口；变化不等同泄漏", addresses.len()), false)
    } else {
        ("ok", format!("48 小时内观测到 {} 个出口；变化不等同泄漏", addresses.len()), false)
    };
    rows.push(row(
        "ip_history",
        ip_history_state,
        ip_history_detail,
        ip_history_required,
        "检测历史；运行中 IP 变化由不可滚动的会话基准阻断",
    ));
    let cfg_country = config.country.trim();
    let same_configured_country = !cfg_country.is_empty()
        && !country.is_empty()
        && country.eq_ignore_ascii_case(cfg_country);
    let expected_tz = text(&measured, "timezone");
    let cfg_tz = if same_configured_country {
        config.timezone.trim()
    } else {
        ""
    };
    let actual_tz = local.get("timezone");
    let actual_tz_str = actual_tz.and_then(Value::as_str);
    let matched_measured_tz = !expected_tz.is_empty() && actual_tz_str == Some(expected_tz);
    let matched_config_tz = !cfg_tz.is_empty() && actual_tz_str == Some(cfg_tz);
    let state = if (expected_tz.is_empty() && cfg_tz.is_empty())
        || actual_tz.is_none_or(Value::is_null)
    {
        "unknown"
    } else if matched_measured_tz || matched_config_tz {
        "ok"
    } else {
        "fail"
    };
    let tz_detail = if matched_config_tz && !matched_measured_tz {
        format!(
            "当前 {}；已对齐常驻国配置时区 {}（本轮实测出口所属时区 {}）",
            if text(local, "timezone").is_empty() {
                "未知"
            } else {
                text(local, "timezone")
            },
            cfg_tz,
            if expected_tz.is_empty() {
                "未确认"
            } else {
                expected_tz
            }
        )
    } else {
        format!(
            "当前 {}；本轮实测出口所属时区 {}",
            if text(local, "timezone").is_empty() {
                "未知"
            } else {
                text(local, "timezone")
            },
            if expected_tz.is_empty() {
                "未确认"
            } else {
                expected_tz
            }
        )
    };
    rows.push(row("timezone", state, tz_detail, true, "本机环境"));
    let expected_locale = measured["locale"].as_str();
    let cfg_locale = if same_configured_country {
        config.locale.trim()
    } else {
        ""
    };
    let measured_locale_state = region::locale_check(local, expected_locale);
    let locale_state = if measured_locale_state == "ok" || cfg_locale.is_empty() {
        measured_locale_state
    } else if measured_locale_state == "fail"
        && expected_locale.is_some_and(|exp| exp == cfg_locale)
    {
        "fail"
    } else {
        let cfg_state = config_locale_check(local, cfg_locale, country);
        if cfg_state == "ok" || measured_locale_state == "unknown" {
            cfg_state
        } else {
            measured_locale_state
        }
    };
    let display_expected_locale =
        expected_locale.or((!cfg_locale.is_empty()).then_some(cfg_locale));
    rows.push(row(
        "locale",
        locale_state,
        format!(
            "当前 {}；本轮出口要求 {}；短、中、长日期模板{}，界面语言独立",
            region::date_summary(local),
            region::expected_date_summary(local, display_expected_locale),
            if locale_state == "ok" {
                "已核对"
            } else {
                "不匹配或未确认"
            }
        ),
        true,
        "本机环境",
    ));
    let require_ipv6_off = config.require_ipv6_off_for(target);
    let require_location_off = config.require_location_off_for(target);
    let require_browser_location_off = config.require_browser_location_off_for(target);
    let require_dns = config.require_dns_for(target);
    let require_stun = config.require_stun_for(target);
    let require_pinned_rules = config.require_pinned_rules_for(target);
    let require_residential_asn = config.require_residential_asn_for(target);
    let require_guard_lease = config.require_guard_lease_for(target);
    let require_english = config.require_english_for(target);
    if let Some(raw_loc) = local.get("location").filter(|v| !v.is_null()) {
        let raw_state = raw_loc
            .as_str()
            .unwrap_or_else(|| text(raw_loc, "state"))
            .trim();
        let (loc_state, loc_detail) = match raw_state {
            "ok" => (
                "ok",
                "系统定位服务已关闭（已阻断 Wi-Fi BSSID 物理定位与自动时区回跳风险）",
            ),
            "fail" if require_location_off => (
                "fail",
                "系统定位服务未关闭，可能通过周边 Wi-Fi 暴露真实物理位置；请前往系统设置关闭",
            ),
            "fail" => (
                "warn",
                "系统定位服务未关闭（当前策略设为仅提醒，建议前往系统设置关闭以防物理位置暴露）",
            ),
            _ => ("unknown", "未能确认 macOS 系统定位服务开关状态"),
        };
        rows.push(row(
            "location",
            loc_state,
            loc_detail,
            require_location_off,
            "macOS CoreLocation 系统总开关",
        ));
    }
    if let Some(raw_browser_loc) = local.get("browser_location").filter(|v| !v.is_null()) {
        let raw_state = raw_browser_loc
            .as_str()
            .unwrap_or_else(|| text(raw_browser_loc, "state"))
            .trim();
        let custom_detail = text(raw_browser_loc, "detail").trim();
        let (b_state, b_detail) = match raw_state {
            "ok" => (
                "ok",
                if custom_detail.is_empty() {
                    "本机已装浏览器均已关闭网站定位权限（受控隔离浏览器启动时亦自动强制锁死定位）"
                        .to_string()
                } else {
                    custom_detail.to_string()
                },
            ),
            "fail" if require_browser_location_off => (
                "fail",
                if custom_detail.is_empty() {
                    "检测到本机浏览器未关闭网站定位权限，请在浏览器设置中设为「不允许网站查看您的位置」"
                        .to_string()
                } else {
                    custom_detail.to_string()
                },
            ),
            "fail" => (
                "warn",
                if custom_detail.is_empty() {
                    "检测到本机浏览器未关闭网站定位权限（当前策略设为仅提醒，未阻断启动）"
                        .to_string()
                } else {
                    format!("{custom_detail}（当前策略设为仅提醒，未阻断启动）")
                },
            ),
            _ => (
                "unknown",
                if custom_detail.is_empty() {
                    "未能确认本机浏览器网站定位权限状态".to_string()
                } else {
                    custom_detail.to_string()
                },
            ),
        };
        let mut b_row = row(
            "browser_location",
            b_state,
            b_detail,
            require_browser_location_off,
            "本机已安装浏览器定位权限只读检查；受控隔离浏览器启动时自动强制锁死定位",
        );
        if let Some(url) = raw_browser_loc
            .get("settings_url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            b_row["settings_url"] = json!(url.trim());
        }
        rows.push(b_row);
    }
    rows.push(row(
        "ipv6",
        text(local, "ipv6"),
        if require_ipv6_off {
            "关闭策略已启用"
        } else {
            "未要求关闭；此项不能证明 IPv6 无泄漏"
        },
        require_ipv6_off,
        "本机环境",
    ));
    let dns = &online["dns"];
    let dns_state = if matches!(text(dns, "state"), "ok" | "fail" | "unknown") {
        text(dns, "state")
    } else {
        "unknown"
    };
    rows.push(row(
        "dns",
        dns_state,
        if text(dns, "detail").is_empty() {
            "DNS 泄漏检测尚未完成"
        } else {
            text(dns, "detail")
        },
        require_dns,
        "IPLeak.net DNS 泄漏采样；不代表所有应用或浏览器 DoH",
    ));
    let stun = &online["stun"];
    let observed_candidates: BTreeSet<_> = stun["observations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["status"] == "ok")
        .filter_map(|v| v["address"].as_str().and_then(public_unicast))
        .collect();
    let candidates: BTreeSet<_> = stun["observations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["status"] == "ok" && v["accepted"] != false && v["deadline_exceeded"] != true)
        .filter_map(|v| v["address"].as_str().and_then(public_unicast))
        .collect();
    let reference: BTreeSet<_> = if address.is_empty() {
        BTreeSet::new()
    } else {
        BTreeSet::from([address.clone()])
    };
    let all_stun_blocked_clean = observed_candidates.is_empty()
        && (stun["status"] == "budget_exhausted"
            || stun["observations"].as_array().is_some_and(|rows| {
                !rows.is_empty()
                    && rows.iter().all(|v| {
                        v.is_object()
                            && matches!(
                                text(v, "status"),
                                "timeout" | "network_error" | "budget_exhausted"
                            )
                    })
            }));
    let _ = managed_vpn_mode;
    let (stun_state, stun_detail, sampled, observations, stun_required) = {
        let state = if reference.is_empty() {
            "unknown"
        } else if !observed_candidates.is_subset(&reference) {
            "fail"
        } else if !candidates.is_empty() || all_stun_blocked_clean {
            "ok"
        } else {
            "unknown"
        };
        let (detail, sampled, observations) = p::stun(stun, &candidates, &reference, &stamp);
        (state, detail, sampled, observations, require_stun)
    };
    let mut stun_row = row(
        "stun",
        stun_state,
        stun_detail,
        stun_required,
        "原生 UDP/STUN 探针，用于 AI 受控启动网络检查；不等于 Claude 实际 socket 或 WebRTC",
    );
    stun_row["sampled_at"] = json!(sampled);
    stun_row["stun_finished_at"] = json!(sampled);
    stun_row["stun_observations"] = observations;
    stun_row["stun_probe"] = if stun.is_object() {
        stun.clone()
    } else {
        json!({})
    };
    rows.push(stun_row);
    let guard_state = if !require_guard_lease {
        if local["backend_healthy"] == true && local["backend_native"] == true {
            "ok"
        } else {
            "unknown"
        }
    } else if truthy(&local["guard"])
        || (local["channel_recovery_active"] == true
            && local["guard_state"] != "disabled"
            && local["guard_backend_healthy"] == true
            && local["guard_backend_native"] == true)
    {
        "ok"
    } else if local["guard_state"] == "disabled" {
        "fail"
    } else {
        "unknown"
    };
    rows.push(row(
        "guard",
        guard_state,
        if !require_guard_lease {
            if text(local, "backend_detail").is_empty() {
                "需要支持原生观察租约的采集后台；不代表Claude专属保护已开启"
            } else {
                text(local, "backend_detail")
            }
        } else if text(local, "guard_detail").is_empty() {
            "要求保护已启用且收到新鲜心跳"
        } else {
            text(local, "guard_detail")
        },
        true,
        "本机环境",
    ));
    if !require_guard_lease {
        rows.last_mut().unwrap()["name"] = json!("采集后台");
    }
    let load_balance_active = local["load_balance_active"] == true;
    let (routing_state, routing_detail) = if load_balance_active {
        if require_pinned_rules {
            (
                "fail",
                "检测到负载均衡 (load-balance) 策略组，会导致每次连接随机跳变出口 IP，违背正常人固定宽带轨迹，已禁止启动",
            )
        } else {
            (
                "warn",
                "检测到负载均衡 (load-balance) 策略组，可能导致连接跳变出口 IP（当前未开启强制规则覆盖门禁，仅作风险提醒）",
            )
        }
    } else {
        (
            text(&local["rules"], "state"),
            local["rules"]
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("规则未确认；请配置或查看代理实际连接"),
        )
    };
    rows.push(row(
        "routing",
        routing_state,
        routing_detail,
        require_pinned_rules,
        "规则配置；实际流量另见连接页",
    ));
    if target.cli() {
        let state = &local["cli_proxy"];
        let mut r = row(
            "cli_proxy",
            text(state, "state"),
            text(state, "detail"),
            true,
            "子进程配置；不代表每条SDK连接已验证",
        );
        r["name"] = json!("CLI代理环境");
        rows.push(r);
    }
    let language = preferred_language(&local["language"]);
    let english = language
        .as_ref()
        .is_some_and(|v| v.split(['-', '_']).next() == Some("en"));
    if target.protected() || require_english {
        rows.push(row(
            "language",
            if language.is_none() {
                "unknown"
            } else if english {
                "ok"
            } else {
                "fail"
            },
            "系统首选语言（AppleLanguages）",
            require_english,
            "本机环境",
        ));
    }
    let asn = &online["asn"];
    let raw_country = text(asn, "registered_country").trim().to_ascii_uppercase();
    let asn_country =
        if raw_country.len() == 2 && raw_country.bytes().all(|v| v.is_ascii_uppercase()) {
            raw_country.as_str()
        } else {
            ""
        };
    let exit_country = if country.is_empty() {
        "未确认"
    } else {
        country
    };
    let is_cn_exit = country.eq_ignore_ascii_case("CN")
        || automatic["risks"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| text(v, "id") == "cn_egress");
    let geo_hosting = online["geo"]["hosting"] == true
        || online["geo"]["is_datacenter"] == true
        || online["geo"]["proxy"] == true
        || online["geo"]["is_proxy"] == true
        || online["geo"]["is_vpn"] == true
        || online["geo"]["tor"] == true
        || online["ip_intel"]["data"]["is_datacenter"] == true
        || online["ip_intel"]["data"]["is_hosting"] == true
        || online["ip_intel"]["data"]["is_proxy"] == true
        || online["ip_intel"]["data"]["is_vpn"] == true;
    let (state, detail, asn_required) = if geo_hosting {
        let asn_label = asn["number"]
            .as_i64()
            .filter(|v| *v > 0)
            .map(|n| {
                if text(asn, "organization").is_empty() {
                    format!("（AS{n}）")
                } else {
                    format!("（AS{n} · {}）", text(asn, "organization"))
                }
            })
            .unwrap_or_default();
        if is_cn_exit || require_residential_asn {
            (
                "fail",
                format!(
                    "宿主网络异常：当前出口{asn_label}命中云机房/数据中心/代理标记，不符合真实家庭宽带常驻轨迹，已禁止启动"
                ),
                true,
            )
        } else {
            (
                "warn",
                format!(
                    "宿主网络提示：当前出口{asn_label}命中云机房/数据中心/代理标记（当前未开启原生家宽 ASN 门禁，仅作风险提醒）"
                ),
                false,
            )
        }
    } else if let Some(n) = asn["number"].as_i64().filter(|v| *v > 0) {
        let registration = if asn_country.is_empty() {
            "ASN 注册国家暂未取得（RIPEstat 查询失败不会否定已读取的 ASN）".into()
        } else {
            format!(
                "ASN 注册国家 {asn_country}（RIPEstat RIR；统计日期 {}，本次查询 {}）",
                if text(asn, "result_time").is_empty() {
                    "未提供"
                } else {
                    text(asn, "result_time")
                },
                p::number(&asn["registered_queried_at"])
                    .filter(|v| *v > 0.0)
                    .map(&stamp)
                    .unwrap_or("未提供".into())
            )
        };
        (
            "ok",
            format!(
                "AS{n}{}；{registration}。当前 IP 出口归属国家 {exit_country}（Net.Coffee）。",
                if text(asn, "organization").is_empty() {
                    String::new()
                } else {
                    format!(" · {}", text(asn, "organization"))
                }
            ),
            false,
        )
    } else {
        (
            "unknown",
            format!("未取得与本轮出口 ASN 严格匹配的注册国家；出口地理国家 {exit_country}（Net.Coffee）不替代 ASN 注册国家。"),
            false,
        )
    };
    rows.push(row(
        "asn",
        state,
        detail,
        asn_required,
        "Net.Coffee 出口归属 / RIPEstat RIR",
    ));
    if target.protected() {
        let (state, detail, responses, sampled) = p::services(online);
        let mut reach = row("reachability", state, detail, true, "无账号凭据的诊断请求");
        reach["service_responses"] = responses;
        reach["sampled_at"] = json!(sampled);
        rows.push(reach);
    }
    // The ChatGPT / Codex service is measured on its own endpoints whenever the
    // round probes them. It is informational here: the supervised service is
    // the one this target protects, so a second service's reachability must
    // never decide whether the current target may launch.
    if let Some((state, detail, responses, sampled)) = p::chatgpt_services(online) {
        let mut reach = row(
            "chatgpt_reachability",
            state,
            detail,
            false,
            "无账号凭据的诊断请求",
        );
        reach["service_responses"] = responses;
        reach["sampled_at"] = json!(sampled);
        rows.push(reach);
    }
    for row in &mut rows {
        let keys: &[&str] = match text(row, "id") {
            "egress" | "timezone" | "locale" => &["trace", "geo"],
            "asn" => &["geo", "asn"],
            "reachability" => &["claude", "api"],
            "chatgpt_reachability" => &["chatgpt", "openai_api"],
            _ => &[],
        };
        if row["state"] == "unknown" {
            let error = p::query_errors(online, keys);
            if !error.is_empty() {
                row["query_error"] = json!(error);
                row["detail"] = json!(format!("{}；查询原因：{error}", text(row, "detail")));
            }
        }
    }
    let transition = &local["context_transition"];
    if transition["state"] == "sampling_unavailable" {
        let reasons: Vec<_> = transition["unavailable"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if reasons.iter().any(|v| !LOCAL_FIELDS.contains(v)) {
            for row in &mut rows {
                if matches!(
                    text(row, "id"),
                    "proxy" | "routing" | "egress" | "dns" | "stun" | "reachability"
                ) && row["state"] != "fail"
                {
                    row["state"] = json!("unknown");
                    row["detail"] = json!(format!(
                        "本轮代理或网络采样未能持续确认；未判定为网络切换。原因：{}",
                        reasons.join("、")
                    ));
                }
            }
        }
    }
    if truthy(&local["context_changed"]) {
        for row in &mut rows {
            if row["required"] == true {
                row["state"] = json!("unknown");
                row["detail"] = json!("检测期间网络上下文变化，请重新检测")
            }
        }
    } else {
        apply_risks_with_policy(
            &mut rows,
            &automatic,
            require_stun,
            require_residential_asn,
        )
    }
    if let Some(message) = local["desktop_compatibility_error"]["message"].as_str() {
        let state = if local["desktop_compatibility_error"]["code"] == "desktop_sandbox_incompatible" { "fail" } else { "unknown" };
        let mut check = row("desktop_compatibility", state, message, true, "已选桌面安装");
        check["code"] = local["desktop_compatibility_error"]["code"].clone();
        rows.push(check);
    }
    let blocked: Vec<_> = rows
        .iter()
        .filter(|v| {
            if v["required"] != true {
                return false;
            }
            matches!(text(v, "state"), "fail" | "unknown")
                || (text(v, "id") == "ip_history" && text(v, "state") == "warn")
        })
        .map(|v| v["id"].clone())
        .collect();
    let message = if !blocked.is_empty() {
        format!(
            "启动预检未通过：{}",
            rows.iter()
                .filter(|v| blocked.contains(&v["id"]))
                .map(|v| format!("{}：{}", text(v, "name"), text(v, "detail")))
                .collect::<Vec<_>>()
                .join("；")
        )
    } else if !config.enabled {
        "启动策略尚未启用；检测已完成，但尚未允许受控启动".into()
    } else {
        "预检通过，仅限当前策略和采样范围".into()
    };
    let mut result = json!({"schema":1,"observed_at":now,"expires_at":now+30.0,"context":local.get("context").unwrap_or(&json!("")),"policy":policy,
        "rows":rows,"ready":blocked.is_empty() && config.enabled,"blocked":blocked,"message":message,"netcoffee_lookup":online["netcoffee_lookup"],
        "source_notices":p::source_notices(online),"egress_reference":{"ip":address,"country":country,"timezone":measured["timezone"],"checked_at":now,
        "context":local.get("context").unwrap_or(&json!(""))},"facts":automatic});
    if let Some(ip_intel) = online.get("ip_intel") {
        result["ip_intel"] = ip_intel.clone();
    }
    if !target.protected() {
        result["launch_target"] = json!(target);
        result["authorization_scope"] = json!("observation");
    }
    Ok(result)
}

#[cfg(test)]
mod managed_vpn_audit_tests {
    use super::*;
    use crate::vpn_profile::VpnSourceMode;

    #[test]
    fn managed_vpn_mode_requires_verified_root_tun_and_blocks_when_tunnel_down() {
        let mut cfg = Config::default_for_new_install();
        cfg.vpn_source_mode = Some(VpnSourceMode::Managed);
        cfg.set_policy_cell("claude", "require_ipv6_off", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell("claude", "require_english", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell("claude", "require_routing", crate::config::PolicyValue::Bool(true));

        let zones: ZoneCatalog = serde_json::from_value(json!({
            "GB": ["Europe/London"]
        }))
        .unwrap();
        let local_ok = json!({
            "mode": "managed-vpn",
            "proxy": "ok",
            "proxy_detail": "独立内置 VPN 运行中（UK Test）",
            "tun": "ok",
            "rules": {"state": "ok", "detail": "单节点强制出站"},
            "timezone": "Europe/London",
            "locale": "en_GB",
            "date_format": {
                "state": "available",
                "configured_locale": "en_GB",
                "patterns": {"short": "dd/MM/yyyy", "medium": "d MMM y", "long": "d MMMM y"},
                "reference_patterns": {
                    "en_GB": {"short": "dd/MM/yyyy", "medium": "d MMM y", "long": "d MMMM y"}
                }
            },
            "ipv6": "ok",
            "language": "en-GB",
            "guard": true,
            "guard_state": "ok",
            "context": "ctx-1"
        });
        let online_ok = json!({
            "trace": {"ip": "1.1.1.1", "loc": "GB"},
            "geo": {"ip": "1.1.1.1", "country": "GB", "timezone": "Europe/London"},
            "service_responses": {
                "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": 100.0},
                "api": {"status": "ok", "transport_reached": true, "http_status": 401, "queried_at": 100.0}
            },
            "stun": {"complete": true, "observations": [{"status": "ok", "address": "1.1.1.1"}]}
        });

        let evaluated = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_ok,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 100.0,
                confirmed_ip: Some("1.1.1.1"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-11-27 09:00:00".into(),
        )
        .unwrap();
        assert_eq!(
            evaluated["ready"],
            json!(true),
            "blocked rows: {}",
            evaluated["blocked"]
        );
        let tun_row = evaluated["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "tun")
            .unwrap();
        assert_eq!(tun_row["state"], "ok");
        assert_eq!(tun_row["required"], true);

        // When the managed tunnel is down (`proxy == "fail"`), preflight must block!
        let mut local_down = local_ok.clone();
        local_down["proxy"] = json!("fail");
        let blocked_eval = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_down,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 100.0,
                confirmed_ip: Some("1.1.1.1"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-11-27 09:00:00".into(),
        )
        .unwrap();
        assert_eq!(blocked_eval["ready"], json!(false));

        // When `relay_via_host_vpn == true`, `tun` becomes mandatory (`required == true`):
        // missing host VPN (`tun == "fail"`) blocks preflight with a clear message.
        let mut relay_cfg = cfg.clone();
        relay_cfg.managed_vpn = Some(crate::vpn_profile::ManagedVpnConfig {
            relay_via_host_vpn: true,
            ..Default::default()
        });
        let mut local_relay_missing = local_ok.clone();
        local_relay_missing["proxy"] = json!("fail");
        local_relay_missing["tun"] = json!("fail");
        local_relay_missing["network_identity"] = json!({"relay_via_host_vpn": true});
        let relay_blocked = evaluate_target(
            AuditInput {
                config: &relay_cfg,
                local: &local_relay_missing,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 100.0,
                confirmed_ip: Some("1.1.1.1"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-11-27 09:00:00".into(),
        )
        .unwrap();
        assert_eq!(relay_blocked["ready"], json!(false));
        let relay_tun_row = relay_blocked["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "tun")
            .unwrap();
        assert_eq!(relay_tun_row["state"], "fail");
        assert_eq!(relay_tun_row["required"], true);
        assert!(relay_tun_row["detail"].as_str().unwrap().contains("外部前置 VPN 未启动"));

        // Once external host VPN tunnel is active (`tun == "ok"`, `proxy == "ok"`), preflight passes!
        let mut local_relay_ok = local_ok.clone();
        local_relay_ok["tun"] = json!("ok");
        local_relay_ok["network_identity"] = json!({
            "relay_via_host_vpn": true,
            "host_relay_target": "TAG (127.0.0.1:7890)"
        });
        let relay_passed = evaluate_target(
            AuditInput {
                config: &relay_cfg,
                local: &local_relay_ok,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 100.0,
                confirmed_ip: Some("1.1.1.1"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-11-27 09:00:00".into(),
        )
        .unwrap();
        assert_eq!(relay_passed["ready"], json!(true));
    }

    #[test]
    fn residence_iron_laws_block_non_cn_country_jump_hosting_load_balance_and_rapid_ip_churn() {
        let mut cfg = Config::default_for_new_install();
        cfg.vpn_source_mode = Some(VpnSourceMode::Managed);
        cfg.country = "JP".into();
        cfg.set_policy_cell("claude", "require_ipv6_off", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell("claude", "require_english", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell("claude", "require_routing", crate::config::PolicyValue::Bool(false));

        let zones: ZoneCatalog = serde_json::from_value(json!({
            "JP": ["Asia/Tokyo"],
            "SG": ["Asia/Singapore"]
        }))
        .unwrap();
        let local_base = json!({
            "mode": "managed-vpn",
            "proxy": "ok",
            "proxy_detail": "独立内置 VPN 运行中（JP Home）",
            "tun": "ok",
            "rules": {"state": "ok", "detail": "单节点强制出站"},
            "timezone": "Asia/Tokyo",
            "locale": "ja_JP",
            "date_format": {
                "state": "available",
                "configured_locale": "ja_JP",
                "patterns": {"short": "y/MM/dd", "medium": "y/MM/dd", "long": "y年M月d日"},
                "reference_patterns": {
                    "ja_JP": {"short": "y/MM/dd", "medium": "y/MM/dd", "long": "y年M月d日"}
                }
            },
            "ipv6": "ok",
            "language": "en-JP",
            "guard": true,
            "guard_state": "ok",
            "context": "ctx-jp"
        });
        let online_base = json!({
            "trace": {"ip": "106.154.12.34", "loc": "JP"},
            "geo": {"ip": "106.154.12.34", "country": "JP", "timezone": "Asia/Tokyo"},
            "asn": {"number": 2516, "organization": "KDDI CORPORATION", "registered_country": "JP"},
            "service_responses": {
                "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": 10_000.0},
                "api": {"status": "ok", "transport_reached": true, "http_status": 401, "queried_at": 10_000.0}
            },
            "stun": {"complete": true, "observations": [{"status": "ok", "address": "106.154.12.34"}]}
        });

        // 1. Non-CN Country Jump (`JP` -> `SG`) MUST hard-block `egress`!
        let mut local_sg = local_base.clone();
        local_sg["timezone"] = json!("Asia/Singapore");
        let mut online_sg = online_base.clone();
        online_sg["trace"] = json!({"ip": "118.200.1.2", "loc": "SG"});
        online_sg["geo"] = json!({"ip": "118.200.1.2", "country": "SG", "timezone": "Asia/Singapore"});
        let eval_sg = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_sg,
                online: &online_sg,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("118.200.1.2"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_sg["ready"], json!(false));
        let egress_row = eval_sg["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "egress")
            .unwrap();
        assert_eq!(egress_row["state"], "fail");
        assert!(egress_row["detail"].as_str().unwrap().contains("跨国偏移阻断"));

        // 2. Hosting / Datacenter IP (`geo.hosting = true`) warns without blocking by default
        //    (`require_residential_asn == false`), and hard-blocks when `require_residential_asn == true`!
        let mut online_dc = online_base.clone();
        online_dc["geo"]["hosting"] = json!(true);
        let eval_dc_warn = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_base,
                online: &online_dc,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_dc_warn["ready"], json!(true));
        let asn_warn_row = eval_dc_warn["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "asn")
            .unwrap();
        assert_eq!(asn_warn_row["state"], "warn");
        assert_eq!(asn_warn_row["required"], false);

        let mut strict_asn_cfg = cfg.clone();
        strict_asn_cfg.set_policy_cell(
            "claude",
            "require_residential_asn",
            crate::config::PolicyValue::Bool(true),
        );
        let eval_dc_strict = evaluate_target(
            AuditInput {
                config: &strict_asn_cfg,
                local: &local_base,
                online: &online_dc,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_dc_strict["ready"], json!(false));
        let asn_fail_row = eval_dc_strict["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "asn")
            .unwrap();
        assert_eq!(asn_fail_row["state"], "fail");
        assert_eq!(asn_fail_row["required"], true);

        // Overseas node with CN-registered ASN also respects `require_residential_asn`,
        // whereas real CN egress (`trace.loc == "CN"`) ALWAYS hard-blocks `egress`!
        let mut online_cn_asn = online_base.clone();
        online_cn_asn["asn"]["registered_country"] = json!("CN");
        online_cn_asn["netcoffee_lookup"] = json!({"data": {"ip": "106.154.12.34"}});
        let eval_cn_asn_warn = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_base,
                online: &online_cn_asn,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_cn_asn_warn["ready"], json!(true));
        let cn_asn_row = eval_cn_asn_warn["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "asn")
            .unwrap();
        assert_eq!(cn_asn_row["state"], "warn");
        assert_eq!(cn_asn_row["required"], false);

        let mut online_cn_exit = online_base.clone();
        online_cn_exit["trace"]["loc"] = json!("CN");
        online_cn_exit["geo"]["country"] = json!("CN");
        let eval_cn_exit = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_base,
                online: &online_cn_exit,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_cn_exit["ready"], json!(false));

        // 3. `load_balance_active = true` follows `require_pinned_rules`:
        //    warns without blocking when `require_pinned_rules == false`, and blocks when `true`!
        let mut local_lb = local_base.clone();
        local_lb["load_balance_active"] = json!(true);
        let eval_lb_warn = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_lb,
                online: &online_base,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_lb_warn["ready"], json!(true));
        let routing_warn_row = eval_lb_warn["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "routing")
            .unwrap();
        assert_eq!(routing_warn_row["state"], "warn");
        assert_eq!(routing_warn_row["required"], false);
        assert!(routing_warn_row["detail"].as_str().unwrap().contains("load-balance"));

        let mut pinned_cfg = cfg.clone();
        pinned_cfg.set_policy_cell(
            "claude",
            "require_routing",
            crate::config::PolicyValue::Bool(true),
        );
        let eval_lb_strict = evaluate_target(
            AuditInput {
                config: &pinned_cfg,
                local: &local_lb,
                online: &online_base,
                history: &[],
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_lb_strict["ready"], json!(false));
        let routing_fail_row = eval_lb_strict["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "routing")
            .unwrap();
        assert_eq!(routing_fail_row["state"], "fail");
        assert_eq!(routing_fail_row["required"], true);

        // 4. Rapid IP Churn (`>= 3` distinct IPs in 2 hours) MUST hard-block `ip_history` until explicitly confirmed!
        let churn_history = vec![
            json!({"time": 10_000.0 - 3600.0, "ip": "106.154.12.1"}),
            json!({"time": 10_000.0 - 900.0, "ip": "106.154.12.2"}),
        ];
        let eval_churn = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_base,
                online: &online_base,
                history: &churn_history,
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: None,
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_churn["ready"], json!(false));
        let hist_row = eval_churn["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "ip_history")
            .unwrap();
        assert_eq!(hist_row["state"], "fail");
        assert_eq!(hist_row["required"], true);
        assert!(hist_row["detail"].as_str().unwrap().contains("2 小时内观测到 3 个不同出口 IP"));

        // Once explicitly verified & confirmed (`confirmed_ip == Some("106.154.12.34")`), launch unblocks cleanly!
        let eval_confirmed = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_base,
                online: &online_base,
                history: &churn_history,
                zones: &zones,
                policy: "pol-1",
                now: 10_000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-01 16:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_confirmed["ready"], json!(true));
    }

    #[test]
    fn system_and_browser_geolocation_gates_block_by_default_and_downgrade_to_warn_when_disabled() {
        let mut cfg = Config::default_for_new_install();
        cfg.vpn_source_mode = Some(VpnSourceMode::Managed);
        cfg.set_policy_cell("claude", "require_ipv6_off", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell("claude", "require_english", crate::config::PolicyValue::Bool(false));

        let zones: ZoneCatalog = serde_json::from_value(json!({
            "US": ["America/Los_Angeles"]
        }))
        .unwrap();
        let online_ok = json!({
            "trace": {"ip": "106.154.12.34", "loc": "US"},
            "geo": {"ip": "106.154.12.34", "country": "US", "timezone": "America/Los_Angeles"},
            "service_responses": {
                "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": 100.0},
                "api": {"status": "ok", "transport_reached": true, "http_status": 401, "queried_at": 100.0}
            }
        });
        let make_local = |loc: &str, browser_loc: Value| {
            json!({
                "mode": "managed-vpn",
                "proxy": "ok",
                "tun": "ok",
                "rules": {"state": "ok", "detail": "单节点强制出站"},
                "timezone": "America/Los_Angeles",
                "locale": "en_US",
                "date_format": {
                    "state": "available",
                    "configured_locale": "en_US",
                    "patterns": {"short": "M/d/yy", "medium": "MMM d, y", "long": "MMMM d, y"},
                    "reference_patterns": {
                        "en_US": {"short": "M/d/yy", "medium": "MMM d, y", "long": "MMMM d, y"}
                    }
                },
                "location": loc,
                "browser_location": browser_loc,
                "ipv6": "ok",
                "language": "en-US",
                "guard": true,
                "guard_state": "ok",
                "context": "ctx-geo-1"
            })
        };

        // 1. Both system location & browser location OFF -> ready=true
        let local_all_off = make_local(
            "ok",
            json!({"state": "ok", "detail": "Google Chrome (Default) 已关闭网站定位"}),
        );
        let eval_ok = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_all_off,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-geo",
                now: 1000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-14 11:20:00".into(),
        )
        .unwrap();
        assert_eq!(eval_ok["ready"], json!(true));

        // 2. System location ON (`fail`) or Browser location ON (`fail`) -> hard-blocks by default
        let local_both_on = make_local(
            "fail",
            json!({
                "state": "fail",
                "detail": "Google Chrome (Default) 未关闭网站定位权限",
                "settings_url": "chrome://settings/content/location"
            }),
        );
        let eval_blocked = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_both_on,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-geo",
                now: 1000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-14 11:20:00".into(),
        )
        .unwrap();
        assert_eq!(eval_blocked["ready"], json!(false));
        let blocked_ids = eval_blocked["blocked"].as_array().unwrap();
        assert!(blocked_ids.contains(&json!("location")));
        assert!(blocked_ids.contains(&json!("browser_location")));
        let b_row = eval_blocked["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "browser_location")
            .unwrap();
        assert_eq!(b_row["settings_url"], json!("chrome://settings/content/location"));

        cfg.set_policy_cell(
            "claude",
            "require_system_location_off",
            crate::config::PolicyValue::Bool(false),
        );
        cfg.set_policy_cell(
            "claude",
            "require_browser_location_off",
            crate::config::PolicyValue::Bool(false),
        );
        let eval_warn = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_both_on,
                online: &online_ok,
                history: &[],
                zones: &zones,
                policy: "pol-geo",
                now: 1000.0,
                confirmed_ip: Some("106.154.12.34"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-14 11:20:00".into(),
        )
        .unwrap();
        assert_eq!(eval_warn["ready"], json!(true));
        for id in ["location", "browser_location"] {
            let r = eval_warn["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap();
            assert_eq!(r["state"], json!("warn"));
            assert_eq!(r["required"], json!(false));
        }
    }

    #[test]
    fn multi_timezone_country_and_webrtc_stun_routing_do_not_deadlock_or_hijack_guard() {
        let mut cfg = Config::default_for_new_install();
        cfg.vpn_source_mode = Some(VpnSourceMode::Managed);
        cfg.country = "US".into();
        cfg.timezone = "America/Los_Angeles".into();
        cfg.locale = "en_US".into();
        cfg.set_policy_cell("claude", "require_ipv6_off", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell("claude", "require_english", crate::config::PolicyValue::Bool(false));
        cfg.set_policy_cell(
            "claude",
            "require_system_location_off",
            crate::config::PolicyValue::Bool(false),
        );
        cfg.set_policy_cell(
            "claude",
            "require_browser_location_off",
            crate::config::PolicyValue::Bool(false),
        );

        let zones: ZoneCatalog = serde_json::from_value(json!({
            "US": ["America/Los_Angeles", "America/Chicago", "America/New_York"]
        }))
        .unwrap();
        let local_us = json!({
            "mode": "managed-vpn",
            "proxy": "ok",
            "tun": "ok",
            "rules": {"state": "ok", "detail": "单节点强制出站"},
            "timezone": "America/Los_Angeles",
            "locale": "en_US",
            "date_format": {
                "state": "available",
                "configured_locale": "en_US",
                "has_custom_formats": false,
                "patterns": {"short": "M/d/yy", "medium": "MMM d, y", "long": "MMMM d, y"},
                "reference_patterns": {
                    "en_US": {"short": "M/d/yy", "medium": "MMM d, y", "long": "MMMM d, y"}
                }
            },
            "ipv6": "ok",
            "language": "en-US",
            "guard": true,
            "guard_state": "ok",
            "context": "ctx-us"
        });
        // Measured IP geolocates to Chicago while host is aligned to user's configured Los Angeles,
        // AND WebRTC reports a mismatch while `require_stun == false`.
        let online_us = json!({
            "trace": {"ip": "64.120.8.9", "loc": "US"},
            "geo": {"ip": "64.120.8.9", "country": "US", "timezone": "America/Chicago"},
            "webrtc": {"state": "fail", "detail": "WebRTC 公网候选与同轮出口不一致"},
            "service_responses": {
                "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": 500.0},
                "api": {"status": "ok", "transport_reached": true, "http_status": 401, "queried_at": 500.0}
            }
        });

        let eval_default = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_us,
                online: &online_us,
                history: &[],
                zones: &zones,
                policy: "pol-us",
                now: 500.0,
                confirmed_ip: Some("64.120.8.9"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-16 12:00:00".into(),
        )
        .unwrap();
        assert_eq!(
            eval_default["ready"],
            json!(true),
            "multi-timezone US + unrequired WebRTC must not deadlock: {}",
            eval_default["blocked"]
        );
        let rows = eval_default["rows"].as_array().unwrap();
        let tz_row = rows.iter().find(|r| r["id"] == "timezone").unwrap();
        assert_eq!(tz_row["state"], "ok");
        let guard_row = rows.iter().find(|r| r["id"] == "guard").unwrap();
        assert_eq!(guard_row["state"], "ok", "WebRTC risk must never overwrite guard row");
        let stun_row = rows.iter().find(|r| r["id"] == "stun").unwrap();
        assert_eq!(stun_row["state"], "warn");
        assert_eq!(stun_row["required"], false);

        // Turning on `require_webrtc = true` blocks via `stun` (still never hijacking `guard`)!
        cfg.set_policy_cell("claude", "require_webrtc", crate::config::PolicyValue::Bool(true));
        let eval_stun_required = evaluate_target(
            AuditInput {
                config: &cfg,
                local: &local_us,
                online: &online_us,
                history: &[],
                zones: &zones,
                policy: "pol-us",
                now: 500.0,
                confirmed_ip: Some("64.120.8.9"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-16 12:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_stun_required["ready"], json!(false));
        assert_eq!(eval_stun_required["blocked"], json!(["stun"]));
        let rows_req = eval_stun_required["rows"].as_array().unwrap();
        assert_eq!(
            rows_req.iter().find(|r| r["id"] == "guard").unwrap()["state"],
            "ok"
        );
        assert_eq!(
            rows_req.iter().find(|r| r["id"] == "stun").unwrap()["state"],
            "fail"
        );

        // Non-12-preset country (`NL`, `Europe/Amsterdam`, `en_NL`) passes when aligned to config
        // and rejects corrupted custom date formats (`has_custom_formats: true`).
        let mut nl_cfg = Config::default_for_new_install();
        nl_cfg.vpn_source_mode = Some(VpnSourceMode::Managed);
        nl_cfg.country = "NL".into();
        nl_cfg.timezone = "Europe/Amsterdam".into();
        nl_cfg.locale = "en_NL".into();
        nl_cfg.set_policy_cell("claude", "require_ipv6_off", crate::config::PolicyValue::Bool(false));
        nl_cfg.set_policy_cell("claude", "require_english", crate::config::PolicyValue::Bool(false));
        let nl_zones: ZoneCatalog = serde_json::from_value(json!({
            "NL": ["Europe/Amsterdam"]
        }))
        .unwrap();
        let mut local_nl = local_us.clone();
        local_nl["timezone"] = json!("Europe/Amsterdam");
        local_nl["locale"] = json!("en_NL");
        local_nl["date_format"]["configured_locale"] = json!("en_NL");
        let online_nl = json!({
            "trace": {"ip": "145.100.1.2", "loc": "NL"},
            "geo": {"ip": "145.100.1.2", "country": "NL"},
            "service_responses": {
                "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": 500.0},
                "api": {"status": "ok", "transport_reached": true, "http_status": 401, "queried_at": 500.0}
            }
        });
        let eval_nl = evaluate_target(
            AuditInput {
                config: &nl_cfg,
                local: &local_nl,
                online: &online_nl,
                history: &[],
                zones: &nl_zones,
                policy: "pol-nl",
                now: 500.0,
                confirmed_ip: Some("145.100.1.2"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-16 12:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_nl["ready"], json!(true), "blocked: {}", eval_nl["blocked"]);

        local_nl["date_format"]["has_custom_formats"] = json!(true);
        let eval_nl_corrupted = evaluate_target(
            AuditInput {
                config: &nl_cfg,
                local: &local_nl,
                online: &online_nl,
                history: &[],
                zones: &nl_zones,
                policy: "pol-nl",
                now: 500.0,
                confirmed_ip: Some("145.100.1.2"),
            },
            crate::processes::LaunchTarget::ClaudeDesktop,
            |_| "2026-12-16 12:00:00".into(),
        )
        .unwrap();
        assert_eq!(eval_nl_corrupted["ready"], json!(false));
        assert_eq!(eval_nl_corrupted["blocked"], json!(["locale"]));
    }
}

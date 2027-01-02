//! Previewed environment repair and conflict-safe restoration.
//! Preview-bound repair executor.  System changes are delegated to an adapter;
//! this crate deliberately contains no defaults/networksetup/launchctl calls.
use crate::{
    config_store::policy_digest,
    storage::StateStore,
};
use agent_watch_core::{
    config::Config,
    error::{CoreError, Result},
    region,
};
use serde_json::{json, Value};

pub trait RepairSystem {
    fn local(&self, config: &Config) -> Result<Value>;
    fn apply(&mut self, action: &Value) -> Result<()>;
    fn egress_reference(&self, config: &Config) -> Result<Value>;
    /// Restore is compare-and-restore: `true` means the adapter proved the
    /// current state was still our `after` value and restored `before`.
    /// `false` preserves the journal for human review; it must never guess.
    fn restore(&mut self, _action: &Value) -> Result<bool> {
        Ok(false)
    }
}
fn err(c: &str, m: &str) -> CoreError {
    CoreError::new(c, m)
}
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn active_ipv6_service<'a>(local: &'a Value, config: &'a Config) -> &'a str {
    [
        local.get("ipv6_service").and_then(Value::as_str),
        local.get("primary_service").and_then(Value::as_str),
        local.get("service").and_then(Value::as_str),
        local.pointer("/network/service").and_then(Value::as_str),
        local.get("network_service").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|s| !s.is_empty() && !s.chars().any(|c| matches!(c, '\n' | '\r' | '\0')))
    .unwrap_or(config.network_service.as_str())
}

fn app_language(value: &Value) -> Result<Option<&str>> {
    if value.is_null() {
        return Ok(None);
    }
    let languages = value
        .as_array()
        .ok_or_else(|| err("invalid_local_state", "应用语言原生状态无效"))?;
    if languages.iter().any(|item| {
        item.as_str().is_none_or(|language| {
            let mut parts = language.split(['-', '_']);
            !matches!(parts.next(), Some(first) if (2..=3).contains(&first.len()) && first.bytes().all(|b| b.is_ascii_alphabetic()))
                || parts.any(|part| part.is_empty() || part.len() > 8 || !part.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
    }) {
        return Err(err("invalid_local_state", "应用语言原生状态无效"));
    }
    Ok(languages.first().and_then(Value::as_str))
}
pub fn config_hash(config: &Config) -> Result<String> {
    policy_digest(&config.value()?)
}
pub fn make_plan(config: &Config, local: &Value, _merge_text: Option<&str>) -> Result<Value> {
    let accepted_locale = local["accepted_locale"]
        .as_str()
        .unwrap_or(&config.locale)
        .to_owned();
    let saved_hash = local["saved_config_hash"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or(config_hash(config)?);
    let mut normalized = config.clone();
    if let Some(locale) = region::locale_for(&config.country) {
        normalized.locale = locale.into();
    }
    let config = &normalized;
    let custom_date_conflict = local["date_format"]["has_custom_formats"] == true
        && region::date_check(local, Some(&config.locale)) == "fail";
    let mut deferred_unsupported: Option<CoreError> = None;
    if custom_date_conflict {
        deferred_unsupported = Some(err(
            "custom_date_format",
            "自定义日期模板与出口地区不一致；未擅自清空自定义格式",
        ));
    }
    let mut actions = Vec::new();
    let add = |actions: &mut Vec<Value>, id, title, scope, before: Value, after: Value| {
        actions.push(json!({"id":id,"title":title,"scope":scope,"before":before,"after":after}))
    };
    if !config.timezone.is_empty() && text(local, "timezone") != config.timezone {
        add(
            &mut actions,
            "timezone",
            "设置系统时区",
            "administrator",
            json!(text(local, "timezone")),
            json!(config.timezone),
        );
    }
    if config.any_agent_requires_ipv6_off() && text(local, "ipv6") == "fail" {
        let method = text(local, "ipv6_method");
        if method != "automatic" {
            if deferred_unsupported.is_none() {
                deferred_unsupported = Some(err(
                    "ipv6_restore_unsupported",
                    "当前 IPv6 模式无法由固定辅助组件精确恢复；未生成不可恢复的关闭操作",
                ));
            }
        } else {
            let target_service = active_ipv6_service(local, config);
            add(
                &mut actions,
                "ipv6",
                "关闭选定网络服务的 IPv6",
                "administrator",
                json!(method),
                json!(target_service),
            );
        }
    }
    let actual_locale = text(local, "locale");
    let locale_needs_repair = !config.locale.is_empty()
        && (!region::locale_region_matches(actual_locale, &config.locale)
            || (!custom_date_conflict
                && actual_locale != config.locale
                && region::date_check(local, Some(&config.locale)) == "fail"));
    if locale_needs_repair {
        add(
            &mut actions,
            "locale",
            "设置地区与日期格式（保留界面语言）",
            "preferences",
            json!(actual_locale),
            json!(config.locale),
        );
    }
    let app_languages = local.get("app_language").unwrap_or(&Value::Null);
    let app_preferred = app_language(app_languages)?;
    let system_preferred = agent_watch_core::audit::preferred_language(&local["language"]);
    let app_preferred = app_preferred.or(system_preferred.as_deref());
    if config.effective_bool_policy("claude", "require_english")
        && !app_preferred.is_some_and(|language| language.split(['-', '_']).next() == Some("en"))
    {
        add(
            &mut actions,
            "language",
            "单独将 Claude 客户端语言设为英文",
            "preferences",
            app_languages.clone(),
            json!("en-US"),
        );
    }
    // The adapter reports service state as facts.  Planning it here keeps
    if accepted_locale != config.locale {
        add(
            &mut actions,
            "reference",
            "更新已接受的地区格式参考",
            "watch",
            json!(accepted_locale),
            json!(config.locale),
        );
    }
    // registration changes explicit and makes a stale preview visible.
    let watchdog_target = local
        .pointer("/watchdog/target")
        .cloned()
        .unwrap_or(Value::Null);
    let desired_watchdog = if config.timezone_watchdog {
        Value::String(config.timezone.clone())
    } else {
        Value::Null
    };
    if watchdog_target != desired_watchdog
        || (config.timezone_watchdog
            && !local
                .pointer("/watchdog/registered")
                .and_then(Value::as_bool)
                .unwrap_or(false))
    {
        add(
            &mut actions,
            "watchdog",
            "设置时区守护",
            "administrator",
            watchdog_target,
            desired_watchdog,
        );
    }
    let updater_registered = local
        .pointer("/updater/registered")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if updater_registered != config.auto_update {
        add(
            &mut actions,
            "updater",
            "设置每 12 小时自动更新任务",
            "watch",
            json!(updater_registered),
            json!(config.auto_update),
        );
    }
    if actions.is_empty() {
        if let Some(unsupported_err) = deferred_unsupported {
            return Err(unsupported_err);
        }
    }
    if actions
        .iter()
        .any(|x| matches!(text(x, "id"), "enable_tun" | "rules" | "ipv6"))
    {
        add(
            &mut actions,
            "flush_dns",
            "刷新系统 DNS 缓存",
            "administrator",
            Value::Null,
            Value::Null,
        );
    }
    let binds_proxy_context = actions
        .iter()
        .any(|x| matches!(text(x, "id"), "enable_tun" | "rules"));
    for action in &mut actions {
        if matches!(text(action, "id"), "enable_tun" | "rules") {
            action["context"] = local["context"].clone();
        }
    }
    let plan_context = if binds_proxy_context {
        local.get("context").cloned().unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let base = json!({"schema":1,"actions":actions,"desired_config":config.value()?,"config_hash":saved_hash,"context":plan_context,"note":"未列出的设置不会改变"});
    let mut out = base;
    out["id"] = json!(policy_digest(&out)?);
    Ok(out)
}
pub struct ManualRegionSelection<'a> {
    pub country: &'a str,
    pub timezone: Option<&'a str>,
}

pub fn manual_region_plan<S: RepairSystem>(
    system: &S,
    config: &Config,
    zones: &region::ZoneCatalog,
    selection: ManualRegionSelection<'_>,
    sync_system: bool,
    merge: Option<&str>,
) -> Result<Value> {
    let country = selection.country.trim().to_ascii_uppercase();
    if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(err("invalid_country", "请选择有效的两位国家/地区代码"));
    }
    let candidates = zones
        .get(&country)
        .filter(|set| !set.is_empty())
        .ok_or_else(|| err("unsupported_country", "系统时区目录中未找到该国家/地区"))?;
    let timezone = match selection.timezone.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tz) => {
            if !region::valid_timezone_name(tz) || !candidates.contains(tz) {
                return Err(err(
                    "invalid_timezone",
                    "所选时区不属于目标国家/地区的标准 IANA 时区",
                ));
            }
            tz.to_owned()
        }
        None => candidates
            .iter()
            .next()
            .cloned()
            .ok_or_else(|| err("invalid_timezone", "未能确定该地区的默认时区"))?,
    };
    let locale = region::locale_for(&country)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("en_{country}"));
    let mut v = config.value()?;
    v["country"] = json!(country);
    v["timezone"] = json!(timezone);
    v["locale"] = json!(locale);
    let desired = Config::from_value(v)?;
    let local = system.local(&desired)?;
    let mut plan = make_plan(&desired, &local, merge)?;
    if !sync_system {
        if let Some(actions) = plan.get_mut("actions").and_then(Value::as_array_mut) {
            actions.retain(|a| matches!(text(a, "id"), "watchdog" | "reference"));
        }
        let mut base = plan.clone();
        if let Some(obj) = base.as_object_mut() {
            obj.remove("id");
        }
        plan["id"] = json!(policy_digest(&base)?);
    }
    plan["target_summary"] = json!({
        "mode": "manual",
        "country": desired.country,
        "timezone": desired.timezone,
        "locale": desired.locale,
        "sync_system": sync_system,
    });
    Ok(plan)
}

pub fn region_plan<S: RepairSystem>(
    system: &S,
    config: &Config,
    zones: &region::ZoneCatalog,
    allow_country: Option<&str>,
    merge: Option<&str>,
) -> Result<Value> {
    region_plan_with_options(system, config, zones, allow_country, true, merge)
}

pub fn region_plan_with_options<S: RepairSystem>(
    system: &S,
    config: &Config,
    zones: &region::ZoneCatalog,
    allow_country: Option<&str>,
    sync_system: bool,
    merge: Option<&str>,
) -> Result<Value> {
    if !config.online_enabled {
        return Err(err("online_disabled", "请先明确启用在线检查"));
    }
    let local = system.local(config)?;
    let is_managed_vpn = config.effective_vpn_source_mode()
        == agent_watch_core::vpn_profile::VpnSourceMode::Managed
        || text(&local, "mode") == crate::managed_vpn::MANAGED_VPN_SOURCE;
    let tun_required = !is_managed_vpn
        && config
            .vpn_expectation
            .as_ref()
            .and_then(|e| e.require_tun)
            .unwrap_or(!config.vpn_is_read_only());
    if text(&local, "proxy") != "ok" || (tun_required && text(&local, "tun") != "ok") {
        return Err(err(
            "proxy_unverified",
            if is_managed_vpn {
                "独立内置 VPN 隧道尚未就绪；请先启用并核验节点连通性"
            } else {
                "代理与 TUN 未确认；未发起地区探测"
            },
        ));
    }
    let mut probe = config.clone();
    if !is_managed_vpn && config.proxy_mode == "auto" {
        let selected = text(&local, "mode");
        if !matches!(
            selected,
            "tag" | "flclash" | "clash-verge" | "shadowrocket" | "sing-box" | "clashx" | "surge"
        ) {
            return Err(err(
                "proxy_ambiguous",
                "当前客户端未能唯一确认；请核对运行进程与实际入口后重新检测",
            ));
        }
        probe.proxy_mode = selected.into();
    }
    let refv = system.egress_reference(&probe)?;
    let measured = region::reference(&refv["trace"], &refv["geo"], zones);
    let country = text(&measured, "country");
    if country.is_empty()
        || text(&measured, "timezone").is_empty()
        || text(&measured, "locale").is_empty()
    {
        return Err(err(
            "region_inconsistent",
            "两个来源的出口 IP/国家未能交叉确认",
        ));
    }
    if country == "CN" && allow_country != Some("CN") {
        return Err(err(
            "region_confirmation_required",
            "当前出口为 CN；默认不应用，例外需明确指定",
        ));
    }
    let measured_ip = text(&measured, "ip").to_owned();
    let mut v = config.value()?;
    v["country"] = json!(country);
    v["timezone"] = measured["timezone"].clone();
    v["locale"] = measured["locale"].clone();
    let desired = Config::from_value(v)?;
    let local = system.local(&desired)?;
    let mut plan = make_plan(&desired, &local, merge)?;
    if !sync_system {
        if let Some(actions) = plan.get_mut("actions").and_then(Value::as_array_mut) {
            actions.retain(|a| matches!(text(a, "id"), "watchdog" | "reference"));
        }
        let mut base = plan.clone();
        if let Some(obj) = base.as_object_mut() {
            obj.remove("id");
        }
        plan["id"] = json!(policy_digest(&base)?);
    }
    plan["target_summary"] = json!({
        "mode": "egress",
        "country": desired.country,
        "timezone": desired.timezone,
        "locale": desired.locale,
        "ip": if measured_ip.is_empty() { Value::Null } else { json!(measured_ip) },
        "sync_system": sync_system,
    });
    Ok(plan)
}
pub fn apply_plan<S: RepairSystem>(
    store: &StateStore,
    system: &mut S,
    config: &Config,
    expected_id: &str,
    merge: Option<&str>,
) -> Result<Value> {
    apply_plan_with_options(store, system, config, expected_id, true, merge)
}

pub fn apply_plan_with_options<S: RepairSystem>(
    store: &StateStore,
    system: &mut S,
    config: &Config,
    expected_id: &str,
    sync_system: bool,
    merge: Option<&str>,
) -> Result<Value> {
    let _lock = store.lock("operation", None)?;
    let before = crate::config_store::ConfigStore {
        storage: store.clone(),
    }
    .load()?;
    let local = system.local(config)?;
    let mut plan = make_plan(config, &local, merge)?;
    if !sync_system {
        if let Some(actions) = plan.get_mut("actions").and_then(Value::as_array_mut) {
            actions.retain(|a| matches!(text(a, "id"), "watchdog" | "reference"));
        }
        let mut base = plan.clone();
        if let Some(obj) = base.as_object_mut() {
            obj.remove("id");
        }
        plan["id"] = json!(policy_digest(&base)?);
    }
    if text(&plan, "id") != expected_id {
        return Err(err("stale_plan", "当前环境或配置已变化，请重新预览"));
    }
    let mut receipt = json!({"schema":1,"id":expected_id,"status":"running","actions":[],"desired_config":config.value()?});
    for a in plan["actions"].as_array().unwrap() {
        match if a["id"] == "reference" {
            Ok(())
        } else {
            system.apply(a)
        } {
            Ok(()) => receipt["actions"]
                .as_array_mut()
                .unwrap()
                .push(json!({"action":a,"status":"ok"})),
            Err(e) => {
                let action_title = text(a, "title");
                let label = if action_title.is_empty() {
                    text(a, "id")
                } else {
                    action_title
                };
                receipt["status"] = json!("partial");
                receipt["code"] = json!(e.code.clone());
                receipt["message"] = json!(format!("「{label}」未完成确认：{}", e.message));
                receipt["actions"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"action":a,"status":"failed","code":e.code,"message":e.message}));
                store.atomic_json(&store.paths.base().join("last-repair.json"), &receipt)?;
                return Ok(receipt);
            }
        }
    }
    if (crate::config_store::ConfigStore {
        storage: store.clone(),
    })
    .load()?
        != before
    {
        receipt["status"] = json!("partial");
        receipt["code"] = json!("external_change");
        receipt["message"] = json!("应用变更期间本地配置已被更新，请刷新预览后重试");
        store.atomic_json(&store.paths.base().join("last-repair.json"), &receipt)?;
        return Ok(receipt);
    }
    let desired = Config::from_value(plan["desired_config"].clone())?;
    store.atomic_json(&store.paths.config(), &desired.value()?)?;
    receipt["status"] = json!("ok");
    store.atomic_json(&store.paths.base().join("last-repair.json"), &receipt)?;
    Ok(receipt)
}
pub fn restore_settings<S: RepairSystem>(
    store: &StateStore,
    system: &mut S,
    receipt_id: &str,
    config: &Config,
) -> Result<Value> {
    let _l = store.lock("operation", None)?;
    let receipt = store.read_json(&store.paths.base().join("last-repair.json"), Value::Null)?;
    if text(&receipt, "id") != receipt_id {
        return Err(err("receipt_missing", "未找到对应变更记录"));
    }
    let local = system.local(config)?;
    let mut restored = Vec::new();
    let mut skipped = Vec::new();
    for item in receipt["actions"].as_array().into_iter().flatten().rev() {
        let a = &item["action"];
        let id = text(a, "id");
        if matches!(id, "timezone" | "locale") && local.get(id) == a.get("after") {
            let mut rollback = a.clone();
            rollback["before"] = a["after"].clone();
            rollback["after"] = a["before"].clone();
            system.apply(&rollback)?;
            restored.push(id);
        } else {
            skipped.push(id);
        }
    }
    Ok(json!({"status":"ok","restored":restored,"skipped":skipped}))
}

#[cfg(test)]
mod region_update_tests {
    use super::*;
    use crate::storage::Paths;
    use std::collections::{BTreeMap, BTreeSet};

    struct MockRepairHost {
        local_val: Value,
        egress_val: Value,
        applied: Vec<Value>,
    }
    impl RepairSystem for MockRepairHost {
        fn local(&self, _config: &Config) -> Result<Value> {
            Ok(self.local_val.clone())
        }
        fn apply(&mut self, action: &Value) -> Result<()> {
            self.applied.push(action.clone());
            Ok(())
        }
        fn egress_reference(&self, _config: &Config) -> Result<Value> {
            Ok(self.egress_val.clone())
        }
    }

    fn sample_zones() -> region::ZoneCatalog {
        let mut z = BTreeMap::new();
        z.insert("JP".into(), BTreeSet::from(["Asia/Tokyo".to_string()]));
        z.insert("GB".into(), BTreeSet::from(["Europe/London".to_string()]));
        z.insert(
            "US".into(),
            BTreeSet::from([
                "America/Los_Angeles".to_string(),
                "America/New_York".to_string(),
            ]),
        );
        z
    }

    #[test]
    fn managed_vpn_region_plan_succeeds_without_host_tun_and_applies_cleanly() {
        let tmp = std::env::temp_dir().join(format!("cw-repair-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let store = StateStore::new(Paths::new(&tmp).unwrap());
        let mut cfg = Config::default();
        cfg.enabled = true;
        cfg.online_enabled = true;
        cfg.country = "JP".into();
        cfg.timezone = "Asia/Tokyo".into();
        cfg.locale = "ja_JP".into();
        cfg.vpn_source_mode = Some(agent_watch_core::vpn_profile::VpnSourceMode::Managed);
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();
        let saved_hash = config_hash(&cfg).unwrap();

        let mut host = MockRepairHost {
            local_val: json!({
                "mode": "managed-vpn",
                "proxy": "ok",
                "tun": "not_required",
                "timezone": "Asia/Tokyo",
                "locale": "ja_JP",
                "accepted_locale": "ja_JP",
                "saved_config_hash": saved_hash,
                "ipv6": "ok",
                "language": ["en-US"],
                "watchdog": {"registered": false, "target": Value::Null}
            }),
            egress_val: json!({
                "trace": {"ip": "57.129.160.113", "loc": "GB"},
                "geo": {"ip": "57.129.160.113", "country": "GB", "timezone": "Europe/London"}
            }),
            applied: Vec::new(),
        };

        let plan = region_plan_with_options(&host, &cfg, &sample_zones(), None, true, None).unwrap();
        assert_eq!(plan["target_summary"]["country"], "GB");
        assert_eq!(plan["target_summary"]["timezone"], "Europe/London");
        assert_eq!(plan["target_summary"]["ip"], "57.129.160.113");
        let plan_id = plan["id"].as_str().unwrap().to_owned();
        let desired = Config::from_value(plan["desired_config"].clone()).unwrap();
        let receipt = apply_plan_with_options(&store, &mut host, &desired, &plan_id, true, None).unwrap();
        assert_eq!(receipt["status"], "ok");
        let reloaded = crate::config_store::ConfigStore { storage: store }.load().unwrap();
        assert_eq!(reloaded.country, "GB");
        assert_eq!(reloaded.timezone, "Europe/London");
        assert_eq!(reloaded.locale, "en_GB");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn manual_region_plan_supports_no_system_sync_and_updates_config_with_zero_os_actions() {
        let tmp = std::env::temp_dir().join(format!("cw-manual-region-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let store = StateStore::new(Paths::new(&tmp).unwrap());
        let mut cfg = Config::default();
        cfg.enabled = true;
        cfg.country = "JP".into();
        cfg.timezone = "Asia/Tokyo".into();
        cfg.locale = "ja_JP".into();
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();
        let saved_hash = config_hash(&cfg).unwrap();

        let mut host = MockRepairHost {
            local_val: json!({
                "mode": "tag",
                "proxy": "ok",
                "tun": "ok",
                "timezone": "Asia/Tokyo",
                "locale": "ja_JP",
                "accepted_locale": "ja_JP",
                "saved_config_hash": saved_hash,
                "ipv6": "ok",
                "language": ["en-US"],
                "watchdog": {"registered": false, "target": Value::Null}
            }),
            egress_val: json!({}),
            applied: Vec::new(),
        };

        let plan = manual_region_plan(
            &host,
            &cfg,
            &sample_zones(),
            ManualRegionSelection {
                country: "US",
                timezone: Some("America/Los_Angeles"),
            },
            false,
            None,
        )
        .unwrap();
        let plan_id = plan["id"].as_str().unwrap().to_owned();
        let desired = Config::from_value(plan["desired_config"].clone()).unwrap();
        let receipt =
            apply_plan_with_options(&store, &mut host, &desired, &plan_id, false, None).unwrap();
        assert_eq!(receipt["status"], "ok");
        assert!(host.applied.is_empty());
        let reloaded = crate::config_store::ConfigStore { storage: store }.load().unwrap();
        assert_eq!(reloaded.country, "US");
        assert_eq!(reloaded.timezone, "America/Los_Angeles");
        assert_eq!(reloaded.locale, "en_US");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn make_plan_accepts_same_region_gregorian_locale_and_repairs_non_gregorian_override() {
        let mut cfg = Config::default();
        cfg.country = "JP".into();
        cfg.timezone = "Asia/Tokyo".into();
        cfg.locale = "ja_JP".into();
        cfg.require_english = false;
        cfg.timezone_watchdog = false;
        cfg.auto_update = false;

        let en_jp_patterns = json!({
            "short": "y/MM/dd",
            "medium": "MMM d, y",
            "long": "MMMM d, y",
        });
        let aligned_local = json!({
            "timezone": "Asia/Tokyo",
            "locale": "en_JP",
            "accepted_locale": "ja_JP",
            "ipv6": "ok",
            "language": "(\"en-JP\")",
            "watchdog": {"registered": false, "target": Value::Null},
            "updater": {"registered": false},
            "date_format": {
                "state": "available",
                "has_custom_formats": false,
                "configured_locale": "en_JP",
                "patterns": en_jp_patterns,
                "reference_patterns": { "ja_JP": en_jp_patterns },
            }
        });
        let aligned_plan = make_plan(&cfg, &aligned_local, None).unwrap();
        assert!(aligned_plan["actions"].as_array().unwrap().is_empty());

        let mut imperial_local = aligned_local.clone();
        imperial_local["locale"] = json!("ja_JP@calendar=japanese");
        imperial_local["date_format"]["configured_locale"] = json!("ja_JP@calendar=japanese");
        imperial_local["date_format"]["patterns"]["short"] = json!("Gy/MM/dd");
        let repair_plan = make_plan(&cfg, &imperial_local, None).unwrap();
        let actions = repair_plan["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["id"], "locale");
        assert_eq!(actions[0]["after"], "ja_JP");
    }

    #[test]
    fn host_only_plan_id_is_stable_across_transient_proxy_context_and_partial_receipt_has_message() {
        let mut cfg = Config::default();
        cfg.enabled = true;
        cfg.country = "KR".into();
        cfg.timezone = "Asia/Seoul".into();
        cfg.locale = "ko_KR".into();
        cfg.timezone_watchdog = true;
        cfg.auto_update = true;
        cfg.vpn_source_mode = Some(agent_watch_core::vpn_profile::VpnSourceMode::Managed);
        let saved_hash = config_hash(&cfg).unwrap();

        let local_a = json!({
            "mode": "managed-vpn",
            "proxy": "ok",
            "tun": "not_required",
            "timezone": "Asia/Tokyo",
            "locale": "ja_JP",
            "accepted_locale": "ja_JP",
            "saved_config_hash": saved_hash,
            "ipv6": "ok",
            "language": ["en-US"],
            "watchdog": {"registered": true, "target": "Asia/Tokyo"},
            "updater": {"registered": false},
            "context": {"proxy_pid": 41001, "sampled_at": 1796615800.111}
        });
        let mut local_b = local_a.clone();
        local_b["context"] = json!({"proxy_pid": 41999, "sampled_at": 1796615809.999});

        let plan_a = make_plan(&cfg, &local_a, None).unwrap();
        let plan_b = make_plan(&cfg, &local_b, None).unwrap();
        assert!(plan_a["context"].is_null());
        assert_eq!(plan_a["id"], plan_b["id"]);

        struct FailingTimezoneHost {
            local_val: Value,
        }
        impl RepairSystem for FailingTimezoneHost {
            fn local(&self, _config: &Config) -> Result<Value> {
                Ok(self.local_val.clone())
            }
            fn apply(&mut self, action: &Value) -> Result<()> {
                if action["id"] == "timezone" {
                    return Err(err("mutation_unconfirmed", "设置未能通过回读确认"));
                }
                Ok(())
            }
            fn egress_reference(&self, _config: &Config) -> Result<Value> {
                Ok(Value::Null)
            }
        }

        let tmp = std::env::temp_dir().join(format!("cw-repair-partial-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let store = StateStore::new(Paths::new(&tmp).unwrap());
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();
        let mut failing_host = FailingTimezoneHost { local_val: local_b };
        let plan_id = plan_a["id"].as_str().unwrap();
        let receipt =
            apply_plan_with_options(&store, &mut failing_host, &cfg, plan_id, true, None).unwrap();
        assert_eq!(receipt["status"], "partial");
        assert_eq!(receipt["code"], "mutation_unconfirmed");
        assert!(
            receipt["message"]
                .as_str()
                .unwrap_or_default()
                .contains("设置未能通过回读确认"),
            "partial receipt must carry an explicit user-facing message"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn make_plan_prefers_live_ethernet_service_for_ipv6_and_does_not_abort_batch_on_single_unsupported_item() {
        let mut cfg = Config::default();
        cfg.country = "US".into();
        cfg.timezone = "America/Los_Angeles".into();
        cfg.locale = "en_US".into();
        cfg.network_service = "Wi-Fi".into();
        cfg.require_ipv6_off = true;
        cfg.require_english = true;

        // 1. Live primary NIC is Ethernet (`network.service`), NOT `config.network_service` ("Wi-Fi").
        let ethernet_local = json!({
            "timezone": "America/Los_Angeles",
            "locale": "en_US",
            "accepted_locale": "en_US",
            "ipv6": "fail",
            "ipv6_method": "automatic",
            "network": {"service": "USB 10/100/1000 LAN", "interface": "en7"},
            "service": "USB 10/100/1000 LAN",
            "app_language": ["en-US"],
            "watchdog": {"registered": false, "target": Value::Null},
            "updater": {"registered": false},
        });
        let plan = make_plan(&cfg, &ethernet_local, None).unwrap();
        let ipv6_action = plan["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "ipv6")
            .expect("ipv6 action generated");
        assert_eq!(ipv6_action["after"], "USB 10/100/1000 LAN");

        // 2. LinkLocal IPv6 + custom date format must NOT blow up `timezone` and `language` repair!
        let mixed_local = json!({
            "timezone": "Asia/Shanghai",
            "locale": "en_US",
            "accepted_locale": "en_US",
            "ipv6": "fail",
            "ipv6_method": "linklocal",
            "app_language": ["zh-CN"],
            "date_format": {
                "state": "available",
                "has_custom_formats": true,
                "configured_locale": "en_US",
                "patterns": {"short": "yyyy-MM-dd"},
                "reference_patterns": {"en_US": {"short": "M/d/yy"}}
            },
            "watchdog": {"registered": false, "target": Value::Null},
            "updater": {"registered": false},
        });
        let mixed_plan = make_plan(&cfg, &mixed_local, None).unwrap();
        let ids: Vec<&str> = mixed_plan["actions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["id"].as_str())
            .collect();
        assert!(ids.contains(&"timezone"));
        assert!(ids.contains(&"language"));
        assert!(!ids.contains(&"ipv6"));
    }
}

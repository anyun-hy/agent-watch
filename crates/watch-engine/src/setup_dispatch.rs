//! Setup, repair, and protection command adapter.
//!
//! Reads use the normal observation host; write paths construct an explicitly
//! permitted host only after the request has acknowledged `--apply`.
use crate::runtime::{host, require_apply, Host};
use agent_watch_core::{
    cli::Request,
    config::Config,
    error::{CoreError, Result},
};
use agent_watch_runtime::{
    config_store::{policy_digest, ConfigStore},
    macos::Authority,
    onboarding::{self, OnboardingSystem},
    region_catalog::load_system_catalog,
    repair::{self, RepairSystem},
    services,
    storage::Paths,
};
use serde_json::{json, Value};

const VALUE_IDS: [(&str, &str); 11] = [
    ("proxy_mode", "代理客户端"),
    ("runtime_mode", "运行模式"),
    ("proxy_url", "HTTP 入口"),
    ("proxy_group", "代理组"),
    ("node", "当前节点"),
    ("network_service", "活动网络服务"),
    ("country", "出口国家"),
    ("ip", "出口 IP"),
    ("timezone", "系统时区"),
    ("locale", "地区格式"),
    ("language", "系统语言"),
];

fn missing<'a>(
    value: Option<&'a str>,
    code: &'static str,
    message: &'static str,
) -> Result<&'a str> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CoreError::new(code, message))
}
fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}
fn display(value: &Value, fallback: &str) -> String {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}
/// Observed controller mode is a read-only fact; render it in the same
/// Chinese wording used by the proxy detail panel.
fn runtime_mode_label(value: &Value) -> String {
    match value.as_str().unwrap_or("") {
        "rule" => "规则模式".into(),
        "global" => "全局模式".into(),
        "direct" => "直连模式".into(),
        _ => "未知".into(),
    }
}
fn source(id: &str, local: &Value, network: &Value, candidate: bool) -> String {
    match id {
        "proxy_mode" => "运行进程身份 / 本机网络状态".into(),
        "proxy_url" => "后台监听者身份样本（非默认端口猜测）".into(),
        "proxy_group" | "node" | "runtime_mode" => "TAG 控制接口".into(),
        "network_service" => text(network, "source").if_empty("scutil / networksetup"),
        "country" | "ip" if candidate => "Cloudflare + Net.Coffee 本轮交叉确认".into(),
        "country" | "ip" => "未联网检测".into(),
        "timezone" => "/etc/localtime".into(),
        "locale" => "defaults AppleLocale / Foundation 日期模板".into(),
        "language" if !text(local, "app_language").is_empty() => "应用专属 AppleLanguages".into(),
        "language" => "系统 AppleLanguages".into(),
        _ => String::new(),
    }
}
trait EmptyFallback {
    fn if_empty(self, fallback: &str) -> String;
}
impl EmptyFallback for String {
    fn if_empty(self, fallback: &str) -> String {
        if self.is_empty() {
            fallback.into()
        } else {
            self
        }
    }
}

fn value_rows(
    host: &Host,
    config: &Config,
    observed: Option<(&Value, &Value)>,
    proposed: Option<&Value>,
) -> Result<Vec<Value>> {
    let (net, facts, current) = if let Some(values) = proposed {
        (Value::Null, Value::Null, values.clone())
    } else {
        let (net, facts) = observed.ok_or_else(|| CoreError::new("setup_observation_missing", "未取得本轮设置观测"))?;
        (net.clone(), facts.clone(), onboarding::current_values(net, facts))
    };
    let confirmed = host.storage.read_json(
        &host.storage.paths.base().join("confirmed-environment.json"),
        Value::Null,
    )?;
    let confirmed_matches = confirmed["policy"] == policy_digest(&config.value()?)?;
    let candidate = proposed.is_some();
    Ok(VALUE_IDS.into_iter().map(|(id, title)| {
        let actual = match id {
            "country" | "ip" if candidate => proposed.unwrap()[id].clone(),
            "runtime_mode" => json!(runtime_mode_label(&current[id])),
            _ => current[id].clone(),
        };
        let target = match id {
            "language" => json!(if config.require_english { "English" } else { "未限定" }),
            "runtime_mode" => config.vpn_expectation.as_ref().and_then(|v| v.running_mode.as_ref()).map(|v| json!(runtime_mode_label(&json!(v)))).unwrap_or_else(|| json!("未配置监督预期")),
            "node" if config.vpn_expectation.as_ref().and_then(|v| v.expected_node.as_ref()).is_some() => json!(config.vpn_expectation.as_ref().unwrap().expected_node),
            "node" if confirmed_matches => confirmed["values"][id].clone(),
            "ip" if !config.expected_egress.is_empty() => json!(config.expected_egress.join(", ")),
            "ip" if config.allow_ip_change => json!("检测历史变化仅提示；受控会话固定本次基准"),
            "ip" => json!("按历史检测变化"),
            _ => config.value().ok().and_then(|v| v.get(id).cloned()).unwrap_or(Value::Null),
        };
        let target_source = if confirmed_matches { text(&confirmed["sources"], id) } else { "".into() };
        let proposed_text = match proposed {
            Some(values) if id == "runtime_mode" => match values[id].as_str().unwrap_or("") {
                "" => String::new(),
                _ => runtime_mode_label(&values[id]),
            },
            Some(values) => values[id].as_str().unwrap_or("").to_owned(),
            None => String::new(),
        };
        json!({"id":id,"title":title,"current":display(&actual,"未知"),"target":display(&target,"未配置"),"proposed":proposed_text,"source":source(id,&facts,&net,candidate),"target_source":if target_source.is_empty() { "已保存设置（手动或旧版，检测来源未记录）".to_owned() } else { target_source },"proposed_source":proposed.map(|v| text(&v["sources"],id)).unwrap_or_default()})
    }).collect())
}

fn unsupported_actions(plan: &mut Value) {
    let unsupported: Vec<Value> = plan["actions"].as_array().into_iter().flatten().filter_map(|action| {
        if !matches!(action["id"].as_str(), Some("timezone" | "locale" | "language" | "ipv6" | "watchdog" | "updater" | "flush_dns" | "start_proxy" | "reload_proxy" | "enable_tun" | "rules" | "reference")) {
            Some(json!({"id":action["id"],"detail":"当前原生写入器尚未支持此动作；确认执行会拒绝，未放宽验收。"}))
        } else { None }
    }).collect();
    if !unsupported.is_empty() {
        plan["unsupported_actions"] = json!(unsupported);
    }
}

fn setup_inspect(paths: Paths, mode: &str) -> Result<Value> {
    let host = host(paths, Authority::ReadOnly)?;
    let config = onboarding::setup_config(&host.storage, &host)?;
    let mut probe = config.clone();
    if !mode.is_empty() { probe.proxy_mode = mode.into(); }
    let (net, facts) = OnboardingSystem::network_and_local(&host, &probe)?;
    let confirmed = host.storage.read_json(
        &host.storage.paths.base().join("confirmed-environment.json"),
        Value::Null,
    )?;
    let recovery_required = host.storage.paths.base().join("setup-transaction.json").exists()
        || host.storage.paths.base().join("service-transaction.json").exists()
        || host
            .storage
            .paths
            .watch()
            .join("agent-install-transaction.json")
            .exists();
    Ok(
        json!({"status":"ok","observed_at":OnboardingSystem::now(&host),"initialized":host.storage.paths.config().is_file()&&!config.country.is_empty()&&!config.timezone.is_empty(),"rows":value_rows(&host,&config,Some((&net,&facts)),None)?,"candidates":facts["candidates"].as_array().cloned().unwrap_or_default(),"message":text(&facts,"proxy_detail").if_empty("本机读取完成；尚未联网检测"),"confirmed_at":if confirmed["policy"]==policy_digest(&config.value()?)? {confirmed["confirmed_at"].clone()} else {Value::Null},"recovery_required":recovery_required}),
    )
}

fn setup_detect(paths: Paths, request: &Request) -> Result<Value> {
    let host = host(paths, Authority::ReadOnly)?;
    let mode = request.value("mode").unwrap_or("auto");
    let mut candidate = onboarding::detect(
        &host.storage,
        &host,
        mode,
        request.flag("online"),
        &load_system_catalog(),
    )?;
    let config = onboarding::setup_config(&host.storage, &host)?;
    candidate["rows"] = json!(value_rows(
        &host,
        &config,
        None,
        Some(&candidate["values"])
    )?);
    candidate["message"] = json!("本轮实测候选；确认前不会保存环境基线或修改系统设置。");
    Ok(candidate)
}

fn setup_preview(paths: Paths, request: &Request) -> Result<Value> {
    let host = host(paths, Authority::ReadOnly)?;
    let id = missing(
        request.value("candidate-id"),
        "candidate_required",
        "请先完成环境检测",
    )?;
    let options = crate::bounded_input(request.input_limit())?;
    let mut plan = onboarding::preview(&host.storage, &host, id, &options, None)?;
    if id.starts_with(onboarding::CONFIRMED_PROTECTION_PREFIX) {
        // The wizard shows only the service actions for this plan. Rendering
        // environment rows here would take another full system observation.
        plan["rows"] = json!([]);
    } else {
        let config = onboarding::setup_config(&host.storage, &host)?;
        plan["rows"] = json!(value_rows(&host, &config, None, Some(&plan["values"]))?);
    }
    unsupported_actions(&mut plan);
    Ok(plan)
}

fn setup_apply(paths: Paths, request: &Request) -> Result<Value> {
    require_apply(request)?;
    let mut host = host(paths, Authority::ExplicitPermit)?;
    let candidate = missing(
        request.value("candidate-id"),
        "candidate_required",
        "请先完成环境检测",
    )?;
    let plan = missing(
        request.value("plan-id"),
        "plan_required",
        "请先预览并提交对应 plan-id",
    )?;
    let options = crate::bounded_input(request.input_limit())?;
    onboarding::apply(
        &host.storage.clone(),
        &mut host,
        candidate,
        &options,
        plan,
        None,
    )
}

fn sync_confirmed_environment_after_region_update(
    storage: &agent_watch_runtime::storage::StateStore,
    desired: &Config,
    measured_ip: Option<&str>,
) {
    let _op_lock = storage.lock("operation", None).ok();
    let confirmed_path = storage.paths.base().join("confirmed-environment.json");
    let mut confirmed = storage
        .read_json(&confirmed_path, Value::Null)
        .unwrap_or(Value::Null);
    if !confirmed.is_object() {
        confirmed = json!({
            "schema": 1,
            "values": {},
            "sources": {},
        });
    }
    if let Ok(cfg_val) = desired.value() {
        if let Ok(digest) = policy_digest(&cfg_val) {
            confirmed["policy"] = json!(digest);
        }
    }
    confirmed["vpn_expectation"] = json!(desired.vpn_expectation);
    confirmed["confirmed_at"] = json!(agent_watch_runtime::native::now());
    confirmed["values"]["country"] = json!(desired.country);
    confirmed["values"]["timezone"] = json!(desired.timezone);
    confirmed["values"]["locale"] = json!(desired.locale);
    if let Some(ip) = measured_ip.and_then(agent_watch_core::network::public_unicast) {
        confirmed["values"]["ip"] = json!(ip);
        confirmed["sources"]["ip"] = json!("环境设置同步确认");
        for family in agent_watch_core::policy::PolicyCatalog::families() {
            let lock_name = if family.id == "claude" {
                "session-guard".to_string()
            } else {
                format!("session-guard-{}", family.id)
            };
            let Ok(_session_lock) = storage.lock(&lock_name, None) else {
                continue;
            };
            let session_path = storage.paths.session_for(family.id);
            if session_path.is_file() {
                if let Ok(mut session) = storage.read_json(&session_path, Value::Null) {
                    let state = session.get("state").and_then(Value::as_str).unwrap_or("");
                    if state == "locked" || state == "ended" {
                        session["state"] = json!("ended");
                        session["baseline"]["ip"] = json!(ip);
                        session["baseline"]["country"] = json!(desired.country);
                        let _ = storage.atomic_json(&session_path, &session);
                    }
                }
            }
        }
    }
    let _ = storage.atomic_json(&confirmed_path, &confirmed);
}

fn attach_last_repair_info(storage: &agent_watch_runtime::storage::StateStore, plan: &mut Value) {
    if let Ok(last) = storage.read_json(&storage.paths.base().join("last-repair.json"), Value::Null) {
        if last.get("status").and_then(Value::as_str) == Some("ok") {
            let has_restorable = last["actions"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|item| {
                    matches!(item["action"]["id"].as_str(), Some("timezone" | "locale"))
                }));
            if has_restorable {
                if let Some(id) = last.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    plan["restorable_receipt_id"] = json!(id);
                }
            }
        }
    }
}

fn repair_dispatch(paths: Paths, request: &Request) -> Result<Value> {
    let mut host = host(
        paths,
        if request.flag("apply") {
            Authority::ExplicitPermit
        } else {
            Authority::ReadOnly
        },
    )?;
    let config = ConfigStore {
        storage: host.storage.clone(),
    }
    .load()?;
    let sync_system = !request.flag("no-system-sync");

    if request.command == "set-region" && request.flag("apply") {
        require_apply(request)?;
        let id = missing(
            request.value("plan-id"),
            "plan_required",
            "先预览并提交对应 plan-id",
        )?;
        let pending_path = host.storage.paths.base().join("pending-region-plan.json");
        let cached = host.storage.read_json(&pending_path, Value::Null)?;
        let (desired, cached_sync, measured_ip) = if cached.get("id").and_then(Value::as_str) == Some(id) {
            let cfg = Config::from_value(cached["desired_config"].clone())?;
            let sync_flag = cached
                .pointer("/target_summary/sync_system")
                .and_then(Value::as_bool)
                .unwrap_or(sync_system);
            let ip = cached
                .pointer("/target_summary/ip")
                .and_then(Value::as_str)
                .map(str::to_owned);
            (cfg, sync_flag, ip)
        } else {
            let fresh_plan = if let Some(manual_cc) = request.value("country") {
                repair::manual_region_plan(
                    &host,
                    &config,
                    &load_system_catalog(),
                    repair::ManualRegionSelection {
                        country: manual_cc,
                        timezone: request.value("timezone"),
                    },
                    sync_system,
                    None,
                )?
            } else {
                repair::region_plan_with_options(
                    &host,
                    &config,
                    &load_system_catalog(),
                    request.value("allow-country"),
                    sync_system,
                    None,
                )?
            };
            let cfg = Config::from_value(fresh_plan["desired_config"].clone())?;
            let ip = fresh_plan
                .pointer("/target_summary/ip")
                .and_then(Value::as_str)
                .map(str::to_owned);
            (cfg, sync_system, ip)
        };
        let storage = host.storage.clone();
        let receipt = repair::apply_plan_with_options(&storage, &mut host, &desired, id, cached_sync, None)?;
        if receipt.get("status").and_then(Value::as_str) == Some("ok") {
            sync_confirmed_environment_after_region_update(&storage, &desired, measured_ip.as_deref());
            let _ = std::fs::remove_file(&pending_path);
        }
        return Ok(receipt);
    }

    let plan = if request.command == "set-region" {
        if let Some(manual_cc) = request.value("country") {
            repair::manual_region_plan(
                &host,
                &config,
                &load_system_catalog(),
                repair::ManualRegionSelection {
                    country: manual_cc,
                    timezone: request.value("timezone"),
                },
                sync_system,
                None,
            )?
        } else {
            repair::region_plan_with_options(
                &host,
                &config,
                &load_system_catalog(),
                request.value("allow-country"),
                sync_system,
                None,
            )?
        }
    } else {
        repair::make_plan(&config, &RepairSystem::local(&host, &config)?, None)?
    };
    if !request.flag("apply") {
        let mut plan = plan;
        unsupported_actions(&mut plan);
        attach_last_repair_info(&host.storage, &mut plan);
        if request.command == "set-region" {
            let _ = host.storage.atomic_json(
                &host.storage.paths.base().join("pending-region-plan.json"),
                &plan,
            );
        }
        return Ok(plan);
    }
    require_apply(request)?;
    let id = missing(
        request.value("plan-id"),
        "plan_required",
        "先预览并提交对应 plan-id",
    )?;
    let desired = Config::from_value(plan["desired_config"].clone())?;
    repair::apply_plan(&host.storage.clone(), &mut host, &desired, id, None)
}

pub fn dispatch(request: &Request, paths: Paths) -> Result<Option<Value>> {
    match (request.command.as_str(), request.action.as_deref()) {
        ("setup", Some("inspect")) => Ok(Some(setup_inspect(
            paths,
            request.value("mode").unwrap_or("auto"),
        )?)),
        ("setup", Some("detect")) => Ok(Some(setup_detect(paths, request)?)),
        ("setup", Some("preview")) => Ok(Some(setup_preview(paths, request)?)),
        ("setup", Some("apply")) => Ok(Some(setup_apply(paths, request)?)),
        ("setup", Some("recover")) => crate::runtime::recover_maintenance(request, paths).map(Some),
        ("protection", Some("preview")) => {
            let host = host(paths, Authority::ReadOnly)?;
            Ok(Some(services::protection_preview(
                &host.storage,
                &host,
                &crate::bounded_input(request.input_limit())?,
            )?))
        }
        ("protection", Some("apply")) => {
            require_apply(request)?;
            let mut host = host(paths, Authority::ExplicitPermit)?;
            let changes = crate::bounded_input(request.input_limit())?;
            let id = missing(
                request.value("plan-id"),
                "plan_required",
                "先预览具体后台变更",
            )?;
            Ok(Some(services::protection_apply(
                &host.storage.clone(),
                &mut host,
                &changes,
                id,
            )?))
        }
        ("repair" | "fix" | "set-region", _) => Ok(Some(repair_dispatch(paths, request)?)),
        ("restore-settings", _) => {
            require_apply(request)?;
            let mut host = host(paths, Authority::ExplicitPermit)?;
            let config = ConfigStore {
                storage: host.storage.clone(),
            }
            .load()?;
            Ok(Some(repair::restore_settings(
                &host.storage.clone(),
                &mut host,
                missing(
                    request.receipt_id.as_deref(),
                    "receipt_required",
                    "需要对应修复回执",
                )?,
                &config,
            )?))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::runtime_mode_label;
    use serde_json::json;

    #[test]
    fn runtime_mode_labels_match_proxy_detail_wording() {
        assert_eq!(runtime_mode_label(&json!("rule")), "规则模式");
        assert_eq!(runtime_mode_label(&json!("global")), "全局模式");
        assert_eq!(runtime_mode_label(&json!("direct")), "直连模式");
        assert_eq!(runtime_mode_label(&json!("script")), "未知");
        assert_eq!(runtime_mode_label(&serde_json::Value::Null), "未知");
    }
}

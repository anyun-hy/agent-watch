//! Command dispatch policy shared by the executable and isolated contracts.
use agent_watch_core::{
    cli::Request,
    error::{CoreError, Result},
};
use agent_watch_runtime::{
    accounts::AccountStore,
    audit_store::{AuditOptions, AuditScope, AuditStore},
    channel_policy_status::StatusFrame,
    commands::SystemRunner,
    config_store::{policy_digest, ConfigStore},
    desktop_native::NativeDesktop,
    macos::{Authority, Macos},
    monitor_snapshot, native,
    network_client::{NetworkClient, UreqTransport},
    platform_mutator::NativePlatformMutator,
    region_catalog::load_system_catalog,
    services,
    session_store::SessionStore,
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};
static LISTENER_STREAM: std::sync::OnceLock<
    Arc<agent_watch_runtime::native_listener::ListenerStream>,
> = std::sync::OnceLock::new();
pub(crate) fn listener_stream() -> Option<Arc<agent_watch_runtime::native_listener::ListenerStream>> {
    LISTENER_STREAM.get().cloned()
}
pub type Host = Macos<Arc<SystemRunner>, UreqTransport, NativePlatformMutator>;
/// Commands which may mutate local or system state always require the parser's
/// explicit `--apply` acknowledgement before an adapter is invoked.
pub fn require_apply(request: &Request) -> Result<()> {
    let writes = matches!(
        (request.command.as_str(), request.action.as_deref()),
        ("config", Some("set" | "apply-cells" | "ipapi-key-save" | "ipapi-key-clear"))
            | ("conversation", Some("auth-save" | "auth-revoke" | "sync" | "export" | "import"))
            | ("account", Some("switch" | "save" | "unbind" | "clear-live" | "reconcile" | "sync-legacy" | "reset-cli" | "bind-env" | "unbind-env" | "recover" | "oauth-login"))
            | ("setup", Some("apply" | "recover"))
            | ("protection", Some("apply"))
    ) || matches!(
        request.command.as_str(),
        "restore-settings"
            | "services"
            | "launch"
            | "browser-launch"
            | "dns-leak-record"
            | "webrtc-risk-record"
    ) || (request.command == "update" && request.flag("recover"));
    if writes {
        request.require_apply()
    } else {
        Ok(())
    }
}
pub fn runner() -> Result<Arc<SystemRunner>> {
    let executable = std::env::current_exe()
        .map_err(|_| CoreError::new("executable_unavailable", "无法定位运行组件"))?;
    let packaged = executable
        .parent()
        .ok_or_else(|| CoreError::new("invalid_executable", "运行组件目录无效"))?
        .join("watch-native-observer");
    let mut runner = if packaged.is_file() {
        SystemRunner::new(&packaged)?
    } else if cfg!(debug_assertions) {
        SystemRunner::development()?
    } else {
        return Err(CoreError::new(
            "native_observer_missing",
            "缺少已打包的原生采样组件",
        ));
    };
    if let Some(stream) = LISTENER_STREAM.get() {
        runner = runner.with_listener_stream(stream.clone());
    }
    Ok(Arc::new(runner))
}
pub fn initialize_native_listener(request: &Request) -> Result<()> {
    match std::env::var("CW_NATIVE_LISTENER_STREAM") {
        Err(std::env::VarError::NotPresent) => return Ok(()),
        Ok(v) if v == "1" && matches!(request.command.as_str(), "daemon" | "proxy-check") => {}
        Ok(v) if v == "1" => {
            // If a daemon worker spawned a management subcommand (e.g. Dock auto-adopt `launch`)
            // and `CW_NATIVE_LISTENER_SUPERVISOR_PID` belongs to the outer collector rather than
            // our immediate parent, ignore the inherited listener stream instead of aborting.
            let ppid = std::os::unix::process::parent_id();
            let direct_supervisor = std::env::var("CW_NATIVE_LISTENER_SUPERVISOR_PID")
                .ok()
                .and_then(|raw| raw.trim().parse::<u32>().ok())
                .is_some_and(|sup| sup == ppid);
            if !direct_supervisor && std::env::var_os("CW_NATIVE_LISTENER_SUPERVISOR_PID").is_some() {
                return Ok(());
            }
            return Err(CoreError::new(
                "native_listener_arguments",
                "系统采样通道仅用于固定后台或只读代理检查",
            ));
        }
        _ => {
            return Err(CoreError::new(
                "native_listener_arguments",
                "系统采样通道仅用于固定后台或只读代理检查",
            ))
        }
    }
    let runner = runner()?;
    let exe = std::env::current_exe()
        .map_err(|_| CoreError::new("executable_unavailable", "无法定位原生组件"))?;
    let stream =
        agent_watch_runtime::native_listener::ListenerStream::start(runner, &exe)?;
    LISTENER_STREAM
        .set(stream)
        .map_err(|_| CoreError::new("native_listener_already_initialized", "采样通道已初始化"))
}
pub fn host(paths: Paths, authority: Authority) -> Result<Host> {
    let storage = StateStore::new(paths);
    let network = NetworkClient::new(Arc::new(UreqTransport), None)
        .map_err(|e| CoreError::new(&e.code, &e.detail))?
        .with_state_store(storage.clone());
    let mutator = NativePlatformMutator::new(storage.clone())?;
    Ok(Macos { request_evidence: true,
        runner: Arc::new(
            Arc::try_unwrap(runner()?)
                .map_err(|_| CoreError::new("runner_shared", "采样器初始化冲突"))?
                .with_listener_cache(storage.clone()),
        ),
        network,
        storage,
        authority,
        mutator,
        probes: Arc::new(agent_watch_runtime::online_probes::NativeProbes),
    })
}
pub(crate) fn process_component() -> Result<PathBuf> {
    let executable = std::env::current_exe()
        .map_err(|_| CoreError::new("executable_unavailable", "无法定位运行组件"))?;
    let candidate = executable.parent().unwrap().join("watch-process-control");
    if candidate.is_file() {
        Ok(candidate)
    } else if cfg!(debug_assertions) {
        native::built_process_control_path()
            .map(Into::into)
            .ok_or_else(|| CoreError::new("process_component_missing", "缺少原生进程组件"))
    } else {
        Err(CoreError::new(
            "process_component_missing",
            "缺少原生进程组件",
        ))
    }
}
fn project_session_heartbeat(
    status: &mut Value,
    session_id: &str,
    running: Option<bool>,
    heartbeat: &Value,
) {
    let matching = heartbeat["session_id"].as_str() == Some(session_id);
    let applicable = matching && heartbeat["stop_state"] != "session_changed";
    if status["phase"] != "ended"
        && applicable
        && heartbeat["persistence_error"] == "state_io_failed"
        && heartbeat["session_guard"]["reason"]["code"] == "egress_risk_persist_failed"
    {
        status["state"] = json!("locked");
        status["phase"] = json!("locked");
        status["reason"] = heartbeat["session_guard"]["reason"].clone();
    }
    if status["state"] == "locked" {
        if running == Some(false) {
            status["stop_state"] = json!("confirmed");
        } else if applicable {
            if heartbeat["stop_state"] != "confirmed" {
                status["stop_state"] = heartbeat["stop_state"].clone();
                status["stop_error"] = heartbeat["stop_error"].clone();
            }
        }
    }
}

pub fn session_view(host: &Host) -> Value {
    let now = native::now();
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&host.storage);
    let evidence = (ConfigStore { storage: host.storage.clone() }).load().ok()
        .map(|config| agent_watch_runtime::channel_policy_status::guard_summary(&frame, &config, now))
        .unwrap_or(Value::Null);
    session_view_from_frame(host, &frame, &evidence, now)
}

pub fn openai_session_view(host: &Host) -> Value {
    let now = native::now();
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&host.storage);
    let evidence = (ConfigStore {
        storage: host.storage.clone(),
    })
    .load()
    .ok()
    .map(|config| agent_watch_runtime::channel_policy_status::guard_summary(&frame, &config, now))
    .unwrap_or(Value::Null);
    session_view_for_family_from_frame(host, "openai", &frame, &evidence, now)
}

fn antigravity_session_view(host: &Host) -> Value {
    let now = native::now();
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&host.storage);
    let evidence = (ConfigStore {
        storage: host.storage.clone(),
    })
    .load()
    .ok()
    .map(|config| agent_watch_runtime::channel_policy_status::guard_summary(&frame, &config, now))
    .unwrap_or(Value::Null);
    session_view_for_family_from_frame(host, "antigravity", &frame, &evidence, now)
}

fn session_view_from_frame(host: &Host, frame: &Value, evidence: &Value, now: f64) -> Value {
    session_view_for_family_from_frame(host, "claude", frame, evidence, now)
}

fn session_view_for_family_from_frame(
    host: &Host,
    family: &'static str,
    frame: &Value,
    evidence: &Value,
    now: f64,
) -> Value {
    let row = evidence["families"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["family"] == family))
        .unwrap_or(&Value::Null);
    let state = &frame["families"][family];
    let running = (row["channel_permit"].is_object()
        && row["channel_permit"]["reason_code"] != "channel_inventory_incomplete")
        .then(|| {
            !state["active_member_pids"].as_array().is_none_or(Vec::is_empty)
                || !state["unmanaged_member_pids"].as_array().is_none_or(Vec::is_empty)
        });
    let unmanaged_only = row["channel_permit"]["reason_code"] == "unmanaged_existing_processes"
        && !state["unmanaged_member_pids"].as_array().is_none_or(Vec::is_empty);
    let unmanaged_reason = || {
        json!({
            "code": "unmanaged_existing_processes",
            "detail": "检测到尚未纳入 PF 内核双死锁保护作用域的客户端进程；请检查特权守护与 PF 内核锚点状态",
            "source": "channel_supervisor",
            "observed_at": now,
        })
    };
    match SessionStore::for_family(host.storage.clone(), family).load(now) {
        Ok(Some(s)) => {
            let mut status = agent_watch_core::session::status(&s, now, running);
            project_session_heartbeat(&mut status, &s.session_id, running, row);
            if s.state == agent_watch_core::session::Phase::Ended && unmanaged_only {
                status["state"] = json!("unmanaged");
                status["sampled_at"] = json!(now);
                status["reason"] = unmanaged_reason();
            } else if row["session_id"] == s.session_id && row["session_guard"]["current"].is_object() {
                status["current"] = row["session_guard"]["current"].clone();
            }
            status
        }
        Ok(None) if unmanaged_only => json!({
            "state": "unmanaged",
            "phase": "ended",
            "sampled_at": now,
            "reason": unmanaged_reason(),
        }),
        Ok(None) => json!({"state":if running==Some(false){"idle"}else{"missing"},
            "detail":if running==Some(false){"后台保护待命，无需操作"}else{"尚无受控启动会话"}}),
        Err(e) => json!({"state":"unknown","reason":{"code":e.code,"detail":e.message}}),
    }
}
fn background_service_detail(row: &Value) -> &'static str {
        let verified = row["execution_verified"] == true;
        match (
            row["id"].as_str().unwrap_or(""),
            row["state"].as_str().unwrap_or(""),
        ) {
            ("guard", "running") => "保护心跳与后台身份已确认",
            (_, "inactive") => "该后台任务已停用",
            ("updater", "unavailable") => "尚未配置本项目发布源或固定公钥",
            ("original", "scheduled") if verified => "原版独立运行，已确认最近巡检回执",
            ("original", "scheduled") => "原版任务已注册，最近巡检回执尚未确认；由原版独立管理",
            ("guard", "pending") => "保护后台运行中，正在等待有效保护证据",
            ("watchdog", "scheduled") if verified => "任务已注册，且已确认最近时区巡检回执",
            ("watchdog", "scheduled") => "任务已注册，等待或尚未确认最近执行回执",
            (_, "scheduled") => "任务已注册并按计划运行",
            (_, "mismatch") => "实际后台状态与已保存意愿不同",
            (_, "error") => "实际后台健康未通过核对",
            _ => "尚未取得完整后台运行证据",
        }
}
fn enrich_background_services(value: &mut Value) {
    let at = value["observed_at"].clone();
    for row in value["services"].as_array_mut().into_iter().flatten() {
        let detail = background_service_detail(row);
        if row["detail"].as_str().is_none_or(str::is_empty) {
            row["detail"] = json!(detail);
        }
        row["last_checked"] = at.clone();
    }
}
fn background(host: &Host) -> Result<Value> {
    let config = (ConfigStore { storage: host.storage.clone() }).load()?;
    let now = native::now();
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&host.storage);
    let frame = StatusFrame::new(&frame, &config, now);
    let evidence = frame.guard_summary();
    background_from_frame(host, &config, &frame, &evidence, now)
}
fn background_from_frame(host: &Host, config: &agent_watch_core::config::Config, frame: &StatusFrame<'_>, evidence: &Value, now: f64) -> Result<Value> {
    let health = host.backend_health_from_frame(frame, evidence);
    let mut value = services::service_status_with_health(host, config, health, now)?;
    enrich_background_services(&mut value);
    value["session_guard"] = session_view_from_frame(host, frame.value(), evidence, now);
    value["openai_session_guard"] =
        session_view_for_family_from_frame(host, "openai", frame.value(), evidence, now);
    value["antigravity_session_guard"] =
        session_view_for_family_from_frame(host, "antigravity", frame.value(), evidence, now);
    value["egress_reference"] = services::latest_egress_reference(&host.storage);
    Ok(value)
}
pub fn dispatch_read(request: &Request, paths: Paths) -> Result<Option<Value>> {
    if ![
        "self-check",
        "snapshot",
        "status",
        "service-status",
        "check",
        "checkdetail",
        "environment",
        "proxy-check",
        "dns-check",
    ]
    .contains(&request.command.as_str())
    {
        return Ok(None);
    }
    if request.command == "environment"
        && (request.flag("confirm-baseline")
            || request.action.as_deref() == Some("confirm-baseline"))
    {
        return Ok(None);
    }
    let mut host = host(paths, Authority::ReadOnly)?;
    match request.command.as_str() {
        "self-check" => {
            use agent_watch_runtime::commands::{ReadCommand, ReadRunner};
            use std::time::Duration;
            let current = std::env::current_exe()
                .map_err(|_| CoreError::new("runtime_incomplete", "无法定位运行组件"))?;
            let resources = current
                .parent()
                .ok_or_else(|| CoreError::new("runtime_incomplete", "运行组件路径无效"))?;
            let out = host.runner.run(
                ReadCommand::Plist(resources.join("BuildInfo.plist")),
                &[],
                Duration::from_secs(5),
                1024 * 1024,
            )?;
            if out.status != 0 {
                return Err(CoreError::new("runtime_incomplete", "缺少运行组件校验清单"));
            }
            let manifest = agent_watch_runtime::storage::strict_json(&out.stdout)?;
            if manifest["Architecture"] != "arm64" {
                return Err(CoreError::new(
                    "architecture_mismatch",
                    "运行组件不是 arm64",
                ));
            }
            let required = [
                "watch-engine",
                "watch-native-observer",
                "watch-process-control",
                "watch-admin.sh",
                "watch-native-collector.zsh",
            ];
            for name in required {
                let path = resources.join(name);
                let metadata = std::fs::symlink_metadata(&path)
                    .map_err(|_| CoreError::new("runtime_incomplete", "缺少原生运行组件"))?;
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.len() > 128 * 1024 * 1024
                {
                    return Err(CoreError::new("runtime_incomplete", "原生组件文件格式无效"));
                }
                let bytes = std::fs::read(path)
                    .map_err(|_| CoreError::new("runtime_incomplete", "原生运行组件不可读取"))?;
                if manifest["RuntimeHashes"][name] != agent_watch_runtime::storage::sha256(&bytes)
                {
                    return Err(CoreError::new(
                        "runtime_hash_mismatch",
                        "原生组件校验未通过",
                    ));
                }
            }
            ConfigStore {
                storage: host.storage.clone(),
            }
            .load()?;
            AccountStore::new(host.storage.clone(), super::ReadOnlyAccounts).status()?;
            Ok(Some(
                json!({"status":"ok","schema":1,"engine":"rust","component_integrity":true,"checks":14,"grants_launch_permission":false}),
            ))
        }
        "snapshot" => {
            let at = native::now();
            Ok(Some(
                monitor_snapshot::read(&host.storage, host.runner.as_ref(), !request.flag("without-channel-events"))
                    .unwrap_or_else(|e| monitor_snapshot::empty(&host.storage, at, &e.message)),
            ))
        }
        "service-status" => Ok(Some(background(&host)?)),
        "status" => {
            let config_store = ConfigStore {
                storage: host.storage.clone(),
            };
            let config = config_store.load()?;
            let legacy_openai_force_review = config_store.legacy_force_pending()?;
            let mut audit = host.storage.read_json(
                &host.storage.paths.base().join("last-audit.json"),
                Value::Null,
            )?;
            if audit["policy"] != policy_digest(&config.value()?)? {
                audit = Value::Null
            }
            let accounts = agent_watch_runtime::account_engine::UnifiedSlotEngine::status(
                &host.storage, host.runner.as_ref(), "claude", false,
            )?;
            let chatgpt_accounts = agent_watch_runtime::account_engine::UnifiedSlotEngine::status(
                &host.storage, host.runner.as_ref(), "chatgpt", false,
            )
                .unwrap_or_else(|err| json!({"error":err.message}));
            let env = host.environment().ok();
            let ai_versions =
                agent_watch_runtime::ai_versions::inspect(&host.storage, host.runner.as_ref());
            let claude_version = if !ai_versions.claude.desktop.selected_version.is_empty() {
                ai_versions.claude.desktop.selected_version.as_str()
            } else {
                env.as_ref()
                    .and_then(|v| v.pointer("/claude_app/version"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            };
            let claude_build = if !ai_versions.claude.desktop.selected_build.is_empty() {
                ai_versions.claude.desktop.selected_build.as_str()
            } else {
                env.as_ref()
                    .and_then(|v| v.pointer("/claude_app/build"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            };
            let chatgpt_version = if !ai_versions.chatgpt.desktop.selected_version.is_empty() {
                ai_versions.chatgpt.desktop.selected_version.as_str()
            } else {
                env.as_ref()
                    .and_then(|v| v.pointer("/chatgpt_app/version"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            };
            let chatgpt_build = if !ai_versions.chatgpt.desktop.selected_build.is_empty() {
                ai_versions.chatgpt.desktop.selected_build.as_str()
            } else {
                env.as_ref()
                    .and_then(|v| v.pointer("/chatgpt_app/build"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            };
            let now = native::now();
            let frame = agent_watch_runtime::channel_policy_status::read_frame(&host.storage);
            let frame = StatusFrame::new(&frame, &config, now);
            let evidence = frame.guard_summary();
            let policy_sync_state = frame.policy_sync_state();
            let service_status = background_from_frame(&host, &config, &frame, &evidence, now)?;
            let policy_matrix = config.query_policy_matrix(
                agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
                None,
                None,
            )?;
            let mut dynamic_agents = serde_json::Map::new();
            for ag in agent_watch_core::microkernel_catalog::CatalogRegistry::production().agents() {
                let idx_v2 = if ag.supports_accounts() {
                    agent_watch_runtime::account_engine::UnifiedSlotEngine::load_index_v2(
                        &host.storage,
                        ag.id,
                    )
                    .ok()
                } else {
                    None
                };
                dynamic_agents.insert(
                    ag.id.to_owned(),
                    json!({
                        "agent_id": ag.id,
                        "display_name": ag.display_name,
                        "supports_accounts": ag.supports_accounts(),
                        "selected_slot": idx_v2.as_ref().and_then(|i| i.selected_slot.clone()),
                        "index_revision": idx_v2.as_ref().map(|i| i.revision),
                        "clients": ag.clients.iter().map(|c| json!({
                            "client_id": c.client_id,
                            "role": c.role.as_str(),
                            "role_label": c.role_label,
                            "launch_target": c.launch_target.map(|t| t.as_str()),
                        })).collect::<Vec<_>>(),
                    }),
                );
            }
            Ok(Some(
                json!({"status":"ok","schema":2,"config":config.value()?,"policy_matrix":policy_matrix,"agents":Value::Object(dynamic_agents),"legacy_openai_force_review":legacy_openai_force_review,"accounts":accounts,"chatgpt_accounts":chatgpt_accounts,"audit":audit,"service_status":service_status,"netcoffee_lookup":audit["netcoffee_lookup"],"source_notices":audit.get("source_notices").unwrap_or(&json!([])),
                "policy_sync_state": policy_sync_state,
                "repair":host.storage.read_json(&host.storage.paths.base().join("last-repair.json"),Value::Null)?,"guard":evidence,
                "update_recovery_required":host.storage.paths.base().join("update-transaction.json").exists(),"update_status":agent_watch_runtime::update::read_update_status(&host.storage),"setup_recovery_required":host.storage.paths.base().join("setup-transaction.json").exists()||host.storage.paths.base().join("service-transaction.json").exists()||host.storage.paths.watch().join("agent-install-transaction.json").exists(),"proxy_groups":[],
                "claude_version":claude_version,
                "claude_build":claude_build,
                "chatgpt_version":chatgpt_version,
                "chatgpt_build":chatgpt_build,
                "ai_versions":ai_versions}),
            ))
        }
        "check" | "checkdetail" | "environment" | "proxy-check" | "dns-check" => {
            let environment = request.command == "environment";
            let scope = match request.command.as_str() {
                "proxy-check" => AuditScope::Proxy,
                "dns-check" => AuditScope::Dns,
                _ => AuditScope::Full,
            };
            let persist = if environment {
                request.flag("record")
            } else {
                !request.flag("no-report")
            };
            let zones = if scope == AuditScope::Full {
                load_system_catalog()
            } else {
                Default::default()
            };
            let store = AuditStore::new(host.storage.clone());
            let options = AuditOptions {
                online: request.flag("online"),
                persist,
                // Previews use the same freshness and collection as launch,
                // while the response below still grants no launch permission.
                launch: matches!(request.command.as_str(), "check" | "checkdetail"),
            };
            // The same stage announcements the launch path uses, so a launch
            // requirements preview shows which part of the check is running
            // rather than sitting still until the whole audit finishes.
            if !environment && scope == AuditScope::Full {
                agent_watch_runtime::setup_progress::emit(
                    agent_watch_runtime::setup_progress::Phase::CollectEvidence,
                );
            }
            let (audit, guard_diagnostics) = if environment {
                store.collect_environment_with_stun(
                    &mut host,
                    &zones,
                    request.launch_target(),
                    options,
                    request.flag("refresh-stun"),
                )?
            } else if scope == AuditScope::Full {
                let target = request.launch_target();
                let mut preview = store.collect_launch_preview(&mut host, &zones, target, options)?;
                // Same feature handlers as launch admission, over the display-only preview.
                let config = agent_watch_runtime::config_store::ConfigStore {
                    storage: host.storage.clone(),
                }
                .load()?;
                preview["microkernel_preflight"] =
                    match agent_watch_runtime::phase_executor::execute_preflight_via_microkernel_scheduler(
                        &host.storage,
                        &config,
                        target,
                        &preview,
                        agent_watch_runtime::native::now(),
                    ) {
                        Ok(report) => serde_json::to_value(&report).unwrap_or_default(),
                        Err(err) => serde_json::json!({"status": "blocked", "code": err.code, "message": err.message}),
                    };
                (preview, None)
            } else {
                (
                    store.collect_scope(&mut host, &zones, scope, options)?,
                    None,
                )
            };
            if !environment && scope == AuditScope::Full {
                agent_watch_runtime::setup_progress::emit(
                    agent_watch_runtime::setup_progress::Phase::VerifyLaunchConditions,
                );
            }
            Ok(Some(if environment {
                let mut receipt = agent_watch_runtime::environment_display::receipt(
                    &host.storage,
                    audit,
                    session_view(&host),
                    persist,
                )?;
                receipt["openai_session_guard"] = openai_session_view(&host);
                receipt["antigravity_session_guard"] = antigravity_session_view(&host);
                if let Some(ref trace) = guard_diagnostics {
                    if persist {
                        let _ = agent_watch_runtime::events::EventStore::new(host.storage.clone())
                            .record_guard_diagnostic(trace, agent_watch_runtime::native::now());
                        receipt["guard_diagnostics_recorded"] = serde_json::json!(true);
                    }
                    if let Ok(value) = serde_json::to_value(trace) {
                        receipt["guard_diagnostics"] = value;
                    }
                }
                receipt
            } else {
                audit
            }))
        }
        _ => unreachable!(),
    }
}

/// One recovery entry coordinates the existing component services. It does
/// not invent a second transaction format or override account/update recovery.
pub fn recover_maintenance(request: &Request, paths: Paths) -> Result<Value> {
    request.require_apply()?;
    let mut host = host(paths, Authority::ExplicitPermit)?;
    let storage = host.storage.clone();
    // Hold the maintenance recovery permit across all three coordinated journals
    // (`agent-install-transaction.json`, `service-transaction.json`, `setup-transaction.json`)
    // so simultaneous unfinished journals never deadlock each other with `recovery_required`.
    let _operation = storage.lock("operation", Some("maintenance"))?;
    let mut restored = Vec::new();
    if storage
        .paths
        .watch()
        .join("agent-install-transaction.json")
        .exists()
    {
        let uid = host.environment()?["uid"]
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .filter(|u| *u > 0)
            .ok_or_else(|| CoreError::new("uid_unavailable", "当前用户身份未确认"))?;
        let value = agent_watch_runtime::agent_install::recover(
            &storage,
            uid,
            &mut agent_watch_runtime::release_native::SystemExecutor,
        )?;
        if value["status"] == "partial" {
            return Ok(value);
        }
        restored.push(json!({"component":"agent","result":value}));
    }
    if storage
        .paths
        .base()
        .join("service-transaction.json")
        .exists()
    {
        let value = services::recover_maintenance(&storage, &mut host)?;
        if value["status"] == "partial" {
            return Ok(value);
        }
        restored.push(json!({"component":"services","result":value}));
    }
    if storage.paths.base().join("setup-transaction.json").exists() {
        let value = agent_watch_runtime::onboarding::recover_maintenance(&storage, &mut host)?;
        if value["status"] == "partial" {
            return Ok(value);
        }
        restored.push(json!({"component":"setup","result":value}));
    }
    let orphan_previous = storage.paths.watch().join(".runtime.previous");
    if orphan_previous.exists()
        && !storage
            .paths
            .watch()
            .join("agent-install-transaction.json")
            .exists()
        && !storage
            .paths
            .base()
            .join("update-transaction.json")
            .exists()
    {
        if storage.guarded(&orphan_previous).is_ok() {
            if let Ok(meta) = std::fs::symlink_metadata(&orphan_previous) {
                let cleaned = if meta.is_dir() && !meta.file_type().is_symlink() {
                    std::fs::remove_dir_all(&orphan_previous).is_ok()
                } else {
                    std::fs::remove_file(&orphan_previous).is_ok()
                };
                if cleaned {
                    restored.push(
                        json!({"component":"runtime_previous","result":{"status":"ok","cleaned":true}}),
                    );
                }
            }
        }
    }
    Ok(
        json!({"status":"ok","recovered":restored,"message":"已检查并恢复环境、服务和原生后台安装事务"}),
    )
}

/// Native command boundary. Parsing and explicit apply checks happen before
/// constructing any adapter capable of controlling the desktop.
pub enum OperationOutcome {
    Receipt(Value),
    CliExit(agent_watch_runtime::controlled::CliOutcome),
}
pub(crate) fn dispatch_launch(
    request: &Request,
    storage: &StateStore,
    desktop: &mut impl agent_watch_runtime::controlled::DesktopSystem,
) -> Result<OperationOutcome> {
    let controller = agent_watch_runtime::controlled::Controller::new(storage.clone());
    if request.launch_target().cli() {
        Ok(OperationOutcome::CliExit(controller.launch_cli(desktop, &request.child_args)?))
    } else {
        let _operation = storage.lock("operation", None)?;
        Ok(OperationOutcome::Receipt(
            controller.launch_with_held_operation_lock(desktop)?,
        ))
    }
}
pub(crate) fn native_desktop_for_request<R: agent_watch_runtime::commands::ReadRunner>(
    request: &Request,
    storage: &StateStore,
    runner: R,
    process_helper: PathBuf,
    authority: Authority,
) -> Result<NativeDesktop<R>> {
    let mut desktop = NativeDesktop::new(runner, process_helper, authority)?;
    desktop.set_discovery(agent_watch_runtime::target_discovery::DiscoveryHandle::for_home(&storage.paths.home));
    if request.command == "launch" {
        let target = request.launch_target();
        if target.cli() {
            desktop.select_cli(target, &storage.paths.home)?;
        } else if let Some(path) = request.value("target-bundle") {
            desktop.select_target_source(target, std::path::Path::new(path))?;
        } else if target == agent_watch_core::processes::LaunchTarget::ChatgptDesktop
            && desktop.select_chatgpt_account_client().is_ok()
        {
        } else {
            desktop.select_target(target)?;
        }
    }
    Ok(desktop)
}
fn check_antigravity_egress_gate(
    storage_for_gate: &StateStore,
    target_slot: Option<&str>,
) -> Result<()> {
    let cfg = ConfigStore { storage: storage_for_gate.clone() }.load()?;
    if !cfg.enabled { return Ok(()); }
    let sample = agent_watch_runtime::slot_passport_store::recent_switch_egress(storage_for_gate)
        .ok_or_else(|| CoreError::new("egress_evidence_missing", "缺少当前后台出口观测，暂不能切换账号"))?;
    let cc = sample.country.trim().to_ascii_uppercase();
    if cc.len() != 2 {
        return Err(CoreError::new("egress_evidence_missing", "后台未能确认当前出口国家或地区"));
    }
    if cc == "CN" {
        return Err(CoreError::new(
            "egress_cn_blocked",
            "当前出口位于中国大陆 (CN)，环境门禁已拦截切号与启动；请先连接海外纯净节点。",
        ));
    }
    let slot_passport = agent_watch_runtime::slot_passport_store::resolve_effective_slot_passport(
        storage_for_gate,
        agent_watch_core::processes::LaunchTarget::AntigravityDesktop,
        target_slot,
    );
    let expected_cc = slot_passport
        .as_ref()
        .map(|p| p.bound_country.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2)
        .unwrap_or_else(|| cfg.country.trim().to_ascii_uppercase());
    if expected_cc.len() == 2 && expected_cc != cc {
        return Err(CoreError::new(
            "egress_country_mismatch",
            &format!(
                "当前出口国家/地区 ({cc}) 与环境基准 ({expected_cc}) 不一致；请先在总控台核准当前出口或切换对应节点。"
            ),
        ));
    }
    Ok(())
}

pub fn dispatch_operations(request: &Request, paths: Paths) -> Result<Option<OperationOutcome>> {
    use agent_watch_runtime::{
        audit_store::AuditSystem, controlled::Controller,
        desktop_native::DesktopRuntime, receipt_store::ReceiptStore,
    };
    use std::time::Instant;
    if request.command == "process-exit" {
        use agent_watch_runtime::process_exit::{self, ExitPlan, ExitScope};
        let runner = runner()?;
        if request.action.as_deref() == Some("prepare") {
            let protected = request.value("protect-pid").map(|value| value.parse::<u32>()
                .map_err(|_| CoreError::new("invalid_arguments", "保护进程参数无效"))).transpose()?;
            let scope = ExitScope::parse_cli(
                request.value("scope"),
                request.value("client"),
                request.value("pid"),
            )?;
            let mut plan = process_exit::prepare_scoped(
                &runner,
                &paths,
                request.value("family").unwrap_or(""),
                false,
                scope,
                protected,
            )?;
            plan.force = request.flag("force");
            return Ok(Some(OperationOutcome::Receipt(serde_json::to_value(plan)
                .map_err(|_| CoreError::new("invalid_exit_plan", "退出计划编码失败"))?)));
        }
        request.require_apply()?;
        let plan: ExitPlan = serde_json::from_value(super::bounded_input(65536)?)
            .map_err(|_| CoreError::new("invalid_exit_plan", "退出计划格式无效"))?;
        if plan.force != request.flag("force") {
            return Err(CoreError::new("exit_action_mismatch", "确认的退出方式与计划不一致"));
        }
        let helper = process_component()?;
        let receipt = process_exit::execute(&runner, &paths, &plan,
            |process| agent_watch_runtime::desktop_native::request_appkit_quit(&helper, process))?;
        return Ok(Some(OperationOutcome::Receipt(serde_json::to_value(receipt)
            .map_err(|_| CoreError::new("invalid_exit_receipt", "退出回执编码失败"))?)));
    }
    if request.command == "evidence" {
        use agent_watch_core::evidence::{EvidenceAction, EvidenceRequest};
        let input: EvidenceRequest = serde_json::from_value(super::bounded_input(8192)?)
            .map_err(|_| CoreError::new("invalid_evidence_request", "检测请求格式无效"))?;
        input.validate()?;
        let expected_action = if request.action.as_deref() == Some("refresh") {
            request.require_apply()?;
            EvidenceAction::Refresh
        } else { EvidenceAction::Inspect };
        if input.action != expected_action { return Err(CoreError::new("invalid_evidence_request", "检测动作不一致")); }
        let result = agent_watch_runtime::evidence_client::request_daemon_evidence(
            &paths, &input, std::time::Duration::from_secs(agent_watch_core::evidence::REQUEST_TIMEOUT_SECONDS))?;
        return Ok(Some(OperationOutcome::Receipt(result)));
    }
    let account_action = request.command == "account"
        && matches!(
            request.action.as_deref(),
            Some("switch" | "reconcile" | "sync-legacy" | "reset-cli" | "recover" | "import" | "oauth-login")
        );
    let confirm_baseline = request.command == "environment" && request.flag("confirm-baseline");
    if !account_action
        && !confirm_baseline
        && !matches!(
            request.command.as_str(),
            "launch"
                | "browser-launch"
                | "guard-tick"
                | "dns-leak-record"
                | "webrtc-risk-record"
        )
    {
        return Ok(None);
    }
    if request.command != "guard-tick"
        && !(request.command == "account" && request.action.as_deref() == Some("import"))
    {
        request.require_apply()?;
    }
    let mut host = host(paths, Authority::ExplicitPermit)?;
    let storage = host.storage.clone();
    if confirm_baseline {
        let now = native::now();
        let mut current_cfg = ConfigStore {
            storage: storage.clone(),
        }
        .load()
        .unwrap_or_default();
        let last_detect = storage
            .read_json(
                &storage.paths.base().join("last-environment-detection.json"),
                Value::Null,
            )
            .unwrap_or(Value::Null);
        let confirmed_path = storage.paths.base().join("confirmed-environment.json");
        let existing_confirmed = storage
            .read_json(&confirmed_path, Value::Null)
            .unwrap_or(Value::Null);
        let mut confirmed = existing_confirmed.clone();
        if !confirmed.is_object() {
            confirmed = json!({
                "schema": 1,
                "observed_at": now,
                "values": {
                    "country": current_cfg.country,
                    "timezone": current_cfg.timezone,
                    "locale": current_cfg.locale,
                    "proxy_mode": current_cfg.proxy_mode,
                    "proxy_url": current_cfg.proxy_url,
                    "proxy_group": current_cfg.proxy_group,
                    "network_service": current_cfg.network_service,
                },
                "sources": {},
                "vpn_expectation": current_cfg.vpn_expectation,
            });
        }
        if confirmed.get("schema").is_none() {
            confirmed["schema"] = json!(1);
        }
        if !confirmed["values"].is_object() {
            confirmed["values"] = json!({});
        }
        if !confirmed["sources"].is_object() {
            confirmed["sources"] = json!({});
        }

        let target_ip = if let Some(ip) = request.value("ip").filter(|s| !s.trim().is_empty()) {
            ip.trim().to_owned()
        } else {
            let observed_ip = last_detect
                .pointer("/egress_reference/ip")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    last_detect
                        .pointer("/display_facts/online/trace/ip")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("");
            if !observed_ip.is_empty() {
                observed_ip.to_owned()
            } else {
                use agent_watch_runtime::vpn_observer::{
                    resolve_effective_probe_route, EffectiveProbeRoute,
                };
                let frame = agent_watch_runtime::channel_policy_status::read_frame(&storage);
                let frame_ip = frame
                    .pointer("/live_egress/ip")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !frame_ip.is_empty() {
                    frame_ip.to_owned()
                } else {
                    let route_ep = match resolve_effective_probe_route(&storage, &current_cfg, None)
                    {
                        EffectiveProbeRoute::ManagedProxy { endpoint, .. }
                        | EffectiveProbeRoute::ExternalProxy { endpoint, .. } => Some(endpoint),
                        EffectiveProbeRoute::ExternalPureTun { .. } => None,
                        EffectiveProbeRoute::ManagedInactiveFailClosed { reason } => {
                            return Err(CoreError::new("proxy_unverified", &reason));
                        }
                        EffectiveProbeRoute::DirectHost => None,
                    };
                    let egress = host.network.fast_egress_via(route_ep.as_deref());
                    egress
                        .data
                        .as_ref()
                        .and_then(|d| d.get("ip"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned()
                }
            }
        };
        let valid_target_ip = agent_watch_core::network::public_unicast(&target_ip)
            .ok_or_else(|| CoreError::new("invalid_ip", "实测出口 IP 无效或非公网单播 IP"))?;

        let detected_country = last_detect
            .pointer("/egress_reference/country")
            .or_else(|| last_detect.pointer("/display_facts/online/geo/country"))
            .or_else(|| last_detect.pointer("/display_facts/online/trace/loc"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
            .or_else(|| {
                (!current_cfg.country.is_empty()).then(|| current_cfg.country.clone())
            });

        let explicit_node = request
            .value("node")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let supervision_frame_snapshot =
            agent_watch_runtime::channel_policy_status::read_frame(&storage);
        let raw_vpn_obs = supervision_frame_snapshot
            .pointer("/vpn_supervision/observation")
            .filter(|v| v.is_object())
            .cloned()
            .or_else(|| {
                storage
                    .read_json(&storage.paths.base().join("vpn-observation.json"), Value::Null)
                    .ok()
                    .filter(|v| v.is_object())
            });
        let parsed_vpn_obs = raw_vpn_obs
            .as_ref()
            .and_then(|v| serde_json::from_value::<agent_watch_core::vpn::VpnObservation>(v.clone()).ok());

        let node_name = explicit_node
            .clone()
            .or_else(|| {
                last_detect
                    .pointer("/display_facts/local/tag/api/selected_node")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .or_else(|| {
                raw_vpn_obs.as_ref().and_then(|v| {
                    v.pointer("/selected_node/value")
                        .or_else(|| v.get("selected_node"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
            })
            .or_else(|| {
                current_cfg
                    .vpn_expectation
                    .as_ref()
                    .and_then(|e| e.expected_node.clone())
                    .filter(|s| !s.is_empty())
            });

        let _op_lock = storage.lock("operation", None)?;
        if storage.paths.config().is_file()
            && current_cfg.effective_vpn_source_mode()
                == agent_watch_core::vpn_profile::VpnSourceMode::External
            && !current_cfg.requires_backend_migration_setup()
        {
            let mut next_cfg = current_cfg.clone();
            let mut cfg_dirty = false;
            if let Some(ref cc) = detected_country {
                if next_cfg.country != *cc {
                    next_cfg.country = cc.clone();
                    cfg_dirty = true;
                }
            }
            if let Some(mut candidate) = parsed_vpn_obs
                .as_ref()
                .and_then(|obs| obs.to_candidate_expectation().ok())
            {
                if let Some(ref explicit) = explicit_node {
                    candidate.expected_node = Some(explicit.clone());
                } else if candidate.expected_node.is_none() && node_name.is_some() {
                    candidate.expected_node = node_name.clone();
                }
                candidate.expected_chain.clear();
                candidate.expected_rules_digest = None;
                if !candidate.proxy_mode.is_empty() && next_cfg.proxy_mode != candidate.proxy_mode {
                    next_cfg.proxy_mode = candidate.proxy_mode.clone();
                    cfg_dirty = true;
                }
                if !candidate.proxy_url.is_empty() && next_cfg.proxy_url != candidate.proxy_url {
                    next_cfg.proxy_url = candidate.proxy_url.clone();
                    cfg_dirty = true;
                }
                if !candidate.proxy_group.is_empty()
                    && next_cfg.proxy_group != candidate.proxy_group
                {
                    next_cfg.proxy_group = candidate.proxy_group.clone();
                    cfg_dirty = true;
                }
                if candidate
                    .bind_top_level_authority(
                        &next_cfg.proxy_mode,
                        &next_cfg.proxy_url,
                        &next_cfg.proxy_group,
                    )
                    .is_ok()
                    && next_cfg.vpn_expectation.as_ref() != Some(&candidate)
                {
                    next_cfg.vpn_expectation = Some(candidate);
                    cfg_dirty = true;
                }
            } else if let Some(mut exp) = next_cfg
                .vpn_expectation
                .clone()
                .filter(|e| e.configured)
            {
                let mut exp_dirty = false;
                if let Some(ref resolved_node) = node_name {
                    if exp.expected_node.as_deref() != Some(resolved_node.as_str()) {
                        exp.expected_node = Some(resolved_node.clone());
                        exp_dirty = true;
                    }
                }
                if !exp.expected_chain.is_empty() {
                    exp.expected_chain.clear();
                    exp_dirty = true;
                }
                if exp.expected_rules_digest.is_some() {
                    exp.expected_rules_digest = None;
                    exp_dirty = true;
                }
                if exp_dirty {
                    next_cfg.vpn_expectation = Some(exp);
                    cfg_dirty = true;
                }
            }
            if cfg_dirty {
                if let Ok(next_val) = next_cfg.value() {
                    if let Ok(validated) = agent_watch_core::config::Config::from_value(next_val) {
                        if let Ok(wire) = validated.value() {
                            storage.atomic_json(&storage.paths.config(), &wire)?;
                            current_cfg = validated;
                        }
                    }
                }
            }
        }

        let same_target_ip = |raw: Option<&Value>| -> bool {
            raw.and_then(Value::as_str)
                .and_then(|s| agent_watch_core::network::public_unicast(s.trim()))
                .as_deref()
                == Some(valid_target_ip.as_str())
        };
        let prev_confirmed_same_ip = same_target_ip(existing_confirmed.pointer("/values/ip"));

        if let Ok(cfg_val) = current_cfg.value() {
            if let Ok(digest) = policy_digest(&cfg_val) {
                confirmed["policy"] = json!(digest);
            }
        }
        if let Some(ref exp) = current_cfg.vpn_expectation {
            confirmed["vpn_expectation"] = json!(exp);
        }
        if let Some(ref obs_val) = raw_vpn_obs {
            confirmed["vpn_observation"] = obs_val.clone();
        }
        confirmed["values"]["ip"] = json!(valid_target_ip);
        if let Some(ref cc) = detected_country {
            confirmed["values"]["country"] = json!(cc);
        }
        if let Some(node) = node_name {
            if !node.is_empty() {
                confirmed["values"]["node"] = json!(node);
            }
        }
        confirmed["observed_at"] = json!(now);
        confirmed["confirmed_at"] = json!(now);
        if !prev_confirmed_same_ip {
            if let Some(obj) = confirmed.as_object_mut() {
                obj.remove("accepted_at");
                obj.remove("ip_first_seen_at");
            }
        }
        confirmed["sources"]["ip"] = json!("主公手动核准新出口基准");
        storage.atomic_json(&confirmed_path, &confirmed)?;

        {
            let _obs_lock = storage.lock("observations", None)?;
            let history_path = storage.paths.base().join("ip-history.json");
            let existing_history = storage
                .read_json(&history_path, json!([]))
                .unwrap_or_else(|_| json!([]));
            let push_time = |out: &mut Vec<f64>, raw: Option<&Value>| {
                if let Some(t) = raw.and_then(Value::as_f64).filter(|t| t.is_finite() && *t > 0.0) {
                    out.push(t);
                }
            };
            let mut candidates = Vec::new();
            let last_audit = storage
                .read_json(&storage.paths.base().join("last-audit.json"), Value::Null)
                .unwrap_or(Value::Null);
            for doc in [&last_detect, &last_audit] {
                if same_target_ip(doc.pointer("/egress_reference/ip")) {
                    push_time(&mut candidates, doc.get("observed_at"));
                    push_time(&mut candidates, doc.pointer("/egress_reference/observed_at"));
                    push_time(&mut candidates, doc.pointer("/egress_reference/checked_at"));
                } else if doc.pointer("/egress_reference/ip").is_none()
                    && same_target_ip(doc.pointer("/display_facts/online/trace/ip"))
                {
                    push_time(&mut candidates, doc.get("observed_at"));
                    push_time(
                        &mut candidates,
                        doc.pointer("/display_facts/online/source_times/trace"),
                    );
                }
            }
            let supervision_frame = agent_watch_runtime::channel_policy_status::read_frame(&storage);
            if same_target_ip(supervision_frame.pointer("/live_egress/ip")) {
                push_time(
                    &mut candidates,
                    supervision_frame.pointer("/live_egress/observed_at"),
                );
            }
            if prev_confirmed_same_ip {
                let ip_source = existing_confirmed
                    .pointer("/sources/ip")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !matches!(ip_source, "主公手动核准新出口基准" | "环境设置同步确认") {
                    push_time(&mut candidates, existing_confirmed.get("observed_at"));
                    push_time(&mut candidates, existing_confirmed.get("accepted_at"));
                } else if existing_confirmed.get("confirmed_at").is_none() {
                    push_time(&mut candidates, existing_confirmed.get("accepted_at"));
                }
                push_time(&mut candidates, existing_confirmed.get("confirmed_at"));
                push_time(&mut candidates, existing_confirmed.get("ip_first_seen_at"));
            }
            for family in ["claude", "openai", "antigravity"] {
                let session_path = storage.paths.session_for(family);
                if let Ok(session) = storage.read_json(&session_path, Value::Null) {
                    let state = session.get("state").and_then(Value::as_str).unwrap_or("");
                    if state != "ended" && same_target_ip(session.pointer("/baseline/ip")) {
                        push_time(&mut candidates, session.pointer("/baseline/observed_at"));
                    }
                }
            }
            let scrubbed =
                agent_watch_runtime::audit_store::scrub_ip_history_for_confirmed_baseline(
                    &storage,
                    &existing_history,
                    &valid_target_ip,
                    &candidates,
                    now,
                );
            let _ = storage.atomic_json(&history_path, &json!(scrubbed));
        }

        for family_spec in agent_watch_core::policy::PolicyCatalog::families() {
            let family = family_spec.id;
            let lock_name = if family == "claude" {
                "session-guard".to_string()
            } else {
                format!("session-guard-{family}")
            };
            let _session_lock = storage.lock(&lock_name, None)?;
            let session_path = storage.paths.session_for(family);
            if session_path.is_file() {
                if let Ok(mut session) = storage.read_json(&session_path, Value::Null) {
                    if session.is_object() {
                        let state = session.get("state").and_then(Value::as_str).unwrap_or("");
                        if state == "locked" || state == "ended" {
                            let prev_session_same_ip =
                                same_target_ip(session.pointer("/baseline/ip"));
                            session["state"] = json!("ended");
                            session["ended_at"] = json!(now);
                            if !session["baseline"].is_object() {
                                session["baseline"] = json!({});
                            }
                            session["baseline"]["ip"] = json!(valid_target_ip);
                            if let Some(cc) = confirmed["values"]["country"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                            {
                                session["baseline"]["country"] = json!(cc);
                            }
                            if !prev_session_same_ip
                                || session["baseline"].get("observed_at").is_none()
                            {
                                session["baseline"]["observed_at"] = json!(now);
                            }
                            if let Some(obj) = session.as_object_mut() {
                                obj.remove("reason");
                                obj.remove("locked_at");
                                obj.remove("group_rechecking");
                                obj.remove("group_continuity_v1");
                            }
                            let _ = storage.atomic_json(&session_path, &session);
                        }
                    }
                }
            }
        }
        agent_watch_runtime::native::notify_channel_update();

        return Ok(Some(OperationOutcome::Receipt(json!({
            "status": "ok",
            "confirmed_ip": valid_target_ip,
            "message": format!("已成功核准出口基准为 {}", valid_target_ip)
        }))));
    }
    if matches!(
        request.command.as_str(),
        "dns-leak-record" | "webrtc-risk-record"
    ) {
        let value = super::bounded_input(request.input_limit())?;
        let probe = value.get("probe").unwrap_or(&value);
        let expected = value.get("expected_context").and_then(Value::as_str);
        let expected_ip = value.get("expected_ip").and_then(Value::as_str);
        let mut probe_val = probe.clone();
        if let Some(ip) = expected_ip {
            probe_val["expected_ip"] = json!(ip);
        }
        let config = ConfigStore {
            storage: storage.clone(),
        }
        .load()?;
        let local = AuditSystem::local(&host, &config)?;
        let receipts = ReceiptStore { storage };
        if request.command == "dns-leak-record" {
            let receipt = receipts.record_dns(&probe_val, &local, expected, native::now())?;
            let context = receipt["context"].as_str().unwrap_or("");
            let current =
                receipts.dns_status(context, false, native::now(), |at| format!("{at:.0}"));
            return Ok(Some(OperationOutcome::Receipt(
                json!({"status":"ok","context_id":receipt["context"],"sampled_at":receipt["finished_at"],"dns_row":agent_watch_core::receipts::dns_row(&current),"receipt":receipt}),
            )));
        }
        return Ok(Some(OperationOutcome::Receipt(
            json!({"status":"ok","receipt":receipts.record_webrtc(&probe_val,&local,expected,native::now())?}),
        )));
    }
    if request.command == "browser-launch" {
        let product = request.value("product").unwrap_or("");
        let slot = request.value("slot").unwrap_or("");
        let url = request.value("url");
        let network = host.network.clone();
        let receipt = agent_watch_runtime::controlled_browser::launch_controlled_browser(
            &storage,
            &mut host,
            &network,
            product,
            slot,
            url,
        )?;
        return Ok(Some(OperationOutcome::Receipt(receipt)));
    }
    if account_action
        && request.action.as_deref() == Some("oauth-login")
        && request.resolved_account_agent_id().ok() == Some("antigravity")
    {
        use agent_watch_runtime::accounts::antigravity_oauth::{
            run_interactive_oauth_login, OAuthLoginMode,
        };
        let slot = request.target.as_deref().unwrap_or("");
        let mode = OAuthLoginMode::parse(request.value("mode"))?;
        let auto_open_browser = !request.flag("no-browser");
        let network = host.network.clone();
        let storage_for_gate = storage.clone();
        let mut stdout = std::io::stdout();
        let res = run_interactive_oauth_login(
            &storage,
            &mut host,
            &network,
            slot,
            mode,
            auto_open_browser,
            || check_antigravity_egress_gate(&storage_for_gate, Some(slot)),
            &mut stdout,
        );
        return Ok(Some(OperationOutcome::CliExit(match res {
            Ok(()) => agent_watch_runtime::controlled::CliOutcome {
                exit_code: 0,
                diagnostic: None,
            },
            Err(err) => {
                use std::io::Write;
                let lang = std::env::var("CW_UI_LANG")
                    .ok()
                    .map(|v| agent_watch_core::i18n::UiLanguage::from_tag(&v))
                    .unwrap_or(agent_watch_core::i18n::UiLanguage::ZhHans);
                let localized = agent_watch_core::i18n::localize_str(&err.message, lang);
                let line = json!({
                    "event": "error",
                    "code": err.code,
                    "message": localized,
                });
                let _ = writeln!(stdout, "{line}");
                let _ = stdout.flush();
                agent_watch_runtime::controlled::CliOutcome {
                    exit_code: 4,
                    diagnostic: None,
                }
            }
        })));
    }
    let authority = if request.flag("apply") || request.command == "guard-tick" {
        Authority::ExplicitPermit
    } else {
        Authority::ReadOnly
    };
    let process_helper = process_component()?;
    let mut desktop = native_desktop_for_request(request, &storage, host.runner.clone(), process_helper, authority)?;
    if account_action {
        let product = request.resolved_account_agent_id()?;
        let action = request.action.as_deref();
        let runner_for_engine = host.runner.clone();

        if action == Some("switch") {
            let extra = super::optional_bounded_input(65536);
            let op_id_opt = extra
                .as_ref()
                .and_then(|v| v.get("operation_id"))
                .and_then(Value::as_str);
            let copy_only = request.flag("copy-only");
            let isolated_cli = request.flag("isolated-cli");
            let launch_after = !request.flag("no-launch") && !copy_only;
            let requested_hot_reload = request.flag("hot-reload")
                || extra
                    .as_ref()
                    .and_then(|v| v.get("hot_reload"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let target_arg = request
                .target
                .as_deref()
                .ok_or_else(|| CoreError::new("invalid_account", "请选择目标账号槽位"))?;
            let canonical_client_opt = request.resolved_client_id(product)?;

            // R38: Isolated CLI container launch (`--isolated-cli`) and CLI command copy (`--copy-only`)
            // MUST NOT be recorded as shared account switches or overwrite `selected_slot`!
            if isolated_cli || copy_only {
                let res = agent_watch_runtime::account_engine::UnifiedSlotEngine::execute_isolated_cli_or_command_generation(
                    &storage,
                    product,
                    target_arg,
                    |manifest, resolved_slot| {
                        let sw_adapter = verified_engine_switch_registry()?.require(manifest.id)?;
                        sw_adapter.execute_isolated_or_copy_command(
                            &storage,
                            resolved_slot,
                            canonical_client_opt,
                            isolated_cli,
                            copy_only,
                            extra.as_ref(),
                        )
                    },
                )?;
                return Ok(Some(OperationOutcome::Receipt(res)));
            }

            let assembly =
                agent_watch_runtime::phase_executor::VerifiedRuntimeAssembly::production();
            let switch_registry = verified_engine_switch_registry()?;
            let sw_adapter = switch_registry.require(product)?;
            let request_binding = json!({
                "ack_unverified_version": request.flag("ack-unverified-version"),
                "native_options": extra,
            });
            let mut runtime_pair = Some((desktop, host));
            let res = agent_watch_runtime::account_engine::UnifiedSlotEngine::execute_switch_with_driver_in(
                &storage,
                &assembly.catalog,
                &assembly.account_adapters,
                &assembly.phase_handlers,
                &assembly.conversation_adapters,
                runner_for_engine.as_ref(),
                product,
                target_arg,
                canonical_client_opt,
                launch_after,
                requested_hot_reload,
                op_id_opt,
                Some(&request_binding),
                |_manifest, canonical_client_id, effective_hot_reload, driver| {
                    let (desk, h) = runtime_pair
                        .take()
                        .ok_or_else(|| CoreError::new("switch_host_consumed", "切换宿主不可重复消费"))?;
                    sw_adapter.execute_shared_switch(
                        request,
                        &storage,
                        desk,
                        h,
                        target_arg,
                        canonical_client_id,
                        launch_after,
                        effective_hot_reload,
                        extra.as_ref(),
                        driver,
                    )
                },
            )?;
            return Ok(Some(OperationOutcome::Receipt(res)));
        }

        if action == Some("recover") {
            let res = agent_watch_runtime::account_engine::UnifiedSlotEngine::recover_transactions(
                &storage,
                runner_for_engine.as_ref(),
                product,
            )?;
            return Ok(Some(OperationOutcome::Receipt(res)));
        }

        let res = match action {
            Some("import") => {
                agent_watch_runtime::account_engine::UnifiedSlotEngine::import_accounts_via_adapter(
                    &storage,
                    runner_for_engine.as_ref(),
                    product,
                    request.flag("apply"),
                )?
            }
            Some("reconcile") => {
                let target = request.target.as_deref().ok_or_else(|| {
                    CoreError::new("invalid_account", "需要有效大写字母账号槽位（A、B、C…）")
                })?;
                let allow_ov = request.flag("allow-overwrite");
                let sync_leg = request.flag("sync-legacy");
                let confirm_opt: Option<
                    agent_watch_runtime::account_engine::DestructiveAccountConfirmation,
                > = if allow_ov {
                    let raw_conf = super::bounded_input(8192).map_err(|_| {
                        CoreError::new(
                            "missing_destructive_confirmation",
                            "覆盖已有账号槽位必须提交确认绑定的 DestructiveAccountConfirmation JSON",
                        )
                    })?;
                    Some(serde_json::from_value(raw_conf).map_err(|_| {
                        CoreError::new(
                            "invalid_destructive_confirmation",
                            "账号覆盖确认数据结构格式无效",
                        )
                    })?)
                } else {
                    None
                };
                agent_watch_runtime::account_engine::UnifiedSlotEngine::reconcile_slot_via_adapter(
                    &storage,
                    runner_for_engine.as_ref(),
                    product,
                    target,
                    allow_ov,
                    sync_leg,
                    confirm_opt.as_ref(),
                )?
            }
            Some("sync-legacy") => {
                agent_watch_runtime::account_engine::UnifiedSlotEngine::sync_legacy_slots_via_adapter(
                    &storage,
                    runner_for_engine.as_ref(),
                    product,
                )?
            }
            Some("reset-cli") => {
                let target = request.target.as_deref().ok_or_else(|| {
                    CoreError::new("invalid_account", "需要有效大写字母账号槽位（A、B、C…）")
                })?;
                let raw_conf = super::bounded_input(8192).map_err(|_| {
                    CoreError::new(
                        "missing_destructive_confirmation",
                        "重置 CLI 登录资料必须提交确认绑定的 DestructiveAccountConfirmation JSON",
                    )
                })?;
                let confirm: agent_watch_runtime::account_engine::DestructiveAccountConfirmation =
                    serde_json::from_value(raw_conf).map_err(|_| {
                        CoreError::new(
                            "invalid_destructive_confirmation",
                            "CLI 重置确认数据结构格式无效",
                        )
                    })?;
                agent_watch_runtime::account_engine::UnifiedSlotEngine::reset_cli_login_with_confirmation(
                    &storage,
                    runner_for_engine.as_ref(),
                    product,
                    target,
                    &confirm,
                )?
            }
            other => {
                return Err(CoreError::new(
                    "unsupported_action",
                    &format!("产品 {product} 不支持账号动作 {:?}", other),
                ))
            }
        };
        return Ok(Some(OperationOutcome::Receipt(res)));
    }
    let mut desktop_runtime = DesktopRuntime {
        desktop: &mut desktop,
        network: host.network.clone(),
        system: &mut host,
        storage: storage.clone(),
        started: Instant::now(),
        cli: None,
    };
    if request.command == "launch" {
        Ok(Some(dispatch_launch(request, &storage, &mut desktop_runtime)?))
    } else {
        Ok(Some(OperationOutcome::Receipt(
            Controller::new(storage).guard_tick(&mut desktop_runtime)?,
        )))
    }
}

type EngineDesktop = NativeDesktop<Arc<SystemRunner>>;

pub(crate) trait EngineSwitchAdapter: Send + Sync {
    fn agent_id(&self) -> &'static str;

    fn execute_isolated_or_copy_command(
        &self,
        _storage: &StateStore,
        _resolved_slot: &str,
        _canonical_client_id: Option<&str>,
        _isolated_cli: bool,
        _copy_only: bool,
        _extra: Option<&Value>,
    ) -> Result<Value> {
        Err(CoreError::new(
            "unsupported_action",
            &format!("产品 {} 不支持独立容器 CLI 或仅复制启动命令操作", self.agent_id()),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_shared_switch(
        &self,
        request: &Request,
        storage: &StateStore,
        desktop: EngineDesktop,
        host: Host,
        target_arg: &str,
        canonical_client_id: Option<&str>,
        launch_after: bool,
        effective_hot_reload: bool,
        extra: Option<&Value>,
        driver: &mut agent_watch_runtime::account_engine::AccountTxStageDriver<'_>,
    ) -> Result<Value>;
}

struct ClaudeEngineSwitchAdapter;
impl EngineSwitchAdapter for ClaudeEngineSwitchAdapter {
    fn agent_id(&self) -> &'static str {
        "claude"
    }

    fn execute_shared_switch(
        &self,
        request: &Request,
        storage: &StateStore,
        mut desktop: EngineDesktop,
        host: Host,
        target_arg: &str,
        _canonical_client_id: Option<&str>,
        launch_after: bool,
        _effective_hot_reload: bool,
        _extra: Option<&Value>,
        driver: &mut agent_watch_runtime::account_engine::AccountTxStageDriver<'_>,
    ) -> Result<Value> {
        use agent_watch_runtime::{account_native::AccountRuntimeHost, controlled::Controller};
        desktop.select_target(agent_watch_core::processes::LaunchTarget::ClaudeDesktop)?;
        let config = ConfigStore { storage: storage.clone() }.load()?;
        let native = AccountRuntimeHost {
            storage: storage.clone(),
            controller: Controller::new(storage.clone()),
            desktop,
            network: host.network.clone(),
            system: host,
        };
        AccountStore::new(storage.clone(), native)
            .switch_with_stage_driver(
                target_arg,
                &config,
                request.flag("ack-unverified-version"),
                launch_after,
                Some(driver),
            )
            .map(|result| result.value())
    }
}

struct ChatGptEngineSwitchAdapter;
impl EngineSwitchAdapter for ChatGptEngineSwitchAdapter {
    fn agent_id(&self) -> &'static str {
        "chatgpt"
    }

    fn execute_shared_switch(
        &self,
        _request: &Request,
        storage: &StateStore,
        mut desktop: EngineDesktop,
        mut host: Host,
        target_arg: &str,
        _canonical_client_id: Option<&str>,
        launch_after: bool,
        _effective_hot_reload: bool,
        _extra: Option<&Value>,
        driver: &mut agent_watch_runtime::account_engine::AccountTxStageDriver<'_>,
    ) -> Result<Value> {
        use agent_watch_runtime::{
            account_engine::AccountTxStage, controlled::Controller, desktop_native::DesktopRuntime,
        };
        use std::time::Instant;
        let slot = agent_watch_runtime::accounts::chatgpt::Slot::parse(Some(target_arg))?;
        match desktop.select_chatgpt_account_client() {
            Ok(()) => {
                let mut runtime = DesktopRuntime {
                    desktop: &mut desktop,
                    network: host.network.clone(),
                    system: &mut host,
                    storage: storage.clone(),
                    started: Instant::now(),
                    cli: None,
                };
                Controller::new(storage.clone()).switch_chatgpt_account_with_stage_driver(
                    &mut runtime,
                    slot,
                    launch_after,
                    Some(driver),
                )
            }
            Err(e) if !launch_after && e.code == "unsupported_chatgpt_profile" => {
                let _operation = storage.lock("operation", None)?;
                let _launch = storage.lock("launch", None)?;
                desktop.check_no_legacy_chatgpt_running()?;
                let cli_pids = agent_watch_runtime::process_exit::active_family_cli_pids(
                    &desktop.runner,
                    &storage.paths,
                    "openai",
                    true,
                )?;
                if !cli_pids.is_empty() {
                    let pids_str = cli_pids
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(CoreError::new(
                        "cli_still_running",
                        &format!(
                            "检测到仍有运行中的 Codex CLI 或 app-server 后台进程 (PID {pids_str})，请先退出后再切换槽位"
                        ),
                    ));
                }
                driver.complete_stage(AccountTxStage::Quiesced, "chatgpt_processes_quiesced")?;
                let mut receipt = agent_watch_runtime::accounts::chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                    storage, slot, Some(driver),
                )?;
                receipt["launched"] = json!(false);
                Ok(receipt)
            }
            Err(e) => Err(e),
        }
    }
}

struct AntigravityEngineSwitchAdapter;
impl EngineSwitchAdapter for AntigravityEngineSwitchAdapter {
    fn agent_id(&self) -> &'static str {
        "antigravity"
    }

    fn execute_isolated_or_copy_command(
        &self,
        storage: &StateStore,
        resolved_slot: &str,
        canonical_client_id: Option<&str>,
        isolated_cli: bool,
        copy_only: bool,
        extra: Option<&Value>,
    ) -> Result<Value> {
        use agent_watch_runtime::accounts::antigravity::{
            self, AntigravityClientKind, AntigravitySwitchOptions,
        };
        let client = AntigravityClientKind::from_canonical_client_id(canonical_client_id)?;
        let opts = AntigravitySwitchOptions {
            account_id: resolved_slot.to_owned(),
            client,
            launch: !copy_only,
            hot_reload: false,
            isolated_cli,
            copy_only,
            working_dir: extra
                .and_then(|v| v.get("working_dir"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            terminal: extra
                .and_then(|v| v.get("terminal"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            custom_command: extra
                .and_then(|v| v.get("custom_command"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            client_path_override: extra
                .and_then(|v| v.get("client_path"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let storage_for_gate = storage.clone();
        let slot_for_gate = opts.account_id.clone();
        antigravity::switch_account(
            storage,
            &opts,
            move || check_antigravity_egress_gate(&storage_for_gate, Some(slot_for_gate.as_str())),
            |_k, _p| {
                Err(CoreError::new(
                    "isolated_cli_desktop_launch_forbidden",
                    "独立 CLI 或复制命令模式不得拉起共享桌面端",
                ))
            },
        )
    }

    fn execute_shared_switch(
        &self,
        _request: &Request,
        storage: &StateStore,
        mut desktop: EngineDesktop,
        mut host: Host,
        target_arg: &str,
        canonical_client_id: Option<&str>,
        launch_after: bool,
        effective_hot_reload: bool,
        extra: Option<&Value>,
        driver: &mut agent_watch_runtime::account_engine::AccountTxStageDriver<'_>,
    ) -> Result<Value> {
        use agent_watch_runtime::{
            accounts::antigravity::{self, AntigravityClientKind, AntigravitySwitchOptions},
            controlled::Controller,
            desktop_native::DesktopRuntime,
        };
        use std::time::Instant;
        let client = AntigravityClientKind::from_canonical_client_id(canonical_client_id)?;
        let opts = AntigravitySwitchOptions {
            account_id: target_arg.to_owned(),
            client,
            launch: launch_after,
            hot_reload: effective_hot_reload,
            isolated_cli: false,
            copy_only: false,
            working_dir: extra
                .and_then(|v| v.get("working_dir"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            terminal: extra
                .and_then(|v| v.get("terminal"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            custom_command: extra
                .and_then(|v| v.get("custom_command"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            client_path_override: extra
                .and_then(|v| v.get("client_path"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let storage_for_gate = storage.clone();
        let slot_for_gate = opts.account_id.clone();
        antigravity::switch_account_with_stage_driver(
            storage,
            &opts,
            move || check_antigravity_egress_gate(&storage_for_gate, Some(slot_for_gate.as_str())),
            |client_kind, resolved_exe_path| {
                let target = match client_kind {
                    AntigravityClientKind::Ide => {
                        agent_watch_core::processes::LaunchTarget::AntigravityIde
                    }
                    _ => agent_watch_core::processes::LaunchTarget::AntigravityDesktop,
                };
                let default_bundle = match client_kind {
                    AntigravityClientKind::Ide => "/Applications/Antigravity IDE.app",
                    _ => "/Applications/Antigravity.app",
                };
                if let Some(bundle_root) =
                    antigravity::bundle_root_from_client_path(std::path::Path::new(
                        resolved_exe_path,
                    ))
                    .filter(|b| b.to_str() != Some(default_bundle))
                {
                    desktop.select_target_source(target, &bundle_root)?;
                } else {
                    desktop.select_target(target)?;
                }
                let mut desktop_runtime = DesktopRuntime {
                    desktop: &mut desktop,
                    network: host.network.clone(),
                    system: &mut host,
                    storage: storage.clone(),
                    started: Instant::now(),
                    cli: None,
                };
                Controller::new(storage.clone())
                    .launch_with_held_operation_lock(&mut desktop_runtime)
            },
            Some(driver),
        )
    }
}

pub(crate) struct EngineSwitchAdapterRegistry {
    adapters: std::collections::BTreeMap<String, &'static dyn EngineSwitchAdapter>,
}

impl EngineSwitchAdapterRegistry {
    pub(crate) fn empty() -> Self {
        Self {
            adapters: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn register_checked(
        &mut self,
        adapter: &'static dyn EngineSwitchAdapter,
    ) -> Result<()> {
        let aid = adapter.agent_id();
        if self.adapters.contains_key(aid) {
            return Err(CoreError::new(
                "duplicate_switch_adapter",
                &format!("产品 '{aid}' 存在重复注册的引擎切换适配器"),
            ));
        }
        self.adapters.insert(aid.to_owned(), adapter);
        Ok(())
    }

    pub(crate) fn registered_agent_ids(&self) -> std::collections::BTreeSet<String> {
        self.adapters.keys().cloned().collect()
    }

    pub(crate) fn require(&self, agent_id: &str) -> Result<&'static dyn EngineSwitchAdapter> {
        self.adapters.get(agent_id).copied().ok_or_else(|| {
            CoreError::new(
                "switch_adapter_not_registered",
                &format!("产品 '{agent_id}' 尚未注册引擎切换适配器，拒绝回退至默认产品分支"),
            )
        })
    }
}

static CLAUDE_SWITCH_ADAPTER: ClaudeEngineSwitchAdapter = ClaudeEngineSwitchAdapter;
static CHATGPT_SWITCH_ADAPTER: ChatGptEngineSwitchAdapter = ChatGptEngineSwitchAdapter;
static ANTIGRAVITY_SWITCH_ADAPTER: AntigravityEngineSwitchAdapter = AntigravityEngineSwitchAdapter;

pub(crate) fn verified_engine_switch_registry() -> Result<&'static EngineSwitchAdapterRegistry> {
    static VERIFIED_SWITCH_REGISTRY: std::sync::OnceLock<EngineSwitchAdapterRegistry> =
        std::sync::OnceLock::new();
    if let Some(reg) = VERIFIED_SWITCH_REGISTRY.get() {
        return Ok(reg);
    }
    let mut reg = EngineSwitchAdapterRegistry::empty();
    reg.register_checked(&CLAUDE_SWITCH_ADAPTER)?;
    reg.register_checked(&CHATGPT_SWITCH_ADAPTER)?;
    reg.register_checked(&ANTIGRAVITY_SWITCH_ADAPTER)?;
    let assembly = agent_watch_runtime::phase_executor::VerifiedRuntimeAssembly::production();
    let switch_ids = reg.registered_agent_ids();
    agent_watch_runtime::phase_executor::verify_two_axis_runtime_assembly_with_switches(
        &assembly.catalog,
        &assembly.account_adapters,
        &assembly.conversation_adapters,
        &assembly.phase_handlers,
        Some(&switch_ids),
    )?;
    let _ = VERIFIED_SWITCH_REGISTRY.set(reg);
    Ok(VERIFIED_SWITCH_REGISTRY
        .get()
        .expect("verified switch registry initialized"))
}

#[cfg(test)]
mod session_heartbeat_projection_tests {
    use super::*;
    fn heartbeat(id: &str, stop: &str) -> Value {
        json!({"session_id":id,"persistence_error":"state_io_failed", "stop_state":stop,
            "stop_error":"quit_failed", "session_guard":{"reason":{"code":"egress_risk_persist_failed","detail":"risk"}}})
    }
    #[test]
    fn projection_binds_risk_and_stop_to_current_session_and_observation() {
        let safe = json!({"state":"safe"});
        let mut other = safe.clone();
        project_session_heartbeat(&mut other, "new", Some(true), &heartbeat("old", "failed"));
        assert_eq!(other, safe);
        let mut superseded = safe.clone();
        project_session_heartbeat(
            &mut superseded,
            "same",
            Some(true),
            &heartbeat("same", "session_changed"),
        );
        assert_eq!(superseded, safe);
        let mut failed = safe.clone();
        project_session_heartbeat(
            &mut failed,
            "same",
            Some(true),
            &heartbeat("same", "failed"),
        );
        assert_eq!(failed["state"], "locked");
        assert_eq!(failed["stop_state"], "failed");
        for running in [Some(true), None] {
            let mut current = safe.clone();
            project_session_heartbeat(
                &mut current,
                "same",
                running,
                &heartbeat("same", "confirmed"),
            );
            assert_eq!(current["state"], "locked");
            assert!(current.get("stop_state").is_none());
        }
        let mut stopped = safe.clone();
        project_session_heartbeat(
            &mut stopped,
            "same",
            Some(false),
            &heartbeat("same", "confirmed"),
        );
        assert_eq!(stopped["stop_state"], "confirmed");
        let mut ended = json!({"state":"idle","phase":"ended"});
        project_session_heartbeat(
            &mut ended,
            "same",
            Some(false),
            &heartbeat("same", "failed"),
        );
        assert_eq!(
            ended["state"], "idle",
            "a stale failure cannot resurrect an ended session"
        );
    }

    #[test]
    fn service_detail_mapping_is_truthful_and_distinguishes_receipt() {
        let rows = vec![
            json!({"id": "guard", "state": "running", "execution_verified": true}),
            json!({"id": "original", "state": "scheduled", "execution_verified": false}),
            json!({"id": "original", "state": "scheduled", "execution_verified": true}),
            json!({"id": "guard", "state": "pending", "execution_verified": false}),
            json!({"id": "watchdog", "state": "scheduled", "execution_verified": true}),
            json!({"id": "watchdog", "state": "scheduled", "execution_verified": false}),
            json!({"id": "other", "state": "inactive", "execution_verified": false}),
        ];
        let details: Vec<&str> = rows.iter().map(background_service_detail).collect();

        assert_eq!(
            details,
            vec![
                "保护心跳与后台身份已确认",
                "原版任务已注册，最近巡检回执尚未确认；由原版独立管理",
                "原版独立运行，已确认最近巡检回执",
                "保护后台运行中，正在等待有效保护证据",
                "任务已注册，且已确认最近时区巡检回执",
                "任务已注册，等待或尚未确认最近执行回执",
                "该后台任务已停用",
            ]
        );
    }

    #[test]
    fn service_wire_runs_the_public_background_enrichment() {
        let Ok(dir) = std::env::var("CW_SERVICE_WIRE_FIXTURES") else { return; };
        let dir = std::path::PathBuf::from(dir);
        let output = dir.join("public");
        std::fs::create_dir_all(&output).unwrap();
        for name in ["live-stale-unready.json","original-fresh.json"] {
            let mut value: Value = serde_json::from_slice(&std::fs::read(dir.join(name)).unwrap()).unwrap();
            enrich_background_services(&mut value);
            assert!(value["backend_diagnostics"]["reason"].is_string());
            for row in value["services"].as_array().unwrap() {
                assert!(row["detail"].as_str().is_some_and(|s| !s.is_empty()));
                assert_eq!(row["last_checked"],value["observed_at"]);
            }
            std::fs::write(output.join(name),serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        }
    }
}

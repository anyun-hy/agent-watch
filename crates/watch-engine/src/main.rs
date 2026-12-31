mod ai_dispatch;
mod channel_audit;
mod coffee_dispatch;
mod daemon_run;
mod evidence_run;
mod diagnostics_dispatch;
mod diagnostic_queue;
mod dns_dispatch;
mod gateway_endpoint_check;
mod install_dispatch;
mod ip_intel_dispatch;
mod maintenance_dispatch;
mod process_inventory;
mod reference_dispatch;
mod reinstall_dispatch;
mod runtime;
mod setup_dispatch;
mod update_dispatch;
mod vpn_dispatch;
use agent_watch_core::error::{CoreError, Result};
use agent_watch_runtime::{
    commands::SystemRunner,
    sampler::{pinned_node, Sampler},
    storage::Paths,
};
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

struct ReadOnlyAccounts;
impl agent_watch_runtime::accounts::AccountOs for ReadOnlyAccounts {
    fn current_desktop(&mut self) -> Result<agent_watch_core::processes::Identity> {
        agent_watch_runtime::accounts::observe_claude_source(runtime::runner()?.as_ref())
    }
    fn current_desktop_optional(&mut self) -> Result<Option<agent_watch_core::processes::Identity>> {
        agent_watch_runtime::accounts::observe_claude_source_optional(runtime::runner()?.as_ref())
    }
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(None)
    }
    fn quit_claude(&mut self) -> Result<()> {
        Err(CoreError::new("read_only", "只读入口不控制Claude"))
    }
    fn claude_running(&mut self) -> Result<bool> {
        Err(CoreError::new("read_only", "此入口只读取本地槽位"))
    }
    fn launch_claude(&mut self) -> Result<()> {
        Err(CoreError::new("read_only", "只读入口不启动Claude"))
    }
    fn preflight(&mut self) -> Result<()> {
        Err(CoreError::new("read_only", "只读入口不授予启动许可"))
    }
    fn clone_file(&mut self, source: &Path, target: &Path) -> Result<bool> {
        agent_watch_runtime::accounts::clone_regular_file(source, target)
    }
}
fn bounded_input(limit: usize) -> Result<Value> {
    let mut data = Vec::new();
    std::io::stdin()
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| CoreError::new("input_unavailable", "输入不可读取"))?;
    if data.len() > limit {
        return Err(CoreError::new("oversize_input", "输入超过资源上限"));
    }
    agent_watch_runtime::storage::strict_json(&data)
}
fn optional_bounded_input(limit: usize) -> Option<Value> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        return None;
    }
    let mut data = Vec::new();
    if std::io::stdin()
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .is_err()
    {
        return None;
    }
    if data.is_empty() || data.len() > limit {
        return None;
    }
    agent_watch_runtime::storage::strict_json(&data).ok()
}
fn export_new(path: &Path, data: &[u8]) -> Result<()> {
    static EXPORT_TEMPORARY_ID: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| CoreError::new("export_failed", "导出目录不可读取"))?
            .join(path)
    };
    let parent = path
        .parent()
        .filter(|p| p.is_dir())
        .ok_or_else(|| CoreError::new("export_failed", "导出目录不可用"))?;
    for ancestor in path.ancestors() {
        if std::fs::symlink_metadata(ancestor).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CoreError::new("unsafe_export_path", "拒绝通过符号链接导出"));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::new("unsafe_export_path", "拒绝通过符号链接导出"));
        }
        if !meta.is_file() {
            return Err(CoreError::new("export_failed", "导出目标不是普通文件"));
        }
    }
    let temp = parent.join(format!(
        ".watch-export-{}-{}",
        std::process::id(),
        EXPORT_TEMPORARY_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|_| CoreError::new("export_failed", "导出临时文件不可写"))?;
        file.write_all(data)
            .and_then(|_| file.sync_all())
            .map_err(|_| CoreError::new("export_failed", "导出未完成"))?;
        if std::fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink())
            || std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(CoreError::new("unsafe_export_path", "拒绝通过符号链接导出"));
        }
        std::fs::rename(&temp, &path)
            .map_err(|_| CoreError::new("export_failed", "导出未完成"))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}
fn maybe_reexec_pinned_runtime(
    paths: &Paths,
    request: &agent_watch_core::cli::Request,
    uid: u32,
) {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    if uid == 0 || std::env::var_os("CW_SKIP_PINNED_REEXEC").is_some() {
        return;
    }
    if matches!(
        request.command.as_str(),
        "app-install" | "app-uninstall" | "reinstall" | "daemon"
    ) || (request.command == "update" && request.flag("install-staged"))
    {
        return;
    }
    let pinned = paths.watch().join("runtime/watch-engine");
    let Ok(current) = std::env::current_exe() else {
        return;
    };
    let Ok(cur_meta) = std::fs::symlink_metadata(&current) else {
        return;
    };
    let Ok(pin_meta) = std::fs::symlink_metadata(&pinned) else {
        return;
    };
    if pin_meta.file_type().is_symlink()
        || !pin_meta.is_file()
        || pin_meta.uid() != uid
        || (pin_meta.mode() & 0o022) != 0
    {
        return;
    }
    if cur_meta.dev() == pin_meta.dev() && cur_meta.ino() == pin_meta.ino() {
        return;
    }
    let Some(cur_sha) = agent_watch_system::sha256_file_hex(&current) else {
        return;
    };
    if agent_watch_system::sha256_file_hex(&pinned).as_deref() != Some(cur_sha.as_str()) {
        return;
    }
    let _ = std::process::Command::new(&pinned)
        .args(std::env::args_os().skip(1))
        .env("CW_SKIP_PINNED_REEXEC", "1")
        .exec();
}

fn local_command(request: &agent_watch_core::cli::Request, paths: Paths) -> Result<Option<Value>> {
    use agent_watch_runtime::{
        accounts::AccountStore, config_store::ConfigStore, events::EventStore, storage::StateStore,
    };
    let storage = StateStore::new(paths);
    let config = ConfigStore {
        storage: storage.clone(),
    };
    match (request.command.as_str(), request.action.as_deref()) {
        ("config", Some("show")) => Ok(Some(config.load()?.value()?)),
        ("config", Some("enabled")) => Ok(Some(
            json!({"status":"ok","enabled":config.load()?.enabled}),
        )),
        ("config", Some("set")) => {
            request.require_apply()?;
            let saved = config.save_with_force_confirmation(
                bounded_input(request.input_limit())?,
                request.value("confirm-force"),
            )?;
            agent_watch_runtime::native::notify_channel_update();
            Ok(Some(json!({
                "status": "ok",
                "config": saved.value()?,
                "policy_sync_state": "pending_apply",
                "effective": false,
                "message": "配置已保存（待执行器确认生效）"
            })))
        }
        ("config", Some("vpn-expectation-preview")) => {
            let current_cfg = config.load().unwrap_or_default();
            let frame = agent_watch_runtime::channel_policy_status::read_frame(&storage);
            let vpn_sup = &frame["vpn_supervision"];
            let raw_obs = vpn_sup
                .get("observation")
                .filter(|v| v.is_object())
                .cloned()
                .or_else(|| {
                    storage
                        .read_json(&storage.paths.base().join("vpn-observation.json"), Value::Null)
                        .ok()
                        .filter(|v| v.is_object())
                });
            let candidate = raw_obs
                .and_then(|v| {
                    serde_json::from_value::<agent_watch_core::vpn::VpnObservation>(v).ok()
                })
                .and_then(|obs| obs.to_candidate_expectation().ok());
            Ok(Some(json!({
                "status": "ok",
                "grants_launch_permission": false,
                "effective": false,
                "saved_expectation": current_cfg.vpn_expectation,
                "candidate_expectation": candidate,
                "vpn_supervision": vpn_sup,
                "message": "只读 VPN 预期候选预览；确认保存后才会写入 Watch 配置并触发监督复核"
            })))
        }
        ("config", Some("vpn-expectation-save")) => {
            request.require_apply()?;
            let raw = bounded_input(request.input_limit())?;
            let expectation: agent_watch_core::vpn::VpnExpectation =
                serde_json::from_value(raw)
                    .map_err(|_| CoreError::new("invalid_config", "VPN 监督预期格式无效"))?;
            let saved = config.save_vpn_expectation(expectation, true)?;
            agent_watch_runtime::native::notify_channel_update();
            Ok(Some(json!({
                "status": "ok",
                "config": saved.value()?,
                "vpn_expectation": saved.vpn_expectation,
                "policy_sync_state": "pending_apply",
                "effective": false,
                "grants_launch_permission": false,
                "message": "VPN 监督预期已保存到 Watch 配置（待监督与执行器回执生效）"
            })))
        }
        ("config", Some("ipapi-key-status")) => {
            Ok(Some(agent_watch_runtime::network_client::ipapi_key_status(&storage)))
        }
        ("config", Some("ipapi-key-save")) => {
            request.require_apply()?;
            let input = bounded_input(4096)?;
            let raw_key = input.get("api_key").and_then(Value::as_str).unwrap_or("");
            agent_watch_runtime::network_client::save_ipapi_key(&storage, raw_key).map(Some)
        }
        ("config", Some("ipapi-key-clear")) => {
            request.require_apply()?;
            agent_watch_runtime::network_client::clear_ipapi_key(&storage).map(Some)
        }
        ("account", Some("identity")) if request.value("product") == Some("chatgpt") =>
            agent_watch_runtime::accounts::chatgpt::identity::read(&storage, runtime::runner()?.as_ref()).map(Some),
        ("account", Some("identity")) if request.value("product").unwrap_or("claude") == "claude" =>
            AccountStore::new(storage, ReadOnlyAccounts).read_identity().map(Some),
        ("account", Some("save")) if request.value("product") == Some("antigravity") => {
            request.require_apply()?;
            let input = optional_bounded_input(65536);
            agent_watch_runtime::accounts::antigravity::save_or_update(
                &storage,
                request.target.as_deref(),
                input.as_ref(),
            )
            .map(Some)
        }
        ("account", Some("save")) if request.value("product") == Some("chatgpt") => {
            use agent_watch_runtime::accounts::chatgpt;
            request.require_apply()?;
            let input = bounded_input(131_072)?;
            let slot = chatgpt::Slot::parse(request.target.as_deref())?;
            if let Some(raw_json) = input
                .get("raw_auth_json")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let fallback_email = input
                    .get("email")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                agent_watch_runtime::accounts::chatgpt_bundle::import_chatgpt_auth_json(
                    &storage,
                    slot,
                    raw_json,
                    fallback_email,
                )
                .map(Some)
            } else {
                let token = input["source_token"].as_str().unwrap_or("");
                chatgpt::save(&storage, runtime::runner()?.as_ref(), slot, token).map(Some)
            }
        }
        ("account", Some("current")) if request.value("product").unwrap_or("claude") == "claude" =>
            AccountStore::new(storage, ReadOnlyAccounts).current_source().map(Some),
        ("account", Some("save")) if request.value("product").unwrap_or("claude") == "claude" => {
            request.require_apply()?;
            let input = serde_json::from_value(bounded_input(4096)?)
                .map_err(|_| CoreError::new("invalid_account_source", "请重新读取当前 Claude 账号"))?;
            AccountStore::new(storage, ReadOnlyAccounts)
                .save_current(request.target.as_deref().unwrap_or(""), &input).map(Some)
        }
        ("account", Some("unbind")) if request.value("product") == Some("antigravity") => {
            request.require_apply()?;
            agent_watch_runtime::accounts::antigravity::unbind_account(
                &storage,
                request.target.as_deref().unwrap_or(""),
            )
            .map(Some)
        }
        ("account", Some("unbind")) if request.value("product") == Some("chatgpt") => {
            use agent_watch_runtime::accounts::chatgpt;
            request.require_apply()?;
            let slot = chatgpt::Slot::parse(request.target.as_deref())?;
            chatgpt::unbind(&storage, slot).map(Some)
        }
        ("account", Some("unbind")) => {
            request.require_apply()?;
            let slot = request.target.as_deref().unwrap_or("");
            AccountStore::new(storage, ReadOnlyAccounts)
                .unbind_slot(slot)
                .map(Some)
        }
        ("account", Some("status")) if request.value("product") == Some("antigravity") => {
            agent_watch_runtime::accounts::antigravity::status_with_options(
                &storage,
                request.flag("online"),
            )
            .map(Some)
        }
        ("account", Some("status")) if request.value("product") == Some("chatgpt") =>
            agent_watch_runtime::accounts::chatgpt::status_with_login(&storage, runtime::runner()?.as_ref()).map(Some),
        ("account", Some("status")) => Ok(Some(
            AccountStore::new(storage, ReadOnlyAccounts)
                .status()?
                .value(),
        )),
        ("account", Some("check")) if request.value("product") == Some("antigravity") => {
            agent_watch_runtime::accounts::antigravity::check_health(&storage).map(Some)
        }
        ("account", Some("check")) => {
            let product = request.value("product").unwrap_or("claude");
            agent_watch_runtime::accounts::chatgpt_bundle::check_product_health(
                &storage,
                runtime::runner()?.as_ref(),
                product,
            )
            .map(Some)
        }
        ("account", Some("bind-env")) => {
            request.require_apply()?;
            let product = request.value("product").unwrap_or("claude");
            let slot = request.target.as_deref().unwrap_or("");
            let input = bounded_input(8192)?;
            agent_watch_runtime::slot_passport_store::bind_slot_passport(
                &storage, product, slot, &input,
            )
            .map(Some)
        }
        ("account", Some("unbind-env")) => {
            request.require_apply()?;
            let product = request.value("product").unwrap_or("claude");
            let slot = request.target.as_deref().unwrap_or("");
            agent_watch_runtime::slot_passport_store::unbind_slot_passport(&storage, product, slot)
                .map(Some)
        }
        ("account", Some("check-slot")) => {
            let product = request.value("product").unwrap_or("claude");
            let slot = request.target.as_deref().unwrap_or("");
            let extra = optional_bounded_input(8192);
            agent_watch_runtime::slot_passport_store::check_slot_passport(
                &storage,
                product,
                slot,
                extra.as_ref(),
            )
            .map(Some)
        }
        ("account", Some("prune-cli")) => {
            let product = request.value("product").unwrap_or("claude");
            let apply = request.flag("apply");
            agent_watch_runtime::ai_versions::prune_product_cli_checked(
                &storage,
                product,
                apply,
                || {
                    let mut sampler = Sampler::new(runtime::runner()?, storage.paths.clone());
                    let round = sampler.processes()?;
                    if !round.complete {
                        return Err(CoreError::new(
                            "process_scan_incomplete",
                            "当前进程扫描结果不完整，已拒绝清理旧版 CLI；请稍后重试",
                        ));
                    }
                    Ok(round.targets.iter().any(|t| {
                        if product == "chatgpt" {
                            matches!(
                                t.kind,
                                agent_watch_core::processes::Kind::OpenaiMain
                                    | agent_watch_core::processes::Kind::OpenaiHelper
                                    | agent_watch_core::processes::Kind::ChatgptMain
                                    | agent_watch_core::processes::Kind::ChatgptHelper
                                    | agent_watch_core::processes::Kind::CodexMain
                                    | agent_watch_core::processes::Kind::CodexHelper
                                    | agent_watch_core::processes::Kind::CodexCli
                            )
                        } else {
                            matches!(
                                t.kind,
                                agent_watch_core::processes::Kind::ClaudeMain
                                    | agent_watch_core::processes::Kind::ClaudeHelper
                                    | agent_watch_core::processes::Kind::ClaudeCode
                            )
                        }
                    }))
                },
            )
            .map(Some)
        }
        ("diagnostic-export", _) => {
            let path = request.value("export").ok_or_else(|| CoreError::new("export_path_required", "请选择新的诊断导出文件"))?;
            let data = agent_watch_runtime::diagnostic_bundle::collect(&storage);
            let encoded = serde_json::to_vec_pretty(&data).map_err(|_| CoreError::new("export_failed", "诊断无法编码"))?;
            export_new(Path::new(path), &encoded)?;
            Ok(Some(json!({"status":"ok","message":"诊断包已导出；缺失和截断证据已单独标明","grants_launch_permission":false})))
        }
        ("current-review", _) => {
            let review = agent_watch_runtime::current_review::collect(&storage);
            Ok(Some(json!({"status":"ok","review":review,"grants_launch_permission":false})))
        }
        ("logs", _) => {
            let events = EventStore::new(storage);
            let data = events.export(100)?;
            if let Some(path) = request.value("export") {
                let encoded = serde_json::to_vec(&data)
                    .map_err(|_| CoreError::new("export_failed", "记录无法编码"))?;
                export_new(Path::new(path), &encoded)?;
                Ok(Some(
                    json!({"status":"ok","message":"操作记录已导出，不含账号资料"}),
                ))
            } else {
                Ok(Some(
                    json!({"status":"ok","events":data,"message":serde_json::to_string(&events.recent(100)?).map_err(|_|CoreError::new("event_encoding_failed","记录无法编码"))?}),
                ))
            }
        }
        ("event-history", _) => {
            let input = bounded_input(request.input_limit())?;
            let query: agent_watch_runtime::monitor_snapshot::EventHistoryQuery =
                serde_json::from_value(input)
                    .map_err(|_| CoreError::new("invalid_event_query", "事件筛选条件无效"))?;
            Ok(Some(agent_watch_runtime::monitor_snapshot::event_history(
                &storage, &query,
            )?))
        }
        ("event-diagnostic", _) => {
            request.require_apply()?;
            let input = bounded_input(request.input_limit())?;
            let input: agent_watch_runtime::events::DiagnosticEventInput =
                serde_json::from_value(input)
                    .map_err(|_| CoreError::new("invalid_event", "诊断日志格式无效"))?;
            let recorded = EventStore::new(storage)
                .record_diagnostic(&input, agent_watch_runtime::native::now())?;
            Ok(Some(json!({"status":"ok","recorded":recorded})))
        }
        ("receipt-diagnostic", _) => {
            request.require_apply()?;
            let input: agent_watch_runtime::events::ReceiptDiagnosticInput = serde_json::from_value(bounded_input(request.input_limit())?).map_err(|_| CoreError::new("invalid_event", "回执诊断格式无效"))?;
            let recorded = EventStore::new(storage).record_receipt_diagnostic(&input, agent_watch_runtime::native::now())?;
            Ok(Some(json!({"status":"ok","recorded":recorded})))
        }
        ("guard-diagnostic", _) => {
            request.require_apply()?;
            let input: agent_watch_runtime::guard_diagnostics::GuardRound =
                serde_json::from_value(bounded_input(request.input_limit())?)
                    .map_err(|_| CoreError::new("invalid_guard_diagnostic", "保护心跳诊断格式无效"))?;
            let recorded = EventStore::new(storage)
                .record_guard_diagnostic(&input, agent_watch_runtime::native::now())?;
            Ok(Some(json!({"status":"ok","recorded":recorded})))
        }
        _ => Ok(None),
    }
}

fn result_code(value: &Value) -> i32 {
    if matches!(value["status"].as_str(), Some("error" | "partial")) {
        4
    } else {
        0
    }
}
enum EngineOutput {
    Receipt(Value, i32),
    Cli(agent_watch_runtime::controlled::CliOutcome),
}
impl EngineOutput {
    fn json(value: Value, code: i32) -> Self {
        Self::Receipt(value, code)
    }
}
fn command_arguments(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>)> {
    let mut home = std::env::var_os("HOME").map(PathBuf::from);
    let mut filtered = Vec::new();
    let mut index = 0;
    let mut opaque = false;
    while index < args.len() {
        if args[index] == "--" {
            opaque = true;
        }
        if !opaque && args[index] == "--home" {
            index += 1;
            home = Some(PathBuf::from(args.get(index).ok_or_else(|| {
                CoreError::new("invalid_arguments", "缺少用户数据目录")
            })?));
        } else {
            filtered.push(args[index].clone());
        }
        index += 1;
    }
    Ok((home, filtered))
}
fn run() -> Result<EngineOutput> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|value| {
            value.into_string().map_err(|_| {
                CoreError::new("invalid_arguments", "命令接口要求UTF-8参数，未启动程序")
            })
        })
        .collect::<Result<_>>()?;
    if args.first().map(String::as_str) == Some("--channel-audit-worker") {
        if args.len() != 2 { return Err(CoreError::new("invalid_audit_request", "审计组件参数无效")); }
        let value = channel_audit::worker(&args[1], bounded_input(4096)?)?;
        return Ok(EngineOutput::json(value, 0));
    }
    if args.first().map(String::as_str) == Some("gateway-endpoint-check") {
        return gateway_endpoint_check::run(&args).map(|value| EngineOutput::json(value, 0));
    }
    if args.first().map(String::as_str) == Some("gateway-commit-transaction") {
        if args.len() != 2 {
            return Err(CoreError::new("invalid_arguments", "网关事务提交需要明确事务编号"));
        }
        agent_watch_system::launchd_gateway::commit_gateway_transaction(&args[1]).map_err(|e| {
            CoreError::new("gateway_commit_failed", &format!("内核鉴权网关提交失败：{e}"))
        })?;
        return Ok(EngineOutput::json(
            json!({"status":"ok","action":"--service-commit","transaction":args[1]}),
            0,
        ));
    }
    if args.first().map(String::as_str) == Some("gateway-admin") {
        let admin_args = &args[1..];
        agent_watch_system::launchd_gateway::run_gateway_admin_action(admin_args).map_err(|e| {
            CoreError::new("gateway_admin_failed", &format!("内核鉴权系统操作失败：{e}"))
        })?;
        return Ok(EngineOutput::json(
            json!({"status":"ok","action":"gateway-admin"}),
            0,
        ));
    }
    if args == ["--version"] {
        return Ok(EngineOutput::json(
            json!({"schema":1,"status":"ok","engine":"rust","version":env!("CARGO_PKG_VERSION"),"backend_version":agent_watch_runtime::monitor_snapshot::VERSION,"runtime_schema":2,"migration_complete":false}),
            0,
        ));
    }
    if args == ["--component-paths"] {
        let mut paths = json!({
            "native_observer": agent_watch_runtime::native::built_observer_path(),
            "process_control": agent_watch_runtime::native::built_process_control_path(),
        });
        if let Some(gateway_broker) = std::env::current_exe().ok()
            .and_then(|path| path.parent().map(|parent| parent.join("watch-gateway-broker")))
            .filter(|path| path.is_file()) {
            paths["gateway_broker"] = json!(gateway_broker);
        }
        return Ok(EngineOutput::json(paths, 0));
    }
    let Some(_) = args.first().map(String::as_str) else {
        return Err(CoreError::new("command_required", "需要明确的命令"));
    };
    let (home, filtered) = command_arguments(&args)?;
    let request = agent_watch_core::cli::Request::parse(&filtered)?.execution();
    if request.command == "diagnose-proxy" {
        let data = if request.flag("stdin-config") {
            let mut bytes = Vec::new();
            std::io::stdin()
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| CoreError::new("input_unavailable", "配置输入不可读取"))?;
            Some(bytes)
        } else {
            None
        };
        return diagnostics_dispatch::dispatch(&request, data)?
            .map(|(value, code)| EngineOutput::json(value, code))
            .ok_or_else(|| CoreError::new("invalid_arguments", "诊断请求无效"));
    }
    let uid = {
        use agent_watch_runtime::release_native::{
            FixedCommand, FixedCommandExecutor, SystemExecutor,
        };
        let identity = SystemExecutor.run(FixedCommand {
            program: "/usr/bin/id".into(),
            args: vec!["-u".into()],
            timeout: std::time::Duration::from_secs(2),
        })?;
        let uid = identity
            .stdout
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|uid| *uid > 0);
        if identity.status != 0 || uid.is_none() {
            return Err(CoreError::new(
                "user_required",
                "普通运行组件必须以登录用户运行，请勿使用 sudo",
            ));
        }
        uid.unwrap()
    };
    if request.command == "reinstall" {
        let value = reinstall_dispatch::dispatch(&request, uid)?;
        return Ok(EngineOutput::json(value.unwrap_or(serde_json::Value::Null), 0));
    }
    runtime::require_apply(&request)?;
    let paths = Paths::new(
        home.ok_or_else(|| CoreError::new("home_unavailable", "当前用户目录不可读取"))?,
    )?;
    paths.require_owner(uid)?;
    maybe_reexec_pinned_runtime(&paths, &request, uid);
    // Process control shares the read-only sampler, without listener workers,
    // socket/TAG probes or mutation-oriented dispatch.
    if request.command == "observe" && request.flag("processes-only") {
        let mut sampler = Sampler::new(runtime::runner()?, paths);
        return Ok(EngineOutput::json(process_inventory::value(&sampler.processes()?), 0));
    }
    runtime::initialize_native_listener(&request)?;
    if let Some(value) = install_dispatch::dispatch(&request, paths.clone(), uid)? {
        return Ok(EngineOutput::json(value, 0));
    }
    if request.command == "daemon" {
        return Ok(EngineOutput::json(daemon_run::run(&request, paths)?, 0));
    }
    if request.command == "dns-probe" {
        use agent_watch_runtime::network_client::{NetworkClient, UreqTransport};
        use agent_watch_runtime::vpn_observer::EffectiveProbeRoute;
        let storage = agent_watch_runtime::storage::StateStore::new(paths.clone());
        let active_proxy = match ip_intel_dispatch::resolve_controlled_probe_route(&storage) {
            Ok(EffectiveProbeRoute::ManagedProxy { endpoint, .. })
            | Ok(EffectiveProbeRoute::ExternalProxy { endpoint, .. }) => Some(endpoint),
            Ok(EffectiveProbeRoute::ExternalPureTun { .. })
            | Ok(EffectiveProbeRoute::DirectHost) => None,
            Ok(EffectiveProbeRoute::ManagedInactiveFailClosed { reason }) | Err(reason) => {
                let now = agent_watch_runtime::native::now();
                return Ok(EngineOutput::json(
                    json!({"kind":"dns","status":"error","startedAt":now,"finishedAt":now,"scope":"managed_vpn_inactive","observations":[],"errors":[{"stage":"proxy","code":"managed_vpn_inactive","message":reason}],"contextChanged":false,"details":[]}),
                    0,
                ));
            }
        };
        let runner = runtime::runner()?;
        let network = NetworkClient::new(
            std::sync::Arc::new(UreqTransport),
            active_proxy,
        )
        .map_err(|e| CoreError::new(&e.code, &e.detail))?;
        return Ok(EngineOutput::json(
            dns_dispatch::dispatch(&request, runner.as_ref(), &network)?.unwrap(),
            0,
        ));
    }
    if let Some(value) = ai_dispatch::dispatch(&request, paths.clone())? {
        // A partial/timeout observation is still a valid JSON receipt for the
        // GUI, matching the Python collector's zero exit behaviour.
        return Ok(EngineOutput::json(value, 0));
    }
    if let Some(value) = ip_intel_dispatch::dispatch(&request, paths.clone())? {
        return Ok(EngineOutput::json(value, 0));
    }
    if let Some(value) = vpn_dispatch::dispatch(&request, paths.clone())? {
        let code = result_code(&value);
        return Ok(EngineOutput::json(value, code));
    }
    if let Some(value) = reference_dispatch::dispatch(&request)? {
        return Ok(EngineOutput::json(value, 0));
    }
    if let Some(value) = coffee_dispatch::dispatch(&request, paths.clone())? {
        return Ok(EngineOutput::json(value, 0));
    }
    if let Some(value) = maintenance_dispatch::dispatch(&request, paths.clone())? {
        let code = result_code(&value);
        return Ok(EngineOutput::json(value, code));
    }
    if let Some(value) = local_command(&request, paths.clone())? {
        let code = if request.command == "config"
            && request.action.as_deref() == Some("enabled")
            && value["enabled"] == false
        {
            3
        } else {
            result_code(&value)
        };
        return Ok(EngineOutput::json(value, code));
    }
    if let Some(value) = runtime::dispatch_read(&request, paths.clone())? {
        let code = if matches!(request.command.as_str(), "proxy-check" | "dns-check") {
            if value["state"] == "fail" {
                4
            } else if value["state"] == "unknown"
                || !value["evidence"]["dns_refresh"]["error"].is_null()
            {
                3
            } else {
                0
            }
        } else if matches!(request.command.as_str(), "check" | "checkdetail")
            && request.flag("require-ready")
            && value["ready"] != true
        {
            4
        } else {
            0
        };
        return Ok(EngineOutput::json(value, code));
    }
    if let Some(value) = setup_dispatch::dispatch(&request, paths.clone())? {
        let code = result_code(&value);
        return Ok(EngineOutput::json(value, code));
    }
    if let Some(value) = update_dispatch::dispatch(&request, paths.clone())? {
        let code = result_code(&value);
        return Ok(EngineOutput::json(value, code));
    }
    if let Some(value) = runtime::dispatch_operations(&request, paths.clone())? {
        return Ok(match value {
            runtime::OperationOutcome::Receipt(value) => {
                let code = result_code(&value);
                EngineOutput::json(value, code)
            }
            runtime::OperationOutcome::CliExit(outcome) => EngineOutput::Cli(outcome),
        });
    }
    if request.command != "observe" {
        return Err(CoreError::new(
            "unsupported_command",
            "该命令的原生运行链正在迁移，未执行任何系统动作",
        ));
    }
    let executable = std::env::current_exe()
        .map_err(|_| CoreError::new("executable_unavailable", "无法定位运行组件"))?;
    let packaged = executable
        .parent()
        .ok_or_else(|| CoreError::new("invalid_executable", "运行组件目录无效"))?
        .join("watch-native-observer");
    let runner = if packaged.is_file() {
        SystemRunner::new(&packaged)?
    } else if cfg!(debug_assertions) {
        SystemRunner::development()?
    } else {
        return Err(CoreError::new(
            "native_observer_missing",
            "缺少已打包的原生采样组件",
        ));
    };
    let mut sampler = Sampler::new(runner, paths);
    let processes = sampler.processes()?;
    let sockets = sampler.sockets(&processes)?;
    let configured_group = agent_watch_runtime::config_store::ConfigStore {
        storage: agent_watch_runtime::storage::StateStore::new(sampler.paths.clone()),
    }
    .load()
    .map(|c| c.proxy_group)
    .unwrap_or_default();
    let pin = pinned_node(&sampler.paths, &configured_group);
    let tag = sampler.tag_report(&processes, &sockets, &configured_group, &pin);
    Ok(EngineOutput::json(
        json!({"schema":1,"status":"ok","mode":"read_only","grants_launch_permission":false,"engine":"rust","processes":processes.public_value(),"tag":tag}),
        0,
    ))
}
fn current_ui_language() -> agent_watch_core::i18n::UiLanguage {
    std::env::var("CW_UI_LANG")
        .ok()
        .map(|v| agent_watch_core::i18n::UiLanguage::from_tag(&v))
        .unwrap_or(agent_watch_core::i18n::UiLanguage::ZhHans)
}
fn emit(output: EngineOutput, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let lang = current_ui_language();
    match output {
        EngineOutput::Receipt(mut value, code) => {
            agent_watch_core::i18n::localize_receipt_value(&mut value, lang);
            if writeln!(out, "{value}").is_err() {
                4
            } else {
                code
            }
        }
        EngineOutput::Cli(result) => {
            if let Some(message) = result.diagnostic {
                let localized = agent_watch_core::i18n::localize_str(&message, lang);
                let _ = writeln!(err, "{localized}");
            }
            result.exit_code
        }
    }
}
fn main() {
    match run() {
        Ok(output) => {
            let code = emit(output, &mut std::io::stdout(), &mut std::io::stderr());
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(error) => {
            let lang = current_ui_language();
            let code = if ["invalid_arguments", "unknown_command", "command_required"]
                .contains(&error.code.as_str())
            {
                2
            } else {
                4
            };
            let localized_msg = agent_watch_core::i18n::localize_str(&error.message, lang);
            println!(
                "{}",
                json!({"schema":1,"status":"error","code":error.code,"message":localized_msg,"grants_launch_permission":false})
            );
            std::process::exit(code)
        }
    }
}

#[cfg(test)]
mod output_contracts {
    use super::*;
    #[test]
    fn child_home_apply_and_secrets_are_not_parent_arguments() {
        let args = [
            "--home",
            "/tmp/parent",
            "launch",
            "--target",
            "codex-cli",
            "--",
            "--home",
            "/tmp/child",
            "--apply",
            "SYNTHETIC_PROMPT",
        ]
        .map(str::to_owned);
        let (home, control) = command_arguments(&args).unwrap();
        assert_eq!(home, Some(PathBuf::from("/tmp/parent")));
        let request = agent_watch_core::cli::Request::parse(&control).unwrap();
        assert!(!request.flag("apply"));
        assert_eq!(
            request.child_args,
            vec!["--home", "/tmp/child", "--apply", "SYNTHETIC_PROMPT"]
        );
    }
    #[test]
    fn cli_output_does_not_append_rpc_json_or_change_child_exit() {
        let mut stdout = b"{\"child\":true}\n".to_vec();
        let mut stderr = Vec::new();
        let code = emit(
            EngineOutput::Cli(agent_watch_runtime::controlled::CliOutcome {
                exit_code: 7,
                diagnostic: Some("cleanup warning".into()),
            }),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 7);
        assert_eq!(stdout, b"{\"child\":true}\n");
        assert_eq!(stderr, b"cleanup warning\n");
        let code = emit(
            EngineOutput::json(json!({"stdout_forwarded":true}), 0),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(stdout.ends_with(b"{\"stdout_forwarded\":true}\n"));
    }
}

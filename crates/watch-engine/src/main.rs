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
fn parse_sync_identity_expectation(
    input: &Value,
) -> Result<agent_watch_core::conversation_sync::SyncIdentityExpectation> {
    let text = |field: &str| {
        input[field].as_str().filter(|value| !value.trim().is_empty())
            .map(str::to_owned)
            .ok_or_else(|| CoreError::new("missing_sync_identity", &format!("请求缺少 {field}")))
    };
    let revision = |field: &str| {
        input[field].as_u64().filter(|value| *value > 0)
            .ok_or_else(|| CoreError::new("missing_sync_identity", &format!("请求缺少有效 {field}")))
    };
    Ok(agent_watch_core::conversation_sync::SyncIdentityExpectation {
        source_archive_id: text("source_archive_id")?,
        source_archive_revision: revision("source_archive_revision")?,
        source_data_domain: text("source_data_domain")?,
        target_archive_id: text("target_archive_id")?,
        target_archive_revision: revision("target_archive_revision")?,
        target_data_domain: text("target_data_domain")?,
        expected_relation_revision: input["expected_revision"].as_u64().ok_or_else(|| {
            CoreError::new("missing_expected_revision", "请求必须携带关系修订，首次创建修订为 0")
        })?,
        expected_policy_epoch: input["expected_policy_epoch"].as_u64().ok_or_else(|| {
            CoreError::new("missing_policy_epoch", "请求必须携带所见的同步权限代次")
        })?,
    })
}

fn parse_conversation_ids(input: &Value, key: &str, optional: bool) -> Result<Vec<String>> {
    let Some(value) = input.get(key) else {
        return if optional { Ok(Vec::new()) } else {
            Err(CoreError::new("missing_conversation_selection", &format!("请求必须携带 {key}")))
        };
    };
    let invalid = || CoreError::new("invalid_conversation_selection", &format!("请求字段 {key} 必须是有效会话标识数组"));
    value.as_array().ok_or_else(invalid)?.iter()
        .map(|id| id.as_str().filter(|id| !id.trim().is_empty() && id.len() <= 256)
            .map(str::to_owned).ok_or_else(invalid))
        .collect()
}

fn export_new(path: &Path, data: &[u8]) -> Result<()> {
    static EXPORT_TEMPORARY_ID: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    if !path.is_absolute() {
        return Err(CoreError::new("unsafe_export_path", "导出路径必须为绝对路径"));
    }
    let path = path.to_path_buf();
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
        config_store::ConfigStore, events::EventStore, storage::StateStore,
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
        ("config", Some("matrix")) => {
            let projection = config.query_policy_matrix(
                request.value("agent"),
                request.value("policy"),
            )?;
            Ok(Some(json!({
                "status": "ok",
                "matrix": projection,
                "grants_launch_permission": false
            })))
        }
        ("config", Some("preview-cells")) => {
            let raw = bounded_input(request.input_limit())?;
            let edit_req: agent_watch_core::config::PolicyEditRequest =
                serde_json::from_value(raw).map_err(|err| {
                    CoreError::new("invalid_policy_proposal", &format!("矩阵编辑预览请求格式无效: {err}"))
                })?;
            let preview = config.preview_policy_changes(&edit_req)?;
            Ok(Some(json!({
                "status": "ok",
                "preview": preview,
                "effective": false,
                "grants_launch_permission": false
            })))
        }
        ("config", Some("apply-cells")) => {
            request.require_apply()?;
            let raw = bounded_input(request.input_limit())?;
            let commit_req: agent_watch_core::config::PolicyEditCommitRequest =
                serde_json::from_value(raw).map_err(|err| {
                    CoreError::new("invalid_policy_commit", &format!("矩阵编辑提交请求格式无效: {err}"))
                })?;
            if commit_req
                .expected_proposal_digest
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(CoreError::new(
                    "missing_proposal_digest",
                    "外部矩阵提交请求必须携带预览阶段签发的 expected_proposal_digest",
                ));
            }
            let (saved, receipt) = config.apply_policy_changes(&commit_req)?;
            if !receipt.noop {
                agent_watch_runtime::native::notify_channel_update();
            }
            let projection = saved.query_policy_matrix(
                agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
                None,
                None,
            )?;
            Ok(Some(json!({
                "status": "ok",
                "config": saved.value()?,
                "policy_matrix": projection,
                "receipt": receipt,
                "policy_sync_state": if receipt.noop { "applied" } else { "pending_apply" },
                "effective": false,
                "grants_launch_permission": false,
                "message": if receipt.noop {
                    "交叉点无变化，未产生重复配置写入"
                } else {
                    "矩阵策略已原子保存（仅重评实际依赖的产品列）"
                }
            })))
        }
        ("config", Some("set")) => {
            request.require_apply()?;
            let saved = config.save_with_force_confirmation(
                bounded_input(request.input_limit())?,
                request.value("confirm-force"),
            )?;
            agent_watch_runtime::native::notify_channel_update();
            let projection = saved.query_policy_matrix(
                agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
                None,
                None,
            )?;
            Ok(Some(json!({
                "status": "ok",
                "config": saved.value()?,
                "policy_matrix": projection,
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
            let projection = saved.query_policy_matrix(
                agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
                None,
                None,
            )?;
            Ok(Some(json!({
                "status": "ok",
                "config": saved.value()?,
                "policy_matrix": projection,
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
        ("account", Some("prepare-confirm")) => {
            let product = request.resolved_account_agent_id()?;
            let runner = runtime::runner()?;
            let action_str = request.value("action").unwrap_or("unbind_archive");
            let scope_str = request.value("scope").unwrap_or(match action_str {
                "unbind_and_purge_live" => "archive_and_verified_live",
                "clear_unassigned_live" => "unassigned_live_only",
                "reset_cli" => "cli_auth_only",
                "overwrite_archive" => "archive_overwrite",
                "cleanup_environment" => "slot_environment_only",
                _ => "archive_only",
            });
            let conf =
                agent_watch_runtime::account_engine::UnifiedSlotEngine::prepare_destructive_confirmation(
                    &storage,
                    runner.as_ref(),
                    product,
                    request.target.as_deref(),
                    action_str,
                    scope_str,
                )?;
            let mut out = serde_json::to_value(&conf).unwrap_or_else(|_| json!({}));
            if let Some(obj) = out.as_object_mut() {
                obj.insert("status".into(), json!("ok"));
                obj.insert("grants_launch_permission".into(), json!(false));
            }
            Ok(Some(out))
        }
        ("account", Some("identity")) => {
            let product = request.resolved_account_agent_id()?;
            let runner = runtime::runner()?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::read_identity(
                &storage,
                runner.as_ref(),
                product,
            )
            .map(Some)
        }
        ("account", Some("save")) => {
            request.require_apply()?;
            let product = request.resolved_account_agent_id()?;
            let runner = runtime::runner()?;
            let input_opt = optional_bounded_input(131_072);
            agent_watch_runtime::account_engine::UnifiedSlotEngine::save_slot_via_adapter(
                &storage,
                runner.as_ref(),
                product,
                request.target.as_deref(),
                input_opt.as_ref(),
            )
            .map(Some)
        }
        ("account", Some("current")) => {
            let product = request.resolved_account_agent_id()?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::read_current_source(
                &storage, product,
            )
            .map(Some)
        }
        ("account", Some("unbind")) => {
            request.require_apply()?;
            let product = request.resolved_account_agent_id()?;
            let slot = request.target.as_deref().unwrap_or("");
            let runner = runtime::runner()?;
            let raw_conf = bounded_input(8192).map_err(|_| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "解绑或删除账号归档必须提交确认绑定的 DestructiveAccountConfirmation JSON（请先调用 prepare-confirm）",
                )
            })?;
            let confirm: agent_watch_runtime::account_engine::DestructiveAccountConfirmation =
                serde_json::from_value(raw_conf).map_err(|_| {
                    CoreError::new(
                        "invalid_destructive_confirmation",
                        "解绑确认数据结构格式无效",
                    )
                })?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::unbind_slot_with_confirmation(
                &storage,
                runner.as_ref(),
                product,
                slot,
                request.flag("purge-live"),
                &confirm,
            )
            .map(Some)
        }
        ("account", Some("clear-live")) => {
            request.require_apply()?;
            let product = request.resolved_account_agent_id()?;
            let runner = runtime::runner()?;
            let raw_conf = bounded_input(8192).map_err(|_| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "清除未归槽活动登录必须提交确认绑定的 DestructiveAccountConfirmation JSON",
                )
            })?;
            let confirm: agent_watch_runtime::account_engine::DestructiveAccountConfirmation =
                serde_json::from_value(raw_conf).map_err(|_| {
                    CoreError::new(
                        "invalid_destructive_confirmation",
                        "未归槽登录清理确认数据结构格式无效",
                    )
                })?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::clear_unassigned_live_login_with_confirmation(
                &storage,
                runner.as_ref(),
                product,
                &confirm,
            )
            .map(Some)
        }
        ("account", Some("status")) => {
            let product = request.resolved_account_agent_id()?;
            let runner = runtime::runner()?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::status(
                &storage,
                runner.as_ref(),
                product,
                request.flag("online"),
            )
            .map(Some)
        }
        ("account", Some("check")) => {
            let product = request.resolved_account_agent_id()?;
            let runner = runtime::runner()?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::check_health(
                &storage,
                runner.as_ref(),
                product,
            )
            .map(Some)
        }
        ("account", Some("bind-env")) => {
            request.require_apply()?;
            let product = request.resolved_account_agent_id()?;
            let slot = request.target.as_deref().unwrap_or("");
            let input = bounded_input(8192)?;
            agent_watch_runtime::slot_passport_store::bind_slot_passport(
                &storage, product, slot, &input,
            )
            .map(Some)
        }
        ("account", Some("unbind-env")) => {
            request.require_apply()?;
            let product = request.resolved_account_agent_id()?;
            let slot = request.target.as_deref().unwrap_or("");
            let runner = runtime::runner()?;
            let raw_conf = bounded_input(8192).map_err(|_| {
                CoreError::new(
                    "missing_destructive_confirmation",
                    "解绑独立账号环境必须提交确认绑定的 DestructiveAccountConfirmation JSON",
                )
            })?;
            let confirm: agent_watch_runtime::account_engine::DestructiveAccountConfirmation =
                serde_json::from_value(raw_conf).map_err(|_| {
                    CoreError::new(
                        "invalid_destructive_confirmation",
                        "独立环境解绑确认数据结构格式无效",
                    )
                })?;
            agent_watch_runtime::account_engine::UnifiedSlotEngine::unbind_slot_environment_with_confirmation(
                &storage,
                runner.as_ref(),
                product,
                slot,
                &confirm,
            )
            .map(Some)
        }
        ("account", Some("check-slot")) => {
            let product = request.resolved_account_agent_id()?;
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
        ("conversation", Some("list")) => {
            let product = request.value("product").unwrap_or("");
            let slot = request.value("slot").unwrap_or("");
            agent_watch_runtime::conversation_sync::list_slot_conversations(&storage, product, slot)
                .map(Some)
        }
        ("conversation", Some("auth-show")) => {
            let product = request.value("product").unwrap_or("");
            agent_watch_runtime::conversation_sync::query_sync_authorization(
                &storage,
                product,
                request.value("from"),
                request.value("to"),
            )
            .map(Some)
        }
        ("conversation", Some("history")) => {
            let product = request.value("product").unwrap_or("");
            agent_watch_runtime::conversation_sync::query_sync_history(&storage, product).map(Some)
        }
        ("conversation", Some("auth-preview")) => {
            let product = request.value("product").unwrap_or("");
            let from = request.value("from").unwrap_or("");
            let to = request.value("to").unwrap_or("");
            let input = bounded_input(131_072)?;
            let enabled = input.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let allow_manual = input
                .get("allow_manual_sync")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let auto_after_switch = input
                .get("auto_sync_after_switch")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let parse_ids = |key: &str| -> Vec<String> {
                input
                    .get(key)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            // R31: Strictly separate manual and auto scopes — NEVER copy `manual_ids` into `auto_ids` when empty!
            let manual_ids = parse_ids("manual_conversation_ids");
            let auto_ids = parse_ids("auto_conversation_ids");
            agent_watch_runtime::conversation_sync::preview_sync_authorization_change(
                &storage,
                product,
                from,
                to,
                enabled,
                allow_manual,
                auto_after_switch,
                &manual_ids,
                &auto_ids,
            )
            .map(Some)
        }
        ("conversation", Some("auth-save")) => {
            request.require_apply()?;
            let product = request.value("product").unwrap_or("");
            let from = request.value("from").unwrap_or("");
            let to = request.value("to").unwrap_or("");
            let input = bounded_input(131_072)?;
            let boolean = |key: &str| input[key].as_bool().ok_or_else(|| {
                CoreError::new("invalid_sync_authorization", &format!("请求必须明确选择 {key}"))
            });
            let enabled = boolean("enabled")?;
            let allow_manual = boolean("allow_manual_sync")?;
            let auto_after_switch = boolean("auto_sync_after_switch")?;
            let expected_revision = input
                .get("expected_revision")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    CoreError::new(
                        "missing_expected_revision",
                        "保存会话同步授权必须显式提供 expected_revision（新建授权请传 0）",
                    )
                })?;
            let manual_ids = parse_conversation_ids(&input, "manual_conversation_ids", false)?;
            let auto_ids = parse_conversation_ids(&input, "auto_conversation_ids", false)?;
            let identity_exp = parse_sync_identity_expectation(&input)?;
            agent_watch_runtime::conversation_sync::save_sync_authorization_with_identity(
                &storage,
                product,
                from,
                to,
                enabled,
                allow_manual,
                auto_after_switch,
                &manual_ids,
                &auto_ids,
                expected_revision,
                Some(&identity_exp),
            )
            .map(Some)
        }
        ("conversation", Some("auth-revoke")) => {
            request.require_apply()?;
            let product = request.value("product").unwrap_or("");
            let from = request.value("from").unwrap_or("");
            let to = request.value("to").unwrap_or("");
            let input = bounded_input(65_536)?;
            let identity_exp = parse_sync_identity_expectation(&input)?;
            let expected_revision = Some(identity_exp.expected_relation_revision);
            let ids = parse_conversation_ids(&input, "conversation_ids", true)?;
            agent_watch_runtime::conversation_sync::revoke_sync_authorization_with_identity(
                &storage,
                product,
                from,
                to,
                &ids,
                expected_revision,
                Some(&identity_exp),
            )
            .map(Some)
        }
        ("conversation", Some("preview-sync")) => {
            let product = request.value("product").unwrap_or("");
            let from = request.value("from").unwrap_or("");
            let to = request.value("to").unwrap_or("");
            let input = bounded_input(131_072)?;
            let ids = parse_conversation_ids(&input, "conversation_ids", false)?;
            let allow_degraded = input
                .get("allow_degraded")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            agent_watch_runtime::conversation_sync::preview_cross_account_sync(
                &storage,
                product,
                from,
                to,
                &ids,
                allow_degraded,
            )
            .map(Some)
        }
        ("conversation", Some("preview-one-shot")) => {
            let product = request.value("product").unwrap_or("");
            let from = request.value("from").unwrap_or("");
            let to = request.value("to").unwrap_or("");
            let input = bounded_input(131_072)?;
            let op_id = input
                .get("operation_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ids = parse_conversation_ids(&input, "conversation_ids", false)?;
            let allow_degraded = input
                .get("allow_degraded")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let identity_exp = parse_sync_identity_expectation(&input)?;
            agent_watch_runtime::conversation_sync::preview_one_shot_sync_grant(
                &storage,
                product,
                op_id,
                from,
                to,
                &ids,
                allow_degraded,
                Some(&identity_exp),
            )
            .map(Some)
        }
        ("conversation", Some("sync")) => {
            request.require_apply()?;
            let product = request.value("product").unwrap_or("");
            let from = request.value("from").unwrap_or("");
            let to = request.value("to").unwrap_or("");
            let input = bounded_input(131_072)?;
            let op_id = input
                .get("operation_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ids = parse_conversation_ids(&input, "conversation_ids", false)?;
            let allow_degraded = input
                .get("allow_degraded")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            // R32: Reject retired bare boolean `one_shot_confirmed` without a previewed `one_shot_grant_id`!
            let grant_id = input
                .get("one_shot_grant_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if input.get("one_shot_confirmed").and_then(Value::as_bool) == Some(true)
                && grant_id.is_none()
            {
                return Err(CoreError::new(
                    "one_shot_boolean_bypass_retired",
                    "禁止仅凭 one_shot_confirmed=true 布尔值跳过授权校验，请先调用 preview-one-shot 生成绑定范围的一次性确认令牌",
                ));
            }
            let identity_exp = parse_sync_identity_expectation(&input)?;
            if let Some(gid) = grant_id {
                agent_watch_runtime::conversation_sync::execute_one_shot_sync_with_grant(
                    &storage,
                    product,
                    op_id,
                    from,
                    to,
                    &ids,
                    allow_degraded,
                    gid,
                    Some(&identity_exp),
                )
                .map(Some)
            } else {
                agent_watch_runtime::conversation_sync::execute_cross_account_sync_with_identity(
                    &storage,
                    product,
                    op_id,
                    from,
                    to,
                    &ids,
                    allow_degraded,
                    Some(&identity_exp),
                )
                .map(Some)
            }
        }
        ("conversation", Some("export")) => {
            request.require_apply()?;
            let product = request.value("product").unwrap_or("");
            let slot = request.value("slot").unwrap_or("");
            let file_path = std::path::PathBuf::from(request.value("file").unwrap_or(""));
            let input = bounded_input(131_072)?;
            let ids = parse_conversation_ids(&input, "conversation_ids", false)?;
            let src_arc = input["source_archive_id"]
                .as_str()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| {
                    CoreError::new(
                        "missing_export_source_expectation",
                        "导出请求缺少所见的来源归档身份 source_archive_id",
                    )
                })?;
            let src_rev = input["source_archive_revision"]
                .as_u64()
                .filter(|&v| v > 0)
                .ok_or_else(|| {
                    CoreError::new(
                        "missing_export_source_expectation",
                        "导出请求缺少所见的来源归档修订 source_archive_revision",
                    )
                })?;
            let src_dom = input["source_data_domain"]
                .as_str()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| {
                    CoreError::new(
                        "missing_export_source_expectation",
                        "导出请求缺少所见的来源资料域 source_data_domain",
                    )
                })?;
            let expected_record_digests: std::collections::BTreeMap<String, String> = input
                .get("expected_record_digests")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            let allow_overwrite = input["allow_overwrite"].as_bool().unwrap_or(false);
            let overwrite_target_identity = match input.get("overwrite_target_identity") {
                Some(v) if !v.is_null() => Some(
                    serde_json::from_value(v.clone()).map_err(|_| {
                        CoreError::new(
                            "invalid_export_overwrite_target_identity",
                            "导出覆盖目标文件身份字段格式无效",
                        )
                    })?,
                ),
                _ => None,
            };
            let exp = agent_watch_core::conversation_sync::ConversationExportSourceExpectation {
                source_archive_id: src_arc.to_owned(),
                source_archive_revision: src_rev,
                source_data_domain: src_dom.to_owned(),
                expected_record_digests,
                allow_overwrite,
                overwrite_target_identity,
            };
            agent_watch_runtime::conversation_sync::export_conversations_to_file_with_expectation(
                &storage,
                product,
                slot,
                &ids,
                &file_path,
                Some(&exp),
            )
            .map(Some)
        }
        ("conversation", Some(action @ ("preview-import" | "import"))) => {
            if action == "import" { request.require_apply()?; }
            let product = request.value("product").unwrap_or("");
            let slot = request.value("slot").unwrap_or("");
            let file_path = std::path::PathBuf::from(request.value("file").unwrap_or(""));
            let input = bounded_input(65_536)?;
            let op_id = input["operation_id"].as_str().filter(|value| !value.trim().is_empty())
                .ok_or_else(|| CoreError::new("invalid_operation_id", "导入请求缺少 operation_id"))?;
            let allow_degraded = input["allow_degraded"].as_bool().unwrap_or(false);
            let exp_arc = input["target_archive_id"].as_str().filter(|value| !value.trim().is_empty())
                .ok_or_else(|| CoreError::new("missing_sync_identity", "导入请求缺少目标归档"))?;
            let exp_rev = input["target_archive_revision"].as_u64().filter(|value| *value > 0)
                .ok_or_else(|| CoreError::new("missing_sync_identity", "导入请求缺少目标归档修订"))?;
            let domain = input["target_data_domain"].as_str().filter(|value| !value.trim().is_empty())
                .ok_or_else(|| CoreError::new("missing_sync_identity", "导入请求缺少目标资料域"))?;
            let epoch = input["expected_policy_epoch"].as_u64()
                .ok_or_else(|| CoreError::new("missing_policy_epoch", "导入请求缺少权限代次"))?;
            let preview_id = if action == "import" {
                Some(input["preview_id"].as_str().filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| CoreError::new("missing_import_preview", "导入前必须确认文件预览"))?)
            } else { None };
            agent_watch_runtime::conversation_sync::import_conversations_with_target_identity(
                &storage,
                product,
                slot,
                &file_path,
                op_id,
                allow_degraded,
                agent_watch_runtime::conversation_sync::ConversationImportTarget {
                    archive_id: exp_arc, archive_revision: exp_rev, data_domain: domain, policy_epoch: epoch,
                },
                preview_id,
            )
            .map(Some)
        }
        ("account", Some("prune-cli")) => {
            let product = request.resolved_account_agent_id()?;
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
                    let provider_belongs_to_product = |provider| {
                        agent_watch_core::agent_registry::AGENT_MANIFESTS
                            .iter()
                            .any(|m| m.id == product && m.providers.contains(&provider))
                    };
                    Ok(round
                        .targets
                        .iter()
                        .any(|t| provider_belongs_to_product(t.kind.provider())))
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

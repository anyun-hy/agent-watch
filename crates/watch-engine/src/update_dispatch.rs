use agent_watch_core::{
    cli::Request,
    config::valid_loopback_proxy,
    error::{CoreError, Result},
    release_source::resolve_update_source,
};
use agent_watch_runtime::{
    app_lifecycle::{AppLifecycle, LifecyclePaths, APP_NAME},
    config_store::ConfigStore,
    native::{self, Observer},
    release_native::{FixedCommand, FixedCommandExecutor, NativeRelease, SystemExecutor},
    storage::{Paths, StateStore},
    update::{
        fetch_github_release_notes_fallback, read_update_status, record_update_progress,
        record_update_status, ConfiguredTransport, ProgressConfiguredTransport, UpdatePaths,
        Updater, VerifiedUpdateStage,
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

fn preferred_update_proxy(config: &agent_watch_core::config::Config) -> Option<String> {
    let candidates = [
        config
            .vpn_expectation
            .as_ref()
            .filter(|e| e.configured)
            .map(|e| e.proxy_url.as_str()),
        Some(config.proxy_url.as_str()),
    ];
    for candidate in candidates.into_iter().flatten() {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && valid_loopback_proxy(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn rewrite_legacy_stage_path(paths: &Paths, candidate: PathBuf) -> PathBuf {
    if let Ok(rel) = candidate.strip_prefix(paths.legacy_watch()) {
        return paths.watch().join(rel);
    }
    let marker = Path::new("Library/Application Support/ClaudeWatch");
    let comps: Vec<_> = candidate.components().collect();
    let marker_comps: Vec<_> = marker.components().collect();
    if comps.len() > marker_comps.len() {
        for idx in 1..=(comps.len() - marker_comps.len()) {
            if comps[idx..idx + marker_comps.len()] == marker_comps[..] {
                let prefix: PathBuf = comps[..idx].iter().collect();
                if fs::canonicalize(&prefix).ok().as_ref() == Some(&paths.home) {
                    let tail: PathBuf = comps[idx + marker_comps.len()..].iter().collect();
                    return paths.watch().join(tail);
                }
            }
        }
    }
    candidate
}

fn validate_staged_dir(storage: &StateStore, raw: &str) -> Result<PathBuf> {
    let _ = storage.migrate_legacy_watch_dir_if_needed();
    let raw_candidate = PathBuf::from(raw.trim());
    if !raw_candidate.is_absolute() {
        return Err(CoreError::new("invalid_update_stage", "暂存目录必须是绝对路径"));
    }
    let candidate = rewrite_legacy_stage_path(&storage.paths, raw_candidate.clone());
    if candidate != raw_candidate && fs::symlink_metadata(&candidate).is_err() {
        if let (Ok(raw_meta), Ok(home_meta), Ok(legacy_base)) = (
            fs::symlink_metadata(&raw_candidate),
            fs::symlink_metadata(&storage.paths.home),
            fs::canonicalize(storage.paths.legacy_watch().join("switcher")),
        ) {
            #[cfg(unix)]
            let same_owner = {
                use std::os::unix::fs::MetadataExt;
                raw_meta.uid() == home_meta.uid()
            };
            #[cfg(not(unix))]
            let same_owner = true;
            if same_owner && raw_meta.is_dir() && !raw_meta.file_type().is_symlink() {
                if let Ok(canonical_raw) = fs::canonicalize(&raw_candidate) {
                    let valid_name = canonical_raw
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.starts_with("update-stage-"));
                    if valid_name && canonical_raw.parent() == Some(legacy_base.as_path()) {
                        let _ = storage.private_dir(&storage.paths.base());
                        let _ = fs::rename(&canonical_raw, &candidate);
                    }
                }
            }
        }
    }
    let base = storage.paths.base();
    let canonical_base = fs::canonicalize(&base)
        .map_err(|_| CoreError::new("invalid_update_stage", "无法定位状态根目录"))?;
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|_| CoreError::new("invalid_update_stage", "更新暂存目录不存在"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::new("invalid_update_stage", "更新暂存目录无效"));
    }
    let canonical_stage = fs::canonicalize(&candidate)
        .map_err(|_| CoreError::new("invalid_update_stage", "无法核验更新暂存目录"))?;
    if canonical_stage.parent() != Some(canonical_base.as_path()) {
        return Err(CoreError::new(
            "invalid_update_stage",
            "更新暂存目录不属于本工具受控目录",
        ));
    }
    let name = canonical_stage
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !name.starts_with("update-stage-") {
        return Err(CoreError::new("invalid_update_stage", "更新暂存目录名称无效"));
    }
    Ok(canonical_stage)
}

fn referenced_stage_names(base: &Path) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    let Some(state_dir) = base.parent().map(|watch| watch.join("state")) else {
        return names;
    };
    for file in ["update-progress.json", "update-status.json"] {
        let path = state_dir.join(file);
        if !fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        for key in ["stage_dir", "staged_dir"] {
            if let Some(raw) = value.get(key).and_then(Value::as_str) {
                if let Some(name) = Path::new(raw.trim()).file_name().and_then(|s| s.to_str()) {
                    if name.starts_with("update-stage-") {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

pub(crate) fn sweep_stale_update_stages(base: &Path) {
    let max_age = Duration::from_secs(2 * 60 * 60);
    let protected = referenced_stage_names(base);
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("update-stage-") || protected.contains(name_str) {
            continue;
        }
        let is_stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if is_stale {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn is_manifest_check_only(request: &Request) -> bool {
    !request.flag("apply") || request.flag("auto")
}

fn flush_parent_ipc_before_app_stop() {
    std::thread::sleep(Duration::from_millis(350));
}

fn reverify_staged_release(
    paths: &Paths,
    uid: u32,
    stage_dir: &Path,
    manifest_url: &str,
    public_key: &str,
    proxy_url: Option<String>,
) -> Result<agent_watch_runtime::update::Release> {
    let mut updater = Updater {
        paths: UpdatePaths {
            base: paths.base(),
            app: PathBuf::from("/Applications").join(APP_NAME),
            watch: paths.watch(),
            backend: paths.watch().join("claude-watch.sh"),
        },
        os: NativeRelease::production(&paths.home, uid),
        transport: ConfiguredTransport { proxy_url },
    };
    updater.verify_staged_release(stage_dir, manifest_url, public_key)
}

fn clear_invalid_staged_dir(storage: &StateStore, stage_dir: &Path, error: &CoreError) {
    let _ = fs::remove_dir_all(stage_dir);
    let prev_status = read_update_status(storage);
    let has_prev_version = prev_status.get("version").is_some_and(|v| !v.is_null());
    record_update_progress(
        storage,
        &json!({
            "schema": 1,
            "phase": "failed",
            "percent": 92,
            "error_code": error.code,
            "updated_at": native::now(),
            "message": error.message
        }),
    );
    if prev_status.is_object() {
        record_update_status(
            storage,
            &json!({
                "schema": 1,
                "checked_at": native::now(),
                "status": if has_prev_version { "available" } else { "failed" },
                "version": prev_status.get("version").cloned().unwrap_or(Value::Null),
                "build": prev_status.get("build").cloned().unwrap_or(Value::Null),
                "current_version": prev_status.get("current_version").cloned().unwrap_or(Value::Null),
                "current_build": prev_status.get("current_build").cloned().unwrap_or(Value::Null),
                "release_notes": prev_status.get("release_notes").cloned().unwrap_or(Value::Null),
                "archive_size": prev_status.get("archive_size").cloned().unwrap_or(Value::Null),
                "staged_dir": Value::Null,
                "source_builtin": prev_status.get("source_builtin").cloned().unwrap_or(Value::Bool(true)),
                "error_code": error.code,
                "message": error.message
            }),
        );
    }
}

fn active_ai_labels_fail_closed(
    storage: &StateStore,
    paths: &Paths,
) -> Result<std::collections::BTreeSet<String>> {
    let mut active_labels = std::collections::BTreeSet::new();
    if !agent_watch_runtime::pf_enforcer::is_real_process_user_home(&paths.home) {
        return Ok(active_labels);
    }
    let runner = super::runtime::runner()?;
    let mut sampler = agent_watch_runtime::sampler::Sampler::new(runner, paths.clone());
    let round = sampler.processes()?;
    if !round.complete {
        return Err(CoreError::new(
            "process_inventory_incomplete",
            "无法完整枚举当前运行中的受控 AI 客户端进程；为防止原地升级期间卸载 PF 内核锁造成直连裸奔，请稍后重试或先退出相关客户端",
        ));
    }
    for target in agent_watch_runtime::process_exit::classified_roots(&round) {
        if let Some(fam) =
            agent_watch_core::policy::PolicyCatalog::family_for(target.kind.provider())
        {
            let label = match fam.id {
                "claude" => "Claude",
                "openai" => "ChatGPT / Codex",
                "antigravity" => "Antigravity",
                other => other,
            };
            active_labels.insert(format!("{label} (PID {})", target.identity.pid));
        }
    }
    let (browser_tokens, _) =
        agent_watch_runtime::controlled_browser::active_pf_slot_browser_tokens_and_profiles(
            storage,
        );
    for (_, toks) in browser_tokens {
        if let Some(tok) = toks.first() {
            active_labels.insert(format!("受控隔离浏览器 (PID {})", tok.pid));
        }
    }
    Ok(active_labels)
}

fn running_ai_block_error(active_labels: &std::collections::BTreeSet<String>) -> CoreError {
    let joined = active_labels.iter().cloned().collect::<Vec<_>>().join("、");
    let msg = format!(
        "检测到受控 AI 客户端仍在运行（{joined}）；为防止原地升级期间卸载 PF 内核锁造成直连裸奔，请先退出相关客户端后再点击「立即重启软件」完成升级"
    );
    CoreError::new("running_ai_blocks_update", &msg)
}

fn check_running_ai_gate(storage: &StateStore, paths: &Paths, stage_dir: &Path) -> Result<()> {
    let active_labels = match active_ai_labels_fail_closed(storage, paths) {
        Ok(labels) => labels,
        Err(error) => {
            record_update_progress(
                storage,
                &json!({
                    "schema": 1,
                    "phase": "failed",
                    "percent": 100,
                    "stage_dir": stage_dir.display().to_string(),
                    "error_code": error.code,
                    "updated_at": native::now(),
                    "message": error.message,
                }),
            );
            return Err(error);
        }
    };
    if !active_labels.is_empty() {
        let error = running_ai_block_error(&active_labels);
        record_update_progress(
            storage,
            &json!({
                "schema": 1,
                "phase": "failed",
                "percent": 100,
                "stage_dir": stage_dir.display().to_string(),
                "error_code": error.code,
                "updated_at": native::now(),
                "message": error.message,
            }),
        );
        return Err(error);
    }
    Ok(())
}

fn install_verified_app(
    storage: &StateStore,
    paths: &Paths,
    uid: u32,
    stage_dir: &Path,
    manifest_url: &str,
    public_key: &str,
    proxy_url: Option<String>,
    relaunch: bool,
) -> Result<Value> {
    record_update_progress(
        storage,
        &json!({
            "schema": 1,
            "phase": "installing",
            "percent": 92,
            "updated_at": native::now(),
            "message": "正在原子替换应用与后台网关组件（保留全部账号、槽位与 VPN 配置）…"
        }),
    );
    let _operation = storage.lock("operation", None)?;
    if let Err(error) = reverify_staged_release(
        paths,
        uid,
        stage_dir,
        manifest_url,
        public_key,
        proxy_url,
    ) {
        clear_invalid_staged_dir(storage, stage_dir, &error);
        return Err(error);
    }
    let staged_app = stage_dir.join("payload/app").join(APP_NAME);
    if !staged_app.is_dir() {
        let _ = fs::remove_dir_all(stage_dir);
        record_update_progress(
            storage,
            &json!({
                "schema": 1,
                "phase": "failed",
                "percent": 92,
                "error_code": "release_incomplete",
                "updated_at": native::now(),
                "message": "已校验的更新应用目录缺失"
            }),
        );
        return Err(CoreError::new(
            "release_incomplete",
            "已校验的更新应用目录缺失",
        ));
    }
    check_running_ai_gate(storage, paths, stage_dir)?;
    let installed_app = PathBuf::from("/Applications").join(APP_NAME);
    let mut lifecycle = AppLifecycle {
        paths: LifecyclePaths {
            installed: installed_app.clone(),
            trash: paths.home.join(".Trash"),
            protected_data: paths.watch(),
        },
        os: NativeRelease::production(&paths.home, uid),
    };
    let install_result = lifecycle.apply(&staged_app);
    let identity = match install_result {
        Ok(identity) => {
            let _ = fs::remove_dir_all(stage_dir);
            identity
        }
        Err(error) => {
            let stage_str = stage_dir.display().to_string();
            let prev_status = read_update_status(storage);
            let has_prev_version = prev_status.get("version").is_some_and(|v| !v.is_null());
            record_update_progress(
                storage,
                &json!({
                    "schema": 1,
                    "phase": "failed",
                    "percent": 92,
                    "stage_dir": stage_str,
                    "version": prev_status.get("version").cloned().unwrap_or(Value::Null),
                    "build": prev_status.get("build").cloned().unwrap_or(Value::Null),
                    "error_code": error.code,
                    "updated_at": native::now(),
                    "message": format!("应用更新替换未完成（已保留安装包与原版本）：{}", error.message),
                }),
            );
            record_update_status(
                storage,
                &json!({
                    "schema": 1,
                    "checked_at": native::now(),
                    "status": if has_prev_version { "available" } else { "failed" },
                    "version": prev_status.get("version").cloned().unwrap_or(Value::Null),
                    "build": prev_status.get("build").cloned().unwrap_or(Value::Null),
                    "current_version": prev_status.get("current_version").cloned().unwrap_or(Value::Null),
                    "current_build": prev_status.get("current_build").cloned().unwrap_or(Value::Null),
                    "release_notes": prev_status.get("release_notes").cloned().unwrap_or(Value::Null),
                    "archive_size": prev_status.get("archive_size").cloned().unwrap_or(Value::Null),
                    "staged_dir": stage_str,
                    "source_builtin": prev_status.get("source_builtin").cloned().unwrap_or(Value::Bool(true)),
                    "error_code": error.code,
                    "message": format!("应用更新替换未完成（已回退至原版本并保留更新包，可直接重试安装）：{}", error.message),
                }),
            );
            if relaunch && installed_app.is_dir() {
                let _ = SystemExecutor.run(FixedCommand {
                    program: "/usr/bin/open".into(),
                    args: vec!["-a".into(), installed_app.display().to_string()],
                    timeout: Duration::from_secs(10),
                });
            }
            return Err(error);
        }
    };
    let now = native::now();
    record_update_progress(
        storage,
        &json!({
            "schema": 1,
            "phase": "relaunching",
            "percent": 100,
            "updated_at": now,
            "message": "应用与后台更新完成，正在重新打开新版 Agent Watch…"
        }),
    );
    record_update_status(
        storage,
        &json!({
            "schema": 1,
            "checked_at": now,
            "status": "current",
            "current_version": identity.version,
            "current_build": identity.build.parse::<u64>().ok(),
            "message": "应用与后台已完成更新并保留全部配置与账号"
        }),
    );
    if relaunch {
        let _ = SystemExecutor.run(FixedCommand {
            program: "/usr/bin/open".into(),
            args: vec![
                "-a".into(),
                PathBuf::from("/Applications")
                    .join(APP_NAME)
                    .display()
                    .to_string(),
            ],
            timeout: Duration::from_secs(10),
        });
    }
    Ok(json!({
        "status": "ok",
        "version": identity.version,
        "build": identity.build,
        "architecture": identity.architecture,
        "gateway_cleanup_pending": lifecycle.os.gateway_cleanup_warning().is_some(),
        "gateway_cleanup_warning": lifecycle.os.gateway_cleanup_warning(),
        "message": "应用与后台已更新并保留全部配置与账号；无需重新初始化。"
    }))
}

fn spawn_detached_staged_install(
    storage: &StateStore,
    paths: &Paths,
    stage_dir: &Path,
    relaunch: bool,
) -> Result<()> {
    // Prefer the verified staged runtime binary outside `/Applications/Agent Watch.app`
    // so moving the old app bundle to Trash and resetting TCC never perturbs the
    // running installer process.
    let staged_exe = stage_dir.join("payload/runtime/watch-engine");
    let exe = if staged_exe.is_file() {
        staged_exe
    } else {
        std::env::current_exe()
            .map_err(|_| CoreError::new("update_handoff_failed", "无法定位更新执行引擎"))?
    };
    let mut cmd = Command::new(exe);
    cmd.env_remove("CW_UI_LANG");
    cmd.args([
        "--home",
        paths
            .home
            .to_str()
            .ok_or_else(|| CoreError::new("update_handoff_failed", "用户目录路径无效"))?,
        "update",
        "--install-staged",
        stage_dir
            .to_str()
            .ok_or_else(|| CoreError::new("update_handoff_failed", "暂存目录路径无效"))?,
        "--apply",
    ]);
    if relaunch {
        cmd.arg("--relaunch");
    }
    let log_dir = paths.watch().join("logs");
    let _ = storage.private_dir(&log_dir);
    let log_path = log_dir.join("update-install.log");
    let log_file = storage.guarded(&log_path).ok().and_then(|guarded_path| {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(guarded_path).ok()
    });
    let stderr_cfg = log_file
        .as_ref()
        .and_then(|file| file.try_clone().ok())
        .map(Stdio::from)
        .unwrap_or_else(Stdio::null);
    let stdout_cfg = log_file.map(Stdio::from).unwrap_or_else(Stdio::null);
    cmd.stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Isolate into its own session so terminating the Monitor GUI never
        // terminates the authoritative installer handoff process.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd.spawn()
        .map_err(|_| CoreError::new("update_handoff_failed", "无法启动独立更新安装进程"))?;
    Ok(())
}

pub fn dispatch(request: &Request, paths: Paths) -> Result<Option<Value>> {
    if request.command != "update" {
        return Ok(None);
    }
    let storage = StateStore::new(paths.clone());
    let _ = storage.migrate_legacy_watch_dir_if_needed();
    let config = ConfigStore {
        storage: storage.clone(),
    }
    .load()?;
    let runner = crate::runtime::runner()?;
    let environment = Observer {
        runner: runner.as_ref(),
    }
    .environment()?;
    let uid = environment["uid"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| CoreError::new("uid_unavailable", "当前用户身份未确认"))?;

    if let Some(raw_stage) = request.value("install-staged") {
        request.require_apply()?;
        let Some(source) = resolve_update_source(&config.update_url, &config.update_public_key)
        else {
            return Err(CoreError::new(
                "update_source_unavailable",
                "尚未配置本项目发布源和固定公钥，拒绝安装暂存目录",
            ));
        };
        let proxy_candidate = preferred_update_proxy(&config);
        let stage_dir = validate_staged_dir(&storage, raw_stage)?;
        if request.flag("detach") {
            if let Err(error) = reverify_staged_release(
                &paths,
                uid,
                &stage_dir,
                &source.url,
                &source.public_key,
                proxy_candidate,
            ) {
                clear_invalid_staged_dir(&storage, &stage_dir, &error);
                return Err(error);
            }
            check_running_ai_gate(&storage, &paths, &stage_dir)?;
            record_update_progress(
                &storage,
                &json!({
                    "schema": 1,
                    "phase": "installing",
                    "percent": 95,
                    "stage_dir": stage_dir.display().to_string(),
                    "updated_at": native::now(),
                    "message": "正在退出当前窗口、替换新版应用并自动重新启动…"
                }),
            );
            if let Err(error) =
                spawn_detached_staged_install(&storage, &paths, &stage_dir, request.flag("relaunch"))
            {
                record_update_progress(
                    &storage,
                    &json!({
                        "schema": 1,
                        "phase": "failed",
                        "percent": 95,
                        "stage_dir": stage_dir.display().to_string(),
                        "error_code": "update_handoff_failed",
                        "updated_at": native::now(),
                        "message": error.message,
                    }),
                );
                return Err(error);
            }
            return Ok(Some(json!({
                "status": "installing",
                "message": "正在重启软件并应用已校验的新版本（保留全部配置与账号）…"
            })));
        }
        flush_parent_ipc_before_app_stop();
        return Ok(Some(install_verified_app(
            &storage,
            &paths,
            uid,
            &stage_dir,
            &source.url,
            &source.public_key,
            proxy_candidate,
            request.flag("relaunch"),
        )?));
    }

    if request.flag("recover") {
        request.require_apply()?;
        let has_update_tx = paths.base().join("update-transaction.json").exists();
        let has_agent_tx = paths.watch().join("agent-install-transaction.json").exists();
        if has_agent_tx && !has_update_tx {
            let _operation = storage.lock("operation", Some("maintenance"))?;
            return Ok(Some(agent_watch_runtime::agent_install::recover(
                &storage,
                uid,
                &mut SystemExecutor,
            )?));
        }
        let _operation = storage.lock("operation", Some("update"))?;
        if has_agent_tx {
            let agent_res =
                agent_watch_runtime::agent_install::recover(&storage, uid, &mut SystemExecutor)?;
            if agent_res["status"] == "partial" {
                return Ok(Some(agent_res));
            }
        }
        let mut updater = Updater {
            paths: UpdatePaths {
                base: paths.base(),
                app: PathBuf::from("/Applications").join(APP_NAME),
                watch: paths.watch(),
                backend: paths.watch().join("claude-watch.sh"),
            },
            os: NativeRelease::production(&paths.home, uid),
            transport: ConfiguredTransport { proxy_url: None },
        };
        let reauthorization = updater.recover()?;
        return Ok(Some(if reauthorization {
            json!({"status":"partial","reauthorization_required":true,"message":"应用和后台已恢复；辅助功能授权可能已被清除，请在系统提示中重新授权。"})
        } else {
            json!({"status":"ok","reauthorization_required":false,"message":"已恢复更新事务"})
        }));
    }

    if request.flag("auto") && !config.auto_update {
        return Ok(Some(
            json!({"status":"disabled","message":"自动更新未启用"}),
        ));
    }

    let Some(source) = resolve_update_source(&config.update_url, &config.update_public_key) else {
        return Ok(Some(
            json!({"status":"unavailable","message":"尚未配置本项目发布源和固定公钥；未发起下载"}),
        ));
    };

    sweep_stale_update_stages(&paths.base());

    let proxy_candidate = preferred_update_proxy(&config);

    if is_manifest_check_only(request) {
        let mut updater = Updater {
            paths: UpdatePaths {
                base: paths.base(),
                app: PathBuf::from("/Applications").join(APP_NAME),
                watch: paths.watch(),
                backend: paths.watch().join("claude-watch.sh"),
            },
            os: NativeRelease::production(&paths.home, uid),
            transport: ConfiguredTransport {
                proxy_url: proxy_candidate.clone(),
            },
        };
        let mut receipt = updater.check(&source.url, &source.public_key, false)?;
        receipt["source_builtin"] = json!(source.is_builtin);
        if receipt["status"] == "available"
            && receipt["release_notes"]
                .as_str()
                .is_none_or(|s| s.trim().is_empty())
        {
            if let Some(ver) = receipt["version"].as_str() {
                if let Some(notes) = fetch_github_release_notes_fallback(
                    &source.url,
                    ver,
                    proxy_candidate.as_deref(),
                ) {
                    receipt["release_notes"] = json!(notes);
                }
            }
        }
        if request.flag("auto") && receipt["status"] == "available" {
            receipt["interactive_install_required"] = json!(true);
            receipt["message"] = json!(format!(
                "{}；请在 Agent Watch 界面点击「下载并安装更新」完成替换",
                receipt["message"].as_str().unwrap_or("发现新版本")
            ));
        }
        let prev_status = read_update_status(&storage);
        let retained_staged_dir = prev_status
            .get("staged_dir")
            .and_then(Value::as_str)
            .filter(|_| {
                prev_status.get("version") == receipt.get("version")
                    && prev_status.get("build") == receipt.get("build")
            })
            .and_then(|dir| validate_staged_dir(&storage, dir).ok())
            .filter(|dir| dir.join("release-manifest.json").is_file())
            .map(|p| p.display().to_string());
        if let Some(ref dir) = retained_staged_dir {
            receipt["staged_dir"] = json!(dir);
        }
        record_update_status(
            &storage,
            &json!({
                "schema": 1,
                "checked_at": native::now(),
                "status": receipt["status"],
                "version": receipt["version"],
                "build": receipt["build"],
                "current_version": receipt["current_version"],
                "current_build": receipt["current_build"],
                "release_notes": receipt["release_notes"],
                "archive_size": receipt["archive_size"],
                "staged_dir": retained_staged_dir,
                "source_builtin": source.is_builtin,
                "message": receipt["message"]
            }),
        );
        return Ok(Some(receipt));
    }

    let prev_status_for_reuse = read_update_status(&storage);
    let size_hint = prev_status_for_reuse
        .get("archive_size")
        .and_then(Value::as_u64);
    let existing_stage_candidate = prev_status_for_reuse
        .get("staged_dir")
        .or_else(|| prev_status_for_reuse.get("stage_dir"))
        .and_then(Value::as_str)
        .and_then(|dir| validate_staged_dir(&storage, dir).ok())
        .or_else(|| {
            let progress_path = paths.watch().join("state/update-progress.json");
            fs::read(&progress_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| {
                    v.get("stage_dir")
                        .or_else(|| v.get("staged_dir"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .and_then(|dir| validate_staged_dir(&storage, &dir).ok())
        });
    let mut updater = Updater {
        paths: UpdatePaths {
            base: paths.base(),
            app: PathBuf::from("/Applications").join(APP_NAME),
            watch: paths.watch(),
            backend: paths.watch().join("claude-watch.sh"),
        },
        os: NativeRelease::production(&paths.home, uid),
        transport: ProgressConfiguredTransport {
            proxy_url: proxy_candidate,
            storage: storage.clone(),
            total_bytes_hint: size_hint,
        },
    };

    let stage_outcome = updater.fetch_and_verify_staging_with_existing(
        &source.url,
        &source.public_key,
        existing_stage_candidate.as_deref(),
    );
    let stage = match stage_outcome {
        Ok(s) => s,
        Err(error) => {
            record_update_progress(
                &storage,
                &json!({
                    "schema": 1,
                    "phase": "failed",
                    "percent": 0,
                    "error_code": error.code,
                    "updated_at": native::now(),
                    "message": error.message,
                }),
            );
            return Err(error);
        }
    };
    match stage {
        VerifiedUpdateStage::Current {
            current_version,
            current_build,
        } => {
            let receipt = json!({
                "status": "current",
                "version": current_version,
                "build": current_build,
                "source_builtin": source.is_builtin,
                "message": "当前已是最新版本"
            });
            record_update_status(
                &storage,
                &json!({
                    "schema": 1,
                    "checked_at": native::now(),
                    "status": "current",
                    "version": current_version,
                    "build": current_build,
                    "source_builtin": source.is_builtin,
                    "message": "当前已是最新版本"
                }),
            );
            Ok(Some(receipt))
        }
        VerifiedUpdateStage::Available {
            stage_dir,
            release,
            current_version,
            current_build,
            ..
        } => {
            if request.flag("stage-only") {
                let stage_str = stage_dir.display().to_string();
                let prev = read_update_status(&storage);
                let total_bytes = prev.get("archive_size").and_then(Value::as_u64);
                record_update_progress(
                    &storage,
                    &json!({
                        "schema": 1,
                        "phase": "ready_to_restart",
                        "percent": 100,
                        "downloaded_bytes": total_bytes,
                        "total_bytes": total_bytes,
                        "stage_dir": stage_str,
                        "version": release.version,
                        "build": release.build,
                        "updated_at": native::now(),
                        "message": "更新包已下载并通过全部签名与文件哈希校验，请点击「立即重启软件」完成更新。"
                    }),
                );
                record_update_status(
                    &storage,
                    &json!({
                        "schema": 1,
                        "checked_at": native::now(),
                        "status": "available",
                        "version": release.version,
                        "build": release.build,
                        "current_version": current_version,
                        "current_build": current_build,
                        "release_notes": prev.get("release_notes").cloned().unwrap_or(Value::Null),
                        "archive_size": prev.get("archive_size").cloned().unwrap_or(Value::Null),
                        "staged_dir": stage_str,
                        "source_builtin": source.is_builtin,
                        "message": "新版本更新包已下载就绪，点击「立即重启软件」即可完成升级"
                    }),
                );
                return Ok(Some(json!({
                    "status": "staged",
                    "stage_dir": stage_str,
                    "staged_dir": stage_str,
                    "version": release.version,
                    "build": release.build,
                    "current_version": current_version,
                    "current_build": current_build,
                    "release_notes": prev.get("release_notes").cloned().unwrap_or(Value::Null),
                    "archive_size": prev.get("archive_size").cloned().unwrap_or(Value::Null),
                    "source_builtin": source.is_builtin,
                    "message": "更新包已下载并通过全部校验，点击「立即重启软件」即可生效。"
                })));
            }
            record_update_progress(
                &storage,
                &json!({
                    "schema": 1,
                    "phase": "installing",
                    "percent": 88,
                    "updated_at": native::now(),
                    "message": "签名与全文件哈希校验通过，准备替换应用并自动重开新版…"
                }),
            );
            if request.flag("detach") {
                if let Err(error) =
                    spawn_detached_staged_install(&storage, &paths, &stage_dir, request.flag("relaunch"))
                {
                    record_update_progress(
                        &storage,
                        &json!({
                            "schema": 1,
                            "phase": "failed",
                            "percent": 88,
                            "stage_dir": stage_dir.display().to_string(),
                            "error_code": error.code,
                            "updated_at": native::now(),
                            "message": error.message,
                        }),
                    );
                    return Err(error);
                }
                return Ok(Some(json!({
                    "status": "installing",
                    "version": release.version,
                    "build": release.build,
                    "source_builtin": source.is_builtin,
                    "message": "更新包已通过签名校验，正在退出监控窗口并安装新版（保留全部配置与账号）…"
                })));
            }
            Ok(Some(install_verified_app(
                &storage,
                &paths,
                uid,
                &stage_dir,
                &source.url,
                &source.public_key,
                preferred_update_proxy(&config),
                request.flag("relaunch"),
            )?))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn legacy_claudewatch_staged_dir_migrates_and_validates_cleanly() {
        let raw_home = std::env::temp_dir().join(format!("cw-upd-stage-{}", Uuid::new_v4()));
        fs::create_dir_all(&raw_home).unwrap();
        let paths = Paths::new(&raw_home).unwrap();
        let storage = StateStore::new(paths.clone());

        let legacy_stage_raw = raw_home
            .join("Library/Application Support/ClaudeWatch/switcher/update-stage-4630");
        fs::create_dir_all(&legacy_stage_raw).unwrap();

        let validated =
            validate_staged_dir(&storage, &legacy_stage_raw.display().to_string()).unwrap();
        let expected = fs::canonicalize(paths.base().join("update-stage-4630")).unwrap();
        assert_eq!(validated, expected);
        assert!(paths.watch().is_dir());
        assert!(!paths.legacy_watch().exists());

        // Even after migration has already occurred, passing the legacy path string still resolves cleanly
        let second =
            validate_staged_dir(&storage, &legacy_stage_raw.display().to_string()).unwrap();
        assert_eq!(second, expected);

        // Outside directories or wrong names remain strictly rejected
        let wrong_name = paths.base().join("not-a-stage");
        fs::create_dir_all(&wrong_name).unwrap();
        assert!(validate_staged_dir(&storage, &wrong_name.display().to_string()).is_err());

        // Coexisting case: `AgentWatch` already exists when a still-running legacy `v4.6.1`
        // GUI downloads a new stage into `ClaudeWatch/switcher/update-stage-*`.
        let coexisting_legacy = raw_home
            .join("Library/Application Support/ClaudeWatch/switcher/update-stage-4631");
        fs::create_dir_all(coexisting_legacy.join("payload")).unwrap();
        let relocated =
            validate_staged_dir(&storage, &coexisting_legacy.display().to_string()).unwrap();
        let expected_relocated = fs::canonicalize(paths.base().join("update-stage-4631")).unwrap();
        assert_eq!(relocated, expected_relocated);
        assert!(relocated.join("payload").is_dir());
        assert!(!coexisting_legacy.exists());

        let _ = fs::remove_dir_all(paths.home);
    }
}

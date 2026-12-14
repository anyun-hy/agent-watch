//! Controlled entry auditing and identity leases. The supervisor owns sessions.
use super::*;
use crate::accounts::chatgpt::{self, Profile, Slot};
use crate::session_store::SessionStore;
use agent_watch_core::{
    channel::BoundProcessToken,
    policy::PolicyCatalog,
    processes::{Kind, Lease, ProcessRole},
    session::Phase,
};
use agent_watch_system::{inspect_process_identity, list_descendant_pids};

impl Controller {
    fn record_launch(&self, target: LaunchTarget, pid: u32, now: f64) -> Option<Value> {
        crate::events::EventStore::new(self.storage.clone())
            .append(
                "controlled-launch",
                crate::events::EventFields {
                    operation: Some(target.as_str().into()),
                    pid: Some(pid),
                    status: Some("ok".into()),
                    ..Default::default()
                },
                now,
            )
            .err()
            .map(|e| json!({"code":e.code,"message":e.message}))
    }
    pub fn launch<S: DesktopSystem>(&self, system: &mut S) -> Result<Value> {
        if system.launch_target().cli() {
            return Err(CoreError::new("invalid_target_entry", "CLI必须使用带生命周期的共享入口"));
        }
        let _launch = self.storage.lock("launch", None)?;
        self.launch_observation(system, None)
    }
    /// Controlled Claude Desktop launch bound to `claude_slot` (passport gate,
    /// Desktop ↔ CLI consistency gate, `CLAUDE_CONFIG_DIR` and Seatbelt rules),
    /// used by an account switch before its slot marker is committed.
    pub fn launch_for_claude_slot<S: DesktopSystem>(
        &self,
        system: &mut S,
        claude_slot: Option<&str>,
    ) -> Result<Value> {
        if system.launch_target().cli() {
            return Err(CoreError::new("invalid_target_entry", "CLI必须使用带生命周期的共享入口"));
        }
        let _launch = self.storage.lock("launch", None)?;
        system.set_claude_slot_override(claude_slot);
        let result = self.launch_observation_inner(system, None, claude_slot);
        system.set_claude_slot_override(None);
        result
    }
    pub fn switch_chatgpt_account<S: DesktopSystem>(&self, system: &mut S, slot: Slot) -> Result<Value> {
        self.switch_chatgpt_account_with_options(system, slot, true)
    }
    pub fn switch_chatgpt_account_with_options<S: DesktopSystem>(
        &self,
        system: &mut S,
        slot: Slot,
        launch_after: bool,
    ) -> Result<Value> {
        if system.launch_target() != LaunchTarget::ChatgptDesktop || !system.supports_chatgpt_profiles() {
            return Err(CoreError::new("unsupported_chatgpt_profile", "请选择新版 ChatGPT 桌面应用以使用 A/B 账号"));
        }
        let _operation = self.storage.lock("operation", None)?;
        let _launch = self.storage.lock("launch", None)?;
        if !launch_after {
            crate::slot_passport_store::verify_quiet_switch_slot_passport_gate(
                &self.storage,
                "chatgpt",
                slot.label(),
            )?;
            let pre_cli = system.active_standalone_cli_pids()?;
            if !pre_cli.is_empty() {
                let pids_str = pre_cli
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(CoreError::new(
                    "cli_still_running",
                    &format!(
                        "检测到仍有运行中的 Codex CLI 进程 (PID {pids_str})，请先在终端退出或点击「强制结束 ChatGPT / Codex」后再切换槽位"
                    ),
                ));
            }
            let roots = system.observation_roots()?;
            match roots.as_slice() {
                [] => {}
                [running] if running.kind == Kind::OpenaiMain => {
                    system.quit_chatgpt_for_switch(running)?;
                    if !system.observation_roots()?.is_empty() {
                        return Err(CoreError::new(
                            "chatgpt_still_running",
                            "ChatGPT 桌面进程尚未完全退出，未替换凭据文件",
                        ));
                    }
                }
                _ => {
                    return Err(CoreError::new(
                        "chatgpt_instance_ambiguous",
                        "存在多个桌面实例，无法确定要退出的窗口",
                    ));
                }
            }
            let post_cli = system.active_all_cli_and_server_pids()?;
            if !post_cli.is_empty() {
                let pids_str = post_cli
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(CoreError::new(
                    "cli_still_running",
                    &format!(
                        "检测到仍有运行中的 Codex CLI 或 app-server 后台进程 (PID {pids_str})，请先退出或点击「强制结束 ChatGPT / Codex」后再切换槽位"
                    ),
                ));
            }
            let mut receipt =
                crate::accounts::chatgpt_bundle::switch_chatgpt_bundle_files(&self.storage, slot)?;
            receipt["launched"] = json!(false);
            return Ok(receipt);
        }
        self.launch_observation(system, Some(slot))
    }
    fn require_launch_backend<S: DesktopSystem>(system: &mut S) -> Result<()> {
        if !system.backend_healthy()? {
            return Err(CoreError::new(
                "backend_unhealthy",
                "采集后台未有效运行，未启动",
            ));
        }
        Ok(())
    }
    fn bind_or_begin_launched_channel_session(
        &self,
        target: LaunchTarget,
        audit: &Value,
        egress: &Value,
        root_pid: u32,
        expected_uid: u32,
        expected_start_seconds: u64,
        expected_start_microseconds: u32,
        root_role: ProcessRole,
        now: f64,
    ) {
        let Some(family) = PolicyCatalog::family_for(target.provider()).map(|f| f.id) else {
            return;
        };
        let Some(live_root) = inspect_process_identity(root_pid) else {
            return;
        };
        if live_root.uid != expected_uid
            || (expected_start_seconds > 0
                && (live_root.start_seconds != expected_start_seconds
                    || live_root.start_microseconds != expected_start_microseconds))
        {
            return;
        }
        let mut tokens = vec![BoundProcessToken::with_system_identity(
            live_root.pid,
            live_root.uid,
            live_root.start_seconds,
            live_root.start_microseconds,
            root_role,
        )
        .with_audit_token(live_root.audit_token)];
        for child_pid in list_descendant_pids(&[live_root.pid], live_root.uid) {
            let Some(child) = inspect_process_identity(child_pid) else {
                continue;
            };
            if child.uid == live_root.uid {
                tokens.push(
                    BoundProcessToken::with_system_identity(
                        child.pid,
                        child.uid,
                        child.start_seconds,
                        child.start_microseconds,
                        ProcessRole::Child,
                    )
                    .with_audit_token(child.audit_token),
                );
            }
        }

        let receipts = ReceiptStore {
            storage: self.storage.clone(),
        };
        let sessions = SessionStore::for_family(self.storage.clone(), family);
        let mut merged_into_existing = false;
        if let Ok(locked) = sessions.lock() {
            if let Ok(Some(mut existing)) = locked.load(now) {
                let same_context = existing.state == Phase::Active
                    && existing.context_id == audit["context_id"].as_str().unwrap_or("")
                    && existing.baseline.ip == egress["ip"].as_str().unwrap_or("");
                if same_context {
                    let mut merged = SessionStore::channel_processes(&existing)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    for tok in &tokens {
                        if !merged.iter().any(|m| m.same_verified_kernel_identity(tok)) {
                            merged.push(tok.clone());
                        }
                    }
                    existing
                        .extra
                        .insert("channel_processes_v1".into(), json!(merged));
                    existing.desktop = None;
                    existing.launcher = None;
                    for key in [
                        session::GROUP_KEY,
                        session::GROUP_RECHECK_KEY,
                        session::GROUP_CONTINUITY_KEY,
                    ] {
                        existing.extra.remove(key);
                    }
                    if locked.persist_recovery(&existing).is_ok() {
                        merged_into_existing = true;
                    }
                }
            }
        }
        if !merged_into_existing {
            let _ = sessions.begin_channel_verified(&receipts, audit, egress, &tokens, now);
        }
        crate::native::notify_channel_update();
    }

    fn observation_audit<S: DesktopSystem>(
        &self,
        system: &mut S,
        owner: &ProcessIdentity,
        explicit_slot: Option<&str>,
    ) -> Result<(Value, Value)> {
        let target = system.launch_target();
        let audit = system.full_audit()?;
        let current = system.egress();
        let now = system.now();
        let risk = ReceiptStore {
            storage: self.storage.clone(),
        }
        .session_risk(
            audit["context_id"].as_str().unwrap_or(""),
            current["ip"].as_str(),
            now,
        );
        session::verify_launch(&audit, &current, &risk, now, target)?;
        crate::slot_passport_store::verify_launch_slot_passport_gate(
            &self.storage,
            target,
            explicit_slot,
            &audit,
            &current,
        )?;
        if matches!(
            target,
            agent_watch_core::processes::LaunchTarget::ClaudeDesktop
                | agent_watch_core::processes::LaunchTarget::ClaudeCli
        ) {
            crate::accounts::verify_claude_slot_desktop_cli_consistency(
                &self.storage,
                explicit_slot,
            )?;
        }
        if !system.backend_healthy()? || !system.observation_owner()?.same_process(owner) {
            return Err(CoreError::new(
                "launcher_context_changed",
                "预检期间后台或启动器身份变化，未启动",
            ));
        }
        Ok((audit, current))
    }
    fn launch_observation<S: DesktopSystem>(&self, system: &mut S, requested: Option<Slot>) -> Result<Value> {
        self.launch_observation_inner(system, requested, None)
    }
    fn launch_observation_inner<S: DesktopSystem>(
        &self,
        system: &mut S,
        requested: Option<Slot>,
        claude_slot: Option<&str>,
    ) -> Result<Value> {
        // Collection is an independent launch requirement. A missing
        // heartbeat can rule out launch before scanning the full inventory.
        // Keep both target scans and the post-audit backend/owner recheck.
        Self::require_launch_backend(system)?;
        let target = system.launch_target();
        let owner = system.observation_owner()?;
        if !owner.valid() {
            return Err(CoreError::new(
                "launcher_identity_unavailable",
                "启动器身份未确认",
            ));
        }
        let roots = system.observation_roots()?;
        let profiles = system.supports_chatgpt_profiles();
        let saved = if profiles { chatgpt::selection(&self.storage)? } else { None };
        let slot = requested.or_else(|| saved.as_ref().map(|s| s.slot)).or(profiles.then_some(Slot::A));
        let use_bundle_mode = requested.is_some()
            && (crate::accounts::chatgpt_bundle::read_bundle_state(&self.storage)
                .active_slot
                .is_some()
                || self.storage.paths.home.join(".codex/auth.json").is_file()
                || Slot::ALL
                    .into_iter()
                    .any(|s| crate::accounts::chatgpt_bundle::has_saved_bundle(&self.storage, s)));
        let previous = match (roots.as_slice(), requested) {
            ([], _) => None,
            ([running], Some(wanted)) if running.kind == Kind::OpenaiMain => {
                let already_on_wanted = if use_bundle_mode {
                    crate::accounts::chatgpt_bundle::read_bundle_state(&self.storage)
                        .active_slot
                        .as_deref()
                        == Some(wanted.label())
                        && saved
                            .as_ref()
                            .is_some_and(|s| s.slot == wanted && s.process.same_process(&running.identity))
                } else {
                    saved
                        .as_ref()
                        .is_some_and(|s| s.slot == wanted && s.process.same_process(&running.identity))
                };
                if already_on_wanted {
                    return Ok(json!({"status":"ok", "product":"chatgpt", "account":wanted, "current":wanted,
                        "selected":wanted, "login_verified":false, "authorization_scope":"observation", "pid":running.identity.pid,
                        "message":format!("ChatGPT 已在使用账号 {} 的桌面资料。", wanted.label())}));
                }
                Some(running)
            }
            (_, Some(_)) => return Err(CoreError::new("chatgpt_instance_ambiguous", "存在多个桌面实例，无法确定要切换的窗口")),
            (_, None) => return Err(CoreError::new("target_already_running",
                "目标已在运行（未受控实例 running_unprotected），不能补登记观察或受控会话")),
        };
        if requested.is_some() {
            let pre_cli = system.active_standalone_cli_pids()?;
            if !pre_cli.is_empty() {
                let pids_str = pre_cli
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(CoreError::new(
                    "cli_still_running",
                    &format!(
                        "检测到仍有运行中的 Codex CLI 进程 (PID {pids_str})，请先在终端退出或点击「强制结束 ChatGPT / Codex」后再切换槽位"
                    ),
                ));
            }
        }
        system.check_desktop_compatibility()?;
        crate::setup_progress::emit(crate::setup_progress::Phase::CollectEvidence);
        let explicit_slot_label: Option<&str> = match requested {
            Some(s) => Some(s.label()),
            None => claude_slot,
        };
        let (mut audit, mut current_egress) =
            self.observation_audit(system, &owner, explicit_slot_label)?;
        if slot.is_some() {
            system.check_desktop_compatibility()?;
        }
        if let Some(running) = previous {
            // Only ask the original window to quit after preflight succeeds.
            let before_quit = system.observation_roots()?;
            if !matches!(before_quit.as_slice(), [same] if same.kind == running.kind && same.identity.same_process(&running.identity)) {
                return Err(CoreError::new("target_identity_changed", "ChatGPT 实例已变化，请重新选择账号"));
            }
            system.quit_chatgpt_for_switch(running)?;
            (audit, current_egress) =
                self.observation_audit(system, &owner, explicit_slot_label)?;
        }
        if !system.observation_roots()?.is_empty() {
            return Err(CoreError::new(
                "target_already_running",
                "预检期间目标已由其他入口启动，未补登记观察会话",
            ));
        }
        if requested.is_some() {
            let post_cli = system.active_all_cli_and_server_pids()?;
            if !post_cli.is_empty() {
                let pids_str = post_cli
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(CoreError::new(
                    "cli_still_running",
                    &format!(
                        "检测到仍有运行中的 Codex CLI 或 app-server 后台进程 (PID {pids_str})，请先退出或点击「强制结束 ChatGPT / Codex」后再切换槽位"
                    ),
                ));
            }
        }
        if use_bundle_mode {
            if let Some(wanted) = requested {
                let _ = crate::accounts::chatgpt_bundle::switch_chatgpt_bundle_files(
                    &self.storage,
                    wanted,
                )?;
            }
        }
        let profile = slot.map(|slot| Profile::prepare(&self.storage, slot)).transpose()?;
        crate::setup_progress::emit(crate::setup_progress::Phase::VerifyLaunchConditions);
        let profile_pid = if let Some(profile) = &profile {
            Some(system.open_chatgpt_profile(profile)?)
        } else {
            system.open_desktop()?;
            None
        };
        crate::setup_progress::emit(crate::setup_progress::Phase::OpenApplication);
        let deadline = system.monotonic() + Duration::from_secs(10);
        while system.monotonic() < deadline {
            let roots = system.observation_roots()?;
            if roots.len() == 1 {
                let root = &roots[0];
                if profile_pid.is_some_and(|pid| pid != root.identity.pid)
                    || !target.accepts(root.kind)
                    || root.identity.uid != owner.uid
                    || !root.identity.valid()
                {
                    return Err(CoreError::new(
                        "target_identity_mismatch",
                        "目标身份不匹配，未登记观察会话",
                    ));
                }
                let verified = system.observation_roots()?;
                if system.monotonic() >= deadline
                    || verified.len() != 1
                    || !verified[0].identity.same_process(&root.identity)
                    || verified[0].kind != root.kind
                {
                    return Err(CoreError::new(
                        "target_identity_changed",
                        "目标身份变化或超时，未登记观察会话",
                    ));
                }
                let bind_now = system.now();
                crate::lease_store::LeaseStore {
                    storage: self.storage.clone(),
                }
                .save(
                    &Lease {
                        provider: root.kind.provider(),
                        root: root.identity.clone(),
                        owner: None,
                        cli: false,
                    },
                    bind_now,
                )?;
                self.bind_or_begin_launched_channel_session(
                    target,
                    &audit,
                    &current_egress,
                    root.identity.pid,
                    root.identity.uid,
                    root.identity.start_seconds,
                    root.identity.start_microseconds,
                    ProcessRole::DesktopMain,
                    bind_now,
                );
                let logging_error = self.record_launch(target, root.identity.pid, bind_now);
                if let Some(slot) = slot {
                    chatgpt::record(&self.storage, slot, &root.identity)?;
                    if requested.is_some() {
                        return Ok(json!({"status":"ok","product":"chatgpt","account":slot,"current":slot,"selected":slot,"pid":root.identity.pid,
                            "login_verified":false,"authorization_scope":"observation","logging_error":logging_error,
                            "message":format!("已用槽位 {} 的资料打开 ChatGPT，联网状态以监管执行回执为准。", slot.label())}));
                    }
                }
                return Ok(
                    json!({"status":"ok","target":target,"provider":root.kind.provider(),"authorization_scope":"observation","pid":root.identity.pid,"audit":audit,"logging_error":logging_error,
                    "message":"已启动并登记目标进程，联网状态以监管执行回执为准"}),
                );
            }
            system.wait(deadline.saturating_sub(system.monotonic()));
        }
        Err(CoreError::new(
            "target_start_unconfirmed",
            "启动窗口内未确认唯一目标主进程；未授权，也未结束应用",
        ))
    }
    pub fn launch_cli<S: DesktopSystem>(
        &self,
        system: &mut S,
        args: &[String],
    ) -> Result<CliOutcome> {
        let target = system.launch_target();
        let provider = target
            .cli_provider()
            .ok_or_else(|| CoreError::new("invalid_target_entry", "目标不是CLI"))?;
        let operation = self.storage.lock("operation", None)?;
        let launch = self.storage.lock("launch", None)?;
        let owner = system.observation_owner()?;
        if !owner.valid() {
            return Err(CoreError::new(
                "launcher_identity_unavailable",
                "CLI启动器身份未确认",
            ));
        }
        Self::require_launch_backend(system)?;
        let (cli_audit, cli_egress) = self.observation_audit(system, &owner, None)?;
        system.prepare_cli()?;
        if let Some(code) = system.cli_interrupted() {
            return Ok(CliOutcome {
                exit_code: code,
                diagnostic: None,
            });
        }
        let mut lease = crate::lease_store::LeaseStore {
            storage: self.storage.clone(),
        }
        .save_cli(provider, &owner, system.now())?;
        if let Some(code) = system.cli_interrupted() {
            let diagnostic = lease.clear().err().map(|e| e.message);
            return Ok(CliOutcome {
                exit_code: code,
                diagnostic,
            });
        }
        let mut child = system.spawn_cli(args)?;
        let cli_bind_now = system.now();
        self.bind_or_begin_launched_channel_session(
            target,
            &cli_audit,
            &cli_egress,
            owner.pid,
            owner.uid,
            owner.start_seconds,
            owner.start_microseconds,
            ProcessRole::Cli,
            cli_bind_now,
        );
        let _ = self.record_launch(target, owner.pid, cli_bind_now);
        drop(launch);
        drop(operation);
        let (code, mut diagnostic) = match child.wait() {
            Ok(code) => (code, None),
            Err(e) => (4, Some(e.message)),
        };
        if let Err(e) = lease.clear() {
            diagnostic = Some(e.message);
        }
        let _ = crate::events::EventStore::new(self.storage.clone()).append(
            "controlled-exit",
            crate::events::EventFields {
                operation: Some(target.as_str().into()),
                pid: Some(owner.pid),
                status: Some("exited".into()),
                code: Some(code.to_string()),
                ..Default::default()
            },
            system.now(),
        );
        Ok(CliOutcome {
            exit_code: code,
            diagnostic,
        })
    }
}

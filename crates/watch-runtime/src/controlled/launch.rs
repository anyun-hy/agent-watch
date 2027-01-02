//! Controlled entry auditing and identity leases. The supervisor owns sessions.
use super::*;
use crate::accounts::chatgpt::{self, Profile, Slot};
use crate::session_store::SessionStore;
use agent_watch_core::{
    channel::BoundProcessToken,
    policy::PolicyCatalog,
    processes::{Kind, Lease, ProcessRole},
    scheduler::ScheduledFeatureTask,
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
        let _operation = self.storage.lock("operation", None)?;
        self.launch_with_held_operation_lock(system)
    }
    pub fn launch_with_held_operation_lock<S: DesktopSystem>(&self, system: &mut S) -> Result<Value> {
        if system.launch_target().cli() {
            return Err(CoreError::new("invalid_target_entry", "CLI必须使用带生命周期的共享入口"));
        }
        let _launch = self.storage.lock("launch", None)?;
        self.launch_observation(system, None)
    }
    /// Stage-1 read-only launch preflight for a Claude slot switch: verifies backend
    /// health, Seatbelt compatibility, egress/DNS/WebRTC/VPN launch criteria, and
    /// `claude_slot`'s environment passport BEFORE quitting the running app or mutating
    /// any credential files.
    pub fn preflight_for_claude_slot<S: DesktopSystem>(
        &self,
        system: &mut S,
        claude_slot: &str,
    ) -> Result<()> {
        Self::require_launch_backend(system)?;
        let owner = system.observation_owner()?;
        if !owner.valid() {
            return Err(CoreError::new(
                "launcher_identity_unavailable",
                "启动器身份未确认",
            ));
        }
        system.set_claude_slot_override(Some(claude_slot));
        let res = (|| {
            system.check_desktop_compatibility()?;
            let _ = self.observation_audit_with_consistency(
                system,
                &owner,
                Some(claude_slot),
                false,
            )?;
            Ok(())
        })();
        system.set_claude_slot_override(None);
        res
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
        let _operation = self.storage.lock("operation", None)?;
        self.launch_for_claude_slot_with_held_operation_lock(system, claude_slot)
    }
    pub fn launch_for_claude_slot_with_held_operation_lock<S: DesktopSystem>(
        &self,
        system: &mut S,
        claude_slot: Option<&str>,
    ) -> Result<Value> {
        if system.launch_target().cli() {
            return Err(CoreError::new("invalid_target_entry", "CLI必须使用带生命周期的共享入口"));
        }
        let _launch = self.storage.lock("launch", None)?;
        system.set_claude_slot_override(claude_slot);
        let result = self.launch_observation_inner(system, None, claude_slot, None);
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
        self.switch_chatgpt_account_with_stage_driver(system, slot, launch_after, None)
    }

    pub fn switch_chatgpt_account_with_stage_driver<S: DesktopSystem>(
        &self,
        system: &mut S,
        slot: Slot,
        launch_after: bool,
        mut driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
    ) -> Result<Value> {
        use crate::account_engine::AccountTxStage;
        if !matches!(
            system.launch_target(),
            LaunchTarget::ChatgptDesktop | LaunchTarget::CodexDesktop
        ) || !system.supports_chatgpt_profiles()
        {
            return Err(CoreError::new(
                "unsupported_chatgpt_profile",
                "请选择 Codex.app 或新版统一 ChatGPT 桌面应用以使用多槽切号",
            ));
        }
        let _operation = self.storage.lock("operation", None)?;
        let _launch = self.storage.lock("launch", None)?;
        system.check_no_legacy_chatgpt_running()?;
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
                [running] if matches!(running.kind, Kind::OpenaiMain | Kind::CodexMain) => {
                    if let Some(driver) = driver.as_deref_mut() {
                        driver.record_intent("quit_codex_desktop")?;
                    }
                    system.quit_chatgpt_for_switch(running)?;
                    if !system.observation_roots()?.is_empty() || system.selected_desktop_tree_running()? {
                        return Err(CoreError::new(
                            "chatgpt_still_running",
                            "ChatGPT / Codex 桌面或后台子进程尚未完全退出，未替换凭据文件",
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
            if let Some(driver) = driver.as_deref_mut() {
                driver.complete_stage(AccountTxStage::Quiesced, "codex_desktop_and_cli_stopped")?;
            }
            let mut receipt = crate::accounts::chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                &self.storage, slot, driver,
            )?;
            receipt["launched"] = json!(false);
            return Ok(receipt);
        }
        self.launch_observation_inner(system, Some(slot), None, driver)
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
    fn prearm_launched_channel_session(
        &self,
        target: LaunchTarget,
        audit: &Value,
        egress: &Value,
        now: f64,
    ) -> Result<Option<String>> {
        let family = PolicyCatalog::family_for(target.provider()).map(|f| f.id)
            .ok_or_else(|| CoreError::new("unknown_client", "启动目标未绑定后台通道"))?;
        let receipts = ReceiptStore {
            storage: self.storage.clone(),
        };
        let sessions = SessionStore::for_family(self.storage.clone(), family);
        let prearmed = sessions.prearm_launch_verified(&receipts, audit, egress, now)?;
        if prearmed.is_some() {
            crate::native::notify_channel_update();
        }
        Ok(prearmed)
    }
    fn cancel_prearmed_launched_channel_session(
        &self,
        target: LaunchTarget,
        session_id: Option<&str>,
        now: f64,
    ) {
        let Some(sid) = session_id else {
            return;
        };
        let Some(family) = PolicyCatalog::family_for(target.provider()).map(|f| f.id) else {
            return;
        };
        SessionStore::for_family(self.storage.clone(), family).cancel_prearmed_launch(sid, now);
        crate::native::notify_channel_update();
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
                        crate::session_store::PREARMED_LAUNCH_AT_KEY,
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

    fn launch_execution_receipt(
        &self, target: LaunchTarget, audit: &Value, process: &agent_watch_core::processes::Identity, now: f64,
    ) -> Value {
        let required: Vec<ScheduledFeatureTask> = serde_json::from_value(audit["launch_execution_contract"].clone()).unwrap_or_default();
        let mut receipts = Vec::new();
        if let Some(family) = PolicyCatalog::family_for(target.provider()).map(|spec| spec.id) {
            let sessions = SessionStore::for_family(self.storage.clone(), family);
            let session = sessions.load(now).ok().flatten().filter(|session| {
                session.context_id == audit["context_id"].as_str().unwrap_or("")
                    && SessionStore::channel_processes(session).ok().flatten().is_some_and(|tokens| {
                        tokens.iter().any(|token| token.pid == process.pid && token.uid == process.uid
                            && token.start_seconds == process.start_seconds
                            && token.start_microseconds == process.start_microseconds)
                    })
            });
            if let Some(session) = session {
                receipts.push("daemon_admission_reservation".into());
                if let Ok(config) = (ConfigStore { storage: self.storage.clone() }).load() {
                    let frame = crate::channel_policy_status::read_frame(&self.storage);
                    if crate::channel_policy_status::StatusFrame::new(&frame, &config, now)
                        .has_launch_enforcement(family, &session.session_id, process)
                    {
                        receipts.push("pf_enforcement_receipt".into());
                    }
                }
            }
        }
        let complete = !required.is_empty() && required.iter().all(|task| task.verify_service_receipts(&receipts).is_ok());
        json!({"status": if complete { "verified" } else { "pending_verification" }, "receipts": receipts})
    }

    #[allow(clippy::too_many_arguments)]
    fn re_evaluate_launch_audit_for_target(
        &self,
        source_audit: &Value,
        live_local_override: Option<&Value>,
        target: LaunchTarget,
        base_config: &agent_watch_core::config::Config,
        effective_config: &agent_watch_core::config::Config,
        base_policy: &str,
        passport: Option<&agent_watch_core::slot_passport::SlotEnvironmentPassport>,
        now: f64,
    ) -> Result<Option<Value>> {
        if source_audit["grants_launch_permission"] != true
            || source_audit["purpose"] != "launch_admission"
        {
            return Ok(None);
        }
        let Some(local_raw) = live_local_override
            .or_else(|| source_audit.pointer("/display_facts/local"))
            .filter(|v| v.is_object())
        else {
            return Ok(None);
        };
        let Some(online_raw) = source_audit
            .pointer("/display_facts/online")
            .filter(|v| v.is_object())
        else {
            return Ok(None);
        };
        if online_raw.pointer("/query_errors/online").is_some() {
            return Ok(None);
        }
        let context = source_audit["context_id"]
            .as_str()
            .or_else(|| local_raw["context_id"].as_str())
            .or_else(|| local_raw["context"].as_str())
            .unwrap_or("")
            .to_owned();
        if context.is_empty() {
            return Ok(None);
        }
        let mut local = local_raw.clone();
        local["context"] = json!(context);
        local["context_id"] = json!(context);
        if agent_watch_core::config::Config::is_openai_target(target)
            && !local["mode"].as_str().unwrap_or("").is_empty()
            && local["mode"] != crate::managed_vpn::MANAGED_VPN_SOURCE
            && local["tag"]["api"]["state"] == "available"
        {
            let entries = local
                .pointer("/tag/rules/entries")
                .and_then(Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                });
            local["rules"] = crate::rules::inspect_tag_rules_for_target(
                entries.as_deref(),
                &[],
                &local["tag"]["api"],
                target,
            );
        }
        if target.cli() && !local["cli_proxy"].is_object() {
            if target == LaunchTarget::CodexCli {
                local["cli_proxy"] = agent_watch_core::audit::cli_proxy_state(
                    local["verified_proxy_url"].as_str(),
                    &[],
                );
            } else {
                return Ok(None);
            }
        }
        let mut online = online_raw.clone();
        let observed_ip = online["trace"]["ip"]
            .as_str()
            .or_else(|| {
                source_audit
                    .pointer("/egress_reference/ip")
                    .and_then(Value::as_str)
            })
            .map(str::to_owned);
        let receipts = ReceiptStore {
            storage: self.storage.clone(),
        };
        let (dns_receipt, webrtc_receipt) = receipts.probe_receipts();
        let receipt_within_launch_window = |receipt: &Value, stamp_key: &str, ttl: f64| -> bool {
            let within_short_ttl = receipt[stamp_key]
                .as_f64()
                .is_some_and(|at| (-5.0..=ttl).contains(&(now - at)));
            within_short_ttl
                || agent_watch_core::receipts::network_reusable_within(
                    receipt,
                    &context,
                    observed_ip.as_deref(),
                    now,
                    agent_watch_core::receipts::NETWORK_REUSE_LAUNCH_MAX_AGE,
                )
        };
        if !receipt_within_launch_window(
            &dns_receipt,
            "finished_at",
            agent_watch_core::receipts::DNS_LAUNCH_TTL,
        ) || !receipt_within_launch_window(
            &webrtc_receipt,
            "sampled_at",
            agent_watch_core::receipts::DNS_DISPLAY_TTL,
        ) {
            return Ok(None);
        }
        online["dns"] = receipts.dns_status_for_network(
            &context,
            observed_ip.as_deref(),
            true,
            now,
            |v| format!("{v:.0}"),
        );
        online["webrtc"] =
            receipts.webrtc_status_for_network(&context, observed_ip.as_deref(), now);

        let history = self
            .storage
            .read_json(&self.storage.paths.base().join("ip-history.json"), json!([]))
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let confirmed_env = self
            .storage
            .read_json(
                &self.storage.paths.base().join("confirmed-environment.json"),
                Value::Null,
            )
            .ok();
        let global_confirmed_ip = confirmed_env
            .as_ref()
            .and_then(|v| v.pointer("/values/ip"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let effective_confirmed_ip: Option<&str> = match passport {
            Some(p) => {
                let cross_country = !base_config.country.trim().is_empty()
                    && !p.bound_country.trim().is_empty()
                    && !p
                        .bound_country
                        .trim()
                        .eq_ignore_ascii_case(base_config.country.trim());
                if p.ip_policy == agent_watch_core::slot_passport::SlotIpPolicy::ExactIp {
                    p.bound_ip
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or(if cross_country {
                            None
                        } else {
                            global_confirmed_ip
                        })
                } else if cross_country {
                    None
                } else {
                    p.bound_ip
                        .as_deref()
                        .map(str::trim)
                        .filter(|ip| !ip.is_empty() && Some(*ip) == observed_ip.as_deref())
                        .or(global_confirmed_ip)
                }
            }
            None => global_confirmed_ip,
        };

        let mut output = agent_watch_core::audit::evaluate_target(
            agent_watch_core::audit::AuditInput {
                config: effective_config,
                local: &local,
                online: &online,
                history: &history,
                zones: &crate::region_catalog::load_system_catalog(),
                policy: base_policy,
                now,
                confirmed_ip: effective_confirmed_ip,
            },
            target,
            |v| format!("{v:.0}"),
        )?;
        output["purpose"] = source_audit["purpose"].clone();
        output["grants_launch_permission"] = source_audit["grants_launch_permission"].clone();
        output["observed_at"] = source_audit["observed_at"].clone();
        output["expires_at"] = source_audit["expires_at"].clone();
        output["context_id"] = json!(context);
        output["observation_id"] = json!(uuid::Uuid::new_v4().to_string());
        if let Some(net_id) = source_audit.get("network_identity") {
            output["network_identity"] = net_id.clone();
        }
        output["context_transition"] = source_audit
            .get("context_transition")
            .cloned()
            .unwrap_or_else(|| json!({"state": "stable"}));
        output["display_facts"] = json!({
            "local": local,
            "online": online,
            "network": source_audit.pointer("/display_facts/network").cloned().unwrap_or(Value::Null),
        });
        Ok(Some(output))
    }

    fn observation_audit<S: DesktopSystem>(
        &self,
        system: &mut S,
        owner: &ProcessIdentity,
        explicit_slot: Option<&str>,
    ) -> Result<(Value, Value)> {
        self.observation_audit_with_consistency(system, owner, explicit_slot, true)
    }

    fn observation_audit_with_consistency<S: DesktopSystem>(
        &self,
        system: &mut S,
        owner: &ProcessIdentity,
        explicit_slot: Option<&str>,
        check_active_slot_consistency: bool,
    ) -> Result<(Value, Value)> {
        const FRESH_DETECTION_REUSE_TTL_SECS: f64 = 1800.0;
        const DAEMON_SUPERVISION_FRESH_TTL_SECS: f64 = 30.0;
        let target = system.launch_target();
        let passport = crate::slot_passport_store::resolve_effective_slot_passport(
            &self.storage,
            target,
            explicit_slot,
        );
        let loaded_cfg = (ConfigStore {
            storage: self.storage.clone(),
        })
        .load()
        .ok()
        .and_then(|base| {
            let digest = crate::config_store::policy_digest(&base.value().ok()?).ok()?;
            let mut eff = base.clone();
            if let Some(ref p) = passport {
                if !p.bound_country.trim().is_empty() {
                    eff.country = p.bound_country.trim().to_ascii_uppercase();
                }
                if !p.bound_timezone.trim().is_empty() {
                    eff.timezone = p.bound_timezone.trim().to_owned();
                }
                if !p.bound_locale.trim().is_empty() {
                    eff.locale = p.bound_locale.trim().to_owned();
                }
            }
            Some((base, eff, digest))
        });

        let pre_now = system.now();
        let mut reused_fast_path: Option<(Value, Value, f64)> = None;
        if let Some((ref base_cfg, ref eff_cfg, ref base_policy)) = loaded_cfg {
            let cached = self
                .storage
                .read_json(
                    &self.storage.paths.base().join("last-environment-detection.json"),
                    Value::Null,
                )
                .unwrap_or(Value::Null);
            let cached_fresh = cached.is_object()
                && cached["observed_at"].as_f64().is_some_and(|at| {
                    at.is_finite()
                        && at > 0.0
                        && (-2.0..=FRESH_DETECTION_REUSE_TTL_SECS).contains(&(pre_now - at))
                })
                && cached["policy"].as_str() == Some(base_policy.as_str())
                && cached.pointer("/context_transition/state").and_then(Value::as_str)
                    == Some("stable")
                && !cached["context_id"].as_str().unwrap_or("").is_empty()
                && cached
                    .pointer("/egress_reference/ip")
                    .and_then(Value::as_str)
                    .is_some_and(|ip| !ip.is_empty());
            if cached_fresh {
                let daemon_live_egress = {
                    let frame = crate::channel_policy_status::read_frame(&self.storage);
                    let frame_fresh = frame["captured_at"].as_f64().is_some_and(|at| {
                        at.is_finite()
                            && at > 0.0
                            && (-2.0..=DAEMON_SUPERVISION_FRESH_TTL_SECS).contains(&(pre_now - at))
                    });
                    let vpn_sup = &frame["vpn_supervision"];
                    let vpn_matched = vpn_sup.is_object()
                        && vpn_sup["unavailable_reason"].is_null()
                        && vpn_sup
                            .pointer("/vpn_match/verdict")
                            .and_then(Value::as_str)
                            == Some("matched");
                    if frame_fresh && vpn_matched {
                        frame.get("live_egress").and_then(|live| {
                            let live_obs = live.get("observed_at").and_then(Value::as_f64)?;
                            if !live_obs.is_finite()
                                || live_obs <= 0.0
                                || !(-2.0..=agent_watch_core::session::GUARD_EGRESS_TTL)
                                    .contains(&(pre_now - live_obs))
                            {
                                return None;
                            }
                            let ip = live.get("ip").and_then(Value::as_str)?.trim();
                            let country = live.get("country").and_then(Value::as_str)?.trim();
                            let live_ctx = live
                                .get("context_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if ip.is_empty()
                                || country.is_empty()
                                || Some(ip)
                                    != cached.pointer("/egress_reference/ip").and_then(Value::as_str)
                                || Some(country)
                                    != cached
                                        .pointer("/egress_reference/country")
                                        .and_then(Value::as_str)
                                || live_ctx
                                    .is_some_and(|ctx| Some(ctx) != cached["context_id"].as_str())
                            {
                                return None;
                            }
                            let mut evidence = live.clone();
                            if let Some(obj) = evidence.as_object_mut() {
                                if !obj.contains_key("source") {
                                    obj.insert(
                                        "source".into(),
                                        Value::String("EgressWatch live_egress".into()),
                                    );
                                }
                                if let Some(obs_up) = vpn_sup
                                    .pointer("/observation/upstream_endpoint")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                {
                                    obj.entry("upstream_endpoint")
                                        .or_insert_with(|| Value::String(obs_up.to_owned()));
                                }
                            }
                            Some(evidence)
                        })
                    } else {
                        None
                    }
                };

                let (probe_egress, probe_now) = if let Some(live_egress) = daemon_live_egress {
                    (live_egress, pre_now)
                } else {
                    system.record_verified_cli_proxy(
                        cached
                            .pointer("/display_facts/local/verified_proxy_url")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    );
                    let egress = system.egress();
                    let now = system.now();
                    (egress, now)
                };
                let obs_at = cached["observed_at"].as_f64().unwrap_or(0.0);
                let same_egress_and_context = (-2.0..=FRESH_DETECTION_REUSE_TTL_SECS)
                    .contains(&(probe_now - obs_at))
                    && probe_egress["ip"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        == cached
                            .pointer("/egress_reference/ip")
                            .and_then(Value::as_str)
                    && probe_egress["country"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        == cached
                            .pointer("/egress_reference/country")
                            .and_then(Value::as_str)
                    && probe_egress
                        .get("context_id")
                        .and_then(Value::as_str)
                        .is_none_or(|live_ctx| Some(live_ctx) == cached["context_id"].as_str())
                    && probe_egress
                        .get("upstream_endpoint")
                        .and_then(Value::as_str)
                        .is_none_or(|live_up| {
                            cached
                                .pointer("/display_facts/local/verified_proxy_url")
                                .and_then(Value::as_str)
                                .is_none_or(|cached_up| live_up == cached_up)
                        });
                if same_egress_and_context {
                    let (fresh_local, local_context_matches) = match system.live_local_facts(base_cfg) {
                        Ok(Some(loc)) => {
                            let live_ctx = loc["context_id"]
                                .as_str()
                                .or_else(|| loc["context"].as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            let ok = live_ctx == cached["context_id"].as_str();
                            (Some(loc), ok)
                        }
                        Ok(None) => (None, true),
                        Err(_) => (None, false),
                    };
                    if local_context_matches {
                        if let Ok(Some(re_evaluated)) = self.re_evaluate_launch_audit_for_target(
                            &cached,
                            fresh_local.as_ref(),
                            target,
                            base_cfg,
                            eff_cfg,
                            base_policy,
                            passport.as_ref(),
                            probe_now,
                        ) {
                            if re_evaluated["ready"] == Value::Bool(true) {
                                system.record_verified_cli_proxy(
                                    re_evaluated
                                        .pointer("/display_facts/local/verified_proxy_url")
                                        .and_then(Value::as_str)
                                        .map(str::to_owned),
                                );
                                reused_fast_path = Some((re_evaluated, probe_egress, probe_now));
                            }
                        }
                    }
                }
            }
        }

        let ( audit, current, now) = if let Some(reused) = reused_fast_path {
            reused
        } else {
            let mut full = system.full_audit()?;
            let live_egress = system.egress();
            let eval_now = system.now();
            if passport.is_some() {
                if let Some((ref base_cfg, ref eff_cfg, ref base_policy)) = loaded_cfg {
                    if let Ok(Some(re_evaluated)) = self.re_evaluate_launch_audit_for_target(
                        &full,
                        None,
                        target,
                        base_cfg,
                        eff_cfg,
                        base_policy,
                        passport.as_ref(),
                        eval_now,
                    ) {
                        full = re_evaluated;
                    }
                }
            }
            (full, live_egress, eval_now)
        };
        let mut audit = audit;
        let risk = ReceiptStore {
            storage: self.storage.clone(),
        }
        .session_risk(
            audit["context_id"].as_str().unwrap_or(""),
            current["ip"].as_str(),
            now,
        );
        session::verify_launch(&audit, &current, &risk, now, target)?;
        let (resolved_slot, resolved_archive_id, verified_passport) =
            crate::slot_passport_store::resolve_launch_slot_and_archive_strict(
                &self.storage,
                target,
                explicit_slot,
            )?;
        if let Some((ref base_cfg, _, _)) = loaded_cfg {
            // Microkernel phase executor (§6.2–§6.4): executes all scheduled `LifecyclePhase::Launch`
            // feature handlers in topological order (`process_discovery`, `account_switching`,
            // `account_environment`, `host_environment_hygiene`, `routing_verification`, etc.),
            // retiring duplicate ad-hoc passport & Claude CLI pair checks!
            let switching_in_place = explicit_slot.is_some() && !target.cli();
            let (phase_plan, phase_report) =
                crate::account_engine::UnifiedSlotEngine::execute_launch_via_microkernel_scheduler(
                    &self.storage,
                    base_cfg,
                    target,
                    resolved_slot.as_deref().or(explicit_slot),
                    resolved_archive_id.as_deref(),
                    switching_in_place,
                    check_active_slot_consistency,
                    &audit,
                    &current,
                    now,
                )?;
            audit["scheduled_phase_tasks"] = json!(phase_plan.tasks.len());
            audit["executed_phase_tasks"] = json!(phase_report.executed_task_count());
            audit["deduplicated_fact_hits"] = json!(phase_report.deduplicated_fact_hits);
            audit["catalog_revision"] = json!(phase_plan.catalog_revision);
            audit["launch_execution_contract"] = json!(phase_plan.tasks.iter()
                .filter(|task| !task.required_receipts.is_empty()).collect::<Vec<_>>());
        } else {
            return Err(CoreError::new("launch_policy_unavailable", "无法读取启动策略，已暂停启动裁决"));
        }
        if let Some(ref sl) = resolved_slot {
            audit[crate::session_store::SESSION_BOUND_SLOT_KEY] = json!(sl);
        }
        if let Some(ref arc) = resolved_archive_id {
            audit[crate::session_store::SESSION_BOUND_ARCHIVE_KEY] = json!(arc);
        }
        if let Some((_, client_spec)) =
            agent_watch_core::agent_registry::try_manifest_for_target(target)
        {
            audit[crate::session_store::SESSION_BOUND_CLIENT_KEY] = json!(client_spec.client_id);
            if let Some(dom) = client_spec.shared_data_domain {
                audit[crate::session_store::SESSION_BOUND_DATA_DOMAIN_KEY] = json!(dom);
            }
        }
        if let Some(ref pp) = verified_passport {
            audit[crate::session_store::SESSION_BOUND_ENV_REV_KEY] =
                json!(pp.environment_revision);
            if let Some(ref city) = pp.bound_city {
                audit["baseline_city"] = json!(city);
            }
            if let Some(ref asn) = pp.bound_asn {
                audit["baseline_asn"] = json!(asn);
            }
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
        self.launch_observation_inner(system, requested, None, None)
    }
    fn launch_observation_inner<S: DesktopSystem>(
        &self,
        system: &mut S,
        requested: Option<Slot>,
        claude_slot: Option<&str>,
        mut driver: Option<&mut crate::account_engine::AccountTxStageDriver<'_>>,
    ) -> Result<Value> {
        use crate::account_engine::AccountTxStage;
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
        let bundle_state = if profiles {
            Some(crate::accounts::chatgpt_bundle::read_bundle_state(&self.storage))
        } else {
            None
        };
        let use_bundle_mode = profiles
            && (bundle_state
                .as_ref()
                .is_some_and(|st| st.active_slot.is_some())
                || self.storage.paths.home.join(".codex/auth.json").is_file()
                || !crate::accounts::chatgpt_bundle::discover_stored_chatgpt_slots(&self.storage)
                    .is_empty());
        let active_bundle_slot = bundle_state
            .as_ref()
            .and_then(|st| st.active_slot.as_deref())
            .and_then(|s| Slot::parse(Some(s)).ok());
        let slot = requested
            .or_else(|| {
                if use_bundle_mode {
                    active_bundle_slot
                } else {
                    None
                }
            })
            .or_else(|| saved.as_ref().map(|s| s.slot))
            .or(profiles.then_some(Slot::A));
        let previous = match (roots.as_slice(), requested) {
            ([], _) => None,
            ([running], Some(wanted)) if matches!(running.kind, Kind::OpenaiMain | Kind::CodexMain) => {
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
        if requested.is_some() || use_bundle_mode {
            system.check_no_legacy_chatgpt_running()?;
        }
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
            if let Some(driver) = driver.as_deref_mut() {
                driver.record_intent("quit_codex_desktop")?;
            }
            system.quit_chatgpt_for_switch(running)?;
            (audit, current_egress) =
                self.observation_audit(system, &owner, explicit_slot_label)?;
        }
        if !system.observation_roots()?.is_empty() || system.selected_desktop_tree_running()? {
            return Err(CoreError::new(
                "target_already_running",
                "预检期间目标或其后台子进程仍在运行，未补登记观察会话",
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
        let mut fresh_login = false;
        if use_bundle_mode {
            if let Some(wanted) = requested {
                if let Some(driver) = driver.as_deref_mut() {
                    driver.complete_stage(AccountTxStage::Quiesced, "codex_desktop_and_cli_stopped")?;
                }
                let applied = crate::accounts::chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                    &self.storage,
                    wanted,
                    driver.as_deref_mut(),
                )?;
                fresh_login = applied["fresh_login"] == true;
            }
        }
        let profile = if use_bundle_mode {
            slot.map(|_| Profile::prepare(&self.storage, Slot::A))
                .transpose()?
        } else {
            slot.map(|slot| Profile::prepare(&self.storage, slot))
                .transpose()?
        };
        if let Some(driver) = driver.as_deref_mut() {
            driver.record_launch_intent("launch_codex_desktop")?;
        }
        crate::setup_progress::emit(crate::setup_progress::Phase::VerifyLaunchConditions);
        let prearmed_sid =
            self.prearm_launched_channel_session(target, &audit, &current_egress, system.now())?;
        let stage3_res: Result<Value> = (|| {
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
                    let launch_execution = self.launch_execution_receipt(target, &audit, &root.identity, bind_now);
                    if let Some(fields) = audit.as_object_mut() { fields.remove("launch_execution_contract"); }
                    let logging_error = self.record_launch(target, root.identity.pid, bind_now);
                    if let Some(slot) = slot {
                        chatgpt::record(&self.storage, slot, &root.identity)?;
                        if requested.is_some() {
                            return Ok(json!({"status":"ok","product":"chatgpt","account":slot,"current":slot,"selected":slot,"pid":root.identity.pid,
                                "launched":true,"fresh_login":fresh_login,"login_verified":false,"authorization_scope":"observation","logging_error":logging_error,"launch_execution":launch_execution,
                                "message":format!("已用槽位 {} 的资料打开 ChatGPT，联网状态以监管执行回执为准。", slot.label())}));
                        }
                    }
                    return Ok(
                        json!({"status":"ok","target":target,"provider":root.kind.provider(),"authorization_scope":"observation","pid":root.identity.pid,"audit":audit,"logging_error":logging_error,"launch_execution":launch_execution,
                        "message":"已启动并登记目标进程，联网状态以监管执行回执为准"}),
                    );
                }
                system.wait(deadline.saturating_sub(system.monotonic()));
            }
            Err(CoreError::new(
                "target_start_unconfirmed",
                "启动窗口内未确认唯一目标主进程；未授权，也未结束应用",
            ))
        })();
        if stage3_res.is_err() {
            self.cancel_prearmed_launched_channel_session(
                target,
                prearmed_sid.as_deref(),
                system.now(),
            );
        }
        stage3_res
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
        let env_home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let explicit_cli_slot = (target == agent_watch_core::processes::LaunchTarget::AntigravityCli)
            .then(|| {
                crate::accounts::antigravity::resolve_isolated_cli_slot_from_env_home(
                    &self.storage.paths.home,
                    env_home.as_deref(),
                )
            })
            .flatten();
        let (cli_audit, cli_egress) =
            self.observation_audit(system, &owner, explicit_cli_slot.as_deref())?;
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
        let prearmed_cli_sid = match self.prearm_launched_channel_session(target, &cli_audit, &cli_egress, system.now()) {
            Ok(session) => session,
            Err(error) => {
                let _ = lease.clear();
                return Err(error);
            }
        };
        let mut child = match system.spawn_cli(args) {
            Ok(c) => c,
            Err(e) => {
                self.cancel_prearmed_launched_channel_session(
                    target,
                    prearmed_cli_sid.as_deref(),
                    system.now(),
                );
                let _ = lease.clear();
                return Err(e);
            }
        };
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

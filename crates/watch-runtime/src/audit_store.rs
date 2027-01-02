//! Full audit collection and persistence orchestration.
//!
//! The native adapter owns sampling; this store owns the before/after binding
//! and the private, atomic audit history shared by launch and guard paths.
use crate::{
    config_store::{policy_digest, ConfigStore},
    receipt_store::ReceiptStore,
    storage::StateStore,
};
pub use agent_watch_core::audit::Scope as AuditScope;
use agent_watch_core::{
    audit::{self, AuditInput},
    config::Config,
    error::{CoreError, Result},
    observation,
    region::ZoneCatalog,
    processes::LaunchTarget,
};
use serde_json::{json, Value};
use uuid::Uuid;

pub trait AuditSystem {
    fn now(&self) -> f64;
    fn network(&self) -> Result<Value>;
    fn local(&self, config: &Config) -> Result<Value>;
    fn check_preview_compatibility(&self, _target: LaunchTarget) -> Result<()> { Ok(()) }
    fn local_for_target(
        &self,
        config: &Config,
        _target: agent_watch_core::processes::LaunchTarget,
    ) -> Result<Value> {
        self.local(config)
    }
    /// Bind guard sampling to the daemon's immutable process observation. The
    /// adapter still rechecks selected identities and network context now.
    fn local_from_process_round(
        &self, config: &Config, target: agent_watch_core::processes::LaunchTarget,
        round: &crate::sampler::ProcessRound,
    ) -> Result<Value> {
        self.local_from_process_round_with_max_age(
            config,
            target,
            round,
            crate::process_disposition::INTENT_TTL,
        )
    }
    /// Same as `local_from_process_round`, with an explicit age budget for
    /// post-probe consistency checks so slow online I/O does not drop
    /// `guard_listener` or `guard_identity_evidence` while still re-verifying
    /// live identities and network state.
    fn local_from_process_round_with_max_age(
        &self, config: &Config, target: agent_watch_core::processes::LaunchTarget,
        _round: &crate::sampler::ProcessRound,
        _max_round_age: f64,
    ) -> Result<Value> {
        self.local_for_target(config, target)
    }
    fn network_and_local(&self, config: &Config, target: agent_watch_core::processes::LaunchTarget) -> Result<(Value, Value)> {
        Ok((self.network()?, self.local_for_target(config, target)?))
    }
    fn online(&mut self, config: &Config, local: &Value) -> Result<Value>;
    fn online_display(
        &mut self,
        config: &Config,
        local: &Value,
        _force_refresh: bool,
    ) -> Result<Value> {
        self.online(config, local)
    }
    fn online_for_target(
        &mut self,
        config: &Config,
        local: &Value,
        _target: agent_watch_core::processes::LaunchTarget,
    ) -> Result<Value> {
        self.online(config, local)
    }
    /// Collects online facts while optionally refreshing STUN concurrently.
    /// Adapters that can overlap STUN and HTTP probes override this method;
    /// the default preserves sequential `refresh_stun` then `online_for_target`.
    fn online_with_fresh_stun(
        &mut self,
        config: &Config,
        local: &Value,
        target: agent_watch_core::processes::LaunchTarget,
        refresh_stun: bool,
    ) -> Result<Value> {
        if refresh_stun {
            let context = local
                .get("context_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let _ = self.refresh_stun(context);
        }
        self.online_for_target(config, local, target)
    }
    fn online_for_audit(
        &mut self,
        config: &Config,
        local: &Value,
        target: agent_watch_core::processes::LaunchTarget,
        refresh_stun: bool,
        _launch: bool,
        _force_refresh: bool,
    ) -> Result<Value> {
        self.online_with_fresh_stun(config, local, target, refresh_stun)
    }
    /// A launch may ask the adapter to refresh a bounded DNS/WebRTC probe. A
    /// missing probe is not made safe; persisted current-context receipts decide.
    fn refresh_leaks(&mut self, _local: &Value, _include_webrtc: bool) -> Result<(Option<Value>, Option<Value>)> {
        Ok((None, None))
    }
    /// A launch re-probes UDP/STUN so the gate never trusts a cached answer.
    /// The periodic environment view does not call this and reuses the receipt
    /// for `STUN_RECEIPT_TTL` instead, which is what keeps the row stable.
    fn refresh_stun(&mut self, _context: &str) -> Result<Option<Value>> {
        Ok(None)
    }
}
pub struct AuditStore {
    pub storage: StateStore,
}
#[derive(Clone, Copy)]
pub struct AuditOptions {
    pub online: bool,
    pub persist: bool,
    pub launch: bool,
}
impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            online: true,
            persist: true,
            launch: false,
        }
    }
}
/// `status` refuses to present a stored audit whose policy digest no longer
/// matches the live configuration, and the background baseline collector must
/// make the same call before deciding to sample again. Both sides share this
/// helper so the two judgements cannot drift apart.
pub fn audit_matches_policy(stored: &Value, policy: &str) -> bool {
    stored["policy"].as_str() == Some(policy)
}
impl AuditStore {
    pub fn new(storage: StateStore) -> Self {
        Self { storage }
    }
    fn history_path(&self) -> std::path::PathBuf {
        self.storage.paths.base().join("ip-history.json")
    }
    fn audit_path(&self) -> std::path::PathBuf {
        self.storage.paths.base().join("last-audit.json")
    }
    fn detection_path(&self) -> std::path::PathBuf {
        self.storage
            .paths
            .base()
            .join("last-environment-detection.json")
    }
    pub fn collect<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        launch: bool,
    ) -> Result<Value> {
        self.collect_options(
            system,
            zones,
            AuditOptions {
                online: true,
                persist: true,
                launch,
            },
        )
    }
    pub fn collect_options<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        options: AuditOptions,
    ) -> Result<Value> {
        self.collect_scope(system, zones, AuditScope::Full, options)
    }
    pub fn collect_scope<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        scope: AuditScope,
        options: AuditOptions,
    ) -> Result<Value> {
        self.collect_inner(
            system,
            zones,
            scope,
            agent_watch_core::processes::LaunchTarget::ClaudeDesktop,
            options,
            None,
            false,
        )
    }
    pub fn collect_target<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
    ) -> Result<Value> {
        self.collect_inner(system, zones, AuditScope::Full, target, options, None, false)
    }
    /// Runs a full target audit while concurrently executing an independent
    /// controlled-path egress probe inside the exact same before/after local
    /// context and policy consistency bracket.
    pub fn collect_target_with_probe<S, P, T>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
        probe: P,
    ) -> Result<(Value, Option<T>)>
    where
        S: AuditSystem,
        P: FnOnce() -> T + Send,
        T: Send,
    {
        self.collect_inner_with_probe(
            system,
            zones,
            AuditScope::Full,
            target,
            options,
            None,
            false,
            Some(probe),
        )
    }
    /// Background channel adoption/recovery audit invoked exclusively by the live
    /// `ChannelSupervisor` worker (`channel_audit.rs`) while a channel is in
    /// `PendingVerification` or `Revoked` (`HardCutoff`).
    pub fn collect_channel_recovery_with_probe<S, P, T>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        target: agent_watch_core::processes::LaunchTarget,
        probe: P,
    ) -> Result<(Value, Option<T>)>
    where
        S: AuditSystem,
        P: FnOnce() -> T + Send,
        T: Send,
    {
        self.collect_inner_with_probe_and_stun_mode(
            system,
            zones,
            AuditScope::Full,
            target,
            AuditOptions {
                online: true,
                persist: false,
                launch: true,
            },
            None,
            false,
            false,
            true,
            Some(probe),
        )
    }
    pub fn collect_channel_recovery<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        target: agent_watch_core::processes::LaunchTarget,
    ) -> Result<Value> {
        self.collect_inner_with_probe_and_stun_mode(
            system,
            zones,
            AuditScope::Full,
            target,
            AuditOptions {
                online: true,
                persist: false,
                launch: true,
            },
            None,
            false,
            false,
            true,
            None::<fn()>,
        )
        .map(|(audit, _)| audit)
    }
    pub fn collect_launch_preview<S: AuditSystem>(
        &self, system: &mut S, zones: &ZoneCatalog, target: LaunchTarget, options: AuditOptions,
    ) -> Result<Value> {
        let mut receipt = self.collect_inner(system, zones, AuditScope::Full, target, options, None, true)?;
        receipt["purpose"] = json!("launch_requirements_preview");
        receipt["grants_launch_permission"] = json!(false);
        Ok(receipt)
    }
    /// Capture supplemental evidence only for the display-only environment request.
    /// Launch and protection audits continue through the unchanged no-capture path.
    pub fn collect_environment<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
    ) -> Result<(Value, Option<crate::guard_diagnostics::GuardRound>)> {
        self.collect_environment_with_stun(system, zones, target, options, false)
    }

    pub fn collect_environment_with_stun<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
        force_refresh_stun: bool,
    ) -> Result<(Value, Option<crate::guard_diagnostics::GuardRound>)> {
        if options.launch {
            return Err(CoreError::new(
                "invalid_audit_scope",
                "环境展示不能授予启动许可",
            ));
        }
        let mut capture = crate::guard_diagnostics::GuardCapture::default();
        let (audit, _) = self.collect_inner_with_probe_and_stun(
            system,
            zones,
            AuditScope::Full,
            target,
            options,
            Some(&mut capture),
            true,
            force_refresh_stun,
            None::<fn()>,
        )?;
        let round = capture
            .before
            .zip(capture.after)
            .and_then(|(before, after)| {
                let observation_id = audit["observation_id"].as_str()?.to_owned();
                let value = crate::guard_diagnostics::GuardRound {
                    observation_id,
                    before,
                    after,
                };
                value.validate().ok().map(|_| value)
            });
        Ok((audit, round))
    }
    fn collect_inner<S: AuditSystem>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        scope: AuditScope,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
        guard_capture: Option<&mut crate::guard_diagnostics::GuardCapture>,
        preview: bool,
    ) -> Result<Value> {
        self.collect_inner_with_probe(
            system,
            zones,
            scope,
            target,
            options,
            guard_capture,
            preview,
            None::<fn()>,
        )
        .map(|(audit, _)| audit)
    }
    fn collect_inner_with_probe<S, P, T>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        scope: AuditScope,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
        guard_capture: Option<&mut crate::guard_diagnostics::GuardCapture>,
        preview: bool,
        probe: Option<P>,
    ) -> Result<(Value, Option<T>)>
    where
        S: AuditSystem,
        P: FnOnce() -> T + Send,
        T: Send,
    {
        self.collect_inner_with_probe_and_stun(
            system,
            zones,
            scope,
            target,
            options,
            guard_capture,
            preview,
            false,
            probe,
        )
    }
    fn collect_inner_with_probe_and_stun<S, P, T>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        scope: AuditScope,
        target: agent_watch_core::processes::LaunchTarget,
        options: AuditOptions,
        guard_capture: Option<&mut crate::guard_diagnostics::GuardCapture>,
        preview: bool,
        force_refresh_stun: bool,
        probe: Option<P>,
    ) -> Result<(Value, Option<T>)>
    where
        S: AuditSystem,
        P: FnOnce() -> T + Send,
        T: Send,
    {
        self.collect_inner_with_probe_and_stun_mode(
            system,
            zones,
            scope,
            target,
            options,
            guard_capture,
            preview,
            force_refresh_stun,
            false,
            probe,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn collect_inner_with_probe_and_stun_mode<S, P, T>(
        &self,
        system: &mut S,
        zones: &ZoneCatalog,
        scope: AuditScope,
        target: agent_watch_core::processes::LaunchTarget,
        mut options: AuditOptions,
        mut guard_capture: Option<&mut crate::guard_diagnostics::GuardCapture>,
        preview: bool,
        force_refresh_stun: bool,
        channel_recovery: bool,
        probe: Option<P>,
    ) -> Result<(Value, Option<T>)>
    where
        S: AuditSystem,
        P: FnOnce() -> T + Send,
        T: Send,
    {
        let capture_chatgpt_preview = guard_capture.is_some() && target.protected();
        if !target.protected() {
            options.persist = false;
        }
        if scope != AuditScope::Full {
            if options.launch {
                return Err(CoreError::new(
                    "invalid_audit_scope",
                    "专项检测不能授予启动许可",
                ));
            }
            options.persist = false;
        }
        let config = ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        let policy = policy_digest(&config.value()?)?;
        let (before_network, mut before) = system.network_and_local(&config, target)?;
        if let Some(capture) = guard_capture.as_deref_mut() {
            capture.before = Some(crate::guard_diagnostics::capture_phase(
                &self.storage, &config, &before, system.now(),
            ));
        }
        let _ = channel_recovery;
        let pf_recovery_loopback_blocked = config.enabled
            && config.guard_enabled
            && config.effective_network_backend().is_pf_kernel()
            && is_pf_recovery_loopback_blocked(&before);
        let transport = (before["proxy"] == "ok" || pf_recovery_loopback_blocked)
            && crate::managed_vpn::local_tun_satisfied(&before);
        // A launch must not read a cached UDP observation: re-probe first so the
        // gate judges a fresh round.  The periodic environment view skips this
        // and reuses the receipt, which is what keeps the STUN row stable.
        let refresh_stun = (options.launch || force_refresh_stun)
            && scope == AuditScope::Full
            && options.online
            && config.online_enabled
            && transport;
        let run_online = scope == AuditScope::Full
            && options.online
            && config.online_enabled
            && transport;
        let online_result = if run_online {
            let force_live_metadata = options.launch || force_refresh_stun;
            if guard_capture.is_some() {
                if refresh_stun {
                    let context = before
                        .get("context_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let _ = system.refresh_stun(context);
                }
                // A display round reports both services side by side, so the
                // environment grid can show a ChatGPT card next to the Claude
                // one. A launch round only measures the service it supervises.
                system.online_display(&config, &before, force_live_metadata)
            } else {
                system.online_for_audit(
                    &config,
                    &before,
                    target,
                    refresh_stun,
                    options.launch,
                    force_live_metadata,
                )
            }
        } else {
            Ok(json!({"query_errors":{"online": {"source":"audit","message":"联网检测未获允许或传输未确认"}}}))
        };
        let mut online = online_result?;
        let receipts = ReceiptStore {
            storage: self.storage.clone(),
        };
        let before_context = before
            .get("context_id")
            .or_else(|| before.get("context"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let observed_ip = online["trace"]["ip"].as_str();
        // When both DNS and WebRTC receipts are already complete, passing, and
        // network-reusable for this exact observed `(context_id, egress_ip)`,
        // avoid an extra evidence-worker IPC + full local/egress round-trip.
        let reusable_launch_leaks = scope == AuditScope::Full
            && options.launch
            && before["evidence_network_bound"] == true
            && !before_context.is_empty()
            && observed_ip.is_some()
            && {
                let check_now = system.now();
                let (dns_receipt, webrtc_receipt) = receipts.probe_receipts();
                let dns_status = receipts.dns_status_for_network(
                    before_context,
                    observed_ip,
                    true,
                    check_now,
                    |v| format!("{v:.0}"),
                );
                let webrtc_status =
                    receipts.webrtc_status_for_network(before_context, observed_ip, check_now);
                dns_status["state"] == "ok"
                    && webrtc_status["state"] == "ok"
                    && agent_watch_core::receipts::network_reusable_within(
                        &dns_receipt,
                        before_context,
                        observed_ip,
                        check_now,
                        agent_watch_core::receipts::NETWORK_REUSE_LAUNCH_MAX_AGE,
                    )
                    && agent_watch_core::receipts::network_reusable_within(
                        &webrtc_receipt,
                        before_context,
                        observed_ip,
                        check_now,
                        agent_watch_core::receipts::NETWORK_REUSE_LAUNCH_MAX_AGE,
                    )
            };
        let mut bound_before = before.clone();
        if bound_before["evidence_network_bound"] == true {
            if let Some(ip) = observed_ip.and_then(agent_watch_core::network::public_unicast) {
                bound_before["evidence_egress_ip"] = json!(ip);
            }
        }
        if refresh_stun && bound_before["evidence_network_bound"] == true && !before_context.is_empty() {
            if let Some(ip) = observed_ip.and_then(agent_watch_core::network::public_unicast) {
                if online["stun"].is_object() {
                    let _ = receipts.record_stun_for_network(
                        &online["stun"],
                        before_context,
                        Some(&ip),
                        system.now(),
                    );
                }
            }
        }
        let pf_cutoff_blocked_user_uid = online["egress_via_privileged_broker"] == true;
        let dns_refresh_requested = (options.launch || scope == AuditScope::Dns)
            && options.online
            && config.online_enabled
            && transport
            && !reusable_launch_leaks
            && !pf_cutoff_blocked_user_uid
            && !pf_recovery_loopback_blocked;
        let mut dns_refresh_error = None;
        if dns_refresh_requested {
            match system.refresh_leaks(&bound_before, scope == AuditScope::Full && options.launch) {
                Ok((dns, webrtc)) => {
                    if let Some(probe) = webrtc {
                        receipts.record_webrtc(&probe, &bound_before, None, system.now())?;
                    }
                    if let Some(probe) = dns {
                        if let Err(error) = receipts.record_dns(&probe, &bound_before, None, system.now()) {
                            dns_refresh_error = Some(json!({"code":error.code,"message":error.message}));
                        }
                    }
                }
                Err(error)
                    if scope == AuditScope::Dns
                        || (channel_recovery && error.code == "pf_hard_cutoff_user_uid_blocked") =>
                {
                    dns_refresh_error = Some(json!({"code":error.code,"message":error.message}))
                }
                Err(error) => return Err(error),
            }
        }
        // Execute the controlled-path egress probe AFTER slow STUN and DNS/WebRTC
        // refreshes finish (and strictly BEFORE the closing `after` local context
        // bracket) so `egress.observed_at` is always fresh (< 2s old) when
        // `SessionStore::begin_channel_verified` checks `LAUNCH_EGRESS_TTL (15s)`.
        let probe_skip_reason = if !run_online && probe.is_some() {
            if scope != AuditScope::Full {
                Some("invalid_audit_scope")
            } else if !options.online {
                Some("online_disabled_in_options")
            } else if !config.online_enabled {
                Some("online_disabled_in_config")
            } else if !transport {
                if before["proxy"] != "ok" && !pf_recovery_loopback_blocked {
                    Some("proxy_unverified")
                } else {
                    Some("tun_unsatisfied")
                }
            } else {
                Some("online_not_run")
            }
        } else {
            None
        };
        let probe_output = if run_online {
            probe.map(|f| f())
        } else {
            None
        };
        let now = system.now();
        let after_config = ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        let (after_network, mut after) = if options.launch || (options.online && config.online_enabled && transport) {
            system.network_and_local(&after_config, target)?
        } else {
            (before_network.clone(), before.clone())
        };
        if let Some(capture) = guard_capture {
            capture.after = Some(crate::guard_diagnostics::capture_phase(
                &self.storage, &after_config, &after, system.now(),
            ));
        }
        if target.cli() && before["cli_proxy"] != after["cli_proxy"] {
            before["cli_proxy"] =
                json!({"state":"unknown","detail":"预检期间CLI代理设置或入口证据发生变化，未启动"});
        }
        if !target.protected() {
            before["backend_healthy"] =
                json!(before["backend_healthy"] == true && after["backend_healthy"] == true);
            before["backend_native"] =
                json!(before["backend_native"] == true && after["backend_native"] == true);
        }
        let policy_unchanged = policy == policy_digest(&after_config.value()?)?;
        let network_changed = ["service", "interface"].iter().any(|key| {
            before_network.get(*key).is_some_and(|v| !v.is_null())
                && after_network.get(*key).is_some_and(|v| !v.is_null())
                && before_network.get(*key) != after_network.get(*key)
        });
        let identity_unchanged = before.get("network_identity") == after.get("network_identity");
        let after_pf_loopback_blocked = is_pf_recovery_loopback_blocked(&after);
        let after_proxy_tun_ok = after["proxy"] == "ok" && after["tun"] == "ok";
        let verified_broker_egress_ip = pf_cutoff_blocked_user_uid
            .then(|| {
                online["trace"]["ip"]
                    .as_str()
                    .and_then(agent_watch_core::network::public_unicast)
            })
            .flatten();
        if pf_recovery_loopback_blocked
            && after_config.enabled
            && after_config.guard_enabled
            && after_config.effective_network_backend().is_pf_kernel()
            && policy_unchanged
            && !network_changed
            && identity_unchanged
            && verified_broker_egress_ip.is_some()
            && (after_pf_loopback_blocked || after_proxy_tun_ok)
        {
            normalize_pf_recovery_loopback_blocked(&mut before);
            if after_pf_loopback_blocked {
                normalize_pf_recovery_loopback_blocked(&mut after);
            }
        }
        let mut transition = observation::reconcile(&mut before, &after);
        let missing = ["service", "interface"].iter().any(|key| {
            before_network.get(*key).is_none_or(Value::is_null)
                || after_network.get(*key).is_none_or(Value::is_null)
        });
        // Local identity sampling can become unavailable (e.g. TAG disappears)
        // between observations.  Only a policy change or two non-null network
        // facts that disagree prove a real context change.
        if !policy_unchanged || network_changed {
            transition["state"] = json!("changed");
        } else if missing && transition["state"] != "changed" {
            transition["state"] = json!("sampling_unavailable");
            // The rule evaluator needs the missing fact as well as the state;
            // otherwise an empty reason list can leave the launch rows green.
            if let Some(reasons) = transition["unavailable"].as_array_mut() {
                reasons.push(json!("network_identity"));
            }
        }
        before["context_transition"] = transition.clone();
        before["context_changed"] = json!(transition["state"] == "changed");
        if channel_recovery
            && after_config.enabled
            && after_config.guard_enabled
            && before["guard_backend_healthy"] == true
            && before["guard_backend_native"] == true
            && after["guard_backend_healthy"] == true
            && after["guard_backend_native"] == true
        {
            before["channel_recovery_active"] = json!(true);
        }
        let context = before
            .get("context_id")
            .or_else(|| before.get("context"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if scope != AuditScope::Proxy {
            online["dns"] =
                receipts.dns_status_for_network(&context, online["trace"]["ip"].as_str(), options.launch, now, |v| format!("{v:.0}"));
            if channel_recovery
                && pf_cutoff_blocked_user_uid
                && online["dns"]["state"] == "unknown"
            {
                if let Some(verified_ip) = online["trace"]["ip"]
                    .as_str()
                    .and_then(agent_watch_core::network::public_unicast)
                {
                    let (dns_receipt, _) = receipts.probe_receipts();
                    let finished = dns_receipt
                        .get("finished_at")
                        .or_else(|| dns_receipt.get("sampled_at"))
                        .and_then(Value::as_f64);
                    let within_ttl = finished.is_some_and(|at| {
                        (0.0..=agent_watch_core::receipts::NETWORK_REUSE_LAUNCH_MAX_AGE)
                            .contains(&(now - at))
                    });
                    if dns_receipt["schema"] == 1
                        && dns_receipt["status"] == "complete"
                        && dns_receipt["comparison"]["state"] == "ok"
                        && within_ttl
                        && dns_receipt["network_egress_ip"].as_str() == Some(verified_ip.as_str())
                    {
                        online["dns"] = json!({
                            "state": "ok",
                            "detail": "PF 断流恢复期间已复用有效期内同一公网出口 IP 的零泄漏 DNS 回执",
                            "receipt": dns_receipt,
                        });
                    } else {
                        let proxy_port = online["controlled_proxy_port"]
                            .as_u64()
                            .and_then(|p| u16::try_from(p).ok());
                        let utun_if = online["controlled_utun"].as_str();
                        let exit_cc = online["geo"]["country"]
                            .as_str()
                            .or_else(|| online["trace"]["loc"].as_str())
                            .map(|c| c.trim().to_ascii_uppercase())
                            .filter(|c| c.len() == 2);
                        if let Some((resolver_ip, resolver_cc)) =
                            crate::network_client::broker_privileged_dns_echo_probe(
                                proxy_port, utun_if,
                            )
                        {
                            let effective_cc = resolver_cc.or_else(|| {
                                (resolver_ip == verified_ip)
                                    .then(|| exit_cc.clone())
                                    .flatten()
                            });
                            if let Some(cc) = effective_cc.filter(|c| c != "CN") {
                                let fresh_receipt = json!({
                                    "schema": 1,
                                    "status": "complete",
                                    "observed_at": now,
                                    "recorded_at": now,
                                    "started_at": now,
                                    "finished_at": now,
                                    "sampled_at": now,
                                    "display_expires_at": now + agent_watch_core::receipts::DNS_DISPLAY_TTL,
                                    "launch_expires_at": now + agent_watch_core::receipts::DNS_LAUNCH_TTL,
                                    "context": context,
                                    "context_id": context,
                                    "provider": "native",
                                    "network_egress_ip": verified_ip,
                                    "dns": {
                                        "egress_ips": [resolver_ip],
                                        "countries": [cc],
                                        "source": "特权网关受控隧道权威 DNS 回显"
                                    },
                                    "http": {
                                        "egress_ips": [verified_ip],
                                        "countries": exit_cc.map(|e| vec![e]).unwrap_or_default(),
                                        "source": "特权网关受控隧道 HTTP 参考"
                                    },
                                    "comparison": {"state": "ok"},
                                    "observations": [],
                                    "errors": [],
                                    "query_error": Value::Null,
                                    "scope": "PF 断流恢复特权隧道 DNS 递归出口核验"
                                });
                                let _ = self.storage.atomic_json(
                                    &self.storage.paths.base().join("dns-leak-receipt.json"),
                                    &fresh_receipt,
                                );
                                online["dns"] = json!({
                                    "state": "ok",
                                    "detail": "PF 断流恢复期间已通过特权网关核验新出口 DNS 零泄漏",
                                    "receipt": fresh_receipt,
                                });
                            }
                        }
                    }
                }
            }
        }
        if scope == AuditScope::Full {
            online["webrtc"] = receipts.webrtc_status_for_network(&context, online["trace"]["ip"].as_str(), now);
        }
        if matches!(transition["state"].as_str(), Some("sampling_unavailable" | "changed")) {
            for kind in ["dns", "webrtc"] {
                if online[kind].is_object() { online[kind]["network_state"] = json!(if transition["state"] == "changed" { "changed" } else { "unavailable" }); }
            }
        }
        let history = if scope == AuditScope::Full {
            self.storage
                .read_json(&self.history_path(), json!([]))?
                .as_array()
                .cloned()
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let confirmed_env = self.storage.read_json(
            &self.storage.paths.base().join("confirmed-environment.json"),
            Value::Null,
        ).ok();
        let confirmed_ip = confirmed_env.as_ref()
            .and_then(|v| v.pointer("/values/ip"))
            .and_then(Value::as_str);
        if preview {
            if let Err(error) = system.check_preview_compatibility(target) {
                before["desktop_compatibility_error"] = json!(error);
            }
        }
        let mut output = audit::evaluate_target(
            AuditInput {
                config: &after_config,
                local: &before,
                online: &online,
                history: &history,
                zones,
                policy: &policy,
                now,
                confirmed_ip,
            },
            target,
            |v| format!("{v:.0}"),
        )?;
        let id = Uuid::new_v4().to_string();
        let chatgpt_preview = if capture_chatgpt_preview {
            // Re-evaluate the same observations for the other desktop target.
            // No additional probes or launch permission are produced here.
            let mut local = before.clone();
            if let Err(error) = system.check_preview_compatibility(LaunchTarget::ChatgptDesktop) {
                local["desktop_compatibility_error"] = json!(error);
            }
            for key in ["backend_healthy", "backend_native"] {
                local[key] = json!(before[key] == true && after[key] == true);
            }
            let mut preview = audit::evaluate_target(
                AuditInput {
                    config: &after_config,
                    local: &local,
                    online: &online,
                    history: &history,
                    zones,
                    policy: &policy,
                    now,
                    confirmed_ip,
                },
                agent_watch_core::processes::LaunchTarget::ChatgptDesktop,
                |v| format!("{v:.0}"),
            )?;
            preview["context_id"] = json!(context);
            preview["observation_id"] = json!(id);
            preview["purpose"] = json!("launch_requirements_preview");
            preview["grants_launch_permission"] = json!(false);
            Some(preview)
        } else {
            None
        };
        output["context_id"] = json!(context);
        output["observation_id"] = json!(id);
        output["network_identity"] = after_network;
        output["context_transition"] = transition;
        if let Some(reason) = probe_skip_reason {
            output["probe_skip_reason"] = json!(reason);
        }
        if scope != AuditScope::Full {
            let evidence = if scope == AuditScope::Dns {
                json!({"dns":online["dns"],"dns_refresh":{"requested":dns_refresh_requested,"error":dns_refresh_error},
                    "source":"ReceiptStore；与环境页、启动校验共用DNS泄漏回执；以回执采样时间为准"})
            } else {
                json!({"source":"AuditStore.local；与环境页共用代理、TUN及规则判定", "entry":before.pointer("/tag/entry"), "controller":{"state":before.pointer("/tag/api/state"),"reason":before.pointer("/tag/api/reason")}})
            };
            return audit::project(scope, output, evidence).map(|v| (v, probe_output));
        }
        // Keep the already captured inputs with the private audit receipt.  The
        // environment page is a presentation of this exact sample; it must not
        // issue a second online probe merely to fill in labels or timestamps.
        // These facts are evidence only and are never read by launch policy.
        output["purpose"] = json!(if options.launch { "launch_admission" } else { "launch_requirements_preview" });
        output["grants_launch_permission"] = json!(options.launch);
        output["display_facts"] = json!({
            "local": before,
            "online": online,
            "network": before_network,
        });
        if let Some(preview) = chatgpt_preview {
            output["display_facts"]["chatgpt_preview"] = preview;
        }
        if capture_chatgpt_preview {
            let mut ag_local = output["display_facts"]["local"].clone();
            let _ = ag_local
                .as_object_mut()
                .map(|m| m.remove("desktop_compatibility_error"));
            for key in ["backend_healthy", "backend_native"] {
                ag_local[key] = json!(
                    output["display_facts"]["local"][key] == true && after[key] == true
                );
            }
            if let Ok(mut ag_preview) = audit::evaluate_target(
                AuditInput {
                    config: &after_config,
                    local: &ag_local,
                    online: &output["display_facts"]["online"],
                    history: &history,
                    zones,
                    policy: &policy,
                    now,
                    confirmed_ip,
                },
                agent_watch_core::processes::LaunchTarget::AntigravityDesktop,
                |v| format!("{v:.0}"),
            ) {
                ag_preview["context_id"] = json!(context);
                ag_preview["observation_id"] = json!(id);
                ag_preview["purpose"] = json!("launch_requirements_preview");
                ag_preview["grants_launch_permission"] = json!(false);
                output["display_facts"]["antigravity_preview"] = ag_preview;
            }
        }
        if !options.persist {
            return Ok((output, probe_output));
        }
        let _lock = ReceiptStore { storage: self.storage.clone() }.lock_observations()?;
        if policy
            != policy_digest(
                &ConfigStore {
                    storage: self.storage.clone(),
                }
                .load()?
                .value()?,
            )?
        {
            return Err(CoreError::new("context_changed", "采样期间策略已变化"));
        }
        let superseded = self.storage.read_json(&self.audit_path(), Value::Null)?["observed_at"]
            .as_f64().is_some_and(|old| old > now);
        if let Some(ip) = output.pointer("/egress_reference/ip").and_then(Value::as_str)
            .filter(|v| !v.is_empty() && output["context_transition"]["state"] == "stable")
        {
            // The earlier history was only input to this audit. Merge under
            // the writer lock so a concurrent observation is never replaced.
            let current = self.storage.read_json(&self.history_path(), json!([]))?;
            if let Some(updated) =
                merge_ip_history_preserving_active_anchor(&current, ip, now, 0.0)
            {
                self.storage.atomic_json(&self.history_path(), &json!(updated))?;
            }
        }
        if superseded {
            return Err(CoreError::new("superseded_audit", "更晚审计已保存，未用迟到结果覆盖"));
        }
        self.storage.atomic_json(&self.audit_path(), &output)?;
        self.storage.atomic_json(&self.detection_path(), &output)?;
        Ok((output, probe_output))
    }
}

fn is_pf_recovery_loopback_blocked(local: &Value) -> bool {
    local["proxy"] == "unknown"
        && local["tun"] == "ok"
        && (local["tag_entry_loopback_blocked"] == true
            || (local["observation_unavailable"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("tag_snapshot")))
                && local["processes"]
                    .as_array()
                    .is_some_and(|arr| !arr.is_empty())))
}

fn normalize_pf_recovery_loopback_blocked(local: &mut Value) {
    local["proxy"] = json!("ok");
    local["proxy_detail"] = json!(
        "PF 断流恢复期间本地回环探测被内核阻断；已由特权网关穿过受控上游实证连通"
    );
    if let Some(arr) = local
        .get_mut("observation_unavailable")
        .and_then(Value::as_array_mut)
    {
        arr.retain(|v| v.as_str() != Some("tag_snapshot"));
    }
}

const IP_HISTORY_WINDOW_SECS: f64 = 172_800.0;
const IP_HISTORY_RECENT_COMPACT_PROTECT_SECS: f64 = 7_200.0;
const IP_HISTORY_MAX_ENTRIES: usize = 2_048;

fn parse_sorted_ip_history(existing: &Value) -> Vec<(f64, String)> {
    let mut entries: Vec<(f64, String)> = existing
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let time = item
                .get("time")
                .and_then(Value::as_f64)
                .filter(|t| t.is_finite() && *t > 0.0)?;
            let ip = item
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|s| agent_watch_core::network::public_unicast(s.trim()))?;
            Some((time, ip))
        })
        .collect();
    entries.sort_by(|a, b| a.0.total_cmp(&b.0));
    entries
}

/// Appends `(stamp, raw_ip)` into the 48-hour rolling `ip-history.json` list while
/// permanently preserving the `first_seen` anchor of the trailing uninterrupted
/// active IP segment (even across >48h stability or >2,048 entry compaction).
///
/// Returns `None` if `raw_ip` is not a valid public unicast IP, `stamp` is invalid,
/// or the latest entry already recorded the same IP within `dedup_within_secs`.
pub fn merge_ip_history_preserving_active_anchor(
    existing: &Value,
    raw_ip: &str,
    stamp: f64,
    dedup_within_secs: f64,
) -> Option<Vec<Value>> {
    if !stamp.is_finite() || stamp <= 0.0 {
        return None;
    }
    let clean_ip = agent_watch_core::network::public_unicast(raw_ip.trim())?;
    let entries = parse_sorted_ip_history(existing);

    if dedup_within_secs.is_finite()
        && dedup_within_secs > 0.0
        && entries.last().is_some_and(|(last_time, last_ip)| {
            last_ip == &clean_ip && (stamp - *last_time).abs() < dedup_within_secs
        })
    {
        return None;
    }

    let mut active_tail_first_seen: Option<f64> = None;
    for (t, ip) in entries.iter().rev() {
        if ip == &clean_ip {
            active_tail_first_seen = Some(active_tail_first_seen.map_or(*t, |cur| cur.min(*t)));
        } else {
            break;
        }
    }

    let cutoff = stamp - IP_HISTORY_WINDOW_SECS;
    let mut merged: Vec<(f64, String)> = entries
        .into_iter()
        .filter(|(t, _)| *t >= cutoff)
        .collect();
    if let Some(anchor_time) = active_tail_first_seen.filter(|t| *t < cutoff) {
        merged.push((anchor_time, clean_ip.clone()));
    }
    merged.push((stamp, clean_ip));
    merged.sort_by(|a, b| a.0.total_cmp(&b.0));

    if merged.len() > IP_HISTORY_MAX_ENTRIES {
        let recent_cutoff = merged
            .last()
            .map_or(stamp, |(t, _)| t.max(stamp))
            - IP_HISTORY_RECENT_COMPACT_PROTECT_SECS;
        let len = merged.len();
        let mut compacted = Vec::with_capacity(len.min(IP_HISTORY_MAX_ENTRIES));
        for i in 0..len {
            let is_run_start = i == 0 || merged[i - 1].1 != merged[i].1;
            let is_run_end = i + 1 == len || merged[i + 1].1 != merged[i].1;
            let is_recent = merged[i].0 >= recent_cutoff;
            if is_run_start || is_run_end || is_recent {
                compacted.push(merged[i].clone());
            }
        }
        merged = compacted;
    }

    if merged.len() > IP_HISTORY_MAX_ENTRIES {
        let mut tail_start_idx = merged.len() - 1;
        while tail_start_idx > 0 && merged[tail_start_idx - 1].1 == merged[merged.len() - 1].1 {
            tail_start_idx -= 1;
        }
        let overflow = merged.len() - IP_HISTORY_MAX_ENTRIES;
        if overflow <= tail_start_idx {
            merged.drain(..overflow);
        } else {
            if tail_start_idx > 0 {
                merged.drain(..tail_start_idx);
            }
            let remaining_overflow = merged.len().saturating_sub(IP_HISTORY_MAX_ENTRIES);
            if remaining_overflow > 0 && merged.len() > remaining_overflow + 1 {
                // Keep index 0 (`first_seen` anchor of the active trailing run)
                // and the newest `IP_HISTORY_MAX_ENTRIES - 1` entries.
                merged.drain(1..=remaining_overflow);
            }
        }
    }

    Some(
        merged
            .into_iter()
            .map(|(time, ip)| json!({"time": time, "ip": ip}))
            .collect(),
    )
}

fn trace_continuous_ip_in_events(
    store: &StateStore,
    clean_ip: &str,
    ceiling_time: f64,
) -> (f64, Option<(f64, bool)>) {
    if !ceiling_time.is_finite() || ceiling_time <= 0.0 {
        return (ceiling_time, None);
    }
    let Some(target_ip) = agent_watch_core::network::public_unicast(clean_ip.trim()) else {
        return (ceiling_time, None);
    };
    let Ok(events) = crate::events::EventStore::new(store.clone()).recent_non_traffic(200) else {
        return (ceiling_time, None);
    };

    let mut vpn_events: Vec<_> = events
        .into_iter()
        .filter(|ev| {
            ev.category == "vpn-transition"
                && ev.time.is_finite()
                && ev.time > 0.0
                && ev.time <= ceiling_time
                && ev.fields.vpn_audit.is_some()
        })
        .collect();
    vpn_events.reverse();
    vpn_events.sort_by(|a, b| b.time.total_cmp(&a.time));

    let mut earliest_seen = ceiling_time;
    let mut boundary_floor: Option<(f64, bool)> = None;

    for ev in vpn_events {
        if ev.time > earliest_seen {
            continue;
        }
        let Some(vpn_audit) = ev.fields.vpn_audit.as_ref() else {
            continue;
        };
        let curr_ip = vpn_audit
            .current_ip
            .as_deref()
            .and_then(|s| agent_watch_core::network::public_unicast(s.trim()));
        let prev_ip = vpn_audit
            .previous_ip
            .as_deref()
            .and_then(|s| agent_watch_core::network::public_unicast(s.trim()));

        match curr_ip {
            Some(ref curr) if curr != &target_ip => {
                boundary_floor = Some((ev.time, false));
                break;
            }
            Some(_) => {
                earliest_seen = earliest_seen.min(ev.time);
                if prev_ip.as_deref().is_some_and(|prev| prev != target_ip) {
                    boundary_floor = Some((ev.time, true));
                    break;
                }
            }
            None => {
                if prev_ip.as_deref().is_some_and(|prev| prev != target_ip) {
                    boundary_floor = Some((ev.time, false));
                    break;
                }
            }
        }
    }

    (earliest_seen, boundary_floor)
}

/// Traces backwards through recent `"vpn-transition"` audit events (`time <= ceiling_time`)
/// to recover the earliest uninterrupted timestamp for `clean_ip`, stopping immediately
/// at any transition from or observation of a different public IP.
pub fn recover_earliest_continuous_ip_from_events(
    store: &StateStore,
    clean_ip: &str,
    ceiling_time: f64,
) -> f64 {
    trace_continuous_ip_in_events(store, clean_ip, ceiling_time).0
}

/// Scrubs `ip-history.json` upon user baseline confirmation so older churn from other IPs
/// is cleared (resetting 2h >= 3 IP circuit-breakers), while preserving the true continuous
/// `first_seen` timestamp of `target_ip` without crossing any intermediate different IP.
pub fn scrub_ip_history_for_confirmed_baseline(
    store: &StateStore,
    existing: &Value,
    target_ip: &str,
    candidate_same_ip_times: &[f64],
    now: f64,
) -> Vec<Value> {
    let Some(clean_ip) = agent_watch_core::network::public_unicast(target_ip.trim()) else {
        return Vec::new();
    };
    let stamp = if now.is_finite() && now > 0.0 {
        now
    } else {
        crate::native::now()
    };
    let entries = parse_sorted_ip_history(existing);

    let last_other_ip_time = entries
        .iter()
        .rev()
        .find(|(_, ip)| ip != &clean_ip)
        .map(|(t, _)| *t);

    let mut earliest_seen = stamp;
    for (t, ip) in entries.iter().rev() {
        if ip == &clean_ip {
            if *t <= stamp {
                earliest_seen = earliest_seen.min(*t);
            }
        } else {
            break;
        }
    }

    if let Some(other_time) = last_other_ip_time {
        for &t in candidate_same_ip_times {
            if t.is_finite() && t > 0.0 && t <= stamp && t > other_time {
                earliest_seen = earliest_seen.min(t);
            }
        }
    } else {
        let (recovered, event_floor) =
            trace_continuous_ip_in_events(store, &clean_ip, earliest_seen);
        earliest_seen = earliest_seen.min(recovered);
        for &t in candidate_same_ip_times {
            let after_floor = match event_floor {
                Some((floor_time, true)) => t >= floor_time,
                Some((floor_time, false)) => t > floor_time,
                None => true,
            };
            if t.is_finite() && t > 0.0 && t <= stamp && after_floor {
                earliest_seen = earliest_seen.min(t);
            }
        }
    }

    if earliest_seen < stamp - 0.001 {
        vec![
            json!({"time": earliest_seen, "ip": clean_ip}),
            json!({"time": stamp, "ip": clean_ip}),
        ]
    } else {
        vec![json!({"time": stamp, "ip": clean_ip})]
    }
}

#[cfg(test)]
mod hard_cutoff_recovery_contracts {
    use super::*;
    use crate::region_catalog::load_system_catalog;
    use crate::storage::Paths;

    struct HardCutoffFixture {
        now: f64,
    }

    impl AuditSystem for HardCutoffFixture {
        fn now(&self) -> f64 {
            self.now
        }
        fn network(&self) -> Result<Value> {
            Ok(json!({"service":"Wi-Fi","interface":"en0"}))
        }
        fn local(&self, _config: &Config) -> Result<Value> {
            Ok(json!({
                "proxy": "ok",
                "tun": "ok",
                "ipv6": "ok",
                "guard": false,
                "guard_backend_healthy": true,
                "guard_backend_native": true,
                "backend_healthy": true,
                "mode": "tag",
                "context": "ctx-cutoff",
                "context_id": "ctx-cutoff",
                "evidence_network_bound": true,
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
                "language": "en-US",
                "app_language": ["en-US"],
            }))
        }
        fn online(&mut self, _config: &Config, _local: &Value) -> Result<Value> {
            Ok(json!({
                "egress_via_privileged_broker": true,
                "trace": {"ip": "1.1.1.1", "loc": "JP"},
                "geo": {
                    "ip": "1.1.1.1",
                    "country": "JP",
                    "timezone": "Asia/Tokyo",
                    "org": "AS2516 KDDI CORPORATION"
                },
                "service": {"state": "ok", "http_status": 200},
                "service_responses": {
                    "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": self.now},
                    "api": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": self.now}
                },
                "stun": {"status": "blocked_or_matched", "ips": []}
            }))
        }
        fn refresh_leaks(
            &mut self,
            _local: &Value,
            _include_webrtc: bool,
        ) -> Result<(Option<Value>, Option<Value>)> {
            Err(agent_watch_core::error::CoreError::new(
                "pf_hard_cutoff_user_uid_blocked",
                "user UID leak worker is blocked while 000.watchpanel.cutoff is armed",
            ))
        }
    }

    #[test]
    fn channel_recovery_succeeds_under_hard_cutoff_without_deadlocking_protected_desktop_target() {
        let root = std::env::temp_dir().join(format!("cw-cutoff-rec-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(&root).unwrap());
        let mut cfg = Config::default_for_new_install();
        cfg.enabled = true;
        cfg.guard_enabled = true;
        cfg.country = "JP".into();
        cfg.timezone = "Asia/Tokyo".into();
        cfg.locale = "ja_JP".into();
        cfg.set_policy_cell(
            "claude",
            "require_dns",
            agent_watch_core::config::PolicyValue::Bool(true),
        );
        storage
            .atomic_json(&storage.paths.config(), &cfg.value().unwrap())
            .unwrap();
        let now = 1_800_000_100.0;
        storage
            .atomic_json(
                &storage.paths.base().join("dns-leak-receipt.json"),
                &json!({
                    "schema": 1,
                    "status": "complete",
                    "finished_at": now - 600.0,
                    "recorded_at": now - 600.0,
                    "context": "ctx-previous",
                    "context_id": "ctx-previous",
                    "provider": "native",
                    "network_egress_ip": "1.1.1.1",
                    "comparison": {"state": "ok"}
                }),
            )
            .unwrap();

        let store = AuditStore { storage };
        let zones = load_system_catalog();
        let mut system = HardCutoffFixture { now };
        let report = store
            .collect_channel_recovery(&mut system, &zones, LaunchTarget::ClaudeDesktop)
            .unwrap();
        assert_eq!(
            report["ready"],
            json!(true),
            "recovery audit report failed under HardCutoff: {report}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    struct LoopbackBlockedCutoffFixture {
        now: f64,
        calls: std::cell::Cell<usize>,
        after_proxy: &'static str,
        after_tun: &'static str,
        after_unavailable: Vec<&'static str>,
        broker_egress: bool,
        broker_ip: Option<&'static str>,
    }

    impl LoopbackBlockedCutoffFixture {
        fn base(now: f64) -> Self {
            Self {
                now,
                calls: std::cell::Cell::new(0),
                after_proxy: "unknown",
                after_tun: "ok",
                after_unavailable: vec!["tag_snapshot"],
                broker_egress: true,
                broker_ip: Some("1.1.1.1"),
            }
        }
    }

    impl AuditSystem for LoopbackBlockedCutoffFixture {
        fn now(&self) -> f64 {
            self.now
        }
        fn network(&self) -> Result<Value> {
            Ok(json!({"service":"Wi-Fi","interface":"en0"}))
        }
        fn local(&self, _config: &Config) -> Result<Value> {
            let count = self.calls.get();
            let is_after = count > 0;
            self.calls.set(count + 1);
            let (proxy, tun, unavail) = if is_after {
                (self.after_proxy, self.after_tun, self.after_unavailable.clone())
            } else {
                ("unknown", "ok", vec!["tag_snapshot"])
            };
            Ok(json!({
                "proxy": proxy,
                "proxy_detail": "TAG 控制接口与进程已确认，但本地回环入口探测受内核 PF 断流阻断",
                "tag_entry_loopback_blocked": proxy == "unknown",
                "observation_unavailable": unavail,
                "tun": tun,
                "ipv6": "ok",
                "guard": false,
                "guard_backend_healthy": true,
                "guard_backend_native": true,
                "backend_healthy": true,
                "backend_native": true,
                "mode": "tag",
                "network_identity": {"service": "Wi-Fi", "interface": "en0"},
                "context": "ctx-cutoff-loopback",
                "context_id": "ctx-cutoff-loopback",
                "evidence_network_bound": true,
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
                "language": "en-US",
                "app_language": ["en-US"],
                "processes": [{"pid": 1234}],
            }))
        }
        fn online(&mut self, _config: &Config, _local: &Value) -> Result<Value> {
            let ip = self.broker_ip.map(|s| json!(s)).unwrap_or(Value::Null);
            Ok(json!({
                "egress_via_privileged_broker": self.broker_egress,
                "trace": {"ip": ip, "loc": "JP"},
                "geo": {
                    "ip": ip,
                    "country": "JP",
                    "timezone": "Asia/Tokyo",
                    "org": "AS2516 KDDI CORPORATION"
                },
                "service": {"state": "ok", "http_status": 200},
                "service_responses": {
                    "claude": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": self.now},
                    "api": {"status": "ok", "transport_reached": true, "http_status": 200, "queried_at": self.now}
                },
                "stun": {"status": "blocked_or_matched", "ips": []}
            }))
        }
        fn refresh_leaks(
            &mut self,
            _local: &Value,
            _include_webrtc: bool,
        ) -> Result<(Option<Value>, Option<Value>)> {
            Err(agent_watch_core::error::CoreError::new(
                "pf_hard_cutoff_user_uid_blocked",
                "user UID leak worker is blocked while 000.watchpanel.cutoff is armed",
            ))
        }
    }

    #[test]
    fn pf_recovery_loopback_blocked_normalizes_only_when_broker_proves_egress_and_keeps_other_gaps_blocked() {
        let now = 1_800_000_200.0;
        let run_case = |fixture: &mut LoopbackBlockedCutoffFixture, target: LaunchTarget| {
            let root = std::env::temp_dir().join(format!("cw-cutoff-lb-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let storage = StateStore::new(Paths::new(&root).unwrap());
            let mut cfg = Config::default_for_new_install();
            cfg.enabled = true;
            cfg.guard_enabled = true;
            cfg.country = "JP".into();
            cfg.timezone = "Asia/Tokyo".into();
            cfg.locale = "ja_JP".into();
            cfg.set_policy_cell(
                "antigravity",
                "require_dns",
                agent_watch_core::config::PolicyValue::Bool(false),
            );
            cfg.set_policy_cell(
                "claude",
                "require_dns",
                agent_watch_core::config::PolicyValue::Bool(false),
            );
            storage
                .atomic_json(&storage.paths.config(), &cfg.value().unwrap())
                .unwrap();
            let store = AuditStore { storage };
            let zones = load_system_catalog();
            let report = store
                .collect_channel_recovery(&mut *fixture, &zones, target)
                .unwrap();
            let _ = std::fs::remove_dir_all(root);
            report
        };

        // 1. Both before & after hit self-PF loopback block while root broker proves public egress -> ready & stable.
        let mut ok_case = LoopbackBlockedCutoffFixture::base(now);
        let ok_report = run_case(&mut ok_case, LaunchTarget::AntigravityDesktop);
        assert_eq!(ok_report["ready"], json!(true), "expected ready: {ok_report}");
        assert_eq!(
            ok_report["context_transition"]["state"],
            json!("stable"),
            "expected stable transition: {}",
            ok_report["context_transition"]
        );

        // 2. If another unavailable reason is present alongside `tag_snapshot`, it MUST stay blocked.
        let mut extra_gap = LoopbackBlockedCutoffFixture::base(now);
        extra_gap.after_unavailable = vec!["tag_snapshot", "tun_sampling"];
        let extra_report = run_case(&mut extra_gap, LaunchTarget::AntigravityDesktop);
        assert_eq!(extra_report["ready"], json!(false));
        assert_eq!(
            extra_report["context_transition"]["state"],
            json!("sampling_unavailable")
        );

        // 3. If `after` reports `proxy == "fail"` or `tun != "ok"`, it MUST stay blocked.
        let mut after_fail = LoopbackBlockedCutoffFixture::base(now);
        after_fail.after_proxy = "fail";
        after_fail.after_unavailable = vec![];
        assert_eq!(
            run_case(&mut after_fail, LaunchTarget::AntigravityDesktop)["ready"],
            json!(false)
        );

        // 4. If root broker probe did NOT prove a public IP, it MUST stay blocked.
        let mut no_broker = LoopbackBlockedCutoffFixture::base(now);
        no_broker.broker_egress = false;
        assert_eq!(
            run_case(&mut no_broker, LaunchTarget::AntigravityDesktop)["ready"],
            json!(false)
        );

        // 5. Display-only `collect_environment()` must also read via root broker under HardCutoff.
        let root = std::env::temp_dir().join(format!("cw-cutoff-env-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(&root).unwrap());
        let mut cfg = Config::default_for_new_install();
        cfg.enabled = true;
        cfg.guard_enabled = true;
        cfg.country = "JP".into();
        cfg.timezone = "Asia/Tokyo".into();
        cfg.locale = "ja_JP".into();
        cfg.set_policy_cell(
            "claude",
            "require_dns",
            agent_watch_core::config::PolicyValue::Bool(false),
        );
        storage
            .atomic_json(&storage.paths.config(), &cfg.value().unwrap())
            .unwrap();
        let store = AuditStore { storage };
        let zones = load_system_catalog();
        let mut env_fixture = LoopbackBlockedCutoffFixture::base(now);
        let (env_report, _) = store
            .collect_environment(
                &mut env_fixture,
                &zones,
                LaunchTarget::ClaudeDesktop,
                AuditOptions {
                    online: true,
                    persist: false,
                    launch: false,
                },
            )
            .unwrap();
        assert_eq!(
            env_report["context_transition"]["state"],
            json!("stable"),
            "collect_environment must stay stable via broker under cutoff: {}",
            env_report["context_transition"]
        );
        assert_eq!(env_report["egress_reference"]["ip"], json!("1.1.1.1"));
        let _ = std::fs::remove_dir_all(root);
    }
}

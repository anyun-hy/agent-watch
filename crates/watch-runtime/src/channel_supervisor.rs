//! Event-driven channel supervision coordinator, policy hot-reload engine,
//! independent slow-audit worker, and sequenced monitor state publisher.
//!
//! All environment, process, policy, lease-expiry, and enforcer-receipt events
//! enter one non-blocking event pipeline. Network evidence controls revocation;
//! confirmed process risks use configured normal exit (`close`) or force
//! termination (`force`). Slow probes and `full_audit()` run asynchronously on a
//! background worker; stale async results are discarded if the policy version,
//! session, or risk state changed while the audit was in flight.
use crate::{
    channel_enforcer::ChannelEnforcer,
    config_store::{guard_policy_digest, policy_digest, ConfigStore},
    receipt_store::ReceiptStore,
    session_store::SessionStore,
    storage::StateStore,
};
use agent_watch_core::{
    channel::{
        evaluate_channel_supervision_with_boot_id, verify_channel_recovery_with_vpn_epoch,
        BackendCoverageScope, BoundProcessToken, ChannelEnforcementCommand,
        ChannelEnforcementReceipt, ChannelEnforcementState, ChannelMonitorDisplayState,
        ChannelMonitorEvent, ChannelMonitorSnapshot, ChannelPermit, ChannelPermitState,
        ChannelSupervisionVerdict, ControlledPathEvidence, FamilyChannelMonitorState,
        NetworkBackendKind, PolicySyncState, PolicyVersion, ProcessDispositionIntent, ProcessDispositionReceipt,
        CLOCK_ROLLBACK_TOLERANCE_SECONDS,
        DEFAULT_PERMIT_TTL, MAX_ENFORCEMENT_RECEIPT_AGE,
    },
    config::Config,
    error::{CoreError, Result},
    policy::PolicyCatalog,
    processes::LaunchTarget,
    session::{self, Desktop, Egress, Phase},
    vpn::{compare_vpn, VpnEpoch, VpnExpectation, VpnMatch, VpnObservation},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

pub const DEFAULT_ASYNC_AUDIT_TIMEOUT_SECONDS: f64 = 30.0;
/// Proactive renewal lead time before a `Permitted` lease reaches its safety-net
/// expiry so healthy flows renew seamlessly instead of hitting `permit_lease_expired`.
pub const PERMIT_RENEWAL_LEAD_SECONDS: f64 = 15.0;
/// Minimum remaining VPN validity required before granting a *new* `Permitted`
/// transition (initial adoption or recovery) so a nearly-expired observation
/// cannot expire in transit and trigger a hard revocation + second full audit.
pub const MIN_PERMIT_ISSUANCE_MARGIN_SECONDS: f64 = 5.0;
/// Lead window during an active async audit: if the latest VPN observation has
/// less than this remaining, request an immediate proactive VPN refresh so the
/// observation is already fresh when the audit completes.
pub const PROACTIVE_AUDIT_VPN_REFRESH_MARGIN_SECONDS: f64 = 25.0;

/// Adaptive minimum remaining validity for granting a new `Permitted` lease.
/// Normal 60s observations require `5.0s`; compact test observations scale to
/// 25% of their TTL so short-TTL contract tests remain valid.
pub fn min_permit_issuance_margin(obs: &VpnObservation) -> f64 {
    if !obs.valid_until.is_finite() || !obs.observed_at.is_finite() {
        return MIN_PERMIT_ISSUANCE_MARGIN_SECONDS;
    }
    let ttl = (obs.valid_until - obs.observed_at).max(0.0);
    MIN_PERMIT_ISSUANCE_MARGIN_SECONDS.min(ttl * 0.25)
}

/// Compute the timer wakeup instant for proactive `Permitted` renewal:
/// 15s before expiry for normal (>=30s) leases, or halfway through compact
/// (<30s) leases so short leases never schedule a zero-delay timer loop.
pub fn permit_renewal_wakeup(issued_at: f64, valid_until: f64) -> Option<f64> {
    if !issued_at.is_finite() || !valid_until.is_finite() || valid_until <= issued_at {
        return None;
    }
    let half = issued_at + (valid_until - issued_at) / 2.0;
    let lead = valid_until - PERMIT_RENEWAL_LEAD_SECONDS;
    let renew_at = half.max(lead);
    (renew_at < valid_until).then_some(renew_at)
}
/// Failures before the display transitions from pending to revoked; recovery
/// continues on a bounded schedule after this threshold.
pub const MAX_ASYNC_AUDIT_RETRIES: u32 = 3;
pub const ASYNC_AUDIT_RETRY_BACKOFF_SECONDS: f64 = 2.0;
/// After the initial short retries, remain revoked and retry full verification
/// with bounded backoff. A transient failure must not require a VPN/config
/// change to make recovery possible.
fn is_deterministic_audit_rejection(code: &str) -> bool {
    code.starts_with("preflight_blocked:")
        || matches!(
            code,
            "preflight_blocked"
                | "display_receipt_not_authority"
                | "launch_target_mismatch"
                | "invalid_session"
                | "channel_identity_unavailable"
        )
}

fn enrich_audit_rejection_error(err: &CoreError, audit: &Value) -> CoreError {
    if err.code != "preflight_blocked" {
        return err.clone();
    }
    let blocked_ids: Vec<&str> = audit["blocked"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .take(6)
        .collect();
    if blocked_ids.is_empty() {
        return err.clone();
    }
    let joined = blocked_ids.join(".");
    let mut code = format!("preflight_blocked:{joined}");
    if code.len() > 140 {
        code.truncate(140);
        while code.ends_with('.') {
            code.pop();
        }
    }
    CoreError::new(&code, &err.message)
}

pub fn async_audit_retry_delay_for(failures: u32, deterministic_rejection: bool) -> f64 {
    if deterministic_rejection {
        return (15.0 * 2_f64.powi(failures.saturating_sub(1).min(5) as i32)).min(300.0);
    }
    async_audit_retry_delay(failures)
}

pub fn async_audit_retry_delay(failures: u32) -> f64 {
    if failures < MAX_ASYNC_AUDIT_RETRIES {
        ASYNC_AUDIT_RETRY_BACKOFF_SECONDS
    } else {
        (15.0 * 2_f64.powi(failures.saturating_sub(MAX_ASYNC_AUDIT_RETRIES).min(5) as i32)).min(300.0)
    }
}
pub const MAX_PERSISTED_EVENTS: usize = 64;
/// Consecutive transient controlled-path probe failures tolerated while the
/// previous controlled evidence is still valid; the next one revokes.
pub const MAX_TOLERATED_TRANSIENT_EGRESS_FAILURES: u32 = 1;
/// After a tolerated probe failure, request a fresh controlled-path probe this
/// soon (subject to the authority loop's existing request cooldown) instead of
/// waiting for the regular `2/3 * GUARD_EGRESS_TTL` renewal.
pub const TRANSIENT_EGRESS_REPROBE_DELAY_SECONDS: f64 = 2.0;

#[cfg(test)]
mod logging_tests {
    use super::*;
    use agent_watch_core::processes::ProcessRole;
    use crate::{channel_diagnostics::ChannelDiagnostics, events::EventStore, storage::Paths};
    use std::{fs, sync::atomic::{AtomicUsize, Ordering}, time::{Duration, Instant}};

    struct FailingEnforcer(AtomicUsize);
    impl ChannelEnforcer for FailingEnforcer {
        fn boot_id(&self) -> Result<String> { Ok("boot-log-error".into()) }
        fn is_ready(&self) -> Result<bool> { Ok(true) }
        fn apply_command(&self, _: &ChannelEnforcementCommand, _: f64) -> Result<ChannelEnforcementReceipt> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(CoreError::new("fixture_apply_denied", "http://user:secret@proxy/?password=secret"))
        }
        fn receipt_for(&self, _: &str, _: f64) -> Result<Option<ChannelEnforcementReceipt>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(CoreError::new("fixture_receipt_unavailable", "executor state unavailable"))
        }
        fn enforce_active_deadlines(&self, _: f64, _: bool) -> Result<Vec<ChannelEnforcementReceipt>> { Ok(vec![]) }
    }

    struct SessionLockProbe {
        enforcer: Arc<crate::channel_enforcer::LocalTunnelEnforcer>,
        storage: StateStore,
    }
    impl ChannelEnforcer for SessionLockProbe {
        fn boot_id(&self) -> Result<String> { self.enforcer.boot_id() }
        fn is_ready(&self) -> Result<bool> { self.enforcer.is_ready() }
        fn apply_command(&self, command: &ChannelEnforcementCommand, now: f64) -> Result<ChannelEnforcementReceipt> {
            if command.permit.state == ChannelPermitState::Permitted {
                assert_eq!(self.storage.lock("session-guard", None).err().unwrap().code, "busy",
                    "session transaction must cover executor application");
            }
            self.enforcer.apply_command(command, now)
        }
        fn receipt_for(&self, family: &str, now: f64) -> Result<Option<ChannelEnforcementReceipt>> {
            self.enforcer.receipt_for(family, now)
        }
        fn enforce_active_deadlines(&self, now: f64, woke_from_sleep: bool) -> Result<Vec<ChannelEnforcementReceipt>> {
            self.enforcer.enforce_active_deadlines(now, woke_from_sleep)
        }
        fn local_proxy_port(&self) -> Option<u16> { self.enforcer.local_proxy_port() }
    }

    fn blocked_supervisor(now: f64) -> (ChannelSupervisor, Arc<crate::channel_enforcer::LocalTunnelEnforcer>) {
        let root = std::env::temp_dir().join(format!("cw-receipt-fixture-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(root).unwrap());
        let enforcer = Arc::new(crate::channel_enforcer::LocalTunnelEnforcer::new("receipt-fixture"));
        enforcer.set_local_proxy_ready(true, now).unwrap();
        enforcer.configure_seatbelt_backend(true, now).unwrap();
        let mut cfg = Config::default_for_new_install();
        cfg.guard_enabled = true;
        let supervisor = ChannelSupervisor::new_with_config(storage, cfg, None,
            Some(enforcer.clone()), None).unwrap();
        (supervisor, enforcer)
    }

    #[test]
    fn permit_renewal_wakeup_avoids_early_half_life_churn_on_normal_leases_and_preserves_short_leases() {
        assert_eq!(permit_renewal_wakeup(1000.0, 1045.0), Some(1030.0));
        assert_eq!(permit_renewal_wakeup(1000.0, 1030.0), Some(1015.0));
        assert_eq!(permit_renewal_wakeup(1000.0, 1010.0), Some(1005.0));
        assert_eq!(permit_renewal_wakeup(1000.0, 1003.5), Some(1001.75));
        assert_eq!(permit_renewal_wakeup(1000.0, 1000.0), None);
        assert_eq!(permit_renewal_wakeup(1000.0, 995.0), None);
    }

    #[test]
    fn external_inventory_is_supervised_without_granting_gateway_permission() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _) = blocked_supervisor(now);
        let external = BoundProcessToken::with_system_identity(7201, 501, 900, 1, ProcessRole::Cli)
            .with_audit_token([501, 501, 20, 501, 20, 7201, 0, 9]);
        let scope: BackendCoverageScope = serde_json::from_value(json!({
            "backend":"pf_kernel", "configured_entries":["openai"], "protected_pids":[],
            "unprotected_pids":[7201], "uncovered_boundaries":[],
            "server_identity_verified":true, "gateway_endpoint_protection_verified":true,
            "gateway_endpoint_protection_method":"xnu_pf_dual_anchor_broker_verified"
        })).unwrap();
        supervisor.set_family_coverage_scope("openai", Some(scope.clone()), now);
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "openai".into(), desktops: vec![], processes: vec![external.clone()], observed_at: now,
        }).unwrap();
        assert_eq!(supervisor.snapshot(now).families["openai"].active_members, vec![external.clone()]);
        let (tx, rx) = mpsc::channel();
        supervisor.audit_tx = Some(tx.into());
        supervisor.request_async_audit_if_needed("openai", None, None, now);
        assert_eq!(rx.try_recv().expect("external Codex enters the existing audit path").target, LaunchTarget::CodexCli);
        supervisor.issue_family_command("openai", None, ChannelPermitState::Revoked, "fixture_risk", now).unwrap();
        assert!(supervisor.tracks["openai"].commanded_processes.is_empty());

        let managed = BoundProcessToken::with_system_identity(7200, 501, 900, 1, ProcessRole::DesktopMain)
            .with_audit_token([501, 501, 20, 501, 20, 7200, 0, 9]);
        let mut mixed_scope = scope;
        mixed_scope.protected_pids = vec![7200];
        supervisor.set_family_coverage_scope("openai", Some(mixed_scope), now + 0.1);
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "openai".into(),
            desktops: vec![(Desktop { pid: 7200, start_seconds: 900, start_microseconds: 1 }, true, "fixture".into())],
            processes: vec![managed.clone(), external], observed_at: now + 0.1,
        }).unwrap();
        supervisor.issue_family_command("openai", None, ChannelPermitState::Revoked, "fixture_risk", now + 0.1).unwrap();
        assert_eq!(supervisor.tracks["openai"].processes.len(), 2);
        assert_eq!(supervisor.tracks["openai"].commanded_processes, vec![managed]);
        let permit = supervisor.tracks["openai"].current_permit.clone().unwrap();
        assert_eq!(permit.members.iter().map(|d| d.pid).collect::<Vec<_>>(), vec![7200]);
        supervisor.issue_family_command("openai", None, ChannelPermitState::Revoked, "fixture_risk", now + 0.2).unwrap();
        assert_eq!(supervisor.tracks["openai"].current_permit.as_ref().unwrap().command_seq, permit.command_seq,
            "external members must not cause identical gateway commands to churn");
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUnavailable {
            family: "openai".into(), observed_at: now + 0.3,
        }).unwrap();
        assert!(supervisor.tracks["openai"].audit_in_flight.is_none());
        assert_eq!(supervisor.tracks["openai"].processes.len(), 2, "a failed sample retains the verified inventory");
        assert_eq!(supervisor.tracks["openai"].current_permit.as_ref().unwrap().state, ChannelPermitState::Revoked);
    }

    #[test]
    fn cancelled_queued_audit_never_invokes_runner() {
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let (event_tx, event_rx) = mpsc::channel();
        let (requests, worker) = ChannelSupervisor::spawn_async_audit_worker(
            stop.clone(), event_tx, move |request| {
                recorded.lock().unwrap().push(request.request_id);
                if request.request_id == 1 {
                    started_tx.send(()).unwrap();
                    release_rx.lock().unwrap().recv_timeout(Duration::from_secs(2))
                        .map_err(|_| CoreError::new("fixture_release_timeout", "first audit not released"))?;
                }
                Ok((json!({}), json!({}), request.requested_at + 0.01))
            },
        ).unwrap();
        let request = |request_id| AsyncAuditRequest {
            request_id, family: "claude".into(), target: LaunchTarget::ClaudeCli,
            session_id: None, context_id: None,
            policy_version: PolicyVersion { policy_digest: "fixture".into(), guard_policy_digest: "fixture".into() },
            vpn_epoch: None, upstream_endpoint: String::new(), requested_at: crate::native::now(),
            timeout_seconds: 5.0, cancellation: Some(Arc::default()),
        };
        requests.send(request(1)).unwrap();
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let retired = request(2);
        requests.send(retired.clone()).unwrap();
        retired.cancellation.unwrap().cancel();
        release_tx.send(()).unwrap();
        let first = event_rx.recv_timeout(Duration::from_secs(2));
        // No completion for the cancelled queued request. Also let the first
        // runner finish before using a third request as the queue-drained anchor.
        let cancelled = event_rx.recv_timeout(Duration::from_millis(100));
        requests.send(request(3)).unwrap();
        let last = event_rx.recv_timeout(Duration::from_secs(2));
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert!(matches!(first, Ok(SupervisionEvent::AsyncAuditCompleted {
            request_id: 1, outcome: AsyncAuditOutcome::Succeeded { .. }, ..
        })));
        assert!(matches!(cancelled, Err(mpsc::RecvTimeoutError::Timeout)));
        assert!(matches!(last, Ok(SupervisionEvent::AsyncAuditCompleted {
            request_id: 3, outcome: AsyncAuditOutcome::Succeeded { .. }, ..
        })));
        assert_eq!(*calls.lock().unwrap(), vec![1, 3]);
    }

    #[test]
    fn idle_audit_worker_exits_when_the_last_request_sender_closes() {
        let stop = Arc::new(AtomicBool::new(false));
        let (events, _) = mpsc::channel();
        let (requests, worker) = ChannelSupervisor::spawn_async_audit_worker(stop.clone(), events,
            |_| panic!("idle worker received an audit")).unwrap();
        let last = requests.clone();
        drop(requests);
        let (closed, observed) = mpsc::channel();
        thread::spawn(move || closed.send(worker.handle.join().is_ok()).unwrap());
        assert!(matches!(observed.try_recv(), Err(mpsc::TryRecvError::Empty)));
        drop(last);
        assert!(observed.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(!stop.load(Ordering::Acquire));
    }

    #[test]
    fn completed_audit_runners_never_block_the_next_request() {
        let stop = Arc::new(AtomicBool::new(false));
        let (events, results) = mpsc::channel();
        let (requests, worker) = ChannelSupervisor::spawn_async_audit_worker(stop.clone(), events, |req| {
            if req.request_id % 2 == 0 { return Err(CoreError::new("probe_failed", "fixture")); }
            Ok((json!({}), json!({}), req.requested_at))
        }).unwrap();
        for id in 1..=200 {
            requests.send(AsyncAuditRequest {
                request_id: id, family: "openai".into(), target: LaunchTarget::CodexCli,
                session_id: None, context_id: None,
                policy_version: PolicyVersion { policy_digest: "fixture".into(), guard_policy_digest: "fixture".into() },
                vpn_epoch: None, upstream_endpoint: String::new(), requested_at: crate::native::now(),
                timeout_seconds: 5.0, cancellation: None,
            }).unwrap();
            match results.recv_timeout(Duration::from_secs(2)).unwrap() {
                SupervisionEvent::AsyncAuditCompleted { request_id, outcome, .. } => {
                    assert_eq!(request_id, id);
                    match outcome {
                        AsyncAuditOutcome::Succeeded { .. } => assert_eq!(id % 2, 1),
                        AsyncAuditOutcome::Failed { code, .. } => assert_eq!(code, "probe_failed"),
                        outcome => panic!("unexpected outcome: {outcome:?}"),
                    }
                }
                event => panic!("unexpected event: {event:?}"),
            }
            thread::sleep(Duration::from_millis(2));
        }
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
    }

    #[test]
    fn cancelled_audit_blocks_only_until_its_runner_exits() {
        let stop = Arc::new(AtomicBool::new(false));
        let (events, results) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let (finished_tx, finished_rx) = mpsc::channel();
        let (requests, worker) = ChannelSupervisor::spawn_async_audit_worker(stop.clone(), events, move |req| {
            if req.request_id == 1 {
                started_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv_timeout(Duration::from_secs(2)).unwrap();
                finished_tx.send(()).unwrap();
            }
            Ok((json!({}), json!({}), req.requested_at))
        }).unwrap();
        let request = |id| AsyncAuditRequest {
            request_id: id, family: "openai".into(), target: LaunchTarget::CodexCli,
            session_id: None, context_id: None,
            policy_version: PolicyVersion { policy_digest: "fixture".into(), guard_policy_digest: "fixture".into() },
            vpn_epoch: None, upstream_endpoint: String::new(), requested_at: crate::native::now(),
            timeout_seconds: 5.0, cancellation: Some(Arc::default()),
        };
        let first = request(1);
        requests.send(first.clone()).unwrap();
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        first.cancellation.unwrap().cancel();
        requests.send(request(2)).unwrap();
        assert!(matches!(results.recv_timeout(Duration::from_secs(1)).unwrap(),
            SupervisionEvent::AsyncAuditCompleted { request_id: 2, outcome: AsyncAuditOutcome::Failed { code, .. }, .. }
                if code == "audit_cleanup_pending"));
        release_tx.send(()).unwrap();
        finished_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(10));
        requests.send(request(3)).unwrap();
        let result = results.recv_timeout(Duration::from_secs(1)).unwrap();
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert!(matches!(result, SupervisionEvent::AsyncAuditCompleted {
            request_id: 3, outcome: AsyncAuditOutcome::Succeeded { .. }, .. }));
    }

    #[test]
    fn repeated_audit_failures_back_off_without_permanently_stopping_recovery() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _enforcer) = blocked_supervisor(now);
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(), desktops: vec![],
            processes: vec![BoundProcessToken::with_system_identity(7200, 501, 900, 1, ProcessRole::Cli)
                .with_audit_token([501, 501, 20, 501, 20, 7200, 0, 9])], observed_at: now,
        }).unwrap();
        let (tx, rx) = mpsc::channel();
        supervisor.audit_tx = Some(tx.into());
        let mut clock = now;
        for delay in [2.0, 2.0, 15.0, 30.0, 60.0, 120.0, 240.0, 300.0, 300.0] {
            supervisor.record_async_audit_failure("claude", None, "probe_failed", clock).unwrap();
            assert_eq!(supervisor.tracks["claude"].audit_retry_not_before, Some(clock + delay));
            supervisor.request_async_audit_if_needed("claude", None, None, clock + delay - 0.01);
            assert!(rx.try_recv().is_err(), "no repeated work before the deadline");
            supervisor.request_async_audit_if_needed("claude", None, None, clock + delay);
            let request = rx.try_recv().expect("recovery must continue after the third failure");
            assert_eq!(request.requested_at, clock + delay);
            assert_ne!(supervisor.tracks["claude"].current_permit.as_ref().unwrap().state,
                ChannelPermitState::Permitted, "retry scheduling cannot grant permission");
            supervisor.tracks.get_mut("claude").unwrap().audit_in_flight = None;
            clock += delay + 1.0;
        }
        assert_eq!(async_audit_retry_delay(u32::MAX), 300.0);
    }

    #[test]
    fn transient_context_loss_does_not_cancel_inflight_audit_but_concrete_change_does() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _) = blocked_supervisor(now);
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "openai".into(),
            desktops: vec![],
            processes: vec![
                BoundProcessToken::with_system_identity(7200, 501, 900, 1, ProcessRole::DesktopHelper)
                    .with_audit_token([501, 501, 20, 501, 20, 7200, 0, 9]),
            ],
            observed_at: now,
        }).unwrap();
        let (tx, rx) = mpsc::channel();
        supervisor.audit_tx = Some(tx.into());

        // Start audit with context None, then populate concrete context "ctx-a": must NOT cancel.
        supervisor.request_async_audit_if_needed("openai", None, None, now);
        let first = rx.try_recv().expect("initial audit requested");
        supervisor.request_async_audit_if_needed("openai", None, Some("ctx-a".into()), now + 1.0);
        assert!(!first.is_cancelled(), "populating context from None must not cancel in-flight audit");
        assert!(rx.try_recv().is_err());

        // Replace with in-flight audit having context "ctx-a", then observe transient None: must NOT cancel.
        supervisor.tracks.get_mut("openai").unwrap().audit_in_flight = None;
        supervisor.request_async_audit_if_needed("openai", None, Some("ctx-a".into()), now + 2.0);
        let second = rx.try_recv().expect("second audit requested");
        supervisor.request_async_audit_if_needed("openai", None, None, now + 3.0);
        assert!(!second.is_cancelled(), "transient unknown egress dropping context to None must not cancel in-flight audit");
        assert!(rx.try_recv().is_err());

        // Observing a different concrete context "ctx-b" MUST cancel immediately and schedule a replacement.
        supervisor.request_async_audit_if_needed("openai", None, Some("ctx-b".into()), now + 4.0);
        assert!(second.is_cancelled(), "distinct concrete context must cancel stale in-flight audit");
        let third = rx.try_recv().expect("replacement audit requested");
        assert_eq!(third.context_id.as_deref(), Some("ctx-b"));
    }

    #[test]
    fn receipt_diagnostics_keep_block_reason_separate_from_execution_failure() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _enforcer) = blocked_supervisor(now);
        let logger = ChannelDiagnostics::new(supervisor.storage.clone());
        supervisor.set_diagnostics(logger.clone());
        supervisor.issue_family_command("claude", None, ChannelPermitState::Revoked,
            "vpn_observation_stale", now).unwrap();
        let mut failed = supervisor.tracks["claude"].latest_receipt.clone().unwrap();
        assert_eq!(failed.enforcement_state, ChannelEnforcementState::Blocked);
        failed.observed_at = now + 1.0;
        failed.enforcement_state = ChannelEnforcementState::Failed;
        failed.error_code = Some("fixture_apply_denied".into());
        assert!(!supervisor.ingest_receipt(failed.clone(), now + 1.0).unwrap(), "replayed receipt sequence stays rejected");
        failed.receipt_seq += 1;
        assert!(supervisor.ingest_receipt(failed, now + 1.0).unwrap());
        let events = EventStore::new(supervisor.storage.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        let rows = loop {
            let rows: Vec<_> = events.history().unwrap().events.into_iter()
                .filter(|event| event.fields.channel_diagnostic.as_ref()
                    .is_some_and(|d| d.stage == "receipt_received")).collect();
            if rows.len() == 2 { break rows; }
            assert!(Instant::now() < deadline); thread::sleep(Duration::from_millis(10));
        };
        let blocked = rows.iter().find(|r| r.fields.status.as_deref() == Some("blocked")).unwrap();
        let diagnostic = blocked.fields.channel_diagnostic.as_ref().unwrap();
        assert_eq!(diagnostic.reason_code.as_deref(), Some("vpn_observation_stale"));
        assert_eq!(blocked.fields.code.as_deref(), Some("vpn_observation_stale"));
        assert!(diagnostic.failure.is_none(), "successful cutoff is not an operation failure");
        let failed = rows.iter().find(|r| r.fields.status.as_deref() == Some("failed")).unwrap();
        assert_eq!(failed.fields.channel_diagnostic.as_ref().unwrap().failure.as_ref().unwrap().code,
            "fixture_apply_denied");
        assert_eq!(supervisor.tracks["claude"].policy_sync_state, PolicySyncState::ApplyFailed);
    }

    #[test]
    fn vpn_unknown_history_keeps_specific_causes_without_duplicate_or_sensitive_details() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _) = blocked_supervisor(now);
        let mut expectation = VpnExpectation::unconfigured();
        expectation.configured = true;
        expectation.proxy_mode = "tag".into();
        expectation.proxy_url = "http://127.0.0.1:7890".into();
        expectation.proxy_group = "AI".into();
        supervisor.config.vpn_expectation = Some(expectation.clone());
        let logger = ChannelDiagnostics::new(supervisor.storage.clone());
        supervisor.set_diagnostics(logger.clone());
        let mut observer = crate::vpn_observer::VpnObserver::new("diagnostic-fixture", None);
        for (index, reason) in ["native_listener_origin_changed", "native_listener_origin_changed",
            "vpn_observation_budget_exceeded", "controller_timeout", "http://secret.example/token"].iter().enumerate() {
            let at = now + index as f64;
            let observation = observer.handle_invalidation_event(*reason, &expectation, at).observation;
            supervisor.handle_queued_event(SupervisionEvent::VpnObservationUpdated { observation, observed_at: at }, at).unwrap();
        }
        let events = EventStore::new(supervisor.storage.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut rows = loop {
            let rows: Vec<_> = events.history().unwrap().events.into_iter().filter_map(|event| event.fields.channel_diagnostic)
                .filter(|d| d.stage == "vpn_observation_unavailable").collect();
            if rows.len() == 4 { break rows; }
            assert!(Instant::now() < deadline); thread::sleep(Duration::from_millis(10));
        };
        rows.sort_by(|a, b| a.source_observed_at.partial_cmp(&b.source_observed_at).unwrap());
        assert_eq!(rows.iter().map(|d| d.failure.as_ref().unwrap().code.as_str()).collect::<Vec<_>>(),
            ["native_listener_origin_changed", "vpn_observation_budget_exceeded", "controller_timeout", "invalid_error_code"]);
        assert_eq!(rows[0].source_observed_at, Some(now));
        assert!(rows.iter().all(|d| d.reason_code.as_deref() == Some("vpn_observation_unknown")));
        assert!(!serde_json::to_string(&rows).unwrap().contains("secret"));
    }

    #[test]
    fn expired_execution_evidence_is_unverified_until_live_executor_returns() {
        let now = 1_800_000_000.0;
        let (mut supervisor, enforcer) = blocked_supervisor(now);
        supervisor.issue_family_command("claude", None, ChannelPermitState::Revoked,
            "vpn_observation_stale", now).unwrap();
        let command_seq = supervisor.tracks["claude"].command_seq;
        assert_eq!(supervisor.next_evidence_deadline(now), Some(now + MAX_ENFORCEMENT_RECEIPT_AGE / 3.0));
        supervisor.enforcer = None;
        let expired_at = now + MAX_ENFORCEMENT_RECEIPT_AGE + 10.0;
        let snapshot = supervisor.handle_event(SupervisionEvent::LeaseExpired {
            observed_at: expired_at, woke_from_sleep: false,
        }).unwrap();
        let state = &snapshot.families["claude"];
        assert_eq!(state.permit_state, ChannelPermitState::Revoked);
        assert_eq!(state.command_seq, command_seq);
        assert_eq!(state.display_state, ChannelMonitorDisplayState::PendingVerification);
        assert_eq!(state.display_label_zh, "执行回执已过期，当前结果待核验");
        assert_eq!(state.policy_sync_state, PolicySyncState::PendingApply);
        assert_eq!(state.policy_sync_label_zh, "执行回执待核验");
        assert_eq!(supervisor.tracks["claude"].latest_receipt.as_ref().unwrap().observed_at, now);
        assert!(matches!(&supervisor.tracks["claude"].verdict,
            Some(ChannelSupervisionVerdict::EnforcementFailed { code, .. }) if code == "enforcement_receipt_expired"));
        let unavailable = Arc::new(FailingEnforcer(AtomicUsize::new(0)));
        supervisor.enforcer = Some(unavailable.clone());
        for quarter in 1..=13 {
            supervisor.refresh_execution_receipt("claude", expired_at + f64::from(quarter) / 4.0).unwrap();
        }
        assert_eq!(unavailable.0.load(Ordering::SeqCst), 1, "failed reads must be bounded between deadline ticks");
        assert_eq!(supervisor.tracks["claude"].latest_receipt.as_ref().unwrap().observed_at, now);
        supervisor.enforcer = Some(enforcer);
        let recovered_at = expired_at + MAX_ENFORCEMENT_RECEIPT_AGE / 3.0 + 1.0;
        let recovered = supervisor.handle_event(SupervisionEvent::LeaseExpired {
            observed_at: recovered_at, woke_from_sleep: false,
        }).unwrap();
        assert_eq!(recovered.families["claude"].display_state, ChannelMonitorDisplayState::Blocked);
        assert_eq!(recovered.families["claude"].policy_sync_state, PolicySyncState::Applied);
        assert_eq!(recovered.families["claude"].command_seq, command_seq);
        assert_eq!(supervisor.tracks["claude"].latest_receipt.as_ref().unwrap().observed_at, recovered_at);
    }

    #[test]
    fn published_graph_block_deadline_tracks_receipt_without_new_event() {
        use std::os::unix::fs::MetadataExt;
        let now = 1_800_000_000.0;
        let (mut supervisor, enforcer) = blocked_supervisor(now);
        let session: session::Session = serde_json::from_value(json!({
            "schema": 1, "state": "locked", "session_id": "graph-fixture",
            "baseline": {"ip": "1.1.1.1", "country": "JP", "observed_at": now, "source": "fixture"},
        })).unwrap();
        supervisor.tracks.get_mut("claude").unwrap().processes = vec![
            BoundProcessToken::with_system_identity(7200, 501, 900, 1, ProcessRole::Cli)
                .with_audit_token([501, 501, 20, 501, 20, 7200, 0, 9]),
        ];
        supervisor.coverage_scopes.insert("claude".into(), BackendCoverageScope {
            backend: NetworkBackendKind::PfKernel, configured_entries: vec!["graph-fixture".into()],
            protected_pids: vec![7200], server_identity_verified: true, ..Default::default()
        });
        supervisor.issue_family_command("claude", Some(&session), ChannelPermitState::Revoked,
            "vpn_observation_stale", now).unwrap();
        supervisor.publish(&supervisor.snapshot(now));
        let authority = supervisor.storage.paths.watch().join(crate::channel_policy_status::FRAME_PATH);
        let history = fs::read_dir(supervisor.storage.paths.watch().join("state/channel-events"))
            .unwrap().next().unwrap().unwrap().path();
        let authority_file = fs::File::open(&authority).unwrap();
        let history_file = fs::File::open(&history).unwrap();
        supervisor.publish(&supervisor.snapshot(now + 0.1));
        assert_eq!(authority_file.metadata().unwrap().ino(), fs::metadata(&authority).unwrap().ino());
        assert!(crate::channel_policy_status::read_frame(&supervisor.storage).get("events").is_none());
        let seq = supervisor.event_seq;
        let observed_at = now + DEFAULT_PERMIT_TTL + 1.0;
        let receipt = enforcer.receipt_for("claude", observed_at).unwrap().unwrap();
        assert!(supervisor.ingest_receipt(receipt, observed_at).unwrap());
        assert_eq!(supervisor.event_seq, seq, "refresh is not a state event");
        let deadline = observed_at + MAX_ENFORCEMENT_RECEIPT_AGE;
        supervisor.publish(&supervisor.snapshot(deadline - 1.0));
        assert_ne!(authority_file.metadata().unwrap().ino(), fs::metadata(&authority).unwrap().ino());
        assert_eq!(history_file.metadata().unwrap().ino(), fs::metadata(&history).unwrap().ino());
        let frame = crate::channel_policy_status::read_frame_with_events(&supervisor.storage);
        assert_eq!(frame["families"]["claude"]["blocked_evidence_valid_until"], json!(deadline));
        assert!(frame["events"].as_array().unwrap().iter()
            .all(|event| event["family_state"]["blocked_evidence_valid_until"].is_null()));
        if let Some(dir) = std::env::var_os("CW_CHANNEL_CONTRACT_DIR") {
            fs::create_dir_all(&dir).unwrap();
            fs::write(std::path::Path::new(&dir).join("graph-block-deadline.json"),
                serde_json::to_vec(&frame).unwrap()).unwrap();
        }
        supervisor.publish(&supervisor.snapshot(deadline));
        let expired = crate::channel_policy_status::read_frame(&supervisor.storage);
        assert!(expired["families"]["claude"]["blocked_evidence_valid_until"].is_null());
    }

    #[test]
    fn history_failure_still_publishes_revoke_and_retries_same_sequence() {
        let now = 1_800_000_000.0;
        let (mut supervisor, enforcer) = blocked_supervisor(now);
        let history_dir = supervisor.storage.paths.watch().join("state/channel-events");
        supervisor.storage.atomic_bytes(&history_dir, b"fixture", 0o600).unwrap();
        let snapshot = supervisor.handle_event(SupervisionEvent::ProcessInventoryUnavailable {
            family: "claude".into(), observed_at: now,
        }).unwrap();
        assert_eq!(enforcer.receipt_for("claude", now).unwrap().unwrap().permit_state, ChannelPermitState::Revoked);
        let frame = crate::channel_policy_status::read_frame(&supervisor.storage);
        assert_eq!(frame["snapshot_seq"], snapshot.snapshot_seq);
        assert_eq!(frame["event_history"], "unavailable");
        assert_eq!(frame["authoritative_permits"]["claude"]["state"], "revoked");
        fs::remove_file(history_dir).unwrap();
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUnavailable {
            family: "claude".into(), observed_at: now + 0.1,
        }).unwrap();
        let repaired = crate::channel_policy_status::read_frame_with_events(&supervisor.storage);
        assert_eq!(repaired["snapshot_seq"], snapshot.snapshot_seq);
        assert_eq!(repaired["event_history"], "separate");
        assert_eq!(repaired["events"].as_array().unwrap().last().unwrap()["event_seq"], snapshot.snapshot_seq);
        let path = supervisor.storage.paths.watch().join(crate::channel_policy_status::FRAME_PATH);
        let before = fs::File::open(&path).unwrap();
        supervisor.handle_queued_event(SupervisionEvent::ProcessInventoryUnavailable {
            family: "claude".into(), observed_at: now + 0.1,
        }, now + 0.2).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(before.metadata().unwrap().ino(), fs::metadata(path).unwrap().ino());
    }

    #[test]
    fn busy_inventory_reconciliation_revokes_only_affected_family_and_recovers_on_retry() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _) = blocked_supervisor(now);
        let old = BoundProcessToken::with_system_identity(7200, 501, 900, 1, ProcessRole::Cli)
            .with_audit_token([501, 501, 20, 501, 20, 7200, 0, 9]);
        let mut replaced = old.clone();
        replaced.audit_token.as_mut().unwrap()[7] += 1;
        supervisor.tracks.get_mut("claude").unwrap().processes = vec![old.clone()];
        supervisor.latest_egress.insert("claude".into(), json!({
            "ip": "1.1.1.1", "country": "JP", "observed_at": now,
        }));
        supervisor.issue_family_command("claude", None, ChannelPermitState::Permitted, "fixture_ready", now).unwrap();
        assert_eq!(supervisor.snapshot(now).families["claude"].display_state, ChannelMonitorDisplayState::Forwarding);
        let (audit_tx, _audit_rx) = std::sync::mpsc::channel();
        supervisor.audit_tx = Some(audit_tx.into());
        supervisor.request_async_audit_if_needed("claude", None, None, now);
        assert!(supervisor.tracks["claude"].audit_in_flight.is_some());

        let inventory = |family: &str, processes, at| SupervisionEvent::ProcessInventoryUpdated {
            family: family.into(), desktops: vec![], processes, observed_at: at,
        };
        let lock = supervisor.storage.lock("session-guard", None).unwrap();
        let blocked = supervisor.handle_event(inventory("claude", vec![replaced.clone()], now + 0.1)).unwrap();
        assert_eq!(blocked.families["claude"].permit_state, ChannelPermitState::Revoked);
        assert_eq!(blocked.families["claude"].display_state, ChannelMonitorDisplayState::Blocked);
        assert_eq!(blocked.families["claude"].reason_code, "channel_inventory_incomplete");
        assert_eq!(supervisor.tracks["claude"].processes, vec![old]);
        assert!(supervisor.tracks["claude"].audit_in_flight.is_none());
        supervisor.handle_event(inventory("openai", vec![], now + 0.2)).unwrap();
        assert!(!supervisor.tracks["openai"].inventory_failed);
        supervisor.handle_event(SupervisionEvent::VpnObservationUnavailable {
            reason: "fixture_vpn_unavailable".into(), observed_at: now + 0.3,
        }).unwrap();
        assert_eq!(supervisor.latest_vpn_unavailable_reason.as_deref(), Some("fixture_vpn_unavailable"));
        drop(lock);
        let retried = supervisor.handle_event(inventory("claude", vec![replaced.clone()], now + 0.4)).unwrap();
        assert!(!supervisor.tracks["claude"].inventory_failed);
        assert_eq!(supervisor.tracks["claude"].processes, vec![replaced]);
        assert_ne!(retried.families["claude"].reason_code, "channel_inventory_incomplete");
        supervisor.storage.atomic_json(&supervisor.storage.paths.session_for("claude"), &json!({"schema": 7})).unwrap();
        assert_eq!(supervisor.handle_event(inventory("claude", vec![], now + 0.5)).unwrap_err().code,
            "invalid_session", "non-contention failures must remain visible");
    }

    fn active_openai_supervisor_for_v4_tests(
        now: f64,
    ) -> (ChannelSupervisor, BoundProcessToken, session::Session, Value) {
        use agent_watch_core::vpn::{ObservationConsistency, ObservedField, UpstreamProtocol};
        let root = std::env::temp_dir().join(format!("cw-sup-v4-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(root).unwrap());
        let enforcer = Arc::new(crate::channel_enforcer::LocalTunnelEnforcer::new("v4-fixture"));
        enforcer.set_local_proxy_ready(true, now).unwrap();
        enforcer.configure_seatbelt_backend(true, now).unwrap();
        let mut config = Config::default_for_new_install();
        config.guard_enabled = true;
        config.proxy_url = "http://127.0.0.1:7890".into();
        config.vpn_expectation = Some(VpnExpectation {
            configured: true,
            proxy_mode: "tag".into(),
            proxy_url: "http://127.0.0.1:7890".into(),
            proxy_group: "GLOBAL".into(),
            running_mode: Some("global".into()),
            require_tun: Some(true),
            require_system_proxy: None,
            expected_node: Some("JP-Node".into()),
            expected_chain: vec![],
            expected_rules_digest: None,
        });
        let mut supervisor = ChannelSupervisor::new_with_config(
            storage.clone(),
            config,
            None,
            Some(enforcer),
            None,
        )
        .unwrap();
        let policy_version = supervisor.saved_policy_version().clone();
        let vpn_epoch = VpnEpoch::new("vpn-obs-v4", 1);
        let obs = VpnObservation {
            source: "tag".into(),
            source_instance: Some("pid:100:1:0".into()),
            source_revision: Some("sel:v4".into()),
            upstream_endpoint: Some("http://127.0.0.1:7890".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("global".into()),
            tun_enabled: ObservedField::Known(true),
            system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known("GLOBAL".into()),
            selected_node: ObservedField::Known("JP-Node".into()),
            proxy_chain: ObservedField::Known(vec!["GLOBAL".into(), "JP-Node".into()]),
            rules_digest: ObservedField::Unknown("controller_rules_not_sampled".into()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + 60.0,
            consistency: ObservationConsistency::BoundaryVerified,
            source_error: None,
            sample_seq: 1,
            epoch: vpn_epoch.clone(),
        };
        supervisor
            .handle_event(SupervisionEvent::VpnObservationUpdated {
                observation: obs,
                observed_at: now,
            })
            .unwrap();
        let proc_token =
            BoundProcessToken::with_system_identity(8100, 501, 900, 1, ProcessRole::DesktopMain)
                .with_audit_token([501, 501, 20, 501, 20, 8100, 0, 11]);
        let active_session: session::Session = serde_json::from_value(json!({
            "schema": 1,
            "state": "active",
            "session_id": "v4-openai-session",
            "baseline": {"ip": "1.1.1.1", "country": "JP", "observed_at": now, "source": "fixture"},
            "context_id": "ctx-v4",
            "channel_processes_v1": [proc_token.clone()],
        }))
        .unwrap();
        storage
            .atomic_json(&storage.paths.session_for("openai"), &json!(active_session))
            .unwrap();
        let valid_egress = json!({
            "ip": "1.1.1.1",
            "country": "JP",
            "observed_at": now,
            "family": "openai",
            "upstream_endpoint": "http://127.0.0.1:7890",
            "policy_version": policy_version,
            "context_id": "ctx-v4",
            "via_controlled_path": true,
            "backend": "pf_kernel",
            "vpn_epoch": vpn_epoch,
        });
        // Feed valid controlled egress before binding processes so the active
        // session on disk is never locked for missing evidence during setup.
        supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: json!({"families": {"openai": valid_egress.clone()}}),
                local_guard: json!({"proxy": "ok", "tun": "ok"}),
                observed_at: now,
            })
            .unwrap();
        let snap = supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUpdated {
                family: "openai".into(),
                desktops: vec![(
                    Desktop {
                        pid: 8100,
                        start_seconds: 900,
                        start_microseconds: 1,
                    },
                    true,
                    "fixture".into(),
                )],
                processes: vec![proc_token.clone()],
                observed_at: now,
            })
            .unwrap();
        assert_eq!(snap.families["openai"].permit_state, ChannelPermitState::Permitted);
        (supervisor, proc_token, active_session, valid_egress)
    }

    #[test]
    fn single_transient_egress_unknown_preserves_valid_evidence_but_second_revokes() {
        use agent_watch_core::channel::transient_probe_failure_egress;
        let now = 1_800_000_000.0;
        let (mut supervisor, _, _, mut valid_egress) = active_openai_supervisor_for_v4_tests(now);
        let unknown_probe =
            transient_probe_failure_egress(Some("openai"), "controlled_probe_failed", now + 1.0);
        let after_first = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: json!({"families": {"openai": unknown_probe}}),
                local_guard: json!({"proxy": "ok", "tun": "ok"}),
                observed_at: now + 1.0,
            })
            .unwrap();
        assert_eq!(after_first.families["openai"].permit_state, ChannelPermitState::Permitted);
        assert_eq!(supervisor.tracks["openai"].consecutive_egress_unknown, 1);
        assert_eq!(supervisor.tracks["openai"].transient_egress_failure_at, Some(now + 1.0));
        assert!(
            supervisor
                .next_proactive_egress_renewal_at()
                .is_some_and(|due| due <= now + 1.0 + TRANSIENT_EGRESS_REPROBE_DELAY_SECONDS),
            "a tolerated failure must request a prompt re-probe instead of the regular renewal"
        );

        // A valid sample resets the transient streak and the re-probe request.
        valid_egress["observed_at"] = json!(now + 2.0);
        let after_valid = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: json!({"families": {"openai": valid_egress}}),
                local_guard: json!({"proxy": "ok", "tun": "ok"}),
                observed_at: now + 2.0,
            })
            .unwrap();
        assert_eq!(after_valid.families["openai"].permit_state, ChannelPermitState::Permitted);
        assert_eq!(supervisor.tracks["openai"].consecutive_egress_unknown, 0);
        assert!(supervisor.tracks["openai"].transient_egress_failure_at.is_none());

        // Combined single `process_observation_changed` round also stays Permitted.
        let proc_changed_egress =
            transient_probe_failure_egress(Some("openai"), "process_observation_changed", now + 3.0);
        let proc_changed_guard = json!({"proxy": "unknown", "tun": "unknown", "code": "process_observation_changed"});
        let after_combined = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: json!({"families": {"openai": proc_changed_egress.clone()}}),
                local_guard: proc_changed_guard,
                observed_at: now + 3.0,
            })
            .unwrap();
        assert_eq!(after_combined.families["openai"].permit_state, ChannelPermitState::Permitted);
        assert_eq!(supervisor.tracks["openai"].consecutive_egress_unknown, 1);

        // The next consecutive placeholder exceeds the budget and fails closed.
        let after_second = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: json!({"families": {"openai": proc_changed_egress}}),
                local_guard: json!({"proxy": "ok", "tun": "ok"}),
                observed_at: now + 4.0,
            })
            .unwrap();
        assert_eq!(after_second.families["openai"].permit_state, ChannelPermitState::Revoked);
        assert_eq!(after_second.families["openai"].reason_code, "evidence_not_from_controlled_path");
        let _ = fs::remove_dir_all(supervisor.storage.paths.home);
    }

    #[test]
    fn unmarked_unknown_egress_is_never_tolerated() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _, _, _) = active_openai_supervisor_for_v4_tests(now);
        let snap = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: json!({"families": {"openai": {"state": "unknown", "code": "legacy_placeholder"}}}),
                local_guard: json!({"proxy": "ok", "tun": "ok"}),
                observed_at: now + 1.0,
            })
            .unwrap();
        assert_eq!(snap.families["openai"].permit_state, ChannelPermitState::Revoked);
        assert_eq!(snap.families["openai"].reason_code, "evidence_not_from_controlled_path");
        assert_eq!(supervisor.tracks["openai"].consecutive_egress_unknown, 0);
        let _ = fs::remove_dir_all(supervisor.storage.paths.home);
    }

    #[test]
    fn prearmed_launch_session_survives_first_managed_process_until_ttl_and_rejects_unmanaged() {
        let now = 1_800_000_000.0;
        let root = std::env::temp_dir().join(format!("cw-sup-prearm-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(root).unwrap());
        let mut supervisor =
            ChannelSupervisor::new_with_config(storage.clone(), Config::default_for_new_install(), None, None, None)
                .unwrap();
        let proc_token =
            BoundProcessToken::with_system_identity(9200, 501, 900, 1, ProcessRole::DesktopMain)
                .with_audit_token([501, 501, 20, 501, 20, 9200, 0, 22]);
        let prearmed: session::Session = serde_json::from_value(json!({
            "schema": 1,
            "state": "active",
            "session_id": "prearm-agy",
            "baseline": {"ip": "1.1.1.1", "country": "JP", "observed_at": now, "source": "fixture"},
            "context_id": "ctx-prearm",
            crate::session_store::PREARMED_LAUNCH_AT_KEY: now,
        }))
        .unwrap();
        storage
            .atomic_json(&storage.paths.session_for("antigravity"), &json!(prearmed))
            .unwrap();
        supervisor.tracks.get_mut("antigravity").unwrap().processes = vec![proc_token.clone()];

        // Managed process within TTL keeps the prearmed Active session so first packets pass.
        assert_eq!(
            supervisor
                .load_channel_session("antigravity", now + 2.0)
                .unwrap()
                .map(|s| s.session_id),
            Some("prearm-agy".to_string())
        );

        // Purely unmanaged external process must never borrow a prearmed session.
        supervisor
            .unmanaged_member_pids
            .insert("antigravity".into(), [9200].into_iter().collect());
        assert!(supervisor
            .load_channel_session("antigravity", now + 2.0)
            .unwrap()
            .is_none());

        // Expired prearm must never be reused even for a managed process.
        supervisor.unmanaged_member_pids.remove("antigravity");
        assert!(supervisor
            .load_channel_session(
                "antigravity",
                now + crate::session_store::PREARMED_LAUNCH_TTL + 1.0,
            )
            .unwrap()
            .is_none());

        let _ = fs::remove_dir_all(supervisor.storage.paths.home);
    }

    #[test]
    fn transient_inventory_incomplete_restores_permitted_without_audit_while_masked_revocation_requires_audit() {
        let now = 1_800_000_000.0;
        let (mut supervisor, proc_token, active_session, _) =
            active_openai_supervisor_for_v4_tests(now);
        let desktops = vec![(
            Desktop {
                pid: 8100,
                start_seconds: 900,
                start_microseconds: 1,
            },
            true,
            "fixture".into(),
        )];

        // Pure inventory jitter from Permitted -> Revoked -> Permitted restores directly.
        let revoked = supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUnavailable {
                family: "openai".into(),
                observed_at: now + 1.0,
            })
            .unwrap();
        assert_eq!(revoked.families["openai"].permit_state, ChannelPermitState::Revoked);
        assert_eq!(revoked.families["openai"].reason_code, "channel_inventory_incomplete");
        assert!(supervisor.tracks["openai"].revoked_only_by_inventory);

        let restored = supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUpdated {
                family: "openai".into(),
                desktops: desktops.clone(),
                processes: vec![proc_token.clone()],
                observed_at: now + 1.5,
            })
            .unwrap();
        assert_eq!(restored.families["openai"].permit_state, ChannelPermitState::Permitted);
        assert_eq!(restored.families["openai"].reason_code, "active");
        assert!(!supervisor.tracks["openai"].revoked_only_by_inventory);

        // An inventory blip during an earlier non-inventory revocation must NOT mask it.
        supervisor
            .issue_family_command(
                "openai",
                Some(&active_session),
                ChannelPermitState::Revoked,
                "egress_evidence_expired",
                now + 2.0,
            )
            .unwrap();
        assert!(!supervisor.tracks["openai"].revoked_only_by_inventory);
        let masked = supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUnavailable {
                family: "openai".into(),
                observed_at: now + 2.1,
            })
            .unwrap();
        assert_eq!(masked.families["openai"].reason_code, "channel_inventory_incomplete");
        assert!(!supervisor.tracks["openai"].revoked_only_by_inventory);

        let after_inventory = supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUpdated {
                family: "openai".into(),
                desktops,
                processes: vec![proc_token],
                observed_at: now + 2.5,
            })
            .unwrap();
        assert_eq!(after_inventory.families["openai"].permit_state, ChannelPermitState::Revoked);
        assert_eq!(
            after_inventory.families["openai"].reason_code,
            "awaiting_recovery_verification"
        );
        let _ = fs::remove_dir_all(supervisor.storage.paths.home);
    }

    #[test]
    fn recovery_session_transaction_rejects_busy_changed_risk_and_failed_persistence() {
        let now = 1_800_000_000.0;
        for scenario in ["busy", "replaced", "ended", "new_risk", "persist_failed", "success"] {
            let (mut supervisor, enforcer) = blocked_supervisor(now);
            let sessions = SessionStore::for_family(supervisor.storage.clone(), "claude");
            let expected: session::Session = serde_json::from_value(json!({
                "schema": 1, "state": "locked", "session_id": "recovery-fixture",
                "baseline": {"ip": "1.1.1.1", "country": "JP", "observed_at": now, "source": "fixture"},
                "context_id": "fixture", "locked_at": now,
            })).unwrap();
            let path = supervisor.storage.paths.session_for("claude");
            supervisor.storage.atomic_json(&path, &json!(expected)).unwrap();
            supervisor.issue_family_command("claude", Some(&expected), ChannelPermitState::Revoked, "fixture_risk", now).unwrap();
            let mut recovered = supervisor.tracks["claude"].current_permit.clone().unwrap();
            recovered.state = ChannelPermitState::Permitted;
            recovered.permit_generation += 1;
            recovered.command_seq += 1;
            recovered.issued_at = now + 2.0;
            recovered.valid_until = now + 10.0;
            let mut restored = expected.clone();
            restored.state = Phase::Active;
            let mut current = expected.clone();
            match scenario {
                "replaced" => current.session_id = "newer-session".into(),
                "ended" => current.state = Phase::Ended,
                "new_risk" => current.reason = Some(session::Reason::new("egress_ip_changed", "fixture", now + 1.5)),
                "persist_failed" => supervisor.recovery_persist_failure = Some(CoreError::new("state_io_failed", "fixture write denied")),
                _ => {},
            }
            supervisor.storage.atomic_json(&path, &json!(current)).unwrap();
            let lock = (scenario == "busy").then(|| supervisor.storage.lock("session-guard", None).unwrap());
            // The fresh-risk case is already visible at completion's initial
            // load; it must still invalidate an audit started before that risk.
            let checked = if scenario == "new_risk" { &current } else { &expected };
            supervisor.enforcer = Some(Arc::new(SessionLockProbe {
                enforcer: enforcer.clone(), storage: supervisor.storage.clone(),
            }));
            supervisor.tracks.get_mut("claude").unwrap().audit_retry_count = 3;
            supervisor.tracks.get_mut("claude").unwrap().audit_retry_not_before = Some(now + 15.0);
            supervisor.commit_channel_recovery("claude", &sessions, checked, &restored,
                recovered, now + 1.0, now + 2.0).unwrap();
            drop(lock);
            let receipt = enforcer.receipt_for("claude", now + 2.0).unwrap().unwrap();
            if scenario == "success" {
                assert_eq!(receipt.permit_state, ChannelPermitState::Permitted);
                assert_eq!(sessions.load(now + 2.0).unwrap(), Some(restored));
                assert!(supervisor.storage.lock("session-guard", None).is_ok());
                assert_eq!(supervisor.tracks["claude"].audit_retry_count,0);
                assert!(supervisor.tracks["claude"].audit_retry_not_before.is_none());
            } else {
                assert_eq!(receipt.permit_state, ChannelPermitState::Revoked, "{scenario}");
                assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Blocked, "{scenario}");
                assert_eq!(sessions.load(now + 2.0).unwrap(), Some(current), "{scenario} must not overwrite stored state");
                assert!(supervisor.tracks["claude"].audit_retry_not_before.is_some());
                assert_eq!(supervisor.tracks["claude"].audit_retry_count,4,"{scenario}");
            }
        }
    }

    #[test]
    fn adoption_rechecks_session_and_holds_lock_through_permission() {
        let now = 1_800_000_000.0;
        for scenario in ["busy", "changed", "success"] {
            let (mut supervisor, enforcer) = blocked_supervisor(now);
            let sessions = SessionStore::for_family(supervisor.storage.clone(), "claude");
            let adopted: session::Session = serde_json::from_value(json!({
                "schema": 1, "state": "active", "session_id": "adoption-fixture",
                "baseline": {"ip": "1.1.1.1", "country": "JP", "observed_at": now, "source": "fixture"},
                "context_id": "fixture",
            })).unwrap();
            supervisor.latest_egress.insert("claude".into(), json!(adopted.baseline));
            supervisor.issue_family_command("claude", None, ChannelPermitState::PendingVerification,
                "initial_audit_pending", now).unwrap();
            let mut current = adopted.clone();
            if scenario == "changed" {
                current.state = Phase::Locked;
                current.reason = Some(session::Reason::new("egress_ip_changed", "fixture", now + 0.1));
            }
            supervisor.storage.atomic_json(&supervisor.storage.paths.session_for("claude"), &json!(current)).unwrap();
            let lock = (scenario == "busy").then(|| supervisor.storage.lock("session-guard", None).unwrap());
            supervisor.enforcer = Some(Arc::new(SessionLockProbe {
                enforcer: enforcer.clone(), storage: supervisor.storage.clone(),
            }));
            supervisor.tracks.get_mut("claude").unwrap().audit_retry_count = 3;
            supervisor.tracks.get_mut("claude").unwrap().audit_retry_not_before = Some(now + 15.0);
            supervisor.commit_channel_adoption("claude", &sessions, &adopted, now + 0.2).unwrap();
            drop(lock);
            let receipt = enforcer.receipt_for("claude", now + 0.2).unwrap().unwrap();
            assert_eq!(receipt.permit_state == ChannelPermitState::Permitted, scenario == "success", "{scenario}");
            assert_eq!(supervisor.tracks["claude"].audit_retry_count,if scenario == "success" {0} else {4});
            if scenario != "success" {
                assert_eq!(receipt.permit_state, ChannelPermitState::Revoked, "a fast refresh must require recovery audit");
                assert!(supervisor.tracks["claude"].audit_retry_not_before.is_some());
            }
            assert_eq!(sessions.load(now + 0.2).unwrap(), Some(current), "adoption recheck must not overwrite the session");
            assert!(supervisor.storage.lock("session-guard", None).is_ok());
        }
    }

    #[test]
    fn execution_error_and_snapshot_failure_remain_visible_without_suppressing_revoke() {
        let root = std::env::temp_dir().join(format!("cw-supervisor-log-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(Paths::new(&root).unwrap());
        let enforcer = Arc::new(FailingEnforcer(AtomicUsize::new(0)));
        let mut cfg = Config::default();
        cfg.guard_enabled = true;
        let mut supervisor = ChannelSupervisor::new_with_config(storage.clone(), cfg, None,
            Some(enforcer.clone()), None).unwrap();
        let logger = ChannelDiagnostics::new(storage.clone());
        supervisor.set_diagnostics(logger.clone());
        // A directory cannot be atomically replaced by a JSON state file.
        fs::create_dir_all(storage.paths.watch().join(crate::channel_policy_status::FRAME_PATH)).unwrap();
        supervisor.handle_event(SupervisionEvent::ProcessInventoryUnavailable {
            family: "claude".into(), observed_at: 1_800_000_000.0,
        }).unwrap();
        assert!(enforcer.0.load(Ordering::SeqCst) > 0, "state logging failure must not suppress the revoke command");
        assert_eq!(supervisor.tracks["claude"].policy_sync_state, PolicySyncState::ApplyFailed);
        assert_eq!(logger.health().state_write_failed, 1);
        assert!(logger.health_message().unwrap().contains("状态保存失败"));
        let events = EventStore::new(storage);
        let deadline = Instant::now() + Duration::from_secs(5);
        let rows = loop {
            let rows: Vec<_> = events.history().unwrap().events.into_iter().filter_map(|e| e.fields.channel_diagnostic).collect();
            if rows.iter().any(|r| r.stage == "persist_supervision") { break rows; }
            assert!(Instant::now() < deadline); thread::sleep(Duration::from_millis(10));
        };
        let failure = rows.iter().find(|r| r.stage == "command_failed").unwrap();
        assert_eq!(failure.failure.as_ref().unwrap().code, "fixture_apply_denied");
        assert_eq!(failure.executor_boot_id.as_deref(), Some("boot-log-error"));
        assert_eq!(failure.producer_boot_id.as_deref(), Some(supervisor.producer_boot_id.as_str()));
        assert_eq!(failure.command_seq, Some(supervisor.tracks["claude"].command_seq));
        assert!(failure.policy_version.is_some());
        let json = serde_json::to_string(&rows).unwrap();
        assert!(!json.contains("secret") && !json.contains("password="));
    }

    #[test]
    fn vpn_mismatch_preserves_protected_sandbox_processes_and_records_mismatch_fields() {
        use agent_watch_core::vpn::{
            ObservationConsistency, ObservedField, UpstreamProtocol,
        };
        let now = 1_800_000_000.0;
        let (mut supervisor, _enforcer) = blocked_supervisor(now);
        let mut cfg = supervisor.config().clone();
        cfg.vpn_expectation = Some(VpnExpectation {
            configured: true,
            proxy_mode: "tag".into(),
            proxy_url: "http://127.0.0.1:7890".into(),
            proxy_group: "GLOBAL".into(),
            running_mode: Some("rule".into()),
            require_tun: Some(true),
            expected_node: Some("🇯🇵 日本家宽 11丨3x JP".into()),
            ..Default::default()
        });
        supervisor
            .handle_event(SupervisionEvent::PolicyUpdated {
                config: cfg,
                observed_at: now,
            })
            .unwrap();

        let self_id = agent_watch_system::inspect_process_identity(std::process::id()).unwrap();
        let protected_tok = BoundProcessToken::with_system_identity(
            self_id.pid,
            self_id.uid,
            self_id.start_seconds,
            self_id.start_microseconds,
            ProcessRole::DesktopMain,
        )
        .with_audit_token(self_id.audit_token);
        let bare_tok = BoundProcessToken::with_system_identity(
            999_991,
            self_id.uid,
            self_id.start_seconds,
            self_id.start_microseconds,
            ProcessRole::DesktopMain,
        )
        .with_audit_token([501, 501, 20, 501, 20, 999_991, 0, 9]);

        let active_session: session::Session = serde_json::from_value(json!({
            "schema": 1,
            "state": "active",
            "session_id": "protected-session-1",
            "baseline": {"ip": "106.178.146.167", "country": "JP", "observed_at": now, "source": "fixture"},
            "context_id": "ctx-1",
            "channel_processes_v1": [protected_tok],
        }))
        .unwrap();
        supervisor
            .storage
            .atomic_json(
                &supervisor.storage.paths.session_for("antigravity"),
                &json!(active_session),
            )
            .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let (disp_tx, disp_rx) = mpsc::channel();
        let (dispatcher, _disp_worker) =
            crate::process_disposition::ProcessDispositionDispatcher::start(
                supervisor.storage.clone(),
                stop.clone(),
                disp_tx,
            )
            .unwrap();
        supervisor.register_executor_handshake("receipt-fixture", now);
        supervisor.install_process_disposition_dispatcher(dispatcher);
        supervisor.latest_environment_at = Some(now);

        let scope = BackendCoverageScope {
            backend: NetworkBackendKind::PfKernel,
            configured_entries: vec!["antigravity".into()],
            protected_pids: vec![self_id.pid],
            unprotected_pids: vec![999_991],
            uncovered_boundaries: vec!["unmanaged_existing_processes".into()],
            server_identity_verified: true,
            gateway_endpoint_protection_verified: true,
            gateway_endpoint_protection_method: Some("fixture".into()),
        };
        supervisor.set_family_coverage_scope("antigravity", Some(scope), now);
        supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUpdated {
                family: "antigravity".into(),
                desktops: vec![],
                processes: vec![protected_tok.clone(), bare_tok],
                observed_at: now,
            })
            .unwrap();

        let mismatched_obs = VpnObservation {
            source: "tag".into(),
            source_instance: Some("tag-inst-1".into()),
            source_revision: Some("rev-1".into()),
            upstream_endpoint: Some("http://127.0.0.1:7890".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("rule".into()),
            tun_enabled: ObservedField::Known(false),
            system_proxy_enabled: ObservedField::Known(true),
            selected_group: ObservedField::Known("GLOBAL".into()),
            selected_node: ObservedField::Known("🇯🇵 日本家宽 11丨3x JP".into()),
            proxy_chain: ObservedField::Known(vec!["🇯🇵 日本家宽 11丨3x JP".into()]),
            rules_digest: ObservedField::Unknown("unused".into()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + 60.0,
            consistency: ObservationConsistency::RevisionVerified,
            source_error: None,
            sample_seq: 1,
            epoch: VpnEpoch::new("obs-boot-1", 1),
        };
        let snap = supervisor
            .handle_event(SupervisionEvent::VpnObservationUpdated {
                observation: mismatched_obs,
                observed_at: now + 0.1,
            })
            .unwrap();
        stop.store(true, Ordering::Release);

        let ag = &snap.families["antigravity"];
        assert_eq!(ag.permit_state, ChannelPermitState::Revoked);
        assert_eq!(ag.reason_code, "vpn_expectation_mismatched");
        assert!(
            ag.process_preserved && ag.process_execution_state.is_none(),
            "Seatbelt-protected session process must never be targeted on vpn_expectation_mismatched"
        );
        assert!(disp_rx.try_recv().is_err());

        let vpn_events: Vec<_> = EventStore::new(supervisor.storage.clone())
            .history()
            .unwrap()
            .events
            .into_iter()
            .filter(|e| e.category == "vpn-transition")
            .collect();
        let last_audit = vpn_events.last().and_then(|e| e.fields.vpn_audit.as_ref()).unwrap();
        assert_eq!(
            last_audit.mismatch_fields,
            vec!["require_tun(true->false)".to_string()]
        );
    }

    #[test]
    fn disabling_guard_clears_leases_and_ignores_late_expired_receipts() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _enforcer) = blocked_supervisor(now);
        let prev_gen = supervisor.tracks["claude"].permit_generation;
        supervisor
            .issue_family_command(
                "claude",
                None,
                ChannelPermitState::PendingVerification,
                "initial_audit_pending",
                now,
            )
            .unwrap();
        let old_permit = supervisor.tracks["claude"].current_permit.clone().unwrap();

        let mut cfg = supervisor.config().clone();
        cfg.guard_enabled = false;
        let snap = supervisor
            .handle_event(SupervisionEvent::PolicyUpdated {
                config: cfg,
                observed_at: now + 1.0,
            })
            .unwrap();

        let track = &supervisor.tracks["claude"];
        assert!(track.current_permit.is_none());
        assert!(track.latest_receipt.is_none());
        assert_eq!(track.policy_sync_state, PolicySyncState::PendingApply);
        assert!(track.permit_generation > prev_gen);
        assert_eq!(
            snap.families["claude"].display_state,
            ChannelMonitorDisplayState::PendingVerification
        );

        let late_expired = ChannelEnforcementReceipt {
            executor_boot_id: "boot-log-error".into(),
            family: "claude".into(),
            session_id: old_permit.session_id.clone(),
            policy_version: old_permit.policy_version.clone(),
            permit_generation: old_permit.permit_generation,
            command_seq: old_permit.command_seq,
            receipt_seq: 99,
            permit_state: ChannelPermitState::Revoked,
            enforcement_state: ChannelEnforcementState::Failed,
            interception_active: false,
            direct_fallback_blocked: false,
            new_connections_blocked: false,
            active_flows_closed: false,
            terminated_flows_count: 0,
            active_flows_count: 0,
            blocked_new_connections: 0,
            local_proxy_ready: false,
            sandbox_ready: false,
            system_extension_active: false,
            backend: old_permit.backend,
            vpn_epoch: old_permit.vpn_epoch.clone(),
            coverage_scope: None,
            error_code: Some("permit_lease_expired".into()),
            observed_at: now + 61.0,
        };
        let accepted = supervisor
            .ingest_receipt(late_expired, now + 61.0)
            .unwrap();
        assert!(!accepted);
        assert_eq!(
            supervisor.tracks["claude"].policy_sync_state,
            PolicySyncState::PendingApply
        );
    }

    #[test]
    fn deterministic_audit_rejection_records_real_error_code_and_backs_off() {
        let now = 1_800_000_000.0;
        let (mut supervisor, _enforcer) = blocked_supervisor(now);
        assert_eq!(async_audit_retry_delay_for(1, true), 15.0);
        assert_eq!(async_audit_retry_delay_for(2, true), 30.0);
        assert_eq!(async_audit_retry_delay_for(1, false), 2.0);
        let err = CoreError::new("preflight_blocked", "protected check failed");
        supervisor
            .record_async_audit_failure_with_error(
                "claude",
                None,
                "initial_audit_rejected",
                Some(&err),
                now,
            )
            .unwrap();
        let track = &supervisor.tracks["claude"];
        assert_eq!(
            track.audit_last_failure_code.as_deref(),
            Some("initial_audit_rejected:preflight_blocked")
        );
        assert_eq!(track.audit_retry_not_before, Some(now + 15.0));
    }
}

#[derive(Debug, Clone)]
pub enum AsyncAuditOutcome {
    Succeeded {
        audit: Value,
        egress: Value,
    },
    Failed {
        code: String,
        detail: String,
    },
    TimedOut {
        elapsed_seconds: f64,
    },
}

#[derive(Debug, Clone)]
pub enum SupervisionEvent {
    EnvironmentUpdated {
        egress: Value,
        local_guard: Value,
        observed_at: f64,
    },
    LiveEgressUpdated {
        snapshot: crate::egress_watch::LiveEgressSnapshot,
        observed_at: f64,
    },
    LiveEgressCleared {
        reason: String,
        observed_at: f64,
    },
    VpnObservationUpdated {
        observation: VpnObservation,
        observed_at: f64,
    },
    VpnObservationUnavailable {
        reason: String,
        observed_at: f64,
    },
    ProcessInventoryUpdated {
        family: String,
        desktops: Vec<(Desktop, bool, String)>,
        processes: Vec<BoundProcessToken>,
        observed_at: f64,
    },
    ProcessInventoryUnavailable {
        family: String,
        observed_at: f64,
    },
    PolicyUpdated {
        config: Config,
        observed_at: f64,
    },
    NetworkContextChanged {
        context_id: String,
        observed_at: f64,
    },
    ExecutorRestarted {
        new_boot_id: String,
        observed_at: f64,
    },
    LeaseExpired {
        observed_at: f64,
        woke_from_sleep: bool,
    },
    EnforcementReceiptArrived {
        receipt: ChannelEnforcementReceipt,
        received_at: f64,
    },
    ProcessReceiptArrived {
        receipt: ProcessDispositionReceipt,
        received_at: f64,
    },
    ScopedFactsUpdated {
        agent_id: String,
        facts: Vec<agent_watch_core::scheduler::ScopedFactEnvelope>,
        observed_at: f64,
    },
    AsyncAuditCompleted {
        request_id: u64,
        family: String,
        session_id: Option<String>,
        policy_version: PolicyVersion,
        requested_at: f64,
        outcome: AsyncAuditOutcome,
        completed_at: f64,
    },
}

#[derive(Clone)]
pub struct AuditRequestSender {
    sender: Option<Sender<AsyncAuditRequest>>,
    worker: Option<thread::Thread>,
}
impl From<Sender<AsyncAuditRequest>> for AuditRequestSender {
    fn from(sender: Sender<AsyncAuditRequest>) -> Self { Self { sender: Some(sender), worker: None } }
}
impl AuditRequestSender {
    pub fn send(&self, request: AsyncAuditRequest) -> std::result::Result<(), mpsc::SendError<AsyncAuditRequest>> {
        self.sender.as_ref().expect("live audit sender").send(request)?;
        if let Some(worker) = &self.worker { worker.unpark(); }
        Ok(())
    }
}
impl Drop for AuditRequestSender {
    fn drop(&mut self) {
        drop(self.sender.take());
        if let Some(worker) = &self.worker { worker.unpark(); }
    }
}

pub struct AuditWorker {
    handle: thread::JoinHandle<()>,
}
impl AuditWorker {
    pub fn join(self) -> thread::Result<()> {
        self.handle.thread().unpark();
        self.handle.join()
    }
}

#[derive(Debug, Clone)]
pub struct AsyncAuditRequest {
    pub request_id: u64,
    pub family: String,
    pub target: LaunchTarget,
    pub session_id: Option<String>,
    pub context_id: Option<String>,
    pub policy_version: PolicyVersion,
    pub vpn_epoch: Option<VpnEpoch>,
    pub upstream_endpoint: String,
    pub requested_at: f64,
    pub timeout_seconds: f64,
    pub cancellation: Option<Arc<crate::audit_process::AuditCancellation>>,
}

impl PartialEq for AsyncAuditRequest {
    fn eq(&self, other: &Self) -> bool {
        self.request_id == other.request_id
            && self.family == other.family
            && self.target == other.target
            && self.session_id == other.session_id
            && self.context_id == other.context_id
            && self.policy_version == other.policy_version
            && self.vpn_epoch == other.vpn_epoch
            && self.upstream_endpoint == other.upstream_endpoint
            && self.requested_at == other.requested_at
            && self.timeout_seconds == other.timeout_seconds
    }
}

impl AsyncAuditRequest {
    pub fn is_cancelled(&self) -> bool {
        self.cancellation
            .as_ref()
            .map(|c| c.is_cancelled())
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
struct FamilyRuntimeTrack {
    session_id: Option<String>,
    permit_generation: u64,
    command_seq: u64,
    desktops: Vec<(Desktop, bool, String)>,
    processes: Vec<BoundProcessToken>,
    inventory_failed: bool,
    commanded_processes: Vec<BoundProcessToken>,
    current_permit: Option<ChannelPermit>,
    latest_receipt: Option<ChannelEnforcementReceipt>,
    last_receipt_refresh_attempt: Option<f64>,
    latest_process_receipt: Option<ProcessDispositionReceipt>,
    previous_process_receipts: Vec<ProcessDispositionReceipt>,
    // Issued batches can finish after their authority is cancelled. Keep the
    // original claim separate from the fence authorizing any further signal.
    pending_process_results: BTreeMap<String, (f64, crate::process_disposition::ProcessIntentFence)>,
    process_fence: Option<crate::process_disposition::ProcessIntentFence>,
    process_episode: Option<(String, String)>,
    applied_policy_version: Option<PolicyVersion>,
    policy_sync_state: PolicySyncState,
    verdict: Option<ChannelSupervisionVerdict>,
    revoked_at: Option<f64>,
    evidence_invalidated_at: Option<f64>,
    audit_in_flight: Option<AsyncAuditRequest>,
    /// Historical `PolicyVersion` stamps accepted for the current `audit_in_flight`
    /// when unrelated columns or UI preferences changed mid-audit (§2.3, §4.6, T06, T43).
    accepted_in_flight_audit_policies: Vec<PolicyVersion>,
    audit_retry_count: u32,
    audit_cleanup_pending_count: u32,
    audit_retry_not_before: Option<f64>,
    audit_last_failure_code: Option<String>,
    consecutive_local_guard_unknown: u32,
    consecutive_egress_unknown: u32,
    /// When the first tolerated probe failure of the current streak was seen;
    /// drives a prompt re-probe instead of waiting for the regular renewal.
    transient_egress_failure_at: Option<f64>,
    revoked_only_by_inventory: bool,
    latest_runtime_phase_report: Option<crate::phase_executor::PhaseExecutionReport>,
    latest_runtime_phase_error: Option<CoreError>,
    latest_anomaly_phase_report: Option<crate::phase_executor::PhaseExecutionReport>,
    latest_anomaly_phase_error: Option<CoreError>,
    latest_recovery_phase_report: Option<crate::phase_executor::PhaseExecutionReport>,
    latest_recovery_phase_error: Option<CoreError>,
    isolated_instance_dispositions: Vec<Value>,
}
const MAX_PROCESS_BATCH_RECORDS: usize = 8;

impl FamilyRuntimeTrack {
    fn new() -> Self {
        Self {
            session_id: None,
            permit_generation: 1,
            command_seq: 0,
            desktops: Vec::new(),
            processes: Vec::new(),
            inventory_failed: false,
            commanded_processes: Vec::new(),
            current_permit: None,
            latest_receipt: None,
            last_receipt_refresh_attempt: None,
            latest_process_receipt: None,
            previous_process_receipts: Vec::new(),
            pending_process_results: BTreeMap::new(),
            process_fence: None,
            process_episode: None,
            applied_policy_version: None,
            policy_sync_state: PolicySyncState::PendingApply,
            verdict: None,
            revoked_at: None,
            evidence_invalidated_at: None,
            audit_in_flight: None,
            accepted_in_flight_audit_policies: Vec::new(),
            audit_retry_count: 0,
            audit_cleanup_pending_count: 0,
            audit_retry_not_before: None,
            audit_last_failure_code: None,
            consecutive_local_guard_unknown: 0,
            consecutive_egress_unknown: 0,
            transient_egress_failure_at: None,
            revoked_only_by_inventory: false,
            latest_runtime_phase_report: None,
            latest_runtime_phase_error: None,
            latest_anomaly_phase_report: None,
            latest_anomaly_phase_error: None,
            latest_recovery_phase_report: None,
            latest_recovery_phase_error: None,
            isolated_instance_dispositions: Vec::new(),
        }
    }

    fn end_process_authority(&mut self) -> bool {
        let changed = self.process_fence.take().is_some_and(|fence| {
            fence.cancel();
            true
        });
        if let Some(receipt) = self.latest_process_receipt.take() {
            self.record_previous_process_result(receipt);
            return true;
        }
        changed
    }

    fn clear_protection_state(&mut self) {
        self.current_permit = None;
        self.latest_receipt = None;
        self.last_receipt_refresh_attempt = None;
        self.verdict = None;
        self.revoked_at = None;
        self.evidence_invalidated_at = None;
        self.commanded_processes.clear();
        self.policy_sync_state = PolicySyncState::PendingApply;
        self.cancel_audit();
        self.audit_retry_count = 0;
        self.audit_retry_not_before = None;
        self.audit_last_failure_code = None;
        self.consecutive_local_guard_unknown = 0;
        self.consecutive_egress_unknown = 0;
        self.transient_egress_failure_at = None;
        self.revoked_only_by_inventory = false;
        self.latest_runtime_phase_report = None;
        self.latest_runtime_phase_error = None;
        self.latest_anomaly_phase_report = None;
        self.latest_anomaly_phase_error = None;
        self.latest_recovery_phase_report = None;
        self.latest_recovery_phase_error = None;
        self.isolated_instance_dispositions.clear();
    }

    fn clear_transient_egress_failures(&mut self) {
        self.consecutive_egress_unknown = 0;
        self.transient_egress_failure_at = None;
    }

    fn cancel_audit(&mut self) {
        if let Some(request) = self.audit_in_flight.take() {
            if let Some(cancel) = request.cancellation {
                cancel.cancel();
            }
        }
    }

    fn record_previous_process_result(&mut self, receipt: ProcessDispositionReceipt) {
        self.previous_process_receipts.push(receipt);
        self.previous_process_receipts.sort_by(|a, b| a.observed_at.total_cmp(&b.observed_at));
        let overflow = self.previous_process_receipts.len().saturating_sub(MAX_PROCESS_BATCH_RECORDS);
        self.previous_process_receipts.drain(..overflow);
    }
}

pub struct ChannelSupervisor {
    pub storage: StateStore,
    pub producer_boot_id: String,
    enforcer: Option<Arc<dyn ChannelEnforcer>>,
    inline_receipt_clock: Option<fn() -> f64>,
    diagnostics: Option<crate::channel_diagnostics::ChannelDiagnostics>,
    #[cfg(test)]
    recovery_persist_failure: Option<CoreError>,
    expected_executor_boot_id: Option<String>,
    audit_tx: Option<AuditRequestSender>,
    next_audit_request_id: u64,
    config: Config,
    config_blocking_reason: Option<String>,
    saved_policy_version: PolicyVersion,
    latest_egress: BTreeMap<String, Value>,
    latest_live_egress: Option<crate::egress_watch::LiveEgressSnapshot>,
    last_recorded_history_ip: Option<String>,
    session_baseline_geo: BTreeMap<String, (Option<String>, Option<String>)>,
    latest_local_guard: Value,
    latest_local_guard_at: Option<f64>,
    latest_environment_at: Option<f64>,
    process_dispatcher: Option<crate::process_disposition::ProcessDispositionDispatcher>,
    latest_vpn_observation: Option<VpnObservation>,
    latest_vpn_match: Option<VpnMatch>,
    latest_vpn_unavailable_reason: Option<String>,
    last_audit_vpn_mode: agent_watch_core::vpn_profile::VpnSourceMode,
    last_audit_node: Option<String>,
    last_audit_verdict: Option<String>,
    last_audit_egress: Option<(String, String)>,
    unmanaged_member_pids: BTreeMap<String, Vec<u32>>,
    coverage_scopes: BTreeMap<String, BackendCoverageScope>,
    upstream_endpoint: String,
    runtime_assembly: Arc<crate::phase_executor::VerifiedRuntimeAssembly>,
    ingested_scoped_facts: BTreeMap<String, Vec<agent_watch_core::scheduler::ScopedFactEnvelope>>,
    tracks: BTreeMap<String, FamilyRuntimeTrack>,
    event_seq: u64,
    persisted_events: Vec<ChannelMonitorEvent>,
    written_history_seq: Option<u64>,
    published_frame: Option<Value>,
    published_frame_at: Option<f64>,
}

fn mask_non_null(slot: &mut Value) {
    if !slot.is_null() {
        *slot = Value::Bool(true);
    }
}

fn mask_volatile_frame_timestamps(value: &mut Value) {
    if let Some(receipts) = value["enforcement_receipts"].as_object_mut() {
        for receipt in receipts.values_mut() {
            if let Some(slot) = receipt.get_mut("observed_at") {
                mask_non_null(slot);
            }
        }
    }
    if let Some(families) = value["families"].as_object_mut() {
        for state in families.values_mut() {
            if let Some(slot) = state.get_mut("blocked_evidence_valid_until") {
                mask_non_null(slot);
            }
        }
    }
    if let Some(permits) = value["authoritative_permits"].as_object_mut() {
        for permit in permits.values_mut() {
            for key in ["issued_at", "valid_until"] {
                if let Some(slot) = permit.get_mut(key) {
                    mask_non_null(slot);
                }
            }
        }
    }
    if let Some(obs) = value
        .pointer_mut("/vpn_supervision/observation")
        .and_then(Value::as_object_mut)
    {
        for key in ["sample_started_at", "observed_at", "valid_until", "sample_seq"] {
            if let Some(slot) = obs.get_mut(key) {
                mask_non_null(slot);
            }
        }
    }
}

impl ChannelSupervisor {
    pub fn new(
        storage: StateStore,
        enforcer: Option<Arc<dyn ChannelEnforcer>>,
        audit_tx: Option<AuditRequestSender>,
    ) -> Result<Self> {
        let store = ConfigStore {
            storage: storage.clone(),
        };
        let (config, config_blocking_reason) = match store.load() {
            Ok(cfg) => (cfg, None),
            Err(err) => (
                Config::default_for_new_install(),
                Some(format!("config_invalid:{}", err.code)),
            ),
        };
        Self::new_with_config(storage, config, config_blocking_reason, enforcer, audit_tx)
    }

    pub fn new_with_config(
        storage: StateStore,
        config: Config,
        config_blocking_reason: Option<String>,
        enforcer: Option<Arc<dyn ChannelEnforcer>>,
        audit_tx: Option<AuditRequestSender>,
    ) -> Result<Self> {
        let saved_policy_version = Self::compute_policy_version(&config)?;
        let mut upstream_endpoint = if let Some(ep) = config
            .vpn_expectation
            .as_ref()
            .filter(|e| e.configured && !e.proxy_url.trim().is_empty())
            .map(|e| &e.proxy_url)
        {
            ep.clone()
        } else {
            config.proxy_url.trim().to_string()
        };
        if upstream_endpoint.is_empty() && config.effective_network_backend().is_pf_kernel() {
            if let Ok((Some(utun), _)) = crate::pf_enforcer::resolve_kernel_tunnel_and_lan_interfaces() {
                upstream_endpoint = format!("tun://{utun}");
            }
        }
        let expected_executor_boot_id = enforcer
            .as_ref()
            .and_then(|e| e.boot_id().ok())
            .filter(|id| !id.trim().is_empty());
        let runtime_assembly = crate::phase_executor::VerifiedRuntimeAssembly::production_arc();
        let mut tracks = BTreeMap::new();
        for family in PolicyCatalog::families() {
            tracks.insert(family.id.to_string(), FamilyRuntimeTrack::new());
        }
        for agent in runtime_assembly.catalog.agents() {
            let track_key = if agent.id == "chatgpt" {
                "openai".to_string()
            } else {
                agent.id.to_string()
            };
            tracks
                .entry(track_key)
                .or_insert_with(FamilyRuntimeTrack::new);
        }
        let producer_boot_id = format!(
            "sup-boot-{}",
            uuid::Uuid::new_v4().simple()
        );
        let initial_vpn_mode = config.effective_vpn_source_mode();
        Ok(Self {
            storage,
            producer_boot_id,
            enforcer,
            inline_receipt_clock: None,
            diagnostics: None,
            #[cfg(test)]
            recovery_persist_failure: None,
            expected_executor_boot_id,
            audit_tx,
            next_audit_request_id: 0,
            config,
            config_blocking_reason,
            saved_policy_version,
            latest_egress: BTreeMap::new(),
            latest_live_egress: None,
            last_recorded_history_ip: None,
            session_baseline_geo: BTreeMap::new(),
            latest_local_guard: Value::Null,
            latest_local_guard_at: None,
            latest_environment_at: None,
            process_dispatcher: None,
            latest_vpn_observation: None,
            latest_vpn_match: None,
            latest_vpn_unavailable_reason: None,
            last_audit_vpn_mode: initial_vpn_mode,
            last_audit_node: None,
            last_audit_verdict: None,
            last_audit_egress: None,
            unmanaged_member_pids: BTreeMap::new(),
            coverage_scopes: BTreeMap::new(),
            upstream_endpoint,
            runtime_assembly,
            ingested_scoped_facts: BTreeMap::new(),
            tracks,
            event_seq: 0,
            persisted_events: Vec::new(),
            written_history_seq: None,
            published_frame: None,
            published_frame_at: None,
        })
    }

    pub fn set_diagnostics(&mut self, diagnostics: crate::channel_diagnostics::ChannelDiagnostics) {
        self.diagnostics = Some(diagnostics);
    }

    /// Injects a shared, non-panicking `VerifiedRuntimeAssembly` (supporting dynamic 4th+ Agents
    /// and custom vertical features without hardcoded supervisor changes, R85).
    pub fn set_runtime_assembly(
        &mut self,
        assembly: Arc<crate::phase_executor::VerifiedRuntimeAssembly>,
    ) {
        for agent in assembly.catalog.agents() {
            let track_key = if agent.id == "chatgpt" {
                "openai".to_string()
            } else {
                agent.id.to_string()
            };
            self.tracks
                .entry(track_key)
                .or_insert_with(FamilyRuntimeTrack::new);
        }
        self.runtime_assembly = assembly;
    }

    pub fn runtime_assembly(&self) -> &Arc<crate::phase_executor::VerifiedRuntimeAssembly> {
        &self.runtime_assembly
    }

    fn canonical_agent_id_for_track<'a>(family: &'a str) -> &'a str {
        if family == "openai" {
            "chatgpt"
        } else {
            family
        }
    }

    fn collect_supervision_scoped_facts(
        &self,
        family: &str,
        canonical_agent_id: &str,
        session: Option<&session::Session>,
        purpose: agent_watch_core::scheduler::PhasePurpose,
        generation: u64,
        now: f64,
    ) -> (Option<String>, Option<String>, Vec<agent_watch_core::scheduler::ScopedFactEnvelope>) {
        use agent_watch_core::scheduler::{FactKind, ScopedFactEnvelope, ScopedFactResult};

        let archive_id = session.and_then(|s| {
            s.extra
                .get(crate::session_store::SESSION_BOUND_ARCHIVE_KEY)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        });
        let client_instance_id = session
            .map(|s| s.session_id.clone())
            .or_else(|| {
                self.tracks
                    .get(family)
                    .and_then(|t| t.processes.first())
                    .map(|p| format!("pid:{}:{}", p.pid, p.start_seconds))
            });
        let purpose_str = purpose.as_str().to_owned();
        let mut facts = Vec::new();
        let now_ms = (now * 1000.0) as i64;

        if let Some(track) = self.tracks.get(family) {
            if !track.inventory_failed && !track.processes.is_empty() {
                facts.push(ScopedFactEnvelope {
                    fact_kind: FactKind::ProcessInventory,
                    agent_id: canonical_agent_id.to_owned(),
                    archive_id: None,
                    client_instance_id: client_instance_id.clone(),
                    resource_scope: "process_table".into(),
                    purpose: purpose_str.clone(),
                    observed_at_ms: Some(now_ms),
                    valid_until_ms: Some(now_ms + 5_000),
                    generation,
                    source: "channel_supervisor_inventory".into(),
                    grants_authority: true,
                    result: ScopedFactResult::Observed {
                        payload: json!({
                            "process_count": track.processes.len(),
                            "desktop_count": track.desktops.len(),
                        }),
                    },
                });
            }
        }

        if let Some(raw_egress) = self.latest_egress.get(family) {
            if let Some(exit) = Egress::fresh(raw_egress, now, session::GUARD_EGRESS_TTL) {
                let obs_ms = (exit.observed_at * 1000.0) as i64;
                let valid_ms = ((exit.observed_at + session::GUARD_EGRESS_TTL) * 1000.0) as i64;
                let hosting = raw_egress.get("is_hosting") == Some(&Value::Bool(true))
                    || raw_egress.get("hosting") == Some(&Value::Bool(true))
                    || raw_egress.get("is_datacenter") == Some(&Value::Bool(true));
                let require_res_asn = self.config.effective_bool_policy_in(
                    self.runtime_assembly.catalog(),
                    canonical_agent_id,
                    "require_residential_asn",
                );
                let asn_state = if hosting && require_res_asn { "fail" } else { "ok" };
                let egress_state = if exit.country.eq_ignore_ascii_case("CN") {
                    "fail"
                } else {
                    "ok"
                };
                facts.push(ScopedFactEnvelope {
                    fact_kind: FactKind::ControlledEgress,
                    agent_id: canonical_agent_id.to_owned(),
                    archive_id: None,
                    client_instance_id: None,
                    resource_scope: "network_egress".into(),
                    purpose: purpose_str.clone(),
                    observed_at_ms: Some(obs_ms),
                    valid_until_ms: Some(valid_ms),
                    generation,
                    source: "controlled_path_evidence".into(),
                    grants_authority: true,
                    result: ScopedFactResult::Observed {
                        payload: json!({
                            "ip": exit.ip,
                            "country": exit.country,
                            "rows": [
                                {"id": "egress", "state": egress_state, "required": true, "detail": exit.ip},
                                {"id": "ip_history", "state": "ok", "required": false, "detail": ""},
                                {"id": "asn", "state": asn_state, "required": require_res_asn, "detail": ""},
                            ]
                        }),
                    },
                });
            }
        }

        if let Some(guard_at) = self.latest_local_guard_at {
            let obs_ms = (guard_at * 1000.0) as i64;
            let valid_ms = ((guard_at + 30.0) * 1000.0) as i64;
            let proxy_state = self.latest_local_guard["proxy"]
                .as_str()
                .unwrap_or("unknown");
            let tun_state = self.latest_local_guard["tun"]
                .as_str()
                .unwrap_or("ok");
            let routing_state = if proxy_state == "ok" && tun_state != "fail" {
                "ok"
            } else if proxy_state == "fail" || tun_state == "fail" {
                "fail"
            } else {
                "unknown"
            };
            facts.push(ScopedFactEnvelope {
                fact_kind: FactKind::ProxyRoutingTable,
                agent_id: canonical_agent_id.to_owned(),
                archive_id: None,
                client_instance_id: None,
                resource_scope: "network_egress".into(),
                purpose: purpose_str.clone(),
                observed_at_ms: Some(obs_ms),
                valid_until_ms: Some(valid_ms),
                generation,
                source: "local_guard_routing".into(),
                grants_authority: true,
                result: ScopedFactResult::Observed {
                    payload: json!({
                        "rows": [
                            {"id": "proxy", "state": proxy_state, "required": true, "detail": ""},
                            {"id": "tun", "state": tun_state, "required": false, "detail": ""},
                            {"id": "routing", "state": routing_state, "required": true, "detail": ""},
                        ]
                    }),
                },
            });
        }

        if let Some(ingested) = self.ingested_scoped_facts.get(canonical_agent_id) {
            for env in ingested {
                if env.purpose == purpose_str {
                    facts.retain(|f| f.key() != env.key());
                    facts.push(env.clone());
                }
            }
        }

        (archive_id, client_instance_id, facts)
    }

    fn enforce_isolated_instance_environment_drift(
        &mut self,
        family: &str,
        sessions: &SessionStore,
        provider: agent_watch_core::processes::Provider,
        report: &crate::slot_passport_store::SessionEnvironmentDriftReport,
        now: f64,
    ) {
        if report.shared_family_session_impacted || report.impacted_instance_ids.is_empty() {
            return;
        }
        let Ok(Some(cur_sess)) = sessions.load(now) else {
            return;
        };
        let explicit_instances: Vec<agent_watch_core::scheduler::ConcurrentClientSession> = cur_sess
            .extra
            .get(crate::session_store::SESSION_CLIENT_INSTANCES_KEY)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let tracked_processes = self
            .tracks
            .get(family)
            .map(|t| t.processes.clone())
            .unwrap_or_default();
        let expected_uid = agent_watch_system::effective_uid();

        for inst_id in &report.impacted_instance_ids {
            let reason_code = report
                .instance_reasons
                .get(inst_id)
                .or(report.primary_risk_code.as_ref())
                .map(String::as_str)
                .unwrap_or("slot_environment_mismatch");
            let action = self.config.close_action(reason_code, provider);
            let Some(inst) = explicit_instances
                .iter()
                .find(|i| &i.session_id == inst_id)
                .cloned()
            else {
                continue;
            };

            let mut target_results = Vec::new();
            for &pid in &inst.pids {
                let bound_token = tracked_processes.iter().find(|t| t.pid == pid);
                let live_ident = agent_watch_system::inspect_process_identity(pid);
                let verified_target = match (bound_token, live_ident) {
                    (_, None) => {
                        target_results.push(json!({
                            "pid": pid,
                            "process_state": "already_exited",
                            "terminated": false,
                        }));
                        continue;
                    }
                    (Some(token), Some(actual)) => {
                        if actual.uid == expected_uid
                            && token.has_verified_audit_token()
                            && token.matches_process(
                                actual.pid,
                                actual.uid,
                                actual.start_seconds,
                                actual.start_microseconds,
                                Some(&actual.audit_token),
                            )
                        {
                            Some(actual)
                        } else {
                            None
                        }
                    }
                    (None, Some(actual)) if actual.uid == expected_uid && pid > 1 => Some(actual),
                    _ => None,
                };

                let Some(actual) = verified_target else {
                    target_results.push(json!({
                        "pid": pid,
                        "process_state": "identity_mismatch",
                        "terminated": false,
                    }));
                    continue;
                };

                match action.as_str() {
                    "warn" => {
                        target_results.push(json!({
                            "pid": pid,
                            "process_state": "warn_only_preserved",
                            "terminated": false,
                        }));
                    }
                    "force" => {
                        let sig = agent_watch_system::signal_bound_process(&actual);
                        let exited = matches!(
                            sig,
                            agent_watch_system::BoundSignalResult::AlreadyExited
                        ) || {
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_millis(800);
                            crate::process_exit::wait_for_exits(vec![pid], deadline, || {
                                agent_watch_system::bound_lifetime_exited(&actual)
                            });
                            agent_watch_system::bound_lifetime_exited(&actual)
                        };
                        target_results.push(json!({
                            "pid": pid,
                            "requested_action": "force_quit",
                            "process_state": if exited { "confirmed_exit_after_request" } else { "timeout" },
                            "terminated": exited,
                        }));
                    }
                    _ => {
                        let sig = agent_watch_system::terminate_bound_process(&actual);
                        let exited = matches!(
                            sig,
                            agent_watch_system::BoundSignalResult::AlreadyExited
                        ) || {
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_millis(800);
                            crate::process_exit::wait_for_exits(vec![pid], deadline, || {
                                agent_watch_system::bound_lifetime_exited(&actual)
                            });
                            agent_watch_system::bound_lifetime_exited(&actual)
                        };
                        target_results.push(json!({
                            "pid": pid,
                            "requested_action": "quit",
                            "process_state": if exited { "confirmed_exit_after_request" } else { "timeout" },
                            "terminated": exited,
                        }));
                    }
                }
            }

            let quarantined = if action != "warn" {
                sessions
                    .quarantine_concurrent_client_instance(inst_id, reason_code, now)
                    .ok()
                    .flatten()
                    .is_some()
            } else {
                false
            };

            if quarantined && !inst.pids.is_empty() {
                if let Some(track) = self.tracks.get_mut(family) {
                    track.processes.retain(|p| !inst.pids.contains(&p.pid));
                }
            }

            let record = json!({
                "instance_id": inst.session_id,
                "agent_id": inst.agent_id,
                "client_id": inst.client_id,
                "slot_id": inst.slot_id,
                "archive_id": inst.archive_id,
                "reason_code": reason_code,
                "action": action,
                "quarantined": quarantined,
                "unaffected_instance_ids": report.unaffected_instance_ids,
                "target_results": target_results,
                "observed_at": now,
            });
            if let Some(track) = self.tracks.get_mut(family) {
                track
                    .isolated_instance_dispositions
                    .retain(|r| r.get("instance_id").and_then(Value::as_str) != Some(inst_id.as_str()));
                track.isolated_instance_dispositions.push(record);
                if track.isolated_instance_dispositions.len() > 16 {
                    let overflow = track.isolated_instance_dispositions.len() - 16;
                    track.isolated_instance_dispositions.drain(0..overflow);
                }
            }
            let _ = crate::events::EventStore::new(self.storage.clone()).append(
                "isolated-instance-protection",
                crate::events::EventFields {
                    operation: Some("channel_supervisor".into()),
                    family: Some(family.to_owned()),
                    action: Some(format!("isolated_instance_{action}")),
                    status: Some(if quarantined { "quarantined".into() } else { "warned".into() }),
                    code: Some(reason_code.to_owned()),
                    session_id: Some(inst_id.clone()),
                    ..Default::default()
                },
                now,
            );
        }
    }

    fn execute_supervision_phase(
        &self,
        family: &str,
        session: Option<&session::Session>,
        phase: agent_watch_core::microkernel_catalog::LifecyclePhase,
        purpose: agent_watch_core::scheduler::PhasePurpose,
        audit_evidence: Option<&Value>,
        egress_evidence: Option<&Value>,
        now: f64,
    ) -> std::result::Result<
        (
            agent_watch_core::scheduler::PhaseExecutionPlan,
            crate::phase_executor::PhaseExecutionReport,
        ),
        CoreError,
    > {
        let canonical_agent_id = Self::canonical_agent_id_for_track(family);
        if self
            .runtime_assembly
            .catalog()
            .agent(canonical_agent_id)
            .is_none()
        {
            return Err(CoreError::new(
                "unknown_agent",
                &format!("未在当前产品目录中注册的产品: {canonical_agent_id}"),
            ));
        }
        let generation = self
            .tracks
            .get(family)
            .map(|t| t.permit_generation)
            .unwrap_or(1);
        let command_seq = self
            .tracks
            .get(family)
            .map(|t| t.command_seq)
            .unwrap_or(0);
        let slot_id = session.and_then(|s| {
            s.extra
                .get(crate::session_store::SESSION_BOUND_SLOT_KEY)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        });
        let (archive_id, client_instance_id, sampled_facts) = self.collect_supervision_scoped_facts(
            family,
            canonical_agent_id,
            session,
            purpose,
            generation,
            now,
        );
        let op_id = format!(
            "sup-{}-{}-{}:{}",
            phase.as_str(),
            canonical_agent_id,
            generation,
            command_seq
        );
        let plan = agent_watch_core::scheduler::build_phase_execution_plan(
            self.runtime_assembly.catalog(),
            &self.config,
            canonical_agent_id,
            None,
            phase,
            &op_id,
            purpose.as_str(),
        )?;
        let ctx = crate::phase_executor::PhaseExecutionContext {
            store: &self.storage,
            catalog: self.runtime_assembly.catalog(),
            account_adapters: &self.runtime_assembly.account_adapters,
            config: &self.config,
            launch_target: None,
            target_slot: slot_id.as_deref(),
            target_archive_id: archive_id.as_deref(),
            client_instance_id: client_instance_id.as_deref(),
            expected_fact_generation: Some(generation),
            sampled_facts: &sampled_facts,
            switching_in_place: false,
            check_active_slot_consistency: false,
            audit_evidence,
            egress_evidence,
            now_secs: now,
        };
        let report = crate::phase_executor::execute_scheduled_phase_plan(
            &ctx,
            &self.runtime_assembly.phase_handlers,
            &plan,
        )?;
        Ok((plan, report))
    }

    /// Returns whether any supervised family currently has managed (sandboxed)
    /// processes or an active `Permitted` channel lease. Used to gate optional
    /// steady-state verification without running idle periodic probes.
    pub fn has_active_managed_work(&self) -> bool {
        !self.active_managed_families().is_empty()
    }

    /// Returns the list of families with managed processes or an active
    /// `Permitted` / recovery-pending channel so collectors probe only active targets.
    pub fn active_managed_families(&self) -> Vec<String> {
        self.tracks
            .iter()
            .filter_map(|(family, track)| {
                let has_managed_proc = track.processes.iter().any(|p| {
                    !self
                        .unmanaged_member_pids
                        .get(family)
                        .is_some_and(|unmanaged| unmanaged.contains(&p.pid))
                });
                let has_active_permit = track
                    .current_permit
                    .as_ref()
                    .is_some_and(|p| p.state == ChannelPermitState::Permitted);
                (has_managed_proc || has_active_permit).then(|| family.clone())
            })
            .collect()
    }

    /// Returns whether any supervised family needs an immediate proactive VPN
    /// refresh — either because an async audit is running while the current VPN
    /// observation has limited remaining TTL, or because a verified adoption is
    /// holding in `PendingVerification("vpn_refresh_pending")` waiting for fresh
    /// VPN validity before granting `Permitted`.
    pub fn needs_proactive_vpn_refresh(&self, now: f64) -> bool {
        if !self.config.vpn_expectation.as_ref().is_some_and(|e| e.configured) {
            return false;
        }
        let mut waiting_for_margin = false;
        let mut audit_running = false;
        for track in self.tracks.values() {
            if track.current_permit.as_ref().is_some_and(|p| {
                p.state == ChannelPermitState::PendingVerification
                    && p.reason_code == "vpn_refresh_pending"
            }) {
                waiting_for_margin = true;
            }
            if track.audit_in_flight.is_some() {
                audit_running = true;
            }
        }
        if !waiting_for_margin && !audit_running {
            return false;
        }
        let Some(obs) = self.latest_vpn_observation.as_ref() else {
            return true;
        };
        if !obs.valid_until.is_finite() || !now.is_finite() || obs.source_error.is_some() {
            return true;
        }
        let remaining = obs.valid_until - now;
        if waiting_for_margin {
            return remaining < min_permit_issuance_margin(obs);
        }
        let ttl = (obs.valid_until - obs.observed_at).max(0.0);
        let lead = PROACTIVE_AUDIT_VPN_REFRESH_MARGIN_SECONDS.min(ttl * 0.5);
        remaining < lead
    }

    /// An inline executor response is received after execution, potentially
    /// well after the triggering event. Queued receipts have their own time.
    pub fn set_inline_receipt_clock(&mut self, clock: fn() -> f64) {
        self.inline_receipt_clock = Some(clock);
    }

    fn diagnostic(&self, family: Option<&str>, stage: &str) -> crate::channel_diagnostics::ChannelDiagnostic {
        let track = family.and_then(|f| self.tracks.get(f));
        crate::channel_diagnostics::ChannelDiagnostic {
            component: "channel_supervisor".into(), stage: stage.into(),
            producer_boot_id: Some(self.producer_boot_id.clone()), executor_boot_id: self.expected_executor_boot_id.clone(),
            family: family.map(str::to_owned), session_id: track.and_then(|t| t.session_id.clone()),
            policy_version: Some(self.saved_policy_version.clone()),
            permit_generation: track.map(|t| t.permit_generation), command_seq: track.map(|t| t.command_seq),
            event_seq: Some(self.event_seq), ..Default::default()
        }
    }

    fn record_vpn_observation_failure(&self, previous: Option<VpnMatch>, now: f64) {
        let current = self.compute_vpn_match(now);
        if current == previous { return; }
        if let (Some(logger), Some(VpnMatch::Unknown { reasons })) = (&self.diagnostics, current) {
            for reason in reasons {
                if Self::is_transient_vpn_handshake_reason(&reason) {
                    continue;
                }
                let mut diagnostic = self.diagnostic(None, "vpn_observation_unavailable");
                diagnostic.state = Some("unknown".into());
                diagnostic.reason_code = Some("vpn_observation_unknown".into());
                diagnostic.source_observed_at = self.latest_vpn_observation.as_ref().map(|o| o.observed_at);
                diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(
                    &CoreError::new(&reason, "VPN 采样无法确认")));
                logger.record(diagnostic, now);
            }
        }
    }

    fn is_transient_vpn_handshake_reason(reason: &str) -> bool {
        let code = reason.split(':').next().unwrap_or(reason).trim();
        matches!(
            code,
            "managed_vpn_starting" | "managed_vpn_verifying" | "vpn_mode_switching"
        )
    }

    fn current_fresh_egress_pair(&self, now: f64) -> Option<(String, String)> {
        let mode_str = match self.config.effective_vpn_source_mode() {
            agent_watch_core::vpn_profile::VpnSourceMode::Managed => "managed",
            agent_watch_core::vpn_profile::VpnSourceMode::External => "external",
        };
        let obs = self.latest_vpn_observation.as_ref();
        let obs_epoch_id = crate::egress_watch::format_vpn_epoch_id(obs.map(|o| &o.epoch));
        let obs_node = obs
            .and_then(|o| o.selected_node.known())
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty());
        let active_ctx = self
            .latest_local_guard
            .get("context_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());

        self.latest_live_egress
            .as_ref()
            .filter(|snap| {
                snap.observed_at.is_finite()
                    && snap.observed_at > 0.0
                    && (now - snap.observed_at) <= session::GUARD_EGRESS_TTL
                    && snap.vpn_mode == mode_str
                    && match (&obs_epoch_id, &snap.vpn_epoch_id) {
                        (Some(expected), Some(actual)) => expected == actual,
                        _ => true,
                    }
                    && match (obs_node, snap.selected_node.as_deref()) {
                        (Some(expected), Some(actual)) if !actual.trim().is_empty() => {
                            expected == actual
                        }
                        _ => true,
                    }
            })
            .map(|snap| (snap.ip.clone(), snap.country.clone()))
            .or_else(|| {
                self.latest_egress
                    .values()
                    .filter(|raw| match (active_ctx, raw.get("context_id").and_then(Value::as_str)) {
                        (Some(expected), Some(actual)) if !actual.trim().is_empty() => {
                            expected == actual
                        }
                        _ => true,
                    })
                    .filter_map(|raw| Egress::fresh(raw, now, session::GUARD_EGRESS_TTL))
                    .max_by(|a, b| a.observed_at.total_cmp(&b.observed_at))
                    .map(|e| (e.ip, e.country))
            })
    }

    pub fn latest_live_egress(&self) -> Option<&crate::egress_watch::LiveEgressSnapshot> {
        self.latest_live_egress.as_ref()
    }

    fn record_live_egress_ip_if_changed(&mut self, raw_ip: &str, observed_at: f64) {
        let Some(clean_ip) = agent_watch_core::network::public_unicast(raw_ip) else {
            return;
        };
        let history_path = self.storage.paths.base().join("ip-history.json");
        if self.last_recorded_history_ip.is_none() {
            if let Ok(existing) = self.storage.read_json(&history_path, json!([])) {
                self.last_recorded_history_ip = existing
                    .as_array()
                    .and_then(|arr| arr.last())
                    .and_then(|v| v.get("ip"))
                    .and_then(Value::as_str)
                    .and_then(agent_watch_core::network::public_unicast);
            }
        }
        if self.last_recorded_history_ip.as_deref() == Some(clean_ip.as_str()) {
            return;
        }
        self.last_recorded_history_ip = Some(clean_ip.clone());

        let stamp = if observed_at.is_finite() && observed_at > 0.0 {
            observed_at
        } else {
            crate::native::now()
        };
        let _lock = self.storage.lock("observations", None).ok();
        let current = self.storage.read_json(&history_path, json!([])).unwrap_or_else(|_| json!([]));
        if let Some(updated) = crate::audit_store::merge_ip_history_preserving_active_anchor(
            &current, &clean_ip, stamp, 1.0,
        ) {
            if self.storage.atomic_json(&history_path, &json!(updated)).is_ok() {
                crate::native::notify_channel_update();
            }
        }
    }

    fn sync_live_egress_from_raw(
        &mut self,
        raw: &Value,
        audit_opt: Option<&Value>,
        now: f64,
    ) {
        let candidate = if let Some(families) = raw.get("families").and_then(Value::as_object) {
            families.values().next().unwrap_or(raw)
        } else {
            raw
        };
        let Some(exit) = Egress::parse(candidate, now) else {
            return;
        };
        let prev_same_ip = self
            .latest_live_egress
            .as_ref()
            .filter(|prev| prev.ip == exit.ip);
        let audit_lookup_meta = audit_opt
            .and_then(|a| a.pointer("/display_facts/online/lookup/data"))
            .filter(|v| v.is_object())
            .map(crate::egress_watch::extract_geo_metadata_from_lookup);

        let city = candidate
            .get("city")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| audit_lookup_meta.as_ref().and_then(|m| m.city.clone()))
            .or_else(|| {
                audit_opt
                    .and_then(|a| a.pointer("/display_facts/online/geo/city"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .or_else(|| prev_same_ip.and_then(|p| p.city.clone()));

        let asn = agent_watch_core::slot_passport::normalize_asn(
            candidate.get("asn").and_then(Value::as_str),
        )
        .or_else(|| audit_lookup_meta.as_ref().and_then(|m| m.asn.clone()))
        .or_else(|| {
            agent_watch_core::slot_passport::normalize_asn(
                audit_opt
                    .and_then(|a| a.pointer("/display_facts/online/asn/asn"))
                    .and_then(Value::as_str),
            )
        })
        .or_else(|| prev_same_ip.and_then(|p| p.asn.clone()));

        let is_hosting = candidate.get("is_hosting") == Some(&Value::Bool(true))
            || candidate.get("hosting") == Some(&Value::Bool(true))
            || candidate.get("is_datacenter") == Some(&Value::Bool(true))
            || audit_lookup_meta.as_ref().is_some_and(|m| m.is_hosting)
            || audit_opt
                .and_then(|a| a.pointer("/display_facts/online/geo/hosting"))
                == Some(&Value::Bool(true))
            || audit_opt
                .and_then(|a| a.pointer("/display_facts/online/geo/is_datacenter"))
                == Some(&Value::Bool(true))
            || prev_same_ip.is_some_and(|p| p.is_hosting);

        let vpn_mode = match self.config.effective_vpn_source_mode() {
            agent_watch_core::vpn_profile::VpnSourceMode::Managed => "managed".to_string(),
            agent_watch_core::vpn_profile::VpnSourceMode::External => "external".to_string(),
        };
        let obs = self.latest_vpn_observation.as_ref();
        let selected_node = obs
            .and_then(|o| o.selected_node.known().cloned())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                if self.config.effective_vpn_source_mode()
                    == agent_watch_core::vpn_profile::VpnSourceMode::Managed
                {
                    self.config
                        .managed_vpn
                        .as_ref()
                        .map(|m| m.selected_node_name.clone())
                        .filter(|s| !s.trim().is_empty())
                } else {
                    None
                }
            });
        let proxy_chain = obs
            .and_then(|o| o.proxy_chain.known().cloned())
            .unwrap_or_default();
        let context_id = candidate
            .get("context_id")
            .and_then(Value::as_str)
            .or_else(|| audit_opt.and_then(|a| a.get("context_id").and_then(Value::as_str)))
            .or_else(|| self.latest_local_guard.get("context_id").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let vpn_epoch_id = crate::egress_watch::format_vpn_epoch_id(obs.map(|o| &o.epoch));

        let snap = crate::egress_watch::LiveEgressSnapshot {
            ip: exit.ip.clone(),
            country: exit.country,
            city,
            asn,
            is_hosting,
            observed_at: exit.observed_at,
            vpn_mode,
            selected_node,
            proxy_chain,
            context_id,
            vpn_epoch_id,
        };
        self.record_live_egress_ip_if_changed(&exit.ip, exit.observed_at);
        self.latest_live_egress = Some(snap);
    }

    fn record_session_baseline_geo(
        &mut self,
        session_id: &str,
        baseline_ip: &str,
        audit_opt: Option<&Value>,
        egress_opt: Option<&Value>,
    ) {
        if session_id.trim().is_empty() {
            return;
        }
        let live_match = self
            .latest_live_egress
            .as_ref()
            .filter(|snap| snap.ip == baseline_ip);
        let audit_meta = audit_opt
            .and_then(|a| a.pointer("/display_facts/online/lookup/data"))
            .filter(|v| v.is_object())
            .map(crate::egress_watch::extract_geo_metadata_from_lookup);
        let city = egress_opt
            .and_then(|e| e.get("city").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| audit_meta.as_ref().and_then(|m| m.city.clone()))
            .or_else(|| {
                audit_opt
                    .and_then(|a| a.pointer("/display_facts/online/geo/city"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .or_else(|| live_match.and_then(|l| l.city.clone()));
        let asn = agent_watch_core::slot_passport::normalize_asn(
            egress_opt.and_then(|e| e.get("asn").and_then(Value::as_str)),
        )
        .or_else(|| audit_meta.as_ref().and_then(|m| m.asn.clone()))
        .or_else(|| {
            agent_watch_core::slot_passport::normalize_asn(
                audit_opt
                    .and_then(|a| a.pointer("/display_facts/online/asn/asn"))
                    .and_then(Value::as_str),
            )
        })
        .or_else(|| live_match.and_then(|l| l.asn.clone()));
        if city.is_some() || asn.is_some() {
            self.session_baseline_geo
                .insert(session_id.to_string(), (city, asn));
        }
    }

    fn maybe_emit_vpn_transition_event(&mut self, now: f64) {
        let mode = self.config.effective_vpn_source_mode();
        let mode_str = match mode {
            agent_watch_core::vpn_profile::VpnSourceMode::Managed => "managed",
            agent_watch_core::vpn_profile::VpnSourceMode::External => "external",
        };
        let obs = self.latest_vpn_observation.as_ref();
        let current_node = obs
            .and_then(|o| o.selected_node.known())
            .filter(|n| !n.trim().is_empty())
            .cloned();
        let current_match = self.compute_vpn_match(now);
        let verdict_tag = current_match.as_ref().map(|m| m.reason_code().to_string());
        let expected_node = if mode == agent_watch_core::vpn_profile::VpnSourceMode::Managed {
            self.config
                .managed_vpn
                .as_ref()
                .map(|m| m.selected_node_name.clone())
                .filter(|s| !s.trim().is_empty())
        } else {
            self.config
                .vpn_expectation
                .as_ref()
                .and_then(|e| e.expected_node.clone())
                .filter(|s| !s.trim().is_empty())
        };
        let current_egress = self.current_fresh_egress_pair(now);

        let mode_changed = mode != self.last_audit_vpn_mode;
        let node_changed = current_node.is_some() && current_node != self.last_audit_node;
        let verdict_changed = verdict_tag.is_some() && verdict_tag != self.last_audit_verdict;
        let egress_changed = current_egress.is_some() && current_egress != self.last_audit_egress;

        if !(mode_changed || node_changed || verdict_changed || egress_changed) {
            return;
        }
        // Suppress transient handshake unavailable events while a managed VPN node
        // switch is actively booting (`managed_vpn_starting` / `managed_vpn_verifying`),
        // avoiding redundant `vpn_unavailable -> matched_recovered -> egress_changed` bursts.
        if !mode_changed
            && self
                .latest_vpn_unavailable_reason
                .as_deref()
                .is_some_and(Self::is_transient_vpn_handshake_reason)
        {
            return;
        }
        // Wait until we have at least one verdict/node/egress or an explicit mode switch.
        if !mode_changed && self.last_audit_verdict.is_none() && verdict_tag.is_none() && current_node.is_none() {
            return;
        }

        let transition = if mode_changed {
            "mode_switched"
        } else if node_changed && verdict_tag.as_deref() == Some("vpn_expectation_mismatched") {
            "node_changed"
        } else if verdict_changed && verdict_tag.as_deref() == Some("vpn_expectation_mismatched") {
            "mismatch_blocked"
        } else if verdict_changed && verdict_tag.as_deref() == Some("vpn_expectation_matched") {
            "matched_recovered"
        } else if node_changed {
            "node_changed"
        } else if egress_changed {
            "egress_changed"
        } else {
            "vpn_unavailable"
        };

        let status = match verdict_tag.as_deref() {
            Some("vpn_expectation_matched") => "ok",
            Some("vpn_expectation_mismatched") => "blocked",
            Some(_) => "unknown",
            None => "unknown",
        };
        let gate_action = match verdict_tag.as_deref() {
            Some("vpn_expectation_matched") => Some("permitted".to_string()),
            Some("vpn_expectation_mismatched") => Some("revoked_preserve_process".to_string()),
            Some(_) => Some("held_blocked".to_string()),
            None => None,
        };

        let (prev_ip, prev_cc) = match &self.last_audit_egress {
            Some((ip, cc)) => (Some(ip.clone()), (!cc.is_empty()).then(|| cc.clone())),
            None => (None, None),
        };
        let (curr_ip, curr_cc) = match &current_egress {
            Some((ip, cc)) => (Some(ip.clone()), (!cc.is_empty()).then(|| cc.clone())),
            None => (None, None),
        };

        let mismatch_fields: Vec<String> = match current_match.as_ref() {
            Some(VpnMatch::Mismatched { differences }) => differences
                .iter()
                .take(12)
                .map(|d| {
                    let safe_token = |s: &str| {
                        !s.is_empty()
                            && s.len() <= 24
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    };
                    if matches!(
                        d.field.as_str(),
                        "require_tun"
                            | "require_system_proxy"
                            | "running_mode"
                            | "upstream_protocol"
                            | "proxy_mode"
                    ) && safe_token(&d.expected)
                        && safe_token(&d.observed)
                    {
                        format!("{}({}->{})", d.field, d.expected, d.observed)
                    } else {
                        d.field.clone()
                    }
                })
                .collect(),
            _ => Vec::new(),
        };

        let audit = crate::events::VpnAuditRecord {
            transition: transition.into(),
            vpn_mode: Some(mode_str.into()),
            previous_node: self.last_audit_node.clone(),
            current_node: current_node.clone(),
            expected_node,
            previous_ip: prev_ip,
            current_ip: curr_ip,
            previous_country: prev_cc,
            current_country: curr_cc,
            gate_action,
            mismatch_fields,
        };
        let fields = crate::events::EventFields {
            operation: Some("channel_supervisor".into()),
            action: Some(transition.into()),
            status: Some(status.into()),
            code: verdict_tag.clone(),
            vpn_audit: Some(audit),
            ..Default::default()
        };
        let _ = crate::events::EventStore::new(self.storage.clone())
            .append("vpn-transition", fields, now);

        self.last_audit_vpn_mode = mode;
        if current_node.is_some() {
            self.last_audit_node = current_node;
        }
        if verdict_tag.is_some() {
            self.last_audit_verdict = verdict_tag;
        }
        if current_egress.is_some() {
            self.last_audit_egress = current_egress;
        }
    }

    pub fn publish(&mut self, snapshot: &ChannelMonitorSnapshot) {
        let now = snapshot.captured_at;
        let mut value = json!(snapshot);
        value["executor_boot_id"] = json!(self.expected_executor_boot_id);
        value["producer_identity"] = crate::channel_policy_status::current_producer_identity();
        value["authoritative_permits"] = json!(self.tracks.iter()
            .filter_map(|(family, t)| t.current_permit.as_ref().map(|p| (family, p)))
            .collect::<BTreeMap<_, _>>());
        let mut receipts = BTreeMap::new();
        for (family, track) in &self.tracks {
            let Some(receipt) = track.latest_receipt.as_ref() else { continue; };
            receipts.insert(family, receipt);
            // A receipt refresh is a snapshot update, not a new state event.
            let until = receipt.observed_at + MAX_ENFORCEMENT_RECEIPT_AGE;
            if matches!(track.verdict, Some(ChannelSupervisionVerdict::IsolatedKeepProcess))
                && self.expected_executor_boot_id.as_deref() == Some(receipt.executor_boot_id.as_str())
                && until.is_finite() && now < until
                && receipt.observed_at <= now + CLOCK_ROLLBACK_TOLERANCE_SECONDS
            {
                value["families"][family]["blocked_evidence_valid_until"] = json!(until);
            }
        }
        value["enforcement_receipts"] = json!(receipts);
        value["process_receipts"] = json!(self.tracks.iter()
            .filter_map(|(family, t)| t.latest_process_receipt.as_ref().map(|r| (family, r)))
            .collect::<BTreeMap<_, _>>());
        // Report the execution contract after the supervisor has already issued its commands.
        // This consumes the same verified PF and process receipts as the supervisor, without a probe.
        for (family, track) in &self.tracks {
            if let Some(permit) = track.current_permit.as_ref().filter(|permit| {
                permit.state == ChannelPermitState::Permitted && permit.session_id.is_some()
            }) {
                let mut receipts = Vec::new();
                if !track.inventory_failed && !track.processes.is_empty()
                    && track.session_id == permit.session_id
                    && track.processes.iter().any(|process| permit.members.iter().any(|member| {
                        member.pid == process.pid && member.start_seconds == process.start_seconds
                            && member.start_microseconds == process.start_microseconds
                    }))
                {
                    receipts.push("supervised_instance_observed".into());
                }
                if self.expected_executor_boot_id.is_some() && matches!(evaluate_channel_supervision_with_boot_id(
                    permit, track.latest_receipt.as_ref(), &self.saved_policy_version,
                    self.expected_executor_boot_id.as_deref(), now,
                ), ChannelSupervisionVerdict::ForwardingVerified) {
                    receipts.push("pf_enforcement_receipt".into());
                }
                if let Some(report) = track.latest_runtime_phase_report.as_ref() {
                    for task_receipt in &report.task_receipts {
                        for sr in &task_receipt.service_receipts {
                            if !receipts.contains(sr) {
                                receipts.push(sr.clone());
                            }
                        }
                    }
                }
                let canonical_agent_id = if family == "openai" { "chatgpt" } else { family.as_str() };
                let plan = agent_watch_core::scheduler::build_phase_execution_plan(
                    self.runtime_assembly.catalog(), &self.config, canonical_agent_id,
                    None, agent_watch_core::microkernel_catalog::LifecyclePhase::Runtime,
                    &format!("{}:{}", track.permit_generation, track.command_seq),
                    agent_watch_core::scheduler::PhasePurpose::RuntimeSupervision.as_str(),
                );
                if let (Ok(plan), Some(state)) = (plan, value["families"].get_mut(family)) {
                    let has_required = plan.tasks.iter().any(|task| !task.required_receipts.is_empty());
                    let all_receipts_ok = has_required
                        && track.latest_runtime_phase_error.is_none()
                        && agent_watch_core::scheduler::verify_all_plan_service_receipts(&plan, &receipts).is_ok();
                    let missing: Vec<String> = plan
                        .tasks
                        .iter()
                        .flat_map(|t| t.required_receipts.iter())
                        .filter(|req| !receipts.contains(req))
                        .cloned()
                        .collect();
                    state["runtime_execution"] = json!({
                        "receipts": receipts,
                        "missing_receipts": missing,
                        "scheduled_features": plan.tasks.iter().map(|t| &t.feature_id).collect::<Vec<_>>(),
                        "executed_task_count": track.latest_runtime_phase_report.as_ref().map(|r| r.executed_task_count()).unwrap_or(0),
                        "phase_error": track.latest_runtime_phase_error.as_ref().map(|e| &e.code),
                        "status": if all_receipts_ok { "verified" } else { "pending_verification" },
                    });
                }
            }
            if let Some(state) = value["families"].get_mut(family) {
                if let Some(rec_report) = track.latest_recovery_phase_report.as_ref() {
                    let mut rec_receipts: Vec<String> = Vec::new();
                    for tr in &rec_report.task_receipts {
                        for sr in &tr.service_receipts {
                            if !rec_receipts.contains(sr) {
                                rec_receipts.push(sr.clone());
                            }
                        }
                    }
                    state["recovery_execution"] = json!({
                        "receipts": rec_receipts,
                        "scheduled_features": rec_report.task_receipts.iter().map(|t| &t.feature_id).collect::<Vec<_>>(),
                        "executed_task_count": rec_report.executed_task_count(),
                        "phase_error": track.latest_recovery_phase_error.as_ref().map(|e| &e.code),
                        "status": if track.latest_recovery_phase_error.is_none() { "verified" } else { "failed" },
                    });
                } else if let Some(rec_err) = track.latest_recovery_phase_error.as_ref() {
                    state["recovery_execution"] = json!({
                        "receipts": Vec::<String>::new(),
                        "phase_error": &rec_err.code,
                        "status": "failed",
                    });
                }
                if !track.isolated_instance_dispositions.is_empty() {
                    state["isolated_instance_dispositions"] =
                        json!(track.isolated_instance_dispositions);
                }
            }
            let Some(permit) = track.current_permit.as_ref().filter(|permit| permit.state == ChannelPermitState::Revoked) else { continue; };
            let canonical_agent_id = if family == "openai" { "chatgpt" } else { family.as_str() };
            let plan = agent_watch_core::scheduler::build_phase_execution_plan(
                self.runtime_assembly.catalog(), &self.config, canonical_agent_id, None, agent_watch_core::microkernel_catalog::LifecyclePhase::Anomaly,
                &format!("{}:{}", track.permit_generation, track.command_seq),
                agent_watch_core::scheduler::PhasePurpose::AnomalyResponse.as_str(),
            );
            let Ok(plan) = plan else { continue; };
            if !plan.tasks.iter().any(|task| !task.required_receipts.is_empty())
                && track.latest_anomaly_phase_report.is_none()
                && track.latest_anomaly_phase_error.is_none()
            {
                continue;
            }
            let mut receipts = Vec::new();
            if matches!(evaluate_channel_supervision_with_boot_id(permit, track.latest_receipt.as_ref(),
                &self.saved_policy_version, self.expected_executor_boot_id.as_deref(), now),
                ChannelSupervisionVerdict::IsolatedKeepProcess) && self.expected_executor_boot_id.is_some()
            {
                receipts.push("pf_cutoff_receipt".into());
            }
            if track.latest_process_receipt.as_ref().is_some_and(|receipt| {
                matches!(receipt.process_execution_state.as_str(), "confirmed" | "already_exited")
                    && (0.0..=crate::process_disposition::RECEIPT_TTL).contains(&(now - receipt.observed_at))
                    && receipt.authority.as_ref().is_some_and(|intent| {
                        Some(intent.session_id.as_str()) == track.session_id.as_deref()
                            && Some(intent.executor_boot_id.as_str()) == self.expected_executor_boot_id.as_deref()
                            && intent.policy_version == self.saved_policy_version
                            && intent.permit_generation == track.permit_generation && intent.command_seq == track.command_seq
                    })
            }) {
                receipts.push("process_disposition_receipt".into());
            }
            if let Some(report) = track.latest_anomaly_phase_report.as_ref() {
                for task_receipt in &report.task_receipts {
                    for sr in &task_receipt.service_receipts {
                        if !receipts.contains(sr) {
                            receipts.push(sr.clone());
                        }
                    }
                }
            }
            let verified = agent_watch_core::scheduler::verify_all_plan_service_receipts(&plan, &receipts);
            let missing: Vec<String> = plan
                .tasks
                .iter()
                .flat_map(|t| t.required_receipts.iter())
                .filter(|req| !receipts.contains(req))
                .cloned()
                .collect();
            if let Some(state) = value["families"].get_mut(family) {
                state["anomaly_execution"] = json!({
                    "receipts": receipts,
                    "missing_receipts": missing,
                    "scheduled_features": plan.tasks.iter().map(|t| &t.feature_id).collect::<Vec<_>>(),
                    "executed_task_count": track.latest_anomaly_phase_report.as_ref().map(|r| r.executed_task_count()).unwrap_or(0),
                    "phase_error": track.latest_anomaly_phase_error.as_ref().map(|e| &e.code),
                    "status": if verified.is_ok() && track.latest_anomaly_phase_error.is_none() { "verified" } else { "pending_verification" },
                });
            }
        }
        value["egress"] = json!(self.latest_egress.iter().filter_map(|(family, raw)|
            Egress::fresh(raw, now, session::GUARD_EGRESS_TTL).map(|egress| (family, egress)))
            .collect::<BTreeMap<_, _>>());
        value["live_egress"] = json!(self.latest_live_egress);
        value["vpn_supervision"] = json!({
            "captured_at": now,
            "network_backend": self.config.effective_network_backend(),
            "requires_migration": self.config.requires_backend_migration_setup(),
            "expectation": self.config.vpn_expectation,
            "observation": self.latest_vpn_observation,
            "unavailable_reason": self.latest_vpn_unavailable_reason,
            "vpn_match": self.compute_vpn_match(now),
        });
        let needs_history = self.written_history_seq != Some(self.event_seq);
        if needs_history {
            match crate::channel_history::write(&self.storage, &value, &self.persisted_events) {
                Ok(()) => self.written_history_seq = Some(self.event_seq),
                Err(error) => if let Some(logger) = &self.diagnostics {
                    logger.persistence_failed(self.diagnostic(None, "persist_channel_history"), &error, now);
                },
            }
        }
        value["event_history"] = json!(if self.written_history_seq == Some(self.event_seq) { "separate" } else { "unavailable" });
        // Compare only after deriving all expiry and identity-sensitive fields
        // at delivery time. These three timestamps merely label the projection.
        let mut content = value.clone();
        content["captured_at"] = Value::Null;
        content["vpn_supervision"]["captured_at"] = Value::Null;
        if content["live_egress"].is_object() {
            content["live_egress"]["observed_at"] = Value::Null;
        }
        if let Some(families) = content["families"].as_object_mut() {
            for state in families.values_mut() { state["updated_at"] = Value::Null; }
        }
        let coalesce_window = self
            .published_frame_at
            .is_some_and(|at| now >= at && (now - at) < MAX_ENFORCEMENT_RECEIPT_AGE / 3.0);
        let unchanged = if let Some(prev) = self.published_frame.as_ref() {
            if coalesce_window {
                let mut cur_masked = content.clone();
                let mut prev_masked = prev.clone();
                mask_volatile_frame_timestamps(&mut cur_masked);
                mask_volatile_frame_timestamps(&mut prev_masked);
                cur_masked == prev_masked
            } else {
                prev == &content
            }
        } else {
            false
        };
        if unchanged { return; }
        // The only published authority frame. A failed write never rolls back
        // a command that already took effect in the executor.
        if let Err(error) = self.storage.atomic_json(&self.storage.paths.watch().join(crate::channel_policy_status::FRAME_PATH), &value) {
            if let Some(logger) = &self.diagnostics {
                logger.persistence_failed(self.diagnostic(None, "persist_supervision"), &error, now);
            }
        } else {
            self.published_frame = Some(content);
            self.published_frame_at = Some(now);
            crate::native::notify_channel_update();
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn family_adopts_external_desktop(&self, family: &str) -> bool {
        self.config.auto_adopt_desktop_for_family(family)
            && self.config.effective_vpn_source_mode()
                == agent_watch_core::vpn_profile::VpnSourceMode::External
    }

    pub fn config_blocking_reason(&self) -> Option<&str> {
        self.config_blocking_reason.as_deref()
    }

    pub fn set_config_blocking_reason(
        &mut self,
        reason: Option<String>,
        now: f64,
    ) -> Result<()> {
        if self.config_blocking_reason != reason {
            self.config_blocking_reason = reason;
            let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
            for family in family_ids {
                self.evaluate_family(&family, now)?;
            }
        }
        Ok(())
    }

    pub fn saved_policy_version(&self) -> &PolicyVersion {
        &self.saved_policy_version
    }

    pub fn upstream_endpoint(&self) -> &str {
        &self.upstream_endpoint
    }

    pub fn latest_vpn_observation(&self) -> Option<&VpnObservation> {
        self.latest_vpn_observation.as_ref()
    }

    pub fn latest_vpn_match(&self) -> Option<&VpnMatch> {
        self.latest_vpn_match.as_ref()
    }

    pub fn set_family_unmanaged_pids(&mut self, family: &str, pids: Vec<u32>, now: f64) {
        self.unmanaged_member_pids.insert(family.to_string(), pids);
        self.refresh_verdict_and_emit(family, now);
    }

    pub fn set_family_coverage_scope(
        &mut self,
        family: &str,
        scope: Option<BackendCoverageScope>,
        now: f64,
    ) {
        if let Some(scope) = scope {
            self.coverage_scopes.insert(family.to_string(), scope);
        } else {
            self.coverage_scopes.remove(family);
        }
        self.refresh_verdict_and_emit(family, now);
    }

    /// Handshakes or updates the expected executor `boot_id`. When an executor
    /// restarts with a new `boot_id`, all tracks advance `permit_generation`
    /// and invalidate prior receipts so pre-restart receipts or reused sequence
    /// numbers cannot impersonate valid state.
    pub fn register_executor_handshake(&mut self, boot_id: impl Into<String>, now: f64) {
        let boot_id = boot_id.into();
        let changed = self.expected_executor_boot_id.as_deref() != Some(boot_id.as_str());
        self.expected_executor_boot_id = Some(boot_id);
        if changed {
            let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
            for family in family_ids {
                if let Some(track) = self.tracks.get_mut(&family) {
                    track.permit_generation = track.permit_generation.saturating_add(1);
                    track.latest_receipt = None;
                    track.revoked_only_by_inventory = false;
                    track.end_process_authority();
                    track.policy_sync_state = PolicySyncState::PendingApply;
                }
                self.refresh_verdict_and_emit(&family, now);
            }
        }
    }

    pub fn expected_executor_boot_id(&self) -> Option<&str> {
        self.expected_executor_boot_id.as_deref()
    }

    pub fn install_process_disposition_dispatcher(&mut self, dispatcher: crate::process_disposition::ProcessDispositionDispatcher) {
        self.process_dispatcher = Some(dispatcher);
    }

    fn cancel_process_intent(&mut self, family: &str, now: f64) {
        if let Some(track) = self.tracks.get_mut(family) {
            let changed = track.end_process_authority();
            if changed { self.refresh_verdict_and_emit(family, now); }
        }
    }

    fn update_process_intent(&mut self, family: &str, session: Option<&session::Session>, risk: Option<&str>,
        evidence_deadline: f64, may_reset_episode: bool, now: f64) {
        self.update_process_intent_with_scope(
            family,
            session,
            risk,
            evidence_deadline,
            may_reset_episode,
            false,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn update_process_intent_with_scope(&mut self, family: &str, session: Option<&session::Session>, risk: Option<&str>,
        evidence_deadline: f64, may_reset_episode: bool, unprotected_only: bool, now: f64) {
        use crate::process_disposition::{
            ProcessDispositionJob, ProcessIntentFence, INTENT_TTL, MAX_TARGETS, RECEIPT_TTL,
            RESULT_COMPLETION_GRACE,
        };
        let unprotected_scope = unprotected_only.then(|| {
            self.coverage_scopes.get(family).map(|scope| {
                (
                    scope.protected_pids.iter().copied().collect::<std::collections::BTreeSet<u32>>(),
                    scope.unprotected_pids.iter().copied().collect::<std::collections::BTreeSet<u32>>(),
                )
            })
        });
        let Some(track) = self.tracks.get_mut(family) else { return; };
        let (Some(session), Some(risk)) = (session, risk) else {
            track.end_process_authority();
            if may_reset_episode { track.process_episode = None; }
            return;
        };
        let Some(provider) = PolicyCatalog::family(family).and_then(|spec| spec.providers.first().copied()) else { return; };
        let (Some(dispatcher), Some(executor), Some(permit)) = (
            self.process_dispatcher.as_ref(), self.expected_executor_boot_id.as_ref(), track.current_permit.as_ref(),
        ) else { return; };
        let action = if unprotected_only && risk == "vpn_expectation_mismatched" {
            self.config.close_action("egress_ip_changed", provider)
        } else {
            self.config.close_action(risk, provider)
        };
        let pf_keep_windows_verified = self.config.effective_network_backend().is_pf_kernel()
            && self.config.effective_pf_keep_windows_on_cutoff()
            && track.latest_receipt.as_ref().is_some_and(|r| {
                r.backend == NetworkBackendKind::PfKernel
                    && r.interception_active
                    && r.direct_fallback_blocked
                    && matches!(
                        r.enforcement_state,
                        ChannelEnforcementState::Blocked | ChannelEnforcementState::Disconnecting
                    )
                    && r.new_connections_blocked
                    && r.active_flows_closed
            });
        if !self.config.enabled || !self.config.guard_enabled || self.config_blocking_reason.is_some()
            || pf_keep_windows_verified
            || !matches!(action.as_str(), "close" | "force")
            || permit.state != ChannelPermitState::Revoked || permit.session_id.as_deref() != Some(session.session_id.as_str())
            || permit.policy_version != self.saved_policy_version || permit.permit_generation != track.permit_generation
            || permit.command_seq != track.command_seq || executor.is_empty()
            || !matches!(session.state, Phase::Active | Phase::Locked) || !now.is_finite()
            || self.latest_environment_at.is_none_or(|at| at > now) || now >= evidence_deadline
        { self.cancel_process_intent(family, now); return; }
        let episode = (session.session_id.clone(), risk.to_owned());
        if track.process_episode.as_ref() == Some(&episode) { return; }
        track.pending_process_results.retain(|_, (expires, fence)|
            now <= *expires && fence.may_deliver_result());
        if track.pending_process_results.len() >= MAX_PROCESS_BATCH_RECORDS { return; }
        let scoped = match SessionStore::channel_processes(session) {
            Ok(Some(tokens)) => tokens,
            Ok(None) => {
                let Ok(desktops) = session.desktop_members() else { return; };
                track
                    .processes
                    .iter()
                    .filter(|token| {
                        desktops.iter().any(|desktop| {
                            desktop.pid == token.pid
                                && desktop.start_seconds == token.start_seconds
                                && desktop.start_microseconds == token.start_microseconds
                        })
                    })
                    .cloned()
                    .collect()
            }
            Err(_) => return,
        };
        let mut target_identities = Vec::new();
        let mut target_executables = BTreeMap::new();
        let target_instances = BTreeMap::new();
        let mut targets: Vec<_> = scoped
            .iter()
            .filter(|token| {
                track
                    .processes
                    .iter()
                    .any(|live| live.same_verified_kernel_identity(token))
            })
            .collect();
        targets.sort_by_key(|token| (if action == "force" {
            token.role != agent_watch_core::processes::ProcessRole::Child
        } else { token.role == agent_watch_core::processes::ProcessRole::Child }, token.pid));
        for token in targets {
            if !token.has_verified_audit_token() || target_executables.contains_key(&token.pid) { continue; }
            if let Some(ref maybe_scope) = unprotected_scope {
                let Some((ref protected_pids, ref unprotected_pids)) = maybe_scope else {
                    continue;
                };
                if protected_pids.contains(&token.pid) || !unprotected_pids.contains(&token.pid) {
                    continue;
                }
            }
            let Some(actual) = agent_watch_system::inspect_process_identity(token.pid) else { continue; };
            if actual.uid != agent_watch_system::effective_uid()
                || !token.matches_process(actual.pid, actual.uid, actual.start_seconds, actual.start_microseconds, Some(&actual.audit_token))
            {
                continue;
            }
            target_executables.insert(token.pid, actual.executable_path);
            target_identities.push(token.clone());
        }
        if target_identities.is_empty() || target_identities.len() > MAX_TARGETS { return; }
        let valid_until = (now + INTENT_TTL).min(evidence_deadline);
        let intent = ProcessDispositionIntent {
            intent_id: uuid::Uuid::new_v4().to_string(), family: family.into(), risk_code: risk.into(), action,
            instance_id: None, session_id: session.session_id.clone(), policy_version: self.saved_policy_version.clone(),
            producer_boot_id: self.producer_boot_id.clone(), executor_boot_id: executor.clone(),
            permit_generation: track.permit_generation, command_seq: track.command_seq, target_identities, target_executables, target_instances,
            created_at: now, valid_until,
        };
        track.end_process_authority();
        let fence = ProcessIntentFence::default();
        if !fence.install(intent.clone()) { return; }
        let intent_id = intent.intent_id.clone();
        let job = ProcessDispositionJob { intent, fence: fence.clone(),
            deadline: Instant::now() + Duration::from_secs_f64(valid_until - now) };
        if dispatcher.submit(job) {
            track.pending_process_results.insert(intent_id, (valid_until + RESULT_COMPLETION_GRACE + RECEIPT_TTL, fence.clone()));
            track.process_fence = Some(fence);
            track.process_episode = Some(episode);
            self.refresh_verdict_and_emit(family, now);
        }
    }

    pub fn compute_policy_version(config: &Config) -> Result<PolicyVersion> {
        let val = config.value()?;
        Ok(PolicyVersion {
            policy_digest: policy_digest(&val)?,
            guard_policy_digest: guard_policy_digest(config)?,
        })
    }

    /// Spawns an independent background worker that executes slow `full_audit()`
    /// requests without blocking the main supervision event loop.
    ///
    /// Uses an isolated per-request runner and timeout monitor so `timeout_seconds`
    /// takes effect immediately even if `run_audit` is stuck in-flight,
    /// emitting `AsyncAuditOutcome::TimedOut`, clearing `audit_in_flight`, and
    /// never wedging the worker or blocking subsequent retries.
    pub fn spawn_async_audit_worker<F>(
        stop: Arc<AtomicBool>,
        event_tx: Sender<SupervisionEvent>,
        run_audit: F,
    ) -> Result<(AuditRequestSender, AuditWorker)>
    where
        F: Fn(&AsyncAuditRequest) -> Result<(Value, Value, f64)> + Send + Sync + 'static,
    {
        let (req_tx, req_rx): (Sender<AsyncAuditRequest>, Receiver<AsyncAuditRequest>) =
            mpsc::channel();
        let run_audit = Arc::new(run_audit);
        let handle = thread::Builder::new()
            .name("channel-async-audit-worker".into())
            .spawn(move || {
                let mut retiring: Option<(thread::JoinHandle<()>, mpsc::Receiver<_>)> = None;
                while !stop.load(Ordering::Acquire) {
                    let req = match req_rx.try_recv() {
                        Ok(req) => req,
                        Err(mpsc::TryRecvError::Empty) => { thread::park(); continue; }
                        Err(mpsc::TryRecvError::Disconnected) => break,
                    };
                    if stop.load(Ordering::Acquire) { break; }
                    if req.is_cancelled() { continue; }
                    // The previous runner may have finished (or be finishing its
                    // millisecond SIGKILL reap) when the next request arrives.
                    if retiring.as_ref().is_some_and(|(_, result)| {
                        !matches!(
                            result.recv_timeout(std::time::Duration::from_millis(25)),
                            Err(mpsc::RecvTimeoutError::Timeout)
                        )
                    }) {
                        let (handle, _) = retiring.take().unwrap();
                        let _ = handle.join();
                    }
                    let send = |outcome, completed_at| {
                        let _ = event_tx.send(SupervisionEvent::AsyncAuditCompleted {
                            request_id: req.request_id, family: req.family.clone(), session_id: req.session_id.clone(),
                            policy_version: req.policy_version.clone(), requested_at: req.requested_at, outcome, completed_at,
                        });
                    };
                    // Never accumulate abandoned runners. The production runner
                    // cancels and reaps its subprocess group before returning.
                    if retiring.is_some() {
                        send(AsyncAuditOutcome::Failed { code: "audit_cleanup_pending".into(),
                            detail: "前次审计尚未回收，保持断流".into() }, crate::native::now());
                        continue;
                    }
                    let runner = Arc::clone(&run_audit);
                    let (result_tx, result_rx) = mpsc::channel();
                    let cancellation = req.cancellation.clone().unwrap_or_default();
                    cancellation.watch_worker();
                    let mut req_clone = req.clone();
                    req_clone.cancellation = Some(cancellation.clone());
                    let started = std::time::Instant::now();
                    let timeout = std::time::Duration::from_secs_f64(
                        if req.timeout_seconds.is_finite() && req.timeout_seconds > 0.0 { req.timeout_seconds } else { 30.0 });
                    let owner = thread::current();
                    let runner_thread = match thread::Builder::new().name("channel-audit-runner".into()).spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runner(&req_clone)));
                        if let Ok(outcome) = result { let _ = result_tx.send(outcome); }
                        drop(result_tx);
                        owner.unpark();
                    }) {
                        Ok(handle) => handle,
                        Err(_) => { send(AsyncAuditOutcome::Failed { code: "audit_runner_start_failed".into(),
                            detail: "审计工作线程启动失败".into() }, crate::native::now()); continue; }
                    };
                    let mut completed = false;
                    loop {
                        if stop.load(Ordering::Acquire) || cancellation.is_cancelled() || started.elapsed() >= timeout {
                            let was_cancelled = cancellation.is_cancelled();
                            cancellation.cancel();
                            if !stop.load(Ordering::Acquire) && !was_cancelled {
                                send(AsyncAuditOutcome::TimedOut { elapsed_seconds: started.elapsed().as_secs_f64() }, crate::native::now());
                            }
                            break;
                        }
                        match result_rx.try_recv() {
                            Ok(Ok((audit, egress, completed_at))) => {
                                completed = true;
                                if completed_at - req.requested_at >= req.timeout_seconds {
                                    send(AsyncAuditOutcome::TimedOut { elapsed_seconds: (completed_at - req.requested_at).max(0.0) }, completed_at);
                                } else { send(AsyncAuditOutcome::Succeeded { audit, egress }, completed_at); }
                                break;
                            }
                            Ok(Err(err)) => {
                                completed = true;
                                let outcome = if err.code == "audit_cancelled" {
                                    AsyncAuditOutcome::TimedOut { elapsed_seconds: started.elapsed().as_secs_f64() }
                                } else { AsyncAuditOutcome::Failed { code: err.code, detail: err.message } };
                                send(outcome, crate::native::now());
                                break;
                            }
                            Err(mpsc::TryRecvError::Empty) => thread::park_timeout(timeout.saturating_sub(started.elapsed())),
                            Err(mpsc::TryRecvError::Disconnected) => {
                                send(AsyncAuditOutcome::Failed { code: "audit_runner_disconnected".into(), detail: "审计工作线程异常结束".into() }, crate::native::now());
                                break;
                            }
                        }
                    }
                    if completed || runner_thread.is_finished() { let _ = runner_thread.join(); }
                    else { retiring = Some((runner_thread, result_rx)); }
                }
                if let Some((handle, result)) = retiring {
                    if !matches!(result.recv_timeout(Duration::from_secs(1)), Err(mpsc::RecvTimeoutError::Timeout)) {
                        let _ = handle.join();
                    }
                }
            })
            .map_err(|_| CoreError::new("async_audit_worker_failed", "异步审计工作线程无法启动"))?;
        Ok((AuditRequestSender { sender: Some(req_tx), worker: Some(handle.thread().clone()) }, AuditWorker { handle }))
    }

    pub fn snapshot(&self, now: f64) -> ChannelMonitorSnapshot {
        let mut families = BTreeMap::new();
        for (family, track) in &self.tracks {
            families.insert(family.clone(), self.build_family_monitor_state(family, track, now));
        }
        ChannelMonitorSnapshot {
            producer_boot_id: self.producer_boot_id.clone(),
            snapshot_seq: self.event_seq,
            captured_at: now,
            saved_policy_version: self.saved_policy_version.clone(),
            families,
        }
    }

    pub fn authoritative_state_for_family(
        &self,
        family: &str,
    ) -> Option<(PolicyVersion, u64, u64, Option<ChannelPermitState>)> {
        self.tracks.get(family).map(|t| {
            (
                self.saved_policy_version.clone(),
                t.command_seq,
                t.permit_generation,
                t.current_permit.as_ref().map(|p| p.state),
            )
        })
    }

    pub fn handle_event(&mut self, event: SupervisionEvent) -> Result<ChannelMonitorSnapshot> {
        self.handle_event_with_delivery_time(event, None)
    }

    /// Queued events keep their original evidence and expiry. Use one
    /// receiver clock for checks and commands caused by their delivery.
    pub fn handle_queued_event(
        &mut self, event: SupervisionEvent, delivered_at: f64,
    ) -> Result<ChannelMonitorSnapshot> {
        self.handle_event_with_delivery_time(event, Some(delivered_at))
    }

    fn handle_event_with_delivery_time(
        &mut self, event: SupervisionEvent, delivered_at: Option<f64>,
    ) -> Result<ChannelMonitorSnapshot> {
        let source_at = match &event {
            SupervisionEvent::EnvironmentUpdated { observed_at, .. }
            | SupervisionEvent::LiveEgressUpdated { observed_at, .. }
            | SupervisionEvent::LiveEgressCleared { observed_at, .. }
            | SupervisionEvent::VpnObservationUpdated { observed_at, .. }
            | SupervisionEvent::VpnObservationUnavailable { observed_at, .. }
            | SupervisionEvent::ProcessInventoryUpdated { observed_at, .. }
            | SupervisionEvent::ProcessInventoryUnavailable { observed_at, .. }
            | SupervisionEvent::PolicyUpdated { observed_at, .. }
            | SupervisionEvent::NetworkContextChanged { observed_at, .. }
            | SupervisionEvent::ExecutorRestarted { observed_at, .. }
            | SupervisionEvent::LeaseExpired { observed_at, .. }
            | SupervisionEvent::ScopedFactsUpdated { observed_at, .. } => *observed_at,
            SupervisionEvent::EnforcementReceiptArrived { received_at, .. }
            | SupervisionEvent::ProcessReceiptArrived { received_at, .. } => *received_at,
            SupervisionEvent::AsyncAuditCompleted { completed_at, .. } => *completed_at,
        };
        let now = delivered_at.unwrap_or(source_at);
        let mut publish = !matches!(&event, SupervisionEvent::LeaseExpired { .. }
            | SupervisionEvent::EnforcementReceiptArrived { .. } | SupervisionEvent::ProcessReceiptArrived { .. });

        match event {
            SupervisionEvent::VpnObservationUpdated { observation, .. } => {
                if !observation.epoch.is_valid() || observation.sample_seq == 0 {
                    return Ok(self.snapshot(now));
                }
                if let Some(prev) = self.latest_vpn_observation.as_ref() {
                    if prev.epoch.observer_boot_id != observation.epoch.observer_boot_id {
                        return Ok(self.snapshot(now));
                    }
                    if observation.sample_seq <= prev.sample_seq
                        || observation.epoch.change_generation < prev.epoch.change_generation
                    {
                        return Ok(self.snapshot(now));
                    }
                }
                let previous_match = self.compute_vpn_match(now);
                let epoch_changed = match self.latest_vpn_observation.as_ref() {
                    Some(prev) => {
                        prev.epoch != observation.epoch
                            || prev.source_revision != observation.source_revision
                            || !prev.is_fresh(observation.sample_started_at)
                    }
                    None => self.latest_vpn_unavailable_reason.is_some(),
                };
                let matched_now = self
                    .effective_vpn_expectation_for(Some(&observation))
                    .as_ref()
                    .is_some_and(|exp| compare_vpn(exp, &observation, now).is_matched());
                if matched_now {
                    if let Some(ep) = observation
                        .upstream_endpoint
                        .as_ref()
                        .filter(|ep| !ep.trim().is_empty())
                    {
                        self.upstream_endpoint = ep.clone();
                    }
                }
                let obs_node_changed = self
                    .latest_vpn_observation
                    .as_ref()
                    .and_then(|o| o.selected_node.known())
                    != observation.selected_node.known();
                if epoch_changed || obs_node_changed {
                    self.latest_egress.clear();
                    self.latest_live_egress = None;
                }
                if (matched_now || epoch_changed)
                    && self
                        .latest_local_guard_at
                        .is_none_or(|at| at < observation.observed_at)
                    && (self.latest_local_guard["proxy"] == "fail"
                        || self.latest_local_guard["tun"] == "fail")
                {
                    self.latest_local_guard = Value::Null;
                    self.latest_local_guard_at = None;
                }
                self.latest_vpn_observation = Some(observation);
                self.latest_vpn_unavailable_reason = None;
                self.record_vpn_observation_failure(previous_match, now);
                self.maybe_emit_vpn_transition_event(now);
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                for family in family_ids {
                    if let Some(track) = self.tracks.get_mut(&family) {
                        if epoch_changed || obs_node_changed {
                            track.clear_transient_egress_failures();
                            track.revoked_only_by_inventory = false;
                        }
                        if epoch_changed {
                            track.cancel_audit();
                            track.audit_retry_count = 0;
                            track.audit_retry_not_before = None;
                            track.audit_last_failure_code = None;
                            track.consecutive_local_guard_unknown = 0;
                            track.evidence_invalidated_at = Some(now);
                        }
                    }
                    self.evaluate_family(&family, now)?;
                }
            }
            SupervisionEvent::VpnObservationUnavailable { reason, .. } => {
                let previous_match = self.compute_vpn_match(now);
                let newly_unavailable = self.latest_vpn_observation.take().is_some()
                    || self.latest_vpn_unavailable_reason.is_none();
                if newly_unavailable {
                    self.latest_egress.clear();
                    self.latest_live_egress = None;
                }
                self.latest_vpn_unavailable_reason = Some(reason);
                self.record_vpn_observation_failure(previous_match, now);
                self.maybe_emit_vpn_transition_event(now);
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                for family in family_ids {
                    if let Some(track) = self.tracks.get_mut(&family) {
                        track.cancel_audit();
                        if newly_unavailable {
                            track.clear_transient_egress_failures();
                            track.revoked_only_by_inventory = false;
                            track.evidence_invalidated_at = Some(now);
                        }
                    }
                    self.evaluate_family(&family, now)?;
                }
            }
            SupervisionEvent::NetworkContextChanged { context_id, .. } => {
                self.latest_egress.clear();
                self.latest_live_egress = None;
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                for family in family_ids {
                    if let Some(track) = self.tracks.get_mut(&family) {
                        track.end_process_authority();
                        track.permit_generation = track.permit_generation.saturating_add(1);
                        track.revoked_at = Some(now);
                        track.evidence_invalidated_at = Some(source_at);
                        track.cancel_audit();
                        track.audit_retry_count = 0;
                        track.audit_retry_not_before = None;
                        track.audit_last_failure_code = None;
                        track.consecutive_local_guard_unknown = 0;
                        track.clear_transient_egress_failures();
                        track.revoked_only_by_inventory = false;
                        if let Some(permit) = track.current_permit.as_mut() {
                            permit.state = ChannelPermitState::Revoked;
                            permit.reason_code = "network_context_changed".into();
                            permit.context_id = Some(context_id.clone());
                        }
                    }
                    self.evaluate_family(&family, now)?;
                }
            }
            SupervisionEvent::ExecutorRestarted { new_boot_id, .. } => {
                self.register_executor_handshake(new_boot_id, now);
            }
            SupervisionEvent::EnvironmentUpdated {
                egress,
                local_guard,
                ..
            } => {
                let tun_required_by_guard = if self.config.effective_vpn_source_mode()
                    == agent_watch_core::vpn_profile::VpnSourceMode::Managed
                {
                    self.config.managed_relays_via_host_vpn()
                } else {
                    match self.config.vpn_expectation.as_ref() {
                        Some(exp) if exp.configured => exp.require_tun == Some(true),
                        _ => true,
                    }
                };
                let local_guard_ok = local_guard["proxy"] == "ok"
                    && (!tun_required_by_guard || local_guard["tun"] == "ok");
                let local_guard_fail = local_guard["proxy"] == "fail"
                    || (tun_required_by_guard && local_guard["tun"] == "fail");
                let local_guard_ctx = local_guard["context_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let vpn_matched_now = self
                    .compute_vpn_match(now)
                    .is_none_or(|vm| vm.is_matched());
                let measured_family = egress["family"].as_str().unwrap_or("*").to_owned();
                if measured_family == "*" {
                    self.sync_live_egress_from_raw(&egress, None, now);
                }
                if let Some(families) = egress["families"].as_object() {
                    for (family, evidence) in families {
                        if PolicyCatalog::family(family).is_some() {
                            self.update_family_egress(
                                family,
                                evidence.clone(),
                                local_guard_fail,
                                vpn_matched_now,
                                local_guard_ctx.as_deref(),
                                now,
                            );
                        }
                    }
                } else if measured_family == "*" {
                    let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                    for family in family_ids {
                        self.update_family_egress(
                            &family,
                            egress.clone(),
                            local_guard_fail,
                            vpn_matched_now,
                            local_guard_ctx.as_deref(),
                            now,
                        );
                    }
                } else {
                    self.update_family_egress(
                        &measured_family,
                        egress,
                        local_guard_fail,
                        vpn_matched_now,
                        local_guard_ctx.as_deref(),
                        now,
                    );
                }
                self.latest_local_guard = local_guard;
                self.latest_local_guard_at = Some(source_at);
                self.latest_environment_at = Some(source_at);
                self.maybe_emit_vpn_transition_event(now);
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                for family in family_ids {
                    if let Some(track) = self.tracks.get_mut(&family) {
                        if local_guard_ok || local_guard_fail {
                            track.consecutive_local_guard_unknown = 0;
                        } else {
                            track.consecutive_local_guard_unknown =
                                track.consecutive_local_guard_unknown.saturating_add(1);
                        }
                    }
                    self.evaluate_family(&family, now)?;
                }
            }
            SupervisionEvent::LiveEgressUpdated { snapshot, .. } => {
                self.record_live_egress_ip_if_changed(&snapshot.ip, snapshot.observed_at.max(now));
                self.latest_live_egress = Some(snapshot);
                self.latest_environment_at = Some(source_at);
                self.maybe_emit_vpn_transition_event(now);
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                for family in family_ids {
                    self.evaluate_family(&family, now)?;
                }
            }
            SupervisionEvent::LiveEgressCleared { .. } => {
                if self.latest_live_egress.take().is_some() {
                    self.latest_environment_at = Some(source_at);
                    let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                    for family in family_ids {
                        self.evaluate_family(&family, now)?;
                    }
                } else {
                    publish = false;
                }
            }
            SupervisionEvent::ProcessInventoryUpdated {
                family,
                desktops,
                processes,
                ..
            } => {
                let reconciled = if let Some(spec) = PolicyCatalog::family(&family) {
                    match SessionStore::for_family(self.storage.clone(), spec.id)
                        .reconcile_channel_processes(&processes, now) {
                        Ok(()) => true,
                        Err(error) if error.code == "busy" => false,
                        Err(error) => return Err(error),
                    }
                } else { true };
                if !reconciled {
                    if let Some(track) = self.tracks.get_mut(&family) {
                        // A concurrent collector owns the session transaction.
                        // Keep known members, revoke now and retry on inventory.
                        track.inventory_failed = true;
                        track.cancel_audit();
                    }
                } else if let Some(track) = self.tracks.get_mut(&family) {
                    if processes.iter().any(|token| !track.processes.contains(token)) {
                        // A newly verified lifetime must receive the current policy
                        // even while the same risk episode is still active.
                        track.process_episode = None;
                    }
                    let managed_departed = self.coverage_scopes.get(&family).is_some_and(|scope| {
                        let had_managed = track.processes.iter().any(|p| !scope.unprotected_pids.contains(&p.pid));
                        let has_managed = processes.iter().any(|p| !scope.unprotected_pids.contains(&p.pid));
                        had_managed && !has_managed
                    });
                    if (managed_departed || !track.processes.iter().any(|p| processes.contains(p))) && track.processes != processes {
                        // An audit of a replaced/execed process cannot authorize
                        // the new instance, even if its PID was reused.
                        track.cancel_audit();
                        track.audit_retry_count = 0;
                        track.audit_retry_not_before = None;
                    }
                    track.desktops = desktops;
                    track.processes = processes;
                    track.inventory_failed = false;
                }
                self.evaluate_family(&family, now)?;
            }
            SupervisionEvent::ProcessInventoryUnavailable { family, .. } => {
                if let Some(track) = self.tracks.get_mut(&family) {
                    // Retain managed membership; uncertainty revokes permission.
                    track.inventory_failed = true;
                    track.cancel_audit();
                }
                self.evaluate_family(&family, now)?;
            }
            SupervisionEvent::PolicyUpdated { config, .. } => {
                let new_version = Self::compute_policy_version(&config)?;
                let vpn_mode_changed =
                    config.effective_vpn_source_mode() != self.config.effective_vpn_source_mode();
                let managed_node_changed = config.effective_vpn_source_mode()
                    == agent_watch_core::vpn_profile::VpnSourceMode::Managed
                    && config
                        .managed_vpn
                        .as_ref()
                        .map(|m| (&m.selected_node_id, &m.selected_node_name))
                        != self
                            .config
                            .managed_vpn
                            .as_ref()
                            .map(|m| (&m.selected_node_id, &m.selected_node_name));
                if vpn_mode_changed || managed_node_changed {
                    self.latest_egress.clear();
                    self.latest_live_egress = None;
                }
                if vpn_mode_changed {
                    // Retiring the previous VPN mode clears its `observer_boot_id` so
                    // switching between External and Managed modes never locks out the
                    // newly active observer stream.
                    self.latest_vpn_observation = None;
                    self.latest_vpn_unavailable_reason = Some("vpn_mode_switching".into());
                }
                if let Some(ep) = config
                    .vpn_expectation
                    .as_ref()
                    .filter(|e| e.configured && !e.proxy_url.trim().is_empty())
                    .map(|e| &e.proxy_url)
                {
                    self.upstream_endpoint = ep.clone();
                } else if !config.proxy_url.trim().is_empty() {
                    self.upstream_endpoint = config.proxy_url.clone();
                } else if config.effective_network_backend().is_pf_kernel() {
                    if let Some(ep) = self
                        .latest_vpn_observation
                        .as_ref()
                        .and_then(|o| o.upstream_endpoint.clone())
                        .filter(|ep| !ep.trim().is_empty())
                    {
                        self.upstream_endpoint = ep;
                    } else if let Ok((Some(utun), _)) =
                        crate::pf_enforcer::resolve_kernel_tunnel_and_lan_interfaces()
                    {
                        self.upstream_endpoint = format!("tun://{utun}");
                    }
                }
                let version_changed =
                    new_version != self.saved_policy_version || vpn_mode_changed;
                let disabling_guard = !config.enabled || !config.guard_enabled;
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                let mut affected_families = std::collections::BTreeSet::new();
                for family in &family_ids {
                    let old_agent_digest =
                        crate::config_store::effective_agent_policy_digest(&self.config, family)
                            .ok();
                    let new_agent_digest =
                        crate::config_store::effective_agent_policy_digest(&config, family).ok();
                    let is_affected = disabling_guard
                        || vpn_mode_changed
                        || managed_node_changed
                        || (version_changed
                            && (old_agent_digest.is_none()
                                || old_agent_digest != new_agent_digest));
                    if is_affected {
                        affected_families.insert(family.clone());
                    }
                }
                for (family, track) in self.tracks.iter_mut() {
                    if disabling_guard || affected_families.contains(family) {
                        track.end_process_authority();
                    }
                }
                let old_saved_version = self.saved_policy_version.clone();
                self.config = config;
                self.saved_policy_version = new_version.clone();
                if vpn_mode_changed {
                    self.maybe_emit_vpn_transition_event(now);
                }
                if version_changed && delivered_at.is_some() {
                    if let Some(logger) = &self.diagnostics {
                        let mut diagnostic = self.diagnostic(None, "queued_policy_received");
                        diagnostic.source_observed_at = Some(source_at);
                        logger.record(diagnostic, now);
                    }
                }
                for family in family_ids {
                    if disabling_guard {
                        if let Some(track) = self.tracks.get_mut(&family) {
                            if version_changed {
                                track.permit_generation = track.permit_generation.saturating_add(1);
                            }
                            track.accepted_in_flight_audit_policies.clear();
                            track.clear_protection_state();
                        }
                        self.cancel_process_intent(&family, now);
                        continue;
                    }
                    if affected_families.contains(&family) {
                        if version_changed {
                            if let Some(track) = self.tracks.get_mut(&family) {
                                track.permit_generation = track.permit_generation.saturating_add(1);
                                track.policy_sync_state = PolicySyncState::PendingApply;
                                // Invalidate any in-flight slow audit started under the old policy for THIS family
                                track.accepted_in_flight_audit_policies.clear();
                                track.cancel_audit();
                                track.audit_retry_count = 0;
                                track.audit_retry_not_before = None;
                                track.audit_last_failure_code = None;
                                track.revoked_only_by_inventory = false;
                            }
                        }
                        self.evaluate_family(&family, now)?;
                    } else if version_changed {
                        // Scoped re-evaluation (§2.3, §4.6, T06, T43):
                        // Confirm "checked, no impact" for unaffected columns — preserve
                        // `permit_generation`, active permits, PF flows, and in-flight audits.
                        if let Some(enforcer) = &self.enforcer {
                            let _ = enforcer
                                .confirm_unaffected_policy_version(&family, &new_version);
                        }
                        if let Some(eg) = self.latest_egress.get_mut(&family) {
                            if eg.is_object() && eg.get("policy_version").is_some() {
                                eg["policy_version"] = json!(new_version);
                            }
                        }
                        if let Some(track) = self.tracks.get_mut(&family) {
                            if let Some(ref mut inf) = track.audit_in_flight {
                                if !track
                                    .accepted_in_flight_audit_policies
                                    .contains(&old_saved_version)
                                {
                                    track
                                        .accepted_in_flight_audit_policies
                                        .push(old_saved_version.clone());
                                }
                                if !track
                                    .accepted_in_flight_audit_policies
                                    .contains(&inf.policy_version)
                                {
                                    track
                                        .accepted_in_flight_audit_policies
                                        .push(inf.policy_version.clone());
                                }
                                inf.policy_version = new_version.clone();
                            }
                            if let Some(ref mut permit) = track.current_permit {
                                permit.policy_version = new_version.clone();
                            }
                            if let Some(ref mut receipt) = track.latest_receipt {
                                receipt.policy_version = new_version.clone();
                            }
                            if track.applied_policy_version.is_some() {
                                track.applied_policy_version = Some(new_version.clone());
                            }
                        }
                    } else {
                        self.evaluate_family(&family, now)?;
                    }
                }
            }
            SupervisionEvent::LeaseExpired { woke_from_sleep, .. } => {
                let mut receipt_received_at = now;
                // The existing executor watchdog owns periodic socket cutoff
                // in production. Explicit wake and standalone drives still
                // synchronously cut the live sockets before inspecting state.
                if let Some(enforcer) = self.enforcer.as_ref().filter(|_| woke_from_sleep || delivered_at.is_none()) {
                    let receipts = enforcer.enforce_active_deadlines(now, woke_from_sleep)?;
                    receipt_received_at = self.inline_receipt_clock.map_or(now, |clock| clock());
                    for receipt in receipts {
                        publish |= self.ingest_receipt(receipt, receipt_received_at)?;
                    }
                }
                let vpn_stale_at_deadline = self
                    .latest_vpn_observation
                    .as_ref()
                    .is_some_and(|obs| !obs.is_fresh(now));
                let family_ids: Vec<String> = self.tracks.keys().cloned().collect();
                for family in family_ids {
                    let recovery_due = self.tracks.get(&family).is_some_and(|track|
                        track.audit_in_flight.is_none()
                            && track.audit_retry_not_before.is_some_and(|deadline| now >= deadline));
                    let permit_renewal_due = self.tracks.get(&family)
                        .and_then(|track| track.current_permit.as_ref())
                        .is_some_and(|p| {
                            matches!(
                                p.state,
                                ChannelPermitState::Permitted
                                    | ChannelPermitState::PendingVerification
                            ) && (now >= p.valid_until
                                || p.valid_until - now <= PERMIT_RENEWAL_LEAD_SECONDS)
                        });
                    if vpn_stale_at_deadline || permit_renewal_due || (recovery_due && !woke_from_sleep) {
                        self.evaluate_family(&family, now)?;
                    } else if recovery_due && woke_from_sleep {
                        if let Some(track) = self.tracks.get_mut(&family) {
                            track.audit_retry_not_before = Some(now + 1.0);
                        }
                    }
                    // A stable revoked command still needs current executor
                    // evidence, including while the VPN observation is stale.
                    if self.config.enabled && self.config.guard_enabled {
                        let (received_at, refreshed) = self.refresh_execution_receipt(&family, receipt_received_at)?;
                        publish |= refreshed;
                        self.refresh_verdict_and_emit(&family, received_at);
                    }
                }
            }
            SupervisionEvent::EnforcementReceiptArrived { receipt, .. } => {
                let family = receipt.family.clone();
                publish = self.ingest_receipt(receipt, now)?;
                if !publish { self.refresh_verdict_and_emit(&family, now); }
            }
            SupervisionEvent::ProcessReceiptArrived { receipt, .. } => {
                self.ingest_process_receipt(receipt, now)?;
            }
            SupervisionEvent::ScopedFactsUpdated {
                agent_id,
                facts,
                ..
            } => {
                let canonical_agent_id = if agent_id == "openai" {
                    "chatgpt".to_string()
                } else {
                    agent_id.trim().to_ascii_lowercase()
                };
                let track_family = if canonical_agent_id == "chatgpt" {
                    "openai".to_string()
                } else {
                    canonical_agent_id.clone()
                };
                let entry = self
                    .ingested_scoped_facts
                    .entry(canonical_agent_id)
                    .or_default();
                for fact in facts {
                    entry.retain(|existing| existing.key() != fact.key());
                    entry.push(fact);
                }
                if self.tracks.contains_key(&track_family) {
                    self.evaluate_family(&track_family, now)?;
                }
            }
            SupervisionEvent::AsyncAuditCompleted {
                request_id,
                family,
                session_id,
                policy_version,
                requested_at,
                outcome,
                completed_at,
            } => {
                self.handle_async_audit_completed(
                    request_id,
                    &family,
                    session_id,
                    policy_version,
                    requested_at,
                    outcome,
                    completed_at,
                    now,
                )?;
            }
        }

        let snap = self.snapshot(now);
        // Coverage may emit before delivery of this event. A failed authority
        // write also leaves its sequence pending for the next delivery.
        if publish || self.published_frame.as_ref().and_then(|frame| frame["snapshot_seq"].as_u64()) != Some(self.event_seq) {
            self.publish(&snap);
        }
        Ok(snap)
    }

    fn update_family_egress(
        &mut self,
        family: &str,
        evidence: Value,
        local_guard_fail: bool,
        vpn_matched_now: bool,
        local_guard_ctx: Option<&str>,
        now: f64,
    ) {
        let is_transient = agent_watch_core::channel::is_transient_probe_failure(&evidence);
        let can_tolerate = is_transient
            && self.should_tolerate_transient_probe_failure(
                family,
                local_guard_fail,
                vpn_matched_now,
                local_guard_ctx,
                now,
            );
        let inner_code = || {
            evidence
                .get("error")
                .or_else(|| evidence.get("code"))
                .and_then(Value::as_str)
                .filter(|code| !code.trim().is_empty())
                .unwrap_or("controlled_probe_failed")
        };
        if can_tolerate {
            let streak = self.tracks.get_mut(family).map_or(0, |track| {
                track.consecutive_egress_unknown = track.consecutive_egress_unknown.saturating_add(1);
                track.transient_egress_failure_at.get_or_insert(now);
                track.consecutive_egress_unknown
            });
            if streak <= MAX_TOLERATED_TRANSIENT_EGRESS_FAILURES {
                if let Some(logger) = &self.diagnostics {
                    let code = inner_code();
                    let mut diagnostic =
                        self.diagnostic(Some(family), "egress_probe_transient_unknown");
                    diagnostic.state = Some("forwarding".into());
                    diagnostic.reason_code = Some(code.to_string());
                    diagnostic.failure = Some(
                        crate::channel_diagnostics::DiagnosticFailure::from_error(
                            &CoreError::new(
                                code,
                                "受控出口单次采样未确认，保留有效证据并尽快复核",
                            ),
                        ),
                    );
                    logger.record(diagnostic, now);
                }
                return;
            }
        }
        let currently_permitted = self
            .tracks
            .get(family)
            .and_then(|t| t.current_permit.as_ref())
            .is_some_and(|p| p.state == ChannelPermitState::Permitted);
        if currently_permitted && evidence.get("state").and_then(Value::as_str) == Some("unknown") {
            if let Some(logger) = &self.diagnostics {
                let code = inner_code();
                let message = if can_tolerate {
                    "受控出口连续采样未确认，撤回许可并进入复核"
                } else if is_transient {
                    "受控出口采样未确认且不满足容错条件，撤回许可并进入复核"
                } else {
                    "受控出口采样异常（非瞬时），立即撤回许可并进入复核"
                };
                let mut diagnostic = self.diagnostic(Some(family), "egress_probe_not_tolerated");
                diagnostic.state = Some("revoked".into());
                diagnostic.reason_code = Some(code.to_string());
                diagnostic.failure = Some(
                    crate::channel_diagnostics::DiagnosticFailure::from_error(&CoreError::new(
                        code, message,
                    )),
                );
                logger.record(diagnostic, now);
            }
        }
        if let Some(track) = self.tracks.get_mut(family) {
            track.clear_transient_egress_failures();
        }
        self.latest_egress.insert(family.to_string(), evidence);
    }

    /// A probe-failure placeholder may keep the previous evidence only while the
    /// channel is already forwarding on still-valid controlled evidence for the
    /// same session context, policy, upstream and VPN epoch.
    fn should_tolerate_transient_probe_failure(
        &self,
        family: &str,
        local_guard_fail: bool,
        vpn_matched_now: bool,
        local_guard_ctx: Option<&str>,
        now: f64,
    ) -> bool {
        let currently_permitted = self
            .tracks
            .get(family)
            .and_then(|t| t.current_permit.as_ref())
            .is_some_and(|p| p.state == ChannelPermitState::Permitted);
        if !currently_permitted || local_guard_fail || !vpn_matched_now {
            return false;
        }
        let Some(spec) = PolicyCatalog::family(family) else {
            return false;
        };
        // Same session view as `evaluate_family`, including process binding.
        let active_session_ctx = self
            .load_channel_session(spec.id, now)
            .ok()
            .flatten()
            .filter(|s| s.state == Phase::Active)
            .map(|s| s.context_id)
            .filter(|ctx| !ctx.is_empty());
        if matches!(
            (active_session_ctx.as_deref(), local_guard_ctx),
            (Some(session_ctx), Some(guard_ctx)) if session_ctx != guard_ctx
        ) {
            return false;
        }
        let expected_ctx = active_session_ctx.as_deref().or(local_guard_ctx);
        let expected_vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| &o.epoch);
        self.latest_egress.get(family).is_some_and(|existing| {
            Egress::fresh(existing, now, session::GUARD_EGRESS_TTL).is_some()
                && ControlledPathEvidence::parse(existing).is_some_and(|ev| {
                    ev.matches_path_with_vpn(
                        family,
                        &self.upstream_endpoint,
                        &self.saved_policy_version,
                        expected_ctx,
                        expected_vpn_epoch,
                        now,
                        session::GUARD_EGRESS_TTL,
                    )
                    .is_ok()
                })
        })
    }

    fn load_channel_session(&self, family: &'static str, now: f64) -> Result<Option<session::Session>> {
        let current = SessionStore::for_family(self.storage.clone(), family).load(now)?;
        let Some(track) = self.tracks.get(family) else { return Ok(current); };
        if track.inventory_failed { return Ok(current); }
        if let Some(session) = current.as_ref() {
            if session.state == Phase::Ended { return Ok(None); }
            if let Some(bound) = SessionStore::channel_processes(session)? {
                if !bound.iter().any(|p| {
                    track.processes.iter().any(|live| live == p || live.same_verified_kernel_identity(p))
                }) {
                    return Ok(None);
                }
            } else if !track.processes.is_empty() && !session.desktop_members()?.iter().any(|d|
                track.processes.iter().any(|p| p.pid == d.pid && p.start_seconds == d.start_seconds
                    && p.start_microseconds == d.start_microseconds)) {
                let prearmed_for_managed = session.state == Phase::Active
                    && session.launcher.is_none()
                    && session
                        .extra
                        .get(crate::session_store::PREARMED_LAUNCH_AT_KEY)
                        .and_then(Value::as_f64)
                        .is_some_and(|at| {
                            now.is_finite()
                                && at.is_finite()
                                && (0.0..=crate::session_store::PREARMED_LAUNCH_TTL)
                                    .contains(&(now - at))
                        })
                    && track.processes.iter().any(|p| {
                        self.unmanaged_member_pids
                            .get(family)
                            .is_none_or(|unmanaged| !unmanaged.contains(&p.pid))
                    });
                if prearmed_for_managed {
                    return Ok(current);
                }
                // A previous desktop's session is not a newly discovered CLI's
                // permission; establish its own current identity and evidence.
                return Ok(None);
            }
        }
        Ok(current)
    }

    fn effective_vpn_expectation_for(
        &self,
        observation: Option<&VpnObservation>,
    ) -> Option<VpnExpectation> {
        if self.config.effective_vpn_source_mode()
            == agent_watch_core::vpn_profile::VpnSourceMode::Managed
        {
            let managed = self.config.managed_vpn.as_ref()?;
            let node_id = managed.selected_node_id.as_deref()?;
            let obs = observation?;
            return crate::managed_vpn::build_managed_expectation_for_observation(
                node_id,
                &managed.selected_node_name,
                obs,
            );
        }
        self.config.vpn_expectation.clone()
    }

    fn compute_vpn_match(&self, now: f64) -> Option<VpnMatch> {
        if let Some(ref reason) = self.config_blocking_reason {
            return Some(VpnMatch::Unknown {
                reasons: vec![reason.clone()],
            });
        }
        if self.config.effective_vpn_source_mode()
            == agent_watch_core::vpn_profile::VpnSourceMode::Managed
        {
            let Some(managed) = self.config.managed_vpn.as_ref() else {
                return Some(VpnMatch::Unknown {
                    reasons: vec!["managed_vpn_node_unselected".into()],
                });
            };
            let Some(node_id) = managed.selected_node_id.as_deref() else {
                return Some(VpnMatch::Unknown {
                    reasons: vec!["managed_vpn_node_unselected".into()],
                });
            };
            let Some(obs) = self.latest_vpn_observation.as_ref() else {
                let reason = self
                    .latest_vpn_unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "managed_vpn_starting".into());
                return Some(VpnMatch::Unknown {
                    reasons: vec![reason],
                });
            };
            if let Some(ref err) = obs.source_error {
                return Some(VpnMatch::Unknown {
                    reasons: vec![if err.trim().is_empty() {
                        "managed_vpn_unavailable".into()
                    } else {
                        err.clone()
                    }],
                });
            }
            let Some(exp) = crate::managed_vpn::build_managed_expectation_for_observation(
                node_id,
                &managed.selected_node_name,
                obs,
            ) else {
                return Some(VpnMatch::Unknown {
                    reasons: vec!["managed_vpn_node_switching".into()],
                });
            };
            return Some(compare_vpn(&exp, obs, now));
        }
        let is_active_backend = self.config.effective_network_backend().is_supported();
        let vpn_gate_active = is_active_backend
            || self.config.vpn_expectation.is_some()
            || self.latest_vpn_observation.is_some()
            || self.latest_vpn_unavailable_reason.is_some();
        if !vpn_gate_active {
            return None;
        }
        match (
            self.config.vpn_expectation.as_ref(),
            self.latest_vpn_observation.as_ref(),
        ) {
            (Some(exp), Some(obs)) => Some(compare_vpn(exp, obs, now)),
            (None, Some(obs)) => {
                let unconfigured = VpnExpectation::unconfigured();
                Some(compare_vpn(&unconfigured, obs, now))
            }
            (Some(exp), None) => {
                if !exp.configured {
                    let mut reasons = vec!["vpn_expectation_unconfigured".into()];
                    if let Some(ref r) = self.latest_vpn_unavailable_reason {
                        if r != "vpn_expectation_unconfigured" {
                            reasons.push(r.clone());
                        }
                    }
                    Some(VpnMatch::Unknown { reasons })
                } else {
                    let reason = self
                        .latest_vpn_unavailable_reason
                        .clone()
                        .unwrap_or_else(|| "vpn_observation_missing".into());
                    Some(VpnMatch::Unknown {
                        reasons: vec![reason],
                    })
                }
            }
            (None, None) => {
                if is_active_backend {
                    let mut reasons = vec!["vpn_expectation_unconfigured".into()];
                    if let Some(ref r) = self.latest_vpn_unavailable_reason {
                        if r != "vpn_expectation_unconfigured" {
                            reasons.push(r.clone());
                        }
                    }
                    Some(VpnMatch::Unknown { reasons })
                } else {
                    let reason = self
                        .latest_vpn_unavailable_reason
                        .clone()
                        .unwrap_or_else(|| "vpn_observation_unavailable".into());
                    Some(VpnMatch::Unknown {
                        reasons: vec![reason],
                    })
                }
            }
        }
    }

    fn evaluate_family(&mut self, family: &str, now: f64) -> Result<()> {
        let Some(family_spec) = PolicyCatalog::family(family) else {
            return Ok(());
        };
        let vpn_match = self.compute_vpn_match(now);
        self.latest_vpn_match = vpn_match.clone();
        if !self.config.enabled || !self.config.guard_enabled {
            self.cancel_process_intent(family, now);
            if let Some(track) = self.tracks.get_mut(family) {
                track.cancel_audit();
                track.audit_retry_not_before = None;
            }
            return Ok(());
        }
        let sessions = SessionStore::for_family(self.storage.clone(), family_spec.id);
        let receipts_store = ReceiptStore {
            storage: self.storage.clone(),
        };
        let mut session = self.load_channel_session(family_spec.id, now)?;
        if self.tracks.get(family).is_some_and(|t| t.inventory_failed) {
            self.cancel_process_intent(family, now);
            return self.issue_family_command(family, session.as_ref(), ChannelPermitState::Revoked,
                "channel_inventory_incomplete", now);
        }
        let provider = family_spec
            .providers
            .first()
            .copied()
            .unwrap_or(agent_watch_core::processes::Provider::Claude);

        let desktops = self
            .tracks
            .get(family)
            .map(|t| t.desktops.clone())
            .unwrap_or_default();

        // Hard VPN Gate: When VPN expectation/observation is active and not Matched,
        // immediately revoke the AI network permit without waiting for egress IP change
        // and without allowing any `warn` policy exemption.
        if let Some(ref vm) = vpn_match {
            if !vm.is_matched() {
                self.cancel_process_intent(family, now);
                let code = vm.reason_code().to_string();
                if let Some(track) = self.tracks.get_mut(family) {
                    track.cancel_audit();
                    track.audit_retry_count = 0;
                    track.audit_retry_not_before = None;
                    if track.current_permit.as_ref().is_none_or(|p| p.reason_code != code) {
                        track.evidence_invalidated_at = Some(now);
                    }
                }
                self.issue_family_command(family, session.as_ref(), ChannelPermitState::Revoked, &code, now)?;
                // Missing/stale evidence closes the same network gate but does
                // not establish a VPN mismatch or a confirmed session risk.
                if matches!(vm, VpnMatch::Mismatched { .. }) {
                    if let Some(s) = session.as_ref().filter(|s| matches!(s.state, Phase::Active | Phase::Rechecking)) {
                        let _ = sessions.mark_failure(
                            Some(&s.session_id), now, &code, "已确认 VPN 实际状态与保存预期不符", true,
                        );
                        session = sessions.load(now)?;
                    }
                    // Sandboxed processes (`protected_pids`) are already cut off at the
                    // loopback gateway and stay preserved; however, if an active/locked
                    // session has any non-sandboxed (`unprotected_pids`) member, terminate
                    // it so bare processes can never transmit outside the expected VPN.
                    let has_unprotected_member = self
                        .coverage_scopes
                        .get(family)
                        .is_some_and(|scope| {
                            !scope.unprotected_pids.is_empty()
                                && self.tracks.get(family).is_some_and(|t| {
                                    t.processes.iter().any(|p| {
                                        scope.unprotected_pids.contains(&p.pid)
                                            && !scope.protected_pids.contains(&p.pid)
                                    })
                                })
                        });
                    if has_unprotected_member {
                        self.update_process_intent_with_scope(
                            family,
                            session.as_ref(),
                            Some(&code),
                            now + crate::process_disposition::INTENT_TTL,
                            false,
                            true,
                            now,
                        );
                    }
                }
                return Ok(());
            }
        }

        let tun_required_by_guard = if self.config.effective_vpn_source_mode()
            == agent_watch_core::vpn_profile::VpnSourceMode::Managed
        {
            self.config.managed_relays_via_host_vpn()
        } else {
            match self.config.vpn_expectation.as_ref() {
                Some(exp) if exp.configured => exp.require_tun == Some(true),
                _ => true,
            }
        };
        let local_guard_ok = self.latest_local_guard["proxy"] == "ok"
            && (!tun_required_by_guard || self.latest_local_guard["tun"] == "ok");
        let expected_vpn_epoch = self
            .latest_vpn_observation
            .as_ref()
            .map(|o| &o.epoch);
        // Seed `self.latest_egress` from a freshly prearmed/bound controlled-launch session ONLY when
        // no `EnvironmentUpdated` egress has been recorded for this idle family yet, checking the
        // embedded `ControlledPathEvidence.observed_at` directly (so process binding clearing
        // `PREARMED_LAUNCH_AT_KEY` never drops the warm controlled-path evidence during the first 15s!).
        if !self.latest_egress.contains_key(family) {
            if let Some(s) = session.as_ref().filter(|s| s.state == Phase::Active) {
                if let Some(warm) = s
                    .extra
                    .get(crate::session_store::PREARMED_CONTROLLED_EGRESS_KEY)
                    .cloned()
                {
                    if let Ok(ev) = serde_json::from_value::<
                        agent_watch_core::channel::ControlledPathEvidence,
                    >(warm.clone())
                    {
                        let warm_fresh = ev.observed_at.is_finite()
                            && now >= ev.observed_at - 1.0
                            && now - ev.observed_at <= crate::session_store::PREARMED_LAUNCH_TTL;
                        if warm_fresh
                            && ev
                                .matches_path_with_vpn(
                                    family,
                                    &self.upstream_endpoint,
                                    &self.saved_policy_version,
                                    Some(s.context_id.as_str()),
                                    expected_vpn_epoch,
                                    now,
                                    session::GUARD_EGRESS_TTL,
                                )
                                .is_ok()
                        {
                            self.latest_egress.insert(family.to_owned(), warm);
                        }
                    }
                }
            }
        }
        let latest_egress = self.latest_egress.get(family).cloned().unwrap_or(Value::Null);
        let fresh_exit = Egress::fresh(&latest_egress, now, session::GUARD_EGRESS_TTL);
        let evidence_valid = fresh_exit
            .as_ref()
            .is_some_and(|exit| exit.observed_at + session::GUARD_EGRESS_TTL > now);
        let path_evidence = serde_json::from_value::<agent_watch_core::channel::ControlledPathEvidence>(latest_egress.clone());
        let path_matches_err = match path_evidence {
            Ok(ref ev) => ev.matches_path_with_vpn(
                family,
                &self.upstream_endpoint,
                &self.saved_policy_version,
                session.as_ref().filter(|s| s.state == Phase::Active).map(|s| s.context_id.as_str())
                    .or_else(|| self.latest_local_guard["context_id"].as_str()),
                expected_vpn_epoch,
                now,
                session::GUARD_EGRESS_TTL,
            ).err(),
            Err(_) => Some("evidence_not_from_controlled_path"),
        };
        let audit_context_id = session
            .as_ref()
            .map(|s| s.context_id.clone())
            .or_else(|| {
                latest_egress.get("context_id")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string())
            });

        let had_active_or_permitted = session
            .as_ref()
            .is_some_and(|s| s.state == Phase::Active)
            || self
                .tracks
                .get(family)
                .and_then(|t| t.current_permit.as_ref())
                .is_some_and(|p| p.state == ChannelPermitState::Permitted);

        let currently_permitted = self
            .tracks
            .get(family)
            .and_then(|t| t.current_permit.as_ref())
            .is_some_and(|p| p.state == ChannelPermitState::Permitted);
        let transient_unknown_count = self
            .tracks
            .get(family)
            .map(|t| t.consecutive_local_guard_unknown)
            .unwrap_or(0);
        // High fault tolerance: a single transient `local_guard = unknown` glitch
        // (while already Permitted with fresh controlled egress and no fail/change)
        // must not immediately kill live flows; a second consecutive unknown fails closed.
        let tolerate_transient_unknown = !local_guard_ok
            && currently_permitted
            && transient_unknown_count == 1
            && evidence_valid
            && path_matches_err.is_none();

        if let Some(s) = session.as_ref().filter(|s| s.state == Phase::Active) {
            if !self.session_baseline_geo.contains_key(&s.session_id) {
                self.record_session_baseline_geo(&s.session_id, &s.baseline.ip, None, Some(&latest_egress));
            }
        }
        let observed_live = self
            .latest_live_egress
            .as_ref()
            .filter(|snap| {
                snap.observed_at.is_finite()
                    && snap.observed_at > 0.0
                    && (now - snap.observed_at) <= session::GUARD_EGRESS_TTL
            })
            .cloned();
        let resolve_observed_geo = |ip: &str| -> (Option<String>, Option<String>, bool) {
            let live_for_ip = observed_live.as_ref().filter(|l| l.ip == ip);
            let city = latest_egress
                .get("city")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| live_for_ip.and_then(|l| l.city.clone()));
            let asn = agent_watch_core::slot_passport::normalize_asn(
                latest_egress.get("asn").and_then(Value::as_str),
            )
            .or_else(|| live_for_ip.and_then(|l| l.asn.clone()));
            let hosting = latest_egress.get("is_hosting") == Some(&Value::Bool(true))
                || latest_egress.get("hosting") == Some(&Value::Bool(true))
                || latest_egress.get("is_datacenter") == Some(&Value::Bool(true))
                || live_for_ip.is_some_and(|l| l.is_hosting);
            (city, asn, hosting)
        };
        let resolve_expected_geo = |s: &session::Session| -> (Option<String>, Option<String>) {
            let extra_city = s
                .extra
                .get("baseline_city")
                .or_else(|| s.extra.get("city"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let extra_asn = agent_watch_core::slot_passport::normalize_asn(
                s.extra
                    .get("baseline_asn")
                    .or_else(|| s.extra.get("asn"))
                    .and_then(Value::as_str),
            );
            let mem = self.session_baseline_geo.get(&s.session_id);
            let slot_passport = agent_watch_core::agent_registry::lookup_agent_manifest(family)
                .map(|m| m.id)
                .and_then(|prod| {
                    let bound_slot = s
                        .extra
                        .get(crate::session_store::SESSION_BOUND_SLOT_KEY)
                        .and_then(Value::as_str);
                    let bound_arc = s
                        .extra
                        .get(crate::session_store::SESSION_BOUND_ARCHIVE_KEY)
                        .and_then(Value::as_str);
                    // Strictly look up passport by the session's bound `(slot, archive_id)` — NEVER by egress IP or fallback agent!
                    crate::slot_passport_store::read_slot_passport_for_session(
                        &self.storage,
                        prod,
                        bound_slot,
                        bound_arc,
                    )
                });
            let expected_city = extra_city
                .or_else(|| mem.and_then(|(c, _)| c.clone()))
                .or_else(|| slot_passport.as_ref().and_then(|p| p.bound_city.clone()));
            let expected_asn = extra_asn
                .or_else(|| mem.and_then(|(_, a)| a.clone()))
                .or_else(|| slot_passport.as_ref().and_then(|p| p.bound_asn.clone()));
            (expected_city, expected_asn)
        };
        let mut pending_isolated_drift: Option<
            crate::slot_passport_store::SessionEnvironmentDriftReport,
        > = None;
        let mut evaluate_exit_drift = |exit_ip: &str,
                                       exit_country: &str,
                                       exit_at: f64,
                                       s_opt: Option<&session::Session>|
         -> Vec<(String, f64)> {
            let mut risks = Vec::new();
            let exp_deadline = exit_at + session::GUARD_EGRESS_TTL;
            let (obs_city, obs_asn, obs_hosting) = resolve_observed_geo(exit_ip);
            let live_obs = agent_watch_core::policy::ResidenceObservation {
                ip: Some(exit_ip),
                country: Some(exit_country),
                city: obs_city.as_deref(),
                region: latest_egress.get("region").and_then(Value::as_str),
                asn: obs_asn.as_deref(),
                is_hosting: obs_hosting,
            };
            if let Some(s) = s_opt.filter(|s| matches!(s.state, Phase::Active | Phase::Locked)) {
                let (exp_city, exp_asn) = resolve_expected_geo(s);
                let baseline = agent_watch_core::policy::ResidenceBaseline {
                    ip: Some(s.baseline.ip.as_str()),
                    country: Some(s.baseline.country.as_str()),
                    city: exp_city.as_deref(),
                    region: s.extra.get("baseline_region").and_then(Value::as_str),
                    asn: exp_asn.as_deref(),
                };
                for code in
                    agent_watch_core::policy::evaluate_egress_residence(&baseline, &live_obs)
                {
                    risks.push((code.to_owned(), exp_deadline));
                }
                let drift_report =
                    crate::slot_passport_store::evaluate_supervised_session_instance_environment_drift_in(
                        &self.storage,
                        self.runtime_assembly.catalog(),
                        family,
                        s,
                        exit_ip,
                        exit_country,
                        obs_city.as_deref(),
                        latest_egress.get("region").and_then(Value::as_str),
                        obs_asn.as_deref(),
                        obs_hosting,
                    );
                if drift_report.shared_family_session_impacted {
                    if let Some(env_code) = drift_report.primary_risk_code {
                        risks.push((env_code, exp_deadline));
                    }
                } else if !drift_report.impacted_instance_ids.is_empty() {
                    pending_isolated_drift = Some(drift_report);
                }
                let extra = serde_json::to_value(&s.extra).unwrap_or(Value::Null);
                let drift = receipts_store.probe_drift_risk_for_network(
                    &extra,
                    Some(s.context_id.as_str()),
                    Some(exit_ip),
                    now,
                );
                if drift["state"] == "risk" {
                    if let (Some(code), Some(at)) =
                        (drift["reason"]["code"].as_str(), drift["observed_at"].as_f64())
                    {
                        risks.push((code.to_owned(), at + session::RISK_EVIDENCE_TTL));
                    }
                }
            } else {
                let baseline = agent_watch_core::policy::ResidenceBaseline::default();
                for code in
                    agent_watch_core::policy::evaluate_egress_residence(&baseline, &live_obs)
                {
                    risks.push((code.to_owned(), exp_deadline));
                }
                let adopt_eval = crate::slot_passport_store::evaluate_slot_environment_five_state(
                    &self.storage,
                    family,
                    None,
                    None,
                    None,
                    None,
                    Some(&json!({
                        "ip": exit_ip,
                        "country": exit_country,
                        "city": obs_city,
                        "region": latest_egress.get("region"),
                        "asn": obs_asn,
                        "is_hosting": obs_hosting,
                    })),
                );
                match adopt_eval.state {
                    agent_watch_core::slot_passport::EnvironmentVerificationState::Passed
                    | agent_watch_core::slot_passport::EnvironmentVerificationState::NotApplicable => {}
                    agent_watch_core::slot_passport::EnvironmentVerificationState::Failed => {
                        let code = adopt_eval
                            .verdict
                            .blockers
                            .first()
                            .map(|b| b.code.clone())
                            .unwrap_or_else(|| "slot_environment_mismatch".into());
                        risks.push((code, exp_deadline));
                    }
                    agent_watch_core::slot_passport::EnvironmentVerificationState::Unknown => {
                        risks.push(("slot_environment_evidence_unknown".into(), exp_deadline));
                    }
                    agent_watch_core::slot_passport::EnvironmentVerificationState::Error => {
                        risks.push((
                            adopt_eval
                                .error_code
                                .unwrap_or_else(|| "slot_passport_vault_unreadable".into()),
                            exp_deadline,
                        ));
                    }
                }
            }
            risks
        };

        // Fail-closed fast path: if `LiveEgressUpdated` already observed a newer exit
        // (e.g. from EgressWatch sentinel or PreDialEgressGate) that violates an active
        // session's residence invariants BEFORE per-family `ControlledPathEvidence` refreshes,
        // enforce the drift immediately!
        let live_fast_drift: Vec<(String, f64)> = match (&observed_live, session.as_ref()) {
            (Some(live), s_opt)
                if fresh_exit
                    .as_ref()
                    .is_none_or(|fe| live.observed_at >= fe.observed_at) =>
            {
                evaluate_exit_drift(&live.ip, &live.country, live.observed_at, s_opt)
            }
            _ => Vec::new(),
        };

        // Check if there is an active risk on the current session or environment,
        // or if key evidence (egress / local_guard / path) has expired while a session is active.
        let mut risk_code: Option<String> = None;
        let mut observed_risk_deadline = f64::INFINITY;
        let mut evidence_expired_or_missing = false;
        let priority = |code: &str| match self.config.close_action(code, provider).as_str() {
            "force" => 3,
            "close" => 2,
            _ => 1,
        };
        if !live_fast_drift.is_empty() {
            if let Some((code, deadline)) = live_fast_drift.into_iter().reduce(|selected, next| {
                if priority(&next.0) > priority(&selected.0) {
                    next
                } else {
                    selected
                }
            }) {
                risk_code = Some(code);
                observed_risk_deadline = deadline;
            }
        } else if self.latest_local_guard["proxy"] == "fail"
            || (tun_required_by_guard && self.latest_local_guard["tun"] == "fail")
        {
            risk_code = Some("proxy_or_tun_failed".into());
            // Loss of the required path does not itself establish an
            // independent, current process-force risk.
            evidence_expired_or_missing = true;
        } else if !local_guard_ok && had_active_or_permitted {
            let inner_code = self.latest_local_guard["code"]
                .as_str()
                .filter(|code| !code.trim().is_empty())
                .unwrap_or("local_guard_unverified");
            if tolerate_transient_unknown {
                if let Some(logger) = &self.diagnostics {
                    let mut diagnostic = self.diagnostic(Some(family), "local_guard_transient_unknown");
                    diagnostic.state = Some("forwarding".into());
                    diagnostic.reason_code = Some(inner_code.to_string());
                    diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(
                        &CoreError::new(inner_code, "本地守护单次采样未确认，保留活跃连接并等待重试"),
                    ));
                    logger.record(diagnostic, now);
                }
            } else {
                if let Some(logger) = &self.diagnostics {
                    let mut diagnostic = self.diagnostic(Some(family), "local_guard_unverified");
                    diagnostic.state = Some("revoked".into());
                    diagnostic.reason_code = Some("local_guard_unverified".into());
                    diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(
                        &CoreError::new(inner_code, "本地守护证据持续未确认"),
                    ));
                    logger.record(diagnostic, now);
                }
                risk_code = Some("local_guard_unverified".into());
                evidence_expired_or_missing = true;
            }
        } else if let Some(path_err) = path_matches_err {
            if had_active_or_permitted {
                risk_code = Some(path_err.into());
                evidence_expired_or_missing = true;
            }
        } else if let Some(exit) = fresh_exit.as_ref() {
            if !evidence_valid && had_active_or_permitted {
                risk_code = Some("egress_evidence_expired".into());
                evidence_expired_or_missing = true;
            } else {
                let risks = evaluate_exit_drift(
                    &exit.ip,
                    &exit.country,
                    exit.observed_at,
                    session.as_ref(),
                );
                if let Some((code, deadline)) = risks.into_iter().reduce(|selected, next| {
                    if priority(&next.0) > priority(&selected.0) { next } else { selected }
                }) {
                    risk_code = Some(code);
                    observed_risk_deadline = deadline;
                }
            }
        } else if had_active_or_permitted {
            // Logic Fix 1: Never renew or maintain a Permitted lease when egress
            // evidence is missing or has expired beyond GUARD_EGRESS_TTL!
            risk_code = Some("egress_evidence_expired".into());
            evidence_expired_or_missing = true;
        }

        // Only a current observation can create process authority. A locked
        // session's stored reason may continue a network revocation but cannot
        // start a force action. Independently recheck an already-issued risk.
        let live_evidence_current = observed_live.is_some() && !evidence_expired_or_missing;
        let process_evidence_current =
            (local_guard_ok && evidence_valid && path_matches_err.is_none()) || live_evidence_current;
        let is_known_egress_residence_code = |code: &str| {
            matches!(
                code,
                "egress_ip_changed"
                    | "egress_country_cn"
                    | "egress_country_changed"
                    | "egress_city_changed"
                    | "egress_asn_changed"
                    | "egress_hosting_risk"
            )
        };
        let mut process_risk = risk_code
            .as_deref()
            .filter(|code| {
                !evidence_expired_or_missing
                    && !code.starts_with("vpn_")
                    && (PolicyCatalog::criterion_for(code).is_some()
                        || is_known_egress_residence_code(code))
            })
            .map(str::to_owned);
        if process_risk.is_none() && process_evidence_current {
            let active_exit_pair = fresh_exit
                .as_ref()
                .map(|e| (e.ip.clone(), e.country.clone(), e.observed_at))
                .or_else(|| {
                    observed_live
                        .as_ref()
                        .map(|l| (l.ip.clone(), l.country.clone(), l.observed_at))
                });
            if let (Some((exit_ip, exit_country, exit_at)), Some(s), Some(intent)) = (
                active_exit_pair.as_ref(),
                session.as_ref(),
                self.tracks
                    .get(family)
                    .and_then(|t| t.process_fence.as_ref())
                    .and_then(|fence| fence.current()),
            ) {
                if intent.session_id == s.session_id {
                    let current_risks =
                        evaluate_exit_drift(exit_ip, exit_country, *exit_at, Some(s));
                    let drift = receipts_store.probe_drift_risk_for_network(
                        &serde_json::to_value(&s.extra).unwrap_or(Value::Null),
                        Some(s.context_id.as_str()),
                        Some(exit_ip.as_str()),
                        now,
                    );
                    let still_observed = current_risks
                        .iter()
                        .any(|(code, _)| code == &intent.risk_code)
                        || (drift["state"] == "risk" && drift["reason"]["code"] == intent.risk_code);
                    if still_observed {
                        if !is_known_egress_residence_code(&intent.risk_code) {
                            observed_risk_deadline = drift["observed_at"]
                                .as_f64()
                                .map_or(0.0, |at| at + session::RISK_EVIDENCE_TTL);
                        }
                        process_risk = Some(intent.risk_code);
                    }
                }
            }
        }
        let exit_ttl_deadline = fresh_exit
            .as_ref()
            .map(|exit| exit.observed_at + session::GUARD_EGRESS_TTL)
            .or_else(|| {
                observed_live
                    .as_ref()
                    .map(|live| live.observed_at + session::GUARD_EGRESS_TTL)
            })
            .unwrap_or(f64::INFINITY);
        let process_deadline = self.latest_environment_at.map(|at| at + crate::process_disposition::INTENT_TTL)
            .unwrap_or(0.0).min(exit_ttl_deadline)
            .min(observed_risk_deadline);
        if process_risk.is_none() { self.cancel_process_intent(family, now); }

        // Execute targeted isolated-instance disposition (`CLI B`) BEFORE issuing the family
        // permit command so `CLI B`'s bound PIDs are terminated & quarantined while `Desktop A`,
        // `CLI C`, `Web D` preserve their `ChannelPermitState::Permitted` lease (R86).
        if let Some(isolated_report) = pending_isolated_drift.take() {
            self.enforce_isolated_instance_environment_drift(
                family,
                &sessions,
                provider,
                &isolated_report,
                now,
            );
            session = self.load_channel_session(family_spec.id, now)?;
        }

        // Determine desired permit state without blocking on slow audits
        let (mut desired_state, mut reason_code) = if let Some(code) = risk_code {
            let action = if evidence_expired_or_missing || code.starts_with("vpn_") {
                "close".to_string()
            } else {
                self.config.close_action(&code, provider)
            };
            if action == "warn" {
                if self.tracks.get(family).and_then(|track| track.current_permit.as_ref())
                    .is_some_and(|permit| permit.state == ChannelPermitState::Revoked) {
                    self.request_async_audit_if_needed(family, session.as_ref().map(|s|s.session_id.clone()), audit_context_id.clone(), now);
                    (ChannelPermitState::Revoked, "awaiting_recovery_verification".into())
                } else {
                    (ChannelPermitState::Permitted, code)
                }
            } else {
                if let Some(s) = session.as_ref() {
                    // Refreshing the same observed risk must not move its
                    // transaction fence past every in-flight recovery audit.
                    if s.state != Phase::Locked || s.reason.as_ref().is_none_or(|r|r.code != code) {
                        let _ = sessions.mark_failure(
                            Some(&s.session_id), now, &code,
                            "通道保护检测到环境或出口风险（或关键证据已过期）；网络与进程的执行结果分别核对", true,
                        );
                        session = sessions.load(now)?;
                    }
                }
                if evidence_expired_or_missing || session.as_ref().is_some_and(|s|s.state == Phase::Locked) {
                    let sid = session.as_ref().map(|s| s.session_id.clone());
                    self.request_async_audit_if_needed(family, sid, audit_context_id.clone(), now);
                }
                (ChannelPermitState::Revoked, code)
            }
        } else if self.tracks.get(family).is_none_or(|t| {
            let adopted = self.family_adopts_external_desktop(family);
            t.processes.is_empty()
                || (!adopted
                    && t.processes.iter().all(|p| {
                        self.unmanaged_member_pids
                            .get(family)
                            .is_some_and(|unmanaged| unmanaged.contains(&p.pid))
                    }))
        }) {
            let observed_only = !desktops.is_empty()
                || (!self.family_adopts_external_desktop(family)
                    && self
                        .unmanaged_member_pids
                        .get(family)
                        .is_some_and(|pids| !pids.is_empty()));
            (ChannelPermitState::PendingVerification,
                if observed_only { "unmanaged_existing_processes" } else { "idle_no_process" }.into())
        } else if let Some(s) = session.as_ref() {
            let was_revoked = self
                .tracks
                .get(family)
                .and_then(|t| t.current_permit.as_ref())
                .is_some_and(|p| p.state == ChannelPermitState::Revoked);
            if s.state == Phase::Active && !s.group_rechecking() {
                let current_vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| &o.epoch);
                let expected_ctx = (!s.context_id.is_empty()).then_some(s.context_id.as_str());
                let expected_ip = (!s.baseline.ip.is_empty()).then_some(s.baseline.ip.as_str());
                let can_restore_from_inventory_jitter = was_revoked
                    && self.tracks.get(family).is_some_and(|t| {
                        t.revoked_only_by_inventory
                            && t.current_permit.as_ref().is_some_and(|p| {
                                p.reason_code == "channel_inventory_incomplete"
                                    && p.session_id.as_deref() == Some(s.session_id.as_str())
                                    && p.policy_version == self.saved_policy_version
                                    && p.context_id.as_deref() == expected_ctx
                                    && p.baseline_ip.as_deref() == expected_ip
                                    && p.vpn_epoch.as_ref() == current_vpn_epoch
                            })
                    })
                    && local_guard_ok
                    && evidence_valid
                    && path_matches_err.is_none();
                // If previously revoked (other than a transient inventory glitch while
                // the session, policy, VPN epoch, and controlled evidence stayed intact),
                // do NOT automatically transition back to Permitted without fresh
                // post-revocation recovery verification!
                if was_revoked && !can_restore_from_inventory_jitter {
                    self.request_async_audit_if_needed(family, Some(s.session_id.clone()), audit_context_id.clone(), now);
                    (
                        ChannelPermitState::Revoked,
                        "awaiting_recovery_verification".into(),
                    )
                } else if (!local_guard_ok && !tolerate_transient_unknown) || !evidence_valid || path_matches_err.is_some() {
                    self.request_async_audit_if_needed(family, Some(s.session_id.clone()), audit_context_id.clone(), now);
                    let err_code = path_matches_err.unwrap_or("egress_evidence_expired");
                    (
                        ChannelPermitState::Revoked,
                        err_code.into(),
                    )
                } else {
                    (ChannelPermitState::Permitted, "active".into())
                }
            } else if s.state == Phase::Locked {
                let code = s
                    .reason
                    .as_ref()
                    .map(|r| r.code.clone())
                    .unwrap_or_else(|| "session_locked".into());
                if !was_revoked
                    && !code.starts_with("vpn_")
                    && self.config.close_action(&code, provider) == "warn"
                    && (local_guard_ok || tolerate_transient_unknown)
                    && evidence_valid
                    && path_matches_err.is_none()
                {
                    (ChannelPermitState::Permitted, code)
                } else {
                    self.request_async_audit_if_needed(family, Some(s.session_id.clone()), audit_context_id.clone(), now);
                    if self
                        .tracks
                        .get(family)
                        .is_some_and(|t| t.audit_retry_count >= MAX_ASYNC_AUDIT_RETRIES)
                    {
                        (ChannelPermitState::Revoked, "async_audit_retry_wait".into())
                    } else {
                        (ChannelPermitState::Revoked, code)
                    }
                }
            } else {
                self.request_async_audit_if_needed(family, Some(s.session_id.clone()), audit_context_id.clone(), now);
                if self
                    .tracks
                    .get(family)
                    .is_some_and(|t| t.audit_retry_count >= MAX_ASYNC_AUDIT_RETRIES)
                {
                    (
                        ChannelPermitState::Revoked,
                        "async_audit_retry_wait".into(),
                    )
                } else {
                    (
                        ChannelPermitState::PendingVerification,
                        "session_rechecking".into(),
                    )
                }
            }
        } else {
            // Running desktop without a verified session: hold channel in
            // PendingVerification and schedule async full_audit() in background!
            self.request_async_audit_if_needed(family, None, audit_context_id.clone(), now);
            if self
                .tracks
                .get(family)
                .is_some_and(|t| t.audit_retry_count >= MAX_ASYNC_AUDIT_RETRIES)
            {
                (
                    ChannelPermitState::Revoked,
                    "async_audit_retry_wait".into(),
                )
            } else {
                (
                    ChannelPermitState::PendingVerification,
                    "initial_audit_pending".into(),
                )
            }
        };

        if desired_state == ChannelPermitState::Permitted {
            match self.execute_supervision_phase(
                family,
                session.as_ref(),
                agent_watch_core::microkernel_catalog::LifecyclePhase::Runtime,
                agent_watch_core::scheduler::PhasePurpose::RuntimeSupervision,
                None,
                Some(&latest_egress),
                now,
            ) {
                Ok((plan, report)) => {
                    // Check any custom vertical feature's required runtime receipts (excluding
                    // `process_discovery`'s post-enforcement receipts which are verified against
                    // `ChannelEnforcer` receipts after `issue_family_command`).
                    let mut emitted: Vec<String> = Vec::new();
                    for tr in &report.task_receipts {
                        for sr in &tr.service_receipts {
                            if !emitted.contains(sr) {
                                emitted.push(sr.clone());
                            }
                        }
                    }
                    let custom_missing = plan
                        .tasks
                        .iter()
                        .filter(|t| t.feature_id != "process_discovery")
                        .find_map(|t| t.verify_service_receipts(&emitted).err());
                    if let Some(err) = custom_missing {
                        if let Some(track) = self.tracks.get_mut(family) {
                            track.latest_runtime_phase_report = Some(report);
                            track.latest_runtime_phase_error = Some(err.clone());
                        }
                        desired_state = ChannelPermitState::Revoked;
                        reason_code = err.code;
                    } else if let Some(track) = self.tracks.get_mut(family) {
                        track.latest_runtime_phase_report = Some(report);
                        track.latest_runtime_phase_error = None;
                    }
                }
                Err(err) => {
                    if let Some(track) = self.tracks.get_mut(family) {
                        track.latest_runtime_phase_report = None;
                        track.latest_runtime_phase_error = Some(err.clone());
                    }
                    desired_state = ChannelPermitState::Revoked;
                    reason_code = err.code;
                }
            }
        }

        if desired_state == ChannelPermitState::Revoked {
            match self.execute_supervision_phase(
                family,
                session.as_ref(),
                agent_watch_core::microkernel_catalog::LifecyclePhase::Anomaly,
                agent_watch_core::scheduler::PhasePurpose::AnomalyResponse,
                None,
                Some(&latest_egress),
                now,
            ) {
                Ok((_, report)) => {
                    if let Some(track) = self.tracks.get_mut(family) {
                        track.latest_anomaly_phase_report = Some(report);
                        track.latest_anomaly_phase_error = None;
                    }
                }
                Err(err) => {
                    if let Some(track) = self.tracks.get_mut(family) {
                        track.latest_anomaly_phase_report = None;
                        track.latest_anomaly_phase_error = Some(err);
                    }
                }
            }
        }

        self.issue_family_command(family, session.as_ref(), desired_state, &reason_code, now)?;
        self.update_process_intent(family, session.as_ref(), process_risk.as_deref(), process_deadline, process_evidence_current, now);
        Ok(())
    }

    fn request_async_audit_if_needed(
        &mut self,
        family: &str,
        session_id: Option<String>,
        context_id: Option<String>,
        now: f64,
    ) {
        let current_vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| o.epoch.clone());
        let adopted = self.family_adopts_external_desktop(family);
        let Some(track) = self.tracks.get_mut(family) else {
            return;
        };
        // A verified live inventory is required, independent of launch source.
        // Incomplete inventory retains known members and the existing revocation path.
        if track.processes.is_empty() {
            track.cancel_audit();
            return;
        }
        if let Some(in_flight) = track.audit_in_flight.clone() {
            // Only cancel an in-flight audit when two distinct concrete contexts
            // are observed. Transient unknown egress samples drop `context_id` to
            // `None`, and initial audits compute their own live context end-to-end.
            let context_changed = matches!(
                (&in_flight.context_id, &context_id),
                (Some(previous), Some(current)) if previous != current
            );
            if in_flight.session_id != session_id
                || context_changed
                || in_flight.policy_version != self.saved_policy_version
                || in_flight.vpn_epoch != current_vpn_epoch
            {
                track.cancel_audit();
                track.audit_retry_count = 0;
                track.audit_retry_not_before = None;
                track.audit_last_failure_code = None;
            } else if in_flight.timeout_seconds > 0.0
                && now - in_flight.requested_at >= in_flight.timeout_seconds
            {
                // Logic Fix 4: Timeout cleanup so a hung or lost audit request never
                // wedges `audit_in_flight` forever.
                track.cancel_audit();
                track.audit_retry_count = track.audit_retry_count.saturating_add(1);
                track.audit_last_failure_code = Some("async_audit_timeout".into());
                track.audit_retry_not_before = Some(now + async_audit_retry_delay(track.audit_retry_count));
            } else {
                return;
            }
        }

        if track
            .audit_retry_not_before
            .is_some_and(|not_before| now < not_before)
        {
            return;
        }

        let unmanaged = self.unmanaged_member_pids.get(family);
        let has_managed_desktop = adopted
            && !track.desktops.is_empty()
            || track
                .desktops
                .iter()
                .any(|(d, _, _)| !unmanaged.is_some_and(|pids| pids.contains(&d.pid)));
        let has_managed_process = adopted
            && !track.processes.is_empty()
            || track
                .processes
                .iter()
                .any(|p| !unmanaged.is_some_and(|pids| pids.contains(&p.pid)));
        self.next_audit_request_id = self.next_audit_request_id.saturating_add(1);
        let req = AsyncAuditRequest {
            request_id: self.next_audit_request_id,
            family: family.into(),
            target: if !has_managed_desktop && has_managed_process {
                match family {
                    "claude" => LaunchTarget::ClaudeCli,
                    "antigravity" => LaunchTarget::AntigravityCli,
                    _ => LaunchTarget::CodexCli,
                }
            } else {
                PolicyCatalog::family(family).and_then(PolicyCatalog::guard_target).unwrap_or_default()
            },
            session_id,
            context_id,
            policy_version: self.saved_policy_version.clone(),
            vpn_epoch: current_vpn_epoch,
            upstream_endpoint: self.upstream_endpoint.clone(),
            requested_at: now,
            timeout_seconds: DEFAULT_ASYNC_AUDIT_TIMEOUT_SECONDS,
            cancellation: Some(Arc::default()),
        };
        if let Some(tx) = &self.audit_tx {
            if tx.send(req.clone()).is_ok() {
                track.audit_in_flight = Some(req);
                track.audit_retry_not_before = None;
            } else {
                track.cancel_audit();
                track.audit_retry_count = track.audit_retry_count.saturating_add(1);
                track.audit_last_failure_code = Some("async_audit_channel_closed".into());
                track.audit_retry_not_before = Some(now + async_audit_retry_delay(track.audit_retry_count));
            }
        } else {
            track.cancel_audit();
            track.audit_retry_count = track.audit_retry_count.saturating_add(1);
            track.audit_last_failure_code = Some("async_audit_worker_missing".into());
            track.audit_retry_not_before = Some(now + async_audit_retry_delay(track.audit_retry_count));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_async_audit_completed(
        &mut self,
        request_id: u64,
        family: &str,
        audit_session_id: Option<String>,
        audit_policy: PolicyVersion,
        requested_at: f64,
        outcome: AsyncAuditOutcome,
        completed_at: f64,
        now: f64,
    ) -> Result<()> {
        let Some(family_spec) = PolicyCatalog::family(family) else {
            return Ok(());
        };
        let sessions = SessionStore::for_family(self.storage.clone(), family_spec.id);
        let receipts_store = ReceiptStore {
            storage: self.storage.clone(),
        };
        let current_session = self.load_channel_session(family_spec.id, now)?;
        let current_session_id = current_session.as_ref().map(|s| s.session_id.clone());
        let current_vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| o.epoch.clone());

        // Logic Fix 4: Match `request_id` against `track.audit_in_flight` before
        // clearing `audit_in_flight` or applying the outcome.
        let (matched_in_flight, stale, timeout_limit, audit_target, audit_vpn_epoch) = {
            let Some(track) = self.tracks.get_mut(family) else {
                return Ok(());
            };
            let Some(in_flight) = track.audit_in_flight.as_ref() else {
                return Ok(());
            };
            if in_flight.request_id != request_id {
                return Ok(());
            }
            let timeout_limit = in_flight.timeout_seconds;
            let audit_target = in_flight.target;
            let audit_vpn_epoch = in_flight.vpn_epoch.clone();
            let accepted_unaffected = track
                .accepted_in_flight_audit_policies
                .contains(&audit_policy);
            track.accepted_in_flight_audit_policies.clear();
            track.cancel_audit();
            let invalidated_since_request = track
                .evidence_invalidated_at
                .is_some_and(|invalidated_at| invalidated_at > requested_at);
            let vpn_epoch_changed = current_vpn_epoch.is_some()
                && audit_vpn_epoch != current_vpn_epoch;
            let policy_matches =
                audit_policy == self.saved_policy_version || accepted_unaffected;
            let is_stale = !policy_matches
                || audit_session_id != current_session_id
                || invalidated_since_request
                || vpn_epoch_changed;
            (true, is_stale, timeout_limit, audit_target, audit_vpn_epoch)
        };
        if !matched_in_flight {
            return Ok(());
        }
        if stale {
            self.evaluate_family(family, now)?;
            if let Some(track) = self.tracks.get_mut(family) {
                let needs_retry = track.audit_in_flight.is_none()
                    && track.audit_retry_not_before.is_none()
                    && !track.processes.is_empty()
                    && !track
                        .current_permit
                        .as_ref()
                        .is_some_and(|p| p.state == ChannelPermitState::Permitted);
                if needs_retry {
                    track.audit_retry_not_before = Some(now + 0.2);
                }
            }
            return Ok(());
        }

        let vpn_match = self.compute_vpn_match(now);
        self.latest_vpn_match = vpn_match.clone();
        if let Some(ref vm) = vpn_match {
            if !vm.is_matched() {
                return self.issue_family_command(
                    family,
                    current_session.as_ref(),
                    ChannelPermitState::Revoked,
                    vm.reason_code(),
                    now,
                );
            }
        }

        let (audit, egress) = match outcome {
            AsyncAuditOutcome::Succeeded { audit, egress } => {
                if session::audit_target(&audit) != audit_target {
                    return self.record_async_audit_failure(family, current_session.as_ref(),
                        "audit_target_changed", now);
                }
                if !now.is_finite() || !requested_at.is_finite() || !completed_at.is_finite() || completed_at < requested_at
                    || completed_at > now + CLOCK_ROLLBACK_TOLERANCE_SECONDS
                    || (timeout_limit > 0.0 && ((completed_at - requested_at) >= timeout_limit
                        || (now - requested_at) >= timeout_limit))
                {
                    return self.record_async_audit_failure(
                        family,
                        current_session.as_ref(),
                        "async_audit_timeout",
                        now,
                    );
                }
                // A completed probe can still carry an unready audit, stale
                // epoch, or rejected recovery evidence. Only a committed
                // verified adoption/recovery resets consecutive failures.
                (audit, egress)
            }
            AsyncAuditOutcome::Failed { code, .. } => {
                let reason = if code.trim().is_empty() {
                    "async_audit_failed"
                } else {
                    code.as_str()
                };
                return self.record_async_audit_failure(
                    family,
                    current_session.as_ref(),
                    reason,
                    now,
                );
            }
            AsyncAuditOutcome::TimedOut { .. } => {
                return self.record_async_audit_failure(
                    family,
                    current_session.as_ref(),
                    "async_audit_timeout",
                    now,
                );
            }
        };

        // When VPN supervision is active (`current_vpn_epoch` is Some), the audit egress
        // evidence MUST already carry the actual sampled `vpn_epoch` matching both the
        // request epoch and current epoch; never backfill `vpn_epoch` from the request.
        if let Some(ref expected_epoch) = current_vpn_epoch {
            let sampled_epoch = ControlledPathEvidence::parse(&egress).and_then(|ev| ev.vpn_epoch);
            if sampled_epoch.as_ref() != Some(expected_epoch)
                || (audit_vpn_epoch.is_some() && sampled_epoch != audit_vpn_epoch)
            {
                return self.record_async_audit_failure(
                    family,
                    current_session.as_ref(),
                    "recovery_vpn_epoch_mismatch",
                    now,
                );
            }
        }
        if Egress::fresh(&egress, now, session::GUARD_EGRESS_TTL).is_some() {
            if let Some(track) = self.tracks.get_mut(family) {
                track.clear_transient_egress_failures();
            }
            self.latest_egress.insert(family.to_string(), egress.clone());
            self.sync_live_egress_from_raw(&egress, Some(&audit), now);
        }

        // Case 1: Recovering an existing revoked channel via `verify_channel_recovery_with_vpn_epoch`
        let was_revoked = self
            .tracks
            .get(family)
            .and_then(|t| t.current_permit.clone())
            .filter(|p| p.state == ChannelPermitState::Revoked && current_session.is_some());

        if let Some(previous_permit) = was_revoked {
            let revoked_at = self
                .tracks
                .get(family)
                .and_then(|t| t.revoked_at)
                .unwrap_or(previous_permit.issued_at);
            let next_gen = self
                .tracks
                .get(family)
                .map(|t| t.permit_generation + 1)
                .unwrap_or(2);
            let next_seq = self
                .tracks
                .get(family)
                .map(|t| t.command_seq + 1)
                .unwrap_or(2);
            // Full AuditStore receipts omit grants_launch_permission; display
            // receipts explicitly set it false. Match the existing launch
            // contract instead of requiring a field the producer never emits.
            let audit_ready = audit["ready"] == true
                && audit["grants_launch_permission"] != false
                && audit["policy"].as_str() == Some(audit_policy.policy_digest.as_str())
                && !matches!(audit["purpose"].as_str(),
                    Some("environment_detection" | "launch_requirements_preview" | "scoped_detection"))
                && audit.pointer("/context_transition/state").and_then(Value::as_str) == Some("stable");
            let audit_observed_at = audit["observed_at"].as_f64().unwrap_or(completed_at);
            let context_id = audit["context_id"].as_str().filter(|s| !s.is_empty()).unwrap_or("");

            match verify_channel_recovery_with_vpn_epoch(
                &previous_permit,
                revoked_at,
                audit_session_id.as_deref(),
                audit_ready,
                audit_observed_at,
                &audit_policy,
                &egress,
                current_session_id.as_deref(),
                &self.saved_policy_version,
                current_vpn_epoch.as_ref(),
                context_id,
                next_gen,
                next_seq,
                now,
                DEFAULT_PERMIT_TTL,
            ) {
                Ok(mut recovered_permit) => {
                    recovered_permit.backend = self.config.effective_network_backend();
                    recovered_permit.coverage_scope = self.coverage_scopes.get(family).cloned();
                    if let Some(obs) = self.latest_vpn_observation.as_ref() {
                        if obs.valid_until <= now {
                            return self.record_async_audit_failure(
                                family,
                                current_session.as_ref(),
                                "vpn_observation_stale",
                                now,
                            );
                        }
                        if (obs.valid_until - now) < min_permit_issuance_margin(obs) {
                            return self.record_async_audit_failure(
                                family,
                                current_session.as_ref(),
                                "vpn_refresh_pending",
                                now,
                            );
                        }
                        recovered_permit.valid_until =
                            recovered_permit.valid_until.min(obs.valid_until);
                    }
                    if let Some(s) = current_session.as_ref() {
                        if let Some(exit) =
                            Egress::fresh(&egress, now, session::GUARD_EGRESS_TTL)
                        {
                            if exit.ip != s.baseline.ip {
                                return self.record_async_audit_failure(
                                    family,
                                    current_session.as_ref(),
                                    "egress_ip_changed",
                                    now,
                                );
                            }
                            if exit.country != s.baseline.country {
                                return self.record_async_audit_failure(
                                    family,
                                    current_session.as_ref(),
                                    "egress_country_changed",
                                    now,
                                );
                            }
                            let mut restored = s.clone();
                            restored.state = Phase::Active;
                            restored.context_id = context_id.to_string();
                            restored.baseline = session::Egress {
                                ip: s.baseline.ip.clone(),
                                country: s.baseline.country.clone(),
                                observed_at: exit.observed_at,
                                source: exit.source,
                            };
                            restored.reason = None;
                            if !self.session_baseline_geo.contains_key(&restored.session_id) {
                                self.record_session_baseline_geo(
                                    &restored.session_id,
                                    &restored.baseline.ip,
                                    Some(&audit),
                                    Some(&egress),
                                );
                            }
                            match self.execute_supervision_phase(
                                family,
                                Some(&restored),
                                agent_watch_core::microkernel_catalog::LifecyclePhase::Recover,
                                agent_watch_core::scheduler::PhasePurpose::Recovery,
                                Some(&audit),
                                Some(&egress),
                                now,
                            ) {
                                Ok((rec_plan, rec_report)) => {
                                    let mut rec_receipts: Vec<String> = Vec::new();
                                    for tr in &rec_report.task_receipts {
                                        for sr in &tr.service_receipts {
                                            if !rec_receipts.contains(sr) {
                                                rec_receipts.push(sr.clone());
                                            }
                                        }
                                    }
                                    if let Err(rec_err) =
                                        agent_watch_core::scheduler::verify_all_plan_service_receipts(
                                            &rec_plan,
                                            &rec_receipts,
                                        )
                                    {
                                        if let Some(track) = self.tracks.get_mut(family) {
                                            track.latest_recovery_phase_report = Some(rec_report);
                                            track.latest_recovery_phase_error = Some(rec_err.clone());
                                        }
                                        return self.record_async_audit_failure_with_error(
                                            family,
                                            current_session.as_ref(),
                                            &rec_err.code,
                                            Some(&rec_err),
                                            now,
                                        );
                                    }
                                    if let Some(track) = self.tracks.get_mut(family) {
                                        track.latest_recovery_phase_report = Some(rec_report);
                                        track.latest_recovery_phase_error = None;
                                    }
                                }
                                Err(rec_err) => {
                                    if let Some(track) = self.tracks.get_mut(family) {
                                        track.latest_recovery_phase_report = None;
                                        track.latest_recovery_phase_error = Some(rec_err.clone());
                                    }
                                    return self.record_async_audit_failure_with_error(
                                        family,
                                        current_session.as_ref(),
                                        &rec_err.code,
                                        Some(&rec_err),
                                        now,
                                    );
                                }
                            }
                            return self.commit_channel_recovery(
                                family, &sessions, s, &restored, recovered_permit, requested_at, now,
                            );
                        }
                    }
                    self.record_async_audit_failure(family, current_session.as_ref(),
                        "recovery_session_unavailable", now)?;
                }
                Err(err) => {
                    // Keep channel revoked when recovery verification fails
                    let updated = sessions.load(now)?;
                    self.record_async_audit_failure_with_error(
                        family,
                        updated.as_ref(),
                        "recovery_verification_failed",
                        Some(&err),
                        now,
                    )?;
                }
            }
            return Ok(());
        }

        // Case 2: One adoption path for desktops, CLIs and retained children.
        if current_session.is_none() {
            let processes = self.tracks.get(family).map(|t| t.processes.clone()).unwrap_or_default();
            if processes.is_empty() {
                // Observed desktops alone do not confer managed membership.
                // Bound repeat diagnostics instead of immediately running the
                // same successful-but-inapplicable audit on every event.
                return self.record_async_audit_failure(family, None, "audit_target_unmanaged", now);
            }
            match sessions.begin_channel_verified(&receipts_store, &audit, &egress, &processes, now) {
                Ok(adopted) => {
                    self.record_session_baseline_geo(
                        &adopted.session_id,
                        &adopted.baseline.ip,
                        Some(&audit),
                        Some(&egress),
                    );
                    return self.commit_channel_adoption(family, &sessions, &adopted, now);
                }
                Err(err) => {
                    let enriched = enrich_audit_rejection_error(&err, &audit);
                    return self.record_async_audit_failure_with_error(
                        family,
                        None,
                        "initial_audit_rejected",
                        Some(&enriched),
                        now,
                    );
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn checked_session_authorization_lock<'a>(
        &mut self,
        family: &str,
        sessions: &'a SessionStore,
        expected: &session::Session,
        requested_at: Option<f64>,
        now: f64,
        busy_code: &str,
        changed_code: &str,
    ) -> Result<Option<crate::session_store::LockedSession<'a>>> {
        let session_lock = match sessions.lock() {
            Ok(lock) => lock,
            Err(error) if error.code == "busy" => {
                // The session may already be Active after adoption. Establish
                // a recovery fence so fast observations cannot skip a new audit.
                self.issue_family_command(family, Some(expected), ChannelPermitState::Revoked, busy_code, now)?;
                self.record_async_audit_failure(family, Some(expected), busy_code, now)?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let current = session_lock.load(now)?;
        let risk_after_request = requested_at.is_some_and(|requested_at| current.as_ref().is_some_and(|s| {
            s.locked_at.is_some_and(|at| at > requested_at)
                || s.reason.as_ref().is_some_and(|reason| reason.observed_at > requested_at)
                || s.last_reason.as_ref().is_some_and(|reason| reason.observed_at > requested_at)
        }));
        if current.as_ref() != Some(expected) || risk_after_request {
            self.issue_family_command(family, current.as_ref(), ChannelPermitState::Revoked, changed_code, now)?;
            self.record_async_audit_failure(family, current.as_ref(), changed_code, now)?;
            return Ok(None);
        }
        Ok(Some(session_lock))
    }

    fn commit_channel_adoption(
        &mut self,
        family: &str,
        sessions: &SessionStore,
        adopted: &session::Session,
        now: f64,
    ) -> Result<()> {
        let Some(_session_lock) = self.checked_session_authorization_lock(
            family, sessions, adopted, None, now, "adoption_session_busy", "adoption_session_changed",
        )? else { return Ok(()); };
        self.issue_family_command(family, Some(adopted), ChannelPermitState::Permitted,
            "session_adopted", now)?;
        self.reset_audit_retry_after_commit(family);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_channel_recovery(
        &mut self,
        family: &str,
        sessions: &SessionStore,
        expected: &session::Session,
        restored: &session::Session,
        recovered_permit: ChannelPermit,
        requested_at: f64,
        now: f64,
    ) -> Result<()> {
        let Some(session_lock) = self.checked_session_authorization_lock(
            family, sessions, expected, Some(requested_at), now, "recovery_session_busy", "recovery_session_changed",
        )? else { return Ok(()); };
        let persist = || session_lock.persist_recovery(restored);
        #[cfg(test)]
        let persisted = self.recovery_persist_failure.clone().map_or_else(persist, Err);
        #[cfg(not(test))]
        let persisted = persist();
        if let Err(error) = persisted {
            if let Some(logger) = &self.diagnostics {
                logger.persistence_failed(self.diagnostic(Some(family), "persist_recovered_session"), &error, now);
            }
            return self.record_async_audit_failure(
                family, Some(expected), "recovery_session_persist_failed", now,
            );
        }
        // Keep the transaction lock through command application: no collector
        // may replace the checked session between persistence and authorization.
        self.apply_permit_to_enforcer(family, recovered_permit, now)?;
        self.reset_audit_retry_after_commit(family);
        Ok(())
    }

    fn reset_audit_retry_after_commit(&mut self, family: &str) {
        if let Some(track) = self.tracks.get_mut(family) {
            // Command construction can still downgrade an expired permit.
            if track.current_permit.as_ref().is_some_and(|permit| {
                permit.state == ChannelPermitState::Permitted
                    || (permit.state == ChannelPermitState::PendingVerification
                        && permit.reason_code == "vpn_refresh_pending")
            }) {
                track.audit_retry_count = 0;
                track.audit_retry_not_before = None;
                track.audit_last_failure_code = None;
            }
        }
    }

    fn record_async_audit_failure(
        &mut self,
        family: &str,
        session: Option<&session::Session>,
        failure_code: &str,
        now: f64,
    ) -> Result<()> {
        self.record_async_audit_failure_with_error(family, session, failure_code, None, now)
    }

    fn record_async_audit_failure_with_error(
        &mut self,
        family: &str,
        session: Option<&session::Session>,
        failure_code: &str,
        error: Option<&CoreError>,
        now: f64,
    ) -> Result<()> {
        if let (Some(logger), Some(err)) = (&self.diagnostics, error) {
            let mut diagnostic = self.diagnostic(Some(family), "audit_rejected");
            diagnostic.reason_code = Some(failure_code.into());
            diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(err));
            logger.record(diagnostic, now);
        }
        let deterministic_rejection =
            error.is_some_and(|err| is_deterministic_audit_rejection(&err.code));
        let (retries_exhausted, was_revoked) = {
            let Some(track) = self.tracks.get_mut(family) else {
                return Ok(());
            };
            let is_cleanup_pending = failure_code == "audit_cleanup_pending";
            let delay = if is_cleanup_pending {
                track.audit_cleanup_pending_count =
                    track.audit_cleanup_pending_count.saturating_add(1);
                if track.audit_cleanup_pending_count >= 12 {
                    track.audit_retry_count = track.audit_retry_count.saturating_add(1);
                }
                (0.25 * (2u32.pow(track.audit_cleanup_pending_count.saturating_sub(1).min(4)) as f64))
                    .min(4.0)
            } else {
                track.audit_cleanup_pending_count = 0;
                track.audit_retry_count = track.audit_retry_count.saturating_add(1);
                async_audit_retry_delay_for(track.audit_retry_count, deterministic_rejection)
            };
            track.audit_retry_not_before = Some(now + delay);
            let exhausted = track.audit_retry_count >= MAX_ASYNC_AUDIT_RETRIES;
            let code = if exhausted {
                "async_audit_retry_wait".to_string()
            } else if let Some(err) = error {
                format!("{failure_code}:{}", err.code)
            } else {
                failure_code.to_string()
            };
            track.audit_last_failure_code = Some(code);
            let was_revoked = track
                .current_permit
                .as_ref()
                .is_some_and(|p| p.state == ChannelPermitState::Revoked);
            (exhausted, was_revoked)
        };
        let (state, reason) = if retries_exhausted {
            (ChannelPermitState::Revoked, "async_audit_retry_wait")
        } else if was_revoked {
            (ChannelPermitState::Revoked, failure_code)
        } else {
            (ChannelPermitState::PendingVerification, failure_code)
        };
        self.issue_family_command(family, session, state, reason, now)
    }

    fn issue_family_command(
        &mut self,
        family: &str,
        session: Option<&session::Session>,
        desired_state: ChannelPermitState,
        reason_code: &str,
        now: f64,
    ) -> Result<()> {
        let allowed_processes = self.enforcement_processes(family);
        let members = self
                .tracks
                .get(family)
                .map(|t| {
                    t.desktops
                        .iter()
                        .filter(|(desktop, main, _)| *main && allowed_processes.iter().any(|token|
                            token.pid == desktop.pid && token.start_seconds == desktop.start_seconds
                                && token.start_microseconds == desktop.start_microseconds))
                        .map(|(d, _, _)| d.clone())
                        .collect()
                })
                .unwrap_or_default();
        let session_id = session.map(|s| s.session_id.clone());
        let context_id = session.map(|s| s.context_id.clone()).filter(|s| !s.is_empty());
        let baseline_ip = session.map(|s| s.baseline.ip.clone()).filter(|s| !s.is_empty());
        let backend = self.config.effective_network_backend();
        let vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| o.epoch.clone());
        let coverage_scope = self.coverage_scopes.get(family).cloned();

        // Logic Fix 1: Cap `valid_until` by key evidence expiration time (and VPN
        // observation expiration when present), and refuse to issue `Permitted` if
        // egress evidence has already expired or if a newly-granted permit would
        // inherit a nearly-expired VPN observation that would bounce into hard
        // revocation (`permit_lease_expired`) milliseconds after issuance.
        let currently_permitted = self
            .tracks
            .get(family)
            .and_then(|t| t.current_permit.as_ref())
            .is_some_and(|p| p.state == ChannelPermitState::Permitted);
        let vpn_margin_short = !currently_permitted
            && self.latest_vpn_observation.as_ref().is_some_and(|obs| {
                obs.valid_until > now && (obs.valid_until - now) < min_permit_issuance_margin(obs)
            });
        let (effective_desired_state, effective_reason, valid_until) =
            if desired_state == ChannelPermitState::Permitted {
                match Egress::fresh(self.latest_egress.get(family).unwrap_or(&Value::Null), now, session::GUARD_EGRESS_TTL) {
                    Some(exit) if exit.observed_at + session::GUARD_EGRESS_TTL > now => {
                        let evidence_expires_at = exit.observed_at + session::GUARD_EGRESS_TTL;
                        let mut capped = (now + DEFAULT_PERMIT_TTL).min(evidence_expires_at);
                        if let Some(obs) = self.latest_vpn_observation.as_ref() {
                            capped = capped.min(obs.valid_until);
                        }
                        if capped <= now {
                            (
                                ChannelPermitState::Revoked,
                                "vpn_observation_stale".to_string(),
                                now + DEFAULT_PERMIT_TTL,
                            )
                        } else if vpn_margin_short {
                            (
                                ChannelPermitState::PendingVerification,
                                "vpn_refresh_pending".to_string(),
                                now + DEFAULT_PERMIT_TTL,
                            )
                        } else {
                            (
                                ChannelPermitState::Permitted,
                                reason_code.to_string(),
                                capped,
                            )
                        }
                    }
                    _ => (
                        ChannelPermitState::Revoked,
                        "egress_evidence_expired".to_string(),
                        now + DEFAULT_PERMIT_TTL,
                    ),
                }
            } else {
                (
                    desired_state,
                    reason_code.to_string(),
                    now + DEFAULT_PERMIT_TTL,
                )
            };

        // Do not replace a command on every observation tick: execution receipts
        // need a stable sequence to match. Renew only near lease expiry.
        if self.tracks.get(family).is_some_and(|track| {
            track.current_permit.as_ref().is_some_and(|p| {
                p.state == effective_desired_state && p.reason_code == effective_reason
                    && p.command_seq == track.command_seq && p.permit_generation == track.permit_generation
                    && p.session_id == session_id && p.policy_version == self.saved_policy_version
                    && p.context_id == context_id && p.baseline_ip == baseline_ip
                    && p.members == members && allowed_processes == track.commanded_processes
                    && p.backend == backend && p.coverage_scope == coverage_scope
                    && (p.state != ChannelPermitState::Permitted || p.vpn_epoch == vpn_epoch)
                    && now >= p.issued_at
                    && (!matches!(
                        p.state,
                        ChannelPermitState::Permitted | ChannelPermitState::PendingVerification
                    ) || (now < p.valid_until
                        && p.valid_until <= valid_until
                        && (p.valid_until == valid_until
                            || p.valid_until - now > PERMIT_RENEWAL_LEAD_SECONDS)))
            })
        }) { return Ok(()); }

        let (permit_generation, command_seq) = {
            let track = self
                .tracks
                .entry(family.into())
                .or_insert_with(FamilyRuntimeTrack::new);
            track.end_process_authority();
            let session_changed = track.session_id != session_id;
            let state_changed = track
                .current_permit
                .as_ref()
                .is_some_and(|p| p.state != effective_desired_state);
            if session_changed || state_changed {
                track.permit_generation = track.permit_generation.saturating_add(1);
            }
            if effective_desired_state == ChannelPermitState::Revoked && state_changed {
                track.revoked_at = Some(now);
                track.evidence_invalidated_at = Some(now);
            }
            if effective_desired_state == ChannelPermitState::Revoked
                && effective_reason == "channel_inventory_incomplete"
            {
                let was_permitted = track
                    .current_permit
                    .as_ref()
                    .is_some_and(|p| p.state == ChannelPermitState::Permitted);
                track.revoked_only_by_inventory =
                    !session_changed && (was_permitted || track.revoked_only_by_inventory);
            } else {
                track.revoked_only_by_inventory = false;
            }
            track.session_id = session_id.clone();
            track.command_seq = track.command_seq.saturating_add(1);
            (track.permit_generation, track.command_seq)
        };

        let permit = ChannelPermit {
            family: family.into(),
            session_id,
            policy_version: self.saved_policy_version.clone(),
            permit_generation,
            command_seq,
            state: effective_desired_state,
            reason_code: effective_reason,
            issued_at: now,
            valid_until,
            context_id,
            baseline_ip,
            members,
            backend,
            vpn_epoch,
            coverage_scope,
        };
        self.apply_permit_to_enforcer(family, permit, now)
    }

    /// Supervision includes external launches; network permission still requires
    /// the existing verified gateway coverage from the same inventory.
    fn enforcement_processes(&self, family: &str) -> Vec<BoundProcessToken> {
        self.tracks.get(family).into_iter().flat_map(|track| &track.processes)
            .filter(|token| self.coverage_scopes.get(family).is_none_or(|scope|
                scope.protected_pids.contains(&token.pid) && !scope.unprotected_pids.contains(&token.pid)))
            .cloned().collect()
    }

    fn apply_permit_to_enforcer(
        &mut self,
        family: &str,
        permit: ChannelPermit,
        now: f64,
    ) -> Result<()> {
        let allowed_processes = self.enforcement_processes(family);
        let command = ChannelEnforcementCommand {
            family: family.into(),
            session_id: permit.session_id.clone(),
            policy_version: permit.policy_version.clone(),
            permit_generation: permit.permit_generation,
            command_seq: permit.command_seq,
            target_executor_boot_id: self.expected_executor_boot_id.clone(),
            permit: permit.clone(),
            allowed_processes,
            upstream_endpoint: self.upstream_endpoint.clone(),
            issued_at: now,
        };
        let silent_renewal = matches!(
            permit.state,
            ChannelPermitState::Permitted | ChannelPermitState::PendingVerification
        ) && self.tracks.get(family).is_some_and(|t| {
            let enforcement_matches = |st: ChannelEnforcementState| match permit.state {
                ChannelPermitState::Permitted => st == ChannelEnforcementState::Forwarding,
                ChannelPermitState::PendingVerification => matches!(
                    st,
                    ChannelEnforcementState::PendingVerification
                        | ChannelEnforcementState::Blocked
                ),
                ChannelPermitState::Revoked => st == ChannelEnforcementState::Blocked,
            };
            t.permit_generation == permit.permit_generation
                && t.session_id == permit.session_id
                && t.policy_sync_state == PolicySyncState::Applied
                && t.current_permit.as_ref().is_some_and(|old| {
                    old.state == permit.state
                        && old.reason_code == permit.reason_code
                        && old.policy_version == permit.policy_version
                        && (permit.state != ChannelPermitState::Permitted
                            || old.vpn_epoch == permit.vpn_epoch)
                })
                && t.latest_receipt.as_ref().is_some_and(|old_r| {
                    enforcement_matches(old_r.enforcement_state)
                        && old_r.error_code.is_none()
                })
                && (permit.state == ChannelPermitState::Permitted
                    || t.commanded_processes == command.allowed_processes)
        });
        if let Some(track) = self.tracks.get_mut(family) {
            track.commanded_processes = command.allowed_processes.clone();
            track.session_id = permit.session_id.clone();
            track.permit_generation = permit.permit_generation;
            track.command_seq = permit.command_seq;
            track.current_permit = Some(permit);
            track.policy_sync_state = PolicySyncState::PendingApply;
            track.latest_receipt = None;
        }
        if !silent_renewal {
            if let Some(logger) = &self.diagnostics {
                let mut diagnostic = self.diagnostic(Some(family), "command_issued");
                diagnostic.state = serde_json::to_value(command.permit.state).ok().and_then(|v| v.as_str().map(str::to_owned));
                diagnostic.reason_code = Some(command.permit.reason_code.clone());
                logger.record(diagnostic, now);
            }
        }
        if let Some(enforcer) = self.enforcer.clone() {
            match enforcer.apply_command(&command, now) {
                Ok(receipt) => {
                    let received_at = self.inline_receipt_clock.map_or(now, |clock| clock());
                    self.ingest_receipt_inner(receipt, received_at, silent_renewal)?;
                    return Ok(());
                }
                Err(error) => {
                    if let Some(logger) = &self.diagnostics {
                        let mut diagnostic = self.diagnostic(Some(family), "command_failed");
                        diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(&error));
                        logger.record(diagnostic, now);
                    }
                    if let Some(track) = self.tracks.get_mut(family) {
                        track.policy_sync_state = PolicySyncState::ApplyFailed;
                        track.latest_receipt = None;
                    }
                }
            }
        }
        self.refresh_verdict_and_emit(family, now);
        Ok(())
    }

    /// Earliest remaining boundary for proactive controlled-path egress renewal
    /// (`observed_at + 2/3 * GUARD_EGRESS_TTL` = `600s`) when active supervised
    /// families exist, preventing false 900s `egress_evidence_expired` cutoffs.
    pub fn next_proactive_egress_renewal_at(&self) -> Option<f64> {
        let lead_interval = session::GUARD_EGRESS_TTL * 2.0 / 3.0;
        let mut earliest: Option<f64> = None;
        for (family, track) in &self.tracks {
            let has_active_members = !track.desktops.is_empty() || !track.processes.is_empty();
            let is_permitted = track
                .current_permit
                .as_ref()
                .is_some_and(|p| p.state == ChannelPermitState::Permitted);
            if !has_active_members && !is_permitted {
                continue;
            }
            let due = self
                .latest_egress
                .get(family)
                .and_then(|raw| raw.get("observed_at").and_then(Value::as_f64))
                .filter(|at| at.is_finite() && *at > 0.0)
                .map(|at| at + lead_interval);
            let reprobe = track
                .transient_egress_failure_at
                .filter(|at| at.is_finite() && *at > 0.0)
                .map(|at| at + TRANSIENT_EGRESS_REPROBE_DELAY_SECONDS);
            for at in [due, reprobe].into_iter().flatten() {
                earliest = Some(earliest.map_or(at, |prev| prev.min(at)));
            }
        }
        earliest
    }

    /// Earliest remaining boundary for the authority's existing deadline path.
    /// A receipt arriving while the loop sleeps replaces the old schedule.
    pub fn next_evidence_deadline(&self, after: f64) -> Option<f64> {
        if !self.config.enabled || !self.config.guard_enabled {
            return None;
        }
        let mut next: Option<f64> = None;
        let mut consider = |at: f64| {
            if at.is_finite() && at > after { next = Some(next.map_or(at, |old| old.min(at))); }
        };
        if let Some(vpn) = &self.latest_vpn_observation { consider(vpn.valid_until); }
        for track in self.tracks.values() {
            if let Some(permit) = &track.current_permit {
                consider(permit.valid_until);
                if matches!(
                    permit.state,
                    ChannelPermitState::Permitted | ChannelPermitState::PendingVerification
                ) {
                    if let Some(renew_at) = permit_renewal_wakeup(permit.issued_at, permit.valid_until) {
                        consider(renew_at);
                    }
                }
                if self.enforcer.is_some() {
                    let interval = MAX_ENFORCEMENT_RECEIPT_AGE / 3.0;
                    let due = track.latest_receipt.as_ref().map_or(permit.issued_at, |r| r.observed_at + interval);
                    consider(track.last_receipt_refresh_attempt.map_or(due, |at| due.max(at + interval)));
                }
            }
            if let Some(r) = &track.latest_receipt { consider(r.observed_at + MAX_ENFORCEMENT_RECEIPT_AGE); }
            if track.audit_in_flight.is_none() {
                if let Some(at) = track.audit_retry_not_before {
                    consider(at);
                }
            }
            if let Some(intent) = track.process_fence.as_ref().and_then(|f| f.current()) {
                consider(intent.valid_until);
            }
            for r in track.latest_process_receipt.iter().chain(&track.previous_process_receipts) {
                // Process receipt validation includes the last instant of its window.
                consider((r.observed_at + crate::process_disposition::RECEIPT_TTL).next_up());
            }
        }
        next
    }

    fn refresh_execution_receipt(&mut self, family: &str, now: f64) -> Result<(f64, bool)> {
        let Some(enforcer) = self.enforcer.clone() else { return Ok((now, false)); };
        let Some(track) = self.tracks.get_mut(family) else { return Ok((now, false)); };
        // Deadline ticks can be frequent. Refresh well before evidence expires,
        // and bound retry/write load when an executor is unavailable.
        let refresh_interval = MAX_ENFORCEMENT_RECEIPT_AGE / 3.0;
        let due = |at: f64| !at.is_finite() || at > now || now >= at + refresh_interval;
        if track.current_permit.is_none()
            || !track.latest_receipt.as_ref().is_none_or(|receipt| due(receipt.observed_at))
            || !track.last_receipt_refresh_attempt.is_none_or(due)
        {
            return Ok((now, false));
        }
        track.last_receipt_refresh_attempt = Some(now);
        match enforcer.receipt_for(family, now) {
            Ok(Some(receipt)) => {
                let received_at = self.inline_receipt_clock.map_or(now, |clock| clock());
                let accepted = self.ingest_receipt(receipt, received_at)?;
                Ok((received_at, accepted))
            }
            Ok(None) => Ok((now, false)),
            Err(error) => {
                if let Some(logger) = &self.diagnostics {
                    let mut diagnostic = self.diagnostic(Some(family), "receipt_refresh_failed");
                    diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(&error));
                    logger.record(diagnostic, now);
                }
                Ok((now, false))
            }
        }
    }

    fn ingest_receipt(&mut self, receipt: ChannelEnforcementReceipt, receiver_now: f64) -> Result<bool> {
        self.ingest_receipt_inner(receipt, receiver_now, false)
    }

    fn ingest_receipt_inner(
        &mut self,
        receipt: ChannelEnforcementReceipt,
        receiver_now: f64,
        silent_renewal: bool,
    ) -> Result<bool> {
        if !self.config.enabled || !self.config.guard_enabled {
            return Ok(false);
        }
        let family = receipt.family.clone();
        let expected_boot_id = self.expected_executor_boot_id.clone();
        let mut autonomous_cutoff = None;
        let receipt_for_log = receipt.clone();
        let changed = self.tracks.get(&family).and_then(|t| t.latest_receipt.as_ref()).is_none_or(|old| {
            let steady_forwarding = old.enforcement_state == ChannelEnforcementState::Forwarding
                && receipt.enforcement_state == ChannelEnforcementState::Forwarding
                && old.error_code.is_none()
                && receipt.error_code.is_none();
            old.executor_boot_id != receipt.executor_boot_id
                || old.command_seq != receipt.command_seq
                || old.permit_generation != receipt.permit_generation
                || old.enforcement_state != receipt.enforcement_state
                || old.error_code != receipt.error_code
                || old.new_connections_blocked != receipt.new_connections_blocked
                || (!steady_forwarding && old.active_flows_count != receipt.active_flows_count)
        });
        let accepted = {
            let Some(track) = self.tracks.get_mut(&family) else {
                return Ok(false);
            };
            // Reject stale session, older generation, or out-of-order command receipts
            // so old receipts never overwrite newer state!
            let Some(permit) = track.current_permit.as_ref() else {
                return Ok(false);
            };
            let boot_id_valid = !receipt.executor_boot_id.is_empty() && expected_boot_id
                .as_deref().is_none_or(|exp| exp == receipt.executor_boot_id.as_str());
            let timing_valid = receipt.observed_at + CLOCK_ROLLBACK_TOLERANCE_SECONDS >= permit.issued_at
                && receipt.observed_at <= receiver_now + CLOCK_ROLLBACK_TOLERANCE_SECONDS
                && (receiver_now - receipt.observed_at) < MAX_ENFORCEMENT_RECEIPT_AGE;
            let newer = track.latest_receipt.as_ref().is_none_or(|old| {
                if old.receipt_seq != 0 || receipt.receipt_seq != 0 {
                    receipt.receipt_seq > old.receipt_seq
                } else {
                    receipt.observed_at > old.observed_at
                }
            });
            if receipt.session_id != permit.session_id
                || receipt.permit_generation != permit.permit_generation
                || receipt.command_seq != permit.command_seq
                || receipt.policy_version != self.saved_policy_version
                || receipt.policy_version != permit.policy_version
                || receipt.backend != permit.backend || receipt.vpn_epoch != permit.vpn_epoch
                || receipt.system_extension_active || !boot_id_valid || !timing_valid || !newer
            {
                false
            } else {
                if permit.state == ChannelPermitState::Permitted && receipt.permit_state == ChannelPermitState::Revoked {
                    autonomous_cutoff = Some(receipt.error_code.clone().unwrap_or_else(|| "executor_autonomous_cutoff".into()));
                    track.cancel_audit();
                }
                if receipt.enforcement_state != ChannelEnforcementState::Failed {
                    track.applied_policy_version = Some(receipt.policy_version.clone());
                    track.policy_sync_state = PolicySyncState::Applied;
                } else {
                    track.policy_sync_state = PolicySyncState::ApplyFailed;
                }
                track.latest_receipt = Some(receipt);
                true
            }
        };
        let suppress_steady_log = silent_renewal
            && accepted
            && matches!(
                receipt_for_log.enforcement_state,
                ChannelEnforcementState::Forwarding
                    | ChannelEnforcementState::PendingVerification
                    | ChannelEnforcementState::Blocked
            )
            && receipt_for_log.error_code.is_none();
        if changed && !suppress_steady_log {
            if let Some(logger) = &self.diagnostics {
                let mut diagnostic = self.diagnostic(Some(&family), if accepted { "receipt_received" } else { "receipt_rejected" });
                diagnostic.executor_boot_id = Some(receipt_for_log.executor_boot_id);
                diagnostic.session_id = receipt_for_log.session_id;
                diagnostic.policy_version = Some(receipt_for_log.policy_version);
                diagnostic.permit_generation = Some(receipt_for_log.permit_generation);
                diagnostic.command_seq = Some(receipt_for_log.command_seq);
                diagnostic.source_observed_at = Some(receipt_for_log.observed_at);
                diagnostic.state = serde_json::to_value(receipt_for_log.enforcement_state).ok().and_then(|v| v.as_str().map(str::to_owned));
                diagnostic.reason_code = receipt_for_log.error_code.clone();
                if receipt_for_log.enforcement_state == ChannelEnforcementState::Failed {
                    let code = receipt_for_log.error_code.as_deref().unwrap_or("enforcement_failed");
                    diagnostic.failure = Some(crate::channel_diagnostics::DiagnosticFailure::from_error(&CoreError::new(code, "")));
                }
                logger.record(diagnostic, receiver_now);
            }
        }
        if let Some(reason) = autonomous_cutoff {
            if let Some(spec) = PolicyCatalog::family(&family) {
                let session = self.load_channel_session(spec.id, receiver_now)?;
                // Issue a new authority command and recovery fence. The
                // executor's immutable old command is never edited in place.
                self.issue_family_command(&family, session.as_ref(), ChannelPermitState::Revoked, &reason, receiver_now)?;
                return Ok(true);
            }
        }
        if accepted {
            self.refresh_verdict_and_emit(&family, receiver_now);
        }
        Ok(accepted)
    }

    pub fn ingest_process_receipt(
        &mut self,
        receipt: ProcessDispositionReceipt,
        receiver_now: f64,
    ) -> Result<()> {
        use crate::process_disposition::{result_state, RECEIPT_TTL, RESULT_COMPLETION_GRACE};
        let Some(authority) = receipt.authority.as_ref() else { return Ok(()); };
        let family = receipt.family.clone();
        let Some(track) = self.tracks.get_mut(&family) else { return Ok(()); };
        let targets: std::collections::BTreeSet<_> = authority.target_identities.iter().map(|t| t.pid).collect();
        let completed: std::collections::BTreeSet<_> = receipt.target_results.iter().map(|t| t.pid).collect();
        if !track.pending_process_results.get(&receipt.intent_id).is_some_and(|(expires, fence)|
                receiver_now <= *expires && fence.is_claimed(authority))
            || authority.session_id != receipt.session_id || authority.family != family || authority.intent_id != receipt.intent_id
            || authority.producer_boot_id != self.producer_boot_id
            || authority.action != receipt.action || !matches!(receipt.action.as_str(), "close" | "force")
            || !(receipt.observed_at >= authority.created_at && receipt.observed_at <= authority.valid_until + RESULT_COMPLETION_GRACE
                && (0.0..=RECEIPT_TTL).contains(&(receiver_now - receipt.observed_at)))
            || targets != completed || completed.len() != receipt.target_results.len()
            || receipt.process_execution_state != result_state(&receipt.target_results) || receipt.process_preserved
            || receipt.target_results.iter().any(|r| {
                r.requested_action != (if receipt.action == "force" { "force_quit" } else { "quit" })
                    || !(authority.created_at..=receipt.observed_at).contains(&r.timestamp)
                    || r.terminated != (r.process_state == "confirmed_exit_after_request")
                    || matches!(r.process_state.as_str(), "confirmed_exit_after_request" | "timeout" | "exit_unconfirmed") != r.signal_sent_at.is_some()
                    || r.signal_sent_at.is_some_and(|at| !(authority.created_at..=r.timestamp.min(authority.valid_until)).contains(&at))
            })
        { return Ok(()); }
        let current = track.process_fence.as_ref().and_then(|fence| fence.current()).as_ref() == Some(authority)
            && track.session_id.as_deref() == Some(receipt.session_id.as_str())
            && self.expected_executor_boot_id.as_deref() == Some(authority.executor_boot_id.as_str())
            && authority.policy_version == self.saved_policy_version && authority.command_seq == track.command_seq
            && authority.permit_generation == track.permit_generation;
        // Consumed exactly once. An old result cannot mutate a live command or
        // appear as the current disposition, even when the session is unchanged.
        track.pending_process_results.remove(&receipt.intent_id);
        if current {
            track.latest_process_receipt = Some(receipt);
        } else {
            track.record_previous_process_result(receipt);
        }
        self.refresh_verdict_and_emit(&family, receiver_now);
        Ok(())
    }

    fn refresh_verdict_and_emit(&mut self, family: &str, now: f64) {
        let adopted = self.family_adopts_external_desktop(family);
        let Some(track) = self.tracks.get_mut(family) else {
            return;
        };
        let Some(permit) = track.current_permit.as_ref() else {
            return;
        };
        let verdict = if track.policy_sync_state == PolicySyncState::ApplyFailed && track.latest_receipt.is_none() {
            ChannelSupervisionVerdict::EnforcementFailed {
                code: "enforcement_command_apply_failed".into(),
                status_label_zh: "通道执行失败，未确认实际断流".into(),
            }
        } else if track.latest_receipt.is_none() && self.enforcer.is_some() {
            ChannelSupervisionVerdict::PendingVerification { state: ChannelEnforcementState::PendingVerification }
        } else { evaluate_channel_supervision_with_boot_id(
            permit,
            track.latest_receipt.as_ref(),
            &self.saved_policy_version,
            self.expected_executor_boot_id.as_deref(),
            now,
        ) };
        if let ChannelSupervisionVerdict::EnforcementFailed { code, .. } = &verdict {
            track.policy_sync_state = if code == "enforcement_receipt_expired" {
                PolicySyncState::PendingApply
            } else {
                PolicySyncState::ApplyFailed
            };
        }
        track.verdict = Some(verdict);
        let local_proxy_port = self.enforcer.as_ref().and_then(|e| e.local_proxy_port());
        let default_backend = self.config.effective_network_backend();
        let latest_vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| o.epoch.clone());
        let latest_vpn_match = self.latest_vpn_match.clone();
        let coverage_scope = self.coverage_scopes.get(family).cloned();
        let mut unmanaged_pids = self
            .unmanaged_member_pids
            .get(family)
            .cloned()
            .unwrap_or_default();
        if adopted {
            let adopted_desktop_pids: Vec<u32> = track
                .processes
                .iter()
                .filter(|p| p.role.desktop())
                .map(|p| p.pid)
                .collect();
            unmanaged_pids.retain(|pid| !adopted_desktop_pids.contains(pid));
        }
        let family_state = Self::build_family_monitor_state_from_track(
            &self.producer_boot_id,
            &self.saved_policy_version,
            family,
            track,
            local_proxy_port,
            default_backend,
            latest_vpn_epoch,
            latest_vpn_match,
            coverage_scope,
            unmanaged_pids,
            now,
        );
        if self.persisted_events.iter().rev().find(|e| e.family_state.family == family).is_some_and(|e| {
            let mut previous = e.family_state.clone();
            previous.updated_at = family_state.updated_at;
            previous == family_state
        }) { return; }
        self.event_seq = self.event_seq.saturating_add(1);
        let event = ChannelMonitorEvent {
            producer_boot_id: self.producer_boot_id.clone(),
            event_seq: self.event_seq,
            family_state,
        };
        self.persisted_events.push(event);
        if self.persisted_events.len() > MAX_PERSISTED_EVENTS {
            let drain_count = self.persisted_events.len() - MAX_PERSISTED_EVENTS;
            self.persisted_events.drain(0..drain_count);
        }
    }

    fn build_family_monitor_state(
        &self,
        family: &str,
        track: &FamilyRuntimeTrack,
        now: f64,
    ) -> FamilyChannelMonitorState {
        let adopted = self.family_adopts_external_desktop(family);
        let local_proxy_port = self.enforcer.as_ref().and_then(|e| e.local_proxy_port());
        let default_backend = self.config.effective_network_backend();
        let latest_vpn_epoch = self.latest_vpn_observation.as_ref().map(|o| o.epoch.clone());
        let latest_vpn_match = self.latest_vpn_match.clone();
        let coverage_scope = self.coverage_scopes.get(family).cloned();
        let mut unmanaged_pids = self
            .unmanaged_member_pids
            .get(family)
            .cloned()
            .unwrap_or_default();
        if adopted {
            let adopted_desktop_pids: Vec<u32> = track
                .processes
                .iter()
                .filter(|p| p.role.desktop())
                .map(|p| p.pid)
                .collect();
            unmanaged_pids.retain(|pid| !adopted_desktop_pids.contains(pid));
        }
        Self::build_family_monitor_state_from_track(
            &self.producer_boot_id,
            &self.saved_policy_version,
            family,
            track,
            local_proxy_port,
            default_backend,
            latest_vpn_epoch,
            latest_vpn_match,
            coverage_scope,
            unmanaged_pids,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_family_monitor_state_from_track(
        producer_boot_id: &str,
        saved_policy_version: &PolicyVersion,
        family: &str,
        track: &FamilyRuntimeTrack,
        local_proxy_port: Option<u16>,
        default_backend: NetworkBackendKind,
        latest_vpn_epoch: Option<VpnEpoch>,
        latest_vpn_match: Option<VpnMatch>,
        coverage_scope: Option<BackendCoverageScope>,
        mut unmanaged_member_pids: Vec<u32>,
        now: f64,
    ) -> FamilyChannelMonitorState {
        let permit_state = track
            .current_permit
            .as_ref()
            .map(|p| p.state)
            .unwrap_or(ChannelPermitState::PendingVerification);
        let reason_code = track
            .current_permit
            .as_ref()
            .map(|p| p.reason_code.clone())
            .unwrap_or_else(|| "uninitialized".into());
        let display_state = track
            .verdict
            .as_ref()
            .map(ChannelSupervisionVerdict::display_state)
            .unwrap_or(match permit_state {
                ChannelPermitState::PendingVerification => {
                    ChannelMonitorDisplayState::PendingVerification
                }
                ChannelPermitState::Permitted | ChannelPermitState::Revoked => {
                    ChannelMonitorDisplayState::Failed
                }
            });
        let display_label_zh = match &track.verdict {
            _ if reason_code == "unmanaged_existing_processes"
                && display_state == ChannelMonitorDisplayState::PendingVerification => "未受保护".into(),
            Some(ChannelSupervisionVerdict::EnforcementFailed {
                status_label_zh, ..
            }) => status_label_zh.clone(),
            _ => display_state.label_zh().to_string(),
        };
        let mut active_member_pids = Vec::new();
        for (desktop, _, _) in &track.desktops {
            if track.processes.iter().any(|token| token.pid == desktop.pid
                && token.start_seconds == desktop.start_seconds
                && token.start_microseconds == desktop.start_microseconds)
            {
                active_member_pids.push(desktop.pid);
            } else {
                unmanaged_member_pids.push(desktop.pid);
            }
        }
        active_member_pids.sort_unstable();
        active_member_pids.dedup();
        unmanaged_member_pids.sort_unstable();
        unmanaged_member_pids.dedup();
        let (
            active_flows_count,
            terminated_flows_count,
            blocked_new_connections,
            local_proxy_ready,
            system_extension_active,
            sandbox_ready,
        ) = track
            .latest_receipt
            .as_ref()
            .map(|r| {
                (
                    r.active_flows_count,
                    r.terminated_flows_count,
                    r.blocked_new_connections,
                    r.local_proxy_ready,
                    r.system_extension_active,
                    r.sandbox_ready,
                )
            })
            .unwrap_or((0, 0, 0, false, false, false));
        let backend = track
            .current_permit
            .as_ref()
            .map(|p| p.backend)
            .unwrap_or(default_backend);
        let vpn_epoch = track
            .current_permit
            .as_ref()
            .and_then(|p| p.vpn_epoch.clone())
            .or(latest_vpn_epoch);
        let effective_coverage_scope = track
            .current_permit
            .as_ref()
            .and_then(|p| p.coverage_scope.clone())
            .or(coverage_scope);

        let process_disposition_receipt = track.latest_process_receipt.as_ref().filter(|receipt|
            (0.0..=crate::process_disposition::RECEIPT_TTL).contains(&(now - receipt.observed_at))).cloned();
        let previous_process_disposition_receipts = track.previous_process_receipts.iter().filter(|receipt|
            (0.0..=crate::process_disposition::RECEIPT_TTL).contains(&(now - receipt.observed_at))).cloned().collect();
        let (process_preserved, process_execution_state, process_disposition_action) =
            if let Some(ref pr) = process_disposition_receipt {
                (
                    pr.process_preserved,
                    Some(pr.process_execution_state.clone()),
                    Some(pr.action.clone()),
                )
            } else if let Some(intent) = track.process_fence.as_ref().and_then(|fence| fence.current()) {
                (false, Some(if now < intent.valid_until { "executing" } else { "unknown" }.into()), Some(intent.action))
            } else {
                (true, None, None)
            };

        FamilyChannelMonitorState {
            producer_boot_id: producer_boot_id.into(),
            family: family.into(),
            session_id: track.session_id.clone(),
            saved_policy_version: saved_policy_version.clone(),
            applied_policy_version: track.applied_policy_version.clone(),
            policy_sync_state: track.policy_sync_state,
            policy_sync_label_zh: if matches!(&track.verdict,
                Some(ChannelSupervisionVerdict::EnforcementFailed { code, .. }) if code == "enforcement_receipt_expired") {
                "执行回执待核验".into()
            } else { track.policy_sync_state.label_zh().into() },
            permit_generation: track.permit_generation,
            command_seq: track.command_seq,
            permit_state,
            display_state,
            display_label_zh,
            reason_code,
            process_preserved,
            process_execution_state,
            process_disposition_action,
            process_disposition_receipt,
            previous_process_disposition_receipts,
            active_member_pids,
            active_members: track.processes.clone(),
            local_proxy_ready,
            system_extension_active,
            active_flows_count,
            terminated_flows_count,
            blocked_new_connections,
            local_proxy_port,
            valid_until: track.current_permit.as_ref().map(|p| p.valid_until),
            updated_at: now,
            backend,
            vpn_epoch,
            vpn_match: latest_vpn_match,
            coverage_scope: effective_coverage_scope.unwrap_or_default(),
            unmanaged_member_pids,
            sandbox_ready,
        }
    }
}

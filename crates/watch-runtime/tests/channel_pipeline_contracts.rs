#[path = "support/published_events.rs"]
mod published_events;

use agent_watch_core::{
    channel::{
        BoundProcessToken, ChannelEnforcementState, ChannelMonitorDisplayState,
        PolicySyncState,
    },
    config::Config,
    error::Result,
    processes::{LaunchTarget, ProcessRole},
    session::Desktop,
};
use agent_watch_runtime::{
    background_evidence::ProbeKind,
    channel_enforcer::{
        ChannelEnforcer, ConnectionTracePhase as RuntimeTracePhase, LocalTunnelEnforcer,
        TunnelStream,
    },
    channel_supervisor::{AsyncAuditRequest, ChannelSupervisor, SupervisionEvent},
    config_store::{policy_digest, ConfigStore},
    controlled::{Controller, DesktopSystem},
    receipt_store::ReceiptStore,
    session_store::SessionStore,
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

struct TempRoot(PathBuf);
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// This suite exercises the Rust control plane with isolated in-memory process
// identities. Actual nono apply/exec and process-survival contracts live in the
// sandbox gateway/VPN suites; these fixtures do not claim system installation.
fn fixture_vpn_epoch() -> agent_watch_core::vpn::VpnEpoch {
    agent_watch_core::vpn::VpnEpoch::new("pipeline-vpn", 1)
}
fn fixture_config() -> Config {
    let mut config = Config::default_for_new_install();
    config.enabled = true;
    config.guard_enabled = true;
    // This suite verifies network-only disposition. Explicit user Force policy
    // has its own regression suite and must not be inherited by these fixtures.
    for action in config.policy_actions.values_mut() { *action = "close".into(); }
    config.proxy_mode = "tag".into();
    config.proxy_url = "http://127.0.0.1:17890".into();
    config.vpn_expectation = Some(agent_watch_core::vpn::VpnExpectation {
        configured: true, proxy_mode: "tag".into(), proxy_url: config.proxy_url.clone(),
        running_mode: Some("rule".into()), ..Default::default()
    });
    Config::from_value(config.value().unwrap()).unwrap()
}
fn fixture_supervisor(
    storage: StateStore,
    enforcer: Option<Arc<dyn ChannelEnforcer>>,
    audit_tx: Option<agent_watch_runtime::channel_supervisor::AuditRequestSender>,
) -> Result<ChannelSupervisor> {
    use agent_watch_core::vpn::{ObservationConsistency, ObservedField, UpstreamProtocol, VpnObservation};
    let mut supervisor = ChannelSupervisor::new(storage, enforcer, audit_tx)?;
    let now = 1_710_000_000.0;
    supervisor.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: VpnObservation {
            source: "tag".into(), source_instance: Some("fixture-vpn".into()),
            source_revision: Some("1".into()), upstream_endpoint: Some("http://127.0.0.1:17890".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("rule".into()),
            tun_enabled: ObservedField::Known(false), system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known(String::new()), selected_node: ObservedField::Known("fixture".into()),
            proxy_chain: ObservedField::Known(vec![]), rules_digest: ObservedField::Unknown("not_required".into()),
            sample_started_at: now, observed_at: now, valid_until: now + 120.,
            consistency: ObservationConsistency::RevisionVerified, source_error: None,
            sample_seq: 1, epoch: fixture_vpn_epoch(),
        }, observed_at: now,
    })?;
    Ok(supervisor)
}

fn fixture_local() -> Value {
    json!({
        "context": "ctx",
        "context_id": "ctx",
        "proxy": "ok",
        "tun": "ok",
        "guard_backend_healthy": true,
        "observation_unavailable": []
    })
}

fn bound(pid: u32, role: ProcessRole) -> BoundProcessToken {
    BoundProcessToken::with_system_identity(pid, 501, 900 + pid as u64, 1, role)
        .with_audit_token([501, 501, 20, 501, 20, pid, 0, 9])
}
fn desktop_bound(desktop: &Desktop) -> BoundProcessToken {
    BoundProcessToken::with_system_identity(
        desktop.pid, 501, desktop.start_seconds, desktop.start_microseconds, ProcessRole::DesktopMain,
    ).with_audit_token([501, 501, 20, 501, 20, desktop.pid, 0, 9])
}
fn inventory_event(family: &str, processes: Vec<BoundProcessToken>, at: f64) -> SupervisionEvent {
    let desktops = processes.iter().filter(|p| p.role == ProcessRole::DesktopMain).map(|p|
        (Desktop { pid: p.pid, start_seconds: p.start_seconds, start_microseconds: p.start_microseconds }, true, "fixture".into())).collect();
    SupervisionEvent::ProcessInventoryUpdated { family: family.into(), desktops, processes, observed_at: at }
}
fn audit_completion(store: &StateStore, req: AsyncAuditRequest, at: f64) -> SupervisionEvent {
    let mut audit = fixture_audit(store, at, req.family == "openai", "1.1.1.1", "JP");
    audit["launch_target"] = json!(req.target);
    audit["authorization_scope"] = json!(if req.target.protected() { "protected-desktop" } else { "observation" });
    SupervisionEvent::AsyncAuditCompleted { request_id: req.request_id, family: req.family,
        session_id: req.session_id, policy_version: req.policy_version, requested_at: req.requested_at,
        outcome: agent_watch_runtime::channel_supervisor::AsyncAuditOutcome::Succeeded {
            audit, egress: fixture_egress(at, "1.1.1.1", "JP") }, completed_at: at }
}
fn environment(at: f64) -> SupervisionEvent {
    SupervisionEvent::EnvironmentUpdated { egress: fixture_egress(at, "1.1.1.1", "JP"), local_guard: fixture_local(), observed_at: at }
}

#[test]
fn desktop_and_cli_share_continuity_baseline_and_risk_in_both_start_orders() {
    use agent_watch_core::{channel::ChannelPermitState, session::Phase};
    for family in ["claude", "openai"] {
        for desktop_first in [false, true] {
            let (_dir, store) = setup_store(); let now = 1_710_000_000.;
            seed_receipts(&store, now, "JP");
            let enforcer = Arc::new(LocalTunnelEnforcer::new("mixed"));
            enforcer.activate_interception(now).unwrap();
            let (tx, rx) = mpsc::channel();
            let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer.clone()), Some(tx.into())).unwrap();
            supervisor.handle_event(environment(now)).unwrap();
            let cli = bound(7200, ProcessRole::Cli); let desktop = bound(7210, ProcessRole::DesktopMain);
            let first = if desktop_first { desktop.clone() } else { cli.clone() };
            supervisor.handle_event(inventory_event(family, vec![first], now)).unwrap();
            let req = rx.recv_timeout(Duration::from_secs(1)).unwrap();
            let root = if desktop_first { desktop.clone() } else { cli.clone() };
            supervisor.handle_event(inventory_event(family, vec![root, bound(7202, ProcessRole::Child)], now + 0.05)).unwrap();
            assert!(rx.try_recv().is_err(), "a discovered child must not continually cancel the environment audit");
            supervisor.handle_event(audit_completion(&store, req, now + 0.1)).unwrap();
            let sessions = SessionStore::for_family(store.clone(), family);
            let original = sessions.load(now + 0.1).unwrap().unwrap();

            // Also exercise the real Controller launch path in a process that
            // has no daemon registry: it must not replace a running CLI session.
            if family == "claude" && !desktop_first {
                let mut launcher = ChannelSystem::new(store.clone(), Some(enforcer.clone()));
                launcher.claude_mains.clear(); launcher.open_adds_desktop = true;
                assert_eq!(Controller::new(store.clone()).launch(&mut launcher).unwrap()["status"], "ok");
                assert_eq!(sessions.load(now + 0.1).unwrap().unwrap().session_id, original.session_id);
                assert_eq!((launcher.closes, launcher.forces), (0, 0));
            }
            let mixed = supervisor.handle_event(inventory_event(family, vec![desktop.clone(), cli.clone()], now + 0.2)).unwrap();
            assert_eq!(mixed.families[family].permit_state, ChannelPermitState::Permitted);
            assert_eq!(mixed.families[family].active_member_pids, vec![desktop.pid]);
            assert!(mixed.families[family].unmanaged_member_pids.is_empty());
            let continuing = sessions.load(now + 0.2).unwrap().unwrap();
            assert_eq!(continuing.session_id, original.session_id);
            assert_eq!(continuing.baseline, original.baseline);
            assert!(rx.try_recv().is_err(), "a normal member joining is not a new environmental audit");
            let cli_only = supervisor.handle_event(inventory_event(family, vec![cli.clone()], now + 0.3)).unwrap();
            assert_eq!(cli_only.families[family].permit_state, ChannelPermitState::Permitted);
            assert!(cli_only.families[family].active_member_pids.is_empty());
            assert!(cli_only.families[family].unmanaged_member_pids.is_empty());
            assert_eq!(sessions.load(now + 0.3).unwrap().unwrap().session_id, original.session_id);
            assert!(rx.try_recv().is_err());
            sessions.mark_failure(Some(&original.session_id), now + 0.4, "egress_ip_changed", "fixture", true).unwrap();
            let locked = supervisor.handle_event(inventory_event(family, vec![cli, desktop], now + 0.5)).unwrap();
            assert_eq!(locked.families[family].permit_state, ChannelPermitState::Revoked);
            let stored = sessions.load(now + 0.5).unwrap().unwrap();
            assert_eq!(stored.state, Phase::Locked); assert_eq!(stored.session_id, original.session_id);
            assert_eq!(stored.baseline, original.baseline, "member changes cannot erase a latched risk");
            let mut monitor = ChannelSystem::new(store.clone(), Some(enforcer.clone()));
            monitor.claude_mains.clear(); monitor.openai_mains.clear(); monitor.now = now + 0.5;
            let heartbeat = Controller::new(store.clone()).guard_tick(&mut monitor).unwrap();
            let family_status = heartbeat["families"].as_array().unwrap().iter().find(|v| v["family"] == family).unwrap();
            assert_eq!(family_status["status"], "protection_triggered");
            assert_eq!(family_status["channel_state"], "blocked");
            monitor.enforcer = None;
            let missing = Controller::new(store.clone()).guard_tick(&mut monitor).unwrap();
            let family_status = missing["families"].as_array().unwrap().iter().find(|v| v["family"] == family).unwrap();
            assert_eq!(family_status["status"], "protection_triggered", "consumers read the published execution frame, not their own enforcer handles");
            fs::remove_file(store.paths.watch().join(agent_watch_runtime::channel_policy_status::FRAME_PATH)).unwrap();
            let missing=Controller::new(store.clone()).guard_tick(&mut monitor).unwrap();
            assert_eq!(missing["session_guard"]["state"],"pending_verification");
        }
    }
}

#[test]
fn autonomous_rust_cutoffs_require_supervisor_recovery() {
    use agent_watch_core::channel::ChannelPermitState;
    {
        let (_dir, store) = setup_store(); let now = 1_710_000_000.; seed_receipts(&store, now, "JP");
        let enforcer = Arc::new(LocalTunnelEnforcer::new("autonomous"));
        enforcer.activate_interception(now).unwrap();
        let (tx, rx) = mpsc::channel();
        let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer.clone()), Some(tx.into())).unwrap();
        supervisor.handle_event(environment(now)).unwrap();
        supervisor.handle_event(inventory_event("claude", vec![bound(7200, ProcessRole::Cli)], now)).unwrap();
        let initial_request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let active = supervisor.handle_event(audit_completion(&store, initial_request.clone(), now + 0.1)).unwrap();
        assert_eq!(active.families["claude"].permit_state, ChannelPermitState::Permitted,
            "awaiting a normal first acknowledgement is not an autonomous cutoff");
        let before = enforcer.receipt_for("claude", now + 0.1).unwrap().unwrap();
        let mut bogus = before.clone(); bogus.permit_state = ChannelPermitState::Revoked; bogus.permit_generation += 1;
        let unchanged = supervisor.handle_event(SupervisionEvent::EnforcementReceiptArrived { receipt: bogus, received_at: now + 0.1 }).unwrap();
        assert_eq!(unchanged.families["claude"].permit_state, ChannelPermitState::Permitted, "future/wrong identity cannot establish a recovery fence");
        let cutoff_at = now + agent_watch_core::channel::DEFAULT_PERMIT_TTL + 1.0;
        enforcer.enforce_active_deadlines(cutoff_at, false).unwrap();
        let receipt = enforcer.receipt_for("claude", cutoff_at).unwrap().unwrap();
        assert_eq!(receipt.permit_state, ChannelPermitState::Revoked);
        // Deliberately deliver sampling/renewal before the queued cutoff receipt.
        let raced = supervisor.handle_event(environment(cutoff_at + 0.01)).unwrap();
        assert_eq!(raced.families["claude"].permit_state, ChannelPermitState::Revoked);
        assert_ne!(enforcer.receipt_for("claude", cutoff_at + 0.01).unwrap().unwrap().enforcement_state,
            ChannelEnforcementState::Forwarding, "renewal cannot erase an unacknowledged cutoff");
        let revoked = supervisor.handle_event(SupervisionEvent::EnforcementReceiptArrived { receipt, received_at: cutoff_at }).unwrap();
        assert_eq!(revoked.families["claude"].permit_state, ChannelPermitState::Revoked);
        assert!(revoked.families["claude"].command_seq > before.command_seq);
        let held = supervisor.handle_event(environment(cutoff_at + 0.1)).unwrap();
        assert_eq!(held.families["claude"].permit_state, ChannelPermitState::Revoked,
            "fresh fast sampling must not silently renew after autonomous cutoff");
        let recovery = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let stale = supervisor.handle_event(audit_completion(&store, initial_request, cutoff_at + 0.2)).unwrap();
        assert_eq!(stale.families["claude"].permit_state, ChannelPermitState::Revoked);
        seed_receipts(&store, cutoff_at + 0.3, "JP");
        let recovered = supervisor.handle_event(audit_completion(&store, recovery, cutoff_at + 0.3)).unwrap();
        assert_eq!(recovered.families["claude"].permit_state, ChannelPermitState::Permitted);
        assert_eq!(recovered.families["claude"].session_id, active.families["claude"].session_id);
    }
}

#[test]
fn standalone_cli_is_discovered_audited_and_rebound_after_exec_without_a_launcher() {
    use agent_watch_core::channel::ChannelPermitState;
    use agent_watch_runtime::channel_supervisor::AsyncAuditOutcome;
    for (family, target) in [("claude", LaunchTarget::ClaudeCli), ("openai", LaunchTarget::CodexCli)] {
        let (_dir, store) = setup_store();
        let now = 1_710_000_000.;
        seed_receipts(&store, now, "JP");
        let enforcer = Arc::new(LocalTunnelEnforcer::new("cli-adoption"));
        enforcer.activate_interception(now).unwrap(); // In-memory executor fixture only.
        let (tx, rx) = mpsc::channel();
        let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer.clone()), Some(tx.into())).unwrap();
        supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fixture_egress(now, "1.1.1.1", "JP"), local_guard: fixture_local(), observed_at: now,
        }).unwrap();
        let token = BoundProcessToken::with_system_identity(7200, 501, 900, 1, ProcessRole::Cli)
            .with_audit_token([501, 501, 20, 501, 20, 7200, 0, 9]);
        let inventory = |process: BoundProcessToken, at| SupervisionEvent::ProcessInventoryUpdated {
            family: family.into(), desktops: vec![], processes: vec![process], observed_at: at,
        };
        let pending = supervisor.handle_event(inventory(token.clone(), now)).unwrap();
        assert_eq!(pending.families[family].permit_state, ChannelPermitState::PendingVerification);
        let request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(request.target, target);
        assert_eq!(request.session_id, None);
        let complete = |req: AsyncAuditRequest, at| {
            let mut audit = fixture_audit(&store, at, family == "openai", "1.1.1.1", "JP");
            audit["launch_target"] = json!(target);
            audit["authorization_scope"] = json!("observation");
            SupervisionEvent::AsyncAuditCompleted {
                request_id: req.request_id, family: req.family, session_id: req.session_id,
                policy_version: req.policy_version, requested_at: req.requested_at,
                outcome: AsyncAuditOutcome::Succeeded { audit, egress: fixture_egress(at, "1.1.1.1", "JP") },
                completed_at: at,
            }
        };
        let active = supervisor.handle_event(complete(request.clone(), now + 0.1)).unwrap();
        assert_eq!(active.families[family].permit_state, ChannelPermitState::Permitted);
        let sessions = SessionStore::for_family(store.clone(), family);
        let adopted = sessions.load(now + 0.1).unwrap().unwrap();
        assert!(adopted.desktop.is_none() && adopted.launcher.is_none());
        assert_eq!(adopted.extra["adopted_from"], "running_processes");
        let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
        let commands = &frame["authoritative_permits"];
        assert_eq!(active.families[family].active_members[0].audit_token, token.audit_token);
        let mut controller_system = ChannelSystem::new(store.clone(), Some(enforcer.clone()));
        controller_system.claude_mains.clear(); controller_system.openai_mains.clear();
        controller_system.now = now + 0.1;
        let heartbeat = Controller::new(store.clone()).guard_tick(&mut controller_system).unwrap();
        let family_heartbeat = heartbeat["families"].as_array().unwrap().iter().find(|v| v["family"] == family).unwrap();
        assert_eq!(family_heartbeat["status"], "ok", "verified channel must not become a sampling-unknown alert");
        assert_eq!(family_heartbeat["session_guard"]["state"], "safe");
        assert_eq!(sessions.load(now + 0.1).unwrap().unwrap().session_id, adopted.session_id);
        assert_eq!(sessions.load(now + 0.1).unwrap().unwrap().state, agent_watch_core::session::Phase::Active);
        assert_eq!(agent_watch_runtime::channel_policy_status::read_frame(&store)["authoritative_permits"], *commands, "Desktop controller cannot issue a second CLI authority");
        assert_eq!((controller_system.closes, controller_system.forces), (0, 0));

        // Same PID and birth after exec is still managed, but old permission
        // and an old audit completion cannot authorize the new image.
        let mut execed = token.clone(); execed.audit_token.as_mut().unwrap()[7] += 1;
        let pending = supervisor.handle_event(inventory(execed, now + 0.2)).unwrap();
        assert_ne!(pending.families[family].permit_state, ChannelPermitState::Permitted);
        let new_request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_ne!(new_request.request_id, request.request_id);
        let stale = supervisor.handle_event(complete(request, now + 0.3)).unwrap();
        assert_ne!(stale.families[family].permit_state, ChannelPermitState::Permitted);
        let renewed = supervisor.handle_event(complete(new_request, now + 0.4)).unwrap();
        assert_eq!(renewed.families[family].permit_state, ChannelPermitState::Permitted);
        let rebound = sessions.load(now + 0.4).unwrap().unwrap();
        assert_ne!(rebound.session_id, adopted.session_id);
        let ended = supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: family.into(), desktops: vec![], processes: vec![], observed_at: now + 0.5,
        }).unwrap();
        assert_ne!(ended.families[family].permit_state, ChannelPermitState::Permitted);
        assert_eq!(sessions.load(now + 0.5).unwrap().unwrap().state, agent_watch_core::session::Phase::Ended);
        assert!(rx.try_recv().is_err(), "No targets means no new adoption audit");
    }
}

#[test]
fn audit_completed_in_time_but_delivered_after_deadline_stays_revoked() {
    use agent_watch_core::channel::ChannelPermitState;
    use agent_watch_runtime::channel_supervisor::AsyncAuditOutcome;

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("audit-delivery"));
    enforcer.activate_interception(now).unwrap();
    seed_receipts(&store, now, "JP");
    let (tx, rx) = mpsc::channel();
    let mut supervisor =
        fixture_supervisor(store.clone(), Some(enforcer.clone()), Some(tx.into())).unwrap();
    supervisor.handle_event(environment(now)).unwrap();
    supervisor
        .handle_event(inventory_event(
            "claude",
            vec![bound(4100, ProcessRole::Cli)],
            now + 0.1,
        ))
        .unwrap();
    let initial = rx.try_recv().unwrap();
    let allowed = supervisor
        .handle_event(audit_completion(&store, initial, now + 0.2))
        .unwrap();
    assert_eq!(allowed.families["claude"].permit_state, ChannelPermitState::Permitted);

    let changed_at = now + 1.;
    let mut changed = fixture_egress(changed_at, "1.1.1.1", "JP");
    changed["context_id"] = json!("new-network");
    let mut local = fixture_local();
    local["context_id"] = json!("new-network");
    local["context"] = json!("new-network");
    let blocked = supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: changed,
            local_guard: local,
            observed_at: changed_at,
        })
        .unwrap();
    assert_eq!(blocked.families["claude"].permit_state, ChannelPermitState::Revoked);

    let recovery = rx.try_recv().unwrap();
    let deadline = recovery.requested_at + recovery.timeout_seconds;
    let completed = deadline - 0.2;
    let delivered = deadline + 0.1;
    assert!(recovery.requested_at < completed && completed < deadline && deadline < delivered);
    let mut event = audit_completion(&store, recovery, completed);
    let SupervisionEvent::AsyncAuditCompleted {
        outcome: AsyncAuditOutcome::Succeeded { audit, egress }, ..
    } = &mut event
    else {
        panic!("fixture must return successful audit evidence");
    };
    audit["context_id"] = json!("new-network");
    egress["context_id"] = json!("new-network");
    let rejected = supervisor.handle_queued_event(event, delivered).unwrap();
    let family = &rejected.families["claude"];
    let receipt = enforcer.receipt_for("claude", delivered).unwrap().unwrap();
    println!("{}", json!({
        "completed_at": completed, "deadline": deadline, "delivered_at": delivered,
        "permit_state": family.permit_state, "reason": family.reason_code, "execution": receipt
    }));
    assert_eq!(family.permit_state, ChannelPermitState::Revoked);
    assert_eq!(family.reason_code, "async_audit_timeout");
    assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Blocked);
}

#[test]
fn fresh_audit_context_recovers_after_network_change_and_next_event_stays_permitted() {
    let (_dir, store) = setup_store();
    let now = 1_710_000_000.;
    let enforcer = Arc::new(LocalTunnelEnforcer::new(
        "context-recovery"));
    enforcer.activate_interception(now).unwrap();
    seed_receipts(&store, now, "JP");
    let (tx, rx) = mpsc::channel();
    let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer), Some(tx.into())).unwrap();
    let sessions = SessionStore::for_family(store.clone(), "claude");
    let pending = sessions
        .begin_verified(
            &ReceiptStore {
                storage: store.clone(),
            },
            &fixture_audit(&store, now, false, "1.1.1.1", "JP"),
            &fixture_egress(now, "1.1.1.1", "JP"),
            now,
        )
        .unwrap();
    let desktop = Desktop {
        pid: 4100,
        start_seconds: 900,
        start_microseconds: 1,
    };
    sessions
        .bind_desktop(&pending.session_id, desktop.clone(), now)
        .unwrap();
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fixture_egress(now, "1.1.1.1", "JP"),
            local_guard: fixture_local(),
            observed_at: now,
        })
        .unwrap();
    let inventory = |time| SupervisionEvent::ProcessInventoryUpdated {
        family: "claude".into(),
        desktops: vec![(desktop.clone(), true, "u501:900:1".into())],
        processes: vec![desktop_bound(&desktop)],
        observed_at: time,
    };
    supervisor.handle_event(inventory(now + 0.1)).unwrap();
    let mut changed = fixture_egress(now + 1., "1.1.1.1", "JP");
    changed["context_id"] = json!("new-network");
    let mut local = fixture_local();
    local["context_id"] = json!("new-network");
    local["context"] = json!("new-network");
    let blocked = supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: changed.clone(),
            local_guard: local.clone(),
            observed_at: now + 1.,
        })
        .unwrap();
    assert_eq!(
        blocked.families["claude"].permit_state,
        agent_watch_core::channel::ChannelPermitState::Revoked
    );
    let req = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let mut audit = fixture_audit(&store, now + 2., false, "1.1.1.1", "JP");
    audit["context_id"] = json!("new-network");
    assert!(
        audit.get("grants_launch_permission").is_none(),
        "match the actual full audit producer"
    );
    changed["observed_at"] = json!(now + 2.);
    let recovered = supervisor
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: req.request_id,
            family: req.family,
            session_id: req.session_id,
            policy_version: req.policy_version,
            requested_at: req.requested_at,
            completed_at: now + 2.,
            outcome: agent_watch_runtime::channel_supervisor::AsyncAuditOutcome::Succeeded {
                audit,
                egress: changed.clone(),
            },
        })
        .unwrap();
    assert_eq!(
        recovered.families["claude"].permit_state,
        agent_watch_core::channel::ChannelPermitState::Permitted
    );
    assert_eq!(
        sessions.load(now + 2.).unwrap().unwrap().context_id,
        "new-network"
    );
    let next = supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: changed,
            local_guard: local,
            observed_at: now + 2.1,
        })
        .unwrap();
    assert_eq!(
        next.families["claude"].permit_state,
        agent_watch_core::channel::ChannelPermitState::Permitted
    );
}

fn fixture_egress(now: f64, ip: &str, country: &str) -> Value {
    let dummy_config = fixture_config();
    let policy_ver = ChannelSupervisor::compute_policy_version(&dummy_config).unwrap();
    let upstream = dummy_config.proxy_url.clone();
    json!({
        "ip": ip,
        "country": country,
        "observed_at": now,
        "source": "fixture",
        "family": "*",
        "upstream_endpoint": upstream,
        "policy_version": policy_ver,
        "context_id": "ctx",
        "backend": "pf_kernel", "vpn_epoch": fixture_vpn_epoch(), "via_controlled_path": true
    })
}

fn fixture_audit(store: &StateStore, now: f64, openai: bool, ip: &str, country: &str) -> Value {
    let config = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .unwrap();
    let mut value = json!({
        "ready": true,
        "observed_at": now,
        "expires_at": now + 30.0,
        "context_id": "ctx",
        "observation_id": "fixture",
        "context_transition": {"state": "stable"},
        "policy": policy_digest(&config.value().unwrap()).unwrap(),
        "egress_reference": {
            "ip": ip,
            "country": country,
            "checked_at": now,
            "context": "ctx",
            "source": "fixture"
        }
    });
    if openai {
        value["launch_target"] = json!("codex-desktop");
        value["authorization_scope"] = json!("observation");
    }
    value
}

fn fixture_probe(kind: ProbeKind, now: f64, dns_country: &str) -> Value {
    let mut value = json!({
        "kind": kind.label(),
        "status": "complete",
        "contextChanged": false,
        "startedAt": now - 1.0,
        "finishedAt": now,
        "errors": [],
        "observations": [{"kind": "http", "address": "1.1.1.1", "country": "JP"}]
    });
    value["observations"]
        .as_array_mut()
        .unwrap()
        .push(match kind {
            ProbeKind::Dns => json!({"kind": "resolver", "address": "8.8.8.8", "country": dns_country}),
            ProbeKind::WebRtc => json!({"kind": "srflx", "address": "1.1.1.1", "country": "JP"}),
        });
    if kind == ProbeKind::Dns {
        value["externalJSON"] = json!(json!({
            "session": "a".repeat(40),
            "dns_servers": {"8.8.8.8": 5},
            "http": {"address": "1.1.1.1", "country": "JP"},
            "geoip": [{"ip": "8.8.8.8", "country_code": dns_country}]
        })
        .to_string());
    }
    value
}

struct ChannelSystem {
    store: StateStore,
    enforcer: Option<Arc<LocalTunnelEnforcer>>,
    open_adds_desktop: bool,
    family: &'static str,
    now: f64,
    monotonic: Duration,
    ip: String,
    country: String,
    claude_mains: Vec<Desktop>,
    openai_mains: Vec<Desktop>,
    closes: usize,
    forces: usize,
}

impl ChannelSystem {
    fn new(store: StateStore, enforcer: Option<Arc<LocalTunnelEnforcer>>) -> Self {
        Self {
            store,
            enforcer,
            open_adds_desktop: false,
            family: "claude",
            now: 1_710_000_000.0,
            monotonic: Duration::from_secs(10),
            ip: "1.1.1.1".into(),
            country: "JP".into(),
            claude_mains: vec![Desktop {
                pid: 4100,
                start_seconds: 900,
                start_microseconds: 1,
            }],
            openai_mains: vec![Desktop {
                pid: 5100,
                start_seconds: 905,
                start_microseconds: 1,
            }],
            closes: 0,
            forces: 0,
        }
    }
}

impl DesktopSystem for ChannelSystem {
    fn launch_target(&self) -> LaunchTarget {
        if self.family == "openai" {
            LaunchTarget::CodexDesktop
        } else {
            LaunchTarget::ClaudeDesktop
        }
    }


    fn now(&self) -> f64 {
        self.now
    }

    fn monotonic(&self) -> Duration {
        self.monotonic
    }

    fn wait(&mut self, dur: Duration) {
        self.monotonic += dur;
    }



    fn full_audit(&mut self) -> Result<Value> {
        Ok(fixture_audit(
            &self.store,
            self.now,
            self.family == "openai",
            &self.ip,
            &self.country,
        ))
    }

    fn egress(&mut self) -> Value {
        fixture_egress(self.now, &self.ip, &self.country)
    }


    fn backend_healthy(&mut self) -> Result<bool> {
        Ok(true)
    }


    fn open_desktop(&mut self) -> Result<()> {
        if self.open_adds_desktop {
            self.claude_mains.push(Desktop { pid: 8100, start_seconds: 901, start_microseconds: 1 });
        }
        Ok(())
    }
    fn observation_owner(&mut self) -> Result<agent_watch_core::processes::Identity> {
        Ok(agent_watch_core::processes::Identity { pid: 8000, parent: 1, uid: 501,
            executable: "/fixture/watch-engine".into(), start_seconds: 900, start_microseconds: 1,
            start_stamp: "u501:900:1".into() })
    }
    fn observation_roots(&mut self) -> Result<Vec<agent_watch_core::processes::Target>> {
        use agent_watch_core::processes::{Identity, Kind, Target};
        Ok(self.desktops()?.into_iter().filter(|(_, main, _)| *main).map(|(d, _, stamp)| Target {
            identity: Identity { pid: d.pid, parent: 8000, uid: 501, executable: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
                start_seconds: d.start_seconds, start_microseconds: d.start_microseconds, start_stamp: stamp },
            kind: if self.family == "claude" { Kind::ClaudeMain } else { Kind::CodexMain },
        }).collect())
    }





}

fn setup_store() -> (TempRoot, StateStore) {
    let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let root = PathBuf::from("/tmp").join(format!("cwc-{short_id}"));
    fs::create_dir_all(&root).unwrap();
    let store = StateStore::new(Paths::new(&root).unwrap());
    let cfg = fixture_config();
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();
    (TempRoot(root), store)
}

fn seed_receipts(store: &StateStore, now: f64, country: &str) {
    let r = ReceiptStore {
        storage: store.clone(),
    };
    r.record_dns(
        &fixture_probe(ProbeKind::Dns, now, country),
        &fixture_local(),
        None,
        now,
    )
    .unwrap();
    r.record_webrtc(
        &fixture_probe(ProbeKind::WebRtc, now, country),
        &fixture_local(),
        None,
        now,
    )
    .unwrap();
}

fn configured_egress(store: &StateStore, now: f64, ip: &str, country: &str) -> Value {
    let config = ConfigStore { storage:store.clone() }.load().unwrap();
    let mut value = fixture_egress(now, ip, country);
    value["policy_version"] = json!(ChannelSupervisor::compute_policy_version(&config).unwrap());
    value["upstream_endpoint"] = json!(config.proxy_url);
    value
}

fn active_fixture_supervisor(
    store: &StateStore, enforcer: Option<Arc<dyn ChannelEnforcer>>, processes: Vec<BoundProcessToken>,
    family: &str, now: f64,
) -> ChannelSupervisor {
    let (tx, rx) = mpsc::channel();
    let mut supervisor = fixture_supervisor(store.clone(), enforcer, Some(tx.into())).unwrap();
    supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress:configured_egress(store,now,"1.1.1.1","JP"), local_guard:fixture_local(), observed_at:now,
    }).unwrap();
    supervisor.handle_event(inventory_event(family, processes, now)).unwrap();
    let request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let mut completion = audit_completion(store, request, now + 0.1);
    if let SupervisionEvent::AsyncAuditCompleted { outcome:agent_watch_runtime::channel_supervisor::AsyncAuditOutcome::Succeeded { egress, .. }, .. } = &mut completion {
        *egress = configured_egress(store,now+0.1,"1.1.1.1","JP");
    }
    supervisor.handle_event(completion).unwrap();
    supervisor
}

#[test]
fn real_tcp_connection_traces_permit_forwarding_revocation_disconnecting_and_confirmed_blocked_while_preserving_process() {
    let (_dir, store) = setup_store();


    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-live-1"));
    let channel_logs = agent_watch_runtime::channel_diagnostics::ChannelDiagnostics::new(store.clone());
    enforcer.set_diagnostics(channel_logs.clone()).unwrap();
    // Verify Item 2: At construction, interception_active and direct_fallback_blocked
    // are false until actual interception activation succeeds!
    assert!(!enforcer.is_ready().unwrap());
    enforcer.activate_interception(1_710_000_000.0).unwrap();
    assert!(enforcer.is_ready().unwrap());

    let (upstream_eof_tx, upstream_eof_rx) = mpsc::channel();
    // Wire a real kernel socketpair echo upstream representing TAG / controlled tunnel
    enforcer
        .set_upstream_connector(move |_endpoint| {
            let eof_tx = upstream_eof_tx.clone();
            let (client_end, mut server_end) = UnixStream::pair()?;
            thread::spawn(move || {
                let mut buf = [0u8; 64];
                while let Ok(n) = server_end.read(&mut buf) {
                    if n == 0 {
                        let _ = eof_tx.send(());
                        break;
                    }
                    if server_end.write_all(&buf[..n]).is_err() {
                        let _ = eof_tx.send(());
                        break;
                    }
                    let _ = server_end.flush();
                }
            });
            Ok(TunnelStream::Unix(client_end))
        })
        .unwrap();
    // Hold flow termination confirmation until we explicitly verify the intermediate
    // `Disconnecting` ("正在断开") state
    enforcer.set_defer_auto_flow_confirm(true).unwrap();

    let controller = Controller::new(store.clone());
    let mut system = ChannelSystem::new(store.clone(), Some(enforcer.clone()));
    seed_receipts(&store, system.now, "JP");

    // Drive the production supervisor; Controller only projects its frame.
    let claude_proc = bound(4100, ProcessRole::DesktopMain);
    let mut supervisor = active_fixture_supervisor(&store, Some(enforcer.clone()),
        vec![claude_proc.clone()], "claude", system.now);
    system.now += 0.1;
    let hb1 = controller.guard_tick(&mut system).unwrap();
    let families1 = hb1["families"].as_array().unwrap();
    assert_eq!(families1[0]["family"], "claude");
    assert_eq!(families1[0]["channel_permit"]["state"], "permitted");
    assert_eq!(
        families1[0]["channel_supervision"]["verdict"],
        "forwarding_verified"
    );

    // Connect a real TCP socket from Claude's verified process through the enforcer
    let (flow_id, mut client_stream) = enforcer
        .connect_supervised_tcp("claude", &claude_proc, system.now)
        .unwrap();
    client_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client_stream.write_all(b"hello-tunnel").unwrap();
    let mut reply = [0u8; 12];
    client_stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"hello-tunnel");

    // Unattributed process is rejected immediately by process attribution check
    let rogue_proc = BoundProcessToken::with_system_identity(
        9999,
        501,
        999,
        1,
        ProcessRole::Cli,
    );
    assert_eq!(
        enforcer
            .connect_supervised_tcp("claude", &rogue_proc, system.now)
            .unwrap_err()
            .code,
        "process_attribution_rejected"
    );

    // Round 2: Trigger exit IP drift ("1.1.1.1" -> "8.8.8.8")
    system.now += 1.0;
    system.ip = "8.8.8.8".into();
    supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fixture_egress(system.now, &system.ip, "JP"), local_guard: fixture_local(), observed_at: system.now,
    }).unwrap();
    let hb2 = controller.guard_tick(&mut system).unwrap();
    let families2 = hb2["families"].as_array().unwrap();

    // Verify Item 2: Process is preserved (0 quit_desktop, 0 quit_for_confirmed_ip_risk)
    assert_eq!((system.closes, system.forces), (0, 0));
    assert_eq!(system.claude_mains.len(), 1);
    assert_eq!(families2[0]["action"], "disconnect-channel");
    assert_eq!(families2[0]["process_preserved"], true);

    // Verify Item 3: Before `confirm_flow_terminated`, state is `disconnecting` ("正在断开"),
    // NEVER `"blocked"` ("已阻断")!
    assert_eq!(families2[0]["channel_state"], "disconnecting");
    assert_eq!(families2[0]["channel_status_label"], "正在断开");
    assert!(
        !store.paths.base().join("last-guard-stop.json").exists(),
        "requesting a channel cutoff must not persist a successful process stop"
    );

    // Verify the existing TCP stream was actively shut down by `Shutdown::Both`
    // (explicitly excluding TimedOut / WouldBlock, and verifying upstream EOF!)
    let mut eof_buf = [0u8; 8];
    let read_after_revoke = client_stream.read(&mut eof_buf);
    assert!(
        !matches!(
            read_after_revoke,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "must not be a read timeout; socket must be closed or reset"
    );
    assert!(
        matches!(read_after_revoke, Ok(0) | Err(_)),
        "revoked flow socket must be shut down"
    );
    assert!(
        upstream_eof_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "upstream relay must observe EOF when flow is revoked"
    );

    // Verify new connection attempts from Claude are blocked while interception stays active
    assert_eq!(
        enforcer
            .connect_supervised_tcp("claude", &claude_proc, system.now)
            .unwrap_err()
            .code,
        "channel_connection_blocked"
    );

    // Confirm flow termination on the enforcer and verify transition to `Blocked` ("已阻断")
    let confirmed_receipt = enforcer
        .confirm_flow_terminated("claude", &flow_id, system.now)
        .unwrap()
        .unwrap();
    assert_eq!(
        confirmed_receipt.enforcement_state,
        ChannelEnforcementState::Blocked
    );
    assert!(confirmed_receipt.active_flows_closed);
    assert_eq!(confirmed_receipt.active_flows_count, 0);
    assert_eq!(confirmed_receipt.terminated_flows_count, 1);

    system.now += 0.5;
    supervisor.handle_event(SupervisionEvent::EnforcementReceiptArrived {
        receipt: confirmed_receipt, received_at: system.now,
    }).unwrap();
    let hb3 = controller.guard_tick(&mut system).unwrap();
    let families3 = hb3["families"].as_array().unwrap();
    assert_eq!(families3[0]["channel_state"], "blocked");
    assert_eq!(families3[0]["channel_status_label"], "已阻断");
    assert!(
        !store.paths.base().join("last-guard-stop.json").exists(),
        "confirmed network isolation is still not a process exit"
    );
    assert_eq!(
        families3[0]["channel_supervision"]["verdict"],
        "isolated_keep_process"
    );

    // Verify full lifecycle trace recorded all 5 phases for `flow_id`
    let traces: Vec<_> = enforcer
        .traces()
        .unwrap()
        .into_iter()
        .filter(|t| t.flow_id == flow_id)
        .map(|t| t.phase)
        .collect();
    assert_eq!(
        traces,
        vec![
            RuntimeTracePhase::PermitVerified,
            RuntimeTracePhase::ForwardingEstablished,
            RuntimeTracePhase::BytesForwarded,
            RuntimeTracePhase::RevocationRequested,
            RuntimeTracePhase::TerminationConfirmed,
        ]
    );
    // The same real EOF lifecycle is recoverable from rotating disk history,
    // without persisting byte-level chatter or the raw target/upstream text.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let persisted = loop {
        let history = agent_watch_runtime::events::EventStore::new(store.clone()).history().unwrap();
        let rows: Vec<_> = history.events.into_iter().filter_map(|e| e.fields.channel_diagnostic)
            .filter(|d| d.flow_id.as_deref() == Some(flow_id.as_str())).collect();
        if rows.iter().any(|d| d.stage == "termination_confirmed") { break rows; }
        assert!(std::time::Instant::now() < deadline, "critical flow history missing from disk");
        thread::sleep(Duration::from_millis(10));
    };
    for stage in ["permit_verified", "forwarding_established", "revocation_requested", "termination_confirmed"] {
        assert!(persisted.iter().any(|d| d.stage == stage), "missing {stage}");
    }
    assert!(!persisted.iter().any(|d| d.stage == "bytes_forwarded"));
    assert!(persisted.iter().all(|d| d.executor_boot_id.as_deref() == Some("boot-live-1")
        && d.policy_version.is_some() && d.permit_generation.is_some() && d.command_seq.is_some()));

}

#[test]
fn missing_enforcer_reports_protection_unavailable_never_blocked() {
    let (_dir, store) = setup_store();
    let controller = Controller::new(store.clone());
    let mut system = ChannelSystem::new(store.clone(), None);
    seed_receipts(&store, system.now, "JP");
    let mut supervisor = active_fixture_supervisor(&store, None,
        vec![bound(4100, ProcessRole::DesktopMain)], "claude", system.now);
    system.now += 1.0;
    supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fixture_egress(system.now, "8.8.8.8", "JP"), local_guard: fixture_local(), observed_at: system.now,
    }).unwrap();
    let hb = controller.guard_tick(&mut system).unwrap();
    let claude = &hb["families"][0];
    assert_eq!((system.closes, system.forces), (0, 0));
    assert_ne!(claude["channel_state"], "blocked");
    assert_ne!(claude["session_guard"]["state"], "safe");
    assert_eq!(supervisor.snapshot(system.now).families["claude"].policy_sync_state, PolicySyncState::ApplyFailed);
}

#[test]
fn active_lease_expiry_cuts_off_existing_long_lived_connection_with_zero_new_connections() {
    let (_dir, store) = setup_store();


    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-expiry-1"));
    enforcer.activate_interception(1_710_000_000.0).unwrap();
    let (upstream_eof_tx, upstream_eof_rx) = mpsc::channel();
    enforcer
        .set_upstream_connector(move |_endpoint| {
            let eof_tx = upstream_eof_tx.clone();
            let (client_end, mut server_end) = UnixStream::pair()?;
            thread::spawn(move || {
                let mut buf = [0u8; 64];
                while let Ok(n) = server_end.read(&mut buf) {
                    if n == 0 {
                        let _ = eof_tx.send(());
                        break;
                    }
                    let _ = server_end.write_all(&buf[..n]);
                }
            });
            Ok(TunnelStream::Unix(client_end))
        })
        .unwrap();
    let controller = Controller::new(store.clone());
    let mut system = ChannelSystem::new(store.clone(), Some(enforcer.clone()));
    seed_receipts(&store, system.now, "JP");

    let claude_proc = bound(4100, ProcessRole::DesktopMain);
    let _supervisor = active_fixture_supervisor(&store, Some(enforcer.clone()),
        vec![claude_proc.clone()], "claude", system.now);
    system.now += 0.1;
    let hb1 = controller.guard_tick(&mut system).unwrap();
    let valid_until = hb1["families"][0]["channel_permit"]["valid_until"]
        .as_f64()
        .unwrap();

    let (_flow_id, mut client_stream) = enforcer
        .connect_supervised_tcp("claude", &claude_proc, system.now)
        .unwrap();
    client_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Start the real background lease watchdog thread (`spawn_lease_watchdog`)
    // instead of manually calling `enforce_active_deadlines`.
    let watchdog_stop = Arc::new(AtomicBool::new(false));
    let watchdog_clock = Arc::new(std::sync::Mutex::new(system.now));
    let clock_for_thread = watchdog_clock.clone();
    let (expired_tx, expired_rx) = mpsc::channel();
    enforcer.set_receipt_event_sink(move |r| {
        if r.family == "claude" { let _ = expired_tx.send(r); }
    }).unwrap();
    let watchdog_handle = enforcer
        .spawn_lease_watchdog(
            watchdog_stop.clone(),
            move || *clock_for_thread.lock().unwrap(),
        )
        .unwrap();

    // Rust stops renewing the lease and zero new connections are made.
    // Advance the clock to exact inclusive boundary `valid_until`: the running
    // background watchdog thread autonomously fires and cuts off the connection!
    *watchdog_clock.lock().unwrap() = valid_until;
    watchdog_handle.thread().unpark();
    let expired_receipt = expired_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("background lease watchdog must autonomously emit expiry receipt");
    assert!(
        matches!(
            expired_receipt.enforcement_state,
            ChannelEnforcementState::Disconnecting | ChannelEnforcementState::Blocked
        ),
        "watchdog must transition family to Disconnecting or Blocked immediately upon expiry"
    );

    let mut buf = [0u8; 16];
    let read_res = client_stream.read(&mut buf);
    assert!(
        !matches!(
            read_res,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "must not be a read timeout; socket must be closed by watchdog"
    );
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "existing long-lived TCP connection must be cut off upon lease expiry without any new connection"
    );
    assert!(
        upstream_eof_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "upstream relay must observe EOF when lease expires"
    );

    let mut final_receipt = enforcer
        .receipt_for("claude", valid_until)
        .unwrap()
        .unwrap();
    for _ in 0..20 {
        if final_receipt.enforcement_state == ChannelEnforcementState::Blocked {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        final_receipt = enforcer
            .receipt_for("claude", valid_until)
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        final_receipt.enforcement_state,
        ChannelEnforcementState::Blocked
    );
    assert!(final_receipt.active_flows_closed);
    assert_eq!(final_receipt.active_flows_count, 0);
    assert_eq!(final_receipt.terminated_flows_count, 1);

    watchdog_stop.store(true, Ordering::Release);
    watchdog_handle.thread().unpark();
    let _ = watchdog_handle.join();
}

#[test]
fn slow_async_audit_does_not_block_revocation_and_policy_hot_reload_discards_stale_audit() {
    let (_dir, store) = setup_store();
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-event-1"));
    enforcer.activate_interception(1_710_000_000.0).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (event_tx, event_rx) = mpsc::channel();
    let (audit_started_tx, audit_started_rx) = mpsc::channel();
    let (release_audit_tx, release_audit_rx) = mpsc::channel();
    let release_audit_rx = Arc::new(std::sync::Mutex::new(release_audit_rx));

    let rx = Arc::clone(&release_audit_rx);
    let (audit_req_tx, worker_handle) = ChannelSupervisor::spawn_async_audit_worker(
        stop.clone(),
        event_tx,
        move |req: &AsyncAuditRequest| {
            let _ = audit_started_tx.send(req.clone());
            // Hold the slow audit until released by the test
            let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            Ok((
                json!({
                    "ready": true,
                    "observed_at": req.requested_at + 0.5,
                    "expires_at": req.requested_at + 30.5,
                    "context_id": "ctx",
                    "observation_id": "fixture",
                    "context_transition": {"state": "stable"},
                    "policy": req.policy_version.policy_digest,
                    "launch_target": "codex-desktop",
                    "authorization_scope": "observation",
                    "egress_reference": {
                        "ip": "1.1.1.1",
                        "country": "JP",
                        "checked_at": req.requested_at + 0.5,
                        "context": "ctx",
                        "source": "fixture"
                    }
                }),
                fixture_egress(req.requested_at + 0.5, "1.1.1.1", "JP"),
                req.requested_at + 0.5,
            ))
        },
    )
    .unwrap();

    let mut supervisor =
        fixture_supervisor(store.clone(), Some(enforcer.clone()), Some(audit_req_tx)).unwrap();

    let now = 1_710_000_000.0;
    seed_receipts(&store, now, "JP");

    // Establish an active Claude session first
    let claude_sessions = SessionStore::for_family(store.clone(), "claude");
    let config = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .unwrap();
    let claude_audit = fixture_audit(&store, now, false, "1.1.1.1", "JP");
    let pending = claude_sessions
        .begin_verified(
            &ReceiptStore {
                storage: store.clone(),
            },
            &claude_audit,
            &fixture_egress(now, "1.1.1.1", "JP"),
            now,
        )
        .unwrap();
    let claude_desktop = Desktop {
        pid: 4100,
        start_seconds: 900,
        start_microseconds: 1,
    };
    claude_sessions
        .bind_desktop(&pending.session_id, claude_desktop.clone(), now)
        .unwrap();

    // Update process inventories: Claude has an active session, OpenAI has a new
    // controlled desktop without a session (which triggers a slow background audit).
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fixture_egress(now, "1.1.1.1", "JP"),
            local_guard: json!({"proxy":"ok","tun":"ok"}),
            observed_at: now,
        })
        .unwrap();
    supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desktop.clone(), true, "u501:900:1".into())],
            processes: vec![desktop_bound(&claude_desktop)],
            observed_at: now + 0.1,
        })
        .unwrap();
    let openai_desktop = Desktop { pid: 5100, start_seconds: 905, start_microseconds: 1 };
    let snap_initial = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "openai".into(),
            desktops: vec![(openai_desktop.clone(), true, "u501:905:1".into())],
            processes: vec![desktop_bound(&openai_desktop)],
            observed_at: now + 0.2,
        })
        .unwrap();

    // Wait until the background worker has started OpenAI's slow audit
    let in_flight_req = audit_started_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    assert_eq!(in_flight_req.family, "openai");
    assert_eq!(
        snap_initial.families["claude"].display_state,
        ChannelMonitorDisplayState::Forwarding
    );
    assert_eq!(
        snap_initial.families["openai"].display_state,
        ChannelMonitorDisplayState::PendingVerification
    );


    // WHILE OpenAI's slow audit is still blocked in the background worker:
    // 1. Trigger a confirmed CN exit risk -> Claude's channel is immediately revoked!
    let snap_risk = supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: json!({"ip":"223.5.5.5","country":"CN","observed_at":now + 1.0,"source":"fixture"}),
            local_guard: json!({"proxy":"ok","tun":"ok"}),
            observed_at: now + 1.0,
        })
        .unwrap();
    assert_eq!(
        snap_risk.families["claude"].display_state,
        ChannelMonitorDisplayState::Blocked
    );
    assert_eq!(snap_risk.families["claude"].display_label_zh, "已阻断");
    assert!(snap_risk.families["claude"].process_preserved);

    // 2. Hot-reload policy without restarting (`PolicyUpdated`) while slow audit is still blocked
    let mut new_cfg = config.clone();
    new_cfg
        .policy_actions
        .insert("gpt_close_ip".into(), "warn".into());
    let snap_hot_reload = supervisor
        .handle_event(SupervisionEvent::PolicyUpdated {
            config: new_cfg,
            observed_at: now + 1.2,
        })
        .unwrap();
    assert_eq!(
        snap_hot_reload.families["claude"].policy_sync_state,
        PolicySyncState::Applied
    );
    assert_eq!(
        snap_hot_reload.families["claude"].policy_sync_label_zh,
        "执行器已应用"
    );

    let events = published_events::after(&store, snap_initial.snapshot_seq);
    assert!(events.len() >= 2);
    assert_eq!(events.first().unwrap().event_seq, snap_initial.snapshot_seq + 1);
    assert!(events.windows(2).all(|pair| pair[0].event_seq + 1 == pair[1].event_seq));
    assert_eq!(events.last().unwrap().event_seq, snap_hot_reload.snapshot_seq);
    assert!(events.iter().all(|event| event.producer_boot_id == snap_hot_reload.producer_boot_id));

    // Now release the old in-flight OpenAI slow audit (started under the old policy version)
    release_audit_tx.send(()).unwrap();
    let stale_completed = event_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let snap_after_stale = supervisor.handle_event(stale_completed).unwrap();
    // Stale async audit result from the old policy version must be discarded and
    // must NOT grant Permitted to OpenAI!
    assert_ne!(
        snap_after_stale.families["openai"].display_state,
        ChannelMonitorDisplayState::Forwarding
    );

    stop.store(true, Ordering::Release);
    let _ = worker_handle.join();
}

#[test]
fn evidence_expiry_caps_lease_and_prevents_infinite_renewal_on_process_events() {
    use agent_watch_core::channel::ChannelPermitState;
    use agent_watch_core::session::GUARD_EGRESS_TTL;

    let (_dir, store) = setup_store();
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-ev-cap-1"));
    let now = 1_710_000_000.0;
    enforcer.activate_interception(now).unwrap();
    seed_receipts(&store, now, "JP");

    let claude_sessions = SessionStore::for_family(store.clone(), "claude");
    let claude_audit = fixture_audit(&store, now, false, "1.1.1.1", "JP");
    let pending = claude_sessions
        .begin_verified(
            &ReceiptStore {
                storage: store.clone(),
            },
            &claude_audit,
            &fixture_egress(now, "1.1.1.1", "JP"),
            now,
        )
        .unwrap();
    let claude_desktop = Desktop {
        pid: 4100,
        start_seconds: 900,
        start_microseconds: 1,
    };
    claude_sessions
        .bind_desktop(&pending.session_id, claude_desktop.clone(), now)
        .unwrap();

    let mut supervisor =
        fixture_supervisor(store.clone(), Some(enforcer.clone()), None).unwrap();

    // Seed egress with 10s of TTL remaining so its expiry (`now + 10.0`) is
    // shorter than `DEFAULT_PERMIT_TTL` (`60.0s`) and caps permit renewal.
    let egress_at = now - GUARD_EGRESS_TTL + 10.0;
    let egress_expiry = egress_at + GUARD_EGRESS_TTL;
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fixture_egress(egress_at, "1.1.1.1", "JP"),
            local_guard: json!({"proxy": "ok", "tun": "ok"}),
            observed_at: now,
        })
        .unwrap();
    let snap1 = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desktop.clone(), true, "u501:900:1".into())],
            processes: vec![desktop_bound(&claude_desktop)],
            observed_at: now,
        })
        .unwrap();
    assert_eq!(
        snap1.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );

    // At `now + 4.0` (only 6s of egress TTL left before `egress_expiry`), a
    // ProcessInventoryUpdated event arrives without any new egress sample.
    // The renewed permit's `valid_until` must be capped at `egress_expiry`!
    let snap_renewed = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desktop.clone(), true, "u501:900:1".into())],
            processes: vec![desktop_bound(&claude_desktop)],
            observed_at: now + 4.0,
        })
        .unwrap();
    assert_eq!(
        snap_renewed.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
    let valid_until_4 = frame["authoritative_permits"]["claude"]["valid_until"].as_f64().unwrap();
    assert!(
        (valid_until_4 - egress_expiry).abs() < 1e-6,
        "valid_until ({valid_until_4}) must be capped at evidence expiry ({egress_expiry})"
    );

    // At `egress_expiry`, egress evidence has expired.
    // Even though the session in SessionStore was Active and ProcessInventoryUpdated
    // continues arriving, ChannelSupervisor must refuse to renew Permitted and revoke!
    let snap_expired = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desktop.clone(), true, "u501:900:1".into())],
            processes: vec![desktop_bound(&claude_desktop)],
            observed_at: egress_expiry,
        })
        .unwrap();
    assert_eq!(
        snap_expired.families["claude"].permit_state,
        ChannelPermitState::Revoked
    );
    assert_eq!(
        snap_expired.families["claude"].reason_code,
        "egress_evidence_expired"
    );
    assert_eq!(
        snap_expired.families["claude"].display_state,
        ChannelMonitorDisplayState::Blocked
    );
}

#[test]
fn mid_dial_policy_session_or_revocation_change_aborts_connection_and_shuts_down_upstream() {
    use agent_watch_core::channel::{
        ChannelEnforcementCommand, ChannelPermit, ChannelPermitState, PolicyVersion,
    };

    let (_dir, _store) = setup_store();
    let now = 1_710_000_000.0;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-dial-race-1"));
    enforcer.activate_interception(now).unwrap();

    let (upstream_eof_tx, upstream_eof_rx) = mpsc::channel();
    enforcer
        .set_upstream_connector(move |_endpoint| {
            let eof_tx = upstream_eof_tx.clone();
            let (client_end, mut server_end) = UnixStream::pair()?;
            thread::spawn(move || {
                let mut buf = [0u8; 32];
                while let Ok(n) = server_end.read(&mut buf) {
                    if n == 0 {
                        let _ = eof_tx.send(());
                        break;
                    }
                }
            });
            Ok(TunnelStream::Unix(client_end))
        })
        .unwrap();

    let proc_token = BoundProcessToken::with_system_identity(
        4100,
        501,
        900,
        1,
        ProcessRole::DesktopMain,
    );
    let policy_v1 = PolicyVersion {
        policy_digest: "a".repeat(64),
        guard_policy_digest: "b".repeat(64),
    };
    let policy_v2 = PolicyVersion {
        policy_digest: "c".repeat(64),
        guard_policy_digest: "d".repeat(64),
    };

    let cmd1 = ChannelEnforcementCommand {
        family: "claude".into(),
        session_id: Some("sess-1".into()),
        policy_version: policy_v1.clone(),
        permit_generation: 1,
        command_seq: 1,
        permit: ChannelPermit {
            family: "claude".into(),
            session_id: Some("sess-1".into()),
            policy_version: policy_v1,
            permit_generation: 1,
            command_seq: 1,
            state: ChannelPermitState::Permitted,
            reason_code: "active".into(),
            issued_at: now,
            valid_until: now + 30.0,
            context_id: Some("ctx".into()),
            baseline_ip: Some("1.1.1.1".into()),
            members: vec![Desktop {
                pid: 4100,
                start_seconds: 900,
                start_microseconds: 1,
            }],
            backend: agent_watch_core::channel::NetworkBackendKind::PfKernel,
            vpn_epoch: None,
            coverage_scope: None,
        },
        allowed_processes: vec![proc_token.clone()],
        upstream_endpoint: "127.0.0.1:7890".into(),
        target_executor_boot_id: None,
        issued_at: now,
    };
    enforcer.apply_command(&cmd1, now).unwrap();

    // Install a mid-dial hook that switches to `policy_v2` / `sess-2` (still Permitted!)
    // while `connect_supervised_tcp_to` is in the middle of dialing upstream.
    // Even though `enforcement_state` remains `Forwarding`, post-dial re-verification
    // must detect the policy/session/generation change and abort the connection!
    let enforcer_in_hook = enforcer.clone();
    let proc_for_hook = proc_token.clone();
    enforcer
        .set_on_dial_hook(move |_dest| {
            let cmd2 = ChannelEnforcementCommand {
                family: "claude".into(),
                session_id: Some("sess-2".into()),
                policy_version: policy_v2.clone(),
                permit_generation: 2,
                command_seq: 2,
                permit: ChannelPermit {
                    family: "claude".into(),
                    session_id: Some("sess-2".into()),
                    policy_version: policy_v2.clone(),
                    permit_generation: 2,
                    command_seq: 2,
                    state: ChannelPermitState::Permitted,
                    reason_code: "active".into(),
                    issued_at: now + 0.1,
                    valid_until: now + 30.1,
                    context_id: Some("ctx".into()),
                    baseline_ip: Some("1.1.1.1".into()),
                    members: vec![Desktop {
                        pid: 4100,
                        start_seconds: 900,
                        start_microseconds: 1,
                    }],
                    backend: agent_watch_core::channel::NetworkBackendKind::PfKernel,
                    vpn_epoch: None,
                    coverage_scope: None,
                },
                allowed_processes: vec![proc_for_hook.clone()],
                upstream_endpoint: "127.0.0.1:7890".into(),
                target_executor_boot_id: None,
                issued_at: now + 0.1,
            };
            enforcer_in_hook.apply_command(&cmd2, now + 0.1).unwrap();
        })
        .unwrap();

    let err = enforcer
        .connect_supervised_tcp_to("claude", &proc_token, "api.anthropic.com:443", now)
        .unwrap_err();
    assert_eq!(err.code, "channel_changed_during_dial");
    assert!(
        upstream_eof_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "aborted mid-dial upstream socket must be shut down immediately"
    );
    let receipt = enforcer.receipt_for("claude", now + 0.2).unwrap().unwrap();
    assert_eq!(receipt.active_flows_count, 0);
    assert!(receipt.blocked_new_connections >= 1);
}

#[test]
fn out_of_order_or_conflicting_commands_do_not_mutate_state_and_duplicate_commands_are_idempotent() {
    use agent_watch_core::channel::{
        ChannelEnforcementCommand, ChannelPermit, ChannelPermitState, PolicyVersion,
    };

    let (_dir, _store) = setup_store();
    let now = 1_710_000_000.0;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-order-1"));
    enforcer.activate_interception(now).unwrap();

    let policy_v1 = PolicyVersion {
        policy_digest: "1".repeat(64),
        guard_policy_digest: "2".repeat(64),
    };
    let rogue_policy = PolicyVersion {
        policy_digest: "9".repeat(64),
        guard_policy_digest: "8".repeat(64),
    };

    let make_cmd =
        |gen: u64, seq: u64, state: ChannelPermitState, policy: &PolicyVersion, at: f64| {
            ChannelEnforcementCommand {
                family: "claude".into(),
                session_id: Some("sess-1".into()),
                policy_version: policy.clone(),
                permit_generation: gen,
                command_seq: seq,
                permit: ChannelPermit {
                    family: "claude".into(),
                    session_id: Some("sess-1".into()),
                    policy_version: policy.clone(),
                    permit_generation: gen,
                    command_seq: seq,
                    state,
                    reason_code: if state == ChannelPermitState::Permitted {
                        "active".into()
                    } else {
                        "egress_ip_changed".into()
                    },
                    issued_at: at,
                    valid_until: at + 30.0,
                    context_id: Some("ctx".into()),
                    baseline_ip: Some("1.1.1.1".into()),
                    members: vec![],
                    backend: agent_watch_core::channel::NetworkBackendKind::PfKernel,
                    vpn_epoch: None,
                    coverage_scope: None,
                },
                allowed_processes: vec![],
                upstream_endpoint: "127.0.0.1:7890".into(),
                target_executor_boot_id: None,
                issued_at: at,
            }
        };

    // 1. Apply valid Revoked command (gen = 2, seq = 2)
    let cmd_revoke = make_cmd(2, 2, ChannelPermitState::Revoked, &policy_v1, now);
    let r1 = enforcer.apply_command(&cmd_revoke, now).unwrap();
    assert_eq!(r1.enforcement_state, ChannelEnforcementState::Blocked);

    // 2. Attempt stale command (gen = 1, seq = 99) carrying `rogue_policy` and a
    // far-future timestamp `now + 500.0`. Must be rejected BEFORE mutating
    // `last_wall_now` or `current_policy`!
    let stale_cmd = make_cmd(1, 99, ChannelPermitState::Permitted, &rogue_policy, now + 500.0);
    assert_eq!(
        enforcer
            .apply_command(&stale_cmd, now + 500.0)
            .unwrap_err()
            .code,
        "stale_or_out_of_order_command"
    );

    // Verify `last_wall_now` and `current_policy` were NOT polluted by `stale_cmd`:
    // applying a normal command at `now + 1.0` with `policy_v1` must NOT trigger
    // false clock rollback or false policy change!
    let dup_revoke = enforcer.apply_command(&cmd_revoke, now + 1.0).unwrap();
    assert_eq!(dup_revoke.enforcement_state, ChannelEnforcementState::Blocked);
    assert_eq!(dup_revoke.policy_version, policy_v1);

    // 3. Same (gen = 2, seq = 2) with conflicting content (Permitted instead of Revoked)
    // must be rejected as `conflicting_command_seq` and never re-permit the channel!
    let conflicting_cmd = make_cmd(2, 2, ChannelPermitState::Permitted, &policy_v1, now + 1.0);
    assert_eq!(
        enforcer
            .apply_command(&conflicting_cmd, now + 1.0)
            .unwrap_err()
            .code,
        "conflicting_command_seq"
    );
    let current_receipt = enforcer.receipt_for("claude", now + 1.0).unwrap().unwrap();
    assert_eq!(
        current_receipt.enforcement_state,
        ChannelEnforcementState::Blocked
    );
}

#[test]
fn completed_but_rejected_audits_back_off_without_authorizing_managed_desktops() {
    use agent_watch_core::channel::ChannelPermitState;
    use agent_watch_runtime::channel_supervisor::AsyncAuditOutcome;
    for scenario in ["initial_unready","epoch_mismatch","recovery_unready"] {
        let (_dir,store) = setup_store();
        let now = 1_710_000_000.0;
        seed_receipts(&store,now,"JP");
        let enforcer = Arc::new(LocalTunnelEnforcer::new("rejected-audit"));
        enforcer.activate_interception(now).unwrap();
        let (tx,rx) = mpsc::channel();
        let mut supervisor = fixture_supervisor(store.clone(),Some(enforcer),Some(tx.into())).unwrap();
        supervisor.handle_event(environment(now)).unwrap();
        let process = bound(7300,ProcessRole::DesktopMain);
        supervisor.handle_event(inventory_event("claude",vec![process],now)).unwrap();
        let mut request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        if scenario == "recovery_unready" {
            let adopted = supervisor.handle_event(audit_completion(&store,request,now+0.1)).unwrap();
            assert_eq!(adopted.families["claude"].permit_state,ChannelPermitState::Permitted);
            supervisor.handle_event(SupervisionEvent::NetworkContextChanged {
                context_id:"ctx".into(),observed_at:now+1.0,
            }).unwrap();
            request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        }
        for (index,delay) in [2.0,2.0,15.0,30.0].into_iter().enumerate() {
            let finished = request.requested_at + 0.1;
            let mut completion = audit_completion(&store,request,finished);
            if let SupervisionEvent::AsyncAuditCompleted { outcome:AsyncAuditOutcome::Succeeded { audit,egress }, .. } = &mut completion {
                if scenario.ends_with("unready") { audit["ready"] = json!(false); }
                if scenario == "epoch_mismatch" { egress["vpn_epoch"]["change_generation"] = json!(999); }
            }
            let failed = supervisor.handle_event(completion).unwrap();
            assert_ne!(failed.families["claude"].permit_state,ChannelPermitState::Permitted,"{scenario}/{index}");
            if index >= 2 { assert_eq!(failed.families["claude"].reason_code,"async_audit_retry_wait","{scenario}"); }
            supervisor.handle_event(environment(finished+0.01)).unwrap();
            supervisor.handle_event(SupervisionEvent::LeaseExpired {
                observed_at:finished+delay-0.01,woke_from_sleep:false,
            }).unwrap();
            assert!(rx.try_recv().is_err(),"{scenario}: rejected successful probes must retain backoff {delay}");
            supervisor.handle_event(SupervisionEvent::LeaseExpired {
                observed_at:finished+delay,woke_from_sleep:false,
            }).unwrap();
            request = rx.recv_timeout(Duration::from_secs(1)).expect("rejected audits remain recoverable");
        }
    }
}

#[test]
fn unmanaged_desktops_stay_visible_without_audit_or_permission() {
    use agent_watch_core::channel::ChannelPermitState;
    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    seed_receipts(&store, now, "JP");
    let enforcer = Arc::new(LocalTunnelEnforcer::new("unmanaged-no-audit"));
    enforcer.activate_interception(now).unwrap();
    let (tx, rx) = mpsc::channel();
    let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer), Some(tx.into())).unwrap();
    let desktop = Desktop { pid: 7300, start_seconds: 900, start_microseconds: 1 };
    for delta in [0.0, 2.0, 20.0, 90.0] {
        supervisor.handle_event(environment(now + delta)).unwrap();
        let snapshot = supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(), desktops: vec![(desktop.clone(), true, "fixture".into())],
            processes: vec![], observed_at: now + delta,
        }).unwrap();
        let family = &snapshot.families["claude"];
        assert_eq!(family.permit_state, ChannelPermitState::PendingVerification);
        assert_eq!(family.reason_code, "unmanaged_existing_processes");
        assert_eq!(family.display_label_zh, "未受保护");
        assert_ne!(family.display_state, ChannelMonitorDisplayState::Blocked);
        assert!(family.active_member_pids.is_empty());
        assert_eq!(family.unmanaged_member_pids, vec![desktop.pid]);
        assert!(rx.try_recv().is_err(), "observation cannot schedule adoption work");
    }
    assert!(SessionStore::for_family(store, "claude").load(now + 100.0).unwrap().is_none(),
        "observing an unmanaged desktop cannot create a protected session");
}

#[test]
fn async_audit_failure_timeout_and_request_id_mismatch_recover_and_respect_bounded_retries() {
    use agent_watch_core::{
        channel::{ChannelPermitState, PolicyVersion},
        error::CoreError,
    };
    use agent_watch_runtime::channel_supervisor::{
        AsyncAuditOutcome, ASYNC_AUDIT_RETRY_BACKOFF_SECONDS, MAX_ASYNC_AUDIT_RETRIES,
    };

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-audit-retry-1"));
    enforcer.activate_interception(now).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (event_tx, event_rx) = mpsc::channel();
    let (audit_req_tx, worker_handle) = ChannelSupervisor::spawn_async_audit_worker(
        stop.clone(),
        event_tx,
        move |_req: &AsyncAuditRequest| {
            Err(CoreError::new("probe_failed", "模拟慢审计探针失败"))
        },
    )
    .unwrap();

    let mut supervisor =
        fixture_supervisor(store, Some(enforcer), Some(audit_req_tx)).unwrap();
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fixture_egress(now, "1.1.1.1", "JP"),
            local_guard: json!({"proxy": "ok", "tun": "ok"}),
            observed_at: now,
        })
        .unwrap();

    let openai_desktop = Desktop {
        pid: 5100,
        start_seconds: 905,
        start_microseconds: 1,
    };

    // Attempt 1..=MAX_ASYNC_AUDIT_RETRIES: each failed audit sends back
    // `AsyncAuditCompleted` with `AsyncAuditOutcome::Failed`, clears `audit_in_flight`,
    // and after MAX_ASYNC_AUDIT_RETRIES transitions the family to `Revoked`
    // (`async_audit_retry_wait`) instead of hanging in `PendingVerification`!
    let mut current_time = now;
    for attempt in 1..=MAX_ASYNC_AUDIT_RETRIES {
        let snap = supervisor
            .handle_event(SupervisionEvent::ProcessInventoryUpdated {
                family: "openai".into(),
                desktops: vec![(openai_desktop.clone(), true, "u501:905:1".into())],
                processes: vec![desktop_bound(&openai_desktop)],
                observed_at: current_time,
            })
            .unwrap();

        // Inject a bogus completion with a mismatched `request_id: 999` while the
        // real request is in flight -> must be ignored without clearing `audit_in_flight`!
        let _ = supervisor
            .handle_event(SupervisionEvent::AsyncAuditCompleted {
                request_id: 999,
                family: "openai".into(),
                session_id: None,
                policy_version: PolicyVersion {
                    policy_digest: "a".repeat(64),
                    guard_policy_digest: "b".repeat(64),
                },
                requested_at: current_time,
                outcome: AsyncAuditOutcome::TimedOut {
                    elapsed_seconds: 20.0,
                },
                completed_at: current_time + 0.01,
            })
            .unwrap();

        let mut failed_ev = event_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker must emit AsyncAuditCompleted even when run_audit returns Err");
        if let SupervisionEvent::AsyncAuditCompleted { completed_at, .. } = &mut failed_ev {
            // Worker completion uses real wall time, independent of request time.
            assert!((*completed_at - agent_watch_runtime::native::now()).abs() < 2.0);
            // This supervisor fixture deliberately advances a synthetic clock.
            *completed_at = current_time + 0.1;
        }
        let after_fail = supervisor.handle_event(failed_ev).unwrap();
        if attempt < MAX_ASYNC_AUDIT_RETRIES {
            assert_eq!(
                after_fail.families["openai"].permit_state,
                ChannelPermitState::PendingVerification
            );
            assert_eq!(snap.families["openai"].family, "openai");
        } else {
            assert_eq!(
                after_fail.families["openai"].permit_state,
                ChannelPermitState::Revoked
            );
            assert_eq!(
                after_fail.families["openai"].reason_code,
                "async_audit_retry_wait"
            );
            assert_eq!(
                after_fail.families["openai"].display_state,
                ChannelMonitorDisplayState::Blocked
            );
        }
        current_time += ASYNC_AUDIT_RETRY_BACKOFF_SECONDS + 0.5;
    }

    // Unchanged healthy observations cannot erase the recovery backoff. The
    // authority timer must eventually retry even without a VPN/config change.
    supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fixture_egress(current_time, "1.1.1.1", "JP"),
        local_guard: json!({"proxy":"ok", "tun":"ok"}),
        observed_at: current_time,
    }).unwrap();
    assert!(event_rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "unchanged environment must not trigger an immediate audit");
    let retry_at = current_time + 15.0;
    let waiting = supervisor.handle_event(SupervisionEvent::LeaseExpired {
        observed_at: retry_at, woke_from_sleep: false,
    }).unwrap();
    assert_ne!(waiting.families["openai"].permit_state, ChannelPermitState::Permitted);
    let retry = event_rx.recv_timeout(Duration::from_secs(2))
        .expect("deadline timer schedules another full audit after the short retry limit");
    assert!(matches!(retry, SupervisionEvent::AsyncAuditCompleted { .. }));

    stop.store(true, Ordering::Release);
    let _ = worker_handle.join();
}

#[test]
fn receiver_clock_and_executor_boot_id_handshake_reject_delayed_or_pre_restart_receipts() {
    use agent_watch_core::channel::ChannelEnforcementReceipt;

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-current-1"));
    enforcer.activate_interception(now).unwrap();
    seed_receipts(&store, now, "JP");

    let claude_sessions = SessionStore::for_family(store.clone(), "claude");
    let claude_audit = fixture_audit(&store, now, false, "1.1.1.1", "JP");
    let pending = claude_sessions
        .begin_verified(
            &ReceiptStore {
                storage: store.clone(),
            },
            &claude_audit,
            &fixture_egress(now, "1.1.1.1", "JP"),
            now,
        )
        .unwrap();
    let claude_desktop = Desktop {
        pid: 4100,
        start_seconds: 900,
        start_microseconds: 1,
    };
    claude_sessions
        .bind_desktop(&pending.session_id, claude_desktop.clone(), now)
        .unwrap();

    let mut supervisor =
        fixture_supervisor(store, Some(enforcer), None).unwrap();
    assert_eq!(supervisor.expected_executor_boot_id(), Some("boot-current-1"));

    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fixture_egress(now, "1.1.1.1", "JP"),
            local_guard: json!({"proxy": "ok", "tun": "ok"}),
            observed_at: now,
        })
        .unwrap();
    let snap_ok = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desktop.clone(), true, "u501:900:1".into())],
            processes: vec![desktop_bound(&claude_desktop)],
            observed_at: now + 0.1,
        })
        .unwrap();
    let claude_state = &snap_ok.families["claude"];
    assert_eq!(
        claude_state.display_state,
        ChannelMonitorDisplayState::Forwarding
    );

    // 1. A receipt with a pre-restart `executor_boot_id` ("boot-old-0") arrives with
    // matching `permit_generation` and `command_seq` -> rejected by boot_id check!
    let pre_restart_receipt = ChannelEnforcementReceipt {
        family: "claude".into(),
        session_id: claude_state.session_id.clone(),
        policy_version: claude_state.saved_policy_version.clone(),
        permit_generation: claude_state.permit_generation,
        command_seq: claude_state.command_seq,
        receipt_seq: 0, permit_state: agent_watch_core::channel::ChannelPermitState::Permitted,
        enforcement_state: ChannelEnforcementState::Forwarding,
        interception_active: true,
        direct_fallback_blocked: true,
        local_proxy_ready: true,
        system_extension_active: false,
        new_connections_blocked: false,
        active_flows_closed: false,
        active_flows_count: 1,
        terminated_flows_count: 0,
        blocked_new_connections: 0,
        error_code: None,
        executor_boot_id: "boot-old-0".into(),
        observed_at: now + 0.2,
        backend: agent_watch_core::channel::NetworkBackendKind::PfKernel,
        vpn_epoch: None,
        coverage_scope: None,
        sandbox_ready: true,
    };
    let snap_bad_boot = supervisor
        .handle_event(SupervisionEvent::EnforcementReceiptArrived {
            receipt: pre_restart_receipt,
            received_at: now + 0.2,
        })
        .unwrap();
    assert_eq!(
        snap_bad_boot.families["claude"].display_state,
        ChannelMonitorDisplayState::Forwarding
    );
    assert_eq!(
        snap_bad_boot.families["claude"].policy_sync_state,
        PolicySyncState::Applied
    );

    // 2. A receipt with the correct `boot-current-1` and `observed_at = now + 0.2`,
    // but arriving late past `MAX_ENFORCEMENT_RECEIPT_AGE` -> rejected by receiver clock!
    let late_at = now + agent_watch_core::channel::MAX_ENFORCEMENT_RECEIPT_AGE + 5.0;
    let delayed_receipt = ChannelEnforcementReceipt {
        executor_boot_id: "boot-current-1".into(),
        observed_at: now + 0.2,
        ..snap_bad_boot
            .families["claude"]
            .clone()
            .into_iter_dummy_receipt()
    };
    let snap_delayed = supervisor
        .handle_event(SupervisionEvent::EnforcementReceiptArrived {
            receipt: delayed_receipt,
            received_at: late_at,
        })
        .unwrap();
    assert_eq!(
        snap_delayed.families["claude"].display_state,
        ChannelMonitorDisplayState::PendingVerification
    );
    assert_eq!(
        snap_delayed.families["claude"].policy_sync_state,
        PolicySyncState::PendingApply
    );
    assert_eq!(snap_delayed.families["claude"].display_label_zh, "执行回执已过期，当前结果待核验");

    // 3. Handshaking a new executor boot ID bumps `permit_generation` so old
    // sequence numbers cannot be reused!
    let prev_gen = snap_delayed.families["claude"].permit_generation;
    supervisor.register_executor_handshake("boot-current-2", late_at + 1.0);
    let snap_handshaken = supervisor.snapshot(late_at + 1.0);
    assert_eq!(
        snap_handshaken.families["claude"].permit_generation,
        prev_gen + 1
    );
}

trait DummyReceiptExt {
    fn into_iter_dummy_receipt(self) -> agent_watch_core::channel::ChannelEnforcementReceipt;
}
impl DummyReceiptExt for agent_watch_core::channel::FamilyChannelMonitorState {
    fn into_iter_dummy_receipt(self) -> agent_watch_core::channel::ChannelEnforcementReceipt {
        agent_watch_core::channel::ChannelEnforcementReceipt {
            family: self.family,
            session_id: self.session_id,
            policy_version: self.saved_policy_version,
            permit_generation: self.permit_generation,
            command_seq: self.command_seq,
            receipt_seq: 0, permit_state: self.permit_state,
            enforcement_state: ChannelEnforcementState::Forwarding,
            interception_active: true,
            direct_fallback_blocked: true,
            local_proxy_ready: true,
            system_extension_active: false,
            new_connections_blocked: false,
            active_flows_closed: false,
            active_flows_count: 1,
            terminated_flows_count: 0,
            blocked_new_connections: 0,
            error_code: None,
            executor_boot_id: "boot-current-1".into(),
            observed_at: self.updated_at,
            backend: self.backend,
            vpn_epoch: self.vpn_epoch,
            coverage_scope: Some(self.coverage_scope),
            sandbox_ready: self.sandbox_ready,
        }
    }
}

#[test]
fn upstream_tag_connect_handshake_verifies_200_and_clears_read_timeout_or_rejects() {
    let (_dir, _store) = setup_store();
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-tag-1"));
    enforcer.activate_interception(1_710_000_000.0).unwrap();

    // 1. Success case: Upstream proxy returns HTTP/1.1 200 Connection Established
    let (client_end, mut server_end) = UnixStream::pair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut buf = [0u8; 128];
        let n = server_end.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("CONNECT api.anthropic.com:443 HTTP/1.1\r\n"));
        assert!(req.contains("Host: api.anthropic.com:443\r\n"));
        assert!(req.contains("Proxy-Connection: keep-alive\r\n"));
        server_end
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        // Server continues to echo
        let mut echo_buf = [0u8; 64];
        let en = server_end.read(&mut echo_buf).unwrap();
        server_end.write_all(&echo_buf[..en]).unwrap();
    });

    let mut stream = TunnelStream::Unix(client_end);
    LocalTunnelEnforcer::perform_upstream_connect_handshake(
        &mut stream,
        "api.anthropic.com:443",
    )
    .unwrap();
    // After handshake, stream is ready and unblocked by handshake timeout
    stream.write_all(b"ping-through-tag").unwrap();
    let mut resp = [0u8; 16];
    stream.read_exact(&mut resp).unwrap();
    assert_eq!(&resp, b"ping-through-tag");
    server_thread.join().unwrap();

    // 2. Failure case: Upstream proxy returns HTTP/1.1 502 Bad Gateway
    let (bad_client, mut bad_server) = UnixStream::pair().unwrap();
    let bad_server_thread = thread::spawn(move || {
        let mut buf = [0u8; 128];
        let _ = bad_server.read(&mut buf);
        bad_server
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .unwrap();
    });
    let mut bad_stream = TunnelStream::Unix(bad_client);
    let err = LocalTunnelEnforcer::perform_upstream_connect_handshake(
        &mut bad_stream,
        "api.anthropic.com:443",
    )
    .unwrap_err();
    assert_eq!(err.code, "upstream_connect_rejected");
    bad_server_thread.join().unwrap();
}

#[test]
fn launch_failure_in_channel_mode_preserves_process_without_inventing_permission() {
    let (_dir, store) = setup_store();
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-lnch-1"));
    enforcer.activate_interception(1_710_000_000.0).unwrap();

    let mut system = ChannelSystem::new(store.clone(), Some(enforcer.clone()));
    // Desktops empty initially so launch check proceeds past `already_running`
    system.claude_mains.clear();

    let controller = Controller::new(store);
    // Launch will fail because desktops remains empty during post-open wait
    let result = controller.launch(&mut system);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code, "target_start_unconfirmed");

    // Channel mode must preserve the process and NEVER call quit_desktop!
    assert_eq!(system.closes, 0);
    assert_eq!(system.forces, 0);

    // A failed launch cannot invent a permit or a successful cutoff receipt.
    // The gateway holds newly discovered sources until the supervisor binds them.
    assert!(enforcer.receipt_for("claude", system.now).unwrap().is_none());
}

#[test]
fn controlled_path_evidence_and_authoritative_permit_are_hard_requirements() {
    let (_dir, store) = setup_store();
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-path-1"));
    enforcer.activate_interception(1_710_000_000.0).unwrap();
    let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer.clone()), None).unwrap();

    let now = 1_710_000_100.0;

    // 1. Establish an Active session in store
    let claude_desktop = Desktop {
        pid: 1234,
        start_seconds: (now - 10.0) as u64,
        start_microseconds: 0,
    };
    let claude_process = BoundProcessToken::with_system_identity(
        claude_desktop.pid,
        501,
        claude_desktop.start_seconds,
        claude_desktop.start_microseconds,
        ProcessRole::DesktopMain,
    )
    .with_audit_token([501, 501, 20, 501, 20, claude_desktop.pid, 0, 9]);
    let active_session = json!({
        "schema": 1,
        "state": "active",
        "session_id": "sess-active-1",
        "context_id": "ctx-active-1",
        "baseline": {
            "ip": "1.1.1.1",
            "country": "JP",
            "observed_at": now - 5.0,
            "source": "HTTP egress"
        },
        "created_at": now - 10.0,
        "pending_deadline": now + 60.0,
        "desktop": claude_desktop,
        "bound_at": now - 5.0
    });
    store.atomic_json(&store.paths.session_for("claude"), &active_session).unwrap();

    // 2. Seed valid controlled-path evidence before reporting managed processes.
    // Missing evidence would revoke this active session and require a recovery
    // audit; a later fast observation must not silently restore that permission.
    let policy_ver = supervisor.saved_policy_version().clone();
    let upstream_endpoint = supervisor.upstream_endpoint().to_string();
    let valid_controlled_egress = json!({
        "ip": "1.1.1.1",
        "country": "JP",
        "observed_at": now,
        "backend": "pf_kernel", "vpn_epoch": fixture_vpn_epoch(), "via_controlled_path": true,
        "family": "claude",
        "upstream_endpoint": upstream_endpoint,
        "policy_version": policy_ver,
        "context_id": "ctx-active-1"
    });
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: valid_controlled_egress,
            local_guard: json!({"proxy": "ok", "tun": "ok"}),
            observed_at: now,
        })
        .unwrap();
    supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desktop, true, "desktop-1".into())],
            processes: vec![claude_process.clone()],
            observed_at: now,
        })
        .unwrap();

    let snap1 = supervisor.snapshot(now);
    let claude_state1 = snap1.families.get("claude").unwrap();
    assert_eq!(
        claude_state1.permit_state,
        agent_watch_core::channel::ChannelPermitState::Permitted,
        "valid current identity, session and controlled-path evidence must permit: {}",
        claude_state1.reason_code,
    );
    assert_eq!(claude_state1.active_members, vec![claude_process]);
    assert!(claude_state1.valid_until.is_some_and(|u| u > now));

    // Check authoritative permit file on disk
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
    let permits_val = &frame["authoritative_permits"];
    assert_eq!(permits_val["claude"]["state"], "permitted");
    assert!(permits_val["claude"]["valid_until"].as_f64().unwrap() > now);
    assert_eq!(permits_val["claude"]["members"][0]["pid"], 1234);

    // 3. Inject uncontrolled-path evidence (via_controlled_path = false): Must immediately Revoke
    let uncontrolled_egress = json!({
        "ip": "1.1.1.1",
        "country": "JP",
        "observed_at": now + 1.0,
        "backend": "pf_kernel", "vpn_epoch": fixture_vpn_epoch(), "via_controlled_path": false,
        "family": "claude",
        "upstream_endpoint": upstream_endpoint.clone(),
        "policy_version": policy_ver,
        "context_id": "ctx-active-1"
    });
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: uncontrolled_egress,
            local_guard: json!({"proxy": "ok", "tun": "ok"}),
            observed_at: now + 1.0,
        })
        .unwrap();

    let snap2 = supervisor.snapshot(now + 1.0);
    let claude_state2 = snap2.families.get("claude").unwrap();
    assert_eq!(
        claude_state2.permit_state,
        agent_watch_core::channel::ChannelPermitState::Revoked
    );
    assert_eq!(
        claude_state2.reason_code,
        "evidence_not_from_controlled_path"
    );

    // 4. Inject evidence missing required fields (e.g., family): Must also Revoke
    let malformed_egress = json!({
        "ip": "1.1.1.1",
        "country": "JP",
        "observed_at": now + 2.0,
        "backend": "pf_kernel", "vpn_epoch": fixture_vpn_epoch(), "via_controlled_path": true
    });
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: malformed_egress,
            local_guard: json!({"proxy": "ok", "tun": "ok"}),
            observed_at: now + 2.0,
        })
        .unwrap();

    let snap3 = supervisor.snapshot(now + 2.0);
    let claude_state3 = snap3.families.get("claude").unwrap();
    assert_eq!(
        claude_state3.permit_state,
        agent_watch_core::channel::ChannelPermitState::Revoked
    );
    assert_eq!(
        claude_state3.reason_code,
        "evidence_not_from_controlled_path"
    );
}

#[test]
fn independent_current_risks_keep_their_configured_action_and_warn_recovers_without_rebasing() {
    use agent_watch_core::{channel::ChannelPermitState, processes::Provider};
    for (ip_action,dns_action,expected_reason,expected_action) in [
        ("warn","force","dns_egress_changed","force"),
        ("force","warn","egress_ip_changed","force"),
        ("warn","close","dns_egress_changed","close"),
        ("close","warn","egress_ip_changed","close"),
        ("warn","warn","egress_ip_changed","warn"),
    ] {
        let (_dir,store)=setup_store(); let now=1_710_000_000.;
        let config_store=ConfigStore { storage:store.clone() };
        let mut config=config_store.load().unwrap().value().unwrap();
        config["claude_close_ip"]=json!(ip_action); config["claude_close_dns"]=json!(dns_action);
        let config=config_store.save(config).unwrap();
        seed_receipts(&store,now,"JP");
        let enforcer=Arc::new(LocalTunnelEnforcer::new("independent-risk"));
        enforcer.activate_interception(now).unwrap();
        let mut supervisor=active_fixture_supervisor(&store,Some(enforcer.clone()),
            vec![bound(9100,ProcessRole::DesktopMain)],"claude",now);
        let sessions=SessionStore::new(store.clone()); let before=sessions.load(now+0.1).unwrap().unwrap();
        seed_receipts(&store,now+1.,"US");
        let changed=supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
            egress:configured_egress(&store,now+1.,"8.8.8.8","JP"),local_guard:fixture_local(),observed_at:now+1.,
        }).unwrap();
        let permit=&changed.families["claude"];
        assert_eq!(agent_watch_runtime::channel_policy_status::read_frame(&store)["authoritative_permits"]["claude"]["reason_code"],expected_reason,"{ip_action}/{dns_action}");
        assert_eq!(config.close_action(expected_reason,Provider::Claude),expected_action);
        assert_eq!(permit.permit_state,if expected_action=="warn" { ChannelPermitState::Permitted } else { ChannelPermitState::Revoked });
        if expected_action=="warn" {
            seed_receipts(&store,now+2.,"JP");
            let healthy=supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
                egress:configured_egress(&store,now+2.,"1.1.1.1","JP"),local_guard:fixture_local(),observed_at:now+2.,
            }).unwrap();
            assert_eq!(healthy.families["claude"].permit_state,ChannelPermitState::Permitted);
            assert_eq!(agent_watch_runtime::channel_policy_status::read_frame(&store)["authoritative_permits"]["claude"]["reason_code"],"active");
            let after=sessions.load(now+2.).unwrap().unwrap();
            assert_eq!(after.session_id,before.session_id); assert_eq!(after.baseline,before.baseline);
        }
    }
}

#[test]
fn managed_multi_main_membership_preserves_continuity_and_fast_risk_across_join_exit_and_pid_reuse() {
    use agent_watch_core::channel::ChannelPermitState;
    for family in ["claude","openai"] {
        let (_dir,store)=setup_store(); let now=1_710_000_000.; seed_receipts(&store,now,"JP");
        let enforcer=Arc::new(LocalTunnelEnforcer::new("multi-main-authority"));
        enforcer.activate_interception(now).unwrap();
        let a=bound(9200,ProcessRole::DesktopMain); let b=bound(9201,ProcessRole::DesktopMain);
        let child=bound(9202,ProcessRole::Child);
        let mut supervisor=active_fixture_supervisor(&store,Some(enforcer),vec![a.clone(),b.clone()],family,now);
        let sessions=SessionStore::for_family(store.clone(),family); let before=sessions.load(now+0.1).unwrap().unwrap();
        let mut reused=a.clone(); reused.start_seconds+=1; reused.audit_token.as_mut().unwrap()[7]+=1;
        for (offset,members) in [(0.2,vec![b.clone(),a.clone(),child.clone()]),
            (0.3,vec![b.clone(),child.clone()]),(0.4,vec![b.clone(),reused.clone(),child.clone()])] {
            let observed=supervisor.handle_event(inventory_event(family,members.clone(),now+offset)).unwrap();
            assert_eq!(observed.families[family].permit_state,ChannelPermitState::Permitted);
            assert_eq!(observed.families[family].active_members.len(),members.len());
            let current=sessions.load(now+offset).unwrap().unwrap();
            assert_eq!(current.session_id,before.session_id); assert_eq!(current.baseline,before.baseline);
        }
        let risk=supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
            egress:configured_egress(&store,now+1.,"8.8.8.8","JP"),local_guard:fixture_local(),observed_at:now+1.,
        }).unwrap();
        assert_eq!(risk.families[family].permit_state,ChannelPermitState::Revoked);
        assert_eq!(agent_watch_runtime::channel_policy_status::read_frame(&store)["authoritative_permits"][family]["reason_code"],"egress_ip_changed");
        assert_eq!(sessions.load(now+1.).unwrap().unwrap().baseline,before.baseline);
    }
}

impl ChannelSystem {

    fn desktops(&mut self) -> Result<Vec<(Desktop, bool, String)>> {
        let list = if self.family == "openai" {
            &self.openai_mains
        } else {
            &self.claude_mains
        };
        Ok(list
            .iter()
            .cloned()
            .map(|d| {
                let stamp = format!("u501:{}:{}", d.start_seconds, d.start_microseconds);
                (d, true, stamp)
            })
            .collect())
    }
}

#[test]
fn pre_dial_egress_gate_coalesces_concurrent_connects_and_blocks_zero_bytes_after_5s_idle_ip_drift() {
    use agent_watch_core::channel::ChannelPermitState;
    use agent_watch_runtime::egress_watch::{
        format_vpn_epoch_id, LiveEgressSnapshot, PreDialEgressGate,
    };
    use std::sync::{atomic::AtomicUsize, Barrier, Mutex};

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    seed_receipts(&store, now, "JP");

    let clock = Arc::new(Mutex::new(now + 0.2));
    let enforcer = Arc::new(LocalTunnelEnforcer::new("pre-dial-zero-byte"));
    enforcer.activate_interception(now).unwrap();

    // Count actual upstream dials toward Anthropic/OpenAI: must stay 0 when IP drifts!
    let upstream_dials = Arc::new(AtomicUsize::new(0));
    let dials_for_connector = upstream_dials.clone();
    let server_peers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
    let peers_for_connector = server_peers.clone();
    enforcer
        .set_upstream_connector(move |_ep| {
            dials_for_connector.fetch_add(1, Ordering::SeqCst);
            let (client_side, server_side) = UnixStream::pair()?;
            peers_for_connector.lock().unwrap().push(server_side);
            Ok(TunnelStream::Unix(client_side))
        })
        .unwrap();

    let (receipt_tx, receipt_rx) = mpsc::channel();
    enforcer
        .set_receipt_event_sink(move |r| {
            let _ = receipt_tx.send(r);
        })
        .unwrap();

    let proc_token = bound(9401, ProcessRole::DesktopMain);
    let mut supervisor = active_fixture_supervisor(
        &store,
        Some(enforcer.clone()),
        vec![proc_token.clone()],
        "claude",
        now,
    );
    let clock_for_enforcer = clock.clone();
    enforcer
        .set_clock(move || *clock_for_enforcer.lock().unwrap())
        .unwrap();

    let trace_calls = Arc::new(AtomicUsize::new(0));
    let trace_calls_probe = trace_calls.clone();
    let current_trace_ip = Arc::new(Mutex::new(("1.1.1.1".to_string(), "JP".to_string())));
    let trace_ip_probe = current_trace_ip.clone();
    let clock_probe = clock.clone();
    let (drift_event_tx, drift_event_rx) = mpsc::channel();

    let store_baseline = store.clone();
    let clock_baseline = clock.clone();
    let gate = PreDialEgressGate::with_callbacks(
        Arc::new(move |_proxy| {
            trace_calls_probe.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(35));
            let (ip, cc) = trace_ip_probe.lock().unwrap().clone();
            let at = *clock_probe.lock().unwrap();
            Ok((ip, cc, at))
        }),
        Arc::new(move |family, _sid| {
            let fam: &'static str = if family == "openai" { "openai" } else { "claude" };
            let s = SessionStore::for_family(store_baseline.clone(), fam)
                .load(*clock_baseline.lock().unwrap())
                .ok()??;
            Some((s.baseline.ip, s.baseline.country))
        }),
        None,
        Some(Arc::new(move |input, ip, cc, at, _reason| {
            let _ = drift_event_tx.send(SupervisionEvent::LiveEgressUpdated {
                snapshot: LiveEgressSnapshot {
                    ip: ip.to_string(),
                    country: cc.to_string(),
                    city: Some("Tokyo".into()),
                    asn: Some("AS2516".into()),
                    is_hosting: false,
                    observed_at: at,
                    vpn_mode: "external".into(),
                    selected_node: Some("JP-Home-11".into()),
                    proxy_chain: vec!["TAG".into(), "JP-Home-11".into()],
                    context_id: Some("ctx".into()),
                    vpn_epoch_id: format_vpn_epoch_id(input.vpn_epoch.as_ref()),
                },
                observed_at: at,
            });
        })),
    );
    gate.record_verified_sample(
        "http://127.0.0.1:17890",
        Some(&fixture_vpn_epoch()),
        "1.1.1.1",
        "JP",
        now,
    );
    let gate_hook = gate.clone();
    enforcer
        .set_pre_dial_verifier(move |input| gate_hook.verify_before_dial(input))
        .unwrap();

    // 1. Within <=5.0s fresh window (`now + 2.0`), CONNECT succeeds with 0 extra trace probes!
    *clock.lock().unwrap() = now + 2.0;
    let (_flow1, mut live_client_stream) = enforcer
        .connect_supervised_tcp_to("claude", &proc_token, "api.anthropic.com:443", now + 2.0)
        .unwrap();
    assert_eq!(trace_calls.load(Ordering::SeqCst), 0);
    assert_eq!(upstream_dials.load(Ordering::SeqCst), 1);

    // 2. After >5.0s idle (`now + 6.5`), upstream residential NAT silently rotates `1.1.1.1 -> 126.99.88.77`.
    //    Fire 4 concurrent CONNECTs: all 4 must coalesce onto 1 fresh-5-tuple trace probe,
    //    0 upstream dials/bytes may occur, and the existing live socket must be shut down!
    *clock.lock().unwrap() = now + 6.5;
    *current_trace_ip.lock().unwrap() = ("126.99.88.77".into(), "JP".into());

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let enf = enforcer.clone();
        let tok = proc_token.clone();
        let bar = barrier.clone();
        handles.push(thread::spawn(move || {
            bar.wait();
            enf.connect_supervised_tcp_to("claude", &tok, "api.anthropic.com:443", now + 6.5)
        }));
    }
    for h in handles {
        let res = h.join().unwrap();
        assert!(res.is_err(), "CONNECT after silent IP drift must be blocked before upstream dial");
    }

    assert_eq!(
        trace_calls.load(Ordering::SeqCst),
        1,
        "concurrent post-idle CONNECTs must coalesce onto a single 150B trace probe"
    );
    assert_eq!(
        upstream_dials.load(Ordering::SeqCst),
        1,
        "0 upstream dials / 0 bytes may be sent after pre-dial IP drift"
    );

    // Existing established stream must also have been cut via shutdown(Shutdown::Both)
    let _ = live_client_stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut buf = [0u8; 8];
    assert!(
        matches!(live_client_stream.read(&mut buf), Ok(0) | Err(_)),
        "existing live flow must be shut down immediately on pre-dial autonomous revoke"
    );

    // Deliver autonomous receipt + LiveEgressUpdated to Supervisor and verify frame + ip-history.json
    while let Ok(r) = receipt_rx.try_recv() {
        supervisor
            .handle_event(SupervisionEvent::EnforcementReceiptArrived {
                receipt: r,
                received_at: now + 6.5,
            })
            .unwrap();
    }
    let drift_ev = drift_event_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let snap = supervisor.handle_event(drift_ev).unwrap();
    assert_eq!(snap.families["claude"].permit_state, ChannelPermitState::Revoked);

    let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
    assert_eq!(frame["live_egress"]["ip"], "126.99.88.77");
    assert_eq!(frame["live_egress"]["city"], "Tokyo");
    assert_eq!(frame["live_egress"]["asn"], "AS2516");
    let history = store
        .read_json(&store.paths.base().join("ip-history.json"), json!([]))
        .unwrap();
    assert!(
        history
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["ip"] == "126.99.88.77"),
        "live_egress IP change must append to switcher/ip-history.json immediately: {history}"
    );
}

#[test]
fn transition_hold_cuts_live_sockets_at_0ms_and_egress_watch_publishes_when_ai_is_closed() {
    use agent_watch_runtime::egress_watch::{
        spawn_egress_watch_worker, ActiveUpstreamTarget, IpGeoMetadata,
    };

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    seed_receipts(&store, now, "JP");

    let enforcer = Arc::new(LocalTunnelEnforcer::new("hold-zero-ms"));
    enforcer.activate_interception(now).unwrap();
    let held_peers: Arc<std::sync::Mutex<Vec<UnixStream>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let peers_clone = held_peers.clone();
    enforcer
        .set_upstream_connector(move |_| {
            let (c, s) = UnixStream::pair()?;
            peers_clone.lock().unwrap().push(s);
            Ok(TunnelStream::Unix(c))
        })
        .unwrap();

    let proc_token = bound(9501, ProcessRole::DesktopMain);
    let _supervisor = active_fixture_supervisor(
        &store,
        Some(enforcer.clone()),
        vec![proc_token.clone()],
        "claude",
        now,
    );

    let (_fid, mut stream) = enforcer
        .connect_supervised_tcp_to("claude", &proc_token, "claude.ai:443", now + 0.2)
        .unwrap();
    let cut_count = enforcer
        .set_transition_hold("watched_file_changed:cache.db", Duration::from_secs(5), now + 0.21)
        .unwrap();
    assert_eq!(cut_count, 1);
    assert!(enforcer.is_transition_hold_active().unwrap());
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut b = [0u8; 4];
    assert!(matches!(stream.read(&mut b), Ok(0) | Err(_)));
    assert!(
        enforcer
            .connect_supervised_tcp_to("claude", &proc_token, "claude.ai:443", now + 0.22)
            .is_err(),
        "new CONNECT must be held at 0 bytes while transition_hold is active"
    );
    enforcer.clear_transition_hold().unwrap();
    assert!(!enforcer.is_transition_hold_active().unwrap());
    assert!(enforcer
        .connect_supervised_tcp_to("claude", &proc_token, "claude.ai:443", now + 0.23)
        .is_ok());

    // Idle EgressWatch (AI apps closed: 0 processes in supervisor!) still probes & publishes live_egress!
    let mut idle_supervisor = fixture_supervisor(store.clone(), None, None).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (live_tx, live_rx) = mpsc::channel();
    let (ew_handle, ew_worker) = spawn_egress_watch_worker(
        stop.clone(),
        None,
        move |_proxy| Ok(("126.10.20.30".into(), "JP".into(), now + 1.0)),
        move |_target, _ip, _at| IpGeoMetadata {
            city: Some("Tokyo".into()),
            asn: Some("AS2516".into()),
            is_hosting: false,
        },
        move |snap, _target| {
            let at = snap.observed_at;
            let _ = live_tx.send(SupervisionEvent::LiveEgressUpdated {
                snapshot: snap,
                observed_at: at,
            });
        },
        |_| {},
    )
    .unwrap();
    ew_handle.update_target(
        Some(ActiveUpstreamTarget {
            upstream_endpoint: "http://127.0.0.1:17890".into(),
            vpn_mode: "external".into(),
            selected_node: Some("JP-05".into()),
            proxy_chain: vec!["TAG".into(), "JP-Home".into(), "JP-05".into()],
            context_id: Some("ctx-idle".into()),
            vpn_epoch: Some(fixture_vpn_epoch()),
        }),
        true,
    );
    let ev = live_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    idle_supervisor.handle_event(ev).unwrap();
    stop.store(true, Ordering::Release);
    ew_handle.request_immediate_probe();
    let _ = ew_worker.join();

    let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
    assert_eq!(frame["live_egress"]["ip"], "126.10.20.30");
    assert_eq!(frame["live_egress"]["selected_node"], "JP-05");
}

#[test]
fn supervisor_enforces_non_cn_country_city_asn_and_hosting_residence_drift_codes() {
    use agent_watch_core::channel::ChannelPermitState;

    for (scenario, next_ip, next_country, next_city, next_asn, is_hosting, expected_code) in [
        ("country_jump_us", "8.8.4.4", "US", "Tokyo", "AS2516", false, "egress_country_changed"),
        ("city_jump_osaka", "1.1.1.2", "JP", "Osaka", "AS2516", false, "egress_city_changed"),
        ("asn_jump_softbank", "1.1.1.1", "JP", "Tokyo", "AS17676", false, "egress_asn_changed"),
        ("hosting_idc_fall", "1.1.1.1", "JP", "Tokyo", "AS2516", true, "egress_hosting_risk"),
    ] {
        let (_dir, store) = setup_store();
        let now = 1_710_000_000.0;
        seed_receipts(&store, now, "JP");
        let enforcer = Arc::new(LocalTunnelEnforcer::new("residence-drift"));
        enforcer.activate_interception(now).unwrap();

        let mut supervisor = active_fixture_supervisor(
            &store,
            Some(enforcer),
            vec![bound(9600, ProcessRole::DesktopMain)],
            "claude",
            now,
        );
        // Seed baseline residence geo (`Tokyo` / `AS2516`) on the active session's baseline IP (`1.1.1.1`)
        let mut base_egress = configured_egress(&store, now + 0.1, "1.1.1.1", "JP");
        base_egress["city"] = json!("Tokyo");
        base_egress["asn"] = json!("AS2516");
        base_egress["is_hosting"] = json!(false);
        let ok_snap = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: base_egress,
                local_guard: fixture_local(),
                observed_at: now + 0.1,
            })
            .unwrap();
        assert_eq!(ok_snap.families["claude"].permit_state, ChannelPermitState::Permitted);

        let mut drifted = configured_egress(&store, now + 1.0, next_ip, next_country);
        drifted["city"] = json!(next_city);
        drifted["asn"] = json!(next_asn);
        drifted["is_hosting"] = json!(is_hosting);
        let revoked = supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: drifted,
                local_guard: fixture_local(),
                observed_at: now + 1.0,
            })
            .unwrap();
        assert_eq!(
            revoked.families["claude"].permit_state,
            ChannelPermitState::Revoked,
            "scenario {scenario} must immediately revoke channel"
        );
        assert_eq!(
            agent_watch_runtime::channel_policy_status::read_frame(&store)["authoritative_permits"]["claude"]["reason_code"],
            expected_code,
            "scenario {scenario} expected reason_code {expected_code}"
        );
    }

    // Same public IP (`1.1.1.1` -> `1.1.1.1`) with conflicting GeoIP provider city strings
    // (`Tokyo` vs `Hatsudai` / `Osaka`, e.g. ipapi.is vs ipquery.io) MUST NOT false-kill the session!
    {
        let (_dir, store) = setup_store();
        let now = 1_710_000_000.0;
        seed_receipts(&store, now, "JP");
        let enforcer = Arc::new(LocalTunnelEnforcer::new("residence-same-ip"));
        enforcer.activate_interception(now).unwrap();
        let mut supervisor = active_fixture_supervisor(
            &store,
            Some(enforcer),
            vec![bound(9601, ProcessRole::DesktopMain)],
            "claude",
            now,
        );
        let mut base_egress = configured_egress(&store, now + 0.1, "1.1.1.1", "JP");
        base_egress["city"] = json!("Hatsudai");
        base_egress["asn"] = json!("AS2516");
        supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: base_egress,
                local_guard: fixture_local(),
                observed_at: now + 0.1,
            })
            .unwrap();
        for conflicting_city in ["Tokyo", "Osaka"] {
            let mut same_ip_update = configured_egress(&store, now + 1.0, "1.1.1.1", "JP");
            same_ip_update["city"] = json!(conflicting_city);
            same_ip_update["asn"] = json!("AS2516");
            let snap = supervisor
                .handle_event(SupervisionEvent::EnvironmentUpdated {
                    egress: same_ip_update,
                    local_guard: fixture_local(),
                    observed_at: now + 1.0,
                })
                .unwrap();
            assert_eq!(
                snap.families["claude"].permit_state,
                ChannelPermitState::Permitted,
                "same IP must never false-revoke on GeoIP city disagreement ({conflicting_city})"
            );
        }
    }
}

#[test]
fn gateway_intercepts_watch_bypass_blocked_domain_with_403_zero_upstream_dials_and_alert_notice() {
    use agent_watch_runtime::{
        channel_enforcer::BypassBlockedNotice,
        events::{EventFields, EventStore},
    };
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-bypass-blocked-1"));
    enforcer.set_clock(move || now).unwrap();
    enforcer.activate_interception(now).unwrap();

    let upstream_dials = Arc::new(AtomicUsize::new(0));
    let dials_for_connector = upstream_dials.clone();
    enforcer
        .set_upstream_connector(move |_endpoint| {
            dials_for_connector.fetch_add(1, Ordering::SeqCst);
            let (client_end, _server_end) = UnixStream::pair()?;
            Ok(TunnelStream::Unix(client_end))
        })
        .unwrap();

    let notices: Arc<std::sync::Mutex<Vec<BypassBlockedNotice>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let notices_sink = notices.clone();
    enforcer
        .set_bypass_blocked_sink(move |notice| {
            notices_sink.lock().unwrap().push(notice);
        })
        .unwrap();

    // 1. Unverified peer cannot spoof a bypass-blocked alert notice.
    let unverified_peer: SocketAddr = "127.0.0.1:59001".parse().unwrap();
    {
        let (mut client, server) = UnixStream::pair().unwrap();
        let enf = enforcer.clone();
        let worker = thread::spawn(move || {
            let _ = enf.serve_gateway_stream(TunnelStream::Unix(server), Some(unverified_peer));
        });
        client
            .write_all(
                b"CONNECT watch-bypass-blocked.open.internal:443 HTTP/1.1\r\nHost: watch-bypass-blocked.open.internal:443\r\n\r\n",
            )
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        worker.join().unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert_eq!(upstream_dials.load(Ordering::SeqCst), 0);
        assert!(
            notices.lock().unwrap().is_empty(),
            "unverified peers must never trigger bypass-blocked alert notices"
        );
    }

    // 2. Verified sandboxed peer triggers 403 Forbidden, 0 upstream dials, and structured notice.
    let verified_peer: SocketAddr = "127.0.0.1:59002".parse().unwrap();
    let sandbox_proc = bound(7100, ProcessRole::Cli);
    enforcer
        .register_verified_peer_socket(verified_peer, "claude", sandbox_proc)
        .unwrap();

    for tool in ["open", "osascript", "docker"] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let enf = enforcer.clone();
        let worker = thread::spawn(move || {
            enf.serve_gateway_stream(TunnelStream::Unix(server), Some(verified_peer))
                .unwrap();
        });
        let req = format!(
            "CONNECT watch-bypass-blocked.{tool}.internal:443 HTTP/1.1\r\nHost: watch-bypass-blocked.{tool}.internal:443\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        worker.join().unwrap();
        assert_eq!(
            resp,
            "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
            "tool {tool} must receive immediate 403 Forbidden without upstream dial"
        );
    }

    assert_eq!(
        upstream_dials.load(Ordering::SeqCst),
        0,
        "watch-bypass-blocked sentinel domain must NEVER dial upstream"
    );
    let captured = notices.lock().unwrap().clone();
    assert_eq!(captured.len(), 3);
    assert_eq!(captured[0].tool, "open");
    assert_eq!(captured[1].tool, "osascript");
    assert_eq!(captured[2].tool, "docker");
    for notice in &captured {
        assert_eq!(notice.family, "claude");
        assert_eq!(notice.pid, 7100);
        assert_eq!(notice.role, ProcessRole::Cli);
        let ev = EventStore::new(store.clone())
            .append(
                "external-bypass-blocked",
                EventFields {
                    operation: Some(notice.tool.clone()),
                    family: Some(notice.family.clone()),
                    pid: Some(notice.pid),
                    status: Some("blocked".into()),
                    code: Some("external_bypass_blocked".into()),
                    ..Default::default()
                },
                notice.observed_at,
            )
            .unwrap();
        assert_eq!(ev.category, "external-bypass-blocked");
    }
}

#[test]
fn controlled_browser_token_supervision_permits_when_desktop_closed_and_cuts_0ms_on_drift_without_personal_chrome() {
    use agent_watch_core::channel::{
        BackendCoverageScope, ChannelPermitState, NetworkBackendKind,
    };

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    seed_receipts(&store, now, "JP");

    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-controlled-browser-1"));
    enforcer.set_clock(move || now).unwrap();
    enforcer.activate_interception(now).unwrap();
    enforcer
        .set_upstream_connector(|_endpoint| {
            let (client_end, _server_end) = UnixStream::pair()?;
            Ok(TunnelStream::Unix(client_end))
        })
        .unwrap();

    // Claude.app is CLOSED (`desktops: vec![]`), while a Controlled Browser main process (8200)
    // and its Chromium Network Service helper child (8204) are registered under Seatbelt.
    // Meanwhile, personal unsandboxed host Chrome (9999) is outside SandboxLaunchRegistry.
    let browser_main = bound(8200, ProcessRole::DesktopMain);
    let browser_net_helper = bound(8204, ProcessRole::Child);
    let personal_host_chrome = bound(9999, ProcessRole::DesktopMain);

    let audit = fixture_audit(&store, now, false, "1.1.1.1", "JP");
    let mut egress = configured_egress(&store, now, "1.1.1.1", "JP");
    egress["city"] = json!("Tokyo");
    egress["asn"] = json!("AS2516");
    egress["is_hosting"] = json!(false);

    // Establish family session via `SessionStore` from verified preflight + browser token
    // (mirrors `launch_controlled_browser` when `Claude.app` is closed).
    let receipts = ReceiptStore {
        storage: store.clone(),
    };
    let mut session = SessionStore::for_family(store.clone(), "claude")
        .begin_verified(&receipts, &audit, &egress, now)
        .unwrap();
    session.state = agent_watch_core::session::Phase::Active;
    session.bound_at = Some(now);
    session.extra.insert(
        "channel_processes_v1".into(),
        json!(vec![browser_main.clone(), browser_net_helper.clone()]),
    );
    store
        .atomic_json(&store.paths.session_for("claude"), &json!(session))
        .unwrap();

    let mut supervisor = fixture_supervisor(store.clone(), Some(enforcer.clone()), None).unwrap();
    supervisor.register_executor_handshake("boot-controlled-browser-1", now);
    supervisor.set_family_unmanaged_pids("claude", vec![], now);
    supervisor.set_family_coverage_scope(
        "claude",
        Some(BackendCoverageScope {
            backend: NetworkBackendKind::PfKernel,
            configured_entries: vec!["claude".into()],
            protected_pids: vec![browser_main.pid, browser_net_helper.pid],
            unprotected_pids: vec![],
            uncovered_boundaries: vec![
                "unmanaged_existing_processes".into(),
                "direct_launch_outside_controlled_entry".into(),
            ],
            server_identity_verified: false,
            gateway_endpoint_protection_verified: true,
            gateway_endpoint_protection_method: Some("system_launchd_socket".into()),
        }),
        now,
    );

    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: egress.clone(),
            local_guard: fixture_local(),
            observed_at: now,
        })
        .unwrap();
    let snap = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(
                Desktop {
                    pid: browser_main.pid,
                    start_seconds: browser_main.start_seconds,
                    start_microseconds: browser_main.start_microseconds,
                },
                true,
                "u501:8200:1".into(),
            )],
            processes: vec![browser_main.clone(), browser_net_helper.clone()],
            observed_at: now,
        })
        .unwrap();

    assert_eq!(
        snap.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "Controlled Browser must be Permitted even when Claude.app is closed"
    );
    assert_eq!(
        snap.families["claude"].active_member_pids,
        vec![8200]
    );
    assert_eq!(
        snap.families["claude"].coverage_scope.protected_pids,
        vec![8200, 8204]
    );
    assert!(
        snap.families["claude"].unmanaged_member_pids.is_empty(),
        "Controlled Browser must never be flagged as unmanaged, and personal Chrome (9999) must never be included"
    );

    // Chromium Network Service helper child (8204) is permitted to tunnel traffic,
    // whereas personal unsandboxed Chrome (9999) is strictly rejected!
    let (_flow_id, mut browser_stream) = enforcer
        .connect_supervised_tcp_to("claude", &browser_net_helper, "claude.ai:443", now)
        .unwrap();
    browser_stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(
        enforcer
            .connect_supervised_tcp_to("claude", &personal_host_chrome, "google.com:443", now)
            .is_err(),
        "personal unsandboxed Chrome must never be attributed to the controlled channel"
    );

    // Simulate sudden IP / country drift -> 0ms cut on Controlled Browser's live stream!
    let mut drifted = configured_egress(&store, now + 1.0, "8.8.4.4", "US");
    drifted["city"] = json!("Los Angeles");
    drifted["asn"] = json!("AS15169");
    drifted["is_hosting"] = json!(false);
    let revoked = supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: drifted,
            local_guard: fixture_local(),
            observed_at: now + 1.0,
        })
        .unwrap();
    assert_eq!(
        revoked.families["claude"].permit_state,
        ChannelPermitState::Revoked
    );

    let mut probe = [0u8; 8];
    let n = browser_stream.read(&mut probe).unwrap_or(0);
    assert_eq!(
        n, 0,
        "Controlled Browser active socket must be shut down at 0ms on egress drift"
    );
}

#[test]
fn vpn_node_switch_clears_stale_egress_and_renews_idle_pending_lease_across_ttl() {
    use agent_watch_core::{
        channel::ChannelPermitState,
        vpn::{ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnObservation},
    };

    let (_dir, store) = setup_store();
    let now = 1_710_000_000.0;
    seed_receipts(&store, now, "JP");
    let enforcer = Arc::new(LocalTunnelEnforcer::new("vpn-switch-idle-lease"));
    enforcer.activate_interception(now).unwrap();

    let mut supervisor = ChannelSupervisor::new(store.clone(), Some(enforcer.clone()), None).unwrap();
    let obs_jp = VpnObservation {
        source: "tag".into(),
        source_instance: Some("fixture-vpn:1".into()),
        source_revision: Some("1".into()),
        upstream_endpoint: Some("http://127.0.0.1:17890".into()),
        upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
        running_mode: ObservedField::Known("rule".into()),
        tun_enabled: ObservedField::Known(false),
        system_proxy_enabled: ObservedField::Known(false),
        selected_group: ObservedField::Known("PROXY".into()),
        selected_node: ObservedField::Known("🇯🇵 日本家宽 01".into()),
        proxy_chain: ObservedField::Known(vec!["PROXY".into(), "🇯🇵 日本家宽 01".into()]),
        rules_digest: ObservedField::Unknown("not_required".into()),
        sample_started_at: now,
        observed_at: now,
        valid_until: now + 300.0,
        consistency: ObservationConsistency::RevisionVerified,
        source_error: None,
        sample_seq: 1,
        epoch: VpnEpoch::new("fixture-vpn", 1),
    };
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_jp,
            observed_at: now,
        })
        .unwrap();

    let mut jp_egress = fixture_egress(now, "222.10.86.16", "JP");
    jp_egress["vpn_mode"] = json!("external");
    jp_egress["vpn_epoch_id"] = json!("fixture-vpn:1");
    jp_egress["selected_node"] = json!("🇯🇵 日本家宽 01");
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: jp_egress,
            local_guard: fixture_local(),
            observed_at: now,
        })
        .unwrap();
    let idle_snap = supervisor
        .handle_event(inventory_event("claude", vec![], now))
        .unwrap();
    assert_eq!(
        idle_snap.families["claude"].permit_state,
        ChannelPermitState::PendingVerification
    );
    assert_eq!(idle_snap.families["claude"].reason_code, "idle_no_process");

    // Next evidence deadline must schedule proactive renewal before the 60s permit TTL expires.
    let deadline = supervisor
        .next_evidence_deadline(now)
        .expect("idle PendingVerification permit must register a proactive renewal deadline");
    assert!(
        deadline <= now + 46.0,
        "expected renewal deadline around T+45s, got {}",
        deadline - now
    );

    // Fire LeaseExpired at the renewal lead deadline (T+45s), then verify across T+65s (> 60s TTL)
    // that `enforce_active_deadlines` never cuts or logs `permit_lease_expired`.
    supervisor
        .handle_event(SupervisionEvent::LeaseExpired {
            woke_from_sleep: false,
            observed_at: now + 45.5,
        })
        .unwrap();
    let expired_receipts = enforcer.enforce_active_deadlines(now + 65.0, false).unwrap();
    assert!(
        expired_receipts.is_empty(),
        "proactively renewed idle PendingVerification lease must not expire at T+65s"
    );

    let seq_before_switch = published_events::after(&store, 0)
        .last()
        .map(|e| e.event_seq)
        .unwrap_or(0);

    // Transient VPN switch handshake (`managed_vpn_verifying`) holds traffic fail-closed
    // without spamming `vpn_unavailable` transition events.
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUnavailable {
            reason: "managed_vpn_verifying: switching managed node".into(),
            observed_at: now + 66.0,
        })
        .unwrap();

    // Now VPN finishes switching to `🇰🇷 韩国家宽 02` (epoch 2) BEFORE EgressWatch finishes
    // probing the new Korean exit IP. The `vpn-transition` audit record must NOT
    // stamp the stale `222.10.86.16` / `JP` egress onto `🇰🇷 韩国家宽 02`.
    let obs_kr = VpnObservation {
        source: "tag".into(),
        source_instance: Some("fixture-vpn:2".into()),
        source_revision: Some("2".into()),
        upstream_endpoint: Some("http://127.0.0.1:17890".into()),
        upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
        running_mode: ObservedField::Known("rule".into()),
        tun_enabled: ObservedField::Known(false),
        system_proxy_enabled: ObservedField::Known(false),
        selected_group: ObservedField::Known("PROXY".into()),
        selected_node: ObservedField::Known("🇰🇷 韩国家宽 02".into()),
        proxy_chain: ObservedField::Known(vec!["PROXY".into(), "🇰🇷 韩国家宽 02".into()]),
        rules_digest: ObservedField::Unknown("not_required".into()),
        sample_started_at: now + 66.5,
        observed_at: now + 66.5,
        valid_until: now + 366.5,
        consistency: ObservationConsistency::RevisionVerified,
        source_error: None,
        sample_seq: 2,
        epoch: VpnEpoch::new("fixture-vpn", 2),
    };
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_kr,
            observed_at: now + 66.5,
        })
        .unwrap();

    let post_switch_events = published_events::after(&store, seq_before_switch);
    assert!(
        post_switch_events
            .iter()
            .all(|e| e.family_state.reason_code != "permit_lease_expired"),
        "idle channel must not emit permit_lease_expired"
    );

    let events_raw =
        fs::read_to_string(store.paths.base().join("events.jsonl")).unwrap_or_default();
    let mut saw_kr_transition = false;
    for line in events_raw.lines().filter(|l| !l.trim().is_empty()) {
        let entry: Value = serde_json::from_str(line).unwrap();
        if entry["category"] == "vpn-transition" {
            assert_ne!(
                entry["action"], "vpn_unavailable",
                "transient managed_vpn_verifying handshake must not emit vpn_unavailable transition: {entry}"
            );
            if entry["vpn_audit"]["current_node"] == "🇰🇷 韩国家宽 02" {
                saw_kr_transition = true;
                assert!(
                    entry["vpn_audit"]["current_ip"].is_null()
                        && entry["vpn_audit"]["current_country"].is_null(),
                    "new node transition before EgressWatch probe must not inherit previous node IP/country: {entry}"
                );
            }
        }
    }
    assert!(
        saw_kr_transition,
        "expected vpn-transition event for new node 🇰🇷 韩国家宽 02"
    );

    let diag_path = store.paths.base().join("diagnostic-events.jsonl");
    if diag_path.exists() {
        let raw = fs::read_to_string(&diag_path).unwrap();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let entry: Value = serde_json::from_str(line).unwrap();
            assert_ne!(
                entry["reason_code"], "permit_lease_expired",
                "diagnostic log must not contain permit_lease_expired: {entry}"
            );
            if entry["reason_code"] == "vpn_observation_unavailable" {
                assert_ne!(
                    entry["detail"], "managed_vpn_verifying: switching managed node",
                    "transient managed_vpn_verifying handshake must not be logged as error"
                );
            }
            if entry["kind"] == "vpn-transition"
                && entry["selected_node"] == "🇰🇷 韩国家宽 02"
            {
                assert!(
                    entry["egress_ip"].is_null() && entry["egress_country"].is_null(),
                    "new node transition before EgressWatch probe must not inherit previous node IP/country: {entry}"
                );
            }
        }
    }
}

use agent_watch_core::{
    channel::{
        BoundProcessToken, ChannelEnforcementState, ChannelPermit, ChannelPermitState, NetworkBackendKind,
    },
    config::Config,
    processes::ProcessRole,
    session::Desktop,
    vpn::{
        ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnExpectation,
        VpnMatch, VpnObservation,
    },
};
use agent_watch_runtime::{
    channel_enforcer::{ChannelEnforcer, LocalTunnelEnforcer, TunnelStream},
    channel_supervisor::{AsyncAuditOutcome, AsyncAuditRequest, ChannelSupervisor, SupervisionEvent},
    config_store::{policy_digest, ConfigStore},
    receipt_store::ReceiptStore,
    session_store::SessionStore,
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{mpsc, Arc},
    thread,
    time::Duration,
};

struct TempRoot(PathBuf);
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup_store_with_vpn_expectation(
    mut configure: impl FnMut(&mut Config, &mut VpnExpectation),
) -> (TempRoot, StateStore, Config) {
    let dir = std::env::temp_dir().join(format!("cw-vpn-guard-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let store = StateStore::new(Paths::new(&dir).unwrap());
    let mut cfg = Config::default_for_new_install();
    cfg.enabled = true;
    cfg.guard_enabled = true;
    cfg.proxy_mode = "clash-verge".into();
    cfg.proxy_url = "http://127.0.0.1:17890".into();
    cfg.proxy_group = "AI-Group".into();
    let mut exp = VpnExpectation::unconfigured();
    exp.configured = true;
    exp.proxy_mode = "clash-verge".into();
    exp.proxy_url = "http://127.0.0.1:17890".into();
    exp.proxy_group = "AI-Group".into();
    exp.running_mode = Some("rule".into());
    exp.expected_node = Some("US-West-01".into());
    exp.expected_chain = vec!["AI-Group".into(), "US-West-01".into()];
    exp.require_tun = None;
    configure(&mut cfg, &mut exp);
    cfg.vpn_expectation = Some(exp);
    let saved = ConfigStore {
        storage: store.clone(),
    }
    .save(cfg.value().unwrap())
    .unwrap();
    (TempRoot(dir), store, saved)
}

fn sample_vpn_observation(now: f64, change_generation: u64) -> VpnObservation {
    VpnObservation {
        source: "clash-verge".into(),
        source_instance: Some("inst-1".into()),
        source_revision: Some(format!("rev-{change_generation}")),
        upstream_endpoint: Some("http://127.0.0.1:17890".into()),
        upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
        running_mode: ObservedField::Known("rule".into()),
        tun_enabled: ObservedField::Known(false),
        system_proxy_enabled: ObservedField::Known(false),
        selected_group: ObservedField::Known("AI-Group".into()),
        selected_node: ObservedField::Known("US-West-01".into()),
        proxy_chain: ObservedField::Known(vec!["AI-Group".into(), "US-West-01".into()]),
        rules_digest: ObservedField::Unknown("controller_rules_not_sampled".into()),
        sample_started_at: now,
        observed_at: now,
        valid_until: now + 3.5,
        consistency: ObservationConsistency::RevisionVerified,
        source_error: None,
        sample_seq: change_generation,
        epoch: VpnEpoch::new("vpn-obs-boot-1", change_generation),
    }
}

fn controlled_egress(
    cfg: &Config,
    now: f64,
    ip: &str,
    country: &str,
    vpn_epoch: Option<VpnEpoch>,
) -> Value {
    let policy_ver = ChannelSupervisor::compute_policy_version(cfg).unwrap();
    let mut val = json!({
        "ip": ip,
        "country": country,
        "observed_at": now,
        "source": "fixture",
        "family": "*",
        "upstream_endpoint": cfg.proxy_url,
        "policy_version": policy_ver,
        "context_id": "ctx-vpn",
        "backend": "pf_kernel", "via_controlled_path": true
    });
    if let Some(ep) = vpn_epoch {
        val["vpn_epoch"] = json!(ep);
    }
    val
}

fn fixture_audit_val(store: &StateStore, now: f64, ip: &str, country: &str) -> Value {
    let config = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .unwrap();
    json!({
        "ready": true,
        "observed_at": now,
        "expires_at": now + 30.0,
        "context_id": "ctx-vpn",
        "observation_id": "fixture",
        "context_transition": {"state": "stable"},
        "policy": policy_digest(&config.value().unwrap()).unwrap(),
        "egress_reference": {
            "ip": ip,
            "country": country,
            "checked_at": now,
            "context": "ctx-vpn",
            "source": "fixture"
        }
    })
}

fn seed_probe_receipts(store: &StateStore, now: f64, country: &str) {
    let receipts = ReceiptStore {
        storage: store.clone(),
    };
    let local = json!({
        "context": "ctx-vpn",
        "context_id": "ctx-vpn",
        "proxy": "ok",
        "tun": "ok",
        "guard_backend_healthy": true,
        "observation_unavailable": []
    });
    for kind in [
        agent_watch_runtime::background_evidence::ProbeKind::Dns,
        agent_watch_runtime::background_evidence::ProbeKind::WebRtc,
    ] {
        let mut val = json!({
            "kind": kind.label(),
            "status": "complete",
            "contextChanged": false,
            "startedAt": now - 1.0,
            "finishedAt": now,
            "errors": [],
            "observations": [{"kind": "http", "address": "1.1.1.1", "country": country}]
        });
        val["observations"].as_array_mut().unwrap().push(match kind {
            agent_watch_runtime::background_evidence::ProbeKind::Dns => {
                json!({"kind": "resolver", "address": "8.8.8.8", "country": country})
            }
            agent_watch_runtime::background_evidence::ProbeKind::WebRtc => {
                json!({"kind": "srflx", "address": "1.1.1.1", "country": country})
            }
        });
        if kind == agent_watch_runtime::background_evidence::ProbeKind::Dns {
            val["externalJSON"] = json!(json!({
                "session": "a".repeat(40),
                "dns_servers": {"8.8.8.8": 5},
                "http": {"address": "1.1.1.1", "country": country},
                "geoip": [{"ip": "8.8.8.8", "country_code": country}]
            })
            .to_string());
            receipts.record_dns(&val, &local, None, now).unwrap();
        } else {
            receipts.record_webrtc(&val, &local, None, now).unwrap();
        }
    }
}

fn setup_active_session_and_supervisor(
    configure: impl FnMut(&mut Config, &mut VpnExpectation),
    mut configure_obs: impl FnMut(&mut VpnObservation),
) -> (
    TempRoot,
    StateStore,
    Config,
    Arc<LocalTunnelEnforcer>,
    ChannelSupervisor,
    mpsc::Receiver<AsyncAuditRequest>,
    BoundProcessToken,
    f64,
) {
    let (tmp, store, cfg) = setup_store_with_vpn_expectation(configure);
    let now = 1_720_000_000.0;
    seed_probe_receipts(&store, now, "US");
    let enforcer = Arc::new(LocalTunnelEnforcer::new("boot-vpn-guard"));
    enforcer.activate_interception(now).unwrap();
    enforcer
        .set_upstream_connector(|_ep| {
            let (a, _b) = UnixStream::pair()?;
            Ok(TunnelStream::Unix(a))
        })
        .unwrap();

    let (tx, rx) = mpsc::channel();
    let mut supervisor =
        ChannelSupervisor::new(store.clone(), Some(enforcer.clone()), Some(tx.into())).unwrap();

    let sessions = SessionStore::for_family(store.clone(), "claude");
    let mut obs = sample_vpn_observation(now, 1);
    configure_obs(&mut obs);
    let mut eg = controlled_egress(&cfg, now, "1.1.1.1", "US", Some(obs.epoch.clone()));
    eg["policy_version"] = json!(supervisor.saved_policy_version());
    let pending = sessions
        .begin_verified(
            &ReceiptStore {
                storage: store.clone(),
            },
            &fixture_audit_val(&store, now, "1.1.1.1", "US"),
            &eg,
            now,
        )
        .unwrap();
    let desktop = Desktop {
        pid: 5100,
        start_seconds: 900,
        start_microseconds: 1,
    };
    sessions.bind_desktop(&pending.session_id, desktop.clone(), now).unwrap();

    let proc_tok = BoundProcessToken::with_system_identity(5100, 501, 900, 1, ProcessRole::DesktopMain)
        .with_audit_token([501, 501, 20, 501, 20, 5100, 0, 9]);

    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs,
            observed_at: now,
        })
        .unwrap();
    let local_tun = if cfg
        .vpn_expectation
        .as_ref()
        .is_some_and(|e| e.require_tun == Some(true))
    {
        "ok"
    } else {
        "disabled"
    };
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: eg,
            local_guard: json!({"proxy": "ok", "tun": local_tun, "context_id": "ctx-vpn"}),
            observed_at: now,
        })
        .unwrap();
    let snap = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(desktop, true, "u501:900:1".into())],
            processes: vec![proc_tok.clone()],
            observed_at: now,
        })
        .unwrap();
    assert_eq!(
        snap.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "initial session with matching VPN observation and require_tun=None should be Permitted (V04), got reason: {}",
        snap.families["claude"].reason_code
    );
    assert_eq!(snap.families["claude"].backend, NetworkBackendKind::PfKernel);
    assert!(!snap.families["claude"].sandbox_ready);

    (tmp, store, cfg, enforcer, supervisor, rx, proc_tok, now)
}

#[test]
fn r1_target_inventory_invalidation_closes_live_flow_and_rejects_reconnect() {
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    let (_tmp, _store, _cfg, enforcer, mut supervisor, _rx, token, now) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});
    enforcer.set_clock(move || now + 0.1).unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = upstream.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut header = Vec::new();
        let mut byte = [0];
        while !header.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").unwrap();
        accepted_tx.send(stream).unwrap();
    });
    enforcer.set_upstream_connector(move |_| Ok(TunnelStream::Tcp(TcpStream::connect(upstream_addr)?))).unwrap();
    let attributed_token = token.clone();
    enforcer.set_accepted_connection_attributor(move |_| Some(("claude".into(), attributed_token.clone()))).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, listener) = enforcer.start_local_proxy_listener("127.0.0.1:0", stop.clone(), now).unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    client.write_all(b"CONNECT fixture.invalid:443 HTTP/1.1\r\nHost: fixture.invalid:443\r\n\r\n").unwrap();
    let mut header = Vec::new();
    let mut byte = [0];
    while !header.ends_with(b"\r\n\r\n") { client.read_exact(&mut byte).unwrap(); header.push(byte[0]); }
    assert!(header.starts_with(b"HTTP/1.1 200"));
    let mut remote = accepted_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    server.join().unwrap();
    client.write_all(b"before").unwrap();
    let mut payload = [0; 6]; remote.read_exact(&mut payload).unwrap(); assert_eq!(&payload, b"before");

    // This is the production target-refresh event, not a direct enforcer revoke call.
    let snapshot = supervisor.handle_event(SupervisionEvent::ProcessInventoryUnavailable {
        family: "claude".into(), observed_at: now + 0.1,
    }).unwrap();
    assert_eq!(snapshot.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(client.read(&mut byte).expect("timeout is not EOF"), 0);
    assert_eq!(remote.read(&mut byte).expect("timeout is not EOF"), 0);
    for _ in 0..10 { assert!(enforcer.connect_supervised_tcp("claude", &token, now + 0.2).is_err()); }
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while enforcer.receipt_for("claude", now + 0.2).unwrap().unwrap().active_flows_count != 0 {
        assert!(std::time::Instant::now() < deadline, "relay completion receipt missing");
        thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Release);
    listener.join().unwrap();
}

#[test]
fn queued_vpn_refresh_uses_delivery_clock_without_extending_sample_expiry() {
    let (_tmp, _store, _cfg, enforcer, mut supervisor, _rx, _token, start) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});
    let mut delayed = sample_vpn_observation(start + 0.25, 1);
    delayed.sample_seq = 2;
    let delivered_at = start + 0.75;
    enforcer.enforce_active_deadlines(delivered_at, false).unwrap();
    let renewed = supervisor.handle_queued_event(SupervisionEvent::VpnObservationUpdated {
        observed_at: delayed.observed_at,
        observation: delayed.clone(),
    }, delivered_at).unwrap();
    assert_eq!(renewed.captured_at, delivered_at);
    assert_eq!(supervisor.latest_vpn_observation(), Some(&delayed));
    assert_eq!(renewed.families["claude"].permit_state, ChannelPermitState::Permitted);
    let receipt = enforcer.receipt_for("claude", delivered_at).unwrap().unwrap();
    assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Forwarding);
    assert_eq!(receipt.observed_at, delivered_at);
    assert_eq!(renewed.families["claude"].valid_until, Some(delayed.valid_until));

    let mut expired = sample_vpn_observation(start + 0.8, 1);
    expired.sample_seq = 3;
    expired.valid_until = start + 1.0;
    let delivered_at = start + 1.1;
    let blocked = supervisor.handle_queued_event(SupervisionEvent::VpnObservationUpdated {
        observed_at: expired.observed_at,
        observation: expired.clone(),
    }, delivered_at).unwrap();
    assert_eq!(supervisor.latest_vpn_observation(), Some(&expired));
    let state = &blocked.families["claude"];
    assert_eq!(state.vpn_match, Some(VpnMatch::Stale));
    assert_eq!(state.permit_state, ChannelPermitState::Revoked);
    assert_eq!(state.reason_code, "vpn_observation_stale");
    assert!(state.process_preserved);
    println!("queued refresh renewed at receiver time; a newer but expired sample was retained unchanged and revoked");
}

#[test]
fn stable_vpn_cutoff_refreshes_live_execution_evidence_without_reissuing_commands() {
    use agent_watch_core::channel::{ChannelMonitorDisplayState, PolicySyncState};
    let (_tmp, store, _) = setup_store_with_vpn_expectation(|_, _| {});
    let now = 1_720_000_000.0;
    let enforcer = Arc::new(LocalTunnelEnforcer::new("stable-cutoff"));
    enforcer.activate_interception(now).unwrap();
    let mut supervisor = ChannelSupervisor::new(store.clone(), Some(enforcer.clone()), None).unwrap();
    let observation = sample_vpn_observation(now, 1);
    supervisor.handle_event(SupervisionEvent::VpnObservationUpdated { observation,
        observed_at: now }).unwrap();
    let first = supervisor.handle_event(SupervisionEvent::LeaseExpired {
        observed_at: now + 4.0, woke_from_sleep: false }).unwrap();
    let command_seq = first.families["claude"].command_seq;
    assert_eq!(first.families["claude"].display_state, ChannelMonitorDisplayState::Blocked);

    let (receipt_tx, receipt_rx) = mpsc::channel();
    enforcer.set_receipt_event_sink(move |receipt| { receipt_tx.send(receipt).unwrap(); }).unwrap();
    let refresh_interval = agent_watch_core::channel::MAX_ENFORCEMENT_RECEIPT_AGE / 3.0;
    // Frequent deadline ticks refresh before expiry without publishing on every tick.
    for quarter in 1..=13 {
        supervisor.handle_event(SupervisionEvent::LeaseExpired {
            observed_at: now + 4.0 + f64::from(quarter) / 4.0, woke_from_sleep: false,
        }).unwrap();
    }
    assert!(receipt_rx.try_recv().is_err());
    let refresh_at = now + 4.0 + refresh_interval + 0.5;
    supervisor.handle_event(SupervisionEvent::LeaseExpired {
        observed_at: refresh_at, woke_from_sleep: false,
    }).unwrap();
    assert!(receipt_rx.try_recv().is_err(), "inline refresh must not queue a duplicate");
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
    assert_eq!(frame["enforcement_receipts"]["claude"]["observed_at"], refresh_at);

    for elapsed in [4.0 + refresh_interval * 2.0 + 1.0, 4.0 + refresh_interval * 4.0 + 1.0, 210.0] {
        let current = supervisor.handle_event(SupervisionEvent::LeaseExpired {
            observed_at: now + elapsed, woke_from_sleep: false }).unwrap();
        let state = &current.families["claude"];
        assert_eq!(state.command_seq, command_seq, "a stable cutoff does not need another command");
        assert_eq!(state.permit_state, ChannelPermitState::Revoked);
        assert_eq!(state.vpn_match, Some(VpnMatch::Stale));
        assert_eq!(state.display_state, ChannelMonitorDisplayState::Blocked);
        assert_eq!(state.policy_sync_state, PolicySyncState::Applied);
        let persisted = store.read_json(&store.paths.watch().join("state/channel-supervision.json"), Value::Null).unwrap();
        let receipt: agent_watch_core::channel::ChannelEnforcementReceipt =
            serde_json::from_value(persisted["enforcement_receipts"]["claude"].clone()).unwrap();
        assert_eq!(receipt.observed_at, now + elapsed, "read live state, never renew a stored receipt");
        assert!(receipt.new_connections_blocked && receipt.active_flows_closed);
        assert_eq!(receipt.active_flows_count, 0);
        assert_eq!(receipt.command_seq, command_seq);
        assert!(!store.paths.watch().join("state/channel-receipt-claude.json").exists());
    }

    // A later read must reflect lost confinement, not just stamp the old blocked receipt.
    let lost_at = now + 210.0 + refresh_interval + 1.0;
    enforcer.record_activation_failure("pf_kernel_backend_not_ready", lost_at).unwrap();
    let unavailable = supervisor.handle_event(SupervisionEvent::LeaseExpired {
        observed_at: lost_at, woke_from_sleep: false }).unwrap();
    assert_eq!(unavailable.families["claude"].display_state, ChannelMonitorDisplayState::Failed);
    let persisted = store.read_json(&store.paths.watch().join("state/channel-supervision.json"), Value::Null).unwrap();
    let receipt: agent_watch_core::channel::ChannelEnforcementReceipt =
        serde_json::from_value(persisted["enforcement_receipts"]["claude"].clone()).unwrap();
    assert_eq!(receipt.observed_at, lost_at);
    assert!(!receipt.interception_active);
    assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Failed);
}

#[test]
fn v01_v02_v03_v10_vpn_node_mode_or_direct_chain_mismatch_revokes_immediately_without_egress_change_or_warn_exemption() {
    // Configure ALL warn policies to "warn" to prove V10: warn policy NEVER exempts VPN mismatch/unknown/stale
    let (_tmp, _store, _cfg, enforcer, mut supervisor, _rx, proc_tok, now) =
        setup_active_session_and_supervisor(
            |cfg, _exp| {
                for val in cfg.policy_actions.values_mut() {
                    *val = "warn".into();
                }
            },
            |_| {},
        );

    // Establish an active flow while permitted
    let (flow_id, _stream) = enforcer
        .connect_supervised_tcp("claude", &proc_tok, now + 0.1)
        .unwrap();
    assert_eq!(
        enforcer.receipt_for("claude", now + 0.1).unwrap().unwrap().active_flows_count,
        1
    );

    // V01: Node changes from US-West-01 to US-West-02 while egress IP stays identical (1.1.1.1)
    let mut node_changed = sample_vpn_observation(now + 0.5, 2);
    node_changed.selected_node = ObservedField::Known("US-West-02".into());
    node_changed.proxy_chain = ObservedField::Known(vec!["AI-Group".into(), "US-West-02".into()]);
    let snap = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: node_changed,
            observed_at: now + 0.5,
        })
        .unwrap();
    assert_eq!(snap.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap.families["claude"].reason_code, "vpn_expectation_mismatched");
    assert!(snap.families["claude"].process_preserved);

    // New connections must be rejected immediately, and active flow closed
    assert!(enforcer
        .connect_supervised_tcp("claude", &proc_tok, now + 0.51)
        .is_err());
    let _ = flow_id;

    // V02: Running mode changes from rule to direct
    let mut mode_direct = sample_vpn_observation(now + 1.0, 3);
    mode_direct.running_mode = ObservedField::Known("direct".into());
    let snap2 = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: mode_direct,
            observed_at: now + 1.0,
        })
        .unwrap();
    assert_eq!(snap2.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap2.families["claude"].reason_code, "vpn_expectation_mismatched");

    // V03: Proxy chain contains DIRECT hop
    let mut chain_direct = sample_vpn_observation(now + 1.5, 4);
    chain_direct.proxy_chain =
        ObservedField::Known(vec!["AI-Group".into(), "DIRECT".into()]);
    let snap3 = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: chain_direct,
            observed_at: now + 1.5,
        })
        .unwrap();
    assert_eq!(snap3.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap3.families["claude"].reason_code, "vpn_expectation_mismatched");
}

#[test]
fn v04_v05_v06_v07_tun_requirement_socks_only_and_stale_or_unknown_observation_fail_closed() {
    // V04 is already verified in setup (require_tun: None allows tun_enabled: false).
    // Now test V05: require_tun = Some(true) with initial tun_enabled = true, then tun_enabled = false or Unknown -> Revoked
    let (_tmp, _store, _cfg, _enforcer, mut supervisor, _rx, _proc_tok, now) =
        setup_active_session_and_supervisor(
            |_cfg, exp| {
                exp.require_tun = Some(true);
            },
            |obs| {
                obs.tun_enabled = ObservedField::Known(true);
            },
        );
    // Now update with tun_enabled = false -> must revoke
    let obs_tun_false = sample_vpn_observation(now + 0.2, 2);
    let snap = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_tun_false,
            observed_at: now + 0.2,
        })
        .unwrap();
    assert_eq!(snap.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap.families["claude"].reason_code, "vpn_expectation_mismatched");

    let mut obs_tun_unknown = sample_vpn_observation(now + 0.4, 3);
    obs_tun_unknown.tun_enabled = ObservedField::Unknown("tun_probe_unavailable".into());
    let snap_unk = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_tun_unknown,
            observed_at: now + 0.4,
        })
        .unwrap();
    assert_eq!(snap_unk.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap_unk.families["claude"].reason_code, "vpn_observation_unknown");

    // V06: Upstream port is SOCKS-only -> Revoked
    let (_tmp2, _store2, _cfg2, _enforcer2, mut sup2, _rx2, _proc_tok2, now2) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});
    let mut obs_socks = sample_vpn_observation(now2 + 0.2, 2);
    obs_socks.upstream_protocol = ObservedField::Known(UpstreamProtocol::SocksOnly);
    let snap_socks = sup2
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_socks,
            observed_at: now2 + 0.2,
        })
        .unwrap();
    assert_eq!(snap_socks.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap_socks.families["claude"].reason_code, "vpn_expectation_mismatched");

    // V07: Observation expires (LeaseExpired past valid_until) or becomes unavailable -> Revoked
    let (_tmp3, _store3, _cfg3, _enforcer3, mut sup3, _rx3, _proc_tok3, now3) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});
    let snap_stale = sup3
        .handle_event(SupervisionEvent::LeaseExpired {
            observed_at: now3 + 10.0,
            woke_from_sleep: false,
        })
        .unwrap();
    assert_eq!(snap_stale.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap_stale.families["claude"].reason_code, "vpn_observation_stale");
}

#[test]
fn v08_v09_mid_dial_vpn_epoch_change_aborts_connection_and_recovery_requires_new_epoch_audit() {
    let (_tmp, store, cfg, enforcer, mut supervisor, rx, proc_tok, now) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});

    // V08: Mid-dial VPN epoch change aborts in-flight dial
    let enforcer_for_hook = enforcer.clone();
    let frame = agent_watch_runtime::channel_policy_status::read_frame(&store);
    let permit: ChannelPermit = serde_json::from_value(frame["authoritative_permits"]["claude"].clone()).unwrap();
    let command = agent_watch_core::channel::ChannelEnforcementCommand {
        family: permit.family.clone(), session_id: permit.session_id.clone(), policy_version: permit.policy_version.clone(),
        permit_generation: permit.permit_generation, command_seq: permit.command_seq, issued_at: permit.issued_at,
        target_executor_boot_id: frame["executor_boot_id"].as_str().map(str::to_owned),
        allowed_processes: serde_json::from_value(frame["families"]["claude"]["active_members"].clone()).unwrap(),
        upstream_endpoint: supervisor.upstream_endpoint().to_owned(), permit,
    };
    enforcer
        .set_on_dial_hook(move |_| {
            let mut cmd = command.clone();
            cmd.command_seq += 1;
            cmd.permit.command_seq = cmd.command_seq;
            cmd.permit.vpn_epoch = Some(VpnEpoch::new("vpn-obs-boot-1", 99));
            let _ = enforcer_for_hook.apply_command(&cmd, now + 0.2);
        })
        .unwrap();

    let dial_err = enforcer
        .connect_supervised_tcp("claude", &proc_tok, now + 0.1)
        .unwrap_err();
    assert_eq!(dial_err.code, "channel_changed_during_dial");

    // Clear dial hook for V09 recovery verification
    enforcer.set_on_dial_hook(|_| {}).unwrap();

    // Trigger VPN mismatch at generation 2
    let mut bad_obs = sample_vpn_observation(now + 1.0, 2);
    bad_obs.selected_node = ObservedField::Known("HK-Unexpected".into());
    bad_obs.proxy_chain = ObservedField::Known(vec!["AI-Group".into(), "HK-Unexpected".into()]);
    let revoked_snap = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: bad_obs,
            observed_at: now + 1.0,
        })
        .unwrap();
    assert_eq!(revoked_snap.families["claude"].permit_state, ChannelPermitState::Revoked);

    // VPN returns to expected node at generation 3 (with fresh valid_until > now + 7.6)
    let mut restored_obs = sample_vpn_observation(now + 2.0, 3);
    restored_obs.valid_until = now + 20.0;
    let restored_epoch = restored_obs.epoch.clone();
    let pending_recovery = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: restored_obs,
            observed_at: now + 2.0,
        })
        .unwrap();
    // V09: Must NOT auto-permit on VPN observation match alone; must wait for fresh recovery audit!
    assert_eq!(
        pending_recovery.families["claude"].permit_state,
        ChannelPermitState::Revoked
    );

    // Drain the latest AsyncAuditRequest and verify it carries the new VpnEpoch (generation 3)
    let mut latest_req = None;
    while let Ok(r) = rx.try_recv() {
        latest_req = Some(r);
    }
    let req = if let Some(r) = latest_req {
        r
    } else {
        // Trigger evaluation with fresh egress for generation 3 so recovery audit is requested
        let mut fresh_eg = controlled_egress(
            &cfg,
            now + 2.1,
            "1.1.1.1",
            "US",
            Some(restored_epoch.clone()),
        );
        fresh_eg["policy_version"] = json!(supervisor.saved_policy_version());
        supervisor
            .handle_event(SupervisionEvent::EnvironmentUpdated {
                egress: fresh_eg,
                local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
                observed_at: now + 2.1,
            })
            .unwrap();
        rx.recv_timeout(Duration::from_secs(1)).unwrap()
    };
    assert_eq!(req.vpn_epoch, Some(restored_epoch.clone()));

    // Stale audit completion with old VpnEpoch (generation 1) must NOT restore Permit
    let mut stale_egress = controlled_egress(
        &cfg,
        now + 2.2,
        "1.1.1.1",
        "US",
        Some(VpnEpoch::new("vpn-obs-boot-1", 1)),
    );
    stale_egress["policy_version"] = json!(supervisor.saved_policy_version());
    stale_egress["observed_at"] = json!(now + 2.2);
    seed_probe_receipts(&store, now + 2.2, "US");
    let mut audit1 = fixture_audit_val(&store, now + 2.2, "1.1.1.1", "US");
    audit1["policy"] = json!(supervisor.saved_policy_version().policy_digest);
    let after_stale = supervisor
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: req.request_id,
            family: req.family.clone(),
            session_id: req.session_id.clone(),
            policy_version: req.policy_version.clone(),
            requested_at: req.requested_at,
            completed_at: now + 2.2,
            outcome: AsyncAuditOutcome::Succeeded {
                audit: audit1,
                egress: stale_egress,
            },
        })
        .unwrap();
    assert_eq!(
        after_stale.families["claude"].permit_state,
        ChannelPermitState::Revoked,
        "audit carrying stale vpn_epoch must be rejected"
    );

    // Trigger another evaluation after backoff (>= 5.0s after stale failure at now + 2.2) to get a fresh audit request for generation 3
    let mut fresh_egress = controlled_egress(
        &cfg,
        now + 7.5,
        "1.1.1.1",
        "US",
        Some(restored_epoch.clone()),
    );
    fresh_egress["policy_version"] = json!(supervisor.saved_policy_version());
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: fresh_egress.clone(),
            local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
            observed_at: now + 7.5,
        })
        .unwrap();
    let req2 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(req2.vpn_epoch, Some(restored_epoch));
    seed_probe_receipts(&store, now + 7.6, "US");
    let mut audit2 = fixture_audit_val(&store, now + 7.6, "1.1.1.1", "US");
    audit2["policy"] = json!(supervisor.saved_policy_version().policy_digest);
    fresh_egress["observed_at"] = json!(now + 7.6);
    let recovered = supervisor
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: req2.request_id,
            family: req2.family,
            session_id: req2.session_id,
            policy_version: req2.policy_version,
            requested_at: req2.requested_at,
            completed_at: now + 7.6,
            outcome: AsyncAuditOutcome::Succeeded {
                audit: audit2,
                egress: fresh_egress,
            },
        })
        .unwrap();
    assert_eq!(
        recovered.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );
    assert_eq!(recovered.families["claude"].vpn_match_or_matched(), true);
}

trait FamilyStateTestExt {
    fn vpn_match_or_matched(&self) -> bool;
}
impl FamilyStateTestExt for agent_watch_core::channel::FamilyChannelMonitorState {
    fn vpn_match_or_matched(&self) -> bool {
        matches!(self.vpn_match, Some(VpnMatch::Matched))
    }
}

#[test]
fn f01_f02_f03_gateway_revoke_and_upstream_disconnect_close_active_flows_while_preserving_process() {
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let (_tmp, _store, _cfg, enforcer, mut supervisor, _rx, proc_tok, now) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});

    // Start a real mock upstream proxy listener supporting HTTP, WS upgrade, HTTPS CONNECT, and WSS over CONNECT
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (upstream_accepted_tx, upstream_accepted_rx) = mpsc::channel();
    thread::spawn(move || {
        while let Ok((mut s, _)) = upstream_listener.accept() {
            let tx = upstream_accepted_tx.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("CONNECT ") {
                    let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                } else if req.contains("Upgrade: websocket") {
                    let _ = s.write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    );
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\ndata: ping\n\n",
                    );
                }
                let _ = s.flush();
                let _ = tx.send(s);
            });
        }
    });

    enforcer
        .set_upstream_connector(move |_ep| {
            let s = TcpStream::connect(upstream_addr)?;
            Ok(TunnelStream::Tcp(s))
        })
        .unwrap();
    let executor_time = Arc::new(AtomicU64::new((now + 0.06).to_bits()));
    let read_time = executor_time.clone();
    enforcer.set_clock(move || f64::from_bits(read_time.load(Ordering::Acquire))).unwrap();
    let tok_for_attr = proc_tok.clone();
    enforcer
        .set_accepted_connection_attributor(move |_ctx| {
            Some(("claude".into(), tok_for_attr.clone()))
        })
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (proxy_addr, proxy_handle) = enforcer
        .start_local_proxy_listener("127.0.0.1:0", stop.clone(), now + 0.06)
        .unwrap();

    // Open 4 live connections through the real gateway:
    // 1. HTTP streaming GET (`http://...`)
    let mut http_client = TcpStream::connect(proxy_addr).unwrap();
    http_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    http_client
        .write_all(
            format!("GET http://{upstream_addr}/v1/stream HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let _up_http = upstream_accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let mut http_initial = [0u8; 256];
    let n_http = http_client.read(&mut http_initial).expect("read http initial");
    assert!(
        n_http > 0 && String::from_utf8_lossy(&http_initial[..n_http]).contains("200 OK"),
        "HTTP stream must be established through gateway"
    );

    // 2. WebSocket Upgrade (`ws://`)
    let mut ws_client = TcpStream::connect(proxy_addr).unwrap();
    ws_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    ws_client
        .write_all(
            format!(
                "GET http://{upstream_addr}/realtime HTTP/1.1\r\nHost: {upstream_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let _up_ws = upstream_accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let mut ws_initial = [0u8; 256];
    let n_ws = ws_client.read(&mut ws_initial).expect("read ws initial");
    assert!(
        n_ws > 0 && String::from_utf8_lossy(&ws_initial[..n_ws]).contains("101 Switching Protocols"),
        "WS upgrade must be established through gateway"
    );

    // 3. HTTPS CONNECT tunnel (`https://`)
    let mut https_client = TcpStream::connect(proxy_addr).unwrap();
    https_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    https_client
        .write_all(
            format!("CONNECT {upstream_addr} HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n").as_bytes(),
        )
        .unwrap();
    let mut up_https = upstream_accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let mut https_initial = [0u8; 256];
    let n_https = https_client
        .read(&mut https_initial)
        .expect("read https 200");
    assert!(
        n_https > 0 && String::from_utf8_lossy(&https_initial[..n_https]).starts_with("HTTP/1.1 200"),
        "HTTPS CONNECT tunnel must be established"
    );
    https_client.write_all(b"tls-client-hello").unwrap();
    let mut up_buf = [0u8; 64];
    let n_up = up_https.read(&mut up_buf).expect("upstream read tls hello");
    assert_eq!(&up_buf[..n_up], b"tls-client-hello");

    // 4. WSS over CONNECT tunnel (`wss://`)
    let mut wss_client = TcpStream::connect(proxy_addr).unwrap();
    wss_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    wss_client
        .write_all(
            format!("CONNECT {upstream_addr} HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n").as_bytes(),
        )
        .unwrap();
    let mut up_wss = upstream_accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let mut wss_initial = [0u8; 256];
    let n_wss = wss_client.read(&mut wss_initial).expect("read wss 200");
    assert!(
        n_wss > 0 && String::from_utf8_lossy(&wss_initial[..n_wss]).starts_with("HTTP/1.1 200")
    );
    wss_client.write_all(b"wss-frame-1").unwrap();
    let n_wss_up = up_wss.read(&mut up_buf).expect("upstream read wss frame");
    assert_eq!(&up_buf[..n_wss_up], b"wss-frame-1");

    // F03: Drop `up_wss` (upstream disconnect) while permitted -> `wss_client.read` must return Ok(0) EOF (not timeout!)
    drop(up_wss);
    let mut eof_buf = [0u8; 32];
    let n_wss_eof = wss_client
        .read(&mut eof_buf)
        .expect("upstream drop must propagate clean Ok(0) EOF to client, never timeout");
    assert_eq!(n_wss_eof, 0, "F03: upstream disconnect must yield EOF (0 bytes)");

    // F01 & F02: Trigger VPN node mismatch via Supervisor (`SupervisionEvent::VpnObservationUpdated`).
    // Do NOT call `confirm_flow_terminated` manually! The gateway relay threads must shut down
    // all 3 remaining streams (HTTP, WS, HTTPS) and self-report `confirm_flow_terminated`!
    let mut bad_obs = sample_vpn_observation(now + 0.5, 2);
    bad_obs.selected_node = ObservedField::Known("DE-Unexpected".into());
    bad_obs.proxy_chain = ObservedField::Known(vec!["AI-Group".into(), "DE-Unexpected".into()]);
    // Both production participants observe the same fixture clock. A receipt
    // timestamped before this new command is correctly rejected as stale.
    executor_time.store((now + 0.5).to_bits(), Ordering::Release);
    let snap = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: bad_obs,
            observed_at: now + 0.5,
        })
        .unwrap();
    assert_eq!(snap.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert!(snap.families["claude"].process_preserved);

    // Verify all 3 active client streams receive real Ok(0) EOF (never unwrap_or(0)!)
    let n_http_eof = http_client
        .read(&mut eof_buf)
        .expect("HTTP stream must receive Ok(0) EOF on VPN cutoff, not timeout");
    assert_eq!(n_http_eof, 0);
    let n_ws_eof = ws_client
        .read(&mut eof_buf)
        .expect("WS stream must receive Ok(0) EOF on VPN cutoff, not timeout");
    assert_eq!(n_ws_eof, 0);
    let n_https_eof = https_client
        .read(&mut eof_buf)
        .expect("HTTPS CONNECT stream must receive Ok(0) EOF on VPN cutoff, not timeout");
    assert_eq!(n_https_eof, 0);

    // Wait briefly for relay threads to finish `confirm_flow_terminated` automatically
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let final_receipt = loop {
        let r = enforcer.receipt_for("claude", now + 0.6).unwrap().unwrap();
        if r.enforcement_state == ChannelEnforcementState::Blocked && r.active_flows_count == 0 {
            break r;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "gateway relay threads did not automatically transition receipt to Blocked: {r:?}"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(final_receipt.enforcement_state, ChannelEnforcementState::Blocked);
    assert_eq!(final_receipt.active_flows_count, 0);
    assert!(final_receipt.terminated_flows_count >= 4);
    assert!(final_receipt.new_connections_blocked);
    assert!(final_receipt.active_flows_closed);

    // Feed the real Blocked receipt back into Supervisor and verify display_state becomes Blocked (`已阻断`)
    let blocked_snap = supervisor
        .handle_event(SupervisionEvent::EnforcementReceiptArrived {
            receipt: final_receipt,
            received_at: now + 0.65,
        })
        .unwrap();
    assert_eq!(
        blocked_snap.families["claude"].display_state,
        agent_watch_core::channel::ChannelMonitorDisplayState::Blocked
    );

    stop.store(true, Ordering::Release);
    let _ = proxy_handle.join();
}

#[test]
fn v08_supervisor_rejects_stale_observer_boot_out_of_order_seq_and_aba_revision_invalidates_slow_audit() {
    let (_tmp, store, cfg, _enforcer, mut supervisor, rx, _proc_tok, now) =
        setup_active_session_and_supervisor(|_, _| {}, |_| {});

    // 1. Advance to sample_seq=5, change_generation=1 (same epoch as initial egress so channel stays Permitted)
    let mut obs_seq5 = sample_vpn_observation(now + 0.2, 1);
    obs_seq5.sample_seq = 5;
    obs_seq5.source_revision = Some("rev-1".into());
    let snap_seq5 = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_seq5,
            observed_at: now + 0.2,
        })
        .unwrap();
    assert_eq!(snap_seq5.families["claude"].permit_state, ChannelPermitState::Permitted);

    // 2. Out-of-order sample_seq (sample_seq=4) with rogue node must be ignored by Supervisor!
    let mut stale_seq = sample_vpn_observation(now + 0.3, 1);
    stale_seq.sample_seq = 4;
    stale_seq.selected_node = ObservedField::Known("CN-Stale".into());
    let snap_after_stale_seq = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: stale_seq,
            observed_at: now + 0.3,
        })
        .unwrap();
    assert_eq!(
        snap_after_stale_seq.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "out-of-order sample_seq must be ignored"
    );

    // 3. Stale observer_boot_id with rogue node must be ignored!
    let mut old_boot = sample_vpn_observation(now + 0.4, 1);
    old_boot.sample_seq = 6;
    old_boot.epoch = VpnEpoch::new("old-observer-boot", 1);
    old_boot.selected_node = ObservedField::Known("CN-OldBoot".into());
    let snap_after_old_boot = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: old_boot,
            observed_at: now + 0.4,
        })
        .unwrap();
    assert_eq!(
        snap_after_old_boot.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "stale observer_boot_id must be ignored"
    );

    // 4. EnvironmentUpdated WITHOUT `vpn_epoch` when VPN supervision is enabled must be rejected!
    let eg_missing_epoch = controlled_egress(&cfg, now + 0.5, "1.1.1.1", "US", None);
    let snap_missing_epoch = supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: eg_missing_epoch,
            local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
            observed_at: now + 0.5,
        })
        .unwrap();
    assert_eq!(
        snap_missing_epoch.families["claude"].permit_state,
        ChannelPermitState::Revoked,
        "controlled path evidence missing vpn_epoch must revoke when VPN supervision is active"
    );

    // 5. V08: Advance to generation 2 (`rev-2`), request recovery audit at generation 2,
    //    then simulate A->B->A where VPN returns to A with `source_revision = "rev-4"` (`change_generation = 4`),
    //    invalidating the slow audit from generation 2!
    let mut obs_g2 = sample_vpn_observation(now + 0.55, 2);
    obs_g2.sample_seq = 6;
    obs_g2.source_revision = Some("rev-2".into());
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_g2,
            observed_at: now + 0.55,
        })
        .unwrap();
    let mut eg_g2 = controlled_egress(
        &cfg,
        now + 0.6,
        "1.1.1.1",
        "US",
        Some(VpnEpoch::new("vpn-obs-boot-1", 2)),
    );
    eg_g2["policy_version"] = json!(supervisor.saved_policy_version());
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: eg_g2.clone(),
            local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
            observed_at: now + 0.6,
        })
        .unwrap();
    let mut audit_req_g2 = None;
    while let Ok(r) = rx.try_recv() {
        audit_req_g2 = Some(r);
    }
    let audit_req_g2 = audit_req_g2.expect("audit request at generation 2");
    assert_eq!(
        audit_req_g2.vpn_epoch,
        Some(VpnEpoch::new("vpn-obs-boot-1", 2))
    );

    // While slow audit is running, VPN switches A -> B -> A: `source_revision` is now `"rev-4"`, `change_generation = 4`
    let mut obs_aba = sample_vpn_observation(now + 0.7, 4);
    obs_aba.sample_seq = 7;
    obs_aba.source_revision = Some("rev-4".into());
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs_aba,
            observed_at: now + 0.7,
        })
        .unwrap();

    // Now the slow audit from generation 2 completes (even if its egress claims generation 2 or has no epoch) -> MUST be rejected!
    seed_probe_receipts(&store, now + 0.8, "US");
    let mut audit_val = fixture_audit_val(&store, now + 0.8, "1.1.1.1", "US");
    audit_val["policy"] = json!(supervisor.saved_policy_version().policy_digest);
    let after_aba_audit = supervisor
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: audit_req_g2.request_id,
            family: audit_req_g2.family,
            session_id: audit_req_g2.session_id,
            policy_version: audit_req_g2.policy_version,
            requested_at: audit_req_g2.requested_at,
            completed_at: now + 0.8,
            outcome: AsyncAuditOutcome::Succeeded {
                audit: audit_val,
                egress: eg_g2,
            },
        })
        .unwrap();
    assert_eq!(
        after_aba_audit.families["claude"].permit_state,
        ChannelPermitState::Revoked,
        "V08: slow audit started before A->B->A epoch advance must not re-authorize the channel"
    );
}

#[test]
fn r1_r2_seatbelt_missing_vpn_expectation_corrupt_config_or_legacy_migration_fails_closed() {
    fn make_local_store(prefix: &str) -> (TempRoot, StateStore) {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let store = StateStore::new(Paths::new(&dir).unwrap());
        (TempRoot(dir), store)
    }
    fn local_member(pid: u32) -> (String, BoundProcessToken) {
        (
            "claude".into(),
            BoundProcessToken::with_system_identity(pid, 501, 1000, 1, ProcessRole::DesktopMain),
        )
    }

    // 1. Fresh install without `config.json`: resolves `Seatbelt` uniformly in ConfigStore and ChannelSupervisor,
    //    and because `vpn_expectation` is unconfigured (`None`), Seatbelt VPN gate returns Unknown("vpn_expectation_unconfigured")
    //    and refuses to grant Permitted even if egress/audit are clean!
    let (_tmp1, store1) = make_local_store("cw-r1-fresh");
    let cfg_store1 = ConfigStore {
        storage: store1.clone(),
    };
    let resolved_fresh = cfg_store1.resolve_runtime_config_state(Some(NetworkBackendKind::PfKernel));
    assert_eq!(
        resolved_fresh.config.effective_network_backend(),
        NetworkBackendKind::PfKernel
    );
    assert!(resolved_fresh.blocking_reason().is_none());

    let enforcer1: Arc<dyn ChannelEnforcer> =
        Arc::new(LocalTunnelEnforcer::new("boot-r1-fresh"));
    let (tx1, _rx1) = mpsc::channel();
    let mut sup1 = ChannelSupervisor::new_with_config(
        store1.clone(),
        resolved_fresh.config.clone(),
        resolved_fresh.blocking_reason(),
        Some(enforcer1),
        Some(tx1.into()),
    )
    .unwrap();
    let snap1 = sup1
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(
                Desktop {
                    pid: 7001,
                    start_seconds: 1000,
                    start_microseconds: 1,
                },
                true,
                "Claude.app".into(),
            )],
            processes: vec![local_member(7001).1],
            observed_at: 1_700_000_000.0,
        })
        .unwrap();
    assert_eq!(
        sup1.latest_vpn_match(),
        Some(&VpnMatch::Unknown {
            reasons: vec!["vpn_expectation_unconfigured".into()]
        })
    );
    assert_ne!(
        snap1.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "Seatbelt mode without configured vpn_expectation must never grant Permitted"
    );

    // 2. Corrupt `config.json`: resolve_runtime_config_state reports `config_error`,
    //    and `ChannelSupervisor::new` fails closed (never falls back to unrestricted default).
    let (_tmp2, store2) = make_local_store("cw-r1-corrupt");
    std::fs::create_dir_all(store2.paths.config().parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            store2.paths.config().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    std::fs::write(store2.paths.config(), b"{corrupt json").unwrap();
    let cfg_store2 = ConfigStore {
        storage: store2.clone(),
    };
    let resolved_corrupt =
        cfg_store2.resolve_runtime_config_state(Some(NetworkBackendKind::PfKernel));
    assert!(
        resolved_corrupt
            .blocking_reason()
            .as_deref()
            .is_some_and(|r| r.starts_with("config_invalid:")),
        "corrupt config.json must produce config_invalid blocking reason"
    );
    let enforcer2: Arc<dyn ChannelEnforcer> =
        Arc::new(LocalTunnelEnforcer::new("boot-r1-corrupt"));
    let (tx2, _rx2) = mpsc::channel();
    let mut sup2 = ChannelSupervisor::new(store2.clone(), Some(enforcer2), Some(tx2.into())).unwrap();
    let snap2 = sup2
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(
                Desktop {
                    pid: 7002,
                    start_seconds: 1000,
                    start_microseconds: 1,
                },
                true,
                "Claude.app".into(),
            )],
            processes: vec![local_member(7002).1],
            observed_at: 1_700_000_000.0,
        })
        .unwrap();
    assert_ne!(
        snap2.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "corrupt config.json must hold permits blocked"
    );

    // 3. Legacy `schema: 1` without `network_backend`: requires explicit migration confirmation.
    let (_tmp3, store3) = make_local_store("cw-r1-legacy");
    std::fs::create_dir_all(store3.paths.config().parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            store3.paths.config().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    std::fs::write(
        store3.paths.config(),
        serde_json::to_vec(&json!({
            "schema": 1,
            "enabled": true,
            "guard_enabled": true,
            "proxy_mode": "tag",
            "proxy_url": "http://127.0.0.1:7890"
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_store3 = ConfigStore {
        storage: store3.clone(),
    };
    let resolved_legacy =
        cfg_store3.resolve_runtime_config_state(Some(NetworkBackendKind::PfKernel));
    assert!(resolved_legacy.legacy_migration_required);
    assert_eq!(
        resolved_legacy.blocking_reason().as_deref(),
        Some("legacy_config_migration_required")
    );

    // 4. Explicit retired backend is retained for migration, never executed.
    let (_tmp4, store4) = make_local_store("cw-r1-mismatch");
    std::fs::create_dir_all(store4.paths.config().parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            store4.paths.config().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    std::fs::write(
        store4.paths.config(),
        serde_json::to_vec(&json!({
            "schema": 2,
            "network_backend": "network_extension"
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_store4 = ConfigStore {
        storage: store4.clone(),
    };
    let resolved_mismatch =
        cfg_store4.resolve_runtime_config_state(Some(NetworkBackendKind::PfKernel));
    assert!(resolved_mismatch.legacy_migration_required);
    assert_eq!(
        resolved_mismatch.blocking_reason().as_deref(),
        Some("legacy_config_migration_required")
    );
}

#[test]
fn permitted_lease_proactively_renews_before_expiry_without_permit_lease_expired_or_generation_bump() {
    let (_tmp, _store, cfg, enforcer, mut supervisor, _rx, _token, start) =
        setup_active_session_and_supervisor(|_, _| {}, |obs| {
            obs.valid_until = start_plus_60(obs.observed_at);
        });
    fn start_plus_60(t: f64) -> f64 { t + 60.0 }
    let initial = supervisor.snapshot(start);
    let initial_gen = initial.families["claude"].permit_generation;
    assert_eq!(initial.families["claude"].permit_state, ChannelPermitState::Permitted);
    assert_eq!(initial.families["claude"].valid_until, Some(start + 60.0));

    // Fresh VPN + egress evidence arrives early (while > half-life remains on the old permit).
    let mut refreshed_obs = sample_vpn_observation(start + 20.0, 1);
    refreshed_obs.sample_seq = 2;
    refreshed_obs.valid_until = start + 80.0;
    let mut refreshed_egress = controlled_egress(&cfg, start + 20.0, "1.1.1.1", "US", Some(refreshed_obs.epoch.clone()));
    refreshed_egress["policy_version"] = json!(supervisor.saved_policy_version());
    supervisor.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: refreshed_obs.clone(),
        observed_at: start + 20.0,
    }).unwrap();
    supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: refreshed_egress,
        local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
        observed_at: start + 20.0,
    }).unwrap();

    // Advance to the proactive renewal window (15s before the old 60s expiry).
    let deadline = supervisor.next_evidence_deadline(start + 20.0).unwrap();
    assert!(
        deadline < start + 60.0,
        "supervisor must wake BEFORE permit.valid_until for proactive renewal, got {deadline} vs {}",
        start + 60.0
    );
    let renew_at = start + 46.0;
    enforcer.enforce_active_deadlines(renew_at, false).unwrap();
    let renewed = supervisor.handle_event(SupervisionEvent::LeaseExpired {
        observed_at: renew_at,
        woke_from_sleep: false,
    }).unwrap();
    assert_eq!(renewed.families["claude"].permit_state, ChannelPermitState::Permitted);
    assert_eq!(renewed.families["claude"].permit_generation, initial_gen, "silent renewal must keep generation");
    assert_eq!(renewed.families["claude"].valid_until, Some(start + 80.0));
    let receipt = enforcer.receipt_for("claude", renew_at).unwrap().unwrap();
    assert_eq!(receipt.enforcement_state, ChannelEnforcementState::Forwarding);
    assert_ne!(receipt.error_code.as_deref(), Some("permit_lease_expired"));

    // Confirmed VPN mismatch still revokes immediately.
    let mut mismatched = sample_vpn_observation(start + 47.0, 2);
    mismatched.sample_seq = 3;
    mismatched.valid_until = start + 107.0;
    mismatched.selected_node = ObservedField::Known("CN-Direct".into());
    let revoked = supervisor.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: mismatched,
        observed_at: start + 47.0,
    }).unwrap();
    assert_eq!(revoked.families["claude"].permit_state, ChannelPermitState::Revoked);
}

#[test]
fn single_transient_local_guard_unknown_preserves_permitted_flow_but_second_consecutive_or_fail_revokes() {
    let (_tmp, store, cfg, enforcer, mut supervisor, _rx, token, start) =
        setup_active_session_and_supervisor(|_, _| {}, |obs| {
            obs.valid_until = obs.observed_at + 60.0;
        });
    let mut fresh_eg = controlled_egress(&cfg, start + 1.0, "1.1.1.1", "US", supervisor.latest_vpn_observation().map(|o| o.epoch.clone()));
    fresh_eg["policy_version"] = json!(supervisor.saved_policy_version());

    // 1. Single transient `local_guard = unknown` while egress is fresh preserves Permitted!
    let snap1 = supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fresh_eg.clone(),
        local_guard: json!({"proxy": "unknown", "tun": "unknown", "code": "proxy_listener_unavailable"}),
        observed_at: start + 1.0,
    }).unwrap();
    assert_eq!(
        snap1.families["claude"].permit_state,
        ChannelPermitState::Permitted,
        "single transient unknown must preserve Permitted, got reason_code={}",
        snap1.families["claude"].reason_code,
    );
    assert_eq!(enforcer.receipt_for("claude", start + 1.0).unwrap().unwrap().enforcement_state, ChannelEnforcementState::Forwarding);

    // 1b. Also verify on a strictly Phase::Active session (the normal production path).
    let sessions = SessionStore::for_family(store.clone(), "claude");
    let active_pending = sessions.begin_verified(
        &ReceiptStore { storage: store.clone() },
        &fixture_audit_val(&store, start + 1.2, "1.1.1.1", "US"),
        &fresh_eg,
        start + 1.2,
    ).unwrap();
    sessions.bind_desktop(
        &active_pending.session_id,
        Desktop { pid: 5100, start_seconds: 900, start_microseconds: 1 },
        start + 1.2,
    ).unwrap();
    let active_ok = supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fresh_eg.clone(),
        local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
        observed_at: start + 1.2,
    }).unwrap();
    assert_eq!(active_ok.families["claude"].permit_state, ChannelPermitState::Permitted);
    assert_eq!(sessions.load(start + 1.2).unwrap().unwrap().state, agent_watch_core::session::Phase::Active);
    let active_transient = supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fresh_eg.clone(),
        local_guard: json!({"proxy": "unknown", "tun": "unknown", "code": "proxy_listener_unavailable"}),
        observed_at: start + 1.3,
    }).unwrap();
    assert_eq!(active_transient.families["claude"].permit_state, ChannelPermitState::Permitted);
    assert_eq!(sessions.load(start + 1.3).unwrap().unwrap().state, agent_watch_core::session::Phase::Active);

    // 2. Unrelated inventory event must NOT count as a second consecutive unknown!
    let snap_inv = supervisor.handle_event(SupervisionEvent::ProcessInventoryUpdated {
        family: "claude".into(),
        desktops: vec![(Desktop { pid: 5100, start_seconds: 900, start_microseconds: 1 }, true, "u501:900:1".into())],
        processes: vec![token.clone()],
        observed_at: start + 1.5,
    }).unwrap();
    assert_eq!(snap_inv.families["claude"].permit_state, ChannelPermitState::Permitted);

    // 3. Recovery on next EnvironmentUpdated resets the transient counter.
    let snap_ok = supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fresh_eg.clone(),
        local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
        observed_at: start + 2.0,
    }).unwrap();
    assert_eq!(snap_ok.families["claude"].permit_state, ChannelPermitState::Permitted);

    // 4. Two consecutive `unknown`s fail closed immediately!
    supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fresh_eg.clone(),
        local_guard: json!({"proxy": "unknown", "tun": "unknown", "code": "process_observation_changed"}),
        observed_at: start + 3.0,
    }).unwrap();
    let snap2 = supervisor.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: fresh_eg.clone(),
        local_guard: json!({"proxy": "unknown", "tun": "unknown", "code": "process_observation_changed"}),
        observed_at: start + 4.0,
    }).unwrap();
    assert_eq!(snap2.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap2.families["claude"].reason_code, "local_guard_unverified");

    // 5. Confirmed `fail` has ZERO tolerance (revokes on 1st event).
    let (_tmp2, _store2, cfg2, _enf2, mut sup2, _rx2, _tok2, start2) =
        setup_active_session_and_supervisor(|_, _| {}, |obs| {
            obs.valid_until = obs.observed_at + 60.0;
        });
    let mut eg2 = controlled_egress(&cfg2, start2 + 1.0, "1.1.1.1", "US", sup2.latest_vpn_observation().map(|o| o.epoch.clone()));
    eg2["policy_version"] = json!(sup2.saved_policy_version());
    let snap_fail = sup2.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: eg2,
        local_guard: json!({"proxy": "fail", "tun": "disabled", "context_id": "ctx-vpn"}),
        observed_at: start2 + 1.0,
    }).unwrap();
    assert_eq!(snap_fail.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap_fail.families["claude"].reason_code, "proxy_or_tun_failed");

    // 6. Newer matched `VpnObservationUpdated` supersedes an older pre-recovery `proxy: "fail"`
    // `local_guard` snapshot instead of re-triggering a stale `proxy_or_tun_failed` lock.
    let mut recovered_obs = sup2.latest_vpn_observation().unwrap().clone();
    recovered_obs.sample_seq += 1;
    recovered_obs.epoch.change_generation += 1;
    recovered_obs.sample_started_at = start2 + 2.0;
    recovered_obs.observed_at = start2 + 2.0;
    recovered_obs.valid_until = start2 + 62.0;
    let snap_recovered = sup2
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: recovered_obs,
            observed_at: start2 + 2.0,
        })
        .unwrap();
    assert_ne!(
        snap_recovered.families["claude"].reason_code,
        "proxy_or_tun_failed"
    );
}

#[test]
fn initial_adoption_defers_near_expiry_vpn_lease_and_promotes_without_second_audit() {
    let (_tmp, store, cfg) = setup_store_with_vpn_expectation(|_, _| {});
    let enforcer = Arc::new(LocalTunnelEnforcer::new("enforcer-near-expiry"));
    let now = 1_800_000_000.0;
    enforcer.activate_interception(now).unwrap();
    let (tx, rx) = mpsc::channel();
    let mut supervisor = ChannelSupervisor::new_with_config(
        store.clone(),
        cfg.clone(),
        None,
        Some(enforcer.clone()),
        Some(tx.into()),
    )
    .unwrap();
    let desktop = Desktop {
        pid: 6100,
        start_seconds: 1000,
        start_microseconds: 1,
    };
    let token = BoundProcessToken::with_system_identity(6100, 501, 1000, 1, ProcessRole::DesktopMain)
        .with_audit_token([501, 501, 20, 501, 20, 6100, 0, 9]);

    // 1. Seed a normal 60s VPN observation and healthy local_guard before launch.
    let mut obs = sample_vpn_observation(now, 1);
    obs.valid_until = now + 60.0;
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs.clone(),
            observed_at: now,
        })
        .unwrap();
    let mut initial_eg = controlled_egress(&cfg, now + 45.0, "1.1.1.1", "US", Some(obs.epoch.clone()));
    initial_eg["policy_version"] = json!(supervisor.saved_policy_version());
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: initial_eg.clone(),
            local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
            observed_at: now + 45.0,
        })
        .unwrap();

    // 2. App launches when 15s (< 25s proactive threshold) remains on the VPN observation.
    let pending = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(desktop.clone(), true, "u501:1000:1".into())],
            processes: vec![token.clone()],
            observed_at: now + 45.0,
        })
        .unwrap();
    assert_eq!(pending.families["claude"].permit_state, ChannelPermitState::PendingVerification);
    assert_eq!(pending.families["claude"].reason_code, "initial_audit_pending");
    assert!(
        supervisor.needs_proactive_vpn_refresh(now + 45.0),
        "active audit with <25s VPN remaining must request proactive refresh"
    );
    let req = rx.recv_timeout(Duration::from_secs(1)).unwrap();

    // 3. Audit completes with only 30ms left before obs.valid_until (exact Build 444 race).
    let adopt_at = now + 59.97;
    seed_probe_receipts(&store, adopt_at, "US");
    let mut audit = fixture_audit_val(&store, adopt_at, "1.1.1.1", "US");
    audit["policy"] = json!(supervisor.saved_policy_version().policy_digest);
    let mut adopt_egress = controlled_egress(&cfg, adopt_at, "1.1.1.1", "US", Some(obs.epoch.clone()));
    adopt_egress["policy_version"] = json!(supervisor.saved_policy_version());
    let deferred = supervisor
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: req.request_id,
            family: req.family,
            session_id: req.session_id,
            policy_version: req.policy_version,
            requested_at: req.requested_at,
            completed_at: adopt_at,
            outcome: AsyncAuditOutcome::Succeeded {
                audit,
                egress: adopt_egress,
            },
        })
        .unwrap();
    assert_eq!(
        deferred.families["claude"].permit_state,
        ChannelPermitState::PendingVerification,
        "must stay fail-closed PendingVerification instead of issuing a 30ms Permitted that bounces into hard Revoked"
    );
    assert_eq!(deferred.families["claude"].reason_code, "vpn_refresh_pending");
    assert!(supervisor.needs_proactive_vpn_refresh(adopt_at));
    assert!(
        rx.try_recv().is_err(),
        "deferring for VPN refresh must not schedule a duplicate second audit"
    );

    // 4. Refreshed same-epoch VPN observation arrives 20ms later -> immediate Permitted!
    let mut refreshed_obs = sample_vpn_observation(now + 59.99, 1);
    refreshed_obs.sample_started_at = now + 59.98;
    refreshed_obs.observed_at = now + 59.99;
    refreshed_obs.valid_until = now + 119.99;
    refreshed_obs.sample_seq = 2;
    let promoted = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: refreshed_obs,
            observed_at: now + 59.99,
        })
        .unwrap();
    assert_eq!(promoted.families["claude"].permit_state, ChannelPermitState::Permitted);
    assert!(!supervisor.needs_proactive_vpn_refresh(now + 59.99));
    assert!(
        rx.try_recv().is_err(),
        "promotion after same-epoch VPN refresh must reuse verified adoption without a second audit"
    );

    // 5. Fail-closed verification: if a deferred adoption's VPN observation actually expires
    //    without refreshing, LeaseExpired revokes fail-closed as vpn_observation_stale.
    let (_tmp2, store2, cfg2) = setup_store_with_vpn_expectation(|_, _| {});
    let enf2 = Arc::new(LocalTunnelEnforcer::new("enforcer-near-expiry-stale"));
    enf2.activate_interception(now).unwrap();
    let (tx2, rx2) = mpsc::channel();
    let mut sup2 = ChannelSupervisor::new_with_config(
        store2.clone(),
        cfg2.clone(),
        None,
        Some(enf2),
        Some(tx2.into()),
    )
    .unwrap();
    sup2.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: obs.clone(),
        observed_at: now,
    })
    .unwrap();
    let mut eg2 = controlled_egress(&cfg2, now + 45.0, "1.1.1.1", "US", Some(obs.epoch.clone()));
    eg2["policy_version"] = json!(sup2.saved_policy_version());
    sup2.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: eg2,
        local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
        observed_at: now + 45.0,
    })
    .unwrap();
    sup2.handle_event(SupervisionEvent::ProcessInventoryUpdated {
        family: "claude".into(),
        desktops: vec![(desktop, true, "u501:1000:1".into())],
        processes: vec![token],
        observed_at: now + 45.0,
    })
    .unwrap();
    let req2 = rx2.recv_timeout(Duration::from_secs(1)).unwrap();
    seed_probe_receipts(&store2, adopt_at, "US");
    let mut audit2 = fixture_audit_val(&store2, adopt_at, "1.1.1.1", "US");
    audit2["policy"] = json!(sup2.saved_policy_version().policy_digest);
    let mut adopt_eg2 = controlled_egress(&cfg2, adopt_at, "1.1.1.1", "US", Some(obs.epoch));
    adopt_eg2["policy_version"] = json!(sup2.saved_policy_version());
    let deferred2 = sup2
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: req2.request_id,
            family: req2.family,
            session_id: req2.session_id,
            policy_version: req2.policy_version,
            requested_at: req2.requested_at,
            completed_at: adopt_at,
            outcome: AsyncAuditOutcome::Succeeded {
                audit: audit2,
                egress: adopt_eg2,
            },
        })
        .unwrap();
    assert_eq!(deferred2.families["claude"].reason_code, "vpn_refresh_pending");
    let expired = sup2
        .handle_event(SupervisionEvent::LeaseExpired {
            observed_at: now + 60.05,
            woke_from_sleep: false,
        })
        .unwrap();
    assert_eq!(expired.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(expired.families["claude"].reason_code, "vpn_observation_stale");
}

#[test]
fn policy_update_switching_vpn_source_mode_retires_previous_observer_boot_id() {
    use agent_watch_core::vpn_profile::{ManagedVpnConfig, VpnSourceMode};

    let now = 1_800_120_000.0;
    let (_tmp, store, mut cfg) = setup_store_with_vpn_expectation(|_, _| {});
    cfg.vpn_source_mode = Some(VpnSourceMode::Managed);
    cfg.managed_vpn = Some(ManagedVpnConfig {
        enabled: true,
        selected_node_id: None,
        selected_node_name: String::new(),
        ..Default::default()
    });
    store.atomic_json(&store.paths.config(), &cfg.value().unwrap()).unwrap();

    let enforcer = Arc::new(LocalTunnelEnforcer::new("enforcer-mode-switch"));
    enforcer.activate_interception(now).unwrap();
    let mut supervisor =
        ChannelSupervisor::new_with_config(store.clone(), cfg.clone(), None, Some(enforcer), None)
            .unwrap();

    // Managed mode observer publishes `managed-boot` with `managed_vpn_node_unselected`.
    let managed_err = agent_watch_runtime::managed_vpn::build_managed_error_observation(
        "managed_vpn_node_unselected",
        now,
        1,
        VpnEpoch::new("managed-boot-old", 1),
    );
    let snap_managed = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: managed_err,
            observed_at: now,
        })
        .unwrap();
    assert_eq!(snap_managed.families["claude"].permit_state, ChannelPermitState::Revoked);
    assert_eq!(snap_managed.families["claude"].reason_code, "vpn_observation_unknown");
    assert_eq!(
        snap_managed.families["claude"].vpn_match,
        Some(VpnMatch::Unknown {
            reasons: vec!["managed_vpn_node_unselected".into()]
        })
    );

    // Switching back to External mode via PolicyUpdated retires `managed-boot-old` so the
    // external observer stream (`vpn-obs-boot-1`) is accepted rather than dropped.
    cfg.vpn_source_mode = Some(VpnSourceMode::External);
    cfg.managed_vpn = Some(ManagedVpnConfig {
        enabled: false,
        ..Default::default()
    });
    store.atomic_json(&store.paths.config(), &cfg.value().unwrap()).unwrap();
    supervisor
        .handle_event(SupervisionEvent::PolicyUpdated {
            config: cfg,
            observed_at: now + 1.0,
        })
        .unwrap();

    let external_obs = sample_vpn_observation(now + 1.5, 1);
    let snap_external = supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: external_obs,
            observed_at: now + 1.5,
        })
        .unwrap();
    assert_eq!(
        snap_external.families["claude"].vpn_match,
        Some(VpnMatch::Matched),
        "external observer update after mode switch must replace stale managed error"
    );
    assert!(
        supervisor.latest_vpn_match().is_some_and(VpnMatch::is_matched),
        "external observer boot_id must be accepted after VPN source mode change"
    );
}

#[test]
fn external_desktop_is_unmanaged_by_default_and_adopted_when_opt_in_enabled() {
    let now = 1_800_130_000.0;
    let (_tmp, store, mut cfg) = setup_store_with_vpn_expectation(|_, _| {});
    // Default must remain opt-in disabled (`false`).
    assert!(!cfg.auto_adopt_desktop_for_family("claude"));
    assert!(!cfg.auto_adopt_desktop_for_family("openai"));

    cfg.set_policy_cell(
        "claude",
        "adopt_external",
        agent_watch_core::config::PolicyValue::Bool(true),
    );
    store.atomic_json(&store.paths.config(), &cfg.value().unwrap()).unwrap();

    let enforcer = Arc::new(LocalTunnelEnforcer::new("enforcer-auto-adopt"));
    enforcer.activate_interception(now).unwrap();
    let (tx, rx) = mpsc::channel();
    let mut supervisor =
        ChannelSupervisor::new_with_config(store.clone(), cfg.clone(), None, Some(enforcer), Some(tx.into()))
            .unwrap();

    let obs = sample_vpn_observation(now, 1);
    supervisor
        .handle_event(SupervisionEvent::VpnObservationUpdated {
            observation: obs.clone(),
            observed_at: now,
        })
        .unwrap();
    let mut eg = controlled_egress(&cfg, now, "1.1.1.1", "US", Some(obs.epoch));
    eg["policy_version"] = json!(supervisor.saved_policy_version());
    supervisor
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: eg,
            local_guard: json!({"proxy": "ok", "tun": "disabled", "context_id": "ctx-vpn"}),
            observed_at: now,
        })
        .unwrap();

    let desktop = Desktop {
        pid: 8810,
        start_seconds: 1000,
        start_microseconds: 1,
    };
    let token = BoundProcessToken::with_system_identity(8810, 501, 1000, 1, ProcessRole::DesktopMain)
        .with_audit_token([501, 501, 20, 501, 20, 8810, 0, 1]);
    // Even if `unmanaged_pids` isn't cleared externally, ChannelSupervisor treats adopted family members as active.
    supervisor.set_family_unmanaged_pids("claude", vec![8810], now);
    let snap = supervisor
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(desktop, true, "u501:1000:1".into())],
            processes: vec![token],
            observed_at: now,
        })
        .unwrap();
    assert_ne!(snap.families["claude"].reason_code, "unmanaged_existing_processes");
    assert_eq!(snap.families["claude"].reason_code, "initial_audit_pending");
    assert!(snap.families["claude"].unmanaged_member_pids.is_empty());
    assert_eq!(snap.families["claude"].active_member_pids, vec![8810]);
    assert!(rx.try_recv().is_ok(), "opted-in external desktop launch must trigger automatic supervision audit");
}

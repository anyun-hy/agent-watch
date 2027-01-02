//! Round 5 Final Convergence & End-to-End Behavioral Acceptance Contracts (`R85–R96`).
//!
//! Verifies real production entrypoints through to persisted disk state and kernel process outcomes:
//! - `R85` / `R93`: Non-panicking `VerifiedRuntimeAssembly` fault isolation + `ChannelSupervisor`
//!   actively driving `execute_scheduled_phase_plan` across `Runtime -> Anomaly -> Recover`;
//! - `R86` / `R90` / `R94`: Multi-instance independent account environment drift terminating &
//!   quarantining ONLY the drifted isolated CLI `B` child process while `Desktop A`, `CLI C`,
//!   `Web D` preserve `ChannelPermitState::Permitted`, plus `process_exit` fail-closed on corrupt
//!   managed session evidence;
//! - `R87` / `R91` / `R92` / `R95`: Granular partial revocation executing `Grant 2` end-to-end
//!   to disk after revoking `Grant 1`, dead-PID crash recovery takeover on `operations_ledger`,
//!   shared physical symlink directory locking, and `O_NOFOLLOW` descriptor-bound overwrite export;
//! - `R88` / `R96`: Zero-product-name `Config::default_for_new_install()` with empty
//!   `force_approved_cells`, unified missing-file `ConfigStore::load` / `query_policy_matrix` /
//!   `resolve_runtime_config` baseline, and 100×200 4-domain `ConfigStore` disk persistence roundtrip.

#[path = "support/conversation_requests.rs"]
mod conversation_requests;

use agent_watch_core::{
    agent_registry::{
        AgentAccountResourceSpec, AgentClientManifest, AgentManifest, AgentNetworkSpec, ClientRole,
        NativeCapability, AGENT_MANIFESTS,
    },
    channel::{BoundProcessToken, ChannelPermitState, PolicyVersion},
    config::{
        Config, PolicyCellPatch, PolicyEditCommitRequest, PolicyEditScope,
    },
    conversation_sync::{
        ConversationExportSourceExpectation, OneShotGrantState,
    },
    error::{CoreError, Result},
    microkernel_catalog::{
        CapabilityRequirement, CatalogRegistry, FeatureDeclaration, FeatureReceiptRequirement,
        FeatureSupportMode, LifecyclePhase, PolicyRowDeclaration, PolicyRowGroup, PolicyValue,
        PolicyValueDomain, FEATURE_DECLARATIONS, POLICY_ROW_DECLARATIONS, PRESET_DECLARATIONS,
    },
    processes::ProcessRole,
    scheduler::{
        ConcurrentClientSession, PhaseTaskStatus, ScheduledFeatureTask,
    },
    session::{self, Desktop},
    vpn::{
        ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnObservation,
    },
};
use agent_watch_runtime::{
    account_engine::{AccountAdapterRegistry, UnifiedSlotEngine},
    accounts::{chatgpt::Slot as ChatGptSlot, chatgpt_bundle},
    channel_enforcer::{ChannelEnforcer, LocalTunnelEnforcer},
    channel_supervisor::{AsyncAuditOutcome, ChannelSupervisor, SupervisionEvent},
    commands::{ObserverAction, Output, ReadCommand, ReadRunner},
    config_store::ConfigStore,
    conversation_sync::{self, ConversationAdapterRegistry},
    native,
    phase_executor::{
        FeaturePhaseHandler, FeatureTaskReceipt, PhaseExecutionContext, PhaseFactSet,
        PhaseHandlerRegistry, VerifiedRuntimeAssembly,
    },
    process_exit::{prepare_scoped_with_inspector, ExitScope},
    session_store::SessionStore,
    slot_passport_store,
    storage::{Paths, StateStore},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

struct FixtureHome(PathBuf);
impl FixtureHome {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("watch-r85-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }

    fn store(&self) -> StateStore {
        StateStore::new(Paths::new(&self.0).unwrap())
    }
}
impl Drop for FixtureHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EmptyObserverRunner;
impl ReadRunner for EmptyObserverRunner {
    fn run(&self, command: ReadCommand, input: &[u8], _: Duration, _: usize) -> Result<Output> {
        let now = native::now();
        let uid = agent_watch_system::effective_uid().max(1);
        let round_id = serde_json::from_slice::<Value>(input)
            .ok()
            .and_then(|v| v.get("round_id").cloned())
            .unwrap_or(Value::Null);
        let payload = match command {
            ReadCommand::Observer(ObserverAction::Inventory) => json!({
                "schema": 1, "status": "ok", "uid": uid, "started_at": now, "finished_at": now,
                "state": "ok", "truncated": false, "requested_count": 0,
                "processes": [], "unavailable": [], "exited": []
            }),
            ReadCommand::Observer(ObserverAction::Arguments) => json!({
                "schema": 1, "status": "ok", "uid": uid, "started_at": now, "finished_at": now,
                "round_id": round_id, "argument_prefixes": []
            }),
            ReadCommand::Observer(ObserverAction::Sockets) => json!({
                "schema": 1, "status": "ok", "uid": uid, "started_at": now, "finished_at": now,
                "round_id": round_id, "sockets": []
            }),
            ReadCommand::Observer(ObserverAction::Identities) => json!({
                "schema": 1, "status": "ok", "uid": uid, "started_at": now, "finished_at": now,
                "processes": [], "unavailable": []
            }),
            _ => json!({"status": "ok"}),
        };
        Ok(Output {
            status: 0,
            stdout: serde_json::to_vec(&payload).unwrap(),
            stderr: Vec::new(),
        })
    }
}

fn openai_fixture_payload(slot: &str) -> Value {
    let sub = format!("r85-uid-{}", slot.to_ascii_lowercase());
    let email = format!("{}@r85.test.invalid", slot.to_ascii_lowercase());
    let claims = json!({"sub": sub, "email": email, "exp": 4_102_444_800_u64});
    let jwt = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()));
    json!({
        "raw_auth_json": json!({
            "access_token": jwt,
            "id_token": jwt,
            "refresh_token": format!("refresh-{sub}")
        }).to_string()
    })
}

fn seed_codex_slot_conversations(
    store: &StateStore,
    slot: &str,
    archive_id: &str,
    ids: &[String],
) {
    let slot_enum = ChatGptSlot::parse(Some(slot)).unwrap();
    let ws_sessions = agent_watch_runtime::encrypted_vault::container_root(store)
        .join("codex-ws")
        .join(slot_enum.label().to_ascii_lowercase())
        .join("sessions");
    fs::create_dir_all(&ws_sessions).unwrap();
    for (idx, cid) in ids.iter().enumerate() {
        let line1 = json!({
            "type": "session_meta",
            "payload": {
                "id": cid,
                "timestamp": "2027-01-02T00:00:00Z",
                "cwd": "/tmp",
                "title": format!("Title {cid}"),
                "agent_watch_owner_archive_id": archive_id,
            }
        });
        let line2 = json!({
            "type": "response_item",
            "payload": {
                "id": format!("msg-{idx}"),
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": format!("Body for {cid}")}]
            }
        });
        fs::write(
            ws_sessions.join(format!("{cid}.jsonl")),
            format!("{line1}\n{line2}\n"),
        )
        .unwrap();
    }
}

// ---------------------------------------------------------------------------
// R85 + R93: Active Vertical Feature Execution Across Runtime -> Anomaly -> Recover
//            & Fault-Isolated Non-Panicking RuntimeAssembly
// ---------------------------------------------------------------------------

struct CustomRuntimeTelemetryHandler {
    runtime_calls: Arc<AtomicUsize>,
    anomaly_calls: Arc<AtomicUsize>,
    recover_calls: Arc<AtomicUsize>,
    fail_runtime: Arc<AtomicBool>,
    fail_recover: Arc<AtomicBool>,
}

impl FeaturePhaseHandler for CustomRuntimeTelemetryHandler {
    fn feature_id(&self) -> &'static str {
        "custom_vertical_guard"
    }

    fn execute_task(
        &self,
        _ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        match task.phase {
            LifecyclePhase::Runtime => {
                self.runtime_calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_runtime.load(Ordering::SeqCst) {
                    return Err(CoreError::new(
                        "custom_vertical_runtime_violation",
                        "Custom vertical feature detected runtime violation",
                    ));
                }
                let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
                r.service_receipts
                    .push("custom_vertical_runtime_receipt".into());
                Ok(r)
            }
            LifecyclePhase::Anomaly => {
                self.anomaly_calls.fetch_add(1, Ordering::SeqCst);
                let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Executed);
                r.service_receipts
                    .push("custom_vertical_anomaly_receipt".into());
                Ok(r)
            }
            LifecyclePhase::Recover => {
                self.recover_calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_recover.load(Ordering::SeqCst) {
                    return Err(CoreError::new(
                        "custom_vertical_recovery_blocked",
                        "Custom vertical feature refused recovery before remediation",
                    ));
                }
                let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
                r.service_receipts
                    .push("custom_vertical_recover_receipt".into());
                Ok(r)
            }
            _ => Ok(FeatureTaskReceipt::for_task(task, PhaseTaskStatus::NotApplicable)),
        }
    }
}

#[test]
fn r85_r93_supervisor_actively_drives_custom_vertical_feature_across_runtime_anomaly_recover_and_isolates_missing_handler() {
    static CUSTOM_RECEIPTS: &[FeatureReceiptRequirement] = &[
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Runtime,
            receipts: &["custom_vertical_runtime_receipt"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Anomaly,
            receipts: &["custom_vertical_anomaly_receipt"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Recover,
            receipts: &["custom_vertical_recover_receipt"],
        },
    ];
    let custom_feat = FeatureDeclaration {
        feature_id: "custom_vertical_guard",
        version: "1.0.0",
        title: "自定义纵轴运行期守卫",
        owner_service: "custom_guard_service",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Runtime,
            LifecyclePhase::Anomaly,
            LifecyclePhase::Recover,
        ],
        facts: &[],
        service_receipts: CUSTOM_RECEIPTS,
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["custom_guard_rule"],
        policy_ids: &[],
    };

    let mut features = FEATURE_DECLARATIONS.to_vec();
    features.push(custom_feat);
    let catalog = Arc::new(
        CatalogRegistry::assemble(
            AGENT_MANIFESTS.iter().map(|m| (*m).clone()).collect(),
            features,
            POLICY_ROW_DECLARATIONS.to_vec(),
            PRESET_DECLARATIONS.to_vec(),
        )
        .unwrap(),
    );

    // 1. Fault-isolation check: assembling WITHOUT registering `custom_vertical_guard` handler
    //    NEVER panics; records exact gap in `binding_health.missing_feature_handlers`!
    let partial_assembly = VerifiedRuntimeAssembly::assemble_isolated(
        catalog.clone(),
        AccountAdapterRegistry::production(),
        ConversationAdapterRegistry::production(),
        PhaseHandlerRegistry::production(),
        None,
    );
    assert!(!partial_assembly.binding_health.is_complete());
    assert!(partial_assembly
        .binding_health
        .missing_feature_handlers
        .contains("custom_vertical_guard"));

    // 2. Register `CustomRuntimeTelemetryHandler` and drive real `ChannelSupervisor::handle_event`
    let runtime_calls = Arc::new(AtomicUsize::new(0));
    let anomaly_calls = Arc::new(AtomicUsize::new(0));
    let recover_calls = Arc::new(AtomicUsize::new(0));
    let fail_runtime = Arc::new(AtomicBool::new(false));
    let fail_recover = Arc::new(AtomicBool::new(true));

    let mut handlers = PhaseHandlerRegistry::production();
    handlers
        .register_checked(Box::new(CustomRuntimeTelemetryHandler {
            runtime_calls: runtime_calls.clone(),
            anomaly_calls: anomaly_calls.clone(),
            recover_calls: recover_calls.clone(),
            fail_runtime: fail_runtime.clone(),
            fail_recover: fail_recover.clone(),
        }))
        .unwrap();
    let full_assembly = Arc::new(VerifiedRuntimeAssembly::assemble_isolated(
        catalog.clone(),
        AccountAdapterRegistry::production(),
        ConversationAdapterRegistry::production(),
        handlers,
        None,
    ));
    assert!(full_assembly.binding_health.is_complete());

    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    let now = 1_780_000_000.0;
    let mut cfg = Config::default_for_new_install_in(&catalog);
    cfg.enabled = true;
    cfg.guard_enabled = true;
    cfg.proxy_url = "http://127.0.0.1:7890".into();
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();

    let enforcer = Arc::new(LocalTunnelEnforcer::new("exec-r85"));
    enforcer.set_clock(move || now).unwrap();
    enforcer.set_local_proxy_ready(true, now).unwrap();
    enforcer.configure_seatbelt_backend(true, now).unwrap();

    let (audit_tx, _audit_rx) = std::sync::mpsc::channel();
    let mut sup = ChannelSupervisor::new_with_config(
        store.clone(),
        cfg.clone(),
        None,
        Some(enforcer as Arc<dyn ChannelEnforcer>),
        Some(audit_tx.into()),
    )
    .unwrap();
    sup.set_runtime_assembly(full_assembly);

    let vpn_epoch = VpnEpoch::new("vpn-boot-r85", 1);
    sup.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: VpnObservation {
            source: "tag".into(),
            source_instance: Some("pid:100:1:0".into()),
            source_revision: Some("sel:r85".into()),
            upstream_endpoint: Some("http://127.0.0.1:7890".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("global".into()),
            tun_enabled: ObservedField::Known(true),
            system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known("GLOBAL".into()),
            selected_node: ObservedField::Known("JP-01".into()),
            proxy_chain: ObservedField::Known(vec!["GLOBAL".into(), "JP-01".into()]),
            rules_digest: ObservedField::Unknown("not_sampled".into()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + 120.0,
            consistency: ObservationConsistency::BoundaryVerified,
            source_error: None,
            sample_seq: 1,
            epoch: vpn_epoch.clone(),
        },
        observed_at: now,
    })
    .unwrap();

    let claude_proc =
        BoundProcessToken::with_system_identity(4100, 501, 900, 1, ProcessRole::DesktopMain)
            .with_audit_token([501, 501, 20, 501, 20, 4100, 0, 11]);
    let claude_sess: session::Session = serde_json::from_value(json!({
        "schema": 1,
        "state": "active",
        "session_id": "sess-r85-claude",
        "baseline": {"ip": "106.154.12.10", "country": "JP", "observed_at": now, "source": "fixture"},
        "context_id": "ctx-jp-r85",
        "channel_processes_v1": [claude_proc.clone()],
    }))
    .unwrap();
    store
        .atomic_json(&store.paths.session_for("claude"), &json!(claude_sess))
        .unwrap();

    let pv: PolicyVersion = sup.saved_policy_version().clone();
    let controlled_egress = json!({
        "ip": "106.154.12.10",
        "country": "JP",
        "family": "claude",
        "upstream_endpoint": "http://127.0.0.1:7890",
        "policy_version": pv,
        "context_id": "ctx-jp-r85",
        "via_controlled_path": true,
        "observed_at": now,
        "backend": "pf_kernel",
        "vpn_epoch": vpn_epoch,
    });
    sup.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: json!({"families": {"claude": controlled_egress}}),
        local_guard: json!({"proxy": "ok", "tun": "ok", "context_id": "ctx-jp-r85"}),
        observed_at: now,
    })
    .unwrap();

    // Runtime phase passes and emits `custom_vertical_runtime_receipt`
    let snap_ok = sup
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(
                Desktop {
                    pid: 4100,
                    start_seconds: 900,
                    start_microseconds: 1,
                },
                true,
                "claude-1".into(),
            )],
            processes: vec![claude_proc.clone()],
            observed_at: now + 0.1,
        })
        .unwrap();
    assert_eq!(
        snap_ok.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );
    assert!(runtime_calls.load(Ordering::SeqCst) >= 1);
    let history_frame: Value =
        serde_json::from_slice(&fs::read(store.paths.watch().join("state/channel-monitor.json")).unwrap())
            .unwrap();
    let rt_receipts = history_frame["families"]["claude"]["runtime_execution"]["receipts"]
        .as_array()
        .unwrap();
    assert!(rt_receipts
        .iter()
        .any(|r| r.as_str() == Some("custom_vertical_runtime_receipt")));

    // Flip `fail_runtime = true` -> supervisor actively runs `CustomRuntimeTelemetryHandler`,
    // revokes Claude immediately with `custom_vertical_runtime_violation`, and runs `Anomaly` phase!
    fail_runtime.store(true, Ordering::SeqCst);
    let snap_revoked = sup
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: json!({"families": {"claude": controlled_egress}}),
            local_guard: json!({"proxy": "ok", "tun": "ok", "context_id": "ctx-jp-r85"}),
            observed_at: now + 1.0,
        })
        .unwrap();
    assert_eq!(
        snap_revoked.families["claude"].permit_state,
        ChannelPermitState::Revoked
    );
    assert_eq!(
        snap_revoked.families["claude"].reason_code,
        "custom_vertical_runtime_violation"
    );
    assert!(anomaly_calls.load(Ordering::SeqCst) >= 1);

    // Clear `fail_runtime`, trigger recovery audit request, and deliver `AsyncAuditCompleted`
    // while `fail_recover = true` -> recovery MUST stay `Revoked`!
    fail_runtime.store(false, Ordering::SeqCst);
    sup.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: json!({"families": {"claude": controlled_egress}}),
        local_guard: json!({"proxy": "ok", "tun": "ok", "context_id": "ctx-jp-r85"}),
        observed_at: now + 2.0,
    })
    .unwrap();

    let recovery_audit = json!({
        "ready": true,
        "launch_target": "claude-desktop",
        "purpose": "recovery",
        "policy": pv.policy_digest,
        "context_id": "ctx-jp-r85",
        "context_transition": {"state": "stable"},
        "observed_at": now + 2.5,
        "expires_at": now + 62.5,
        "rows": []
    });
    let recovery_egress = json!({
        "ip": "106.154.12.10",
        "country": "JP",
        "family": "claude",
        "upstream_endpoint": "http://127.0.0.1:7890",
        "policy_version": pv,
        "context_id": "ctx-jp-r85",
        "via_controlled_path": true,
        "observed_at": now + 2.5,
        "backend": "pf_kernel",
        "vpn_epoch": vpn_epoch,
    });
    let snap_blocked_rec = sup
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: 1,
            family: "claude".into(),
            session_id: Some("sess-r85-claude".into()),
            policy_version: pv.clone(),
            requested_at: now + 2.0,
            outcome: AsyncAuditOutcome::Succeeded {
                audit: recovery_audit.clone(),
                egress: recovery_egress.clone(),
            },
            completed_at: now + 2.5,
        })
        .unwrap();
    assert_eq!(
        snap_blocked_rec.families["claude"].permit_state,
        ChannelPermitState::Revoked
    );
    assert_eq!(recover_calls.load(Ordering::SeqCst), 1);

    // Now allow `CustomRuntimeTelemetryHandler` recovery (`fail_recover = false`), advance past retry backoff,
    // and deliver recovery audit -> channel recovers to `Permitted` and emits `custom_vertical_recover_receipt`!
    fail_recover.store(false, Ordering::SeqCst);
    sup.handle_event(SupervisionEvent::LeaseExpired {
        observed_at: now + 10.0,
        woke_from_sleep: false,
    })
    .unwrap();
    let recovery_audit_2 = json!({
        "ready": true,
        "launch_target": "claude-desktop",
        "purpose": "recovery",
        "policy": pv.policy_digest,
        "context_id": "ctx-jp-r85",
        "context_transition": {"state": "stable"},
        "observed_at": now + 10.5,
        "expires_at": now + 70.5,
        "rows": []
    });
    let recovery_egress_2 = json!({
        "ip": "106.154.12.10",
        "country": "JP",
        "family": "claude",
        "upstream_endpoint": "http://127.0.0.1:7890",
        "policy_version": pv,
        "context_id": "ctx-jp-r85",
        "via_controlled_path": true,
        "observed_at": now + 10.5,
        "backend": "pf_kernel",
        "vpn_epoch": vpn_epoch,
    });
    let snap_recovered = sup
        .handle_event(SupervisionEvent::AsyncAuditCompleted {
            request_id: 2,
            family: "claude".into(),
            session_id: Some("sess-r85-claude".into()),
            policy_version: pv,
            requested_at: now + 10.0,
            outcome: AsyncAuditOutcome::Succeeded {
                audit: recovery_audit_2,
                egress: recovery_egress_2,
            },
            completed_at: now + 10.5,
        })
        .unwrap();
    assert_eq!(
        snap_recovered.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );
    assert_eq!(recover_calls.load(Ordering::SeqCst), 2);
    let rec_frame: Value =
        serde_json::from_slice(&fs::read(store.paths.watch().join("state/channel-monitor.json")).unwrap())
            .unwrap();
    assert!(rec_frame["families"]["claude"]["recovery_execution"]["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str() == Some("custom_vertical_recover_receipt")));
}

// ---------------------------------------------------------------------------
// R86 + R90 + R94: Multi-Instance Independent Account Environment Protection
//                  (Real Child Process Terminated & Quarantined) + Scoped Exit Fail-Closed
// ---------------------------------------------------------------------------

#[test]
fn r86_r90_r94_isolated_cli_instance_drift_terminates_real_child_and_preserves_siblings_while_corrupt_managed_evidence_fails_closed() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    let now = 1_780_100_000.0;

    // Commit 4 Claude slots A, B, C, D and bind Slot B to dedicated exact_ip `198.51.100.99`
    // while A, C, D follow global `203.0.113.10`.
    let mut slot_arcs = BTreeMap::new();
    for slot in ["A", "B", "C", "D"] {
        let entry = UnifiedSlotEngine::record_slot_commit(
            &store,
            "claude",
            slot,
            Some(&format!("claude-uid-{slot}")),
            Some(&format!("{slot}@claude.invalid")),
            None,
            false,
        )
        .unwrap();
        slot_arcs.insert(slot.to_owned(), entry);
    }
    store
        .atomic_json(
            &store.paths.base().join("current-environment.json"),
            &json!({
                "observed_at": now,
                "egress_reference": {"ip": "198.51.100.99", "country": "JP"},
                "display_facts": {
                    "online": {"geo": {"ip": "198.51.100.99", "country": "JP", "city": "Osaka", "asn": "AS2516"}},
                    "local": {"timezone": "Asia/Tokyo"}
                }
            }),
        )
        .unwrap();
    let bind_b = slot_passport_store::bind_slot_passport(
        &store,
        "claude",
        "B",
        &json!({
            "ip_policy": "exact_ip",
            "expected_archive_id": slot_arcs["B"].archive_id,
            "expected_archive_revision": slot_arcs["B"].revision,
            "expected_environment_revision": 0,
        }),
    )
    .unwrap();
    let b_env_rev = bind_b["passport"]["environment_revision"].as_u64().unwrap();

    // Spawn two REAL child processes: one representing healthy CLI C, one representing drifted CLI B!
    let mut child_b = Command::new("/bin/sh")
        .args(["-c", "printf 1; sleep 30"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child_b.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
    let ident_b = agent_watch_system::inspect_process_identity(child_b.id()).unwrap();

    let mut child_c = Command::new("/bin/sh")
        .args(["-c", "printf 1; sleep 30"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child_c.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
    let ident_c = agent_watch_system::inspect_process_identity(child_c.id()).unwrap();

    let token_a =
        BoundProcessToken::with_system_identity(4500, ident_b.uid, 900, 1, ProcessRole::DesktopMain)
            .with_audit_token([501, 501, 20, 501, 20, 4500, 0, 1]);
    let token_b = BoundProcessToken::with_system_identity(
        ident_b.pid,
        ident_b.uid,
        ident_b.start_seconds,
        ident_b.start_microseconds,
        ProcessRole::Cli,
    )
    .with_audit_token(ident_b.audit_token);
    let token_c = BoundProcessToken::with_system_identity(
        ident_c.pid,
        ident_c.uid,
        ident_c.start_seconds,
        ident_c.start_microseconds,
        ProcessRole::Cli,
    )
    .with_audit_token(ident_c.audit_token);

    let instances = vec![
        ConcurrentClientSession {
            session_id: "sess-multi:desktop".into(),
            agent_id: "claude".into(),
            client_id: "desktop".into(),
            role: ClientRole::Desktop,
            slot_id: Some("A".into()),
            archive_id: Some(slot_arcs["A"].archive_id.clone()),
            environment_revision: None,
            data_domain: Some("claude_desktop_profile".into()),
            tunnel_id: "ctx-jp-shared".into(),
            pids: vec![4500],
        },
        ConcurrentClientSession {
            session_id: "iso-cli-b".into(),
            agent_id: "claude".into(),
            client_id: "cli".into(),
            role: ClientRole::Cli,
            slot_id: Some("B".into()),
            archive_id: Some(slot_arcs["B"].archive_id.clone()),
            environment_revision: Some(b_env_rev),
            data_domain: Some("claude_isolated_cli:B".into()),
            tunnel_id: "ctx-jp-shared".into(),
            pids: vec![ident_b.pid],
        },
        ConcurrentClientSession {
            session_id: "iso-cli-c".into(),
            agent_id: "claude".into(),
            client_id: "cli".into(),
            role: ClientRole::Cli,
            slot_id: Some("C".into()),
            archive_id: Some(slot_arcs["C"].archive_id.clone()),
            environment_revision: None,
            data_domain: Some("claude_isolated_cli:C".into()),
            tunnel_id: "ctx-jp-shared".into(),
            pids: vec![ident_c.pid],
        },
        ConcurrentClientSession {
            session_id: "iso-web-d".into(),
            agent_id: "claude".into(),
            client_id: "web".into(),
            role: ClientRole::Web,
            slot_id: Some("D".into()),
            archive_id: Some(slot_arcs["D"].archive_id.clone()),
            environment_revision: None,
            data_domain: Some("controlled_web_slot:claude:D".into()),
            tunnel_id: "ctx-jp-shared".into(),
            pids: vec![],
        },
    ];

    let multi_sess: session::Session = serde_json::from_value(json!({
        "schema": 1,
        "state": "active",
        "session_id": "sess-multi",
        "baseline": {"ip": "203.0.113.10", "country": "JP", "observed_at": now, "source": "fixture"},
        "context_id": "ctx-jp-shared",
        "bound_slot_id": "A",
        "bound_archive_id": slot_arcs["A"].archive_id,
        "bound_client_id": "desktop",
        "client_instances_v1": instances,
        "channel_processes_v1": [token_a.clone(), token_b.clone(), token_c.clone()],
    }))
    .unwrap();
    store
        .atomic_json(&store.paths.session_for("claude"), &json!(multi_sess))
        .unwrap();

    let mut cfg = Config::default_for_new_install();
    cfg.enabled = true;
    cfg.guard_enabled = true;
    cfg.proxy_url = "http://127.0.0.1:7890".into();
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();

    let enforcer = Arc::new(LocalTunnelEnforcer::new("exec-r86"));
    enforcer.set_clock(move || now).unwrap();
    enforcer.set_local_proxy_ready(true, now).unwrap();
    enforcer.configure_seatbelt_backend(true, now).unwrap();

    let mut sup = ChannelSupervisor::new_with_config(
        store.clone(),
        cfg,
        None,
        Some(enforcer as Arc<dyn ChannelEnforcer>),
        None,
    )
    .unwrap();
    let vpn_epoch = VpnEpoch::new("vpn-boot-r86", 1);
    sup.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: VpnObservation {
            source: "tag".into(),
            source_instance: Some("pid:100:1:0".into()),
            source_revision: Some("sel:r86".into()),
            upstream_endpoint: Some("http://127.0.0.1:7890".into()),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known("global".into()),
            tun_enabled: ObservedField::Known(true),
            system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Known("GLOBAL".into()),
            selected_node: ObservedField::Known("JP-01".into()),
            proxy_chain: ObservedField::Known(vec!["GLOBAL".into(), "JP-01".into()]),
            rules_digest: ObservedField::Unknown("not_sampled".into()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + 120.0,
            consistency: ObservationConsistency::BoundaryVerified,
            source_error: None,
            sample_seq: 1,
            epoch: vpn_epoch.clone(),
        },
        observed_at: now,
    })
    .unwrap();

    let pv = sup.saved_policy_version().clone();
    sup.handle_event(SupervisionEvent::ProcessInventoryUpdated {
        family: "claude".into(),
        desktops: vec![(
            Desktop {
                pid: 4500,
                start_seconds: 900,
                start_microseconds: 1,
            },
            true,
            "claude-a".into(),
        )],
        processes: vec![token_a, token_b, token_c],
        observed_at: now + 0.1,
    })
    .unwrap();

    // Deliver controlled egress `203.0.113.10` (matches A/C/D, violates B's dedicated `198.51.100.99`!)
    let snap = sup
        .handle_event(SupervisionEvent::EnvironmentUpdated {
            egress: json!({
                "families": {
                    "claude": {
                        "ip": "203.0.113.10",
                        "country": "JP",
                        "city": "Tokyo",
                        "asn": "AS2516",
                        "family": "claude",
                        "upstream_endpoint": "http://127.0.0.1:7890",
                        "policy_version": pv,
                        "context_id": "ctx-jp-shared",
                        "via_controlled_path": true,
                        "observed_at": now + 0.2,
                        "backend": "pf_kernel",
                        "vpn_epoch": vpn_epoch,
                    }
                }
            }),
            local_guard: json!({"proxy": "ok", "tun": "ok", "context_id": "ctx-jp-shared"}),
            observed_at: now + 0.2,
        })
        .unwrap();

    // 1. Desktop A, CLI C, Web D keep `ChannelPermitState::Permitted`!
    assert_eq!(
        snap.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );
    // 2. Drifted CLI B child process was actually terminated by kernel signal, while CLI C is still alive!
    assert!(
        agent_watch_system::bound_lifetime_exited(&ident_b),
        "Drifted isolated CLI B child process must be terminated"
    );
    let _ = child_b.wait();
    assert!(
        !agent_watch_system::bound_lifetime_exited(&ident_c),
        "Healthy sibling CLI C child process must remain untouched"
    );
    let _ = child_c.kill();
    let _ = child_c.wait();

    // 3. `SessionStore` quarantined `iso-cli-b` and preserved `sess-multi:desktop`, `iso-cli-c`, `iso-web-d`!
    let updated_sess = SessionStore::for_family(store.clone(), "claude")
        .load(now + 0.3)
        .unwrap()
        .unwrap();
    let remaining_instances: Vec<ConcurrentClientSession> = serde_json::from_value(
        updated_sess.extra["client_instances_v1"].clone(),
    )
    .unwrap();
    let remaining_ids: Vec<&str> = remaining_instances
        .iter()
        .map(|i| i.session_id.as_str())
        .collect();
    assert_eq!(
        remaining_ids,
        vec!["sess-multi:desktop", "iso-cli-c", "iso-web-d"]
    );
    let frame: Value =
        serde_json::from_slice(&fs::read(store.paths.watch().join("state/channel-monitor.json")).unwrap())
            .unwrap();
    assert_eq!(
        frame["families"]["claude"]["isolated_instance_dispositions"][0]["instance_id"],
        "iso-cli-b"
    );
    assert_eq!(
        frame["families"]["claude"]["isolated_instance_dispositions"][0]["quarantined"],
        true
    );

    // 4. R90: Unknown agent is rejected with `unknown_agent` (zero fallback to `"claude"`), and
    //    corrupt `SessionStore` JSON fails closed with `managed_session_evidence_unreadable` under `ExitScope::UnmanagedOnly`!
    let err_unknown = prepare_scoped_with_inspector(
        &EmptyObserverRunner,
        &store.paths,
        "nonexistent_agent",
        false,
        ExitScope::EntireFamily,
        None,
        |_| None,
    )
    .unwrap_err();
    assert_eq!(err_unknown.code, "unknown_agent");

    fs::write(store.paths.session_for("claude"), b"{corrupt_session_json").unwrap();
    let err_corrupt = prepare_scoped_with_inspector(
        &EmptyObserverRunner,
        &store.paths,
        "claude",
        false,
        ExitScope::UnmanagedOnly { client_id: None },
        None,
        |_| None,
    )
    .unwrap_err();
    assert_eq!(err_corrupt.code, "managed_session_evidence_unreadable");
}

// ---------------------------------------------------------------------------
// R87 + R91 + R92 + R95: Partial Revoke Executes Grant 2 End-to-End, Dead-PID Crash
//                        Takeover (30/100 -> 100/100), Physical Symlink Lock, & O_NOFOLLOW fd Overwrite
// ---------------------------------------------------------------------------

#[test]
fn r91_crashed_child_sync_worker() {
    let Some(home_dir) = std::env::var_os("WATCH_R91_CRASH_HOME") else {
        return;
    };
    let store = StateStore::new(Paths::new(&PathBuf::from(home_dir)).unwrap());
    let ids: Vec<String> = (0..100).map(|i| format!("crashed-conv-{i:03}")).collect();
    let exp = conversation_requests::identity(&store, "chatgpt", "A", "B").unwrap();
    let _ = conversation_sync::execute_cross_account_sync_with_item_observer(
        &store,
        "chatgpt",
        "r91-op-100",
        "A",
        "B",
        &ids,
        false,
        None,
        &exp,
        |item_idx, _| {
            if item_idx == 30 {
                // Hard process exit right after committing items 0..30 while `InProgress` + owner PID remain on disk!
                std::process::exit(137);
            }
            Ok(())
        },
    );
}

#[test]
fn r87_r91_r92_r95_partial_revoke_executes_surviving_grant_crashed_ledger_resumes_to_completion_and_fd_overwrite_defeats_path_swap() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    for slot in ["A", "B"] {
        UnifiedSlotEngine::save_slot_via_adapter(
            &store,
            &EmptyObserverRunner,
            "chatgpt",
            Some(slot),
            Some(&openai_fixture_payload(slot)),
        )
        .unwrap();
    }
    let arc_a = UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&store, "chatgpt", "A")
        .unwrap()
        .unwrap();
    let arc_b = UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&store, "chatgpt", "B")
        .unwrap()
        .unwrap();

    let cfg_store = ConfigStore {
        storage: store.clone(),
    };
    let cfg0 = cfg_store.load().unwrap();
    cfg_store
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: CatalogRegistry::production().catalog_revision().to_owned(),
            expected_revision: cfg0.effective_revision(),
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: "chatgpt".into(),
                    policy_id: "conversation_sync".into(),
                    value: PolicyValue::Bool(true),
                }],
            },
            confirmed_force_cells: vec![],
        })
        .unwrap();

    let mut all_ids = vec!["grant-conv-1".to_owned(), "grant-conv-2".to_owned()];
    for i in 0..100 {
        all_ids.push(format!("crashed-conv-{i:03}"));
    }
    seed_codex_slot_conversations(&store, "A", &arc_a.archive_id, &all_ids);

    // 1. R87: Save persistent authorization for `grant-conv-1` & `grant-conv-2`, mint Grant 1 and Grant 2,
    //    partially revoke `grant-conv-1`, and ACTUALLY EXECUTE Grant 2 end-to-end!
    conversation_requests::save_sync_authorization(
        &store,
        "chatgpt",
        "A",
        "B",
        true,
        true,
        false,
        &all_ids,
        &[],
        Some(0),
    )
    .unwrap();

    let exp_before = conversation_requests::identity(&store, "chatgpt", "A", "B").unwrap();
    // Verify `slot_data_domain` is now a real canonical physical directory path (R91)!
    assert!(
        exp_before.target_data_domain.starts_with('/'),
        "slot_data_domain must return canonical physical workspace path: {}",
        exp_before.target_data_domain
    );

    let p1 = conversation_sync::preview_one_shot_sync_grant(
        &store,
        "chatgpt",
        "r87-exec-g1",
        "A",
        "B",
        &["grant-conv-1".into()],
        false,
        Some(&exp_before),
    )
    .unwrap();
    let p2 = conversation_sync::preview_one_shot_sync_grant(
        &store,
        "chatgpt",
        "r87-exec-g2",
        "A",
        "B",
        &["grant-conv-2".into()],
        false,
        Some(&exp_before),
    )
    .unwrap();
    let gid1 = p1["one_shot_grant_id"].as_str().unwrap().to_owned();
    let gid2 = p2["one_shot_grant_id"].as_str().unwrap().to_owned();

    // Partially revoke ONLY `grant-conv-1` (which bumps `rel.revision` from 1 -> 2 and `conversation_revisions["grant-conv-1"]`,
    // while keeping `direction_epoch == 0` and `conversation_revisions["grant-conv-2"]` unchanged!)
    conversation_sync::revoke_sync_authorization_with_identity(
        &store,
        "chatgpt",
        "A",
        "B",
        &["grant-conv-1".into()],
        Some(exp_before.expected_relation_revision),
        Some(&exp_before),
    )
    .unwrap();

    // Executing Grant 1 MUST fail
    let g1_err = conversation_sync::execute_one_shot_sync_with_grant(
        &store,
        "chatgpt",
        "r87-exec-g1",
        "A",
        "B",
        &["grant-conv-1".into()],
        false,
        &gid1,
        Some(&exp_before),
    )
    .unwrap_err();
    assert_eq!(g1_err.code, "one_shot_grant_already_consumed");

    // Executing Grant 2 MUST SUCCEED end-to-end (even using `exp_before` captured prior to partial revoke of Conv 1!)
    // and write `grant-conv-2` into Slot B's workspace on disk!
    let g2_ok = conversation_sync::execute_one_shot_sync_with_grant(
        &store,
        "chatgpt",
        "r87-exec-g2",
        "A",
        "B",
        &["grant-conv-2".into()],
        false,
        &gid2,
        Some(&exp_before),
    )
    .unwrap();
    assert_eq!(g2_ok["status"], "ok");
    assert_eq!(g2_ok["created_count"], 1);
    let doc_after_g2 = conversation_sync::load_sync_doc(&store, "chatgpt").unwrap();
    assert_eq!(
        doc_after_g2.one_shot_grants[&gid2].state,
        OneShotGrantState::Completed
    );
    let b_list_after_g2 = conversation_sync::list_slot_conversations(&store, "chatgpt", "B").unwrap();
    assert_eq!(b_list_after_g2["conversations"].as_array().unwrap().len(), 1);
    assert_eq!(
        b_list_after_g2["conversations"][0]["title"],
        "Title grant-conv-2"
    );

    // 2. R91: Subprocess crashes (`exit(137)`) after 30/100 conversations leaving `InProgress` + dead PID;
    //    replaying the same `operation_id` detects the dead owner PID, resumes items 30..100, and converges to 100/100!
    let crash_status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "r91_crashed_child_sync_worker", "--nocapture"])
        .env("WATCH_R91_CRASH_HOME", &home.0)
        .status()
        .unwrap();
    assert_eq!(crash_status.code(), Some(137));

    let doc_mid_crash = conversation_sync::load_sync_doc(&store, "chatgpt").unwrap();
    let mid_entry = &doc_mid_crash.operations_ledger["r91-op-100"];
    assert_eq!(
        mid_entry.status,
        agent_watch_core::conversation_sync::SyncOperationLedgerStatus::InProgress
    );
    assert_eq!(mid_entry.completed_conversation_ids.len(), 30);
    assert!(mid_entry.owner_pid.is_some());

    let crash_ids: Vec<String> = (0..100).map(|i| format!("crashed-conv-{i:03}")).collect();
    let exp_resume = conversation_requests::identity(&store, "chatgpt", "A", "B").unwrap();
    let resumed = conversation_sync::execute_cross_account_sync_with_identity(
        &store,
        "chatgpt",
        "r91-op-100",
        "A",
        "B",
        &crash_ids,
        false,
        Some(&exp_resume),
    )
    .unwrap();
    assert_eq!(resumed["status"], "ok");
    assert_eq!(resumed["completed_count"], 100);
    assert_eq!(resumed["created_count"], 100);

    // Total conversations in Slot B = 1 (`grant-conv-2`) + 100 (`crashed-conv-000..099`) = 101 (zero duplicates!)
    let b_list_final = conversation_sync::list_slot_conversations(&store, "chatgpt", "B").unwrap();
    assert_eq!(b_list_final["conversations"].as_array().unwrap().len(), 101);
    let _ = arc_b;

    // Live-owner check: if `owner_pid` is OUR live process, replay returns `"status": "in_progress"`!
    {
        let mut d = conversation_sync::load_sync_doc(&store, "chatgpt").unwrap();
        let me = agent_watch_system::inspect_process_identity(std::process::id()).unwrap();
        d.operations_ledger.insert(
            "r91-live-op".into(),
            agent_watch_core::conversation_sync::SyncOperationLedgerEntry {
                fingerprint: format!(
                    "chatgpt:{}->{}:auto=false:grant=-:{}",
                    arc_a.archive_id,
                    UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&store, "chatgpt", "B")
                        .unwrap()
                        .unwrap()
                        .archive_id,
                    {
                        let a_list = conversation_sync::list_slot_conversations(&store, "chatgpt", "A").unwrap();
                        let digest = a_list["conversations"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|c| c["conversation_id"] == "grant-conv-2")
                            .unwrap()["record_digest"]
                            .as_str()
                            .unwrap()
                            .to_owned();
                        format!("grant-conv-2:{digest}")
                    }
                ),
                status: agent_watch_core::conversation_sync::SyncOperationLedgerStatus::InProgress,
                completed_conversation_ids: Default::default(),
                created_count: 0,
                appended_count: 0,
                forked_count: 0,
                unchanged_count: 0,
                cancelled_count: 0,
                failed_count: 0,
                pending_verification_count: 0,
                cancellation_code: None,
                owner_pid: Some(me.pid),
                owner_start_seconds: Some(me.start_seconds),
                owner_start_microseconds: Some(me.start_microseconds),
                updated_at_ms: 1,
            },
        );
        agent_watch_runtime::encrypted_vault::write_blob_json(
            &store,
            "agent:chatgpt:conversation-sync-v1",
            &d,
        )
        .unwrap();
    }
    let live_replay = conversation_sync::execute_cross_account_sync_with_identity(
        &store,
        "chatgpt",
        "r91-live-op",
        "A",
        "B",
        &["grant-conv-2".into()],
        false,
        Some(&exp_resume),
    )
    .unwrap();
    assert_eq!(live_replay["status"], "in_progress");

    // 3. R91 symlink alias physical lock equivalence: two symlink paths pointing to the same physical directory
    //    hash to the EXACT SAME `cs-tgt-<sha256>` lock name!
    let real_ws = home.0.join("real-shared-ws");
    let alias_ws = home.0.join("alias-shared-ws");
    fs::create_dir_all(&real_ws).unwrap();
    std::os::unix::fs::symlink(&real_ws, &alias_ws).unwrap();
    assert_eq!(
        conversation_sync::sync_target_domain_lock_name("chatgpt", &real_ws.to_string_lossy()),
        conversation_sync::sync_target_domain_lock_name("chatgpt", &alias_ws.to_string_lossy())
    );

    // 4. R92: `O_NOFOLLOW` open-fd in-place overwrite export rejects replaced file and never touches
    //    an unlinked/swapped bystander file!
    let export_dest = home.0.join("r92-export.json");
    fs::write(&export_dest, b"{\"initial\":true}\n").unwrap();
    let captured_target = conversation_requests::probe_overwrite_target_identity(&export_dest).unwrap();

    // Replace `export_dest` with a brand-new inode containing precious bystander data BEFORE export runs
    fs::remove_file(&export_dest).unwrap();
    fs::write(&export_dest, b"{\"precious_bystander\":123}\n").unwrap();

    let a_listed = conversation_sync::list_slot_conversations(&store, "chatgpt", "A").unwrap();
    let conv2_digest = a_listed["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["conversation_id"] == "grant-conv-2")
        .unwrap()["record_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let stale_overwrite_err = conversation_sync::export_conversations_to_file_with_expectation(
        &store,
        "chatgpt",
        "A",
        &["grant-conv-2".into()],
        &export_dest,
        Some(&ConversationExportSourceExpectation {
            source_archive_id: arc_a.archive_id.clone(),
            source_archive_revision: arc_a.revision,
            source_data_domain: a_listed["data_domain"].as_str().unwrap().to_owned(),
            expected_record_digests: BTreeMap::from([("grant-conv-2".into(), conv2_digest.clone())]),
            allow_overwrite: true,
            overwrite_target_identity: Some(captured_target),
        }),
    )
    .unwrap_err();
    assert_eq!(stale_overwrite_err.code, "export_overwrite_target_changed");
    assert_eq!(
        fs::read(&export_dest).unwrap(),
        b"{\"precious_bystander\":123}\n"
    );

    // Re-capture exact identity of `export_dest` and overwrite in-place via open `fd` -> same inode preserved!
    let fresh_target = conversation_requests::probe_overwrite_target_identity(&export_dest).unwrap();
    let ok_overwrite = conversation_sync::export_conversations_to_file_with_expectation(
        &store,
        "chatgpt",
        "A",
        &["grant-conv-2".into()],
        &export_dest,
        Some(&ConversationExportSourceExpectation {
            source_archive_id: arc_a.archive_id,
            source_archive_revision: arc_a.revision,
            source_data_domain: a_listed["data_domain"].as_str().unwrap().to_owned(),
            expected_record_digests: BTreeMap::from([("grant-conv-2".into(), conv2_digest)]),
            allow_overwrite: true,
            overwrite_target_identity: Some(fresh_target.clone()),
        }),
    )
    .unwrap();
    assert_eq!(ok_overwrite["status"], "ok");
    let after_target = conversation_requests::probe_overwrite_target_identity(&export_dest).unwrap();
    assert_eq!(
        after_target.ino, fresh_target.ino,
        "R92 in-place fd overwrite must write directly to the verified open inode without path rename"
    );
}

// ---------------------------------------------------------------------------
// R88 + R96: Zero-Product-Name New-Install Baseline, Unified Missing-File Baseline,
//            & 100×200 4-Domain Disk Persistence Roundtrip
// ---------------------------------------------------------------------------

#[test]
fn r88_r96_unified_missing_config_baseline_zero_product_name_coupling_and_100x200_disk_roundtrip() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    assert!(!store.paths.config().exists());

    // 1. Missing `config.json`: `ConfigStore::load`, `query_policy_matrix`, `resolve_runtime_config`,
    //    and `ChannelSupervisor::new` ALL agree on the exact same read-only Schema-4 baseline without writing to disk!
    let cfg_store = ConfigStore {
        storage: store.clone(),
    };
    let loaded = cfg_store.load().unwrap();
    let matrix = cfg_store.query_policy_matrix(None, None).unwrap();
    let runtime_state = cfg_store.resolve_runtime_config_state(Some(
        agent_watch_core::channel::NetworkBackendKind::PfKernel,
    ));
    let resolved = loaded
        .resolve_effective_client_policy(CatalogRegistry::production(), "claude", "desktop")
        .unwrap();
    let sup = ChannelSupervisor::new(store.clone(), None, None).unwrap();

    assert!(!store.paths.config().exists(), "Read-only loads must not silently create config.json");
    assert_eq!(loaded.schema, 4);
    assert_eq!(runtime_state.config, loaded);
    assert!(!runtime_state.legacy_migration_required);
    assert!(loaded.force_approved_cells.is_empty());
    assert_eq!(matrix.schema, 4);
    assert!(matrix.matrix_authoritative);
    assert_eq!(
        sup.saved_policy_version(),
        &ChannelSupervisor::compute_policy_version(&loaded).unwrap()
    );
    for (_, cell) in &matrix.cells["claude"] {
        assert!(!cell.force_confirmed);
    }
    assert_eq!(
        resolved.cells.get("risk_action.ip"),
        Some(&PolicyValue::Text("close".into()))
    );

    // 2. Registering a brand-new 4th Agent with identical capabilities to Claude receives the EXACT SAME
    //    `default_for_new_install_in` policy cells as Claude (proving zero product-name branching)!
    static CLONE_CLIENTS: &[AgentClientManifest] = &[
        AgentClientManifest {
            client_id: "desktop",
            aliases: &[],
            role: ClientRole::Desktop,
            role_label: "Nova Desktop",
            launch_target: None,
            provider: None,
            bundle_id: Some("com.nova.desktop"),
            cli_name: None,
            shared_data_domain: Some("nova_shared"),
            services: &["nova_api"],
            web_origin: None,
            capabilities: &[
                NativeCapability::ProcessIdentity,
                NativeCapability::SupervisedProcessTermination,
                NativeCapability::VersionProbe,
                NativeCapability::ClientLanguageFact,
                NativeCapability::AccountLiveObserve,
                NativeCapability::AccountArchiveReadWrite,
                NativeCapability::ExternalToolCoexistence,
            ],
        },
        AgentClientManifest {
            client_id: "cli",
            aliases: &[],
            role: ClientRole::Cli,
            role_label: "Nova CLI",
            launch_target: None,
            provider: None,
            bundle_id: None,
            cli_name: Some("nova"),
            shared_data_domain: Some("nova_cli_slot"),
            services: &["nova_api"],
            web_origin: None,
            capabilities: &[
                NativeCapability::ProcessIdentity,
                NativeCapability::SupervisedProcessTermination,
                NativeCapability::VersionProbe,
                NativeCapability::ClientLanguageFact,
                NativeCapability::AccountLiveObserve,
                NativeCapability::AccountArchiveReadWrite,
                NativeCapability::IsolatedConcurrentCli,
                NativeCapability::CliOnlyAuthReset,
                NativeCapability::ExternalToolCoexistence,
                NativeCapability::ConversationListExport,
                NativeCapability::ConversationImportView,
                NativeCapability::ConversationImportContinue,
            ],
        },
    ];
    let nova_manifest = AgentManifest {
        id: "nova_agent",
        display_name: "Nova Agent",
        icon_key: "nova",
        aliases: &[],
        providers: &[],
        clients: CLONE_CLIENTS,
        account_spec: Some(AgentAccountResourceSpec {
            webcache_ns: "nova",
            runtime_cache_ns: "nova",
            fingerprint_badge_label: "nova-fp",
            extra_managed_rel_roots: &[],
        }),
        network: AgentNetworkSpec {
            rule_domains: &[],
            probe_services: &[],
        },
        legacy_compat: None,
    };
    let mut agents = AGENT_MANIFESTS.iter().map(|m| (*m).clone()).collect::<Vec<_>>();
    agents.push(nova_manifest);
    let ext_cat = CatalogRegistry::assemble(
        agents,
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    let fresh_ext = Config::default_for_new_install_in(&ext_cat);
    assert_eq!(
        fresh_ext.policy_cells["nova_agent"],
        fresh_ext.policy_cells["claude"],
        "Capability-identical new Agent must receive identical default cells without product-name branches"
    );

    // 3. R96 / T42: 100 Agents × 200 Policies (Boolean, Enum, IntRange, BoundedText) persisted to disk via `ConfigStore`
    //    and reloaded cleanly with 100% cell parity!
    static ENUM_OPTS: &[&str] = &["alpha", "beta", "gamma"];
    static SCALE_CLIENTS: &[AgentClientManifest] = &[AgentClientManifest {
        client_id: "cli",
        aliases: &[],
        role: ClientRole::Cli,
        role_label: "Scale CLI",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: Some("scale"),
        shared_data_domain: None,
        services: &[],
        web_origin: None,
        capabilities: &[NativeCapability::ProcessIdentity],
    }];

    let mut scale_agents = Vec::with_capacity(100);
    for a in 0..100 {
        let aid: &'static str = Box::leak(format!("scale_ag_{a:03}").into_boxed_str());
        let name: &'static str = Box::leak(format!("Scale Agent {a:03}").into_boxed_str());
        scale_agents.push(AgentManifest {
            id: aid,
            display_name: name,
            icon_key: "terminal",
            aliases: &[],
            providers: &[],
            clients: SCALE_CLIENTS,
            account_spec: None,
            network: AgentNetworkSpec {
                rule_domains: &[],
                probe_services: &[],
            },
            legacy_compat: None,
        });
    }

    let mut scale_policies = Vec::with_capacity(200);
    let mut scale_policy_ids: Vec<&'static str> = Vec::with_capacity(200);
    for p in 0..200 {
        let pid: &'static str = Box::leak(format!("scale_pol_{p:03}").into_boxed_str());
        let title: &'static str = Box::leak(format!("Scale Policy {p:03}").into_boxed_str());
        scale_policy_ids.push(pid);
        let (domain, fallback) = match p % 4 {
            0 => (PolicyValueDomain::Boolean, PolicyValue::Bool(false)),
            1 => (
                PolicyValueDomain::Enum(ENUM_OPTS),
                PolicyValue::Text("alpha".into()),
            ),
            2 => (
                PolicyValueDomain::IntRange { min: 1, max: 500 },
                PolicyValue::Int(10),
            ),
            _ => (
                PolicyValueDomain::BoundedText { max_len: 64 },
                PolicyValue::Text("default".into()),
            ),
        };
        scale_policies.push(PolicyRowDeclaration {
            policy_id: pid,
            feature_id: "scale_feature",
            legacy_flag_suffix: None,
            risk_criterion_id: None,
            group: PolicyRowGroup::NetworkGate,
            title,
            detail: "Scale test policy",
            symbol: "gear",
            domain,
            unset_effective_fallback: fallback,
            requirement: CapabilityRequirement::ANY_CLIENT,
            depends_on_policies: &[],
            conflicts_with_policies: &[],
            confirm_required_values: &[],
        });
    }
    let leaked_pids: &'static [&'static str] = Box::leak(scale_policy_ids.into_boxed_slice());
    let scale_features = vec![FeatureDeclaration {
        feature_id: "scale_feature",
        version: "1.0.0",
        title: "Scale Feature",
        owner_service: "scale_service",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Configure],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &[],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: leaked_pids,
    }];
    let scale_cat = CatalogRegistry::assemble(
        scale_agents,
        scale_features,
        scale_policies,
        Vec::new(),
    )
    .unwrap();

    let mut patches = Vec::with_capacity(20_000);
    for a in 0..100 {
        let aid = format!("scale_ag_{a:03}");
        for p in 0..200 {
            let pid = format!("scale_pol_{p:03}");
            let val = match p % 4 {
                0 => PolicyValue::Bool((a + p) % 2 == 0),
                1 => PolicyValue::Text(ENUM_OPTS[(a + p) % 3].to_owned()),
                2 => PolicyValue::Int(((a * 3 + p) % 500 + 1) as i64),
                _ => PolicyValue::Text(format!("v-{a:03}-{p:03}")),
            };
            patches.push(PolicyCellPatch {
                agent_id: aid.clone(),
                policy_id: pid,
                value: val,
            });
        }
    }

    let (saved_scale_cfg, receipt) = cfg_store
        .apply_policy_changes_in(
            &scale_cat,
            &PolicyEditCommitRequest {
                expected_catalog_revision: scale_cat.catalog_revision().to_owned(),
                expected_revision: loaded.effective_revision(),
                expected_proposal_digest: None,
                scope: PolicyEditScope::Cells { patches },
                confirmed_force_cells: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(receipt.applied_changes.len(), 20_000);
    assert!(store.paths.config().is_file());

    let reloaded_disk = cfg_store.load().unwrap();
    assert_eq!(reloaded_disk.policy_cells.len(), 100);
    assert_eq!(reloaded_disk.policy_cells["scale_ag_042"].len(), 200);
    assert_eq!(reloaded_disk.policy_cells, saved_scale_cfg.policy_cells);
    let projected_100x200 = cfg_store
        .query_policy_matrix_in(&scale_cat, None, None)
        .unwrap();
    assert_eq!(projected_100x200.agents.len(), 100);
    assert_eq!(projected_100x200.policies.len(), 200);
    assert_eq!(
        projected_100x200.cells["scale_ag_077"]["scale_pol_199"].effective_value,
        Some(PolicyValue::Text("v-077-199".into()))
    );
}

// ---------------------------------------------------------------------------
// R74 + R94: Three Production Native Switch Adapters (`claude`, `chatgpt`, `antigravity`)
//            Per-Stage Fault Injection, Recovery Readback, & `account_recovery_readback` Gate
// ---------------------------------------------------------------------------

struct R94ClaudeSwitchOs {
    running: bool,
    fail_checkpoint: Option<String>,
    launch_response: std::result::Result<Value, CoreError>,
    launch_calls: Arc<AtomicUsize>,
}

impl agent_watch_runtime::accounts::AccountOs for R94ClaudeSwitchOs {
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(Some("1.2.3".into()))
    }
    fn quit_claude(&mut self) -> Result<()> {
        self.running = false;
        Ok(())
    }
    fn claude_running(&mut self) -> Result<bool> {
        Ok(self.running)
    }
    fn launch_claude(&mut self) -> Result<()> {
        self.launch_claude_with_receipt().map(|_| ())
    }
    fn launch_claude_with_receipt(&mut self) -> Result<Value> {
        self.launch_calls.fetch_add(1, Ordering::SeqCst);
        match &self.launch_response {
            Ok(v) => {
                self.running = true;
                Ok(v.clone())
            }
            Err(e) => Err(e.clone()),
        }
    }
    fn launch_claude_for_slot_with_receipt(&mut self, _slot: &str) -> Result<Value> {
        self.launch_claude_with_receipt()
    }
    fn preflight(&mut self) -> Result<()> {
        Ok(())
    }
    fn clone_file(&mut self, source: &std::path::Path, target: &std::path::Path) -> Result<bool> {
        agent_watch_runtime::accounts::clone_regular_file(source, target)
    }
    fn checkpoint(&mut self, stage: &str) -> Result<()> {
        if self.fail_checkpoint.as_deref() == Some(stage) {
            return Err(CoreError::new(
                "r94_claude_checkpoint_fault",
                &format!("Injected Claude checkpoint fault at {stage}"),
            ));
        }
        Ok(())
    }
}

fn seed_r94_claude_slot(home: &FixtureHome, store: &StateStore, slot: &str, uid: &str) {
    let slot_dir = store.paths.accounts().join(slot);
    let profile_dir = slot_dir.join("profile");
    fs::create_dir_all(&profile_dir).unwrap();
    let cfg_bytes = json!({
        "windowSizeWasSignedIn": true,
        "lastKnownAccountUuid": uid,
        "oauth:tokenCache": format!("tok-{uid}")
    })
    .to_string()
    .into_bytes();
    fs::write(profile_dir.join("config.json"), &cfg_bytes).unwrap();
    let cfg_sha = agent_watch_runtime::storage::sha256(&cfg_bytes);
    store
        .atomic_json(
            &slot_dir.join("manifest.json"),
            &json!({
                "schema": 1,
                "files": {
                    "config.json": {
                        "size": cfg_bytes.len() as u64,
                        "sha256": cfg_sha
                    }
                }
            }),
        )
        .unwrap();
    let cli_dir = agent_watch_runtime::accounts::claude_slot_config_dir(&home.0, slot).unwrap();
    fs::create_dir_all(cli_dir.join("projects")).unwrap();
    fs::write(
        cli_dir.join(".claude.json"),
        json!({
            "oauthAccount": {
                "accountUuid": uid,
                "emailAddress": format!("{uid}@claude.invalid")
            }
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
fn r74_r94_three_native_switch_adapters_stage_fault_injection_and_recovery_readback() {
    use agent_watch_core::scheduler::{build_phase_execution_plan, PhasePurpose};
    use agent_watch_runtime::account_engine::AccountTxStage;
    use agent_watch_runtime::phase_executor::execute_scheduled_phase_plan;

    let catalog = CatalogRegistry::production();
    let accounts = AccountAdapterRegistry::production();
    let handlers = PhaseHandlerRegistry::production();
    let conversations = ConversationAdapterRegistry::production();

    let assert_recovery_gate = |store: &StateStore, agent_id: &str, expect_ok: bool| {
        let cfg = Config::default_for_new_install();
        let plan = build_phase_execution_plan(
            catalog,
            &cfg,
            agent_id,
            None,
            LifecyclePhase::Recover,
            "r94-rec-gate",
            PhasePurpose::Recovery.as_str(),
        )
        .unwrap();
        let ctx = PhaseExecutionContext {
            store,
            catalog,
            account_adapters: &accounts,
            config: &cfg,
            launch_target: None,
            target_slot: None,
            target_archive_id: None,
            client_instance_id: None,
            expected_fact_generation: None,
            sampled_facts: &[],
            switching_in_place: false,
            check_active_slot_consistency: false,
            audit_evidence: None,
            egress_evidence: None,
            now_secs: native::now(),
        };
        let res = execute_scheduled_phase_plan(&ctx, &handlers, &plan);
        if expect_ok {
            let rep = res.unwrap();
            assert!(rep
                .task_receipts
                .iter()
                .any(|r| r.service_receipts.contains(&"account_recovery_readback".to_owned())));
        } else {
            assert_eq!(res.unwrap_err().code, "account_recovery_incomplete");
        }
    };

    // -----------------------------------------------------------------------
    // 1. Claude Native Adapter: Staged crash -> rollback to A; Applied crash -> recover to B
    // -----------------------------------------------------------------------
    let claude_home = FixtureHome::new();
    let claude_store = claude_home.store();
    claude_store.initialize().unwrap();
    seed_r94_claude_slot(&claude_home, &claude_store, "A", "r94-claude-a");
    seed_r94_claude_slot(&claude_home, &claude_store, "B", "r94-claude-b");
    fs::create_dir_all(claude_store.paths.active()).unwrap();
    fs::write(
        claude_store.paths.active().join("config.json"),
        json!({
            "windowSizeWasSignedIn": true,
            "lastKnownAccountUuid": "r94-claude-a",
            "oauth:tokenCache": "tok-r94-claude-a"
        })
        .to_string(),
    )
    .unwrap();
    claude_store
        .atomic_json(
            &claude_store.paths.base().join("accounts.json"),
            &json!({"schema": 1, "current": "A"}),
        )
        .unwrap();
    for (slot, uid) in [("A", "r94-claude-a"), ("B", "r94-claude-b")] {
        UnifiedSlotEngine::record_slot_commit(
            &claude_store,
            "claude",
            slot,
            Some(uid),
            Some(&format!("{uid}@claude.invalid")),
            None,
            false,
        )
        .unwrap();
    }
    let mut c_idx = UnifiedSlotEngine::load_index_v2(&claude_store, "claude").unwrap();
    c_idx.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&claude_store, &c_idx).unwrap();
    let c_cfg = Config::default_for_new_install();

    // (a) Fault at `"old_moved"` (before `Applied`): native rollback preserves A, journal stays pending until recovered!
    let lc = Arc::new(AtomicUsize::new(0));
    let lc1 = lc.clone();
    let c_cfg1 = c_cfg.clone();
    assert_eq!(
        UnifiedSlotEngine::execute_switch_with_driver_in(
            &claude_store,
            catalog,
            &accounts,
            &handlers,
            &conversations,
            &EmptyObserverRunner,
            "claude",
            "B",
            Some("desktop"),
            false,
            false,
            Some("r94-claude-pre-apply"),
            None,
            |_, _, _, driver| {
                let os = R94ClaudeSwitchOs {
                    running: false,
                    fail_checkpoint: Some("old_moved".into()),
                    launch_response: Ok(json!({"status": "ok"})),
                    launch_calls: lc1,
                };
                agent_watch_runtime::accounts::AccountStore::new(claude_store.clone(), os)
                    .switch_with_stage_driver("B", &c_cfg1, false, true, Some(driver))
                    .map(|r| r.value())
            },
        )
        .unwrap_err()
        .code,
        "r94_claude_checkpoint_fault"
    );
    assert_recovery_gate(&claude_store, "claude", false);
    let rec_c_a =
        UnifiedSlotEngine::recover_transactions(&claude_store, &EmptyObserverRunner, "claude")
            .unwrap();
    assert_eq!(rec_c_a["resolution"], "source_preserved_rolled_back");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&claude_store, "claude")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("A")
    );
    assert_recovery_gate(&claude_store, "claude", true);

    // (b) Fault at `"committed"` (after `Applied` + native profile B restored, before `index-v2` commit)
    // -> `recover_transactions` reads back live B (`target_confirmed_committed`) and updates `index-v2`!
    let lc2 = lc.clone();
    let c_cfg2 = c_cfg.clone();
    assert_eq!(
        UnifiedSlotEngine::execute_switch_with_driver_in(
            &claude_store,
            catalog,
            &accounts,
            &handlers,
            &conversations,
            &EmptyObserverRunner,
            "claude",
            "B",
            Some("desktop"),
            false,
            false,
            Some("r94-claude-post-apply"),
            None,
            |_, _, _, driver| {
                let os = R94ClaudeSwitchOs {
                    running: false,
                    fail_checkpoint: Some("committed".into()),
                    launch_response: Ok(json!({"status": "ok"})),
                    launch_calls: lc2,
                };
                agent_watch_runtime::accounts::AccountStore::new(claude_store.clone(), os)
                    .switch_with_stage_driver("B", &c_cfg2, false, true, Some(driver))
                    .map(|r| r.value())
            },
        )
        .unwrap_err()
        .code,
        "r94_claude_checkpoint_fault"
    );
    assert_recovery_gate(&claude_store, "claude", false);
    let rec_c_b =
        UnifiedSlotEngine::recover_transactions(&claude_store, &EmptyObserverRunner, "claude")
            .unwrap();
    assert_eq!(rec_c_b["resolution"], "target_confirmed_committed");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&claude_store, "claude")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("B")
    );
    assert_recovery_gate(&claude_store, "claude", true);

    // -----------------------------------------------------------------------
    // 2. ChatGPT / Codex Native Adapter: Staged crash -> rollback to A; Applied crash -> recover to B
    // -----------------------------------------------------------------------
    let gpt_home = FixtureHome::new();
    let gpt_store = gpt_home.store();
    gpt_store.initialize().unwrap();
    for slot in ["A", "B"] {
        UnifiedSlotEngine::save_slot_via_adapter(
            &gpt_store,
            &EmptyObserverRunner,
            "chatgpt",
            Some(slot),
            Some(&openai_fixture_payload(slot)),
        )
        .unwrap();
    }
    chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(&gpt_store, ChatGptSlot::A, None)
        .unwrap();
    let mut g_idx = UnifiedSlotEngine::load_index_v2(&gpt_store, "chatgpt").unwrap();
    g_idx.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&gpt_store, &g_idx).unwrap();

    // (a) Crash at `Staged` before touching `~/.codex/auth.json` -> live still matches A -> `source_preserved_rolled_back`
    let _ = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &EmptyObserverRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("r94-gpt-staged-crash"),
        None,
        |_, _, _, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "stopped")?;
            driver.complete_stage(AccountTxStage::Staged, "staged")?;
            Err(CoreError::new("r94_gpt_staged_crash", "Crash before native write"))
        },
    )
    .unwrap_err();
    assert_recovery_gate(&gpt_store, "chatgpt", false);
    let rec_g_a =
        UnifiedSlotEngine::recover_transactions(&gpt_store, &EmptyObserverRunner, "chatgpt")
            .unwrap();
    assert_eq!(rec_g_a["resolution"], "source_preserved_rolled_back");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&gpt_store, "chatgpt")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("A")
    );
    assert_recovery_gate(&gpt_store, "chatgpt", true);

    // (b) Crash after `switch_chatgpt_bundle_files_with_stage_driver` writes B, before `index-v2` commit
    // -> `recover_transactions` reads back live B (`target_confirmed_committed`)!
    let _ = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &EmptyObserverRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("r94-gpt-applied-crash"),
        None,
        |_, _, _, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "stopped")?;
            let _ = chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                &gpt_store,
                ChatGptSlot::B,
                Some(driver),
            )?;
            Err(CoreError::new("r94_gpt_applied_crash", "Crash after native write"))
        },
    )
    .unwrap_err();
    assert_recovery_gate(&gpt_store, "chatgpt", false);
    let rec_g_b =
        UnifiedSlotEngine::recover_transactions(&gpt_store, &EmptyObserverRunner, "chatgpt")
            .unwrap();
    assert_eq!(rec_g_b["resolution"], "target_confirmed_committed");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&gpt_store, "chatgpt")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("B")
    );
    assert_recovery_gate(&gpt_store, "chatgpt", true);

    // -----------------------------------------------------------------------
    // 3. Antigravity Native Adapter: Staged crash -> rollback to A; Applied crash -> recover to B
    // -----------------------------------------------------------------------
    let agy_home = FixtureHome::new();
    let agy_store = agy_home.store();
    agy_store.initialize().unwrap();
    let fake_agy_bin = agy_home.0.join("fake-agy-r94");
    fs::write(&fake_agy_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_agy_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for (slot, email, rt) in [
        ("A", "r94-agy-a@test.invalid", "1//0g_r94_agy_slot_a"),
        ("B", "r94-agy-b@test.invalid", "1//0g_r94_agy_slot_b"),
    ] {
        UnifiedSlotEngine::save_slot_via_adapter(
            &agy_store,
            &EmptyObserverRunner,
            "antigravity",
            Some(slot),
            Some(&json!({"email": email, "refresh_token": rt})),
        )
        .unwrap();
    }
    // Mount A as live Antigravity login first
    UnifiedSlotEngine::execute_switch_with_driver_in(
        &agy_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &EmptyObserverRunner,
        "antigravity",
        "A",
        Some("desktop"),
        false,
        true,
        Some("r94-agy-mount-a"),
        None,
        |_, _, hot_reload, driver| {
            let opts = agent_watch_runtime::accounts::antigravity::AntigravitySwitchOptions {
                account_id: "A".into(),
                client: agent_watch_runtime::accounts::antigravity::AntigravityClientKind::Desktop,
                launch: false,
                hot_reload,
                isolated_cli: false,
                copy_only: false,
                working_dir: None,
                terminal: None,
                custom_command: None,
                client_path_override: Some(fake_agy_bin.to_string_lossy().into_owned()),
            };
            agent_watch_runtime::accounts::antigravity::switch_account_with_stage_driver(
                &agy_store,
                &opts,
                || Ok(()),
                |_, _| unreachable!(),
                Some(driver),
            )
        },
    )
    .unwrap();

    // (a) Crash at `Staged` before native write -> live still matches A -> `source_preserved_rolled_back`
    let _ = UnifiedSlotEngine::execute_switch_with_driver_in(
        &agy_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &EmptyObserverRunner,
        "antigravity",
        "B",
        Some("desktop"),
        false,
        true,
        Some("r94-agy-staged-crash"),
        None,
        |_, _, _, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "hot_reload_ready")?;
            driver.complete_stage(AccountTxStage::Staged, "staged")?;
            Err(CoreError::new("r94_agy_staged_crash", "Crash before Antigravity write"))
        },
    )
    .unwrap_err();
    assert_recovery_gate(&agy_store, "antigravity", false);
    let rec_a_a =
        UnifiedSlotEngine::recover_transactions(&agy_store, &EmptyObserverRunner, "antigravity")
            .unwrap();
    assert_eq!(rec_a_a["resolution"], "source_preserved_rolled_back");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&agy_store, "antigravity")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("A")
    );
    assert_recovery_gate(&agy_store, "antigravity", true);

    // (b) Crash after `switch_account_with_stage_driver` writes B to live credentials, before `index-v2` commit
    // -> `recover_transactions` reads back live B (`target_confirmed_committed`)!
    let _ = UnifiedSlotEngine::execute_switch_with_driver_in(
        &agy_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &EmptyObserverRunner,
        "antigravity",
        "B",
        Some("desktop"),
        false,
        true,
        Some("r94-agy-applied-crash"),
        None,
        |_, _, hot_reload, driver| {
            let opts = agent_watch_runtime::accounts::antigravity::AntigravitySwitchOptions {
                account_id: "B".into(),
                client: agent_watch_runtime::accounts::antigravity::AntigravityClientKind::Desktop,
                launch: false,
                hot_reload,
                isolated_cli: false,
                copy_only: false,
                working_dir: None,
                terminal: None,
                custom_command: None,
                client_path_override: Some(fake_agy_bin.to_string_lossy().into_owned()),
            };
            let _ = agent_watch_runtime::accounts::antigravity::switch_account_with_stage_driver(
                &agy_store,
                &opts,
                || Ok(()),
                |_, _| unreachable!(),
                Some(driver),
            )?;
            Err(CoreError::new("r94_agy_applied_crash", "Crash after Antigravity write"))
        },
    )
    .unwrap_err();
    assert_recovery_gate(&agy_store, "antigravity", false);
    let rec_a_b =
        UnifiedSlotEngine::recover_transactions(&agy_store, &EmptyObserverRunner, "antigravity")
            .unwrap();
    assert_eq!(rec_a_b["resolution"], "target_confirmed_committed");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&agy_store, "antigravity")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("B")
    );
    assert_recovery_gate(&agy_store, "antigravity", true);
}

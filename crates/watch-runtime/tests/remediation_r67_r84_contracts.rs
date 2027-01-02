//! Round 4 Architecture Remediation & Full-System Acceptance Contracts (R67–R84, T01–T54).
//!
//! Exercises production two-axis assembly, exact target resolution, all-phase feature execution,
//! two-key dynamic snapshot attribution, fourth-agent environment passport lifecycle, multi-instance
//! session drift & scoped exit, persisted recovery readback, 100×200 4-domain matrix scale,
//! partial vs full revoke, 64-char agent locks & operation ledger idempotency, post-switch snapshot
//! positive/single-variable negatives, race-free hard-link export, T31 4-entrypoint parity, and
//! T39 3-path stateful evolution.

#[path = "support/conversation_requests.rs"]
mod conversation_requests;

use agent_watch_core::{
    agent_registry::{
        AgentAccountResourceSpec, AgentClientManifest, AgentManifest, AgentNetworkSpec, ClientRole,
        NativeCapability, AGENT_MANIFESTS,
    },
    cli::Request,
    config::{
        commit_policy_edit, preview_policy_edit, Config, PolicyCellPatch, PolicyEditCommitRequest,
        PolicyEditRequest, PolicyEditScope,
    },
    conversation_sync::{
        OneShotGrantState, PortableConversationMessage, PortableConversationRecord,
        SyncOperationLedgerStatus, TargetConversationWorkspaceState,
    },
    error::{CoreError, Result},
    microkernel_catalog::{
        CapabilityRequirement, CatalogRegistry, FeatureDeclaration, FeatureFactRequirement,
        FeatureReceiptRequirement, FeatureSupportMode, LifecyclePhase, PolicyRowDeclaration,
        PolicyRowGroup, PolicyValue, PolicyValueDomain, FEATURE_DECLARATIONS,
        POLICY_ROW_DECLARATIONS, PRESET_DECLARATIONS,
    },
    scheduler::{
        build_phase_execution_plan, verify_all_plan_service_receipts, ConcurrentClientSession,
        FactKind, FactUsability, PhasePurpose, PhaseTaskStatus, ScheduledFeatureTask,
        ScopedFactEnvelope, ScopedFactResult,
    },
    session::{Desktop as SessionDesktop, Egress as SessionEgress, Phase as SessionPhase, Session},
};
use agent_watch_runtime::{
    account_engine::{
        AccountAdapterRegistry, AgentAccountAdapter, LiveAccountObservation, UnbindPersistenceStep,
        UnifiedSlotEngine,
    },
    accounts::{chatgpt::Slot as ChatGptSlot, chatgpt_bundle},
    commands::{ObserverAction, Output, ReadCommand, ReadRunner},
    config_store::ConfigStore,
    conversation_sync::{
        self, AgentConversationAdapter, ConversationAdapterRegistry, TargetWorkspaceProbe,
        WrittenReplicaDigests,
    },
    monitor_snapshot::build_dynamic_agents_snapshot,
    native,
    phase_executor::{
        execute_scheduled_phase_plan, verify_two_axis_runtime_assembly,
        verify_two_axis_runtime_assembly_with_switches, FeaturePhaseHandler, FeatureTaskReceipt,
        PhaseExecutionContext, PhaseFactSet, PhaseHandlerRegistry, VerifiedRuntimeAssembly,
    },
    process_exit::{prepare_scoped_with_inspector, ExitScope},
    session_store::SessionStore,
    slot_passport_store::{
        self, evaluate_supervised_session_instance_environment_drift,
        inspect_slot_environment_binding_state_in, lookup_slot_passport_outcome_in,
        PassportLookupOutcome, SlotEnvironmentBindingState,
    },
    storage::{Paths, StateStore},
};
use agent_watch_system::ProcessKernelIdentity;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    time::Duration,
};

struct FixtureHome(PathBuf);
impl FixtureHome {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("watch-r67-{}", uuid::Uuid::new_v4()));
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
                "round_id": round_id, "identities": []
            }),
            ReadCommand::Observer(ObserverAction::Environment) => json!({
                "schema": 1, "status": "ok", "uid": uid, "started_at": now, "finished_at": now
            }),
            _ => json!({}),
        };
        Ok(Output {
            status: 0,
            stdout: serde_json::to_vec(&payload).unwrap(),
            stderr: vec![],
        })
    }
}

fn openai_fixture(slot: &str) -> Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "sub": format!("uid-r67-{slot}"),
            "email": format!("{}@r67.test", slot.to_ascii_lowercase()),
            "exp": 4_102_444_800u64,
        }))
        .unwrap(),
    );
    let tok = format!("{header}.{claims}.sig");
    json!({
        "raw_auth_json": serde_json::to_string(&json!({
            "access_token": tok,
            "id_token": tok,
            "refresh_token": format!("rt-r67-{slot}"),
        })).unwrap()
    })
}

// ---------------------------------------------------------------------------
// Fourth Account-Capable Agent (`fourth_agent`) & Pure CLI Agent (`pure_cli`)
// ---------------------------------------------------------------------------

static FOURTH_AGENT: AgentManifest = AgentManifest {
    id: "fourth_agent",
    display_name: "Fourth Studio",
    icon_key: "sparkles",
    aliases: &["fourth"],
    providers: &[],
    clients: &[
        AgentClientManifest {
            client_id: "desktop",
            aliases: &["fourth-desktop"],
            role: ClientRole::Desktop,
            role_label: "Fourth Desktop",
            launch_target: None,
            provider: None,
            bundle_id: Some("io.test.fourth.desktop"),
            cli_name: None,
            shared_data_domain: Some("fourth_shared_profile"),
            services: &[],
            web_origin: None,
            capabilities: &[
                NativeCapability::ProcessIdentity,
                NativeCapability::SupervisedProcessTermination,
                NativeCapability::AccountLiveObserve,
                NativeCapability::AccountArchiveReadWrite,
                NativeCapability::ConversationListExport,
                NativeCapability::ConversationImportView,
                NativeCapability::ConversationImportContinue,
            ],
        },
        AgentClientManifest {
            client_id: "cli",
            aliases: &["fourth-cli"],
            role: ClientRole::Cli,
            role_label: "Fourth CLI",
            launch_target: None,
            provider: None,
            bundle_id: None,
            cli_name: Some("fourth-cli"),
            shared_data_domain: Some("fourth_shared_profile"),
            services: &[],
            web_origin: None,
            capabilities: &[
                NativeCapability::ProcessIdentity,
                NativeCapability::SupervisedProcessTermination,
                NativeCapability::AccountLiveObserve,
                NativeCapability::AccountArchiveReadWrite,
                NativeCapability::IsolatedConcurrentCli,
                NativeCapability::ConversationListExport,
                NativeCapability::ConversationImportView,
                NativeCapability::ConversationImportContinue,
            ],
        },
    ],
    account_spec: Some(AgentAccountResourceSpec {
        webcache_ns: "fourth-webcache",
        runtime_cache_ns: "fourth-runtime",
        fingerprint_badge_label: "FourthFP",
        extra_managed_rel_roots: &[],
    }),
    network: AgentNetworkSpec {
        rule_domains: &[],
        probe_services: &[],
    },
    legacy_compat: None,
};

const SCALE_CLI_CLIENTS: &[AgentClientManifest] = &[AgentClientManifest {
    client_id: "cli",
    aliases: &[],
    role: ClientRole::Cli,
    role_label: "CLI",
    launch_target: None,
    provider: None,
    bundle_id: None,
    cli_name: Some("scale-cli"),
    shared_data_domain: None,
    services: &[],
    web_origin: None,
    capabilities: &[
        NativeCapability::ProcessIdentity,
        NativeCapability::SupervisedProcessTermination,
    ],
}];

static PURE_CLI_AGENT: AgentManifest = AgentManifest {
    id: "pure_cli",
    display_name: "Pure CLI Tool",
    icon_key: "terminal",
    aliases: &["pcli"],
    providers: &[],
    clients: &[AgentClientManifest {
        client_id: "cli",
        aliases: &["pure-cli"],
        role: ClientRole::Cli,
        role_label: "Pure CLI",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: Some("pure-cli"),
        shared_data_domain: None,
        services: &[],
        web_origin: None,
        capabilities: &[NativeCapability::ProcessIdentity],
    }],
    account_spec: None,
    network: AgentNetworkSpec {
        rule_domains: &[],
        probe_services: &[],
    },
    legacy_compat: None,
};

struct FourthAccountAdapter {
    manifest: &'static AgentManifest,
}
impl FourthAccountAdapter {
    fn new(manifest: &'static AgentManifest) -> Self {
        Self { manifest }
    }
    fn profile(store: &StateStore, agent_id: &str, slot: &str) -> PathBuf {
        store
            .paths
            .base()
            .join(format!("r67-acc-{agent_id}-{slot}.txt"))
    }
    fn live(store: &StateStore, agent_id: &str) -> PathBuf {
        store.paths.base().join(format!("r67-live-{agent_id}.txt"))
    }
}
impl AgentAccountAdapter for FourthAccountAdapter {
    fn descriptor(&self) -> &'static AgentManifest {
        self.manifest
    }
    fn has_legacy_slot(&self, store: &StateStore, slot: &str) -> bool {
        Self::profile(store, self.manifest.id, slot).is_file()
    }
    fn status(&self, store: &StateStore, runner: &dyn ReadRunner, _: bool) -> Result<Value> {
        let rows: Vec<Value> = ["A", "B", "C", "D", "E", "F", "G", "H"]
            .into_iter()
            .filter_map(|slot| {
                let uid = fs::read_to_string(Self::profile(store, self.manifest.id, slot)).ok()?;
                Some(json!({
                    "slot": slot,
                    "stored": true,
                    "account_uid": uid,
                    "email": format!("{uid}@fourth.invalid")
                }))
            })
            .collect();
        let selected = match self.observe_live_identity(store, runner) {
            LiveAccountObservation::SignedIn { matched_slot, .. } => matched_slot,
            _ => None,
        };
        Ok(json!({"status": "ok", "selected": selected, "accounts": rows}))
    }
    fn check_health(&self, _: &StateStore, _: &dyn ReadRunner) -> Result<Value> {
        Ok(json!({"status": "ok"}))
    }
    fn observe_live_identity(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
    ) -> LiveAccountObservation {
        let Ok(identity) = fs::read_to_string(Self::live(store, self.manifest.id)) else {
            return LiveAccountObservation::SignedOut;
        };
        let matched = ["A", "B", "C", "D", "E", "F", "G", "H"]
            .into_iter()
            .find(|s| {
                fs::read_to_string(Self::profile(store, self.manifest.id, s))
                    .ok()
                    .as_deref()
                    == Some(identity.as_str())
            })
            .map(str::to_owned);
        LiveAccountObservation::SignedIn {
            identity,
            matched_slot: matched,
            matched_archive_id: None,
        }
    }
    fn save_slot_native(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
        slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        let slot = slot.ok_or_else(|| CoreError::new("missing_slot", "slot required"))?;
        let uid = input
            .and_then(|v| v["account"].as_str())
            .ok_or_else(|| CoreError::new("missing_account", "account required"))?;
        store.atomic_bytes(
            &Self::profile(store, self.manifest.id, slot),
            uid.as_bytes(),
            0o600,
        )?;
        Ok(json!({"status": "ok", "account": slot}))
    }
    fn unbind_slot_with_runner(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
        slot: &str,
        purge_live: bool,
    ) -> Result<Value> {
        let p = Self::profile(store, self.manifest.id, slot);
        let prior = fs::read_to_string(&p).ok();
        if p.exists() {
            fs::remove_file(&p).unwrap();
        }
        if purge_live {
            let live_p = Self::live(store, self.manifest.id);
            if prior.is_some() && fs::read_to_string(&live_p).ok() == prior {
                let _ = fs::remove_file(&live_p);
            }
        }
        Ok(json!({"status": "ok", "unbound": true}))
    }
    fn clear_unassigned_live_login(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
    ) -> Result<Value> {
        let _ = fs::remove_file(Self::live(store, self.manifest.id));
        Ok(json!({"status": "ok", "cleared": true}))
    }
}

struct FourthConversationAdapter {
    agent_id: &'static str,
}
impl FourthConversationAdapter {
    fn new(agent_id: &'static str) -> Self {
        Self { agent_id }
    }
    fn file_path(&self, store: &StateStore, slot: &str, conv_id: &str) -> PathBuf {
        store
            .paths
            .base()
            .join(format!("r67-conv-{}-{slot}-{conv_id}.json", self.agent_id))
    }
}
impl AgentConversationAdapter for FourthConversationAdapter {
    fn agent_id(&self) -> &'static str {
        self.agent_id
    }
    fn slot_data_domain(&self, store: &StateStore, slot: &str) -> String {
        agent_watch_runtime::conversation_sync::canonicalize_physical_data_domain(
            &store
                .paths
                .base()
                .join(format!(
                    "r67-conv-dir-{}-{}",
                    self.agent_id,
                    slot.to_ascii_lowercase()
                ))
                .to_string_lossy(),
        )
    }
    fn is_target_view_readable(&self, _: &StateStore, _: &str) -> bool {
        true
    }
    fn read_slot_conversations(
        &self,
        store: &StateStore,
        slot: &str,
        _: Option<&str>,
        _: Option<&str>,
    ) -> Result<(Vec<PortableConversationRecord>, Vec<PortableConversationRecord>)> {
        let src = store
            .paths
            .base()
            .join(format!("r67-conv-src-{}-{slot}.json", self.agent_id));
        if !src.is_file() {
            return Ok((Vec::new(), Vec::new()));
        }
        let recs: Vec<PortableConversationRecord> =
            serde_json::from_slice(&fs::read(src).unwrap()).unwrap();
        Ok((recs, Vec::new()))
    }
    fn inspect_target_workspace(
        &self,
        store: &StateStore,
        target_slot: &str,
        _: &str,
        target_local_conv_id: &str,
    ) -> Result<TargetWorkspaceProbe> {
        let p = self.file_path(store, target_slot, target_local_conv_id);
        let dom = self.slot_data_domain(store, target_slot);
        if !p.is_file() {
            return Ok(TargetWorkspaceProbe::Missing {
                effective_data_domain: dom,
                active_mounted_for_target: false,
                active_identity_verified: true,
                supports_safe_append: true,
            });
        }
        let digest = agent_watch_runtime::storage::sha256(&fs::read(&p).unwrap());
        Ok(TargetWorkspaceProbe::Present(TargetConversationWorkspaceState {
            effective_data_domain: dom,
            archive_digest: Some(digest),
            active_workspace_mounted_for_target: false,
            active_identity_verified_for_target: true,
            active_digest: None,
            supports_safe_append: true,
            occupancy_conflict: false,
        }))
    }
    fn write_target_conversation_replicas(
        &self,
        store: &StateStore,
        target_slot: &str,
        _: &str,
        target_local_conv_id: &str,
        title: &str,
        messages: &[PortableConversationMessage],
        append_only: bool,
    ) -> Result<WrittenReplicaDigests> {
        let p = self.file_path(store, target_slot, target_local_conv_id);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut all_msgs: Vec<PortableConversationMessage> = if append_only && p.is_file() {
            let prev: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
            serde_json::from_value(prev["messages"].clone()).unwrap()
        } else {
            Vec::new()
        };
        for m in messages {
            if !all_msgs.iter().any(|e| e.message_id == m.message_id) {
                all_msgs.push(m.clone());
            }
        }
        let bytes = serde_json::to_vec(&json!({"title": title, "messages": all_msgs})).unwrap();
        store.atomic_bytes(&p, &bytes, 0o600)?;
        Ok(WrittenReplicaDigests {
            archive_digest: agent_watch_runtime::storage::sha256(&bytes),
            active_digest: None,
        })
    }
}

// ---------------------------------------------------------------------------
// R67: Single Validated Production Assembly & Binding Error Isolation
// ---------------------------------------------------------------------------

#[test]
fn r67_verified_runtime_assembly_four_agents_cli_only_empty_catalog_and_duplicate_or_missing_binding_isolation() {
    let prod = VerifiedRuntimeAssembly::production();
    assert_eq!(prod.catalog.agents().len(), 3);

    let empty_cat = CatalogRegistry::assemble(vec![], vec![], vec![], vec![]).unwrap();
    verify_two_axis_runtime_assembly(
        &empty_cat,
        &AccountAdapterRegistry::empty(),
        &ConversationAdapterRegistry::empty(),
        &PhaseHandlerRegistry::empty(),
    )
    .unwrap();
    assert!(!PURE_CLI_AGENT.supports_accounts());

    let mut custom_agents: Vec<AgentManifest> = AGENT_MANIFESTS
        .iter()
        .filter(|m| m.id != "claude")
        .map(|m| (**m).clone())
        .collect();
    custom_agents.push(FOURTH_AGENT.clone());
    custom_agents.push(PURE_CLI_AGENT.clone());
    let custom_cat = CatalogRegistry::assemble(
        custom_agents.clone(),
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    custom_agents.reverse();
    let rev_cat = CatalogRegistry::assemble(
        custom_agents,
        FEATURE_DECLARATIONS.iter().rev().cloned().collect(),
        POLICY_ROW_DECLARATIONS.iter().rev().cloned().collect(),
        PRESET_DECLARATIONS.iter().rev().cloned().collect(),
    )
    .unwrap();
    assert_eq!(custom_cat.catalog_revision(), rev_cat.catalog_revision());

    let mut acc_reg = AccountAdapterRegistry::production();
    acc_reg
        .register_checked(Box::new(FourthAccountAdapter::new(&FOURTH_AGENT)))
        .unwrap();
    assert_eq!(
        acc_reg
            .register_checked(Box::new(FourthAccountAdapter::new(&FOURTH_AGENT)))
            .unwrap_err()
            .code,
        "duplicate_account_adapter"
    );

    let mut conv_reg = ConversationAdapterRegistry::production();
    assert_eq!(
        verify_two_axis_runtime_assembly(
            &custom_cat,
            &acc_reg,
            &conv_reg,
            &PhaseHandlerRegistry::production(),
        )
        .unwrap_err()
        .code,
        "conversation_adapter_not_registered"
    );
    conv_reg
        .register_checked(Box::new(FourthConversationAdapter::new(FOURTH_AGENT.id)))
        .unwrap();
    assert_eq!(
        conv_reg
            .register_checked(Box::new(FourthConversationAdapter::new(FOURTH_AGENT.id)))
            .unwrap_err()
            .code,
        "duplicate_conversation_adapter"
    );

    let incomplete_switches = BTreeSet::from(["chatgpt".to_owned(), "antigravity".to_owned()]);
    assert_eq!(
        verify_two_axis_runtime_assembly_with_switches(
            &custom_cat,
            &acc_reg,
            &conv_reg,
            &PhaseHandlerRegistry::production(),
            Some(&incomplete_switches),
        )
        .unwrap_err()
        .code,
        "switch_adapter_not_registered"
    );

    let complete_switches = BTreeSet::from([
        "claude".to_owned(),
        "chatgpt".to_owned(),
        "antigravity".to_owned(),
        FOURTH_AGENT.id.to_owned(),
    ]);
    verify_two_axis_runtime_assembly_with_switches(
        &custom_cat,
        &acc_reg,
        &conv_reg,
        &PhaseHandlerRegistry::production(),
        Some(&complete_switches),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// R68: Exact Agent & Client Resolution with Zero Omitted-Target Fallback
// ---------------------------------------------------------------------------

#[test]
fn r68_exact_agent_and_client_resolution_rejects_missing_unknown_or_ambiguous_targets_with_zero_writes() {
    let home = FixtureHome::new();
    let store = home.store();

    for raw_args in [
        &["account", "status"][..],
        &["account", "save", "A", "--apply"][..],
        &["account", "unbind", "A", "--apply"][..],
        &["account", "clear-live", "--apply"][..],
        &["account", "switch", "A", "--apply"][..],
        &["account", "bind-env", "A", "--apply"][..],
        &["account", "unbind-env", "A", "--apply"][..],
        &["account", "recover", "--apply"][..],
        &["account", "reset-cli", "A", "--apply"][..],
    ] {
        let vec_args: Vec<String> = raw_args.iter().map(|s| (*s).to_owned()).collect();
        let code = match Request::parse(&vec_args) {
            Err(e) => e.code,
            Ok(req) => req.resolved_account_agent_id().unwrap_err().code,
        };
        assert_eq!(code, "missing_target", "{raw_args:?}");
    }

    let unknown_code = match Request::parse(&[
        "account".into(),
        "switch".into(),
        "A".into(),
        "--product".into(),
        "nonexistent_agent".into(),
        "--apply".into(),
    ]) {
        Err(e) => e.code,
        Ok(req) => req.resolved_account_agent_id().unwrap_err().code,
    };
    assert_eq!(unknown_code, "unknown_agent");

    let alias_req = Request::parse(&[
        "account".into(),
        "switch".into(),
        "A".into(),
        "--product".into(),
        "openai".into(),
        "--client".into(),
        "codex".into(),
        "--apply".into(),
    ])
    .unwrap();
    assert_eq!(alias_req.resolved_account_agent_id().unwrap(), "chatgpt");
    assert_eq!(alias_req.resolved_client_id("chatgpt").unwrap(), Some("cli"));

    let bad_client_code = match Request::parse(&[
        "account".into(),
        "switch".into(),
        "A".into(),
        "--product".into(),
        "chatgpt".into(),
        "--client".into(),
        "imaginary_ide".into(),
        "--apply".into(),
    ]) {
        Err(e) => e.code,
        Ok(req) => req.resolved_client_id("chatgpt").unwrap_err().code,
    };
    assert_eq!(bad_client_code, "unknown_client");
    assert_eq!(
        CatalogRegistry::production()
            .resolve_target(Some("chatgpt"), None, true)
            .unwrap_err()
            .code,
        "ambiguous_client"
    );
    assert!(!store.paths.base().exists(), "rejected target resolutions must leave zero writes");
}

// ---------------------------------------------------------------------------
// R69 & R70: All-Phase Public Feature Execution + Two-Key Dynamic Snapshot
// ---------------------------------------------------------------------------

const MULTI_PHASE_FEATURE: FeatureDeclaration = FeatureDeclaration {
    feature_id: "r69_all_phase_guard",
    version: "1.0.0",
    title: "R69 All Phase Guard",
    owner_service: "r69_service",
    support_mode: FeatureSupportMode::MandatoryWhenApplicable,
    phases: &[
        LifecyclePhase::Preflight,
        LifecyclePhase::Launch,
        LifecyclePhase::Runtime,
        LifecyclePhase::Anomaly,
        LifecyclePhase::Recover,
        LifecyclePhase::Retire,
    ],
    facts: &[FeatureFactRequirement {
        kind: FactKind::ControlledEgress,
        phases: &[
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
        ],
        max_age_secs: 30,
        policy: None,
        optional_without_policy_in: None,
    }],
    service_receipts: &[
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Preflight,
            receipts: &["r69_preflight_ok"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Launch,
            receipts: &["r69_launch_ok"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Runtime,
            receipts: &["r69_runtime_ok"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Anomaly,
            receipts: &["r69_anomaly_ok"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Recover,
            receipts: &["r69_recover_ok"],
        },
        FeatureReceiptRequirement {
            phase: LifecyclePhase::Retire,
            receipts: &["r69_retire_ok"],
        },
    ],
    depends_on_features: &["process_discovery"],
    requirement: CapabilityRequirement::ANY_CLIENT,
    rule_ids: &["r69_rule"],
    policy_ids: &[],
};

struct R69PhaseHandler {
    emit_receipt: bool,
}
impl FeaturePhaseHandler for R69PhaseHandler {
    fn feature_id(&self) -> &'static str {
        MULTI_PHASE_FEATURE.feature_id
    }
    fn execute_task(
        &self,
        _ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        facts: &PhaseFactSet,
        _: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        if matches!(
            task.phase,
            LifecyclePhase::Preflight | LifecyclePhase::Launch | LifecyclePhase::Runtime
        ) {
            let (_, us) = facts
                .get(FactKind::ControlledEgress)
                .ok_or_else(|| CoreError::new("pending_evidence", "egress missing"))?;
            if us != FactUsability::Fresh {
                return Err(CoreError::new(us.code(), "stale egress"));
            }
        }
        let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
        if self.emit_receipt {
            let tag = match task.phase {
                LifecyclePhase::Preflight => "r69_preflight_ok",
                LifecyclePhase::Launch => "r69_launch_ok",
                LifecyclePhase::Runtime => "r69_runtime_ok",
                LifecyclePhase::Anomaly => "r69_anomaly_ok",
                LifecyclePhase::Recover => "r69_recover_ok",
                LifecyclePhase::Retire => "r69_retire_ok",
                _ => "r69_other_ok",
            };
            r.service_receipts.push(tag.into());
        }
        Ok(r)
    }
}

#[test]
fn r69_r70_all_phases_custom_feature_mandatory_switchless_receipts_and_two_key_dynamic_snapshot_attribution() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    let mut agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    agents.push(PURE_CLI_AGENT.clone());
    let mut feats = FEATURE_DECLARATIONS.to_vec();
    feats.push(MULTI_PHASE_FEATURE);
    let catalog = CatalogRegistry::assemble(
        agents,
        feats,
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(&catalog);

    let proj = cfg.query_policy_matrix(&catalog, None, None).unwrap();
    assert!(!proj
        .policies
        .iter()
        .any(|p| p.feature_id == MULTI_PHASE_FEATURE.feature_id));

    let now = native::now();
    let now_ms = (now * 1000.0) as i64;
    let acc_adapters = AccountAdapterRegistry::production();

    for (phase, purpose) in [
        (LifecyclePhase::Preflight, PhasePurpose::LaunchRequirementsPreview.as_str()),
        (LifecyclePhase::Launch, PhasePurpose::LaunchAdmission.as_str()),
        (LifecyclePhase::Runtime, PhasePurpose::RuntimeSupervision.as_str()),
        (LifecyclePhase::Anomaly, PhasePurpose::AnomalyResponse.as_str()),
        (LifecyclePhase::Recover, PhasePurpose::Recovery.as_str()),
        (LifecyclePhase::Retire, PhasePurpose::Retirement.as_str()),
    ] {
        let plan = build_phase_execution_plan(
            &catalog,
            &cfg,
            PURE_CLI_AGENT.id,
            Some("cli"),
            phase,
            "r69-op",
            purpose,
        )
        .unwrap();
        assert!(
            plan.tasks
                .iter()
                .any(|t| t.feature_id == MULTI_PHASE_FEATURE.feature_id),
            "phase {phase:?} must schedule mandatory feature"
        );
        let partial = vec![
            "daemon_admission_reservation".to_owned(),
            "pf_enforcement_receipt".to_owned(),
            "supervised_instance_observed".to_owned(),
            "pf_cutoff_receipt".to_owned(),
            "process_disposition_receipt".to_owned(),
        ];
        assert!(
            verify_all_plan_service_receipts(&plan, &partial).is_err(),
            "R69: verify_all_plan_service_receipts must catch missing non-supervisor feature receipts in {phase:?}"
        );

        let inst = matches!(phase, LifecyclePhase::Runtime | LifecyclePhase::Anomaly)
            .then_some("pure-cli:900:1");
        let facts = [
            ScopedFactEnvelope {
                fact_kind: FactKind::ProcessInventory,
                agent_id: PURE_CLI_AGENT.id.into(),
                archive_id: None,
                client_instance_id: inst.map(str::to_owned),
                resource_scope: "process_table".into(),
                purpose: purpose.into(),
                observed_at_ms: Some(now_ms),
                valid_until_ms: Some(now_ms + 5_000),
                generation: 1,
                source: "r69".into(),
                grants_authority: true,
                result: ScopedFactResult::Observed { payload: json!({"ok": true}) },
            },
            ScopedFactEnvelope {
                fact_kind: FactKind::ControlledEgress,
                agent_id: PURE_CLI_AGENT.id.into(),
                archive_id: None,
                client_instance_id: None,
                resource_scope: "network_egress".into(),
                purpose: purpose.into(),
                observed_at_ms: Some(now_ms),
                valid_until_ms: Some(now_ms + 30_000),
                generation: 1,
                source: "r69".into(),
                grants_authority: true,
                result: ScopedFactResult::Observed {
                    payload: json!({
                        "ip": "222.10.87.11",
                        "rows": [{"id": "egress", "state": "ok", "required": true, "detail": "ok"}]
                    }),
                },
            },
        ];
        let ctx = PhaseExecutionContext {
            store: &store,
            catalog: &catalog,
            account_adapters: &acc_adapters,
            config: &cfg,
            launch_target: None,
            target_slot: None,
            target_archive_id: None,
            client_instance_id: inst,
            expected_fact_generation: Some(1),
            sampled_facts: &facts,
            switching_in_place: false,
            check_active_slot_consistency: false,
            audit_evidence: None,
            egress_evidence: None,
            now_secs: now,
        };
        let mut missing_handlers = PhaseHandlerRegistry::production();
        missing_handlers
            .register_checked(Box::new(R69PhaseHandler { emit_receipt: false }))
            .unwrap();
        assert_eq!(
            execute_scheduled_phase_plan(&ctx, &missing_handlers, &plan)
                .unwrap_err()
                .code,
            "missing_required_service_receipt"
        );

        let mut ok_handlers = PhaseHandlerRegistry::production();
        ok_handlers
            .register_checked(Box::new(R69PhaseHandler { emit_receipt: true }))
            .unwrap();
        let report = execute_scheduled_phase_plan(&ctx, &ok_handlers, &plan).unwrap();
        assert!(report
            .task_receipts
            .iter()
            .any(|r| r.feature_id == MULTI_PHASE_FEATURE.feature_id));
    }

    // R70: Dynamic snapshot attribution with 3 concurrent `"cli"` processes + dual desktop/IDE + ambiguous `clientId`-only row
    let procs = vec![
        json!({"pid": 101, "kind": "code", "protection": {"state": "protected"}}),
        json!({"pid": 102, "kind": "codex-cli", "protection": {"state": "protected"}}),
        json!({"pid": 103, "agentId": "pure_cli", "clientId": "cli", "protection": {"state": "protected"}}),
        json!({"pid": 104, "kind": "antigravity-desktop-main", "protection": {"state": "protected"}}),
        json!({"pid": 105, "kind": "antigravity-ide-desktop-main", "protection": {"state": "unprotected"}}),
        // Ambiguous row with `clientId: "cli"` and NO `agentId` / `kind` -> must NOT bleed into any agent!
        json!({"pid": 999, "clientId": "cli", "protection": {"state": "unprotected"}}),
    ];
    let snap = build_dynamic_agents_snapshot(&store, &catalog, Some(&procs), &Value::Null);
    assert_eq!(snap["claude"]["clients"]["cli"]["running_pids"], json!([101]));
    assert_eq!(snap["chatgpt"]["clients"]["cli"]["running_pids"], json!([102]));
    assert_eq!(snap["pure_cli"]["clients"]["cli"]["running_pids"], json!([103]));
    assert_eq!(snap["antigravity"]["clients"]["desktop"]["running_pids"], json!([104]));
    assert_eq!(snap["antigravity"]["clients"]["ide"]["running_pids"], json!([105]));
    assert_eq!(snap["claude"]["clients"]["desktop"]["running_pids"], json!([]));
}

// ---------------------------------------------------------------------------
// R71: Fourth Agent Environment Passport Lifecycle & Typed Lookup Outcomes
// ---------------------------------------------------------------------------

#[test]
fn r71_fourth_agent_environment_passport_lifecycle_retired_vs_unknown_vs_follow_global_and_three_mode_roundtrip() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    let mut agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    agents.push(FOURTH_AGENT.clone());
    let catalog = CatalogRegistry::assemble(
        agents,
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    let mut accounts = AccountAdapterRegistry::production();
    accounts
        .register_checked(Box::new(FourthAccountAdapter::new(&FOURTH_AGENT)))
        .unwrap();

    // Unknown product is NEVER treated as FollowGlobal!
    assert!(matches!(
        lookup_slot_passport_outcome_in(&store, &catalog, &accounts, "ghost_agent", Some("A"), None),
        PassportLookupOutcome::UnknownAgent(_)
    ));
    assert!(matches!(
        inspect_slot_environment_binding_state_in(&store, &catalog, &accounts, "ghost_agent", "A"),
        SlotEnvironmentBindingState::UnknownProduct(_)
    ));

    for (slot, uid) in [("A", "fa"), ("B", "fb"), ("C", "fc")] {
        UnifiedSlotEngine::save_slot_via_adapter_in(
            &store,
            &catalog,
            &accounts,
            &EmptyObserverRunner,
            FOURTH_AGENT.id,
            Some(slot),
            Some(&json!({"account": uid})),
        )
        .unwrap();
    }
    let arc_a = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
        &store, &catalog, FOURTH_AGENT.id, "A",
    )
    .unwrap()
    .unwrap();
    let arc_c = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
        &store, &catalog, FOURTH_AGENT.id, "C",
    )
    .unwrap()
    .unwrap();

    slot_passport_store::bind_slot_passport_in(
        &store,
        &catalog,
        &accounts,
        FOURTH_AGENT.id,
        "A",
        &json!({
            "expected_archive_id": arc_a.archive_id,
            "expected_archive_revision": arc_a.revision,
            "expected_environment_revision": 0,
            "ip_policy": "exact",
            "bound_ip": "126.205.10.10",
            "bound_country": "JP",
            "bound_city": "Tokyo",
            "bound_asn": "AS17676",
        }),
    )
    .unwrap();
    slot_passport_store::bind_slot_passport_in(
        &store,
        &catalog,
        &accounts,
        FOURTH_AGENT.id,
        "C",
        &json!({
            "expected_archive_id": arc_c.archive_id,
            "expected_archive_revision": arc_c.revision,
            "expected_environment_revision": 0,
            "ip_policy": "same_isp_city",
            "bound_ip": "126.205.10.10",
            "bound_country": "JP",
            "bound_city": "Tokyo",
            "bound_asn": "AS17676",
        }),
    )
    .unwrap();

    assert!(matches!(
        lookup_slot_passport_outcome_in(
            &store,
            &catalog,
            &accounts,
            FOURTH_AGENT.id,
            Some("A"),
            Some(&arc_a.archive_id)
        ),
        PassportLookupOutcome::Bound(_)
    ));
    assert!(matches!(
        lookup_slot_passport_outcome_in(&store, &catalog, &accounts, FOURTH_AGENT.id, Some("B"), None),
        PassportLookupOutcome::FollowGlobal
    ));
    assert!(matches!(
        lookup_slot_passport_outcome_in(
            &store,
            &catalog,
            &accounts,
            FOURTH_AGENT.id,
            Some("A"),
            Some("arc-wrong")
        ),
        PassportLookupOutcome::ArchiveMismatch { .. }
    ));

    // Pre-reservation unbind fault leaves A's passport 100% readable via `catalog`!
    let conf_a = UnifiedSlotEngine::prepare_destructive_confirmation_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        Some("A"),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    assert_eq!(
        UnifiedSlotEngine::unbind_slot_with_confirmation_and_observer_in(
            &store,
            &catalog,
            &accounts,
            &EmptyObserverRunner,
            FOURTH_AGENT.id,
            "A",
            false,
            &conf_a,
            |step| {
                if step == UnbindPersistenceStep::BeforeJournalReservation {
                    Err(CoreError::new("pre_reservation_fault", "Injected"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err()
        .code,
        "pre_reservation_fault"
    );
    assert!(matches!(
        lookup_slot_passport_outcome_in(
            &store,
            &catalog,
            &accounts,
            FOURTH_AGENT.id,
            Some("A"),
            Some(&arc_a.archive_id)
        ),
        PassportLookupOutcome::Bound(_)
    ));

    // Real unbind retires A's passport -> lookup with old `arc_a.archive_id` returns `Retired`,
    // and saving a new account on slot A gets `FollowGlobal` without inheriting old A's passport!
    let conf_a2 = UnifiedSlotEngine::prepare_destructive_confirmation_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        Some("A"),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    UnifiedSlotEngine::unbind_slot_with_confirmation_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        "A",
        false,
        &conf_a2,
    )
    .unwrap();
    assert!(matches!(
        lookup_slot_passport_outcome_in(
            &store,
            &catalog,
            &accounts,
            FOURTH_AGENT.id,
            Some("A"),
            Some(&arc_a.archive_id)
        ),
        PassportLookupOutcome::Retired { .. }
    ));

    UnifiedSlotEngine::save_slot_via_adapter_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        Some("A"),
        Some(&json!({"account": "fa_brand_new"})),
    )
    .unwrap();
    let new_arc_a = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
        &store, &catalog, FOURTH_AGENT.id, "A",
    )
    .unwrap()
    .unwrap();
    assert_ne!(new_arc_a.archive_id, arc_a.archive_id);
    assert!(matches!(
        lookup_slot_passport_outcome_in(
            &store,
            &catalog,
            &accounts,
            FOURTH_AGENT.id,
            Some("A"),
            Some(&new_arc_a.archive_id)
        ),
        PassportLookupOutcome::FollowGlobal
    ));
}

// ---------------------------------------------------------------------------
// R72 & R73: Multi-Instance Session Drift & Scoped Unmanaged Process Exit
// ---------------------------------------------------------------------------

struct ScopedExitRunner {
    uid: u32,
    home: PathBuf,
    desktop_bundle: String,
    desktop_exec: String,
    ide_bundle: String,
    ide_exec: String,
}
impl ReadRunner for ScopedExitRunner {
    fn run(&self, command: ReadCommand, input: &[u8], _: Duration, _: usize) -> Result<Output> {
        if let ReadCommand::Plist(path) = &command {
            if path.starts_with(&self.home) && path.is_file() {
                return Ok(Output {
                    status: 0,
                    stdout: fs::read(path).unwrap(),
                    stderr: vec![],
                });
            }
            return Ok(Output {
                status: 1,
                stdout: vec![],
                stderr: vec![],
            });
        }
        let now = native::now();
        let round_id = serde_json::from_slice::<Value>(input)
            .ok()
            .and_then(|v| v.get("round_id").cloned())
            .unwrap_or(Value::Null);
        let p4100 = json!({
            "pid": 4100, "parent": 1, "uid": self.uid,
            "executable": self.desktop_exec,
            "start_seconds": 100, "start_microseconds": 0, "start_stamp": "100.0",
            "bundle_path": self.desktop_bundle, "bundle_id": "com.google.antigravity"
        });
        let p4200 = json!({
            "pid": 4200, "parent": 1, "uid": self.uid,
            "executable": self.ide_exec,
            "start_seconds": 200, "start_microseconds": 0, "start_stamp": "200.0",
            "bundle_path": self.ide_bundle, "bundle_id": "com.google.antigravity-ide"
        });
        let p4300 = json!({
            "pid": 4300, "parent": 1, "uid": self.uid,
            "executable": self.desktop_exec,
            "start_seconds": 300, "start_microseconds": 0, "start_stamp": "300.0",
            "bundle_path": self.desktop_bundle, "bundle_id": "com.google.antigravity"
        });
        let payload = match command {
            ReadCommand::Observer(ObserverAction::Inventory) => json!({
                "schema": 1, "status": "ok", "uid": self.uid, "started_at": now, "finished_at": now,
                "state": "ok", "truncated": false, "requested_count": 3,
                "processes": [p4100, p4200, p4300],
                "unavailable": [], "exited": []
            }),
            ReadCommand::Observer(ObserverAction::Arguments) => json!({
                "schema": 1, "status": "ok", "uid": self.uid, "started_at": now, "finished_at": now,
                "round_id": round_id, "argument_prefixes": [
                    {"pid": 4100, "state": "ok", "identity": p4100, "arguments": [self.desktop_exec], "cwd": "/", "truncated": false},
                    {"pid": 4200, "state": "ok", "identity": p4200, "arguments": [self.ide_exec], "cwd": "/", "truncated": false},
                    {"pid": 4300, "state": "ok", "identity": p4300, "arguments": [self.desktop_exec], "cwd": "/", "truncated": false}
                ]
            }),
            ReadCommand::Observer(ObserverAction::Sockets) => json!({
                "schema": 1, "status": "ok", "uid": self.uid, "started_at": now, "finished_at": now,
                "round_id": round_id, "sockets": []
            }),
            ReadCommand::Observer(ObserverAction::Identities) => json!({
                "schema": 1, "status": "ok", "uid": self.uid, "started_at": now, "finished_at": now,
                "round_id": round_id, "identities": []
            }),
            _ => json!({}),
        };
        Ok(Output {
            status: 0,
            stdout: serde_json::to_vec(&payload).unwrap(),
            stderr: vec![],
        })
    }
}

#[test]
fn r72_r73_multi_instance_per_session_drift_shared_tunnel_blast_radius_and_scoped_unmanaged_process_exit() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    for slot in ["A", "B", "C", "D"] {
        let email = format!("{slot}@r72.test");
        UnifiedSlotEngine::record_slot_commit(
            &store,
            "claude",
            slot,
            Some(slot),
            Some(&email),
            None,
            slot == "A",
        )
        .unwrap();
    }
    let idx = UnifiedSlotEngine::load_index_v2_in(&store, CatalogRegistry::production(), "claude").unwrap();
    let arc_a = idx.stored_slots["A"].clone();
    let arc_b = idx.stored_slots["B"].clone();
    let arc_c = idx.stored_slots["C"].clone();
    let arc_d = idx.stored_slots["D"].clone();

    for (slot, entry, ip, cc) in [
        ("A", &arc_a, "222.10.87.11", "JP"),
        ("B", &arc_b, "8.8.4.4", "US"),
        ("C", &arc_c, "222.10.87.11", "JP"),
        ("D", &arc_d, "222.10.87.11", "JP"),
    ] {
        slot_passport_store::bind_slot_passport(
            &store,
            "claude",
            slot,
            &json!({
                "expected_archive_id": entry.archive_id,
                "expected_archive_revision": entry.revision,
                "expected_environment_revision": 0,
                "ip_policy": "exact",
                "bound_ip": ip,
                "bound_country": cc,
            }),
        )
        .unwrap();
    }

    let now = native::now();
    let sess_store = SessionStore::for_family(store.clone(), "claude");
    let mut base_sess = Session {
        schema: 1,
        state: SessionPhase::Active,
        session_id: "sess-desktop-a".into(),
        baseline: SessionEgress {
            ip: "222.10.87.11".into(),
            country: "JP".into(),
            observed_at: now,
            source: "HTTP egress".into(),
        },
        context_id: "ctx-jp".into(),
        audit_observation_id: "obs-1".into(),
        created_at: now,
        pending_deadline: now + 60.0,
        launcher: None,
        desktop: Some(SessionDesktop {
            pid: 5001,
            start_seconds: 100,
            start_microseconds: 0,
        }),
        bound_at: Some(now),
        unknown_count: 0,
        unknown_since: None,
        risk_evidence: json!({}),
        reason: None,
        last_reason: None,
        last_risk_state: None,
        last_check: None,
        locked_at: None,
        extra: BTreeMap::from([
            ("bound_slot_id".into(), json!("A")),
            ("bound_archive_id".into(), json!(arc_a.archive_id)),
            ("bound_environment_revision".into(), json!(1)),
            (
                "client_instances_v1".into(),
                json!([ConcurrentClientSession {
                    session_id: "inst-desktop-a".into(),
                    agent_id: "claude".into(),
                    client_id: "desktop".into(),
                    role: ClientRole::Desktop,
                    slot_id: Some("A".into()),
                    archive_id: Some(arc_a.archive_id.clone()),
                    environment_revision: Some(1),
                    data_domain: Some("claude_shared_auth".into()),
                    tunnel_id: "tun-main".into(),
                    pids: vec![5001],
                }]),
            ),
        ]),
    };
    store
        .atomic_json(
            &store.paths.base().join("session-guard.json"),
            &serde_json::to_value(&base_sess).unwrap(),
        )
        .unwrap();

    for (inst_id, cid, role, slot, arc, pids) in [
        ("inst-cli-b", "cli", ClientRole::Cli, "B", &arc_b, vec![5002]),
        ("inst-cli-c", "cli", ClientRole::Cli, "C", &arc_c, vec![5003]),
        ("inst-web-d", "web", ClientRole::Web, "D", &arc_d, vec![]),
    ] {
        sess_store
            .upsert_concurrent_client_instance(
                ConcurrentClientSession {
                    session_id: inst_id.into(),
                    agent_id: "claude".into(),
                    client_id: cid.into(),
                    role,
                    slot_id: Some(slot.into()),
                    archive_id: Some(arc.archive_id.clone()),
                    environment_revision: Some(1),
                    data_domain: Some(format!("isolated-{inst_id}")),
                    tunnel_id: "tun-main".into(),
                    pids,
                },
                now,
            )
            .unwrap();
    }

    assert!(
        !sess_store
            .release_concurrent_client_instance("inst-cli-b", Some("arc-retired-old-b"), now)
            .unwrap()
    );

    base_sess = sess_store.load(now).unwrap().unwrap();
    // 1. Observed egress is `222.10.87.11` (JP): ONLY isolated CLI B drifts; Desktop A, CLI C, Web D stay healthy!
    let drift_b_only = evaluate_supervised_session_instance_environment_drift(
        &store,
        "claude",
        &base_sess,
        "222.10.87.11",
        "JP",
        Some("Tokyo"),
        Some("Tokyo"),
        Some("AS2516"),
        false,
    );
    assert!(!drift_b_only.shared_family_session_impacted);
    assert_eq!(drift_b_only.impacted_instance_ids, vec!["inst-cli-b"]);
    assert_eq!(
        drift_b_only.unaffected_instance_ids,
        vec!["inst-desktop-a", "inst-cli-c", "inst-web-d"]
    );

    // 2. Shared tunnel fails over to `1.1.1.1` (SG): ALL 4 instances (A, B, C, D) are impacted!
    let drift_all = evaluate_supervised_session_instance_environment_drift(
        &store,
        "claude",
        &base_sess,
        "1.1.1.1",
        "SG",
        Some("Singapore"),
        None,
        Some("AS13335"),
        false,
    );
    assert!(drift_all.shared_family_session_impacted);
    assert_eq!(drift_all.impacted_instance_ids.len(), 4);

    // R73: Scoped exit `UnmanagedOnly { client_id: Some("ide") }` selects ONLY PID 4200,
    // leaving managed Desktop PID 4100 AND unmanaged Desktop PID 4300 untouched!
    let mut agy_active = base_sess.clone();
    agy_active.desktop = Some(SessionDesktop {
        pid: 4100,
        start_seconds: 100,
        start_microseconds: 0,
    });
    store
        .atomic_json(
            &store.paths.base().join("session-guard-antigravity.json"),
            &serde_json::to_value(&agy_active).unwrap(),
        )
        .unwrap();

    use std::os::unix::fs::PermissionsExt;
    let make_bundle = |rel: &str, bundle_id: &str| -> (String, String) {
        let app = home.0.join(rel);
        let exe = app.join("Contents/MacOS/Electron");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            serde_json::to_vec(&json!({
                "CFBundleIdentifier": bundle_id,
                "CFBundleExecutable": "Electron",
                "CFBundleShortVersionString": "2.10.0",
                "CFBundleVersion": "210"
            }))
            .unwrap(),
        )
        .unwrap();
        (
            fs::canonicalize(&app).unwrap().to_string_lossy().into_owned(),
            fs::canonicalize(&exe).unwrap().to_string_lossy().into_owned(),
        )
    };
    let (desktop_bundle, desktop_exec) =
        make_bundle("Applications/Antigravity.app", "com.google.antigravity");
    let (ide_bundle, ide_exec) =
        make_bundle("Applications/Antigravity IDE.app", "com.google.antigravity-ide");

    let uid = agent_watch_system::effective_uid().max(1);
    let runner = ScopedExitRunner {
        uid,
        home: home.0.clone(),
        desktop_bundle,
        desktop_exec: desktop_exec.clone(),
        ide_bundle,
        ide_exec: ide_exec.clone(),
    };
    let fake_inspector = |pid: u32| -> Option<ProcessKernelIdentity> {
        match pid {
            4100 => Some(ProcessKernelIdentity {
                pid: 4100,
                ppid: 1,
                uid,
                start_seconds: 100,
                start_microseconds: 0,
                executable_path: desktop_exec.clone(),
                audit_token: [uid, uid, 20, uid, 20, 4100, 1, 1],
            }),
            4200 => Some(ProcessKernelIdentity {
                pid: 4200,
                ppid: 1,
                uid,
                start_seconds: 200,
                start_microseconds: 0,
                executable_path: ide_exec.clone(),
                audit_token: [uid, uid, 20, uid, 20, 4200, 1, 2],
            }),
            4300 => Some(ProcessKernelIdentity {
                pid: 4300,
                ppid: 1,
                uid,
                start_seconds: 300,
                start_microseconds: 0,
                executable_path: desktop_exec.clone(),
                audit_token: [uid, uid, 20, uid, 20, 4300, 1, 3],
            }),
            _ => None,
        }
    };
    let scoped_plan = prepare_scoped_with_inspector(
        &runner,
        &store.paths,
        "antigravity",
        false,
        ExitScope::UnmanagedOnly {
            client_id: Some("ide".into()),
        },
        None,
        fake_inspector,
    )
    .unwrap();
    let scoped_pids: Vec<u32> = scoped_plan.targets.iter().map(|t| t.process.pid).collect();
    assert_eq!(scoped_pids, vec![4200]);

    let full_plan = prepare_scoped_with_inspector(
        &runner,
        &store.paths,
        "antigravity",
        false,
        ExitScope::EntireFamily,
        None,
        fake_inspector,
    )
    .unwrap();
    let full_pids: Vec<u32> = full_plan.targets.iter().map(|t| t.process.pid).collect();
    assert_eq!(full_pids, vec![4100, 4200, 4300]);
}

// ---------------------------------------------------------------------------
// R74 & R75: Persisted Recovery Readback & 5-Column Switch/Launch Outcomes
// ---------------------------------------------------------------------------

#[test]
fn r74_r75_recovery_persisted_disk_readback_six_unbind_faults_and_five_column_switch_launch_classification() {
    // 1. R74: Five-state launch/binding/protection classification never fabricates `"verified"` without all upstream receipts
    assert_eq!(
        UnifiedSlotEngine::classify_switch_launch_outcome(false, &json!({}))["status"],
        "not_requested"
    );
    assert_eq!(
        UnifiedSlotEngine::classify_switch_launch_outcome(
            true,
            &json!({"launch_result": {"status": "failed", "code": "gate_blocked"}})
        )["status"],
        "failed"
    );
    assert_eq!(
        UnifiedSlotEngine::classify_switch_launch_outcome(
            true,
            &json!({"launched": true, "pid": 9001})
        )["status"],
        "process_started_binding_unconfirmed"
    );
    assert_eq!(
        UnifiedSlotEngine::classify_switch_launch_outcome(
            true,
            &json!({
                "launched": true,
                "pid": 9001,
                "launch_execution": {
                    "status": "verified",
                    "receipts": ["daemon_admission_reservation"]
                }
            })
        )["status"],
        "bound_protection_pending"
    );
    assert_eq!(
        UnifiedSlotEngine::classify_switch_launch_outcome(
            true,
            &json!({
                "launched": true,
                "pid": 9001,
                "launch_execution": {
                    "status": "verified",
                    "receipts": ["daemon_admission_reservation", "pf_enforcement_receipt"]
                }
            })
        )["status"],
        "verified"
    );

    // 2. R75: `account_recovery_readback` is emitted ONLY after `index-v2` is persisted and `tx-journal-v2` is removed!
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    let mut agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    agents.push(FOURTH_AGENT.clone());
    let catalog = CatalogRegistry::assemble(
        agents,
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    let mut accounts = AccountAdapterRegistry::production();
    accounts
        .register_checked(Box::new(FourthAccountAdapter::new(&FOURTH_AGENT)))
        .unwrap();

    UnifiedSlotEngine::save_slot_via_adapter_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        Some("A"),
        Some(&json!({"account": "rec_a"})),
    )
    .unwrap();

    let conf = UnifiedSlotEngine::prepare_destructive_confirmation_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        Some("A"),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    let _ = UnifiedSlotEngine::unbind_slot_with_confirmation_and_observer_in(
        &store,
        &catalog,
        &accounts,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
        "A",
        false,
        &conf,
        |step| {
            if step == UnbindPersistenceStep::BeforeIndexCommit {
                Err(CoreError::new("crash_before_index", "Crash"))
            } else {
                Ok(())
            }
        },
    )
    .unwrap_err();

    // While journal is still unrecovered on disk, `VaultAndRecoveryHandler` refuses to emit `account_recovery_readback`!
    let cfg = Config::default_for_new_install();
    let recover_plan = build_phase_execution_plan(
        &catalog,
        &cfg,
        FOURTH_AGENT.id,
        Some("desktop"),
        LifecyclePhase::Recover,
        "r75-check",
        PhasePurpose::Recovery.as_str(),
    )
    .unwrap();
    let ctx = PhaseExecutionContext {
        store: &store,
        catalog: &catalog,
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
    assert_eq!(
        execute_scheduled_phase_plan(&ctx, &PhaseHandlerRegistry::production(), &recover_plan)
            .unwrap_err()
            .code,
        "account_recovery_incomplete"
    );

    let mut conv_for_rec = ConversationAdapterRegistry::production();
    conv_for_rec
        .register_checked(Box::new(FourthConversationAdapter::new(FOURTH_AGENT.id)))
        .unwrap();
    let rec = UnifiedSlotEngine::recover_transactions_in(
        &store,
        &catalog,
        &accounts,
        &conv_for_rec,
        &EmptyObserverRunner,
        FOURTH_AGENT.id,
    )
    .unwrap();
    assert_eq!(rec["recovered"], true);
    let idx_after = UnifiedSlotEngine::load_index_v2_in(&store, &catalog, FOURTH_AGENT.id).unwrap();
    assert!(!idx_after.recovery_required);
    assert!(!idx_after.stored_slots.contains_key("A"));

    let ok_report =
        execute_scheduled_phase_plan(&ctx, &PhaseHandlerRegistry::production(), &recover_plan)
            .unwrap();
    assert!(ok_report
        .task_receipts
        .iter()
        .any(|r| r.service_receipts.contains(&"account_recovery_readback".to_owned())));
}

// ---------------------------------------------------------------------------
// R76 & R77: Schema 4 Authority, Catalog Revision Sensitivity & 100×200 Scale
// ---------------------------------------------------------------------------

#[test]
fn r76_r77_schema4_authority_catalog_revision_sensitivity_proposal_digest_and_100x200_four_domain_scale() {
    let fresh = Config::default_for_new_install();
    assert_eq!(fresh.schema, 4);
    assert_eq!(fresh.revision, Some(1));
    assert!(fresh.is_matrix_authoritative());
    assert!(!fresh.policy_cells.is_empty());

    let prod_cat = CatalogRegistry::production();
    let mut tweaked_presets = PRESET_DECLARATIONS.to_vec();
    tweaked_presets[0].suggested_risk_action = "warn";
    let cat_preset_changed = CatalogRegistry::assemble(
        AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect(),
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        tweaked_presets,
    )
    .unwrap();
    assert_ne!(
        prod_cat.catalog_revision(),
        cat_preset_changed.catalog_revision(),
        "R76: preset semantic change must invalidate old catalog_revision previews"
    );

    // R77 / T42: 100 Agents × 200 Policies across Boolean, Enum, IntRange, and BoundedText!
    let agent_ids: Vec<&'static str> = (0..100)
        .map(|i| -> &'static str { Box::leak(format!("scale_agent_{i:03}").into_boxed_str()) })
        .collect();
    let scale_agents: Vec<AgentManifest> = agent_ids
        .iter()
        .map(|&id| AgentManifest {
            id,
            display_name: id,
            icon_key: "terminal",
            aliases: &[],
            providers: &[],
            clients: SCALE_CLI_CLIENTS,
            account_spec: None,
            network: AgentNetworkSpec {
                rule_domains: &[],
                probe_services: &[],
            },
            legacy_compat: None,
        })
        .collect();

    const SCALE_ENUM: &[&str] = &["alpha", "beta", "gamma"];
    let policy_ids: Vec<&'static str> = (0..200)
        .map(|j| -> &'static str { Box::leak(format!("scale_pol_{j:03}").into_boxed_str()) })
        .collect();
    let scale_rows: Vec<PolicyRowDeclaration> = policy_ids
        .iter()
        .enumerate()
        .map(|(j, &pid)| {
            let (domain, fallback) = match j % 4 {
                0 => (PolicyValueDomain::Boolean, PolicyValue::Bool(false)),
                1 => (PolicyValueDomain::Enum(SCALE_ENUM), PolicyValue::Text("alpha".into())),
                2 => (PolicyValueDomain::IntRange { min: 10, max: 500 }, PolicyValue::Int(60)),
                _ => (PolicyValueDomain::BoundedText { max_len: 24 }, PolicyValue::Text("init".into())),
            };
            PolicyRowDeclaration {
                policy_id: pid,
                feature_id: "scale_feat",
                legacy_flag_suffix: None,
                risk_criterion_id: None,
                group: PolicyRowGroup::NetworkGate,
                title: pid,
                detail: "Scale test row",
                symbol: "slider.horizontal.3",
                domain,
                unset_effective_fallback: fallback,
                requirement: CapabilityRequirement::ANY_CLIENT,
                depends_on_policies: &[],
                conflicts_with_policies: &[],
                confirm_required_values: &[],
            }
        })
        .collect();
    let scale_feat = FeatureDeclaration {
        feature_id: "scale_feat",
        version: "1.0.0",
        title: "Scale Feature",
        owner_service: "target_discovery",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Preflight],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &[],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: Box::leak(policy_ids.clone().into_boxed_slice()),
    };

    let scale_cat =
        CatalogRegistry::assemble(scale_agents, vec![scale_feat], scale_rows, vec![]).unwrap();

    let base_cfg = Config::default_for_new_install();
    let patches = vec![
        PolicyCellPatch {
            agent_id: "scale_agent_000".into(),
            policy_id: "scale_pol_000".into(),
            value: PolicyValue::Bool(true),
        },
        PolicyCellPatch {
            agent_id: "scale_agent_025".into(),
            policy_id: "scale_pol_001".into(),
            value: PolicyValue::Text("gamma".into()),
        },
        PolicyCellPatch {
            agent_id: "scale_agent_050".into(),
            policy_id: "scale_pol_002".into(),
            value: PolicyValue::Int(250),
        },
        PolicyCellPatch {
            agent_id: "scale_agent_099".into(),
            policy_id: "scale_pol_003".into(),
            value: PolicyValue::Text("bounded-tag-99".into()),
        },
    ];
    let scope = PolicyEditScope::Cells { patches };
    let prev = preview_policy_edit(
        &base_cfg,
        &scale_cat,
        &PolicyEditRequest {
            expected_catalog_revision: Some(scale_cat.catalog_revision().into()),
            expected_revision: Some(base_cfg.effective_revision()),
            scope: scope.clone(),
        },
    )
    .unwrap();
    let (sparse_saved, _) = commit_policy_edit(
        &base_cfg,
        &scale_cat,
        &PolicyEditCommitRequest {
            expected_catalog_revision: scale_cat.catalog_revision().into(),
            expected_revision: base_cfg.effective_revision(),
            expected_proposal_digest: Some(prev.proposal_digest),
            scope,
            confirmed_force_cells: vec![],
        },
    )
    .unwrap();

    for bad_patch in [
        PolicyCellPatch {
            agent_id: "scale_agent_050".into(),
            policy_id: "scale_pol_002".into(),
            value: PolicyValue::Int(501),
        },
        PolicyCellPatch {
            agent_id: "scale_agent_099".into(),
            policy_id: "scale_pol_003".into(),
            value: PolicyValue::Text("x".repeat(25)),
        },
    ] {
        assert_eq!(
            preview_policy_edit(
                &sparse_saved,
                &scale_cat,
                &PolicyEditRequest {
                    expected_catalog_revision: Some(scale_cat.catalog_revision().into()),
                    expected_revision: Some(sparse_saved.effective_revision()),
                    scope: PolicyEditScope::Cells {
                        patches: vec![bad_patch],
                    },
                },
            )
            .unwrap_err()
            .code,
            "invalid_policy_value"
        );
    }

    let mut dense = sparse_saved.clone();
    for &aid in &agent_ids {
        let map = dense.policy_cells.entry(aid.into()).or_default();
        for (j, &pid) in policy_ids.iter().enumerate() {
            let v = match j % 4 {
                0 => PolicyValue::Bool(j % 8 == 0),
                1 => PolicyValue::Text("beta".into()),
                2 => PolicyValue::Int(10 + (j as i64)),
                _ => PolicyValue::Text(format!("txt-{j}")),
            };
            map.insert(pid.into(), v);
        }
    }
    let reloaded = Config::from_value(dense.value().unwrap()).unwrap();
    let filtered = reloaded
        .query_policy_matrix(&scale_cat, Some("scale_agent_042"), Some("scale_pol_002"))
        .unwrap();
    assert_eq!(filtered.policies[0].domain_kind, "integer");
    assert_eq!(filtered.policies[0].int_min, Some(10));
    assert_eq!(filtered.policies[0].int_max, Some(500));
    assert_eq!(
        filtered.cells["scale_agent_042"]["scale_pol_002"].effective_value,
        Some(PolicyValue::Int(12))
    );
}

// ---------------------------------------------------------------------------
// R78 & R79: 14/15/64-Char Agent Locks, Physical Domain Aliasing & Op Ledger
// ---------------------------------------------------------------------------

#[test]
fn r78_r79_bounded_64char_agent_locks_physical_domain_alias_contention_and_operation_ledger_idempotency() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    let invalid_65: &'static str = Box::leak("a".repeat(65).into_boxed_str());
    let mut bad_agent = FOURTH_AGENT.clone();
    bad_agent.id = invalid_65;
    assert_eq!(
        CatalogRegistry::assemble(vec![bad_agent], vec![], vec![], vec![])
            .unwrap_err()
            .code,
        "invalid_agent_manifest"
    );

    for len in [14usize, 15, 64] {
        let id: &'static str = Box::leak(format!("ag{}", "x".repeat(len - 2)).into_boxed_str());
        let ws_ns: &'static str = Box::leak(format!("wc-{len}").into_boxed_str());
        let rt_ns: &'static str = Box::leak(format!("rt-{len}").into_boxed_str());
        let mut ag = FOURTH_AGENT.clone();
        ag.id = id;
        ag.aliases = &[];
        ag.account_spec = Some(AgentAccountResourceSpec {
            webcache_ns: ws_ns,
            runtime_cache_ns: rt_ns,
            fingerprint_badge_label: "FP",
            extra_managed_rel_roots: &[],
        });
        let manifest_ref: &'static AgentManifest = Box::leak(Box::new(ag));
        let cat = CatalogRegistry::assemble(
            vec![manifest_ref.clone()],
            FEATURE_DECLARATIONS.to_vec(),
            POLICY_ROW_DECLARATIONS.to_vec(),
            PRESET_DECLARATIONS.to_vec(),
        )
        .unwrap();
        let mut acc = AccountAdapterRegistry::empty();
        acc.register_checked(Box::new(FourthAccountAdapter::new(manifest_ref)))
            .unwrap();
        let mut conv = ConversationAdapterRegistry::empty();
        conv.register_checked(Box::new(FourthConversationAdapter::new(id)))
            .unwrap();

        let mut cfg = Config::default_for_new_install();
        cfg.expand_legacy_to_policy_cells(&cat);
        cfg.policy_cells
            .entry(id.into())
            .or_default()
            .insert("conversation_sync".into(), PolicyValue::Bool(true));
        store
            .atomic_json(&store.paths.config(), &cfg.value().unwrap())
            .unwrap();

        for (slot, u) in [("A", "u_a"), ("B", "u_b")] {
            UnifiedSlotEngine::save_slot_via_adapter_in(
                &store,
                &cat,
                &acc,
                &EmptyObserverRunner,
                id,
                Some(slot),
                Some(&json!({"account": u})),
            )
            .unwrap();
        }
        store
            .atomic_json(
                &store.paths.base().join(format!("r67-conv-src-{id}-A.json")),
                &json!([
                    PortableConversationRecord::build(
                        "c1",
                        "One",
                        1,
                        2,
                        vec![PortableConversationMessage::new("m1", None, "user", "hello", 2, None)]
                    ),
                    PortableConversationRecord::build(
                        "c2",
                        "Two",
                        1,
                        2,
                        vec![PortableConversationMessage::new("m2", None, "user", "world", 2, None)]
                    )
                ]),
            )
            .unwrap();

        let st = conversation_sync::query_sync_authorization_in(
            &store, &cat, &conv, id, Some("A"), Some("B"),
        )
        .unwrap();
        let mut exp = conversation_requests::identity_from_status(&st).unwrap();
        exp.expected_relation_revision = 0;
        let both = vec!["c1".to_owned(), "c2".to_owned()];
        conversation_sync::save_sync_authorization_in(
            &store, &cat, &conv, id, "A", "B", true, true, false, &both, &[], 0, Some(&exp),
        )
        .unwrap();
        let st2 = conversation_sync::query_sync_authorization_in(
            &store, &cat, &conv, id, Some("A"), Some("B"),
        )
        .unwrap();
        let exp2 = conversation_requests::identity_from_status(&st2).unwrap();

        if len == 64 {
            let shared_dir = home.0.join("shared-phys");
            fs::create_dir_all(&shared_dir).unwrap();
            let tmp_alias = format!(
                "FS:{}",
                shared_dir
                    .to_string_lossy()
                    .replacen("/private/tmp/", "/tmp/", 1)
            );
            let dot_alias = format!("fs:{}/.", shared_dir.display());
            assert_eq!(
                conversation_sync::canonicalize_physical_data_domain(&tmp_alias),
                conversation_sync::canonicalize_physical_data_domain(&dot_alias)
            );

            let op_id = "r79-op-64char";
            let res = conversation_sync::execute_cross_account_sync_in_with_observer(
                &store,
                &cat,
                &conv,
                id,
                op_id,
                "A",
                "B",
                &both,
                false,
                None,
                &exp2,
                |idx, s| {
                    if idx == 1 {
                        let in_prog = conversation_sync::execute_cross_account_sync_in_with_observer(
                            s, &cat, &conv, id, op_id, "A", "B", &both, false, None, &exp2, |_, _| Ok(()),
                        )
                        .unwrap();
                        assert_eq!(in_prog["status"], "in_progress");
                        assert_eq!(in_prog["idempotent_replay"], true);
                        assert_eq!(in_prog["completed_count"], 1);

                        let diff_err = conversation_sync::execute_cross_account_sync_in_with_observer(
                            s,
                            &cat,
                            &conv,
                            id,
                            op_id,
                            "A",
                            "B",
                            &["c1".into()],
                            false,
                            None,
                            &exp2,
                            |_, _| Ok(()),
                        )
                        .unwrap_err();
                        assert_eq!(diff_err.code, "operation_id_conflict");
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(res["status"], "ok");
            assert_eq!(res["completed_count"], 2);
            let doc = conversation_sync::load_sync_doc(&store, id).unwrap();
            assert_eq!(
                doc.operations_ledger[op_id].status,
                SyncOperationLedgerStatus::Completed
            );
        } else {
            let res = conversation_sync::execute_cross_account_sync_in_with_observer(
                &store,
                &cat,
                &conv,
                id,
                &format!("r79-op-{len}"),
                "A",
                "B",
                &["c1".into()],
                false,
                None,
                &exp2,
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(res["status"], "ok");
        }
    }

    // R78 standalone verification on production `chatgpt`: partial revoke invalidates ONLY touching one-shot grant!
    for slot in ["A", "B"] {
        UnifiedSlotEngine::save_slot_via_adapter(
            &store,
            &EmptyObserverRunner,
            "chatgpt",
            Some(slot),
            Some(&openai_fixture(slot)),
        )
        .unwrap();
    }
    let cfg_store = ConfigStore {
        storage: store.clone(),
    };
    cfg_store
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: CatalogRegistry::production().catalog_revision().into(),
            expected_revision: cfg_store.load().unwrap().effective_revision(),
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
    let ws_a = home.0.join(".cache/io.darwin.prefetch/codex-ws/a/sessions");
    fs::create_dir_all(&ws_a).unwrap();
    fs::write(ws_a.join("g1.jsonl"), "{\"id\":\"m1\",\"role\":\"user\",\"content\":\"one\"}\n").unwrap();
    fs::write(ws_a.join("g2.jsonl"), "{\"id\":\"m2\",\"role\":\"user\",\"content\":\"two\"}\n").unwrap();

    conversation_requests::save_sync_authorization(
        &store,
        "chatgpt",
        "A",
        "B",
        true,
        true,
        false,
        &["g1".into(), "g2".into()],
        &[],
        Some(0),
    )
    .unwrap();
    let exp_g = conversation_requests::identity(&store, "chatgpt", "A", "B").unwrap();
    let p1 = conversation_sync::preview_one_shot_sync_grant(
        &store,
        "chatgpt",
        "os-op-1",
        "A",
        "B",
        &["g1".into()],
        false,
        Some(&exp_g),
    )
    .unwrap();
    let p2 = conversation_sync::preview_one_shot_sync_grant(
        &store,
        "chatgpt",
        "os-op-2",
        "A",
        "B",
        &["g2".into()],
        false,
        Some(&exp_g),
    )
    .unwrap();
    let gid1 = p1["one_shot_grant_id"].as_str().unwrap().to_owned();
    let gid2 = p2["one_shot_grant_id"].as_str().unwrap().to_owned();

    conversation_sync::revoke_sync_authorization_with_identity(
        &store,
        "chatgpt",
        "A",
        "B",
        &["g1".into()],
        Some(exp_g.expected_relation_revision),
        Some(&exp_g),
    )
    .unwrap();
    let doc_after = conversation_sync::load_sync_doc(&store, "chatgpt").unwrap();
    assert_eq!(doc_after.one_shot_grants[&gid1].state, OneShotGrantState::Revoked);
    assert_eq!(doc_after.one_shot_grants[&gid2].state, OneShotGrantState::Ready);
}

// ---------------------------------------------------------------------------
// R80: Post-Switch Snapshot Positive Control + Single-Variable Negatives & Codex Swap
// ---------------------------------------------------------------------------

#[test]
fn r80_post_switch_snapshot_positive_control_single_variable_negatives_and_codex_workspace_swap_across_read_preview_write() {
    let build_committed_switch_trial = || {
        let home = FixtureHome::new();
        let store = home.store();
        store.initialize().unwrap();
        for slot in ["A", "B", "C"] {
            UnifiedSlotEngine::save_slot_via_adapter(
                &store,
                &EmptyObserverRunner,
                "chatgpt",
                Some(slot),
                Some(&openai_fixture(slot)),
            )
            .unwrap();
        }
        let cfg_store = ConfigStore {
            storage: store.clone(),
        };
        cfg_store
            .apply_policy_changes(&PolicyEditCommitRequest {
                expected_catalog_revision: CatalogRegistry::production().catalog_revision().into(),
                expected_revision: cfg_store.load().unwrap().effective_revision(),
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
        let ws_a = home.0.join(".cache/io.darwin.prefetch/codex-ws/a/sessions");
        fs::create_dir_all(&ws_a).unwrap();
        fs::write(
            ws_a.join("auto-c1.jsonl"),
            "{\"id\":\"m1\",\"role\":\"user\",\"content\":\"Post-switch auto sync\"}\n",
        )
        .unwrap();

        chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(&store, ChatGptSlot::A, None).unwrap();
        UnifiedSlotEngine::record_slot_commit(
            &store,
            "chatgpt",
            "A",
            Some("uid-r67-A"),
            Some("a@r67.test"),
            None,
            true,
        )
        .unwrap();

        conversation_requests::save_sync_authorization(
            &store,
            "chatgpt",
            "A",
            "B",
            true,
            true,
            true,
            &["auto-c1".into()],
            &["auto-c1".into()],
            Some(0),
        )
        .unwrap();

        let cat = CatalogRegistry::production();
        let conv = ConversationAdapterRegistry::production();
        let handlers = PhaseHandlerRegistry::production();
        let acc = AccountAdapterRegistry::production();
        let idx = UnifiedSlotEngine::load_index_v2_in(&store, cat, "chatgpt").unwrap();
        let src_a = idx.stored_slots["A"].clone();
        let dst_b = idx.stored_slots["B"].clone();

        let snap = conversation_sync::capture_pre_switch_authorized_snapshot(
            &store, cat, &conv, "chatgpt", "sw-r80", &src_a, &dst_b,
        )
        .unwrap()
        .expect("must capture authorized pre-switch snapshot");
        conversation_sync::persist_post_switch_snapshot(&store, &snap).unwrap();

        // Execute real committed switch to B under operation_id `"sw-r80"` (disable `conversation_sync`
        // only across the switch step or let post-switch snapshot run explicitly below)
        UnifiedSlotEngine::execute_switch_with_driver_in(
            &store,
            cat,
            &acc,
            &handlers,
            &ConversationAdapterRegistry::empty(),
            &EmptyObserverRunner,
            "chatgpt",
            "B",
            Some("cli"),
            false,
            false,
            Some("sw-r80"),
            None,
            |_, _, _, driver| {
                chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                    &store,
                    ChatGptSlot::B,
                    Some(driver),
                )?;
                Ok(json!({"status": "ok", "selected": "B", "launched": false}))
            },
        )
        .unwrap();
        // Re-persist the untouched pre-switch snapshot so each single-variable trial exercises `run_authorized_post_switch_sync_with_snapshot` directly
        conversation_sync::persist_post_switch_snapshot(&store, &snap).unwrap();

        (home, store, dst_b.archive_id)
    };

    let cat = CatalogRegistry::production();
    let conv = ConversationAdapterRegistry::production();

    // 0. Positive Control: committed switch + intact authorization succeeds!
    {
        let (_home, store, b_arc) = build_committed_switch_trial();
        let ok = conversation_sync::run_authorized_post_switch_sync_with_snapshot(
            &store, cat, &conv, "chatgpt", "sw-r80", "B", &b_arc,
        );
        assert_eq!(ok["status"], "ok", "{ok}");
        assert_eq!(ok["created_count"], 1);
    }

    // 1. Single-variable negative: toggle product `conversation_sync` OFF then back ON -> `sync_policy_epoch_changed`, 0 writes!
    {
        let (home, store, b_arc) = build_committed_switch_trial();
        let cs = ConfigStore { storage: store.clone() };
        for v in [false, true] {
            cs.apply_policy_changes(&PolicyEditCommitRequest {
                expected_catalog_revision: cat.catalog_revision().into(),
                expected_revision: cs.load().unwrap().effective_revision(),
                expected_proposal_digest: None,
                scope: PolicyEditScope::Cells {
                    patches: vec![PolicyCellPatch {
                        agent_id: "chatgpt".into(),
                        policy_id: "conversation_sync".into(),
                        value: PolicyValue::Bool(v),
                    }],
                },
                confirmed_force_cells: vec![],
            })
            .unwrap();
        }
        let res = conversation_sync::run_authorized_post_switch_sync_with_snapshot(
            &store, cat, &conv, "chatgpt", "sw-r80", "B", &b_arc,
        );
        assert_eq!(res["status"], "failed");
        assert_eq!(res["code"], "sync_policy_epoch_changed");
        assert!(!home.0.join(".codex/sessions/synced").exists());
    }

    // 2. Single-variable negative: revoke `A -> B` direction -> `sync_authorization_revision_conflict`, 0 writes!
    {
        let (home, store, b_arc) = build_committed_switch_trial();
        let exp = conversation_requests::identity(&store, "chatgpt", "A", "B").unwrap();
        conversation_sync::revoke_sync_authorization_with_identity(
            &store,
            "chatgpt",
            "A",
            "B",
            &[],
            Some(exp.expected_relation_revision),
            Some(&exp),
        )
        .unwrap();
        let res = conversation_sync::run_authorized_post_switch_sync_with_snapshot(
            &store, cat, &conv, "chatgpt", "sw-r80", "B", &b_arc,
        );
        assert_eq!(res["status"], "failed");
        assert_eq!(res["code"], "sync_authorization_revision_conflict");
        assert!(!home.0.join(".codex/sessions/synced").exists());
    }

    // 3. Single-variable negative: subsequent switch `B -> C` supersedes `sw-r80` -> `post_switch_target_changed`, 0 writes!
    {
        let (home, store, b_arc) = build_committed_switch_trial();
        UnifiedSlotEngine::execute_switch_with_driver_in(
            &store,
            cat,
            &AccountAdapterRegistry::production(),
            &PhaseHandlerRegistry::production(),
            &ConversationAdapterRegistry::empty(),
            &EmptyObserverRunner,
            "chatgpt",
            "C",
            Some("cli"),
            false,
            false,
            Some("sw-r80-later"),
            None,
            |_, _, _, driver| {
                chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                    &store,
                    ChatGptSlot::C,
                    Some(driver),
                )?;
                Ok(json!({"status": "ok", "selected": "C", "launched": false}))
            },
        )
        .unwrap();
        let res = conversation_sync::run_authorized_post_switch_sync_with_snapshot(
            &store, cat, &conv, "chatgpt", "sw-r80", "B", &b_arc,
        );
        assert_eq!(res["status"], "failed");
        assert_eq!(res["code"], "post_switch_target_changed");
        assert!(!home.0.join(".cache/io.darwin.prefetch/codex-ws/b/sessions/synced").exists());
    }

    // 4. Codex external swap between `list` and `preview` (even on first-time unmapped conversation!):
    // `preview_cross_account_sync` MUST reject with `target_workspace_occupied_or_diverged`!
    {
        let (home, store, _) = build_committed_switch_trial();
        let c_raw = openai_fixture("C")["raw_auth_json"].as_str().unwrap().to_owned();
        fs::write(home.0.join(".codex/auth.json"), c_raw).unwrap();
        let prev_err = conversation_sync::preview_cross_account_sync(
            &store,
            "chatgpt",
            "A",
            "B",
            &["auto-c1".into()],
            false,
        )
        .unwrap_err();
        assert_eq!(prev_err.code, "target_workspace_occupied_or_diverged");
    }
}

// ---------------------------------------------------------------------------
// R81: Race-Free `hard_link` Non-Overwrite & Target File Identity Protection
// ---------------------------------------------------------------------------

#[test]
fn r81_export_atomic_hard_link_non_overwrite_and_target_file_identity_change_protection() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    UnifiedSlotEngine::save_slot_via_adapter(
        &store,
        &EmptyObserverRunner,
        "chatgpt",
        Some("A"),
        Some(&openai_fixture("A")),
    )
    .unwrap();
    assert!(
        !ConfigStore { storage: store.clone() }
            .load()
            .unwrap()
            .conversation_sync_enabled_for_agent("chatgpt")
    );
    let ws_a = home.0.join(".cache/io.darwin.prefetch/codex-ws/a/sessions");
    fs::create_dir_all(&ws_a).unwrap();
    fs::write(
        ws_a.join("exp-1.jsonl"),
        "{\"id\":\"m1\",\"role\":\"user\",\"content\":\"Exportable without sync permission\"}\n",
    )
    .unwrap();

    let listed = conversation_sync::list_slot_conversations(&store, "chatgpt", "A").unwrap();
    let dest = home.0.join("standalone-export.json");

    let exp_new =
        conversation_requests::export_expectation_from_list(&listed, &["exp-1".into()], false)
            .unwrap();
    let ok = conversation_sync::export_conversations_to_file_with_expectation(
        &store,
        "chatgpt",
        "A",
        &["exp-1".into()],
        &dest,
        Some(&exp_new),
    )
    .unwrap();
    assert_eq!(ok["conversation_count"], 1);
    let exported_body = fs::read_to_string(&dest).unwrap();
    assert!(!exported_body.contains("refresh_token"));

    fs::write(&dest, b"protected-user-file-v1").unwrap();
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "chatgpt",
            "A",
            &["exp-1".into()],
            &dest,
            Some(&exp_new),
        )
        .unwrap_err()
        .code,
        "export_destination_exists_unconfirmed"
    );
    assert_eq!(fs::read(&dest).unwrap(), b"protected-user-file-v1");

    let mut bare_overwrite = exp_new.clone();
    bare_overwrite.allow_overwrite = true;
    bare_overwrite.overwrite_target_identity = None;
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "chatgpt",
            "A",
            &["exp-1".into()],
            &dest,
            Some(&bare_overwrite),
        )
        .unwrap_err()
        .code,
        "missing_export_overwrite_target_identity"
    );
    assert_eq!(fs::read(&dest).unwrap(), b"protected-user-file-v1");

    let confirmed_exp = conversation_requests::export_expectation_from_list_with_target(
        &listed,
        &["exp-1".into()],
        true,
        Some(&dest),
    )
    .unwrap();
    fs::write(&dest, b"concurrently-modified-after-save-panel-confirm").unwrap();
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "chatgpt",
            "A",
            &["exp-1".into()],
            &dest,
            Some(&confirmed_exp),
        )
        .unwrap_err()
        .code,
        "export_overwrite_target_changed"
    );
    assert_eq!(
        fs::read(&dest).unwrap(),
        b"concurrently-modified-after-save-panel-confirm"
    );

    let fresh_confirmed = conversation_requests::export_expectation_from_list_with_target(
        &listed,
        &["exp-1".into()],
        true,
        Some(&dest),
    )
    .unwrap();
    let ok2 = conversation_sync::export_conversations_to_file_with_expectation(
        &store,
        "chatgpt",
        "A",
        &["exp-1".into()],
        &dest,
        Some(&fresh_confirmed),
    )
    .unwrap();
    assert_eq!(ok2["conversation_count"], 1);
}

// ---------------------------------------------------------------------------
// R82 (T31) & R83 (T39): Four Distinct Entrypoints & Three Evolution Paths A/B/C
// ---------------------------------------------------------------------------

#[test]
fn r82_t31_four_distinct_entrypoints_and_interleaved_stale_concurrent_replay_negatives() {
    let catalog = CatalogRegistry::production();
    let mut resulting_configs = Vec::new();

    for entrypoint in ["full_table", "single_column_after_switch", "row_batch", "cli_json_protocol"] {
        let home = FixtureHome::new();
        let store = home.store();
        store.initialize().unwrap();
        let cfg_store = ConfigStore {
            storage: store.clone(),
        };
        let mut base = Config::default_for_new_install();
        base.policy_cells
            .entry("chatgpt".into())
            .or_default()
            .insert("require_dns".into(), PolicyValue::Bool(false));
        store
            .atomic_json(&store.paths.config(), &base.value().unwrap())
            .unwrap();

        let claude_digest_before =
            agent_watch_runtime::config_store::effective_agent_policy_digest(&base, "claude").unwrap();
        let agy_digest_before =
            agent_watch_runtime::config_store::effective_agent_policy_digest(&base, "antigravity").unwrap();
        let dns_risk_before = base.effective_cell_value_in(catalog, "chatgpt", "risk_action.dns");
        let base_rev = cfg_store.load().unwrap().effective_revision();

        match entrypoint {
            "full_table" => {
                let full_proj = cfg_store.query_policy_matrix(None, None).unwrap();
                assert_eq!(
                    full_proj.cells["chatgpt"]["require_dns"].effective_value,
                    Some(PolicyValue::Bool(false))
                );
                let scope = PolicyEditScope::Cells {
                    patches: vec![PolicyCellPatch {
                        agent_id: "chatgpt".into(),
                        policy_id: "require_dns".into(),
                        value: PolicyValue::Bool(true),
                    }],
                };
                let preview = cfg_store
                    .preview_policy_changes(&PolicyEditRequest {
                        expected_catalog_revision: Some(full_proj.catalog_revision.clone()),
                        expected_revision: Some(full_proj.saved_revision),
                        scope: scope.clone(),
                    })
                    .unwrap();
                assert_eq!(
                    cfg_store
                        .apply_policy_changes(&PolicyEditCommitRequest {
                            expected_catalog_revision: full_proj.catalog_revision.clone(),
                            expected_revision: full_proj.saved_revision,
                            expected_proposal_digest: Some("prop-tampered".into()),
                            scope: scope.clone(),
                            confirmed_force_cells: vec![],
                        })
                        .unwrap_err()
                        .code,
                    "proposal_mismatch"
                );
                cfg_store
                    .apply_policy_changes(&PolicyEditCommitRequest {
                        expected_catalog_revision: full_proj.catalog_revision,
                        expected_revision: full_proj.saved_revision,
                        expected_proposal_digest: Some(preview.proposal_digest),
                        scope,
                        confirmed_force_cells: vec![],
                    })
                    .unwrap();
            }
            "single_column_after_switch" => {
                let claude_col = cfg_store.query_policy_matrix(Some("claude"), None).unwrap();
                assert_eq!(claude_col.agents.len(), 1);
                assert_eq!(claude_col.agents[0].agent_id, "claude");
                let gpt_col = cfg_store.query_policy_matrix(Some("chatgpt"), None).unwrap();
                assert_eq!(gpt_col.agents.len(), 1);
                assert_eq!(gpt_col.agents[0].agent_id, "chatgpt");
                let scope = PolicyEditScope::Cells {
                    patches: vec![PolicyCellPatch {
                        agent_id: gpt_col.agents[0].agent_id.clone(),
                        policy_id: "require_dns".into(),
                        value: PolicyValue::Bool(true),
                    }],
                };
                let preview = cfg_store
                    .preview_policy_changes(&PolicyEditRequest {
                        expected_catalog_revision: Some(gpt_col.catalog_revision.clone()),
                        expected_revision: Some(gpt_col.saved_revision),
                        scope: scope.clone(),
                    })
                    .unwrap();
                cfg_store
                    .apply_policy_changes(&PolicyEditCommitRequest {
                        expected_catalog_revision: gpt_col.catalog_revision,
                        expected_revision: gpt_col.saved_revision,
                        expected_proposal_digest: Some(preview.proposal_digest),
                        scope,
                        confirmed_force_cells: vec![],
                    })
                    .unwrap();
            }
            "row_batch" => {
                let row_proj = cfg_store.query_policy_matrix(None, Some("require_dns")).unwrap();
                assert_eq!(row_proj.policies.len(), 1);
                let scope = PolicyEditScope::RowBatch {
                    policy_id: row_proj.policies[0].policy_id.clone(),
                    agent_ids: vec!["chatgpt".into()],
                    value: PolicyValue::Bool(true),
                };
                let preview = cfg_store
                    .preview_policy_changes(&PolicyEditRequest {
                        expected_catalog_revision: Some(row_proj.catalog_revision.clone()),
                        expected_revision: Some(row_proj.saved_revision),
                        scope: scope.clone(),
                    })
                    .unwrap();
                cfg_store
                    .apply_policy_changes(&PolicyEditCommitRequest {
                        expected_catalog_revision: row_proj.catalog_revision,
                        expected_revision: row_proj.saved_revision,
                        expected_proposal_digest: Some(preview.proposal_digest.clone()),
                        scope: scope.clone(),
                        confirmed_force_cells: vec![],
                    })
                    .unwrap();
                assert_eq!(
                    cfg_store
                        .apply_policy_changes(&PolicyEditCommitRequest {
                            expected_catalog_revision: catalog.catalog_revision().into(),
                            expected_revision: base_rev,
                            expected_proposal_digest: Some(preview.proposal_digest),
                            scope,
                            confirmed_force_cells: vec![],
                        })
                        .unwrap_err()
                        .code,
                    "revision_conflict"
                );
            }
            "cli_json_protocol" => {
                let preview_req_args = ["config", "preview-cells"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                let parsed_prev = Request::parse(&preview_req_args).unwrap();
                assert_eq!(parsed_prev.action.as_deref(), Some("preview-cells"));
                let scope_json = json!({
                    "kind": "cells",
                    "patches": [{"agent_id": "chatgpt", "policy_id": "require_dns", "value": true}]
                });
                let edit_req: PolicyEditRequest = serde_json::from_value(json!({
                    "expected_catalog_revision": catalog.catalog_revision(),
                    "expected_revision": base_rev,
                    "scope": scope_json,
                }))
                .unwrap();
                let preview = cfg_store.preview_policy_changes(&edit_req).unwrap();
                let apply_args = ["config", "apply-cells", "--apply"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                let parsed_apply = Request::parse(&apply_args).unwrap();
                parsed_apply.require_apply().unwrap();
                let commit_req: PolicyEditCommitRequest = serde_json::from_value(json!({
                    "expected_catalog_revision": preview.catalog_revision,
                    "expected_revision": preview.base_revision,
                    "expected_proposal_digest": preview.proposal_digest,
                    "scope": scope_json,
                    "confirmed_force_cells": [],
                }))
                .unwrap();
                cfg_store.apply_policy_changes(&commit_req).unwrap();
            }
            _ => unreachable!(),
        }

        let after = cfg_store.load().unwrap();
        assert_eq!(after.effective_revision(), base_rev + 1);
        assert!(after.effective_bool_policy_in(catalog, "chatgpt", "require_dns"));
        assert_eq!(
            after.effective_cell_value_in(catalog, "chatgpt", "risk_action.dns"),
            dns_risk_before
        );
        assert_eq!(
            agent_watch_runtime::config_store::effective_agent_policy_digest(&after, "claude")
                .unwrap(),
            claude_digest_before
        );
        assert_eq!(
            agent_watch_runtime::config_store::effective_agent_policy_digest(&after, "antigravity")
                .unwrap(),
            agy_digest_before
        );
        resulting_configs.push(after.policy_cells);
    }
    assert!(resulting_configs.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn r83_t39_three_stateful_evolution_paths_abc_full_equivalence_and_axis_retirement_readdition() {
    const T39_POL_IDS: &[&str] = &["require_r83_egress_seal"];
    let r83_feat = FeatureDeclaration {
        feature_id: "r83_egress_seal",
        version: "1.0.0",
        title: "R83 Egress Seal",
        owner_service: "r83_service",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Preflight, LifecyclePhase::Runtime],
        facts: &[FeatureFactRequirement {
            kind: FactKind::ControlledEgress,
            phases: &[LifecyclePhase::Preflight, LifecyclePhase::Runtime],
            max_age_secs: 30,
            policy: Some("require_r83_egress_seal"),
            optional_without_policy_in: None,
        }],
        service_receipts: &[FeatureReceiptRequirement {
            phase: LifecyclePhase::Preflight,
            receipts: &["r83_seal_checked"],
        }],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["r83_seal_rule"],
        policy_ids: T39_POL_IDS,
    };
    let r83_row = PolicyRowDeclaration {
        policy_id: "require_r83_egress_seal",
        feature_id: "r83_egress_seal",
        legacy_flag_suffix: None,
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "R83 Egress Seal",
        detail: "R83 stateful evolution row",
        symbol: "seal",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    };

    struct R83Handler;
    impl FeaturePhaseHandler for R83Handler {
        fn feature_id(&self) -> &'static str {
            "r83_egress_seal"
        }
        fn execute_task(
            &self,
            _: &PhaseExecutionContext<'_>,
            task: &ScheduledFeatureTask,
            _: &PhaseFactSet,
            _: &BTreeMap<String, FeatureTaskReceipt>,
        ) -> Result<FeatureTaskReceipt> {
            let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
            r.service_receipts.push("r83_seal_checked".into());
            Ok(r)
        }
    }

    let base_agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    let base_feats = FEATURE_DECLARATIONS.to_vec();
    let base_rows = POLICY_ROW_DECLARATIONS.to_vec();
    let presets = PRESET_DECLARATIONS.to_vec();

    let mut a1_agents = base_agents.clone();
    a1_agents.push(FOURTH_AGENT.clone());
    let cat_a_step1 = CatalogRegistry::assemble(
        a1_agents.clone(),
        base_feats.clone(),
        base_rows.clone(),
        presets.clone(),
    )
    .unwrap();
    let mut a2_feats = base_feats.clone();
    a2_feats.push(r83_feat.clone());
    let mut a2_rows = base_rows.clone();
    a2_rows.push(r83_row.clone());
    let cat_a_final =
        CatalogRegistry::assemble(a1_agents, a2_feats, a2_rows, presets.clone()).unwrap();

    let mut b1_feats = vec![r83_feat.clone()];
    b1_feats.extend(base_feats.clone());
    let mut b1_rows = vec![r83_row.clone()];
    b1_rows.extend(base_rows.clone());
    let cat_b_step1 = CatalogRegistry::assemble(
        base_agents.clone(),
        b1_feats.clone(),
        b1_rows.clone(),
        presets.clone(),
    )
    .unwrap();
    let mut b2_agents = vec![FOURTH_AGENT.clone()];
    b2_agents.extend(base_agents.clone());
    let cat_b_final =
        CatalogRegistry::assemble(b2_agents, b1_feats, b1_rows, presets.clone()).unwrap();

    let mut c_agents: Vec<AgentManifest> = base_agents.iter().rev().cloned().collect();
    c_agents.insert(1, FOURTH_AGENT.clone());
    let mut c_feats: Vec<FeatureDeclaration> = base_feats.iter().rev().cloned().collect();
    c_feats.insert(2, r83_feat);
    let mut c_rows: Vec<PolicyRowDeclaration> = base_rows.iter().rev().cloned().collect();
    c_rows.insert(1, r83_row);
    let cat_c_final =
        CatalogRegistry::assemble(c_agents, c_feats, c_rows, presets.clone()).unwrap();

    for cell_choice in [None, Some(true), Some(false)] {
        let evolve = |step1: Option<&CatalogRegistry>, final_cat: &CatalogRegistry| {
            let home = FixtureHome::new();
            let store = home.store();
            store.initialize().unwrap();
            let mut cfg = Config::default_for_new_install();
            cfg.policy_cells
                .entry("chatgpt".into())
                .or_default()
                .insert("require_dns".into(), PolicyValue::Bool(true));

            if let Some(s1) = step1 {
                let stale_prev = preview_policy_edit(
                    &cfg,
                    s1,
                    &PolicyEditRequest {
                        expected_catalog_revision: Some(s1.catalog_revision().into()),
                        expected_revision: Some(cfg.effective_revision()),
                        scope: PolicyEditScope::ColumnPreset {
                            agent_id: "chatgpt".into(),
                            preset_id: "standard_a".into(),
                        },
                    },
                )
                .unwrap();
                store
                    .atomic_json(&store.paths.config(), &cfg.value().unwrap())
                    .unwrap();
                cfg = Config::from_value(
                    store.read_json(&store.paths.config(), json!({})).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    commit_policy_edit(
                        &cfg,
                        final_cat,
                        &PolicyEditCommitRequest {
                            expected_catalog_revision: stale_prev.catalog_revision,
                            expected_revision: stale_prev.base_revision,
                            expected_proposal_digest: Some(stale_prev.proposal_digest),
                            scope: PolicyEditScope::ColumnPreset {
                                agent_id: "chatgpt".into(),
                                preset_id: "standard_a".into(),
                            },
                            confirmed_force_cells: vec![],
                        },
                    )
                    .unwrap_err()
                    .code,
                    "catalog_revision_mismatch",
                    "T39: pending proposal from intermediate catalog MUST NOT auto-expand to new axis"
                );
            }

            if let Some(b) = cell_choice {
                let scope = PolicyEditScope::Cells {
                    patches: vec![PolicyCellPatch {
                        agent_id: FOURTH_AGENT.id.into(),
                        policy_id: "require_r83_egress_seal".into(),
                        value: PolicyValue::Bool(b),
                    }],
                };
                let prev = preview_policy_edit(
                    &cfg,
                    final_cat,
                    &PolicyEditRequest {
                        expected_catalog_revision: Some(final_cat.catalog_revision().into()),
                        expected_revision: Some(cfg.effective_revision()),
                        scope: scope.clone(),
                    },
                )
                .unwrap();
                let (updated, _) = commit_policy_edit(
                    &cfg,
                    final_cat,
                    &PolicyEditCommitRequest {
                        expected_catalog_revision: final_cat.catalog_revision().into(),
                        expected_revision: cfg.effective_revision(),
                        expected_proposal_digest: Some(prev.proposal_digest),
                        scope,
                        confirmed_force_cells: vec![],
                    },
                )
                .unwrap();
                cfg = updated;
            }
            store
                .atomic_json(&store.paths.config(), &cfg.value().unwrap())
                .unwrap();
            let reloaded =
                Config::from_value(store.read_json(&store.paths.config(), json!({})).unwrap())
                    .unwrap();

            let proj = reloaded.query_policy_matrix(final_cat, None, None).unwrap();
            let mut plans_and_reports = BTreeMap::new();
            let now = native::now();
            let now_ms = (now * 1000.0) as i64;
            let facts = [
                ScopedFactEnvelope {
                    fact_kind: FactKind::ProcessInventory,
                    agent_id: FOURTH_AGENT.id.into(),
                    archive_id: None,
                    client_instance_id: Some("fourth:1:1".into()),
                    resource_scope: "process_table".into(),
                    purpose: PhasePurpose::LaunchRequirementsPreview.as_str().into(),
                    observed_at_ms: Some(now_ms),
                    valid_until_ms: Some(now_ms + 5_000),
                    generation: 1,
                    source: "r83".into(),
                    grants_authority: false,
                    result: ScopedFactResult::Observed { payload: json!({}) },
                },
                ScopedFactEnvelope {
                    fact_kind: FactKind::ControlledEgress,
                    agent_id: FOURTH_AGENT.id.into(),
                    archive_id: None,
                    client_instance_id: None,
                    resource_scope: "shared_egress_channel".into(),
                    purpose: PhasePurpose::LaunchRequirementsPreview.as_str().into(),
                    observed_at_ms: Some(now_ms),
                    valid_until_ms: Some(now_ms + 30_000),
                    generation: 1,
                    source: "r83".into(),
                    grants_authority: false,
                    result: ScopedFactResult::Observed { payload: json!({"ip": "222.10.87.11"}) },
                },
            ];
            let mut handlers = PhaseHandlerRegistry::production();
            handlers.register_checked(Box::new(R83Handler)).unwrap();
            let mut acc = AccountAdapterRegistry::production();
            acc.register_checked(Box::new(FourthAccountAdapter::new(&FOURTH_AGENT)))
                .unwrap();

            for aid in ["claude", "chatgpt", "antigravity", FOURTH_AGENT.id] {
                let plan = build_phase_execution_plan(
                    final_cat,
                    &reloaded,
                    aid,
                    None,
                    LifecyclePhase::Preflight,
                    "r83-preflight",
                    PhasePurpose::LaunchRequirementsPreview.as_str(),
                )
                .unwrap();
                plans_and_reports.insert(aid.to_owned(), serde_json::to_value(&plan).unwrap());
            }

            let fourth_plan = build_phase_execution_plan(
                final_cat,
                &reloaded,
                FOURTH_AGENT.id,
                Some("cli"),
                LifecyclePhase::Preflight,
                "r83-exec",
                PhasePurpose::LaunchRequirementsPreview.as_str(),
            )
            .unwrap();
            let ctx = PhaseExecutionContext {
                store: &store,
                catalog: final_cat,
                account_adapters: &acc,
                config: &reloaded,
                launch_target: None,
                target_slot: None,
                target_archive_id: None,
                client_instance_id: Some("fourth:1:1"),
                expected_fact_generation: Some(1),
                sampled_facts: &facts,
                switching_in_place: false,
                check_active_slot_consistency: false,
                audit_evidence: None,
                egress_evidence: None,
                now_secs: now,
            };
            let exec_report = execute_scheduled_phase_plan(&ctx, &handlers, &fourth_plan).unwrap();

            (proj, plans_and_reports, exec_report.task_receipts)
        };

        let (pa, plans_a, rep_a) = evolve(Some(&cat_a_step1), &cat_a_final);
        let (pb, plans_b, rep_b) = evolve(Some(&cat_b_step1), &cat_b_final);
        let (pc, plans_c, rep_c) = evolve(None, &cat_c_final);

        assert_eq!(pa.catalog_revision, pb.catalog_revision);
        assert_eq!(pb.catalog_revision, pc.catalog_revision);
        assert_eq!(pa.cells, pb.cells);
        assert_eq!(pb.cells, pc.cells);
        assert_eq!(plans_a, plans_b);
        assert_eq!(plans_b, plans_c);
        assert_eq!(rep_a, rep_b);
        assert_eq!(rep_b, rep_c);
    }

    let mut cfg_with_both = Config::default_for_new_install();
    cfg_with_both
        .policy_cells
        .entry("chatgpt".into())
        .or_default()
        .insert("require_dns".into(), PolicyValue::Bool(true));
    cfg_with_both
        .policy_cells
        .entry("chatgpt".into())
        .or_default()
        .insert("require_r83_egress_seal".into(), PolicyValue::Bool(true));
    cfg_with_both
        .policy_cells
        .entry(FOURTH_AGENT.id.into())
        .or_default()
        .insert("require_dns".into(), PolicyValue::Bool(true));

    assert!(cfg_with_both.effective_bool_policy_in(&cat_a_step1, FOURTH_AGENT.id, "require_dns"));
    assert!(cfg_with_both
        .effective_cell_value_in(&cat_a_step1, "chatgpt", "require_r83_egress_seal")
        .is_none());

    assert!(cfg_with_both.effective_bool_policy_in(
        &cat_b_step1,
        "chatgpt",
        "require_r83_egress_seal"
    ));
    assert_eq!(
        cfg_with_both
            .query_policy_matrix(&cat_b_step1, Some(FOURTH_AGENT.id), None)
            .unwrap_err()
            .code,
        "unknown_agent"
    );

    let prod = CatalogRegistry::production();
    assert!(cfg_with_both.effective_bool_policy_in(prod, "chatgpt", "require_dns"));
    assert!(cfg_with_both
        .effective_cell_value_in(prod, "chatgpt", "require_r83_egress_seal")
        .is_none());
}

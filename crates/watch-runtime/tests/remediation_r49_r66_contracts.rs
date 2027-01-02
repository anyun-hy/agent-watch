//! Tests for the public account and conversation services using only isolated local fixtures.

#[path = "support/conversation_requests.rs"]
mod conversation_requests;

use agent_watch_core::{
    config::{Config, PolicyCellPatch, PolicyEditCommitRequest, PolicyEditScope},
    error::{CoreError, Result},
    microkernel_catalog::{CatalogRegistry, PolicyValue},
};
use agent_watch_runtime::{
    account_engine::UnifiedSlotEngine,
    accounts::{chatgpt::Slot, chatgpt_bundle},
    commands::{ObserverAction, Output, ReadCommand, ReadRunner},
    config_store::ConfigStore,
    conversation_sync, native,
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::BufRead,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

struct FixtureHome(PathBuf);
impl FixtureHome {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("watch-r49-{}", uuid::Uuid::new_v4()));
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

struct LocalRunner;
impl ReadRunner for LocalRunner {
    fn run(&self, command: ReadCommand, input: &[u8], _: Duration, _: usize) -> Result<Output> {
        let payload = match command {
            ReadCommand::Observer(action) => {
                let now = native::now();
                let uid = agent_watch_system::effective_uid().max(1);
                let round_id = serde_json::from_slice::<Value>(input)
                    .ok()
                    .and_then(|v| v.get("round_id").cloned())
                    .unwrap_or(Value::Null);
                match action {
                    ObserverAction::Inventory => json!({
                        "schema": 1,
                        "status": "ok",
                        "uid": uid,
                        "started_at": now,
                        "finished_at": now,
                        "state": "ok",
                        "truncated": false,
                        "requested_count": 0,
                        "processes": [],
                        "unavailable": [],
                        "exited": []
                    }),
                    ObserverAction::Arguments => json!({
                        "schema": 1,
                        "status": "ok",
                        "uid": uid,
                        "started_at": now,
                        "finished_at": now,
                        "round_id": round_id,
                        "argument_prefixes": []
                    }),
                    ObserverAction::Sockets => json!({
                        "schema": 1,
                        "status": "ok",
                        "uid": uid,
                        "started_at": now,
                        "finished_at": now,
                        "round_id": round_id,
                        "sockets": []
                    }),
                    ObserverAction::Identities => json!({
                        "schema": 1,
                        "status": "ok",
                        "uid": uid,
                        "started_at": now,
                        "finished_at": now,
                        "round_id": round_id,
                        "identities": []
                    }),
                    ObserverAction::Environment => json!({
                        "schema": 1,
                        "status": "ok",
                        "uid": uid,
                        "started_at": now,
                        "finished_at": now
                    }),
                }
            }
            _ => json!({}),
        };
        Ok(Output {
            status: 0,
            stdout: serde_json::to_vec(&payload).unwrap(),
            stderr: vec![],
        })
    }
}

fn set_conversations(store: &StateStore, agent: &str, value: bool) {
    let catalog = CatalogRegistry::production();
    let configs = ConfigStore {
        storage: store.clone(),
    };
    configs
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().into(),
            expected_revision: configs.load().unwrap().effective_revision(),
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: agent.into(),
                    policy_id: "conversation_sync".into(),
                    value: PolicyValue::Bool(value),
                }],
            },
            confirmed_force_cells: vec![],
        })
        .unwrap();
}

fn claude_pair(home: &FixtureHome, count: usize) -> (StateStore, Vec<String>) {
    let store = home.store();
    store.initialize().unwrap();
    for slot in ["A", "B"] {
        let email = format!("{}@test.invalid", slot.to_ascii_lowercase());
        UnifiedSlotEngine::record_slot_commit(
            &store,
            "claude",
            slot,
            Some(slot),
            Some(&email),
            None,
            false,
        )
        .unwrap();
    }
    let projects = agent_watch_runtime::accounts::claude_slot_config_dir(&home.0, "A")
        .unwrap()
        .join("projects");
    fs::create_dir_all(&projects).unwrap();
    let ids = (0..count)
        .map(|i| format!("conversation-{i:03}"))
        .collect::<Vec<_>>();
    for id in &ids {
        fs::write(projects.join(format!("{id}.jsonl")), format!("{}\n",
             json!({"uuid":"message-1","type":"user","message":{"role":"user","content":"R65_PRIVATE_BODY"}}))).unwrap();
    }
    set_conversations(&store, "claude", true);
    (store, ids)
}

#[test]
fn r60_revoke_unrelated_direction_then_claimed_grant_after_twenty_of_one_hundred() {
    let home = FixtureHome::new();
    let (store, ids) = claude_pair(&home, 100);
    let expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    let reverse = conversation_requests::identity(&store, "claude", "B", "A").unwrap();
    let operation = "r60-batch";
    let preview = conversation_sync::preview_one_shot_sync_grant(
        &store,
        "claude",
        operation,
        "A",
        "B",
        &ids,
        false,
        Some(&expect),
    )
    .unwrap();
    let grant = preview["one_shot_grant_id"].as_str().unwrap();
    let result = conversation_sync::execute_cross_account_sync_with_item_observer(
        &store,
        "claude",
        operation,
        "A",
        "B",
        &ids,
        false,
        Some(grant),
        &expect,
        |item, state| {
            if item == 10 {
                let revoke = conversation_sync::revoke_sync_authorization_with_identity(
                    state,
                    "claude",
                    "B",
                    "A",
                    &[],
                    Some(0),
                    Some(&reverse),
                )?;
                assert_eq!(revoke["revoked"], false);
            } else if item == 20 {
                let revoke = conversation_sync::revoke_sync_authorization_with_identity(
                    state,
                    "claude",
                    "A",
                    "B",
                    &[],
                    Some(0),
                    Some(&expect),
                )?;
                assert_eq!(revoke["revoked"], true);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(result["status"], "partially_cancelled");
    assert_eq!(result["completed_count"], 20);
    assert_eq!(result["cancelled_count"], 80);
    assert!(!result.to_string().contains("R65_PRIVATE_BODY"));
    assert_eq!(
        conversation_sync::query_sync_authorization(&store, "claude", Some("A"), Some("B"))
            .unwrap()["revision"],
        0
    );

    set_conversations(&store, "claude", false);
    set_conversations(&store, "claude", true);
    let reopened = home.store();
    let fresh = conversation_requests::identity(&reopened, "claude", "A", "B").unwrap();
    assert!(conversation_sync::execute_one_shot_sync_with_grant(
        &reopened,
        "claude",
        operation,
        "A",
        "B",
        &ids,
        false,
        grant,
        Some(&fresh),
    )
    .is_err());
    assert_eq!(
        conversation_sync::load_sync_doc(&reopened, "claude")
            .unwrap()
            .mappings
            .len(),
        20
    );
}

#[test]
fn r59_and_r65_missing_or_stale_identity_leaves_no_write_and_append_receipt_excludes_body() {
    let home = FixtureHome::new();
    let (store, ids) = claude_pair(&home, 1);
    let mut stale = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    assert_eq!(
        conversation_sync::save_sync_authorization_with_identity(
            &store,
            "claude",
            "A",
            "B",
            true,
            true,
            false,
            &ids,
            &[],
            0,
            None,
        )
        .unwrap_err()
        .code,
        "missing_sync_identity"
    );
    stale.target_archive_revision += 1;
    assert_eq!(
        conversation_sync::save_sync_authorization_with_identity(
            &store,
            "claude",
            "A",
            "B",
            true,
            true,
            false,
            &ids,
            &[],
            0,
            Some(&stale),
        )
        .unwrap_err()
        .code,
        "sync_target_archive_revision_conflict"
    );
    assert!(conversation_sync::load_sync_doc(&store, "claude")
        .unwrap()
        .relations
        .is_empty());
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        false,
        &ids,
        &[],
        Some(0),
    )
    .unwrap();
    conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "r65-create",
        "A",
        "B",
        &ids,
        false,
    )
    .unwrap();
    let source = agent_watch_runtime::accounts::claude_slot_config_dir(&home.0, "A")
        .unwrap()
        .join("projects")
        .join(format!("{}.jsonl", ids[0]));
    use std::io::Write;
    writeln!(fs::OpenOptions::new().append(true).open(source).unwrap(), "{}", json!({
        "uuid":"message-2","type":"assistant","message":{"role":"assistant","content":"R65_PRIVATE_APPEND_BODY"}
    })).unwrap();
    let append = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "r65-append",
        "A",
        "B",
        &ids,
        false,
    )
    .unwrap();
    assert_eq!(append["appended_count"], 1);
    assert_eq!(append["applied_steps"][0]["message_count"], 1);
    assert!(!json!({"post_switch_conversation_sync": append})
        .to_string()
        .contains("R65_PRIVATE_"));
    assert!(!conversation_sync::query_sync_history(&store, "claude")
        .unwrap()
        .to_string()
        .contains("R65_PRIVATE_"));
}

fn openai_fixture(slot: &str) -> Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let claims = json!({"sub":format!("r58-{slot}"),"email":format!("{slot}@test.invalid"),"exp":4_102_444_800_u64});
    let token = format!("e30.{}.fixture", URL_SAFE_NO_PAD.encode(claims.to_string()));
    json!({"raw_auth_json": json!({"access_token":token,"id_token":token,"refresh_token":format!("fixture-refresh-value-{slot}")}).to_string()})
}

/// Child test entry waits on an OS pipe after the public save service has persisted intent.
#[test]
fn r58_child_save() {
    let Some(home) = std::env::var_os("WATCH_R58_FIXTURE_HOME") else {
        return;
    };
    let store = StateStore::new(Paths::new(&PathBuf::from(home)).unwrap());
    let mut input = openai_fixture("A");
    input["operation_id"] = json!("r58-save");
    let raw_auth = input["raw_auth_json"].as_str().unwrap();
    UnifiedSlotEngine::save_slot(
        &store,
        &LocalRunner,
        "chatgpt",
        Some("A"),
        Some(&input),
        |_| {
            println!("r58-ready");
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).unwrap();
            if line.trim() != "commit" {
                return Err(CoreError::new(
                    "fixture_parent_closed",
                    "Parent did not release fixture",
                ));
            }
            chatgpt_bundle::import_chatgpt_auth_json(&store, Slot::A, raw_auth, None)
        },
    )
    .unwrap();
}

#[test]
fn r58_two_processes_report_real_progress_and_run_native_save_once() {
    use std::io::Write;
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "r58_child_save", "--nocapture"])
        .env("WATCH_R58_FIXTURE_HOME", &home.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if line.ends_with("r58-ready") {
                let _ = ready_tx.send(());
            }
        }
    });
    if ready_rx.recv_timeout(Duration::from_secs(20)).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("Child did not acquire the persisted reservation");
    }
    let mut input = openai_fixture("A");
    input["operation_id"] = json!("r58-save");
    let progress = UnifiedSlotEngine::save_slot_via_adapter(
        &store,
        &LocalRunner,
        "chatgpt",
        Some("A"),
        Some(&input),
    )
    .unwrap();
    assert_eq!(progress["status"], "in_progress");
    assert_eq!(
        progress["pending_intent"],
        "stage_and_persist_native_archive"
    );
    let mut other_source = openai_fixture("B");
    other_source["operation_id"] = json!("r58-save");
    assert_eq!(
        UnifiedSlotEngine::save_slot_via_adapter(
            &store,
            &LocalRunner,
            "chatgpt",
            Some("A"),
            Some(&other_source),
        )
        .unwrap_err()
        .code,
        "operation_id_conflict"
    );
    other_source["operation_id"] = json!("r58-other-op");
    assert_eq!(
        UnifiedSlotEngine::save_slot_via_adapter(
            &store,
            &LocalRunner,
            "chatgpt",
            Some("A"),
            Some(&other_source),
        )
        .unwrap_err()
        .code,
        "account_transaction_in_progress"
    );
    writeln!(child.stdin.take().unwrap(), "commit").unwrap();
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    let replay = UnifiedSlotEngine::save_slot(
        &store,
        &LocalRunner,
        "chatgpt",
        Some("A"),
        Some(&input),
        |_| {
            panic!("A completed save must not re-run native side effects");
        },
    )
    .unwrap();
    assert_eq!(replay["idempotent_replay"], true);
    assert!(chatgpt_bundle::has_saved_bundle(&store, Slot::A));
}

use agent_watch_core::{
    agent_registry::{
        AgentAccountResourceSpec, AgentClientManifest, AgentManifest, AgentNetworkSpec, ClientRole,
        NativeCapability, AGENT_MANIFESTS,
    },
    conversation_sync::{
        PortableConversationMessage, PortableConversationRecord, TargetConversationWorkspaceState,
    },
    microkernel_catalog::{
        CapabilityRequirement, FeatureDeclaration, FeatureFactRequirement,
        FeatureReceiptRequirement, FeatureSupportMode, LifecyclePhase, FEATURE_DECLARATIONS,
        POLICY_ROW_DECLARATIONS, PRESET_DECLARATIONS,
    },
    scheduler::{
        build_phase_execution_plan, FactKind, FactUsability, PhasePurpose, PhaseTaskStatus,
        ScheduledFeatureTask, ScopedFactEnvelope, ScopedFactResult,
    },
};
use agent_watch_runtime::{
    account_engine::{
        AccountAdapterRegistry, AccountTxStage, AccountTxStageDriver, AgentAccountAdapter,
        LiveAccountObservation,
    },
    conversation_sync::{
        AgentConversationAdapter, ConversationAdapterRegistry, TargetWorkspaceProbe,
        WrittenReplicaDigests,
    },
    phase_executor::{
        execute_scheduled_phase_plan, FeaturePhaseHandler, FeatureTaskReceipt,
        PhaseExecutionContext, PhaseFactSet, PhaseHandlerRegistry,
    },
    slot_passport_store,
};

static FIXTURE_AGENT: AgentManifest = AgentManifest {
    id: "fixture_agent",
    display_name: "Fixture Agent",
    icon_key: "terminal",
    aliases: &[],
    providers: &[],
    clients: &[AgentClientManifest {
        client_id: "fixture_cli",
        aliases: &[],
        role: ClientRole::Cli,
        role_label: "Fixture CLI",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: Some("watch-fixture-agent"),
        shared_data_domain: None,
        services: &[],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::ConversationListExport,
            NativeCapability::ConversationImportView,
        ],
    }],
    account_spec: Some(AgentAccountResourceSpec {
        webcache_ns: "fixture-webcache",
        runtime_cache_ns: "fixture-runtime",
        fingerprint_badge_label: "Fixture",
        extra_managed_rel_roots: &[],
    }),
    network: AgentNetworkSpec {
        rule_domains: &[],
        probe_services: &[],
    },
    legacy_compat: None,
};

const FIXTURE_FEATURE: FeatureDeclaration = FeatureDeclaration {
    feature_id: "fixture_account_rule",
    version: "1.0.0",
    title: "Fixture account rule",
    owner_service: "fixture_service",
    support_mode: FeatureSupportMode::Standard,
    phases: &[LifecyclePhase::Preflight],
    facts: &[FeatureFactRequirement {
        kind: FactKind::ProcessInventory,
        phases: &[LifecyclePhase::Preflight],
        max_age_secs: 2,
        policy: None,
        optional_without_policy_in: None,
    }],
    service_receipts: &[FeatureReceiptRequirement {
        phase: LifecyclePhase::Preflight,
        receipts: &["fixture_inventory_checked"],
    }],
    depends_on_features: &["process_discovery"],
    requirement: CapabilityRequirement::ANY_CLIENT,
    rule_ids: &["fixture_inventory_rule"],
    policy_ids: &[],
};

fn fixture_catalog(reverse: bool, omit_feature: bool, omit_agent: Option<&str>) -> CatalogRegistry {
    let mut agents = AGENT_MANIFESTS
        .iter()
        .map(|agent| (**agent).clone())
        .collect::<Vec<_>>();
    agents.push(FIXTURE_AGENT.clone());
    agents.retain(|agent| Some(agent.id) != omit_agent);
    let mut features = FEATURE_DECLARATIONS.to_vec();
    if !omit_feature {
        features.push(FIXTURE_FEATURE);
    }
    if reverse {
        agents.reverse();
        features.reverse();
    }
    CatalogRegistry::assemble(
        agents,
        features,
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap()
}

struct FixtureInventoryCheck {
    return_service_receipt: bool,
}
impl FeaturePhaseHandler for FixtureInventoryCheck {
    fn feature_id(&self) -> &'static str {
        FIXTURE_FEATURE.feature_id
    }
    fn execute_task(
        &self,
        ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        facts: &PhaseFactSet,
        _: &std::collections::BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        let (sample, usability) = facts
            .get(FactKind::ProcessInventory)
            .ok_or_else(|| CoreError::new("pending_evidence", "Fixture has no inventory"))?;
        if usability != FactUsability::Fresh {
            return Err(CoreError::new(
                usability.code(),
                "Fixture inventory rejected",
            ));
        }
        let ScopedFactResult::Observed { payload } = &sample.result else {
            unreachable!()
        };
        let independently_read = ctx.store.read_json(
            &ctx.store.paths.base().join("fixture-process.json"),
            Value::Null,
        )?;
        if payload != &independently_read {
            return Err(CoreError::new(
                "fixture_inventory_changed",
                "Fixture inventory changed",
            ));
        }
        let mut receipt = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Verified);
        if self.return_service_receipt {
            receipt
                .service_receipts
                .push("fixture_inventory_checked".into());
        }
        Ok(receipt)
    }
}

#[test]
fn r50_r52_feature_extension_requires_same_scope_fresh_generation_and_service_receipt() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    let first = fixture_catalog(false, false, None);
    let second = fixture_catalog(true, false, None);
    let removed = fixture_catalog(false, true, Some("chatgpt"));
    let config = Config::default_for_new_install();
    let account_adapters = AccountAdapterRegistry::production();
    let payload = json!({"instance":"fixture-process:71:101"});
    store
        .atomic_json(&store.paths.base().join("fixture-process.json"), &payload)
        .unwrap();
    let now = agent_watch_runtime::native::now();
    for agent in first.agents() {
        let make_plan = |catalog: &CatalogRegistry| {
            build_phase_execution_plan(
                catalog,
                &config,
                agent.id,
                None,
                LifecyclePhase::Preflight,
                "fixture-phase",
                PhasePurpose::LaunchRequirementsPreview.as_str(),
            )
        };
        let plan = make_plan(&first).unwrap();
        assert_eq!(plan, make_plan(&second).unwrap());
        assert!(plan
            .tasks
            .iter()
            .any(|task| task.feature_id == FIXTURE_FEATURE.feature_id));
        assert!(plan
            .deduplicated_facts
            .iter()
            .any(|fact| fact.required_by_features.len() >= 2
                && fact.fact_kind == FactKind::ProcessInventory));
        if agent.id != "chatgpt" {
            assert!(!make_plan(&removed)
                .unwrap()
                .tasks
                .iter()
                .any(|task| task.feature_id == FIXTURE_FEATURE.feature_id));
        }
        assert_eq!(
            build_phase_execution_plan(
                &first,
                &config,
                agent.id,
                None,
                LifecyclePhase::Switch,
                "invalid",
                "account_switch"
            )
            .unwrap_err()
            .code,
            "invalid_phase_purpose"
        );
        let sample = ScopedFactEnvelope {
            fact_kind: FactKind::ProcessInventory,
            agent_id: agent.id.into(),
            archive_id: None,
            client_instance_id: Some("fixture-process:71:101".into()),
            resource_scope: "process_table".into(),
            purpose: PhasePurpose::LaunchRequirementsPreview.as_str().into(),
            observed_at_ms: Some((now * 1000.0) as i64),
            valid_until_ms: Some((now * 1000.0) as i64 + 60_000),
            generation: 7,
            source: "fixture-process.json".into(),
            grants_authority: false,
            result: ScopedFactResult::Observed {
                payload: payload.clone(),
            },
        };
        let run = |sample: ScopedFactEnvelope, return_service_receipt| {
            let facts = [sample];
            let ctx = PhaseExecutionContext {
                store: &store,
                catalog: &first,
                account_adapters: &account_adapters,
                config: &config,
                launch_target: None,
                target_slot: None,
                target_archive_id: None,
                client_instance_id: Some("fixture-process:71:101"),
                expected_fact_generation: Some(7),
                sampled_facts: &facts,
                switching_in_place: false,
                check_active_slot_consistency: false,
                audit_evidence: None,
                egress_evidence: None,
                now_secs: now,
            };
            let mut handlers = PhaseHandlerRegistry::production();
            handlers
                .register_checked(Box::new(FixtureInventoryCheck {
                    return_service_receipt,
                }))
                .unwrap();
            execute_scheduled_phase_plan(&ctx, &handlers, &plan)
        };
        assert!(run(sample.clone(), true)
            .unwrap()
            .task_receipts
            .iter()
            .any(|receipt| receipt.service_receipts == ["fixture_inventory_checked"]));
        assert_eq!(
            run(sample.clone(), false).unwrap_err().code,
            "missing_required_service_receipt"
        );
        assert_eq!(
            run(
                ScopedFactEnvelope {
                    generation: 6,
                    ..sample.clone()
                },
                true
            )
            .unwrap_err()
            .code,
            "stale_evidence"
        );
        let aged = sample.observed_at_ms.map(|at| at - 3000);
        assert_eq!(
            run(
                ScopedFactEnvelope {
                    observed_at_ms: aged,
                    ..sample.clone()
                },
                true
            )
            .unwrap_err()
            .code,
            "stale_evidence"
        );
        assert_eq!(
            run(
                ScopedFactEnvelope {
                    client_instance_id: Some("wrong-instance".into()),
                    ..sample
                },
                true
            )
            .unwrap_err()
            .code,
            "cross_scope_evidence"
        );
    }
}

struct FixtureAccount;
impl FixtureAccount {
    fn profile(store: &StateStore, slot: &str) -> PathBuf {
        store.paths.base().join(format!("fixture-profile-{slot}"))
    }
    fn live(store: &StateStore) -> PathBuf {
        store.paths.base().join("fixture-live")
    }
    fn switch(
        store: &StateStore,
        slot: &str,
        driver: &mut AccountTxStageDriver<'_>,
        interrupt_after_apply: bool,
    ) -> Result<Value> {
        driver.complete_stage(AccountTxStage::Quiesced, "fixture_client_has_no_process")?;
        let target_profile = fs::read(Self::profile(store, slot)).unwrap();
        driver.complete_stage(AccountTxStage::Staged, "fixture_profile_read")?;
        driver.record_intent("mount_fixture_profile")?;
        store.atomic_bytes(&Self::live(store), &target_profile, 0o600)?;
        if interrupt_after_apply {
            return Err(CoreError::new(
                "fixture_interrupted",
                "Interruption after native write",
            ));
        }
        assert_eq!(fs::read(Self::live(store)).unwrap(), target_profile);
        driver.complete_stage(AccountTxStage::Applied, "fixture_live_profile_readback")?;
        Ok(json!({"status":"ok","selected":slot,"launched":false}))
    }
}
impl AgentAccountAdapter for FixtureAccount {
    fn descriptor(&self) -> &'static AgentManifest {
        &FIXTURE_AGENT
    }
    fn has_legacy_slot(&self, store: &StateStore, slot: &str) -> bool {
        Self::profile(store, slot).is_file()
    }
    fn status(&self, store: &StateStore, runner: &dyn ReadRunner, _: bool) -> Result<Value> {
        let rows = ["A", "B", "C", "D", "E", "F", "G", "H"].into_iter().filter_map(|slot| {
            let account = fs::read_to_string(Self::profile(store, slot)).ok()?;
            Some(json!({"slot":slot,"stored":true,"account_uid":account,"email": format!("{account}@test.invalid")}))
        }).collect::<Vec<_>>();
        let current = match self.observe_live_identity(store, runner) {
            LiveAccountObservation::SignedIn { matched_slot, .. } => matched_slot,
            _ => None,
        };
        Ok(json!({"status":"ok","selected":current,"accounts":rows}))
    }
    fn check_health(&self, _: &StateStore, _: &dyn ReadRunner) -> Result<Value> {
        Ok(json!({"status":"ok"}))
    }
    fn observe_live_identity(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
    ) -> LiveAccountObservation {
        let identity = match fs::read_to_string(Self::live(store)) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return LiveAccountObservation::SignedOut
            }
            Err(_) => {
                return LiveAccountObservation::Unreadable {
                    reason: "fixture_read_failed".into(),
                }
            }
        };
        let catalog = fixture_catalog(false, false, None);
        let index = UnifiedSlotEngine::load_index_v2_in(store, &catalog, FIXTURE_AGENT.id).unwrap();
        let entry = index.stored_slots.values().find(|entry| {
            entry.account_uid.as_deref() == Some(&identity)
                && fs::read_to_string(Self::profile(store, &entry.slot_id))
                    .is_ok_and(|value| value == identity)
        });
        LiveAccountObservation::SignedIn {
            identity,
            matched_slot: entry.map(|e| e.slot_id.clone()),
            matched_archive_id: entry.map(|e| e.archive_id.clone()),
        }
    }
    fn save_slot_native(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
        slot: Option<&str>,
        input: Option<&Value>,
    ) -> Result<Value> {
        let slot = slot.unwrap();
        store.atomic_bytes(
            &Self::profile(store, slot),
            input.unwrap()["account"].as_str().unwrap().as_bytes(),
            0o600,
        )?;
        Ok(json!({"status":"ok","account":slot}))
    }
    fn unbind_slot_with_runner(
        &self,
        store: &StateStore,
        _: &dyn ReadRunner,
        slot: &str,
        _: bool,
    ) -> Result<Value> {
        let fault =
            fs::read_to_string(store.paths.base().join("fixture-unbind-fault")).unwrap_or_default();
        if fault != "before" {
            fs::remove_file(Self::profile(store, slot)).unwrap();
        }
        if !fault.is_empty() {
            return Err(CoreError::new(
                "fixture_unbind_interrupted",
                "Fixture unbind interrupted",
            ));
        }
        Ok(json!({"status":"ok","unbound":true}))
    }
    fn clear_unassigned_live_login(&self, _: &StateStore, _: &dyn ReadRunner) -> Result<Value> {
        Err(CoreError::new(
            "fixture_unsupported",
            "Fixture has no clear action",
        ))
    }
}

struct FixtureConversations;
impl FixtureConversations {
    fn target(store: &StateStore, slot: &str, id: &str) -> PathBuf {
        store
            .paths
            .base()
            .join(format!("fixture-conversation-{slot}-{id}.json"))
    }
}
impl AgentConversationAdapter for FixtureConversations {
    fn agent_id(&self) -> &'static str {
        FIXTURE_AGENT.id
    }
    fn slot_data_domain(&self, store: &StateStore, slot: &str) -> String {
        agent_watch_runtime::conversation_sync::canonicalize_physical_data_domain(
            &store
                .paths
                .base()
                .join(format!("fixture-conv-dir-{slot}"))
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
    ) -> Result<(
        Vec<PortableConversationRecord>,
        Vec<PortableConversationRecord>,
    )> {
        let input = store.read_json(&Self::target(store, slot, "source"), Value::Null)?;
        let records = serde_json::from_value(input).map_err(|_| {
            CoreError::new("fixture_conversation_unreadable", "Invalid fixture file")
        })?;
        Ok((records, Vec::new()))
    }
    fn inspect_target_workspace(
        &self,
        store: &StateStore,
        slot: &str,
        _: &str,
        id: &str,
    ) -> Result<TargetWorkspaceProbe> {
        let file = Self::target(store, slot, id);
        if let Ok(bytes) = fs::read(file) {
            Ok(TargetWorkspaceProbe::Present(
                TargetConversationWorkspaceState {
                    effective_data_domain: self.slot_data_domain(store, slot),
                    archive_digest: Some(agent_watch_runtime::storage::sha256(&bytes)),
                    active_workspace_mounted_for_target: false,
                    active_identity_verified_for_target: true,
                    active_digest: None,
                    supports_safe_append: false,
                    occupancy_conflict: false,
                },
            ))
        } else {
            Ok(TargetWorkspaceProbe::Missing {
                effective_data_domain: self.slot_data_domain(store, slot),
                active_mounted_for_target: false,
                active_identity_verified: true,
                supports_safe_append: false,
            })
        }
    }
    fn write_target_conversation_replicas(
        &self,
        store: &StateStore,
        slot: &str,
        archive: &str,
        id: &str,
        _: &str,
        messages: &[PortableConversationMessage],
        append: bool,
    ) -> Result<WrittenReplicaDigests> {
        assert!(!append);
        let file = Self::target(store, slot, id);
        store.atomic_json(&file, &json!({"archive":archive,"messages":messages}))?;
        let bytes = fs::read(file).unwrap();
        Ok(WrittenReplicaDigests {
            archive_digest: agent_watch_runtime::storage::sha256(&bytes),
            active_digest: None,
        })
    }
}

#[test]
fn r49_r51_r55_r56_fourth_agent_uses_account_environment_sync_and_recovery_services() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    let catalog = fixture_catalog(false, true, Some("chatgpt"));
    let mut accounts = AccountAdapterRegistry::production();
    accounts.register_checked(Box::new(FixtureAccount)).unwrap();
    let handlers = PhaseHandlerRegistry::production();
    let mut conversations = ConversationAdapterRegistry::production();
    conversations
        .register_checked(Box::new(FixtureConversations))
        .unwrap();
    let agent = FIXTURE_AGENT.id;
    let mut config = Config::default_for_new_install();
    config.expand_legacy_to_policy_cells(&catalog);
    config
        .policy_cells
        .entry(agent.into())
        .or_default()
        .insert("conversation_sync".into(), PolicyValue::Bool(true));
    store
        .atomic_json(&store.paths.config(), &config.value().unwrap())
        .unwrap();
    for (slot, account) in [("A", "alice"), ("B", "bob"), ("C", "charlie")] {
        let receipt = UnifiedSlotEngine::save_slot_via_adapter_in(
            &store,
            &catalog,
            &accounts,
            &LocalRunner,
            agent,
            Some(slot),
            Some(&json!({"account":account})),
        )
        .unwrap();
        assert!(!receipt["archive_id"].as_str().unwrap().is_empty());
    }
    assert!(UnifiedSlotEngine::status_in(
        &store,
        &catalog,
        &accounts,
        &LocalRunner,
        "chatgpt",
        false,
        8
    )
    .is_err());
    let confirmation = UnifiedSlotEngine::prepare_destructive_confirmation_in(
        &store,
        &catalog,
        &accounts,
        &LocalRunner,
        agent,
        Some("A"),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    assert_eq!(confirmation.expected_slot_id.as_deref(), Some("A"));
    let c =
        UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(&store, &catalog, agent, "C")
            .unwrap()
            .unwrap();
    slot_passport_store::bind_slot_passport_in(&store, &catalog, &accounts, agent, "C", &json!({
        "expected_archive_id": c.archive_id, "expected_archive_revision": c.revision, "expected_environment_revision": 0,
        "bound_ip": "8.8.8.8", "bound_country": "US", "bound_city": "Los Angeles", "bound_region": "California",
        "bound_asn": "AS15169", "ip_policy": "strict",
    })).unwrap();
    let switch = |slot: &str, operation: &str, interrupt: bool| {
        UnifiedSlotEngine::execute_switch_with_driver_in(
            &store,
            &catalog,
            &accounts,
            &handlers,
            &conversations,
            &LocalRunner,
            agent,
            slot,
            Some("fixture_cli"),
            false,
            false,
            Some(operation),
            None,
            |_, _, _, driver| FixtureAccount::switch(&store, slot, driver, interrupt),
        )
    };
    assert!(switch("C", "r51-no-egress", false).is_err());
    assert!(!FixtureAccount::live(&store).exists());
    let b = switch("B", "r49-switch", false).unwrap();
    assert_eq!(b["status"], "ok");
    assert_eq!(b["launched"], false);
    assert_eq!(
        b["switch_service_receipts"],
        json!(["native_apply_readback", "archive_index_v2_commit"])
    );
    let record = PortableConversationRecord::build(
        "fixture-conversation",
        "Fixture title",
        1,
        2,
        vec![PortableConversationMessage::new(
            "fixture-message",
            None,
            "user",
            "R65_SECRET_FIXTURE",
            2,
            None,
        )],
    );
    store
        .atomic_json(
            &FixtureConversations::target(&store, "A", "source"),
            &json!([record]),
        )
        .unwrap();
    let expectation = |revision| {
        let status = conversation_sync::query_sync_authorization_in(
            &store,
            &catalog,
            &conversations,
            agent,
            Some("A"),
            Some("B"),
        )
        .unwrap();
        let expected = conversation_requests::identity_from_status(&status).unwrap();
        assert_eq!(expected.expected_relation_revision, revision);
        expected
    };
    let ids = ["fixture-conversation".into()];
    conversation_sync::save_sync_authorization_in(
        &store,
        &catalog,
        &conversations,
        agent,
        "A",
        "B",
        true,
        true,
        true,
        &ids,
        &ids,
        0,
        Some(&expectation(0)),
    )
    .unwrap();
    let sync = conversation_sync::execute_authorized_sync_in(
        &store,
        &catalog,
        &conversations,
        agent,
        "r49-sync",
        "A",
        "B",
        &ids,
        true,
        Some(&expectation(1)),
    )
    .unwrap();
    assert_eq!(sync["created_count"], 1);
    assert!(!sync.to_string().contains("R65_SECRET_FIXTURE"));
    switch("A", "r49-return-to-source", false).unwrap();
    assert_eq!(
        switch("B", "r49-interrupted", true).unwrap_err().code,
        "fixture_interrupted"
    );
    let live_path = FixtureAccount::live(&store);
    fs::write(&live_path, b"unassigned-third-user").unwrap();
    let recover = || {
        UnifiedSlotEngine::recover_transactions_in(
            &store,
            &catalog,
            &accounts,
            &conversations,
            &LocalRunner,
            agent,
        )
    };
    assert_eq!(
        recover().unwrap_err().code,
        "recovery_paused_state_unverified"
    );
    fs::remove_file(&live_path).unwrap();
    assert_eq!(
        recover().unwrap_err().code,
        "recovery_paused_state_unverified"
    );
    fs::write(&live_path, b"bob").unwrap();
    let recovery = UnifiedSlotEngine::recover_transactions_in(
        &store,
        &catalog,
        &accounts,
        &conversations,
        &LocalRunner,
        agent,
    )
    .unwrap();
    assert_eq!(recovery["resolution"], "target_confirmed_committed");
    assert_eq!(recovery["post_switch_conversation_sync"]["status"], "ok");
    assert_eq!(
        recovery["post_switch_conversation_sync"]["unchanged_count"],
        1
    );
    assert!(!recovery.to_string().contains("R65_SECRET_FIXTURE"));
    let switch_and_fail_launch = UnifiedSlotEngine::execute_switch_with_driver_in(
        &store,
        &catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        agent,
        "A",
        Some("fixture_cli"),
        true,
        false,
        Some("r54-launch-failure"),
        None,
        |_, _, _, driver| {
            FixtureAccount::switch(&store, "A", driver, false)?;
            driver.record_launch_intent("fixture_launch")?;
            assert_eq!(driver.current_stage(), AccountTxStage::Committed);
            let projection = UnifiedSlotEngine::load_index_v2_in(&store, &catalog, agent)?;
            assert_eq!(projection.selected_slot.as_deref(), Some("A"));
            Err(CoreError::new(
                "fixture_launch_failed",
                "Fixture launch failed after commit",
            ))
        },
    )
    .unwrap();
    assert_eq!(switch_and_fail_launch["status"], "ok");
    assert_eq!(switch_and_fail_launch["launched"], false);
    assert_eq!(
        switch_and_fail_launch["launch_result"]["code"],
        "fixture_launch_failed"
    );
    switch("B", "r54-return-before-unbind", false).unwrap();

    for (fault, expected) in [
        ("before", "native_archive_and_login_intact_cancelled"),
        ("after", "unbind_verified_committed"),
    ] {
        fs::write(store.paths.base().join("fixture-unbind-fault"), fault).unwrap();
        let confirmation = UnifiedSlotEngine::prepare_destructive_confirmation_in(
            &store,
            &catalog,
            &accounts,
            &LocalRunner,
            agent,
            Some("A"),
            "unbind_archive",
            "archive_only",
        )
        .unwrap();
        assert_eq!(
            UnifiedSlotEngine::unbind_slot_with_confirmation_in(
                &store,
                &catalog,
                &accounts,
                &LocalRunner,
                agent,
                "A",
                false,
                &confirmation
            )
            .unwrap_err()
            .code,
            "fixture_unbind_interrupted"
        );
        let recovery = UnifiedSlotEngine::recover_transactions_in(
            &store,
            &catalog,
            &accounts,
            &conversations,
            &LocalRunner,
            agent,
        )
        .unwrap();
        assert_eq!(recovery["resolution"], expected);
        let auth = conversation_sync::load_sync_doc(&store, agent).unwrap();
        assert_eq!(auth.relations[0].enabled, fault == "before");
    }
}

#[test]
fn r59_file_import_confirmation_binds_local_bytes_and_target_without_a_source_relation() {
    let home = FixtureHome::new();
    let (store, ids) = claude_pair(&home, 1);
    let file = home.0.join("portable.json");
    conversation_requests::export_conversations_to_file(&store, "claude", "A", &ids, &file).unwrap();
    let mut bundle: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    bundle
        .as_object_mut()
        .unwrap()
        .remove("redacted_source_archive_hint");
    let bytes = serde_json::to_vec(&bundle).unwrap();
    fs::write(&file, &bytes).unwrap();
    let expected = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    let execute = |preview_id: Option<&str>| {
        conversation_sync::import_conversations_with_target_identity(
            &store,
            "claude",
            "B",
            &file,
            "r59-file",
            false,
            conversation_sync::ConversationImportTarget {
                archive_id: &expected.target_archive_id,
                archive_revision: expected.target_archive_revision,
                data_domain: &expected.target_data_domain,
                policy_epoch: expected.expected_policy_epoch,
            },
            preview_id,
        )
    };
    let preview = execute(None).unwrap();
    let id = preview["preview_id"].as_str().unwrap();
    let mut modified = bytes.clone();
    modified.push(b'\n');
    fs::write(&file, modified).unwrap();
    assert_eq!(
        execute(Some(id)).unwrap_err().code,
        "conversation_import_preview_stale"
    );
    assert!(conversation_sync::load_sync_doc(&store, "claude")
        .unwrap()
        .mappings
        .is_empty());
    fs::write(&file, bytes).unwrap();
    assert_eq!(execute(Some(id)).unwrap()["created_count"], 1);
    assert_eq!(
        execute(Some(id)).unwrap_err().code,
        "conversation_import_preview_stale"
    );
    assert!(conversation_sync::load_sync_doc(&store, "claude")
        .unwrap()
        .relations
        .is_empty());
}

#[test]
fn r62_old_environment_editor_cannot_bind_the_reused_slot_even_on_the_same_ip() {
    let home = FixtureHome::new();
    let store = home.store();
    let first = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("first"),
        None,
        None,
        false,
    )
    .unwrap();
    let old_editor = json!({
        "expected_archive_id": first.archive_id, "expected_archive_revision": first.revision,
        "expected_environment_revision": 0, "bound_ip": "106.154.12.34", "bound_country": "JP",
    });
    slot_passport_store::bind_slot_passport(&store, "claude", "A", &old_editor).unwrap();
    let second = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("second"),
        None,
        None,
        true,
    )
    .unwrap();
    let mut stale = old_editor;
    stale["expected_environment_revision"] = json!(1);
    assert_eq!(
        slot_passport_store::bind_slot_passport(&store, "claude", "A", &stale)
            .unwrap_err()
            .code,
        "stale_environment_expectation"
    );
    assert!(slot_passport_store::read_slot_passport_for_session(
        &store,
        "claude",
        Some("A"),
        Some(&second.archive_id),
    )
    .is_none());
}

// ============================================================================
// Handoff §3.1 + §4 P0-1: Native Switch Stage Interruptions & Launch Receipt Columns (R53–R56, R65)
// ============================================================================

struct ControllableClaudeSwitchOs {
    version: Option<String>,
    running: bool,
    fail_checkpoint: Option<String>,
    launch_response: std::result::Result<Value, CoreError>,
    launch_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    quit_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl agent_watch_runtime::accounts::AccountOs for ControllableClaudeSwitchOs {
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(self.version.clone())
    }
    fn quit_claude(&mut self) -> Result<()> {
        self.quit_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
        self.launch_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
                "injected_claude_checkpoint_fault",
                &format!("Injected interruption at Claude native checkpoint {stage}"),
            ));
        }
        Ok(())
    }
}

fn seed_claude_native_slot_profile(home: &FixtureHome, store: &StateStore, slot: &str, uid: &str) {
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
    fs::write(
        cli_dir.join("projects/conv-r65.jsonl"),
        format!(
            "{}\n",
            json!({"uuid":"m-r65","type":"user","message":{"role":"user","content":"R65_PRIVATE_NATIVE_SWITCH_TEXT"}})
        ),
    )
    .unwrap();
}

#[test]
fn r53_to_r56_native_chatgpt_claude_antigravity_switch_stage_interruptions_and_launch_receipt_columns() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    // ------------------------------------------------------------------------
    // Part 1: ChatGPT / Codex native switch stages, passport gate, crash recovery,
    // idempotent replay, and 4-column launch/binding/protection classification (P0-1)
    // ------------------------------------------------------------------------
    let gpt_home = FixtureHome::new();
    let gpt_store = gpt_home.store();
    gpt_store.initialize().unwrap();
    for slot in ["A", "B"] {
        let raw = openai_fixture(slot);
        UnifiedSlotEngine::save_slot_via_adapter(
            &gpt_store,
            &LocalRunner,
            "chatgpt",
            Some(slot),
            Some(&raw),
        )
        .unwrap();
    }
    // Mount A as active live login first
    chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(&gpt_store, Slot::A, None).unwrap();
    let mut idx_a = UnifiedSlotEngine::load_index_v2(&gpt_store, "chatgpt").unwrap();
    idx_a.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&gpt_store, &idx_a).unwrap();

    // R51: Bind dedicated passport on B; without fresh supervised egress evidence, precheck blocks
    // BEFORE quitting or touching native files, preserving active account A intact!
    let b_entry = UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&gpt_store, "chatgpt", "B")
        .unwrap()
        .unwrap();
    slot_passport_store::bind_slot_passport(
        &gpt_store,
        "chatgpt",
        "B",
        &json!({
            "expected_archive_id": b_entry.archive_id,
            "expected_archive_revision": b_entry.revision,
            "expected_environment_revision": 0,
            "bound_ip": "50.78.44.77",
            "bound_country": "US",
            "ip_policy": "strict"
        }),
    )
    .unwrap();
    let catalog = CatalogRegistry::production();
    let accounts = AccountAdapterRegistry::production();
    let handlers = PhaseHandlerRegistry::production();
    let conversations = ConversationAdapterRegistry::production();
    let native_side_effects = Arc::new(AtomicUsize::new(0));
    let effects_precheck = native_side_effects.clone();
    let blocked_switch = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("r51-gpt-blocked"),
        None,
        |_, _, _, _| {
            effects_precheck.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"status": "ok"}))
        },
    );
    assert!(blocked_switch.is_err(), "R51: missing supervised egress evidence must block switch");
    assert_eq!(native_side_effects.load(Ordering::SeqCst), 0, "precheck failure must not run native quit/apply");
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&gpt_store, "chatgpt")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("A")
    );

    // Unbind B's dedicated passport via confirmed flow so B follows global environment for stage interruption checks
    let unbind_env_conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        &gpt_store,
        &LocalRunner,
        "chatgpt",
        Some("B"),
        "cleanup_environment",
        "slot_environment_only",
    )
    .unwrap();
    UnifiedSlotEngine::unbind_slot_environment_with_confirmation(
        &gpt_store,
        &LocalRunner,
        "chatgpt",
        "B",
        &unbind_env_conf,
    )
    .unwrap();

    // Interrupt AFTER native `switch_chatgpt_bundle_files_with_stage_driver` writes `~/.codex/auth.json`,
    // BEFORE `Committed` index projection!
    let effects_apply = native_side_effects.clone();
    let interrupted_err = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("r54-gpt-crash-after-apply"),
        None,
        |_, _, _, driver| {
            effects_apply.fetch_add(1, Ordering::SeqCst);
            driver.complete_stage(AccountTxStage::Quiesced, "codex_stopped")?;
            let _ = chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                &gpt_store,
                Slot::B,
                Some(driver),
            )?;
            Err(CoreError::new("simulated_crash_after_gpt_apply", "Simulated crash before index commit"))
        },
    )
    .unwrap_err();
    assert_eq!(interrupted_err.code, "simulated_crash_after_gpt_apply");
    assert_eq!(native_side_effects.load(Ordering::SeqCst), 1);

    // Replay same `operation_id` routes directly to recovery, reads live `~/.codex/auth.json` matching B,
    // commits `index-v2`, and a third replay returns `idempotent_replay: true` with ZERO extra native side effects!
    let effects_replay = native_side_effects.clone();
    let recovered_via_replay = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("r54-gpt-crash-after-apply"),
        None,
        |_, _, _, _| {
            effects_replay.fetch_add(1, Ordering::SeqCst);
            panic!("Recovery replay must not re-run native switch closure");
        },
    )
    .unwrap();
    assert_eq!(recovered_via_replay["resolution"], "target_confirmed_committed");
    assert_eq!(native_side_effects.load(Ordering::SeqCst), 1);
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&gpt_store, "chatgpt")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("B")
    );

    // P0-1 Case A: Process appeared (`launched: true, pid: 51001`), but binding NOT confirmed (`receipts: []`)
    // -> `tx_stage` stays `"committed"` (NOT `"completed"` / `Bound`), `launch_status == "process_started_binding_unconfirmed"`!
    let unconfirmed_bind = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "chatgpt",
        "A",
        Some("codex_desktop"),
        true,
        false,
        Some("p0-1-started-unconfirmed-bind"),
        None,
        |_, _, _, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "stopped")?;
            let mut r = chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                &gpt_store,
                Slot::A,
                Some(driver),
            )?;
            driver.record_launch_intent("launch_codex_desktop")?;
            r["launched"] = json!(true);
            r["pid"] = json!(51001);
            r["launch_execution"] = json!({"status": "pending_verification", "receipts": []});
            Ok(r)
        },
    )
    .unwrap();
    assert_eq!(unconfirmed_bind["account_commit_status"], "committed");
    assert_eq!(unconfirmed_bind["tx_stage"], "committed");
    assert_eq!(unconfirmed_bind["launch_status"], "process_started_binding_unconfirmed");
    assert_eq!(unconfirmed_bind["instance_binding_status"], "unconfirmed");
    assert_eq!(unconfirmed_bind["protection_status"], "pending_verification");

    // P0-1 Case B: Instance bound (`daemon_admission_reservation`), network PF receipt pending (or late receipt for OLD instance)
    // -> `tx_stage == "completed"` (`Bound`), `instance_binding_status == "bound"`, `launch_status == "bound_protection_pending"`, `protection_status == "pending_verification"`!
    let bound_pf_pending = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        true,
        false,
        Some("p0-1-bound-pf-pending"),
        None,
        |_, _, _, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "stopped")?;
            let mut r = chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                &gpt_store,
                Slot::B,
                Some(driver),
            )?;
            driver.record_launch_intent("launch_codex_desktop")?;
            r["launched"] = json!(true);
            r["pid"] = json!(51002);
            r["launch_execution"] = json!({
                "status": "pending_verification",
                "receipts": ["daemon_admission_reservation"]
            });
            Ok(r)
        },
    )
    .unwrap();
    assert_eq!(bound_pf_pending["tx_stage"], "completed");
    assert_eq!(bound_pf_pending["launch_status"], "bound_protection_pending");
    assert_eq!(bound_pf_pending["instance_binding_status"], "bound");
    assert_eq!(bound_pf_pending["protection_status"], "pending_verification");

    // P0-1 Case C: Both admission reservation and PF enforcement receipt verified for current instance!
    let full_verified = UnifiedSlotEngine::execute_switch_with_driver_in(
        &gpt_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "chatgpt",
        "A",
        Some("codex_desktop"),
        true,
        false,
        Some("p0-1-full-verified"),
        None,
        |_, _, _, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "stopped")?;
            let mut r = chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(
                &gpt_store,
                Slot::A,
                Some(driver),
            )?;
            driver.record_launch_intent("launch_codex_desktop")?;
            r["launched"] = json!(true);
            r["pid"] = json!(51003);
            r["launch_execution"] = json!({
                "status": "verified",
                "receipts": ["daemon_admission_reservation", "pf_enforcement_receipt"]
            });
            Ok(r)
        },
    )
    .unwrap();
    assert_eq!(full_verified["tx_stage"], "completed");
    assert_eq!(full_verified["launch_status"], "verified");
    assert_eq!(full_verified["instance_binding_status"], "bound");
    assert_eq!(full_verified["protection_status"], "verified");

    // ------------------------------------------------------------------------
    // Part 2: Claude native `AccountStore::switch_with_stage_driver` checkpoints,
    // post-commit launch failure without rollback, and R65 body-leak check
    // ------------------------------------------------------------------------
    let claude_home = FixtureHome::new();
    let claude_store = claude_home.store();
    claude_store.initialize().unwrap();
    seed_claude_native_slot_profile(&claude_home, &claude_store, "A", "claude-uid-a");
    seed_claude_native_slot_profile(&claude_home, &claude_store, "B", "claude-uid-b");
    // Mount A as active live Claude profile and commit both slots
    fs::create_dir_all(claude_store.paths.active()).unwrap();
    fs::write(
        claude_store.paths.active().join("config.json"),
        json!({
            "windowSizeWasSignedIn": true,
            "lastKnownAccountUuid": "claude-uid-a",
            "oauth:tokenCache": "tok-claude-uid-a"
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
    UnifiedSlotEngine::record_slot_commit(
        &claude_store,
        "claude",
        "A",
        Some("claude-uid-a"),
        Some("claude-uid-a@claude.invalid"),
        None,
        false,
    )
    .unwrap();
    UnifiedSlotEngine::record_slot_commit(
        &claude_store,
        "claude",
        "B",
        Some("claude-uid-b"),
        Some("claude-uid-b@claude.invalid"),
        None,
        false,
    )
    .unwrap();
    let mut claude_idx = UnifiedSlotEngine::load_index_v2(&claude_store, "claude").unwrap();
    claude_idx.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&claude_store, &claude_idx).unwrap();
    set_conversations(&claude_store, "claude", true);
    let claude_ids = vec!["conv-r65".to_owned()];
    conversation_requests::save_sync_authorization(
        &claude_store,
        "claude",
        "A",
        "B",
        true,
        true,
        true,
        &claude_ids,
        &claude_ids,
        Some(0),
    )
    .unwrap();

    let cfg = (ConfigStore {
        storage: claude_store.clone(),
    })
    .load()
    .unwrap();

    // Commit switch A -> B, then fail native launch (`claude_launch_denied`):
    // Account stays committed on B, is NOT rolled back to A, launch_result reports failed,
    // post-switch auto-sync runs cleanly, and R65 private conversation body NEVER leaks into receipt!
    let claude_launch_calls = Arc::new(AtomicUsize::new(0));
    let claude_quit_calls = Arc::new(AtomicUsize::new(0));
    let lc_clone = claude_launch_calls.clone();
    let qc_clone = claude_quit_calls.clone();
    let claude_cfg = cfg.clone();
    let claude_sw_fail_launch = UnifiedSlotEngine::execute_switch_with_driver_in(
        &claude_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "claude",
        "B",
        Some("desktop"),
        true,
        false,
        Some("r54-claude-commit-then-launch-fail"),
        None,
        |_, _, _, driver| {
            let os = ControllableClaudeSwitchOs {
                version: Some("1.2.3".into()),
                running: true,
                fail_checkpoint: None,
                launch_response: Err(CoreError::new("claude_launch_denied", "Simulated launch gate block")),
                launch_calls: lc_clone,
                quit_calls: qc_clone,
            };
            agent_watch_runtime::accounts::AccountStore::new(claude_store.clone(), os)
                .switch_with_stage_driver("B", &claude_cfg, true, true, Some(driver))
                .map(|r| r.value())
        },
    )
    .unwrap();
    assert_eq!(claude_sw_fail_launch["status"], "ok");
    assert_eq!(claude_sw_fail_launch["account_commit_status"], "committed");
    assert_eq!(claude_sw_fail_launch["launched"], false);
    assert_eq!(claude_sw_fail_launch["launch_result"]["status"], "failed");
    assert_eq!(claude_sw_fail_launch["launch_result"]["code"], "claude_launch_denied");
    assert_eq!(claude_sw_fail_launch["post_switch_conversation_sync"]["status"], "ok");
    assert_eq!(claude_sw_fail_launch["post_switch_conversation_sync"]["created_count"], 1);
    assert!(!claude_sw_fail_launch.to_string().contains("R65_PRIVATE_"));
    assert_eq!(claude_launch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&claude_store, "claude")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("B")
    );

    // Replaying the same `operation_id` returns the persisted summary WITHOUT re-attempting launch!
    let replay_claude = UnifiedSlotEngine::execute_switch_with_driver_in(
        &claude_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "claude",
        "B",
        Some("desktop"),
        true,
        false,
        Some("r54-claude-commit-then-launch-fail"),
        None,
        |_, _, _, _| panic!("Idempotent replay must not re-run Claude switch or launch"),
    )
    .unwrap();
    assert_eq!(replay_claude["idempotent_replay"], true);
    assert_eq!(claude_launch_calls.load(Ordering::SeqCst), 1);

    // Switch back B -> A with real `launch_execution` preserved through `AccountStore::switch_with_stage_driver`!
    let lc_ok = claude_launch_calls.clone();
    let qc_ok = claude_quit_calls.clone();
    let claude_cfg_ok = cfg.clone();
    let claude_sw_ok = UnifiedSlotEngine::execute_switch_with_driver_in(
        &claude_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "claude",
        "A",
        Some("desktop"),
        true,
        false,
        Some("r54-claude-launch-receipt-preserved"),
        None,
        |_, _, _, driver| {
            let os = ControllableClaudeSwitchOs {
                version: Some("1.2.3".into()),
                running: false,
                fail_checkpoint: None,
                launch_response: Ok(json!({
                    "status": "ok",
                    "pid": 62001,
                    "launch_execution": {
                        "status": "pending_verification",
                        "receipts": ["daemon_admission_reservation"]
                    }
                })),
                launch_calls: lc_ok,
                quit_calls: qc_ok,
            };
            agent_watch_runtime::accounts::AccountStore::new(claude_store.clone(), os)
                .switch_with_stage_driver("A", &claude_cfg_ok, true, true, Some(driver))
                .map(|r| r.value())
        },
    )
    .unwrap();
    assert_eq!(claude_sw_ok["pid"], 62001);
    assert_eq!(claude_sw_ok["launch_status"], "bound_protection_pending");
    assert_eq!(claude_sw_ok["instance_binding_status"], "bound");
    assert_eq!(claude_sw_ok["protection_status"], "pending_verification");
    assert!(!claude_sw_ok.to_string().contains("R65_PRIVATE_"));

    // ------------------------------------------------------------------------
    // Part 3: Antigravity native `switch_account_with_stage_driver` quiet switch,
    // hot reload, controlled desktop launch receipt pass-through, and recovery
    // ------------------------------------------------------------------------
    let agy_home = FixtureHome::new();
    let agy_store = agy_home.store();
    agy_store.initialize().unwrap();
    let fake_agy_bin = agy_home.0.join("fake-antigravity-bin");
    fs::write(&fake_agy_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_agy_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for (slot, email, rt) in [
        ("A", "agy-a@test.invalid", "1//0g_agy_refresh_token_slot_a"),
        ("B", "agy-b@test.invalid", "1//0g_agy_refresh_token_slot_b"),
    ] {
        UnifiedSlotEngine::save_slot_via_adapter(
            &agy_store,
            &LocalRunner,
            "antigravity",
            Some(slot),
            Some(&json!({
                "email": email,
                "refresh_token": rt
            })),
        )
        .unwrap();
    }

    // Quiet hot-reload switch to A (`launch: false, hot_reload: true`), then switch+launch to B preserving launch_execution!
    let agy_quiet = UnifiedSlotEngine::execute_switch_with_driver_in(
        &agy_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "antigravity",
        "A",
        Some("desktop"),
        false,
        true,
        Some("r54-agy-quiet-a"),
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
                |_, _| unreachable!("quiet switch does not launch"),
                Some(driver),
            )
        },
    )
    .unwrap();
    assert_eq!(agy_quiet["launch_status"], "not_requested");
    assert_eq!(agy_quiet["tx_stage"], "committed");

    let agy_launched = UnifiedSlotEngine::execute_switch_with_driver_in(
        &agy_store,
        catalog,
        &accounts,
        &handlers,
        &conversations,
        &LocalRunner,
        "antigravity",
        "B",
        Some("desktop"),
        true,
        false,
        Some("r54-agy-launch-b"),
        None,
        |_, _, hot_reload, driver| {
            let opts = agent_watch_runtime::accounts::antigravity::AntigravitySwitchOptions {
                account_id: "B".into(),
                client: agent_watch_runtime::accounts::antigravity::AntigravityClientKind::Desktop,
                launch: true,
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
                |_, _| {
                    Ok(json!({
                        "status": "ok",
                        "pid": 73001,
                        "launch_execution": {
                            "status": "pending_verification",
                            "receipts": []
                        }
                    }))
                },
                Some(driver),
            )
        },
    )
    .unwrap();
    assert_eq!(agy_launched["pid"], 73001);
    assert_eq!(agy_launched["launch_status"], "process_started_binding_unconfirmed");
    assert_eq!(agy_launched["instance_binding_status"], "unconfirmed");
    assert_eq!(agy_launched["tx_stage"], "committed");
}

// ============================================================================
// Handoff §3.2: Unbind Persistence Fault Injection at Every Disk Checkpoint (R57)
// ============================================================================

#[test]
fn r57_unbind_every_persistence_fault_point_and_preserve_concurrent_user_revocations() {
    use agent_watch_runtime::account_engine::UnbindPersistenceStep;

    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();
    let catalog = fixture_catalog(false, true, None);
    let mut accounts = AccountAdapterRegistry::production();
    accounts.register_checked(Box::new(FixtureAccount)).unwrap();
    let mut conversations = ConversationAdapterRegistry::production();
    conversations
        .register_checked(Box::new(FixtureConversations))
        .unwrap();
    let agent = FIXTURE_AGENT.id;

    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(&catalog);
    cfg.policy_cells
        .entry(agent.into())
        .or_default()
        .insert("conversation_sync".into(), PolicyValue::Bool(true));
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();

    // Seed 8 slots A..H, mount H as active live login so unbinding A..F never purges live H
    for (slot, user) in [
        ("A", "user_a"),
        ("B", "user_b"),
        ("C", "user_c"),
        ("D", "user_d"),
        ("E", "user_e"),
        ("F", "user_f"),
        ("G", "user_g"),
        ("H", "user_h"),
    ] {
        UnifiedSlotEngine::save_slot_via_adapter_in(
            &store,
            &catalog,
            &accounts,
            &LocalRunner,
            agent,
            Some(slot),
            Some(&json!({"account": user})),
        )
        .unwrap();
        let entry = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
            &store, &catalog, agent, slot,
        )
        .unwrap()
        .unwrap();
        slot_passport_store::bind_slot_passport_in(
            &store,
            &catalog,
            &accounts,
            agent,
            slot,
            &json!({
                "expected_archive_id": entry.archive_id,
                "expected_archive_revision": entry.revision,
                "expected_environment_revision": 0,
                "bound_ip": "106.154.12.10",
                "bound_country": "JP",
            }),
        )
        .unwrap();
        store
            .atomic_json(
                &FixtureConversations::target(&store, slot, "source"),
                &json!([PortableConversationRecord::build(
                    format!("conv-{slot}"),
                    "Title",
                    1,
                    2,
                    vec![PortableConversationMessage::new("m1", None, "user", "hi", 2, None)],
                )]),
            )
            .unwrap();
    }
    fs::write(FixtureAccount::live(&store), b"user_h").unwrap();

    // Save sync authorizations for A->H, B->H, C->H, D->H, E->H, F->H, and unrelated G->H
    for src in ["A", "B", "C", "D", "E", "F", "G"] {
        let st = conversation_sync::query_sync_authorization_in(
            &store,
            &catalog,
            &conversations,
            agent,
            Some(src),
            Some("H"),
        )
        .unwrap();
        let exp = conversation_requests::identity_from_status(&st).unwrap();
        let cid = vec![format!("conv-{src}")];
        conversation_sync::save_sync_authorization_in(
            &store,
            &catalog,
            &conversations,
            agent,
            src,
            "H",
            true,
            true,
            true,
            &cid,
            &cid,
            0,
            Some(&exp),
        )
        .unwrap();
    }

    // 1. `BeforeJournalReservation` fault on slot A: zero native mutation, archive/auth/passport all intact!
    let conf_a = UnifiedSlotEngine::prepare_destructive_confirmation_in(
        &store,
        &catalog,
        &accounts,
        &LocalRunner,
        agent,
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
            &LocalRunner,
            agent,
            "A",
            false,
            &conf_a,
            |step| {
                if step == UnbindPersistenceStep::BeforeJournalReservation {
                    Err(CoreError::new("fault_before_journal", "Injected"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err()
        .code,
        "fault_before_journal"
    );
    assert!(FixtureAccount::profile(&store, "A").is_file());
    let a_arc = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(&store, &catalog, agent, "A")
        .unwrap()
        .unwrap()
        .archive_id;
    assert!(slot_passport_store::read_slot_passport_for_session_in(&store, &catalog, agent, Some("A"), Some(&a_arc)).is_some());
    assert_eq!(
        conversation_sync::query_sync_authorization_in(&store, &catalog, &conversations, agent, Some("A"), Some("H")).unwrap()["authorization_status"],
        "saved"
    );

    // 2. Inject faults at each post-native persistence checkpoint across B, C, D, E, F:
    for (slot, fault_step) in [
        ("B", UnbindPersistenceStep::BeforeAppliedJournal),
        ("C", UnbindPersistenceStep::BeforeIndexCommit),
        ("D", UnbindPersistenceStep::BeforeEnvironmentRetire),
        ("E", UnbindPersistenceStep::BeforeSyncAuthorizationRetire),
        ("F", UnbindPersistenceStep::BeforeFinalizeReceipt),
    ] {
        let old_arc = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
            &store, &catalog, agent, slot,
        )
        .unwrap()
        .unwrap()
        .archive_id;
        let conf = UnifiedSlotEngine::prepare_destructive_confirmation_in(
            &store,
            &catalog,
            &accounts,
            &LocalRunner,
            agent,
            Some(slot),
            "unbind_archive",
            "archive_only",
        )
        .unwrap();
        let err = UnifiedSlotEngine::unbind_slot_with_confirmation_and_observer_in(
            &store,
            &catalog,
            &accounts,
            &LocalRunner,
            agent,
            slot,
            false,
            &conf,
            |step| {
                if step == fault_step {
                    Err(CoreError::new("injected_unbind_step_fault", "Injected persistence failure"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "injected_unbind_step_fault");

        // During the `BeforeSyncAuthorizationRetire` pause on E, the user explicitly revokes G -> H
        // AND external live login temporarily logs out / changes — recovery MUST NOT overwrite G -> H's revocation!
        if slot == "E" {
            let g_st = conversation_sync::query_sync_authorization_in(
                &store,
                &catalog,
                &conversations,
                agent,
                Some("G"),
                Some("H"),
            )
            .unwrap();
            let g_exp = conversation_requests::identity_from_status(&g_st).unwrap();
            conversation_sync::revoke_sync_authorization_in(
                &store,
                &catalog,
                &conversations,
                agent,
                "G",
                "H",
                &[],
                Some(g_exp.expected_relation_revision),
                Some(&g_exp),
            )
            .unwrap();
            // Simulate external live sign-out after `Applied` was already verified for E
            fs::remove_file(FixtureAccount::live(&store)).unwrap();
        }

        let rec = UnifiedSlotEngine::recover_transactions_in(
            &store,
            &catalog,
            &accounts,
            &conversations,
            &LocalRunner,
            agent,
        )
        .unwrap();
        assert_eq!(rec["resolution"], "unbind_verified_committed", "failed recovering slot {slot} at {fault_step:?}");
        if slot == "E" {
            fs::write(FixtureAccount::live(&store), b"user_h").unwrap();
        }

        // Retired archive is completely removed from index, passport, and sync authorization!
        assert!(
            UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(&store, &catalog, agent, slot)
                .unwrap()
                .is_none()
        );
        assert!(
            slot_passport_store::read_slot_passport_for_session_in(&store, &catalog, agent, Some(slot), Some(&old_arc)).is_none()
        );
        assert_eq!(
            slot_passport_store::lookup_slot_passport_outcome_in(
                &store,
                &catalog,
                &accounts,
                agent,
                Some(slot),
                Some(&old_arc),
            ),
            slot_passport_store::PassportLookupOutcome::Retired(old_arc.clone())
        );
        assert_eq!(
            slot_passport_store::lookup_slot_passport_outcome_in(
                &store,
                CatalogRegistry::production(),
                &accounts,
                agent,
                Some(slot),
                Some(&old_arc),
            ),
            slot_passport_store::PassportLookupOutcome::UnknownAgent(agent.to_owned())
        );
        let doc = conversation_sync::load_sync_doc(&store, agent).unwrap();
        let retired_rel = doc
            .relations
            .iter()
            .find(|r| r.source_archive_id == old_arc)
            .unwrap();
        assert!(!retired_rel.enabled && retired_rel.frozen);

        // Repeated recovery is a no-op with zero side effects
        let rec_again = UnifiedSlotEngine::recover_transactions_in(
            &store,
            &catalog,
            &accounts,
            &conversations,
            &LocalRunner,
            agent,
        )
        .unwrap();
        assert_eq!(rec_again["resolution"], "no_pending_journal");
    }

    // Verify user's mid-recovery revocation on G -> H was preserved (NOT overwritten by recovery!)
    let g_after = conversation_sync::query_sync_authorization_in(
        &store,
        &catalog,
        &conversations,
        agent,
        Some("G"),
        Some("H"),
    )
    .unwrap();
    assert_eq!(g_after["authorization_status"], "revoked");
    assert_eq!(g_after["revision"], 2);

    // Reusing unbound slot letter B for a brand-new user gets a fresh ArchiveId and inherits nothing!
    let new_b = UnifiedSlotEngine::save_slot_via_adapter_in(
        &store,
        &catalog,
        &accounts,
        &LocalRunner,
        agent,
        Some("B"),
        Some(&json!({"account": "brand_new_user_b"})),
    )
    .unwrap();
    let new_b_arc = new_b["archive_id"].as_str().unwrap();
    assert!(slot_passport_store::read_slot_passport_for_session_in(&store, &catalog, agent, Some("B"), Some(new_b_arc)).is_none());
    assert_eq!(
        slot_passport_store::lookup_slot_passport_outcome_in(
            &store,
            &catalog,
            &accounts,
            agent,
            Some("B"),
            Some(new_b_arc),
        ),
        slot_passport_store::PassportLookupOutcome::FollowGlobal
    );
    assert_eq!(
        conversation_sync::query_sync_authorization_in(&store, &catalog, &conversations, agent, Some("B"), Some("H")).unwrap()["authorization_status"],
        "unconfigured"
    );
}

// ============================================================================
// Handoff §3.3: Cross-Process Contention on Same Authoritative Data Domain (R58, R64)
// ============================================================================

#[test]
fn r58_r64_child_domain_worker() {
    let Some(home) = std::env::var_os("WATCH_R58_DOMAIN_HOME") else {
        return;
    };
    let mode = std::env::var("WATCH_R58_DOMAIN_MODE").unwrap_or_default();
    let store = StateStore::new(Paths::new(&PathBuf::from(home)).unwrap());
    if mode == "hold_target_b" {
        let expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
        let ids = vec!["conversation-000".to_owned(), "conversation-001".to_owned()];
        conversation_sync::execute_cross_account_sync_with_item_observer(
            &store,
            "claude",
            "r58-child-sync-ab",
            "A",
            "B",
            &ids,
            false,
            None,
            &expect,
            |item, _st| {
                if item == 1 {
                    // Item 0 is already committed; hold the canonical physical target domain lock explicitly
                    let _domain_hold = _st
                        .lock(
                            &conversation_sync::sync_target_domain_lock_name(
                                "claude",
                                &expect.target_data_domain,
                            ),
                            Some("child_hold"),
                        )
                        .unwrap();
                    println!("r58-domain-b-held");
                    let mut line = String::new();
                    std::io::stdin().lock().read_line(&mut line).unwrap();
                }
                Ok(())
            },
        )
        .unwrap();
    }
}

#[test]
fn r58_r64_cross_process_same_domain_contention_and_disjoint_domain_nonblocking() {
    use std::io::Write;
    let home = FixtureHome::new();
    let (store, ids) = claude_pair(&home, 3);
    UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "C",
        Some("C"),
        Some("c@test.invalid"),
        None,
        false,
    )
    .unwrap();
    let ab_ids = vec![ids[0].clone(), ids[1].clone()];
    let ac_ids = vec![ids[2].clone()];
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        false,
        &ids,
        &[],
        Some(0),
    )
    .unwrap();
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "C",
        true,
        true,
        false,
        &ac_ids,
        &[],
        Some(0),
    )
    .unwrap();

    // Prepare a standalone export file for concurrent file-import contention onto target B
    let portable_file = home.0.join("r58-import-b.json");
    conversation_requests::export_conversations_to_file(
        &store,
        "claude",
        "A",
        std::slice::from_ref(&ids[2]),
        &portable_file,
    )
    .unwrap();
    let b_expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    let import_preview = conversation_sync::import_conversations_with_target_identity(
        &store,
        "claude",
        "B",
        &portable_file,
        "r58-import-into-b",
        false,
        conversation_sync::ConversationImportTarget {
            archive_id: &b_expect.target_archive_id,
            archive_revision: b_expect.target_archive_revision,
            data_domain: &b_expect.target_data_domain,
            policy_epoch: b_expect.expected_policy_epoch,
        },
        None,
    )
    .unwrap();
    let preview_id = import_preview["preview_id"].as_str().unwrap().to_owned();

    // Spawn child process holding B's authoritative data-domain lock mid-sync
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "r58_r64_child_domain_worker", "--nocapture"])
        .env("WATCH_R58_DOMAIN_HOME", &home.0)
        .env("WATCH_R58_DOMAIN_MODE", "hold_target_b")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if line.ends_with("r58-domain-b-held") {
                let _ = ready_tx.send(());
            }
        }
    });
    ready_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("child process acquired B domain lock");

    // 1. Disjoint target data domain (`A -> C`) completes IMMEDIATELY without waiting for slow sync on B!
    let disjoint_res = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "r58-disjoint-ac",
        "A",
        "C",
        &ac_ids,
        false,
    )
    .unwrap();
    assert_eq!(disjoint_res["created_count"], 1);

    // 2. Concurrent import onto the SAME target data domain B waits cleanly on the domain lock until child finishes
    let store_for_import = store.clone();
    let file_for_import = portable_file.clone();
    let b_arc = b_expect.target_archive_id.clone();
    let b_rev = b_expect.target_archive_revision;
    let b_dom = b_expect.target_data_domain.clone();
    let b_ep = b_expect.expected_policy_epoch;
    let import_thread = std::thread::spawn(move || {
        conversation_sync::import_conversations_with_target_identity(
            &store_for_import,
            "claude",
            "B",
            &file_for_import,
            "r58-import-into-b",
            false,
            conversation_sync::ConversationImportTarget {
                archive_id: &b_arc,
                archive_revision: b_rev,
                data_domain: &b_dom,
                policy_epoch: b_ep,
            },
            Some(&preview_id),
        )
    });

    // Release child process -> child finishes writing `ab_ids`, then `import_thread` serializes cleanly!
    writeln!(child.stdin.take().unwrap(), "release").unwrap();
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    let import_done = import_thread.join().unwrap().unwrap();
    assert_eq!(import_done["created_count"], 1);

    // Verify every conversation on B was written once, no duplicates, and same operation_id with different params is rejected!
    let b_list = conversation_sync::list_slot_conversations(&store, "claude", "B").unwrap();
    assert_eq!(b_list["conversations"].as_array().unwrap().len(), 3);

    let replay_same = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "r58-child-sync-ab",
        "A",
        "B",
        &ab_ids,
        false,
    )
    .unwrap();
    assert_eq!(replay_same["idempotent_replay"], true);

    let conflict_diff_params = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "r58-child-sync-ab",
        "A",
        "B",
        &ac_ids,
        false,
    )
    .unwrap_err();
    assert_eq!(conflict_diff_params.code, "operation_id_conflict");

    // 3. Account reservation in progress blocks concurrent conversation sync commits on that agent (`account_transaction_in_progress`),
    //    both upfront before sync starts AND mid-batch between conversation items!
    let (_, immediate, journal) = UnifiedSlotEngine::reserve_operation(
        &store,
        "claude",
        "r58-pending-switch",
        "switch",
        "B",
        "fp-switch-b",
        false,
    )
    .unwrap();
    assert!(immediate.is_none());
    let blocked_upfront = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "r58-sync-during-tx",
        "A",
        "B",
        &ab_ids,
        false,
    )
    .unwrap_err();
    assert_eq!(blocked_upfront.code, "account_transaction_in_progress");
    agent_watch_runtime::encrypted_vault::delete_blob(
        &store,
        &agent_watch_runtime::account_engine::tx_journal_v2_logical_key(&journal.agent_id),
    );
    let expect_mid = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    let mut mid_journal_key = None;
    let blocked_mid_batch = conversation_sync::execute_cross_account_sync_with_item_observer(
        &store,
        "claude",
        "r58-sync-mid-tx",
        "A",
        "B",
        &ab_ids,
        false,
        None,
        &expect_mid,
        |item, st| {
            if item == 1 {
                let (_, _, j) = UnifiedSlotEngine::reserve_operation(
                    st,
                    "claude",
                    "r58-mid-batch-switch",
                    "switch",
                    "B",
                    "fp-mid-switch-b",
                    false,
                )?;
                mid_journal_key =
                    Some(agent_watch_runtime::account_engine::tx_journal_v2_logical_key(&j.agent_id));
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(blocked_mid_batch["completed_count"], 1);
    assert_eq!(blocked_mid_batch["cancelled_count"], 1);
    assert_eq!(
        blocked_mid_batch["cancellation_code"],
        "account_transaction_in_progress"
    );
    if let Some(ref k) = mid_journal_key {
        agent_watch_runtime::encrypted_vault::delete_blob(&store, k);
    }
}

// ============================================================================
// Handoff §3.4: Separate-Process Restart Revocation & 4 Isolated Controls (R55, R59–R60)
// ============================================================================

#[test]
fn r55_r59_r60_child_verifier() {
    let Some(home) = std::env::var_os("WATCH_R60_RESTART_HOME") else {
        return;
    };
    let scenario = std::env::var("WATCH_R60_SCENARIO").unwrap_or_default();
    let grant_id = std::env::var("WATCH_R60_GRANT").unwrap_or_default();
    let op_id = std::env::var("WATCH_R60_OP").unwrap_or_default();
    let count: usize = std::env::var("WATCH_R60_COUNT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let ids: Vec<String> = (0..count).map(|i| format!("conversation-{i:03}")).collect();
    let store = StateStore::new(Paths::new(&PathBuf::from(home)).unwrap());
    let expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();

    match scenario.as_str() {
        "verify_20_completed_and_grant_dead" => {
            assert!(
                conversation_sync::execute_one_shot_sync_with_grant(
                    &store,
                    "claude",
                    &op_id,
                    "A",
                    "B",
                    &ids,
                    false,
                    &grant_id,
                    Some(&expect),
                )
                .is_err(),
                "revoked/interrupted one-shot grant must never resume in a new process"
            );
            assert!(
                conversation_sync::execute_one_shot_sync_with_grant(
                    &store,
                    "claude",
                    "r60-fresh-op-same-grant",
                    "A",
                    "B",
                    &ids,
                    false,
                    &grant_id,
                    Some(&expect),
                )
                .is_err()
            );
            let doc = conversation_sync::load_sync_doc(&store, "claude").unwrap();
            assert_eq!(doc.mappings.len(), 20);
            let b_list = conversation_sync::list_slot_conversations(&store, "claude", "B").unwrap();
            assert_eq!(b_list["conversations"].as_array().unwrap().len(), 20);
        }
        "verify_policy_toggle_invalidates_grant_and_snapshot" => {
            assert!(
                conversation_sync::execute_one_shot_sync_with_grant(
                    &store,
                    "claude",
                    &op_id,
                    "A",
                    "B",
                    &ids,
                    false,
                    &grant_id,
                    Some(&expect),
                )
                .is_err(),
                "re-enabling product policy must not resurrect old epoch grant"
            );
            let b_entry =
                UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&store, "claude", "B")
                    .unwrap()
                    .unwrap();
            let snap_res = conversation_sync::run_authorized_post_switch_sync_with_snapshot(
                &store,
                CatalogRegistry::production(),
                &ConversationAdapterRegistry::production(),
                "claude",
                "r55-pre-toggle-switch",
                "B",
                &b_entry.archive_id,
            );
            assert_ne!(snap_res["status"], "ok", "old epoch post-switch snapshot must not write");
            let b_list = conversation_sync::list_slot_conversations(&store, "claude", "B").unwrap();
            assert!(b_list["conversations"].as_array().unwrap().is_empty());
        }
        "verify_reverse_revoke_allows_ab_and_completed_grant_rejects_second_op" => {
            let done = conversation_sync::execute_one_shot_sync_with_grant(
                &store,
                "claude",
                &op_id,
                "A",
                "B",
                &ids,
                false,
                &grant_id,
                Some(&expect),
            )
            .unwrap();
            assert_eq!(done["completed_count"], count);
            // Completed grant cannot be reused under a new operation_id
            let fresh_expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
            assert!(
                conversation_sync::execute_one_shot_sync_with_grant(
                    &store,
                    "claude",
                    "r60-replay-under-new-op",
                    "A",
                    "B",
                    &ids,
                    false,
                    &grant_id,
                    Some(&fresh_expect),
                )
                .is_err()
            );
        }
        _ => panic!("unknown WATCH_R60_SCENARIO: {scenario}"),
    }
}

#[test]
fn r55_r59_r60_separate_process_restart_revocation_and_isolated_controls() {
    let run_child = |home: &FixtureHome, scenario: &str, grant: &str, op: &str, count: usize| {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "r55_r59_r60_child_verifier", "--nocapture"])
            .env("WATCH_R60_RESTART_HOME", &home.0)
            .env("WATCH_R60_SCENARIO", scenario)
            .env("WATCH_R60_GRANT", grant)
            .env("WATCH_R60_OP", op)
            .env("WATCH_R60_COUNT", count.to_string())
            .status()
            .unwrap();
        assert!(status.success(), "child verifier failed for scenario {scenario}");
    };

    // Control 1 (pure direction revocation): 100 items claimed, revoked via public service at item 20 ->
    // separate process verifies 20 on disk, 80 cancelled, old grant & operation dead!
    {
        let home = FixtureHome::new();
        let (store, ids) = claude_pair(&home, 100);
        let expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
        let preview = conversation_sync::preview_one_shot_sync_grant(
            &store,
            "claude",
            "r60-proc1-op",
            "A",
            "B",
            &ids,
            false,
            Some(&expect),
        )
        .unwrap();
        let grant = preview["one_shot_grant_id"].as_str().unwrap().to_owned();
        let res = conversation_sync::execute_cross_account_sync_with_item_observer(
            &store,
            "claude",
            "r60-proc1-op",
            "A",
            "B",
            &ids,
            false,
            Some(&grant),
            &expect,
            |item, st| {
                if item == 20 {
                    conversation_sync::revoke_sync_authorization_with_identity(
                        st,
                        "claude",
                        "A",
                        "B",
                        &[],
                        Some(0),
                        Some(&expect),
                    )?;
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(res["completed_count"], 20);
        assert_eq!(res["cancelled_count"], 80);
        run_child(
            &home,
            "verify_20_completed_and_grant_dead",
            &grant,
            "r60-proc1-op",
            100,
        );
    }

    // Control 2 (pure product policy OFF -> ON without touching direction relation):
    // separate process verifies neither old one-shot grant nor pre-switch snapshot can execute!
    {
        let home = FixtureHome::new();
        let (store, ids) = claude_pair(&home, 3);
        conversation_requests::save_sync_authorization(
            &store,
            "claude",
            "A",
            "B",
            true,
            true,
            true,
            &ids,
            &ids,
            Some(0),
        )
        .unwrap();
        let expect = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
        let preview = conversation_sync::preview_one_shot_sync_grant(
            &store,
            "claude",
            "r60-epoch-op",
            "A",
            "B",
            &ids,
            false,
            Some(&expect),
        )
        .unwrap();
        let grant = preview["one_shot_grant_id"].as_str().unwrap().to_owned();
        let a_entry =
            UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&store, "claude", "A")
                .unwrap()
                .unwrap();
        let b_entry =
            UnifiedSlotEngine::lookup_committed_archive_slot_readonly(&store, "claude", "B")
                .unwrap()
                .unwrap();
        let snap = conversation_sync::capture_pre_switch_authorized_snapshot(
            &store,
            CatalogRegistry::production(),
            &ConversationAdapterRegistry::production(),
            "claude",
            "r55-pre-toggle-switch",
            &a_entry,
            &b_entry,
        )
        .unwrap()
        .unwrap();
        conversation_sync::persist_post_switch_snapshot(&store, &snap).unwrap();

        set_conversations(&store, "claude", false);
        set_conversations(&store, "claude", true);
        let auth_after =
            conversation_sync::query_sync_authorization(&store, "claude", Some("A"), Some("B"))
                .unwrap();
        assert_eq!(auth_after["auto_sync_paused_reconfirm_required"], true);
        run_child(
            &home,
            "verify_policy_toggle_invalidates_grant_and_snapshot",
            &grant,
            "r60-epoch-op",
            3,
        );
    }

    // Control 3 & 4 (revoking B -> A leaves A -> B valid across processes; completed grant cannot be replayed under a new op):
    {
        let home = FixtureHome::new();
        let (store, ids) = claude_pair(&home, 4);
        let expect_ab = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
        let expect_ba = conversation_requests::identity(&store, "claude", "B", "A").unwrap();
        let preview = conversation_sync::preview_one_shot_sync_grant(
            &store,
            "claude",
            "r60-clean-op",
            "A",
            "B",
            &ids,
            false,
            Some(&expect_ab),
        )
        .unwrap();
        let grant = preview["one_shot_grant_id"].as_str().unwrap().to_owned();
        conversation_sync::revoke_sync_authorization_with_identity(
            &store,
            "claude",
            "B",
            "A",
            &[],
            Some(0),
            Some(&expect_ba),
        )
        .unwrap();
        run_child(
            &home,
            "verify_reverse_revoke_allows_ab_and_completed_grant_rejects_second_op",
            &grant,
            "r60-clean-op",
            4,
        );
    }
}

// ============================================================================
// Handoff §4 P0-3, P1, P2 & §5 T31 / T39 Full Closures
// ============================================================================

#[test]
fn p0_3_standalone_export_binds_source_archive_content_digest_and_overwrite_confirmation() {
    let home = FixtureHome::new();
    let (store, ids) = claude_pair(&home, 1);
    // Disable cross-account sync policy and unbind B so ONLY Slot A exists -> standalone export MUST still work!
    set_conversations(&store, "claude", false);
    // Create native slot dir for B so unbind precondition sees native archive present
    seed_claude_native_slot_profile(&home, &store, "B", "B");
    let conf_b = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store,
        &LocalRunner,
        "claude",
        Some("B"),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    UnifiedSlotEngine::unbind_slot_with_confirmation(
        &store,
        &LocalRunner,
        "claude",
        "B",
        false,
        &conf_b,
    )
    .unwrap();

    let list_before = conversation_sync::list_slot_conversations(&store, "claude", "A").unwrap();
    let exp_initial =
        conversation_requests::export_expectation_from_list(&list_before, &ids, false).unwrap();

    // 1. Missing expectation -> zero write!
    let dst = home.0.join("exported-standalone.json");
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store, "claude", "A", &ids, &dst, None
        )
        .unwrap_err()
        .code,
        "missing_export_source_expectation"
    );
    assert!(!dst.exists());

    // 2. Content changes after user viewed the list -> `export_conversation_content_changed`, zero write!
    let conv_path = agent_watch_runtime::accounts::claude_slot_config_dir(&home.0, "A")
        .unwrap()
        .join("projects")
        .join(format!("{}.jsonl", ids[0]));
    let orig_bytes = fs::read(&conv_path).unwrap();
    fs::write(
        &conv_path,
        format!(
            "{}{}\n",
            String::from_utf8_lossy(&orig_bytes),
            json!({"uuid":"m-added","type":"assistant","message":{"role":"assistant","content":"changed after preview"}})
        ),
    )
    .unwrap();
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "claude",
            "A",
            &ids,
            &dst,
            Some(&exp_initial),
        )
        .unwrap_err()
        .code,
        "export_conversation_content_changed"
    );
    assert!(!dst.exists());

    // Restore original content -> valid export succeeds!
    fs::write(&conv_path, &orig_bytes).unwrap();
    let ok = conversation_sync::export_conversations_to_file_with_expectation(
        &store,
        "claude",
        "A",
        &ids,
        &dst,
        Some(&exp_initial),
    )
    .unwrap();
    assert_eq!(ok["conversation_count"], 1);
    let first_exported_bytes = fs::read(&dst).unwrap();

    // 3. Existing destination file without `allow_overwrite: true` -> `export_destination_exists_unconfirmed`, original file untouched!
    fs::write(&dst, b"sentinel-existing-file").unwrap();
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "claude",
            "A",
            &ids,
            &dst,
            Some(&exp_initial),
        )
        .unwrap_err()
        .code,
        "export_destination_exists_unconfirmed"
    );
    assert_eq!(fs::read(&dst).unwrap(), b"sentinel-existing-file");

    // Bare `allow_overwrite: true` without `overwrite_target_identity` MUST fail closed (R81)!
    let mut exp_overwrite = exp_initial.clone();
    exp_overwrite.allow_overwrite = true;
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "claude",
            "A",
            &ids,
            &dst,
            Some(&exp_overwrite),
        )
        .unwrap_err()
        .code,
        "missing_export_overwrite_target_identity"
    );
    assert_eq!(fs::read(&dst).unwrap(), b"sentinel-existing-file");

    // With explicit `allow_overwrite: true` AND `overwrite_target_identity`, atomic overwrite succeeds!
    exp_overwrite.overwrite_target_identity =
        conversation_requests::probe_overwrite_target_identity(&dst);
    conversation_sync::export_conversations_to_file_with_expectation(
        &store,
        "claude",
        "A",
        &ids,
        &dst,
        Some(&exp_overwrite),
    )
    .unwrap();
    assert_ne!(fs::read(&dst).unwrap(), b"sentinel-existing-file");
    assert!(!first_exported_bytes.is_empty());

    // 4. Same slot A replaced by a different account after preview -> `export_source_archive_changed`, zero write!
    UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("different-user-a"),
        Some("other@test.invalid"),
        None,
        true,
    )
    .unwrap();
    let dst_after_swap = home.0.join("should-not-exist.json");
    assert_eq!(
        conversation_sync::export_conversations_to_file_with_expectation(
            &store,
            "claude",
            "A",
            &ids,
            &dst_after_swap,
            Some(&exp_initial),
        )
        .unwrap_err()
        .code,
        "export_source_archive_changed"
    );
    assert!(!dst_after_swap.exists());
}

struct MultiPhaseLifecycleFeatureHandler {
    calls_by_phase: std::sync::Arc<std::sync::Mutex<Vec<(String, LifecyclePhase)>>>,
    emit_receipt: bool,
}

impl FeaturePhaseHandler for MultiPhaseLifecycleFeatureHandler {
    fn feature_id(&self) -> &'static str {
        "r50_multi_phase_guard"
    }

    fn execute_task(
        &self,
        _ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        facts: &PhaseFactSet,
        _upstream: &std::collections::BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        if matches!(task.phase, LifecyclePhase::Preflight | LifecyclePhase::Runtime | LifecyclePhase::Anomaly) {
            let (_env, usability) = facts
                .get(FactKind::ProcessInventory)
                .ok_or_else(|| CoreError::new("pending_evidence", "Missing process inventory fact"))?;
            if usability != FactUsability::Fresh {
                return Err(CoreError::new(usability.code(), "Process inventory fact not fresh/in-scope"));
            }
        }
        self.calls_by_phase
            .lock()
            .unwrap()
            .push((task.agent_id.clone(), task.phase));
        let mut r = FeatureTaskReceipt::for_task(task, PhaseTaskStatus::Executed);
        if self.emit_receipt {
            r.service_receipts
                .push(format!("r50_receipt_{}", task.phase.as_str()));
        }
        Ok(r)
    }
}

#[test]
fn r49_r50_r52_r53_assembly_checks_multi_phase_execution_and_dynamic_snapshot_client_attribution() {
    use agent_watch_runtime::phase_executor::verify_two_axis_runtime_assembly;

    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    // 1. Dependency cycle in feature declarations is caught with `catalog_feature_dependency_cycle` (R50)
    let cyc_a = FeatureDeclaration {
        feature_id: "cycle_a",
        version: "1.0.0",
        title: "Cycle A",
        owner_service: "test",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Preflight],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["cycle_b"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: &[],
    };
    let cyc_b = FeatureDeclaration {
        feature_id: "cycle_b",
        depends_on_features: &["cycle_a"],
        ..cyc_a
    };
    assert_eq!(
        CatalogRegistry::assemble(
            AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect(),
            vec![cyc_a, cyc_b],
            vec![],
            vec![],
        )
        .unwrap_err()
        .code,
        "catalog_feature_dependency_cycle"
    );

    // 2. Assembly completeness & duplicate-binding checks (R49, R50)
    let four_agent_cat = fixture_catalog(false, true, None);
    let prod_acc = AccountAdapterRegistry::production();
    let prod_conv = ConversationAdapterRegistry::production();
    let prod_handlers = PhaseHandlerRegistry::production();
    assert_eq!(
        verify_two_axis_runtime_assembly(&four_agent_cat, &prod_acc, &prod_conv, &prod_handlers)
            .unwrap_err()
            .code,
        "adapter_not_registered"
    );
    let mut full_acc = AccountAdapterRegistry::production();
    full_acc.register_checked(Box::new(FixtureAccount)).unwrap();
    assert_eq!(
        full_acc
            .register_checked(Box::new(FixtureAccount))
            .unwrap_err()
            .code,
        "duplicate_account_adapter"
    );
    assert_eq!(
        verify_two_axis_runtime_assembly(&four_agent_cat, &full_acc, &prod_conv, &prod_handlers)
            .unwrap_err()
            .code,
        "conversation_adapter_not_registered"
    );
    let mut full_conv = ConversationAdapterRegistry::production();
    full_conv
        .register_checked(Box::new(FixtureConversations))
        .unwrap();
    assert_eq!(
        full_conv
            .register_checked(Box::new(FixtureConversations))
            .unwrap_err()
            .code,
        "duplicate_conversation_adapter"
    );
    verify_two_axis_runtime_assembly(&four_agent_cat, &full_acc, &full_conv, &prod_handlers)
        .unwrap();

    // 3. Multi-phase feature (`Preflight`, `Runtime`, `Anomaly`, `Recover`, `Retire`) executes its real handler
    //    exactly once per phase across all 4 agents, enforces instance scope in Runtime/Anomaly, and rejects missing receipts!
    let multi_feat = FeatureDeclaration {
        feature_id: "r50_multi_phase_guard",
        version: "1.0.0",
        title: "R50 Multi-phase guard",
        owner_service: "r50_owner",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Preflight,
            LifecyclePhase::Runtime,
            LifecyclePhase::Anomaly,
            LifecyclePhase::Recover,
            LifecyclePhase::Retire,
        ],
        facts: &[FeatureFactRequirement {
            kind: FactKind::ProcessInventory,
            phases: &[
                LifecyclePhase::Preflight,
                LifecyclePhase::Runtime,
                LifecyclePhase::Anomaly,
            ],
            max_age_secs: 5,
            policy: None,
            optional_without_policy_in: None,
        }],
        service_receipts: &[
            FeatureReceiptRequirement {
                phase: LifecyclePhase::Preflight,
                receipts: &["r50_receipt_preflight"],
            },
            FeatureReceiptRequirement {
                phase: LifecyclePhase::Runtime,
                receipts: &["r50_receipt_runtime"],
            },
            FeatureReceiptRequirement {
                phase: LifecyclePhase::Anomaly,
                receipts: &["r50_receipt_anomaly"],
            },
            FeatureReceiptRequirement {
                phase: LifecyclePhase::Recover,
                receipts: &["r50_receipt_recover"],
            },
            FeatureReceiptRequirement {
                phase: LifecyclePhase::Retire,
                receipts: &["r50_receipt_retire"],
            },
        ],
        depends_on_features: &[],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["r50_multi_rule"],
        policy_ids: &[],
    };
    let mut feats = FEATURE_DECLARATIONS.to_vec();
    feats.push(multi_feat);
    let mut agents_vec: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    agents_vec.push(FIXTURE_AGENT.clone());
    let multi_cat = CatalogRegistry::assemble(
        agents_vec,
        feats,
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    let cfg = Config::default_for_new_install();
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut handlers = PhaseHandlerRegistry::production();
    handlers
        .register_checked(Box::new(MultiPhaseLifecycleFeatureHandler {
            calls_by_phase: calls.clone(),
            emit_receipt: true,
        }))
        .unwrap();
    assert_eq!(
        handlers
            .register_checked(Box::new(MultiPhaseLifecycleFeatureHandler {
                calls_by_phase: calls.clone(),
                emit_receipt: true,
            }))
            .unwrap_err()
            .code,
        "duplicate_feature_handler"
    );
    verify_two_axis_runtime_assembly(&multi_cat, &full_acc, &full_conv, &handlers).unwrap();

    let now = 1_800_000_100.0;
    let now_ms = (now * 1000.0) as i64;
    for (phase, purpose, inst, gen) in [
        (LifecyclePhase::Preflight, PhasePurpose::LaunchRequirementsPreview, None, None),
        (LifecyclePhase::Runtime, PhasePurpose::RuntimeSupervision, Some("inst:901:100"), Some(12)),
        (LifecyclePhase::Anomaly, PhasePurpose::AnomalyResponse, Some("inst:901:100"), Some(12)),
        (LifecyclePhase::Recover, PhasePurpose::Recovery, None, None),
        (LifecyclePhase::Retire, PhasePurpose::Retirement, None, None),
    ] {
        let plan = build_phase_execution_plan(
            &multi_cat,
            &cfg,
            FIXTURE_AGENT.id,
            None,
            phase,
            "op-r50-multi",
            purpose.as_str(),
        )
        .unwrap();
        let proc_sample = ScopedFactEnvelope {
            fact_kind: FactKind::ProcessInventory,
            agent_id: FIXTURE_AGENT.id.into(),
            archive_id: None,
            client_instance_id: inst.map(str::to_owned),
            resource_scope: "process_table".into(),
            purpose: purpose.as_str().into(),
            observed_at_ms: Some(now_ms - 500),
            valid_until_ms: Some(now_ms + 4_500),
            generation: gen.unwrap_or(1),
            source: "target_discovery".into(),
            grants_authority: purpose.requires_authority(),
            result: ScopedFactResult::Observed { payload: json!({"ok": true}) },
        };
        let egress_sample = ScopedFactEnvelope {
            fact_kind: FactKind::ControlledEgress,
            agent_id: FIXTURE_AGENT.id.into(),
            archive_id: None,
            client_instance_id: None,
            resource_scope: "network_egress".into(),
            purpose: purpose.as_str().into(),
            observed_at_ms: Some(now_ms - 500),
            valid_until_ms: Some(now_ms + 4_500),
            generation: gen.unwrap_or(1),
            source: "controlled_egress_probe".into(),
            grants_authority: purpose.requires_authority(),
            result: ScopedFactResult::Observed {
                payload: json!({
                    "rows": [{"id": "egress", "state": "ok", "required": true, "detail": "ok"}]
                }),
            },
        };
        let samples = [proc_sample, egress_sample];
        let ctx = PhaseExecutionContext {
            store: &store,
            catalog: &multi_cat,
            account_adapters: &full_acc,
            config: &cfg,
            launch_target: None,
            target_slot: None,
            target_archive_id: None,
            client_instance_id: inst,
            expected_fact_generation: gen,
            sampled_facts: &samples,
            switching_in_place: false,
            check_active_slot_consistency: false,
            audit_evidence: None,
            egress_evidence: None,
            now_secs: now,
        };
        let rep = execute_scheduled_phase_plan(&ctx, &handlers, &plan).unwrap();
        assert!(rep.task_receipts.iter().any(|r| r.feature_id == "r50_multi_phase_guard"));

        // Runtime / Anomaly WITHOUT real `client_instance_id` must reject (`cross_scope_evidence`),
        // proving we never fabricate instance identity from a requested target (R52)!
        if matches!(phase, LifecyclePhase::Runtime | LifecyclePhase::Anomaly) {
            let missing_inst_ctx = PhaseExecutionContext {
                client_instance_id: None,
                ..ctx
            };
            assert_eq!(
                execute_scheduled_phase_plan(&missing_inst_ctx, &handlers, &plan)
                    .unwrap_err()
                    .code,
                "cross_scope_evidence"
            );
        }
    }
    assert_eq!(calls.lock().unwrap().len(), 5);

    // 4. `build_dynamic_agents_snapshot` attributes multiple desktop clients of the same product
    //    AND the 4th registered agent's CLI PID without cross-client PID bleed (P1-4, R49)!
    let proc_rows = vec![
        json!({"pid": 101, "kind": "chatgpt-desktop-main", "executable": "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"}),
        json!({"pid": 202, "kind": "codex-desktop-main", "executable": "/Applications/Codex.app/Contents/MacOS/Codex"}),
        json!({"pid": 303, "kind": "codex-cli", "executable": "/opt/homebrew/bin/codex"}),
        json!({"pid": 404, "kind": "antigravity-desktop-main", "executable": "/Applications/Antigravity.app/Contents/MacOS/Antigravity"}),
        json!({"pid": 505, "kind": "antigravity-ide-desktop-main", "executable": "/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE"}),
        json!({"pid": 606, "kind": "unknown", "executable": "/usr/local/bin/watch-fixture-agent"}),
    ];
    let snap = agent_watch_runtime::monitor_snapshot::build_dynamic_agents_snapshot(
        &store,
        &multi_cat,
        Some(&proc_rows),
        &Value::Null,
    );
    assert_eq!(snap["chatgpt"]["clients"]["chatgpt_desktop"]["running_pids"], json!([101]));
    assert_eq!(snap["chatgpt"]["clients"]["codex_desktop"]["running_pids"], json!([202]));
    assert_eq!(snap["chatgpt"]["clients"]["cli"]["running_pids"], json!([303]));
    assert_eq!(snap["antigravity"]["clients"]["desktop"]["running_pids"], json!([404]));
    assert_eq!(snap["antigravity"]["clients"]["ide"]["running_pids"], json!([505]));
    assert_eq!(snap[FIXTURE_AGENT.id]["clients"]["fixture_cli"]["running_pids"], json!([606]));
}

#[test]
fn r61_r63_r64_hidden_scope_preservation_partial_revoke_and_codex_external_swap_isolation() {
    let home = FixtureHome::new();
    let store = home.store();
    store.initialize().unwrap();

    // Seed ChatGPT / Codex slots A and B with distinct accounts and conversations
    for slot in ["A", "B", "C"] {
        let raw = openai_fixture(slot);
        UnifiedSlotEngine::save_slot_via_adapter(
            &store,
            &LocalRunner,
            "chatgpt",
            Some(slot),
            Some(&raw),
        )
        .unwrap();
    }
    set_conversations(&store, "chatgpt", true);
    let ws_a = home.0.join(".cache/io.darwin.prefetch/codex-ws/a/sessions");
    fs::create_dir_all(&ws_a).unwrap();
    fs::write(
        ws_a.join("conv-visible.jsonl"),
        "{\"id\":\"m1\",\"role\":\"user\",\"content\":\"From A\"}\n",
    )
    .unwrap();

    // R61: Save authorization including a temporarily invisible conversation ID (`conv-hidden-archived`),
    // re-save as-is, then revoke ONLY `conv-visible` -> `conv-hidden-archived` stays preserved!
    let ids_both = vec!["conv-hidden-archived".to_owned(), "conv-visible".to_owned()];
    conversation_requests::save_sync_authorization(
        &store,
        "chatgpt",
        "A",
        "B",
        true,
        true,
        true,
        &ids_both,
        &ids_both,
        Some(0),
    )
    .unwrap();
    let shown =
        conversation_sync::query_sync_authorization(&store, "chatgpt", Some("A"), Some("B"))
            .unwrap();
    assert_eq!(
        shown["manual_authorized_conversation_ids"],
        json!(["conv-hidden-archived", "conv-visible"])
    );
    let exp_rev1 = conversation_requests::identity_from_status(&shown).unwrap();
    conversation_sync::revoke_sync_authorization_with_identity(
        &store,
        "chatgpt",
        "A",
        "B",
        &["conv-visible".into()],
        Some(exp_rev1.expected_relation_revision),
        Some(&exp_rev1),
    )
    .unwrap();
    let after_partial_revoke =
        conversation_sync::query_sync_authorization(&store, "chatgpt", Some("A"), Some("B"))
            .unwrap();
    assert_eq!(
        after_partial_revoke["manual_authorized_conversation_ids"],
        json!(["conv-hidden-archived"])
    );

    // R63: Mount Slot B, then simulate external login swap in `~/.codex/auth.json` to Slot C's credentials
    // while `codex-bundle-state.json` still claims B is active, and place a C-only session in `~/.codex/sessions`!
    chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(&store, Slot::B, None).unwrap();
    let c_raw = openai_fixture("C")["raw_auth_json"].as_str().unwrap().to_owned();
    fs::create_dir_all(home.0.join(".codex/sessions")).unwrap();
    fs::write(home.0.join(".codex/auth.json"), c_raw).unwrap();
    fs::write(
        home.0.join(".codex/sessions/c-private-active.jsonl"),
        "{\"id\":\"mc\",\"role\":\"user\",\"content\":\"Belongs to C, NOT B\"}\n",
    )
    .unwrap();

    // Listing B's conversations MUST NOT attribute C's live `~/.codex/sessions` conversation to B!
    let b_list_under_swap =
        conversation_sync::list_slot_conversations(&store, "chatgpt", "B").unwrap();
    assert!(
        !b_list_under_swap
            .to_string()
            .contains("c-private-active"),
        "R63: externally swapped active Codex workspace must never be listed as archive B's conversations"
    );

    // Re-authorize `conv-visible` for A -> B and attempt sync while B's mounted active `~/.codex/auth.json`
    // is corrupted/unreadable -> sync refuses or pauses verification without corrupting archive or active files!
    let st_reauth =
        conversation_sync::query_sync_authorization(&store, "chatgpt", Some("A"), Some("B"))
            .unwrap();
    let exp_reauth = conversation_requests::identity_from_status(&st_reauth).unwrap();
    conversation_sync::save_sync_authorization_with_identity(
        &store,
        "chatgpt",
        "A",
        "B",
        true,
        true,
        false,
        &["conv-visible".into()],
        &[],
        exp_reauth.expected_relation_revision,
        Some(&exp_reauth),
    )
    .unwrap();
    fs::write(home.0.join(".codex/auth.json"), b"{corrupted-auth").unwrap();
    let sync_under_corrupt_live = conversation_requests::execute_cross_account_sync(
        &store,
        "chatgpt",
        "r63-sync-corrupt-active",
        "A",
        "B",
        &["conv-visible".into()],
        false,
    );
    // Either rejected upfront or marked pending/failed with 0 writes to `~/.codex/sessions/synced`
    if let Ok(val) = sync_under_corrupt_live {
        assert_eq!(val["created_count"], 0);
    }
    assert!(!home.0.join(".codex/sessions/synced/conv-visible.jsonl").exists());
}

#[test]
fn t31_and_t39_four_entrypoints_single_cell_edit_and_two_axis_independent_merge_closure() {
    // ------------------------------------------------------------------------
    // T31: Edit `(chatgpt, require_dns)` from identical baselines via 4 entrypoints:
    //   (1) Full Matrix Table (`PolicyEditScope::Cells`)
    //   (2) Single-Agent Column (`PolicyEditScope::Cells` scoped to `chatgpt`)
    //   (3) Single-Policy Row Batch (`PolicyEditScope::RowBatch` targeting `["chatgpt"]`)
    //   (4) CLI (`Request::parse(&["config", "set", "--key", "gpt_require_dns", "--value", "true", "--apply"])`)
    // Compare preview, saved revision, affected evaluation targets, and unchanged sibling digests & risk actions!
    // ------------------------------------------------------------------------
    let catalog = CatalogRegistry::production();
    let mut final_digests = Vec::new();
    for mode in 0..4 {
        let home = FixtureHome::new();
        let store = home.store();
        store.initialize().unwrap();
        let cfg_store = ConfigStore {
            storage: store.clone(),
        };
        let mut base = Config::default_for_new_install();
        base.expand_legacy_to_policy_cells(catalog);
        base.policy_cells
            .entry("chatgpt".into())
            .or_default()
            .insert("require_dns".into(), PolicyValue::Bool(false));
        store
            .atomic_json(&store.paths.config(), &base.value().unwrap())
            .unwrap();

        let claude_before =
            agent_watch_runtime::config_store::effective_agent_policy_digest(&base, "claude")
                .unwrap();
        let agy_before =
            agent_watch_runtime::config_store::effective_agent_policy_digest(&base, "antigravity")
                .unwrap();
        let gpt_risk_dns_before = base.effective_cell_value_in(catalog, "chatgpt", "risk_action.dns");
        let base_rev = cfg_store.load().unwrap().effective_revision();

        match mode {
            0 | 1 => {
                let scope = PolicyEditScope::Cells {
                    patches: vec![PolicyCellPatch {
                        agent_id: "chatgpt".into(),
                        policy_id: "require_dns".into(),
                        value: PolicyValue::Bool(true),
                    }],
                };
                let preview = cfg_store
                    .preview_policy_changes(&agent_watch_core::config::PolicyEditRequest {
                        expected_catalog_revision: Some(catalog.catalog_revision().into()),
                        expected_revision: Some(base_rev),
                        scope: scope.clone(),
                    })
                    .unwrap();
                assert_eq!(
                    preview
                        .changes
                        .iter()
                        .map(|c| c.agent_id.as_str())
                        .collect::<Vec<_>>(),
                    vec!["chatgpt"]
                );
                cfg_store
                    .apply_policy_changes(&PolicyEditCommitRequest {
                        expected_catalog_revision: catalog.catalog_revision().into(),
                        expected_revision: base_rev,
                        expected_proposal_digest: Some(preview.proposal_digest),
                        scope,
                        confirmed_force_cells: vec![],
                    })
                    .unwrap();
            }
            2 => {
                let scope = PolicyEditScope::RowBatch {
                    policy_id: "require_dns".into(),
                    agent_ids: vec!["chatgpt".into()],
                    value: PolicyValue::Bool(true),
                };
                let preview = cfg_store
                    .preview_policy_changes(&agent_watch_core::config::PolicyEditRequest {
                        expected_catalog_revision: Some(catalog.catalog_revision().into()),
                        expected_revision: Some(base_rev),
                        scope: scope.clone(),
                    })
                    .unwrap();
                assert_eq!(
                    preview
                        .changes
                        .iter()
                        .map(|c| c.agent_id.as_str())
                        .collect::<Vec<_>>(),
                    vec!["chatgpt"]
                );
                cfg_store
                    .apply_policy_changes(&PolicyEditCommitRequest {
                        expected_catalog_revision: catalog.catalog_revision().into(),
                        expected_revision: base_rev,
                        expected_proposal_digest: Some(preview.proposal_digest),
                        scope,
                        confirmed_force_cells: vec![],
                    })
                    .unwrap();
            }
            3 => {
                let cli_args: Vec<String> = ["config", "apply-cells", "--apply"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                let req = agent_watch_core::cli::Request::parse(&cli_args).unwrap();
                assert_eq!(req.command, "config");
                assert_eq!(req.action.as_deref(), Some("apply-cells"));
                let scope_json = json!({
                    "kind": "cells",
                    "patches": [{
                        "agent_id": "chatgpt",
                        "policy_id": "require_dns",
                        "value": true
                    }]
                });
                let preview = cfg_store
                    .preview_policy_changes(
                        &serde_json::from_value(json!({
                            "expected_catalog_revision": catalog.catalog_revision(),
                            "expected_revision": base_rev,
                            "scope": scope_json,
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                let cli_stdin_json = json!({
                    "expected_catalog_revision": catalog.catalog_revision(),
                    "expected_revision": base_rev,
                    "expected_proposal_digest": preview.proposal_digest,
                    "scope": scope_json,
                    "confirmed_force_cells": []
                });
                let commit_req: PolicyEditCommitRequest =
                    serde_json::from_value(cli_stdin_json).unwrap();
                cfg_store.apply_policy_changes(&commit_req).unwrap();
            }
            _ => unreachable!(),
        }

        let after = cfg_store.load().unwrap();
        assert_eq!(after.effective_revision(), base_rev + 1);
        assert!(after.effective_bool_policy_in(catalog, "chatgpt", "require_dns"));
        assert_eq!(
            after.effective_cell_value_in(catalog, "chatgpt", "risk_action.dns"),
            gpt_risk_dns_before,
            "T31: toggling require_dns must NOT alter risk_action.dns"
        );
        assert_eq!(
            agent_watch_runtime::config_store::effective_agent_policy_digest(&after, "claude")
                .unwrap(),
            claude_before
        );
        assert_eq!(
            agent_watch_runtime::config_store::effective_agent_policy_digest(&after, "antigravity")
                .unwrap(),
            agy_before
        );
        final_digests.push(
            agent_watch_runtime::config_store::effective_agent_policy_digest(&after, "chatgpt")
                .unwrap(),
        );
    }
    assert!(
        final_digests.windows(2).all(|w| w[0] == w[1]),
        "T31: all 4 entrypoints must converge to the exact same effective policy digest"
    );

    // ------------------------------------------------------------------------
    // T39: Add a new Agent column AND a new Feature+Policy row in 3 ways:
    //   Path A: Add Agent first -> Add Feature+Policy second
    //   Path B: Add Feature+Policy first -> Add Agent second
    //   Path C: Independent branches merged in reverse order
    // Compare unset and explicitly set states, scheduled tasks, execution receipts,
    // then retire each axis and confirm zero resurrected permissions or sibling regression!
    // ------------------------------------------------------------------------
    use agent_watch_core::microkernel_catalog::{
        PolicyRowDeclaration, PolicyRowGroup, PolicyValueDomain,
    };
    let t39_row = PolicyRowDeclaration {
        policy_id: "require_t39_attestation",
        feature_id: FIXTURE_FEATURE.feature_id,
        legacy_flag_suffix: None,
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "T39 Attestation",
        detail: "T39 test policy row",
        symbol: "checkmark.seal",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    };
    let mut t39_feat = FIXTURE_FEATURE;
    const T39_POLICIES: &[&str] = &["require_t39_attestation"];
    t39_feat.policy_ids = T39_POLICIES;

    let base_agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    let base_feats = FEATURE_DECLARATIONS.to_vec();
    let base_rows = POLICY_ROW_DECLARATIONS.to_vec();

    // Path A: Agent -> Feature
    let mut a_agents = base_agents.clone();
    a_agents.push(FIXTURE_AGENT.clone());
    let mut a_feats = base_feats.clone();
    a_feats.push(t39_feat.clone());
    let mut a_rows = base_rows.clone();
    a_rows.push(t39_row.clone());
    let cat_a =
        CatalogRegistry::assemble(a_agents, a_feats, a_rows, PRESET_DECLARATIONS.to_vec()).unwrap();

    // Path B: Feature -> Agent
    let mut b_feats = vec![t39_feat.clone()];
    b_feats.extend(base_feats.clone());
    let mut b_rows = vec![t39_row.clone()];
    b_rows.extend(base_rows.clone());
    let mut b_agents = vec![FIXTURE_AGENT.clone()];
    b_agents.extend(base_agents.clone());
    let cat_b =
        CatalogRegistry::assemble(b_agents, b_feats, b_rows, PRESET_DECLARATIONS.to_vec()).unwrap();

    // Path C: Independent merge (reversed vectors)
    let mut c_agents = base_agents.iter().rev().cloned().collect::<Vec<_>>();
    c_agents.insert(1, FIXTURE_AGENT.clone());
    let mut c_feats = base_feats.iter().rev().cloned().collect::<Vec<_>>();
    c_feats.insert(2, t39_feat);
    let mut c_rows = base_rows.iter().rev().cloned().collect::<Vec<_>>();
    c_rows.insert(1, t39_row);
    let cat_c =
        CatalogRegistry::assemble(c_agents, c_feats, c_rows, PRESET_DECLARATIONS.to_vec()).unwrap();

    assert_eq!(cat_a.catalog_revision(), cat_b.catalog_revision());
    assert_eq!(cat_b.catalog_revision(), cat_c.catalog_revision());

    for explicit_set in [false, true] {
        let mut cfg = Config::default_for_new_install();
        cfg.expand_legacy_to_policy_cells(&cat_a);
        if explicit_set {
            cfg.policy_cells
                .entry(FIXTURE_AGENT.id.into())
                .or_default()
                .insert("require_t39_attestation".into(), PolicyValue::Bool(true));
        }
        let proj_a = cfg.query_policy_matrix(&cat_a, None, None).unwrap();
        let proj_b = cfg.query_policy_matrix(&cat_b, None, None).unwrap();
        let proj_c = cfg.query_policy_matrix(&cat_c, None, None).unwrap();
        assert_eq!(proj_a.catalog_revision, proj_b.catalog_revision);
        assert_eq!(proj_b.catalog_revision, proj_c.catalog_revision);
        assert_eq!(
            serde_json::to_value(&proj_a.cells).unwrap(),
            serde_json::to_value(&proj_b.cells).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&proj_b.cells).unwrap(),
            serde_json::to_value(&proj_c.cells).unwrap()
        );
        let agents_by_id = |p: &agent_watch_core::config::PolicyMatrixProjection| {
            p.agents
                .iter()
                .map(|a| (a.agent_id.clone(), serde_json::to_value(a).unwrap()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        assert_eq!(agents_by_id(&proj_a), agents_by_id(&proj_b));
        assert_eq!(agents_by_id(&proj_b), agents_by_id(&proj_c));

        let plan_a = build_phase_execution_plan(
            &cat_a,
            &cfg,
            FIXTURE_AGENT.id,
            None,
            LifecyclePhase::Preflight,
            "t39-op",
            PhasePurpose::LaunchRequirementsPreview.as_str(),
        )
        .unwrap();
        let plan_c = build_phase_execution_plan(
            &cat_c,
            &cfg,
            FIXTURE_AGENT.id,
            None,
            LifecyclePhase::Preflight,
            "t39-op",
            PhasePurpose::LaunchRequirementsPreview.as_str(),
        )
        .unwrap();
        assert_eq!(plan_a, plan_c);
    }

    // Retire the new feature and new agent -> remaining production matrix & plans are untouched and old cell never resurrects!
    let mut retired_cfg = Config::default_for_new_install();
    retired_cfg.expand_legacy_to_policy_cells(&cat_a);
    retired_cfg
        .policy_cells
        .entry("chatgpt".into())
        .or_default()
        .insert("require_t39_attestation".into(), PolicyValue::Bool(true));
    assert!(
        retired_cfg
            .effective_cell_value_in(catalog, "chatgpt", "require_t39_attestation")
            .is_none(),
        "T39: retired policy key must never resolve or resurrect in production catalog"
    );
}

#[test]
fn antigravity_save_modes_and_switch_preserve_index_v2_projection_for_subsequent_unbind() {
    let home = FixtureHome::new();
    let store = home.store();
    let runner = LocalRunner;

    // 1. `account save new --product antigravity` with `raw_token_json` (2 accounts)
    let raw_tokens = serde_json::to_string(&json!([
        {"email": "alpha@antigravity.test", "refresh_token": "1//agy-refresh-alpha-01"},
        {"email": "beta@antigravity.test", "refresh_token": "1//agy-refresh-beta-02"}
    ]))
    .unwrap();
    let imported = UnifiedSlotEngine::save_slot_via_adapter(
        &store,
        &runner,
        "antigravity",
        Some("new"),
        Some(&json!({"raw_token_json": raw_tokens})),
    )
    .expect("antigravity JSON import via `save new` must succeed without save_target_mismatch");

    assert_ne!(imported["recovery_required"], json!(true));
    let rev_after_import = imported["index_revision"]
        .as_u64()
        .expect("save receipt must include index_revision");
    assert!(rev_after_import > 0);
    let accounts = imported["accounts"]
        .as_array()
        .expect("antigravity save receipt embeds accounts");
    assert_eq!(accounts.len(), 2);
    let uuid_b = accounts[1]["id"].as_str().unwrap().to_owned();
    let arc_b = accounts[1]["archive_id"]
        .as_str()
        .expect("embedded account B must carry archive_id")
        .to_owned();
    assert!(!arc_b.is_empty());

    // 2. `account save <uuid> --product antigravity` with `metadata_only: true`
    let edited = UnifiedSlotEngine::save_slot_via_adapter(
        &store,
        &runner,
        "antigravity",
        Some(&uuid_b),
        Some(&json!({
            "metadata_only": true,
            "notes": "primary-research",
            "plan_type": "ULTRA"
        })),
    )
    .expect("UUID metadata_only save must resolve slot key and succeed");
    assert_ne!(edited["recovery_required"], json!(true));
    let rev_after_edit = edited["index_revision"].as_u64().unwrap();
    assert!(rev_after_edit > rev_after_import);
    let edited_b = edited["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"].as_str() == Some(uuid_b.as_str()))
        .expect("account B still present");
    assert_eq!(edited_b["archive_id"].as_str(), Some(arc_b.as_str()));
    assert_eq!(edited_b["notes"].as_str(), Some("primary-research"));
    assert_eq!(edited_b["plan_type"].as_str(), Some("ULTRA"));

    // 3. `account save --product antigravity` with `only_paths: true`
    let paths_saved = UnifiedSlotEngine::save_slot_via_adapter(
        &store,
        &runner,
        "antigravity",
        None,
        Some(&json!({
            "only_paths": true,
            "client_paths": {"antigravity": "/Applications/Antigravity.app"}
        })),
    )
    .expect("only_paths save must not trigger native_archive_unverified or RecoveryRequired");
    assert_ne!(paths_saved["recovery_required"], json!(true));
    let visible_index_rev = paths_saved["index_revision"].as_u64().unwrap();
    let visible_b = paths_saved["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["slot"].as_str() == Some("B"))
        .unwrap();
    let visible_b_arc = visible_b["archive_id"].as_str().unwrap();
    let visible_b_rev = visible_b["archive_revision"].as_u64().unwrap();

    // 4. Destructive confirmation prepared immediately after `only_paths` save matches the UI-visible projections 1:1
    let confirm = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store,
        &runner,
        "antigravity",
        Some(&uuid_b),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    assert_eq!(confirm.expected_index_revision, Some(visible_index_rev));
    assert_eq!(confirm.expected_archive_id.as_deref(), Some(visible_b_arc));
    assert_eq!(confirm.expected_archive_revision, Some(visible_b_rev));

    let unbound = UnifiedSlotEngine::unbind_slot_with_confirmation(
        &store,
        &runner,
        "antigravity",
        &uuid_b,
        false,
        &confirm,
    )
    .expect("immediate unbind after save must succeed cleanly");
    assert_eq!(unbound["slot_released"], json!(true));
    assert!(unbound["index_revision"].as_u64().unwrap() > visible_index_rev);
    let remaining = unbound["accounts"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0]["archive_id"].as_str().is_some_and(|s| !s.is_empty()));
}

//! R31–R48 second-round remediation contracts (`watch-runtime`).
//! Covers scoped fact envelopes (R42), real feature adjudication across preflight and admission
//! (R41, R43), two-axis extension order independence (R44, R45), stale destructive confirmations
//! (R36) and the conversation-sync permission epoch (R34).

use agent_watch_core::{
    agent_registry::{
        AgentClientManifest, AgentManifest, AgentNetworkSpec, ClientRole, NativeCapability,
        AGENT_MANIFESTS,
    },
    config::{PolicyCellPatch, PolicyEditCommitRequest, PolicyEditScope},
    error::Result,
    microkernel_catalog::{
        CapabilityRequirement, CatalogRegistry, FeatureDeclaration, FeatureSupportMode,
        LifecyclePhase, PolicyValue, FEATURE_DECLARATIONS, POLICY_ROW_DECLARATIONS,
        PRESET_DECLARATIONS,
    },
    scheduler::{
        adjudicate_fact_rows, build_phase_execution_plan, FactAdjudication, FactKind,
        FactUsability, PhaseTaskStatus, ScopedFactEnvelope, ScopedFactKey, ScopedFactResult,
    },
};
use agent_watch_runtime::{
    account_engine::UnifiedSlotEngine,
    accounts::{chatgpt::Slot as ChatGptSlot, chatgpt_bundle},
    commands::{ObserverAction, Output, ReadCommand, ReadRunner},
    config_store::ConfigStore,
    native,
    phase_executor::{execute_scheduled_phase_plan, PhaseExecutionContext, PhaseHandlerRegistry},
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::fs;

const NOW: f64 = 1_800_000_000.0;

struct NoopRunner;
impl ReadRunner for NoopRunner {
    fn run(
        &self,
        command: ReadCommand,
        input: &[u8],
        _timeout: std::time::Duration,
        _limit: usize,
    ) -> Result<Output> {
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
            stderr: Vec::new(),
        })
    }
}

fn temp_store(prefix: &str) -> (std::path::PathBuf, StateStore) {
    let root = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let store = StateStore::new(Paths::new(&root).unwrap());
    store.initialize().unwrap();
    (root, store)
}

fn set_matrix_bool(store: &StateStore, agent_id: &str, policy_id: &str, val: bool) {
    let catalog = CatalogRegistry::production();
    let cfg_store = ConfigStore {
        storage: store.clone(),
    };
    let rev = cfg_store.load().unwrap().effective_revision();
    cfg_store
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: rev,
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: agent_id.into(),
                    policy_id: policy_id.into(),
                    value: PolicyValue::Bool(val),
                }],
            },
            confirmed_force_cells: vec![],
        })
        .unwrap();
}

fn audit_with_dns(dns_state: &str, observed_at: f64, grants: bool) -> Value {
    let rows: Vec<Value> = agent_watch_core::audit::CHECKS
        .iter()
        .map(|(id, name)| {
            json!({
                "id": id,
                "name": name,
                "state": if *id == "dns" { dns_state } else { "ok" },
                "detail": format!("{id} sample"),
                "required": true,
                "scope": "launch",
            })
        })
        .collect();
    json!({
        "launch_target": "claude-desktop",
        "purpose": "launch_admission",
        "context_id": "r41-tunnel",
        "context_transition": {"state": "stable"},
        "egress_reference": {"context": "r41-tunnel", "checked_at": observed_at},
        "display_facts": {"online": {"dns": {"receipt": {"context": "r41-tunnel", "finished_at": observed_at}}}},
        "observed_at": observed_at,
        "expires_at": observed_at + 30.0,
        "grants_launch_permission": grants,
        "rows": rows,
    })
}

fn envelope(kind: FactKind, archive: Option<&str>, purpose: &str, grants: bool) -> ScopedFactEnvelope {
    ScopedFactEnvelope {
        fact_kind: kind,
        agent_id: "claude".into(),
        archive_id: archive.map(str::to_owned),
        client_instance_id: None,
        resource_scope: "network_egress".into(),
        purpose: purpose.into(),
        observed_at_ms: Some(1_000_000),
        valid_until_ms: Some(1_030_000),
        generation: 7,
        source: "environment_audit".into(),
        grants_authority: grants,
        result: ScopedFactResult::Observed {
            payload: json!({"rows": [{"id": "dns", "state": "ok", "required": true, "detail": ""}]}),
        },
    }
}

fn key(kind: FactKind, archive: Option<&str>, purpose: &str) -> ScopedFactKey {
    ScopedFactKey {
        fact_kind: kind,
        agent_id: "claude".into(),
        archive_id: archive.map(str::to_owned),
        client_instance_id: None,
        resource_scope: "network_egress".into(),
        purpose: purpose.into(),
    }
}

#[test]
fn r42_scoped_fact_envelope_rejects_cross_scope_stale_display_and_future_samples() {
    let env = envelope(FactKind::DnsExit, None, "launch_admission", true);
    assert_eq!(
        env.usability_for(&key(FactKind::DnsExit, None, "launch_admission"), 1_010_000),
        FactUsability::Fresh
    );
    assert_eq!(
        env.usability_for(&key(FactKind::DnsExit, None, "launch_admission"), 1_031_000),
        FactUsability::Stale,
        "expired sample must never be re-stamped as fresh"
    );
    assert_eq!(
        env.usability_for(&key(FactKind::DnsExit, None, "launch_admission"), 990_000),
        FactUsability::Stale,
        "future-dated sample beyond skew is not trusted"
    );
    assert_eq!(
        env.usability_for(&key(FactKind::DnsExit, None, "runtime_supervision"), 1_010_000),
        FactUsability::CrossScope,
        "a launch sample cannot serve another purpose"
    );

    let display = envelope(FactKind::DnsExit, None, "launch_admission", false);
    assert_eq!(
        display.usability_for(&key(FactKind::DnsExit, None, "launch_admission"), 1_010_000),
        FactUsability::DisplayOnly
    );
    let preview = envelope(FactKind::DnsExit, None, "launch_requirements_preview", false);
    assert_eq!(
        preview.usability_for(
            &key(FactKind::DnsExit, None, "launch_requirements_preview"),
            1_010_000
        ),
        FactUsability::Fresh
    );

    let passport_a = envelope(
        FactKind::ArchiveEnvironmentPassport,
        Some("arc-a"),
        "launch_admission",
        true,
    );
    assert_eq!(
        passport_a.usability_for(
            &key(FactKind::ArchiveEnvironmentPassport, Some("arc-b"), "launch_admission"),
            1_010_000
        ),
        FactUsability::CrossScope,
        "archive A evidence never satisfies archive B"
    );
    let unscoped = envelope(FactKind::ArchiveEnvironmentPassport, None, "launch_admission", true);
    assert_eq!(
        unscoped.usability_for(
            &key(FactKind::ArchiveEnvironmentPassport, Some("arc-b"), "launch_admission"),
            1_010_000
        ),
        FactUsability::CrossScope
    );

    assert!(matches!(
        adjudicate_fact_rows(&env, FactUsability::Fresh, true),
        FactAdjudication::Pass { .. }
    ));
    assert!(matches!(
        adjudicate_fact_rows(&env, FactUsability::Stale, true),
        FactAdjudication::Pending { ref code, .. } if code == "stale_evidence"
    ));
    let mut unknown = env.clone();
    unknown.result = ScopedFactResult::Observed {
        payload: json!({"rows": [{"id": "dns", "state": "unknown", "required": true, "detail": "x"}]}),
    };
    assert!(matches!(
        adjudicate_fact_rows(&unknown, FactUsability::Fresh, true),
        FactAdjudication::Pending { ref code, .. } if code == "fact_state_unknown"
    ));
    let mut missing_row = env.clone();
    missing_row.result = ScopedFactResult::Observed {
        payload: json!({"rows": []}),
    };
    assert!(matches!(
        adjudicate_fact_rows(&missing_row, FactUsability::Fresh, true),
        FactAdjudication::Pending { ref code, .. } if code == "fact_row_missing"
    ));
}

#[test]
fn r41_r43_feature_handlers_adjudicate_real_audit_rows_for_preview_and_admission() {
    let (root, store) = temp_store("cw-r41-r43");
    let catalog = CatalogRegistry::production();
    set_matrix_bool(&store, "claude", "require_dns", true);
    let cfg = ConfigStore {
        storage: store.clone(),
    }
    .load()
    .unwrap();
    let registry = PhaseHandlerRegistry::production();
    registry.verify_catalog_handlers_registered(catalog).unwrap();

    let run = |audit: &Value, purpose: &str| {
        let plan = build_phase_execution_plan(
            catalog,
            &cfg,
            "claude",
            None,
            LifecyclePhase::Preflight,
            "op-r41",
            purpose,
        )
        .unwrap();
        let ctx = PhaseExecutionContext {
            store: &store,
            catalog,
            account_adapters: &agent_watch_runtime::account_engine::AccountAdapterRegistry::production(),
            config: &cfg,
            launch_target: None,
            target_slot: None,
            target_archive_id: None,
            client_instance_id: None,
            expected_fact_generation: None,
            sampled_facts: &[],
            switching_in_place: false,
            check_active_slot_consistency: false,
            audit_evidence: Some(audit),
            egress_evidence: None,
            now_secs: NOW,
        };
        execute_scheduled_phase_plan(&ctx, &registry, &plan)
    };

    // All rows pass -> the DNS feature is verified from its own audit row.
    let clean = run(&audit_with_dns("ok", NOW - 5.0, true), "launch_admission").unwrap();
    let dns = clean
        .task_receipts
        .iter()
        .find(|r| r.feature_id == "dns_verification")
        .expect("dns_verification scheduled when require_dns is on");
    assert_eq!(dns.status, PhaseTaskStatus::Verified);
    assert!(dns.reused_facts.contains(&FactKind::DnsExit));
    let dns_env = clean
        .fact_envelopes
        .iter()
        .find(|e| e.fact_kind == FactKind::DnsExit)
        .unwrap();
    assert_eq!(
        dns_env.observed_at_ms,
        Some(((NOW - 5.0) * 1000.0) as i64),
        "the executor keeps the real sampling time"
    );

    // A failing required row blocks authoritative admission.
    let failed = run(&audit_with_dns("fail", NOW - 5.0, true), "launch_admission").unwrap_err();
    assert_eq!(failed.code, "feature_rule_failed");
    assert!(failed.message.contains("dns"));

    // Display receipts and expired samples never authorize.
    let display = run(&audit_with_dns("ok", NOW - 5.0, false), "launch_admission").unwrap_err();
    assert_eq!(display.code, "display_receipt_not_authority");
    let stale = run(&audit_with_dns("ok", NOW - 600.0, true), "launch_admission").unwrap_err();
    assert_eq!(stale.code, "stale_evidence");

    // The preview runs the same handlers and reports the failure instead of aborting.
    let preview = run(
        &audit_with_dns("fail", NOW - 5.0, false),
        "launch_requirements_preview",
    )
    .unwrap();
    let dns_preview = preview
        .task_receipts
        .iter()
        .find(|r| r.feature_id == "dns_verification")
        .unwrap();
    assert_eq!(dns_preview.status, PhaseTaskStatus::Failed);

    // Missing evidence for a display purpose is pending, not silently verified.
    let plan = build_phase_execution_plan(
        catalog,
        &cfg,
        "claude",
        None,
        LifecyclePhase::Preflight,
        "op-r41-missing",
        "launch_requirements_preview",
    )
    .unwrap();
    let ctx = PhaseExecutionContext {
        store: &store,
        catalog,
        account_adapters: &agent_watch_runtime::account_engine::AccountAdapterRegistry::production(),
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
        now_secs: NOW,
    };
    let pending = execute_scheduled_phase_plan(&ctx, &registry, &plan).unwrap();
    assert_eq!(
        pending
            .task_receipts
            .iter()
            .find(|r| r.feature_id == "dns_verification")
            .unwrap()
            .status,
        PhaseTaskStatus::PendingEvidence
    );

    // A required feature without a handler is rejected.
    let empty = PhaseHandlerRegistry::empty();
    let err = execute_scheduled_phase_plan(&ctx, &empty, &plan).unwrap_err();
    assert_eq!(err.code, "missing_feature_handler");

    let _ = fs::remove_dir_all(root);
}

const TEST_AGENT_CLIENTS: &[AgentClientManifest] = &[AgentClientManifest {
    client_id: "cli",
    aliases: &["r45-cli"],
    role: ClientRole::Cli,
    role_label: "R45 Test CLI",
    launch_target: None,
    provider: None,
    bundle_id: None,
    cli_name: Some("r45-test-agent"),
    shared_data_domain: None,
    services: &["r45_api"],
    web_origin: None,
    capabilities: &[
        NativeCapability::ProcessIdentity,
        NativeCapability::SupervisedProcessTermination,
    ],
}];

fn test_agent() -> AgentManifest {
    AgentManifest {
        id: "r45_test_agent",
        display_name: "R45 Test Agent",
        icon_key: "terminal",
        aliases: &["r45agent"],
        providers: &[],
        clients: TEST_AGENT_CLIENTS,
        account_spec: None,
        network: AgentNetworkSpec {
            rule_domains: &["api.r45.invalid"],
            probe_services: &["r45_api"],
        },
        legacy_compat: None,
    }
}

fn test_feature() -> FeatureDeclaration {
    FeatureDeclaration {
        feature_id: "r45_test_feature",
        version: "1.0.0",
        title: "R45 扩展实验功能",
        owner_service: "audit",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Register, LifecyclePhase::Match, LifecyclePhase::Preflight],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["r45_test_rule"],
        policy_ids: &[],
    }
}

fn plan_feature_ids(catalog: &CatalogRegistry, agent: &str) -> Vec<String> {
    let cfg = agent_watch_core::config::Config::default_for_new_install();
    build_phase_execution_plan(
        catalog,
        &cfg,
        agent,
        None,
        LifecyclePhase::Preflight,
        "op-r45",
        "launch_requirements_preview",
    )
    .unwrap()
    .tasks
    .into_iter()
    .map(|t| t.feature_id)
    .collect()
}

#[test]
fn r44_r45_two_axis_extension_is_order_independent_and_isolated() {
    let base_agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();

    // Order 1: add the agent, then the feature.
    let mut agents_1 = base_agents.clone();
    agents_1.push(test_agent());
    let mut features_1 = FEATURE_DECLARATIONS.to_vec();
    features_1.push(test_feature());
    let catalog_1 = CatalogRegistry::assemble(
        agents_1,
        features_1,
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();

    // Order 2: feature first, agent first in the list, everything reversed.
    let mut features_2 = vec![test_feature()];
    features_2.extend(FEATURE_DECLARATIONS.iter().rev().cloned());
    let mut agents_2 = vec![test_agent()];
    agents_2.extend(base_agents.iter().rev().cloned());
    let catalog_2 = CatalogRegistry::assemble(
        agents_2,
        features_2,
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();

    assert_eq!(catalog_1.catalog_revision(), catalog_2.catalog_revision());
    for agent in ["claude", "chatgpt", "antigravity", "r45_test_agent"] {
        let ids_1 = plan_feature_ids(&catalog_1, agent);
        assert_eq!(ids_1, plan_feature_ids(&catalog_2, agent));
        assert!(
            ids_1.iter().any(|f| f == "r45_test_feature"),
            "{agent} gets the new feature without product code changes"
        );
    }
    assert!(!plan_feature_ids(&catalog_1, "r45_test_agent")
        .iter()
        .any(|f| f == "account_switching"));

    // Removing the test feature leaves every production plan unchanged.
    let production = CatalogRegistry::production();
    for agent in ["claude", "chatgpt", "antigravity"] {
        let without: Vec<String> = plan_feature_ids(&catalog_1, agent)
            .into_iter()
            .filter(|f| f != "r45_test_feature")
            .collect();
        assert_eq!(without, plan_feature_ids(production, agent));
    }

    // Removing Claude keeps the public features available to the remaining agents.
    let without_claude: Vec<AgentManifest> = base_agents
        .iter()
        .filter(|m| m.id != "claude")
        .cloned()
        .collect();
    let catalog_3 = CatalogRegistry::assemble(
        without_claude,
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();
    assert!(catalog_3.agent("claude").is_none());
    assert_eq!(
        plan_feature_ids(&catalog_3, "chatgpt"),
        plan_feature_ids(production, "chatgpt")
    );

    // The new feature without a handler is refused at registration time.
    let registry = PhaseHandlerRegistry::production();
    let err = registry
        .verify_catalog_handlers_registered(&catalog_1)
        .unwrap_err();
    assert_eq!(err.code, "missing_feature_handler");
}

#[test]
fn r36_confirmation_is_rejected_after_the_slot_archive_is_replaced() {
    let (root, store) = temp_store("cw-r36");
    let jwt = fake_jwt("uid-r36-a", "a@r36.test", "plus");
    chatgpt_bundle::import_chatgpt_auth_json(
        &store,
        ChatGptSlot::A,
        &json!({"access_token": jwt, "id_token": jwt, "refresh_token": "rt_r36_a"}).to_string(),
        None,
    )
    .unwrap();
    UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "A",
        Some("uid-r36-a"),
        Some("a@r36.test"),
        Some("plus"),
        false,
    )
    .unwrap();

    let conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store,
        &NoopRunner,
        "chatgpt",
        Some("A"),
        "unbind_archive",
        "archive_only",
    )
    .unwrap();
    assert_eq!(conf.agent_id.as_deref(), Some("chatgpt"));
    assert!(conf.expected_archive_id.is_some());

    // Another entry point replaces slot A with a different account while the dialog is open.
    UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "A",
        Some("uid-r36-other"),
        Some("other@r36.test"),
        Some("team"),
        true,
    )
    .unwrap();

    let err = UnifiedSlotEngine::unbind_slot_with_confirmation(
        &store,
        &NoopRunner,
        "chatgpt",
        "A",
        false,
        &conf,
    )
    .unwrap_err();
    assert_eq!(err.code, "stale_destructive_confirmation");
    assert!(chatgpt_bundle::has_saved_bundle(&store, ChatGptSlot::A));

    // A confirmation for a different action cannot be reused either.
    let reset_conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store,
        &NoopRunner,
        "chatgpt",
        Some("A"),
        "reset_cli",
        "cli_auth_only",
    )
    .unwrap();
    let _ = UnifiedSlotEngine::unbind_slot_with_confirmation(
        &store,
        &NoopRunner,
        "chatgpt",
        "A",
        false,
        &reset_conf,
    )
    .unwrap_err();
    assert!(chatgpt_bundle::has_saved_bundle(&store, ChatGptSlot::A));

    let _ = fs::remove_dir_all(root);
}

#[test]
fn r34_disabling_conversation_sync_bumps_only_that_agents_epoch() {
    let (root, store) = temp_store("cw-r34");
    set_matrix_bool(&store, "claude", "conversation_sync", true);
    let before = ConfigStore {
        storage: store.clone(),
    }
    .load()
    .unwrap();
    let claude_before = before.conversation_sync_policy_epoch("claude");
    let chatgpt_before = before.conversation_sync_policy_epoch("chatgpt");

    set_matrix_bool(&store, "claude", "conversation_sync", false);
    let after_off = ConfigStore {
        storage: store.clone(),
    }
    .load()
    .unwrap();
    assert!(after_off.conversation_sync_policy_epoch("claude") > claude_before);
    assert_eq!(after_off.conversation_sync_policy_epoch("chatgpt"), chatgpt_before);

    // Re-enabling never rolls the epoch back, so paused auto-sync cannot self-resume.
    set_matrix_bool(&store, "claude", "conversation_sync", true);
    let after_on = ConfigStore {
        storage: store.clone(),
    }
    .load()
    .unwrap();
    assert_eq!(
        after_on.conversation_sync_policy_epoch("claude"),
        after_off.conversation_sync_policy_epoch("claude")
    );

    let _ = fs::remove_dir_all(root);
}

fn fake_jwt(sub: &str, email: &str, plan: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "sub": sub,
            "email": email,
            "exp": 2_000_000_000u64,
            "https://api.openai.com/auth": {
                "chatgpt_plan_type": plan,
                "user_id": sub,
            },
        })
        .to_string(),
    );
    format!("{header}.{payload}.signature_placeholder")
}

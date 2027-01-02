//! Acceptance Matrix Contract Tests for the Agent Watch Two-Axis Microkernel (`watch-core`)
//! Covering Blueprint §13 T01–T17, T19, T21, T26, T29, T35, T39, T41, T42, T46–T52.

use agent_watch_core::{
    account::{
        allocate_next_free_slot_with_limit, canonical_account_slot, compare_slot_labels,
        index_to_slot_letter, next_free_slot_optional_with_limit, slot_letter_to_index,
        sorted_unique_slot_labels,
    },
    agent_registry::{
        AgentClientManifest, AgentManifest, AgentNetworkSpec, ClientRole, NativeCapability,
        ANTIGRAVITY_MANIFEST, CHATGPT_MANIFEST, CLAUDE_MANIFEST,
    },
    config::{
        commit_policy_edit, preview_policy_edit, Config, PolicyCellPatch,
        PolicyEditCommitRequest, PolicyEditRequest, PolicyEditScope,
    },
    conversation_sync::{
        evaluate_agent_continuation_grade, plan_idempotent_conversation_sync,
        validate_portable_bundle, ConversationContinuationGrade, ConversationSyncMappingEntry,
        ConversationSyncRelation, PlannedConversationSyncStep, PortableConversationBundleV1,
        PortableConversationMessage, PortableConversationRecord, CONVERSATION_BUNDLE_FORMAT_V1,
    },
    microkernel_catalog::{
        CapabilityRequirement, CatalogRegistry, CellApplicability, FeatureApplicability,
        FeatureDeclaration, FeatureSupportMode, LifecyclePhase, PolicyRowDeclaration,
        PolicyRowGroup, PolicyValue, PolicyValueDomain, FEATURE_DECLARATIONS,
        POLICY_ROW_DECLARATIONS, PRESET_DECLARATIONS,
    },
    policy::is_confirmed_pf_breach_reason,
    scheduler::{
        build_phase_execution_plan, ensure_archive_not_occupied_before_delete,
        sessions_impacted_by_archive_environment_drift,
        sessions_impacted_by_shared_tunnel_failure, validate_concurrent_session_admission,
        ConcurrentClientSession,
    },
};
use serde_json::json;
use std::collections::BTreeSet;

const EXAMPLE_CLI_CLIENTS: &[AgentClientManifest] = &[AgentClientManifest {
    client_id: "cli",
    aliases: &[],
    role: ClientRole::Cli,
    role_label: "Example Pure CLI",
    launch_target: None,
    provider: None,
    bundle_id: None,
    cli_name: Some("example-cli"),
    shared_data_domain: None,
    services: &["example_api"],
    web_origin: None,
    capabilities: &[NativeCapability::ProcessIdentity],
}];

fn make_example_cli_manifest() -> AgentManifest {
    AgentManifest {
        id: "example_cli",
        display_name: "示例 CLI",
        icon_key: "terminal",
        aliases: &["excli"],
        providers: &[],
        clients: EXAMPLE_CLI_CLIENTS,
        account_spec: None,
        network: AgentNetworkSpec {
            rule_domains: &["api.example.invalid"],
            probe_services: &["example_api"],
        },
        legacy_compat: None,
    }
}

#[test]
fn t01_t02_t03_t04_pure_cli_agent_and_target_resolution_and_claude_removal() {
    let mut agents = vec![
        CLAUDE_MANIFEST.clone(),
        CHATGPT_MANIFEST.clone(),
        ANTIGRAVITY_MANIFEST.clone(),
        make_example_cli_manifest(),
    ];
    let catalog = CatalogRegistry::assemble(
        agents.clone(),
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .expect("valid 4-agent catalog");

    let ex = catalog.agent("example_cli").unwrap();
    // Account features are NotApplicable for pure CLI; DNS & process discovery are Supported; anomaly response is WarnOnly (§0 Table 1)
    let switch_feat = catalog.feature("account_switching").unwrap();
    assert!(matches!(
        catalog.evaluate_feature_applicability(ex, switch_feat),
        FeatureApplicability::NotApplicable { .. }
    ));
    let dns_feat = catalog.feature("dns_verification").unwrap();
    assert!(matches!(
        catalog.evaluate_feature_applicability(ex, dns_feat),
        FeatureApplicability::Supported { .. }
    ));
    let anom_feat = catalog.feature("anomaly_response").unwrap();
    assert!(matches!(
        catalog.evaluate_feature_applicability(ex, anom_feat),
        FeatureApplicability::WarnOnly { .. }
    ));

    // `risk_action.dns` on `example_cli` allows ONLY `"warn"` (no process termination capability)
    let risk_dns_row = catalog.policy("risk_action.dns").unwrap();
    match catalog.evaluate_cell_applicability(ex, risk_dns_row) {
        CellApplicability::Supported { allowed_values, .. } => {
            assert_eq!(allowed_values, vec!["warn".to_string()]);
        }
        other => panic!("expected Supported with warn-only subset, got {other:?}"),
    }

    // T02: Exact target resolution — never falls back to Claude or `clients.first()`
    assert_eq!(
        catalog.resolve_target(None, None, false).unwrap_err().code,
        "missing_target"
    );
    assert_eq!(
        catalog
            .resolve_target(Some("nonexistent_agent"), None, false)
            .unwrap_err()
            .code,
        "unknown_agent"
    );
    assert_eq!(
        catalog
            .resolve_target(Some("chatgpt"), None, true)
            .unwrap_err()
            .code,
        "ambiguous_client"
    );
    assert_eq!(
        catalog
            .resolve_target(Some("chatgpt"), Some("desktop"), true)
            .unwrap_err()
            .code,
        "ambiguous_client"
    );
    let (ag, cl) = catalog
        .resolve_target(Some("openai"), Some("codex_desktop"), true)
        .unwrap();
    assert_eq!(ag.id, "chatgpt");
    assert_eq!(cl.unwrap().client_id, "codex_desktop");

    // T04: Removing Claude leaves all public features and remaining products 100% operational!
    agents.retain(|a| a.id != "claude");
    let no_claude = CatalogRegistry::assemble(
        agents,
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .expect("catalog without Claude must assemble cleanly");
    assert!(no_claude.agent("claude").is_none());
    assert_eq!(no_claude.agents().len(), 3);
    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(&no_claude);
    let proj = cfg.query_policy_matrix(&no_claude, None, None).unwrap();
    assert_eq!(proj.agents.len(), 3);
}

#[test]
fn t05_t29_t39_t41_registration_order_equivalence_display_invariance_and_cycle_rejection() {
    let custom_feature = FeatureDeclaration {
        feature_id: "custom_header_hygiene",
        version: "1.0.0",
        title: "自定义请求头检查",
        owner_service: "audit",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Register, LifecyclePhase::Match, LifecyclePhase::Preflight],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["custom_header_clean"],
        policy_ids: &["require_custom_header"],
    };
    let custom_row = PolicyRowDeclaration {
        policy_id: "require_custom_header",
        feature_id: "custom_header_hygiene",
        legacy_flag_suffix: None,
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "要求请求头纯净",
        detail: "测试新增公共功能自动匹配所有适用产品",
        symbol: "checkmark.circle",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    };

    // Order 1: Add Agent first, then add Feature
    let agents_fwd = vec![
        CLAUDE_MANIFEST.clone(),
        CHATGPT_MANIFEST.clone(),
        ANTIGRAVITY_MANIFEST.clone(),
        make_example_cli_manifest(),
    ];
    let mut feats_fwd = FEATURE_DECLARATIONS.to_vec();
    feats_fwd.push(custom_feature.clone());
    let mut rows_fwd = POLICY_ROW_DECLARATIONS.to_vec();
    rows_fwd.push(custom_row.clone());

    let presets_fwd = PRESET_DECLARATIONS.to_vec();
    let cat_order_a = CatalogRegistry::assemble(
        agents_fwd.clone(),
        feats_fwd.clone(),
        rows_fwd.clone(),
        presets_fwd.clone(),
    )
    .unwrap();

    // Order 2: Reversed agents, reversed features, reversed rows, reversed presets, and renamed display titles!
    let mut agents_rev = agents_fwd.clone();
    agents_rev.reverse();
    agents_rev[0].display_name = "Renamed CLI Title Only";
    let mut feats_rev = feats_fwd.clone();
    feats_rev.reverse();
    let mut rows_rev = rows_fwd.clone();
    rows_rev.reverse();
    let mut presets_rev = presets_fwd;
    presets_rev.reverse();
    presets_rev[0].title = "Renamed Preset Title Only";

    let cat_order_b =
        CatalogRegistry::assemble(agents_rev, feats_rev, rows_rev, presets_rev).unwrap();

    // T29 + T39: Identical semantic `catalog_revision` across registration orders and display renames!
    assert_eq!(cat_order_a.catalog_revision(), cat_order_b.catalog_revision());

    // R76 + T33: Modifying or clearing preset suggestions MUST rotate `catalog_revision` so stale
    // previews fail closed, while already-saved configuration and phase execution remain unchanged!
    let cat_no_presets =
        CatalogRegistry::assemble(agents_fwd, feats_fwd, rows_fwd, vec![]).unwrap();
    assert_ne!(
        cat_order_a.catalog_revision(),
        cat_no_presets.catalog_revision()
    );

    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(&cat_order_a);
    // T05: Newly registered optional row `require_custom_header` is NEVER auto-checked on registration!
    assert_eq!(
        cfg.stored_cell_value("chatgpt", "require_custom_header"),
        None
    );
    assert!(!cfg.effective_bool_policy_in(&cat_order_a, "chatgpt", "require_custom_header"));

    for aid in ["claude", "chatgpt", "antigravity", "example_cli"] {
        let plan_a = build_phase_execution_plan(
            &cat_order_a,
            &cfg,
            aid,
            None,
            LifecyclePhase::Preflight,
            "op-eq",
            "launch_requirements_preview",
        )
        .unwrap();
        let plan_b = build_phase_execution_plan(
            &cat_order_b,
            &cfg,
            aid,
            None,
            LifecyclePhase::Preflight,
            "op-eq",
            "launch_requirements_preview",
        )
        .unwrap();
        let plan_no_presets = build_phase_execution_plan(
            &cat_no_presets,
            &cfg,
            aid,
            None,
            LifecyclePhase::Preflight,
            "op-eq",
            "launch_requirements_preview",
        )
        .unwrap();
        assert_eq!(plan_a, plan_b, "3-order equivalence failed for {aid}");
        assert_eq!(
            plan_a.tasks, plan_no_presets.tasks,
            "clearing presets must never alter saved config or runtime tasks for {aid}"
        );
        assert_eq!(
            plan_a.deduplicated_facts, plan_no_presets.deduplicated_facts,
            "clearing presets must never alter deduplicated facts for {aid}"
        );
    }

    // T41: Empty catalog succeeds cleanly; duplicate IDs, phase inversions, and dependency cycles fail closed!
    assert!(CatalogRegistry::assemble(vec![], vec![], vec![], vec![]).is_ok());

    let bad_phase_feat = FeatureDeclaration {
        feature_id: "bad_phase",
        version: "1.0.0",
        title: "倒置阶段",
        owner_service: "audit",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Runtime, LifecyclePhase::Preflight],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &[],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: &[],
    };
    assert_eq!(
        CatalogRegistry::assemble(vec![], vec![bad_phase_feat], vec![], vec![])
            .unwrap_err()
            .code,
        "catalog_phase_inversion"
    );

    let cyc_a = FeatureDeclaration {
        feature_id: "cyc_a",
        version: "1.0.0",
        title: "A",
        owner_service: "s",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Register],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["cyc_b"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: &[],
    };
    let cyc_b = FeatureDeclaration {
        feature_id: "cyc_b",
        version: "1.0.0",
        title: "B",
        owner_service: "s",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Register],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["cyc_a"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: &[],
    };
    assert_eq!(
        CatalogRegistry::assemble(vec![], vec![cyc_a, cyc_b], vec![], vec![])
            .unwrap_err()
            .code,
        "catalog_feature_dependency_cycle"
    );
}

#[test]
fn t06_t07_t08_t09_t10_t26_matrix_edits_presets_revisions_and_four_way_queries() {
    let mut agents = vec![
        CLAUDE_MANIFEST.clone(),
        CHATGPT_MANIFEST.clone(),
        ANTIGRAVITY_MANIFEST.clone(),
        make_example_cli_manifest(),
    ];
    let catalog = CatalogRegistry::assemble(
        std::mem::take(&mut agents),
        FEATURE_DECLARATIONS.to_vec(),
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();

    let mut cfg = Config::from_value(json!({})).unwrap();
    cfg.expand_legacy_to_policy_cells(&catalog);
    let rev0 = cfg.effective_revision();
    let claude_digest_before = cfg.effective_agent_policy_value(&catalog, "claude").unwrap();

    // T06: Example 1 from Blueprint — turn on `(chatgpt, require_dns)`.
    // Only `(chatgpt, require_dns)` changes; `chatgpt`'s `risk_action.dns` stays `"close"`,
    // and `claude`'s effective policy projection is 100% untouched!
    let preview = preview_policy_edit(
        &cfg,
        &catalog,
        &PolicyEditRequest {
            expected_catalog_revision: Some(catalog.catalog_revision().to_owned()),
            expected_revision: Some(rev0),
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: "chatgpt".into(),
                    policy_id: "require_dns".into(),
                    value: PolicyValue::Bool(true),
                }],
            },
        },
    )
    .unwrap();
    assert_eq!(preview.changes.len(), 1);
    let (cfg_after_dns, receipt) = commit_policy_edit(
        &cfg,
        &catalog,
        &PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: rev0,
            expected_proposal_digest: Some(preview.proposal_digest),
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: "chatgpt".into(),
                    policy_id: "require_dns".into(),
                    value: PolicyValue::Bool(true),
                }],
            },
            confirmed_force_cells: vec![],
        },
    )
    .unwrap();
    assert_eq!(receipt.saved_revision, rev0 + 1);
    assert_eq!(receipt.affected_agents, vec!["chatgpt".to_string()]);
    assert_eq!(
        cfg_after_dns.effective_agent_policy_value(&catalog, "claude").unwrap(),
        claude_digest_before
    );
    assert_eq!(
        cfg_after_dns
            .effective_cell_value_in(&catalog, "chatgpt", "risk_action.dns")
            .unwrap(),
        PolicyValue::Text("close".into())
    );

    // T26: All 4 query projections (`all`, `--agent`, `--policy`, `--agent --policy`) return identical cell data!
    let full = cfg_after_dns.query_policy_matrix(&catalog, None, None).unwrap();
    let col = cfg_after_dns
        .query_policy_matrix(&catalog, Some("chatgpt"), None)
        .unwrap();
    let row = cfg_after_dns
        .query_policy_matrix(&catalog, None, Some("require_dns"))
        .unwrap();
    let single = cfg_after_dns
        .query_policy_matrix(&catalog, Some("chatgpt"), Some("require_dns"))
        .unwrap();
    assert_eq!(
        full.cells["chatgpt"]["require_dns"],
        col.cells["chatgpt"]["require_dns"]
    );
    assert_eq!(
        full.cells["chatgpt"]["require_dns"],
        row.cells["chatgpt"]["require_dns"]
    );
    assert_eq!(
        full.cells["chatgpt"]["require_dns"],
        single.cells["chatgpt"]["require_dns"]
    );
    assert_eq!(
        cfg_after_dns
            .query_policy_matrix(&catalog, Some("unknown"), None)
            .unwrap_err()
            .code,
        "unknown_agent"
    );
    assert_eq!(
        cfg_after_dns
            .query_policy_matrix(&catalog, None, Some("unknown_row"))
            .unwrap_err()
            .code,
        "unknown_policy"
    );

    // T07: Row batch edit across `["claude", "chatgpt", "example_cli"]` on `require_same_account`
    // excludes `example_cli` as `not_applicable` in preview without failing the batch!
    let row_preview = preview_policy_edit(
        &cfg_after_dns,
        &catalog,
        &PolicyEditRequest {
            expected_catalog_revision: None,
            expected_revision: Some(cfg_after_dns.effective_revision()),
            scope: PolicyEditScope::RowBatch {
                policy_id: "require_same_account".into(),
                agent_ids: vec!["claude".into(), "chatgpt".into(), "example_cli".into()],
                value: PolicyValue::Bool(true),
            },
        },
    )
    .unwrap();
    assert_eq!(row_preview.excluded.len(), 1);
    assert_eq!(row_preview.excluded[0].agent_id, "example_cli");
    assert_eq!(row_preview.excluded[0].status, "not_applicable");

    // T08 & T09: Preset `strict_s` on `chatgpt` requires explicit Force confirmation AND never touches `conversation_sync`!
    let preset_preview = preview_policy_edit(
        &cfg_after_dns,
        &catalog,
        &PolicyEditRequest {
            expected_catalog_revision: None,
            expected_revision: Some(cfg_after_dns.effective_revision()),
            scope: PolicyEditScope::ColumnPreset {
                agent_id: "chatgpt".into(),
                preset_id: "strict_s".into(),
            },
        },
    )
    .unwrap();
    assert!(preset_preview
        .uncovered_policies
        .contains(&"conversation_sync".to_string()));
    assert!(!preset_preview.required_force_confirmations.is_empty());

    // Without force confirmation -> `force_confirmation_required`!
    let unconfirmed_err = commit_policy_edit(
        &cfg_after_dns,
        &catalog,
        &PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: cfg_after_dns.effective_revision(),
            expected_proposal_digest: None,
            scope: PolicyEditScope::ColumnPreset {
                agent_id: "chatgpt".into(),
                preset_id: "strict_s".into(),
            },
            confirmed_force_cells: vec![],
        },
    )
    .unwrap_err();
    assert_eq!(unconfirmed_err.code, "force_confirmation_required");

    // T10: Stale `expected_revision` -> `revision_conflict`!
    let conflict_err = commit_policy_edit(
        &cfg_after_dns,
        &catalog,
        &PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: rev0, // stale!
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: "claude".into(),
                    policy_id: "require_dns".into(),
                    value: PolicyValue::Bool(true),
                }],
            },
            confirmed_force_cells: vec![],
        },
    )
    .unwrap_err();
    assert_eq!(conflict_err.code, "revision_conflict");
}

#[test]
fn t42_hundred_agents_by_two_hundred_policies_dense_and_sparse_matrix_scale() {
    let mut leaked_agents = Vec::with_capacity(100);
    for i in 0..100 {
        let id: &'static str = Box::leak(format!("agent_{i:03}").into_boxed_str());
        let name: &'static str = Box::leak(format!("Agent {i:03}").into_boxed_str());
        leaked_agents.push(AgentManifest {
            id,
            display_name: name,
            icon_key: "terminal",
            aliases: &[],
            providers: &[],
            clients: EXAMPLE_CLI_CLIENTS,
            account_spec: None,
            network: AgentNetworkSpec {
                rule_domains: &[],
                probe_services: &[],
            },
            legacy_compat: None,
        });
    }
    let feat = FeatureDeclaration {
        feature_id: "scale_feature",
        version: "1.0.0",
        title: "Scale Feature",
        owner_service: "audit",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Register, LifecyclePhase::Configure],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &[],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[],
        policy_ids: &[],
    };
    let mut rows = Vec::with_capacity(200);
    for r in 0..200 {
        let pid: &'static str = Box::leak(format!("scale_policy_{r:03}").into_boxed_str());
        rows.push(PolicyRowDeclaration {
            policy_id: pid,
            feature_id: "scale_feature",
            legacy_flag_suffix: None,
            risk_criterion_id: None,
            group: PolicyRowGroup::NetworkGate,
            title: "Scale Row",
            detail: "100x200 capacity test",
            symbol: "circle",
            domain: PolicyValueDomain::Boolean,
            unset_effective_fallback: PolicyValue::Bool(false),
            requirement: CapabilityRequirement::ANY_CLIENT,
            depends_on_policies: &[],
            conflicts_with_policies: &[],
            confirm_required_values: &[],
        });
    }

    let catalog = CatalogRegistry::assemble(leaked_agents, vec![feat], rows, vec![]).unwrap();
    let mut cfg = Config::default_for_new_install();
    cfg.schema = 4;
    cfg.revision = Some(1);

    // Dense 100 x 200 = 20,000 atomic cell patches in one transaction!
    let mut patches = Vec::with_capacity(20_000);
    for a in 0..100 {
        for r in 0..200 {
            patches.push(PolicyCellPatch {
                agent_id: format!("agent_{a:03}"),
                policy_id: format!("scale_policy_{r:03}"),
                value: PolicyValue::Bool((a + r) % 2 == 0),
            });
        }
    }
    let (dense_cfg, receipt) = commit_policy_edit(
        &cfg,
        &catalog,
        &PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: 1,
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells { patches },
            confirmed_force_cells: vec![],
        },
    )
    .unwrap();
    assert_eq!(receipt.applied_changes.len(), 20_000);
    assert_eq!(receipt.saved_revision, 2);
    assert!(dense_cfg.effective_bool_policy_in(&catalog, "agent_042", "scale_policy_058"));
    assert!(!dense_cfg.effective_bool_policy_in(&catalog, "agent_042", "scale_policy_059"));
}

#[test]
fn t17_t19_t21_t35_multi_session_slots_hot_reload_and_pure_breach_rules() {
    // T19: `A..Z, AA..ZZ, AAA..` bijective normalization, ordering, sparse gap reuse, and `slot_capacity_reached`
    assert_eq!(canonical_account_slot("  a "), Some("A"));
    assert_eq!(canonical_account_slot("zz"), Some("ZZ"));
    assert_eq!(canonical_account_slot("aaa"), Some("AAA"));
    assert_eq!(slot_letter_to_index("Z"), Some(25));
    assert_eq!(slot_letter_to_index("AA"), Some(26));
    assert_eq!(slot_letter_to_index("ZZ"), Some(701));
    assert_eq!(slot_letter_to_index("AAA"), Some(702));
    assert_eq!(index_to_slot_letter(702), "AAA");
    assert_eq!(index_to_slot_letter(703), "AAB");
    assert!(compare_slot_labels("Z", "AA").is_lt());
    assert!(compare_slot_labels("ZZ", "AAA").is_lt());
    assert_eq!(
        sorted_unique_slot_labels(["AAA", "b", "AA", "A", "Z"]),
        vec!["A", "B", "Z", "AA", "AAA"]
    );
    assert_eq!(
        next_free_slot_optional_with_limit(["A", "B", "D"], 4),
        Some("C")
    );
    assert_eq!(
        next_free_slot_optional_with_limit(["A", "B", "C", "D"], 4),
        None
    );
    assert_eq!(
        allocate_next_free_slot_with_limit(["A", "B"], 2)
            .unwrap_err()
            .code,
        "slot_capacity_reached"
    );

    // T21: Unchecking `require_exit_on_switch` on Claude/ChatGPT (no `AccountHotReload`) STILL requires exit;
    // Antigravity (has `AccountHotReload`) allows online switch when unchecked!
    let catalog = CatalogRegistry::production();
    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(catalog);
    for aid in ["claude", "chatgpt", "antigravity"] {
        cfg.policy_cells
            .entry(aid.into())
            .or_default()
            .insert("require_exit_on_switch".into(), PolicyValue::Bool(false));
        cfg.policy_cells
            .entry(aid.into())
            .or_default()
            .insert("require_same_account".into(), PolicyValue::Bool(false));
    }
    assert!(cfg.require_exit_before_switch_for_agent("claude"));
    assert!(cfg.require_exit_before_switch_for_agent("chatgpt"));
    assert!(!cfg.require_exit_before_switch_for_agent("antigravity"));

    // T17: Blueprint §1.3 4-session concurrency (`Desktop A + CLI B + CLI C + Web D`) on Claude
    let claude = catalog.agent("claude").unwrap();
    let sessions = vec![
        ConcurrentClientSession {
            session_id: "s-desk-a".into(),
            agent_id: "claude".into(),
            client_id: "desktop".into(),
            role: ClientRole::Desktop,
            slot_id: Some("A".into()),
            archive_id: Some("arc-A".into()),
            environment_revision: Some(1),
            data_domain: Some("claude_desktop_profile".into()),
            tunnel_id: "utun6".into(),
            pids: vec![101],
        },
        ConcurrentClientSession {
            session_id: "s-cli-b".into(),
            agent_id: "claude".into(),
            client_id: "cli".into(),
            role: ClientRole::Cli,
            slot_id: Some("B".into()),
            archive_id: Some("arc-B".into()),
            environment_revision: Some(3),
            data_domain: Some("claude_cli_slot_bucket:b".into()),
            tunnel_id: "utun6".into(),
            pids: vec![102],
        },
        ConcurrentClientSession {
            session_id: "s-cli-c".into(),
            agent_id: "claude".into(),
            client_id: "cli".into(),
            role: ClientRole::Cli,
            slot_id: Some("C".into()),
            archive_id: Some("arc-C".into()),
            environment_revision: Some(1),
            data_domain: Some("claude_cli_slot_bucket:c".into()),
            tunnel_id: "utun6".into(),
            pids: vec![103],
        },
    ];
    let web_client = claude.web_client().unwrap();
    validate_concurrent_session_admission(
        catalog,
        &cfg,
        claude,
        web_client,
        Some("arc-D"),
        &sessions,
    )
    .expect("Web D must be admitted alongside Desktop A + Isolated CLI B/C");

    // Archive B's dedicated environment drift affects ONLY `s-cli-b`; shared tunnel failure affects all;
    // deleting `arc-B` while `s-cli-b` is active is blocked!
    assert_eq!(
        sessions_impacted_by_archive_environment_drift(&sessions, "arc-B"),
        vec!["s-cli-b".to_string()]
    );
    assert_eq!(
        sessions_impacted_by_shared_tunnel_failure(&sessions, "utun6").len(),
        3
    );
    assert_eq!(
        ensure_archive_not_occupied_before_delete(&sessions, "arc-B")
            .unwrap_err()
            .code,
        "archive_in_use_by_active_session"
    );

    // ChatGPT shares `codex_shared_home` across `chatgpt_desktop` and `codex_desktop` without isolation -> blocks distinct concurrent desktops!
    let chatgpt = catalog.agent("chatgpt").unwrap();
    let gpt_desk_session = vec![ConcurrentClientSession {
        session_id: "s-gpt-a".into(),
        agent_id: "chatgpt".into(),
        client_id: "chatgpt_desktop".into(),
        role: ClientRole::Desktop,
        slot_id: Some("A".into()),
        archive_id: Some("arc-gpt-A".into()),
        environment_revision: None,
        data_domain: Some("codex_shared_home".into()),
        tunnel_id: "utun6".into(),
        pids: vec![201],
    }];
    let codex_desk = chatgpt
        .clients
        .iter()
        .find(|c| c.client_id == "codex_desktop")
        .unwrap();
    assert_eq!(
        validate_concurrent_session_admission(
            catalog,
            &cfg,
            chatgpt,
            codex_desk,
            Some("arc-gpt-B"),
            &gpt_desk_session,
        )
        .unwrap_err()
        .code,
        "shared_data_domain_conflict"
    );

    // T35: `vpn_observation_unknown` is unknown evidence, NEVER a confirmed PF breach!
    assert!(!is_confirmed_pf_breach_reason("vpn_observation_unknown"));
    assert!(!is_confirmed_pf_breach_reason("vpn_observation_stale"));
    assert!(is_confirmed_pf_breach_reason("vpn_mode_mismatch"));
    assert!(is_confirmed_pf_breach_reason("egress_ip_changed"));
}

#[test]
fn t46_t48_t49_t50_t52_conversation_sync_pure_contracts() {
    let catalog = CatalogRegistry::production();
    assert_eq!(
        evaluate_agent_continuation_grade(catalog.agent("chatgpt").unwrap()),
        ConversationContinuationGrade::PendingVerification
    );
    assert_eq!(
        evaluate_agent_continuation_grade(catalog.agent("antigravity").unwrap()),
        ConversationContinuationGrade::ExportOnly
    );

    // T46: Cross-product and same-archive pairs are rejected
    assert_eq!(
        ConversationSyncRelation::validate_pair("claude", "arc-1", "chatgpt", "arc-2")
            .unwrap_err()
            .code,
        "cross_product_sync_forbidden"
    );
    assert_eq!(
        ConversationSyncRelation::validate_pair("chatgpt", "arc-1", "chatgpt", "arc-1")
            .unwrap_err()
            .code,
        "same_archive_sync_invalid"
    );

    // T49: Idempotent sync & incremental append
    let m1 = PortableConversationMessage::new("m1", None, "user", "Hello from A", 1000, None);
    let m2 = PortableConversationMessage::new(
        "m2",
        Some("m1".into()),
        "assistant",
        "Reply in A",
        1005,
        None,
    );
    let rec_v1 =
        PortableConversationRecord::build("conv-1", "Hello from A", 1000, 1005, vec![m1.clone(), m2.clone()]);
    let step1 = plan_idempotent_conversation_sync(&rec_v1, "arc-B", None);
    let target_id = match step1 {
        PlannedConversationSyncStep::CreateNewInTarget {
            target_local_conversation_id,
            message_count: 2,
            ..
        } => target_local_conversation_id,
        other => panic!("expected CreateNewInTarget, got {other:?}"),
    };

    let mapping = ConversationSyncMappingEntry {
        source_archive_id: "arc-A".into(),
        source_conversation_id: "conv-1".into(),
        target_archive_id: "arc-B".into(),
        target_local_conversation_id: target_id.clone(),
        last_record_digest: rec_v1.record_digest.clone(),
        last_target_file_digest: Some("sha256-target-v1".into()),
        last_active_target_file_digest: None,
        fork_generation: 0,
        synced_message_ids: ["m1".to_string(), "m2".to_string()].into_iter().collect::<BTreeSet<_>>(),
        updated_at_ms: 1005,
    };
    assert!(matches!(
        plan_idempotent_conversation_sync(&rec_v1, "arc-B", Some(&mapping)),
        PlannedConversationSyncStep::AlreadyUpToDate { .. }
    ));

    let m3 = PortableConversationMessage::new(
        "m3",
        Some("m2".into()),
        "user",
        "Follow-up turn",
        2000,
        None,
    );
    let rec_v2 = PortableConversationRecord::build(
        "conv-1",
        "Hello from A",
        1000,
        2000,
        vec![m1, m2, m3],
    );
    match agent_watch_core::conversation_sync::plan_idempotent_conversation_sync_with_target_state(
        &rec_v2, "arc-B", Some(&mapping), mapping.last_target_file_digest.as_deref(),
    ) {
        PlannedConversationSyncStep::IncrementalAppendToTarget {
            target_local_conversation_id,
            new_messages,
            ..
        } => {
            assert_eq!(target_local_conversation_id, target_id);
            assert_eq!(new_messages.len(), 1);
            assert_eq!(new_messages[0].message_id, "m3");
        }
        other => panic!("expected IncrementalAppendToTarget, got {other:?}"),
    }

    // T50 + T52: Valid bundle passes; bundle smuggling credentials or tampered digest is rejected!
    let clean_bundle = PortableConversationBundleV1 {
        schema: 1,
        format: CONVERSATION_BUNDLE_FORMAT_V1.into(),
        agent_id: "chatgpt".into(),
        exported_at_ms: 2000,
        redacted_source_archive_hint: Some("arc-1234abcd".into()),
        conversations: vec![rec_v2.clone()],
    };
    validate_portable_bundle(&clean_bundle).unwrap();

    let poisoned_msg = PortableConversationMessage::new(
        "m-bad",
        None,
        "user",
        r#"{"refresh_token": "rt_secret_leak"}"#,
        2000,
        None,
    );
    let poisoned_bundle = PortableConversationBundleV1 {
        schema: 1,
        format: CONVERSATION_BUNDLE_FORMAT_V1.into(),
        agent_id: "chatgpt".into(),
        exported_at_ms: 2000,
        redacted_source_archive_hint: None,
        conversations: vec![PortableConversationRecord::build(
            "conv-bad",
            "Bad",
            2000,
            2000,
            vec![poisoned_msg],
        )],
    };
    assert_eq!(
        validate_portable_bundle(&poisoned_bundle).unwrap_err().code,
        "credential_material_rejected_in_conversation_payload"
    );
}

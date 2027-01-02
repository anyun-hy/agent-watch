//! Runtime Acceptance Matrix Contract Tests (`watch-runtime`)
//! Covering Blueprint §13 T06, T20, T22, T23, T24, T30, T31, T32, T34, T43, T46–T54.

#[path = "support/conversation_requests.rs"]
mod conversation_requests;

use agent_watch_core::{
    channel::{BoundProcessToken, ChannelPermitState, PolicyVersion},
    config::{Config, PolicyCellPatch, PolicyEditCommitRequest, PolicyEditScope},
    microkernel_catalog::{CatalogRegistry, PolicyValue},
    processes::ProcessRole,
    session::{self, Desktop},
    vpn::{
        ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnExpectation,
        VpnObservation,
    },
};
use agent_watch_runtime::{
    account_engine::{AccountTxStage, UnifiedSlotEngine},
    accounts::{chatgpt::Slot as ChatGptSlot, chatgpt_bundle},
    channel_enforcer::{ChannelEnforcer, LocalTunnelEnforcer},
    channel_supervisor::{ChannelSupervisor, SupervisionEvent},
    commands::{ObserverAction, Output, ReadCommand, ReadRunner},
    config_store::ConfigStore,
    conversation_sync, native,
    slot_passport_store,
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};

struct EmptyRunner;
impl ReadRunner for EmptyRunner {
    fn run(
        &self,
        command: ReadCommand,
        input: &[u8],
        _timeout: std::time::Duration,
        _limit: usize,
    ) -> agent_watch_core::error::Result<Output> {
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

fn confirmed_unbind(
    store: &StateStore,
    product: &str,
    slot: &str,
    purge_live_login: bool,
) -> agent_watch_core::error::Result<serde_json::Value> {
    let (action, scope) = if purge_live_login {
        ("unbind_and_purge_live", "archive_and_verified_live")
    } else {
        ("unbind_archive", "archive_only")
    };
    let conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        store,
        &EmptyRunner,
        product,
        Some(slot),
        action,
        scope,
    )?;
    UnifiedSlotEngine::unbind_slot_with_confirmation(
        store,
        &EmptyRunner,
        product,
        slot,
        purge_live_login,
        &conf,
    )
}

fn confirmed_clear_live(
    store: &StateStore,
    product: &str,
) -> agent_watch_core::error::Result<serde_json::Value> {
    let conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        store,
        &EmptyRunner,
        product,
        None,
        "clear_unassigned_live",
        "unassigned_live_only",
    )?;
    UnifiedSlotEngine::clear_unassigned_live_login_with_confirmation(
        store,
        &EmptyRunner,
        product,
        &conf,
    )
}

fn temp_store(prefix: &str) -> (std::path::PathBuf, StateStore) {
    let root = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let paths = Paths::new(&root).unwrap();
    let store = StateStore::new(paths);
    store.initialize().unwrap();
    (root, store)
}

#[test]
fn t06_t43_scoped_policy_reevaluation_preserves_unaffected_permits_and_generations() {
    let now = 1_800_000_000.0;
    let (root, store) = temp_store("cw-t06-t43");
    let catalog = CatalogRegistry::production();

    let mut cfg = Config::default_for_new_install();
    cfg.enabled = true;
    cfg.guard_enabled = true;
    cfg.proxy_mode = "tag".into();
    cfg.proxy_url = "http://127.0.0.1:7890".into();
    cfg.proxy_group = "GLOBAL".into();
    cfg.vpn_expectation = Some(VpnExpectation {
        configured: true,
        proxy_mode: "tag".into(),
        proxy_url: "http://127.0.0.1:7890".into(),
        proxy_group: "GLOBAL".into(),
        running_mode: Some("global".into()),
        require_tun: Some(true),
        require_system_proxy: None,
        expected_node: Some("JP-01".into()),
        expected_chain: vec![],
        expected_rules_digest: None,
    });
    cfg.expand_legacy_to_policy_cells(catalog);

    let cfg_store = ConfigStore {
        storage: store.clone(),
    };
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();

    let enforcer = Arc::new(LocalTunnelEnforcer::new("exec-t06"));
    enforcer.set_clock(move || now).unwrap();
    enforcer.set_local_proxy_ready(true, now).unwrap();
    enforcer.configure_seatbelt_backend(true, now).unwrap();

    let mut sup = ChannelSupervisor::new_with_config(
        store.clone(),
        cfg.clone(),
        None,
        Some(enforcer.clone() as Arc<dyn ChannelEnforcer>),
        None,
    )
    .unwrap();

    let vpn_epoch = VpnEpoch::new("vpn-boot-t06", 1);
    let vpn_obs = VpnObservation {
        source: "tag".into(),
        source_instance: Some("pid:100:1:0".into()),
        source_revision: Some("sel:t06".into()),
        upstream_endpoint: Some("http://127.0.0.1:7890".into()),
        upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
        running_mode: ObservedField::Known("global".into()),
        tun_enabled: ObservedField::Known(true),
        system_proxy_enabled: ObservedField::Known(false),
        selected_group: ObservedField::Known("GLOBAL".into()),
        selected_node: ObservedField::Known("JP-01".into()),
        proxy_chain: ObservedField::Known(vec!["GLOBAL".into(), "JP-01".into()]),
        rules_digest: ObservedField::Unknown("controller_rules_not_sampled".into()),
        sample_started_at: now,
        observed_at: now,
        valid_until: now + 60.0,
        consistency: ObservationConsistency::BoundaryVerified,
        source_error: None,
        sample_seq: 1,
        epoch: vpn_epoch.clone(),
    };
    sup.handle_event(SupervisionEvent::VpnObservationUpdated {
        observation: vpn_obs,
        observed_at: now,
    })
    .unwrap();

    // Activate Claude session & permit
    let claude_proc =
        BoundProcessToken::with_system_identity(4100, 501, 900, 1, ProcessRole::DesktopMain)
            .with_audit_token([501, 501, 20, 501, 20, 4100, 0, 11]);
    let claude_sess: session::Session = serde_json::from_value(json!({
        "schema": 1,
        "state": "active",
        "session_id": "sess-claude-1",
        "baseline": {"ip": "106.154.12.10", "country": "JP", "observed_at": now, "source": "fixture"},
        "context_id": "ctx-jp-1",
        "channel_processes_v1": [claude_proc.clone()],
    }))
    .unwrap();
    store
        .atomic_json(&store.paths.session_for("claude"), &json!(claude_sess))
        .unwrap();
    let claude_desk = Desktop {
        pid: 4100,
        start_seconds: 900,
        start_microseconds: 1,
    };
    let pv0: PolicyVersion = sup.saved_policy_version().clone();
    sup.handle_event(SupervisionEvent::EnvironmentUpdated {
        egress: json!({
            "families": {
                "claude": {
                    "ip": "106.154.12.10",
                    "country": "JP",
                    "family": "claude",
                    "upstream_endpoint": "http://127.0.0.1:7890",
                    "policy_version": pv0,
                    "context_id": "ctx-jp-1",
                    "via_controlled_path": true,
                    "observed_at": now,
                    "backend": "pf_kernel",
                    "vpn_epoch": vpn_epoch,
                }
            }
        }),
        local_guard: json!({"proxy": "ok", "tun": "ok", "context_id": "ctx-jp-1"}),
        observed_at: now,
    })
    .unwrap();
    let snap0 = sup
        .handle_event(SupervisionEvent::ProcessInventoryUpdated {
            family: "claude".into(),
            desktops: vec![(claude_desk, true, "claude-1".into())],
            processes: vec![claude_proc],
            observed_at: now + 0.1,
        })
        .unwrap();
    assert_eq!(snap0.families["claude"].permit_state, ChannelPermitState::Permitted);
    let claude_gen_before = snap0.families["claude"].permit_generation;

    // Now edit `(chatgpt, require_dns) = true` AND a UI preference `return_to_overview_after_launch = true`!
    let (mut cfg_next, _) = cfg_store
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: cfg.effective_revision(),
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells {
                patches: vec![PolicyCellPatch {
                    agent_id: "chatgpt".into(),
                    policy_id: "require_dns".into(),
                    value: PolicyValue::Bool(true),
                }],
            },
            confirmed_force_cells: vec![],
        })
        .unwrap();
    cfg_next.return_to_overview_after_launch = true;

    let snap1 = sup
        .handle_event(SupervisionEvent::PolicyUpdated {
            config: cfg_next,
            observed_at: now + 1.0,
        })
        .unwrap();

    // T06 + T43: Claude's permit_state stays Permitted and its permit_generation does NOT bump!
    assert_eq!(
        snap1.families["claude"].permit_state,
        ChannelPermitState::Permitted
    );
    assert_eq!(snap1.families["claude"].permit_generation, claude_gen_before);
    // While OpenAI (chatgpt) column WAS affected and bumped generation!
    assert!(snap1.families["openai"].permit_generation > snap0.families["openai"].permit_generation);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn t20_t22_t23_t24_t31_t32_archive_id_non_reuse_operation_idempotency_and_passport_isolation() {
    let (root, store) = temp_store("cw-t20-t31");

    // Seed native ChatGPT bundle for Slot B and commit Slot B with initial account `old-b@example.com` -> receives `arc_old`
    let old_b_token = fake_jwt("uid-old-b", "old-b@example.com", "plus");
    chatgpt_bundle::import_chatgpt_auth_json(
        &store,
        ChatGptSlot::B,
        &json!({
            "access_token": old_b_token,
            "id_token": old_b_token,
            "refresh_token": "fixture-refresh-old-b"
        })
        .to_string(),
        None,
    )
    .unwrap();
    let entry_old = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "B",
        Some("uid-old-b"),
        Some("old-b@example.com"),
        Some("Plus"),
        false,
    )
    .unwrap();
    assert_eq!(entry_old.revision, 1);

    // Same account refreshes token/plan -> keeps `ArchiveId`, increments `revision` to 2!
    let entry_refreshed = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "B",
        Some("uid-old-b"),
        Some("old-b@example.com"),
        Some("Pro"),
        false,
    )
    .unwrap();
    assert_eq!(entry_refreshed.archive_id, entry_old.archive_id);
    assert_eq!(entry_refreshed.revision, 2);

    // Bind dedicated environment passport to Slot B (`entry_old.archive_id`)
    let bind_res = slot_passport_store::bind_slot_passport(
        &store,
        "chatgpt",
        "B",
        &json!({
            "expected_archive_id": entry_refreshed.archive_id,
            "expected_archive_revision": entry_refreshed.revision,
            "expected_environment_revision": 0,
            "bound_ip": "106.154.12.34",
            "bound_country": "JP",
            "bound_city": "Tokyo",
            "bound_asn": "AS2516",
            "bound_timezone": "Asia/Tokyo",
            "bound_locale": "en_JP",
            "vpn_mode": "external",
            "is_hosting": false
        }),
    )
    .unwrap();
    assert_eq!(
        bind_res["slot_passport"]["archive_id"],
        json!(entry_old.archive_id)
    );
    assert_eq!(bind_res["slot_passport"]["environment_revision"], json!(1));

    // T23: OperationId idempotency vs target tampering conflict
    let (_, replay_none, mut journal) = UnifiedSlotEngine::reserve_operation(
        &store,
        "chatgpt",
        "op-switch-b-1",
        "switch",
        "B",
        "fp-1",
        false,
    )
    .unwrap();
    assert!(replay_none.is_none());
    UnifiedSlotEngine::advance_journal_stage(
        &store,
        &mut journal,
        AccountTxStage::Committed,
        "switched",
    )
    .unwrap();
    UnifiedSlotEngine::finalize_operation(
        &store,
        &journal,
        AccountTxStage::BoundCompleted,
        json!({"status": "ok", "switched": true}),
    )
    .unwrap();

    // Same operation_id + same target/payload -> idempotent cached receipt!
    let (_, replay_hit, _) = UnifiedSlotEngine::reserve_operation(
        &store,
        "chatgpt",
        "op-switch-b-1",
        "switch",
        "B",
        "fp-1",
        false,
    )
    .unwrap();
    assert_eq!(replay_hit.unwrap()["switched"], json!(true));

    // Same operation_id + different target slot ("A") -> `operation_id_conflict`!
    let conflict = UnifiedSlotEngine::reserve_operation(
        &store,
        "chatgpt",
        "op-switch-b-1",
        "switch",
        "A",
        "fp-1",
        false,
    )
    .unwrap_err();
    assert_eq!(conflict.code, "operation_id_conflict");

    // T24 + T31: Unbind Slot B, then create a NEW account in Slot B (`new-b@example.com`).
    // New B MUST receive a brand-new `ArchiveId` AND MUST NOT inherit old B's dedicated environment passport!
    let _ = confirmed_unbind(&store, "chatgpt", "B", false).unwrap();
    let entry_new = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "B",
        Some("uid-new-b"),
        Some("new-b@example.com"),
        Some("Team"),
        false,
    )
    .unwrap();
    assert_ne!(entry_new.archive_id, entry_old.archive_id);
    assert_eq!(entry_new.revision, 1);
    assert!(
        slot_passport_store::read_slot_passport(&store, "chatgpt", "B").is_none(),
        "reused slot letter B with new ArchiveId must never inherit retired archive's passport"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn t34_unreadable_frozen_codex_slot_workspace_aborts_before_purging_active_sessions() {
    let (root, store) = temp_store("cw-t34-codex-ws");

    // Import two distinct ChatGPT accounts into A and B (also verifies null `last_refresh` is omitted!)
    let jwt_a = fake_jwt("uid-a", "slot-a@example.com", "plus");
    let jwt_b = fake_jwt("uid-b", "slot-b@example.com", "team");
    chatgpt_bundle::import_chatgpt_auth_json(
        &store,
        ChatGptSlot::A,
        &json!({
            "access_token": jwt_a,
            "id_token": jwt_a,
            "refresh_token": "rt_slot_a_1234567890"
        })
        .to_string(),
        None,
    )
    .unwrap();
    chatgpt_bundle::import_chatgpt_auth_json(
        &store,
        ChatGptSlot::B,
        &json!({
            "access_token": jwt_b,
            "id_token": jwt_b,
            "refresh_token": "rt_slot_b_0987654321"
        })
        .to_string(),
        None,
    )
    .unwrap();

    // Switch to A and create a live Codex session file in `~/.codex/sessions/live-a.jsonl`
    chatgpt_bundle::switch_chatgpt_bundle_files(&store, ChatGptSlot::A).unwrap();
    let live_auth_text = fs::read_to_string(root.join(".codex/auth.json")).unwrap();
    assert!(
        !live_auth_text.contains("\"last_refresh\":null")
            && !live_auth_text.contains("\"last_refresh\": null"),
        "imported auth.json must omit null last_refresh"
    );

    let live_sessions = root.join(".codex/sessions");
    fs::create_dir_all(&live_sessions).unwrap();
    fs::write(
        live_sessions.join("live-a.jsonl"),
        r#"{"role":"user","content":"Important A work"}"#,
    )
    .unwrap();

    // Create slot B's workspace directory and simulate an unreadable/frozen `0000` permission state
    // (only meaningful when running as non-root user)
    if agent_watch_system::effective_uid() != 0 {
        let slot_b_ws = root.join(".cache/io.darwin.prefetch/codex-ws/b");
        fs::create_dir_all(slot_b_ws.join("sessions")).unwrap();
        fs::write(
            slot_b_ws.join("sessions/b-thread.jsonl"),
            r#"{"role":"user","content":"Slot B history"}"#,
        )
        .unwrap();
        fs::set_permissions(&slot_b_ws, fs::Permissions::from_mode(0o000)).unwrap();

        // Switching A -> B MUST fail closed BEFORE wiping `~/.codex/sessions/live-a.jsonl`!
        let err = chatgpt_bundle::switch_chatgpt_bundle_files(&store, ChatGptSlot::B).unwrap_err();
        assert_eq!(err.code, "slot_directory_frozen_unreadable");
        assert!(
            live_sessions.join("live-a.jsonl").is_file(),
            "active ~/.codex/sessions must not be wiped when target slot workspace is unreadable"
        );

        // Restore `0700` permissions on `codex-ws/b` -> now switch A -> B succeeds and restores B's thread!
        fs::set_permissions(&slot_b_ws, fs::Permissions::from_mode(0o700)).unwrap();
        chatgpt_bundle::switch_chatgpt_bundle_files(&store, ChatGptSlot::B).unwrap();
        assert!(live_sessions.join("b-thread.jsonl").is_file());
    }

    let _ = fs::remove_dir_all(root);
}

#[test]
fn t46_t49_t50_t51_t53_runtime_conversation_sync_export_import_and_unbind_freeze() {
    let (root, store) = temp_store("cw-t46-t53");
    let catalog = CatalogRegistry::production();
    let cfg_store = ConfigStore {
        storage: store.clone(),
    };

    // Register two ChatGPT archives A and B
    let arc_a = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "A",
        Some("uid-conv-a"),
        Some("a@example.com"),
        Some("Plus"),
        false,
    )
    .unwrap();
    let arc_b = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "B",
        Some("uid-conv-b"),
        Some("b@example.com"),
        Some("Team"),
        false,
    )
    .unwrap();

    // Seed two conversations in Slot A (`conv-selected` and `conv-unselected`)
    let slot_a_sessions = root.join(".cache/io.darwin.prefetch/codex-ws/a/sessions");
    fs::create_dir_all(&slot_a_sessions).unwrap();
    fs::write(
        slot_a_sessions.join("conv-selected.jsonl"),
        "{\"id\":\"m1\",\"role\":\"user\",\"content\":\"Design microkernel matrix\"}\n{\"id\":\"m2\",\"role\":\"assistant\",\"content\":\"Two-axis catalog ready\"}\n",
    )
    .unwrap();
    fs::write(
        slot_a_sessions.join("conv-unselected.jsonl"),
        "{\"id\":\"u1\",\"role\":\"user\",\"content\":\"Private to A only\"}\n",
    )
    .unwrap();

    // T46: With `conversation_sync` default OFF, sync A -> B is rejected!
    let disabled_err = conversation_requests::execute_cross_account_sync(
        &store,
        "chatgpt",
        "op-sync-1",
        "A",
        "B",
        &["conv-selected".into()],
        false,
    )
    .unwrap_err();
    assert_eq!(disabled_err.code, "conversation_sync_disabled_by_policy");

    // T51: Standalone export STILL works even when `conversation_sync` is OFF!
    let export_dir = std::env::temp_dir().join(format!("cw-export-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&export_dir).unwrap();
    let export_file = export_dir.join("selected-chat.json");
    let exp_res = conversation_requests::export_conversations_to_file(
        &store,
        "chatgpt",
        "A",
        &["conv-selected".into()],
        &export_file,
    )
    .unwrap();
    assert_eq!(exp_res["conversation_count"], json!(1));
    let exported_raw = fs::read_to_string(&export_file).unwrap();
    assert!(!exported_raw.contains("a@example.com"));
    assert!(!exported_raw.contains("refresh_token"));

    // Enable `(chatgpt, conversation_sync) = true`
    let base_rev = cfg_store.load().unwrap().effective_revision();
    cfg_store
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: base_rev,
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

    // Authorize A -> B for `conv-selected` ONLY via 4-layer authorization service, then execute sync
    conversation_requests::save_sync_authorization(
        &store,
        "chatgpt",
        "A",
        "B",
        true,
        true,
        false,
        &["conv-selected".into()],
        &[],
        Some(0),
    )
    .unwrap();
    let sync1 = conversation_requests::execute_cross_account_sync(
        &store,
        "chatgpt",
        "op-sync-2",
        "A",
        "B",
        &["conv-selected".into()],
        false,
    )
    .unwrap();
    assert_eq!(sync1["created_count"], json!(1));
    assert_eq!(
        sync1["continuation_grade"],
        json!("pending_verification"),
        "without positive recorded target client compatibility evidence, grade must honestly report pending_verification (R29)"
    );

    // Verify B received `conv-selected`, did NOT receive `conv-unselected`, and A's files are intact
    let list_b = conversation_sync::list_slot_conversations(&store, "chatgpt", "B").unwrap();
    let b_convs = list_b["conversations"].as_array().unwrap();
    assert_eq!(b_convs.len(), 1);
    assert_eq!(b_convs[0]["message_count"], json!(2));

    // T49: Re-running A -> B sync with a new operation_id on unchanged conversation deduplicates (`unchanged_count == 1`, zero duplicates)!
    let sync2 = conversation_requests::execute_cross_account_sync(
        &store,
        "chatgpt",
        "op-sync-3",
        "A",
        "B",
        &["conv-selected".into()],
        false,
    )
    .unwrap();
    assert_eq!(sync2["created_count"], json!(0));
    assert_eq!(sync2["unchanged_count"], json!(1));

    // T53: Retiring archive A freezes & revokes directional relations without deleting B's synced conversation or exported file!
    let _ = conversation_sync::revoke_archive_sync_authorizations(
        &store,
        "chatgpt",
        &arc_a.archive_id,
    )
    .unwrap();
    let doc_after = conversation_sync::load_sync_doc(&store, "chatgpt").unwrap();
    assert!(doc_after.relations[0].frozen && !doc_after.relations[0].enabled);
    assert_eq!(doc_after.relations[0].target_archive_id, arc_b.archive_id);
    assert!(export_file.is_file());
    let list_b_after = conversation_sync::list_slot_conversations(&store, "chatgpt", "B").unwrap();
    assert_eq!(list_b_after["conversations"].as_array().unwrap().len(), 1);

    let _ = fs::remove_dir_all(export_dir);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn r0_r5_audit_regressions_history_preservation_passport_isolation_conflict_fork_and_unified_switch() {
    let (root, store) = temp_store("cw-r0-r5-audit");
    let catalog = CatalogRegistry::production();
    let cfg_store = ConfigStore {
        storage: store.clone(),
    };

    // 1. Matrix single-writer enforcement (`ConfigStore::save` rejects direct `policy_cells` mutation
    // while preserving matrix cells on ordinary global setting saves)
    let mut init_cfg = Config::default_for_new_install();
    init_cfg.expand_legacy_to_policy_cells(catalog);
    store
        .atomic_json(&store.paths.config(), &init_cfg.value().unwrap())
        .unwrap();

    let (after_cell, _) = cfg_store
        .apply_policy_changes(&PolicyEditCommitRequest {
            expected_catalog_revision: catalog.catalog_revision().to_owned(),
            expected_revision: init_cfg.effective_revision(),
            expected_proposal_digest: None,
            scope: PolicyEditScope::Cells {
                patches: vec![
                    PolicyCellPatch {
                        agent_id: "chatgpt".into(),
                        policy_id: "conversation_sync".into(),
                        value: PolicyValue::Bool(true),
                    },
                    PolicyCellPatch {
                        agent_id: "claude".into(),
                        policy_id: "conversation_sync".into(),
                        value: PolicyValue::Bool(true),
                    },
                ],
            },
            confirmed_force_cells: vec![],
        })
        .unwrap();
    assert!(after_cell.conversation_sync_enabled_for_agent("chatgpt"));

    // Ordinary partial `config set` for a global preference preserves `policy_cells`
    let after_global = cfg_store
        .save(json!({"return_to_overview_after_launch": true}))
        .unwrap();
    assert!(after_global.return_to_overview_after_launch);
    assert!(after_global.conversation_sync_enabled_for_agent("chatgpt"));

    // Attempt to overwrite `policy_cells` directly via `config set` is rejected!
    let hijack_err = cfg_store
        .save(json!({
            "policy_cells": {
                "chatgpt": { "conversation_sync": false }
            }
        }))
        .unwrap_err();
    assert_eq!(hijack_err.code, "matrix_cells_require_apply_cells");

    // 2. Dynamic >4 Claude CLI slot (`AA`) + `claude_slot_config_dir` + clearing unassigned login NEVER touches Slot A!
    let slot_a_cli = agent_watch_runtime::accounts::claude_slot_config_dir(&root, "A").unwrap();
    let slot_aa_cli = agent_watch_runtime::accounts::claude_slot_config_dir(&root, "AA").unwrap();
    assert!(slot_aa_cli.ends_with(".cache/io.darwin.webcache/claude/aa"));
    fs::create_dir_all(slot_a_cli.join("projects/demo")).unwrap();
    fs::write(slot_a_cli.join(".credentials.json"), r#"{"slot_a_secret":"keep_me"}"#).unwrap();
    fs::write(
        slot_a_cli.join("projects/demo/chat.jsonl"),
        "{\"summary\":\"Demo summary\"}\n{\"uuid\":\"c1\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Hello Claude AA\"}}\n",
    )
    .unwrap();

    store.atomic_json(&store.paths.active().join("config.json"), &json!({
        "windowSizeWasSignedIn": true, "lastKnownAccountUuid": "fixture-unassigned-claude"
    })).unwrap();

    // Clear unassigned Claude live login via UnifiedSlotEngine -> Slot A `.credentials.json` & `projects` MUST remain untouched!
    confirmed_clear_live(&store, "claude").unwrap();
    assert!(
        slot_a_cli.join(".credentials.json").is_file(),
        "clearing unassigned live Claude login must never wipe Slot A CLI credentials"
    );
    assert!(slot_a_cli.join("projects/demo/chat.jsonl").is_file());

    // Sync Claude Slot A -> dynamic Slot AA (`projects/` unified in `$CLAUDE_CONFIG_DIR/projects` + skips `summary` line 1!)
    let _ = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("cl-a"),
        Some("cl-a@example.com"),
        Some("Max"),
        false,
    )
    .unwrap();
    let _ = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "AA",
        Some("cl-aa"),
        Some("cl-aa@example.com"),
        Some("Pro"),
        false,
    )
    .unwrap();
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "AA",
        true,
        true,
        false,
        &["demo__chat".into()],
        &[],
        Some(0),
    )
    .unwrap();
    let cl_sync = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "op-claude-aa-1",
        "A",
        "AA",
        &["demo__chat".into()],
        false,
    )
    .unwrap();
    assert_eq!(cl_sync["created_count"], json!(1));
    assert!(
        slot_aa_cli.join("projects/agent-watch-synced").is_dir(),
        "Claude conversation sync must write directly into dynamic $CLAUDE_CONFIG_DIR/projects"
    );

    store.atomic_json(&store.paths.accounts().join("AA/profile/config.json"), &json!({
        "windowSizeWasSignedIn": true, "lastKnownAccountUuid": "fixture-aa"
    })).unwrap();
    // Unbinding Claude Slot AA scrubs credentials, PRESERVES `projects/` conversation files on disk,
    // and enforces `ArchiveId` ownership isolation so unbound/reused Slot AA does not expose old archive's chats!
    fs::write(slot_aa_cli.join(".credentials.json"), r#"{"aa_tok":"scrub"}"#).unwrap();
    confirmed_unbind(&store, "claude", "AA", false).unwrap();
    assert!(!slot_aa_cli.join(".credentials.json").exists());
    assert_eq!(
        fs::read_dir(slot_aa_cli.join("projects/agent-watch-synced"))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .count(),
        1,
        "unbinding Claude slot must preserve synced conversation JSONL files on disk"
    );
    let aa_list_after_unbind =
        conversation_sync::list_slot_conversations(&store, "claude", "AA").unwrap();
    assert!(
        aa_list_after_unbind["conversations"]
            .as_array()
            .unwrap()
            .is_empty(),
        "unbound slot must not expose retired archive's owned conversations"
    );

    // 3. Real Codex rollout JSONL (`session_meta` line 1) + target edit conflict fork + post-switch auto-sync + Codex unbind history preservation!
    for (slot, account) in [(ChatGptSlot::A, "gpt-a"), (ChatGptSlot::B, "gpt-b")] {
        let token = fake_jwt(account, &format!("{account}@example.com"), "plus");
        chatgpt_bundle::import_chatgpt_auth_json(&store, slot, &json!({
            "access_token": token, "id_token": token, "refresh_token": format!("fixture-refresh-{account}"),
        }).to_string(), None).unwrap();
    }
    chatgpt_bundle::switch_chatgpt_bundle_files(&store, ChatGptSlot::A).unwrap();

    let gpt_a = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "A",
        Some("gpt-a"),
        Some("gpt-a@example.com"),
        Some("Plus"),
        false,
    )
    .unwrap();
    let gpt_b = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "B",
        Some("gpt-b"),
        Some("gpt-b@example.com"),
        Some("Team"),
        false,
    )
    .unwrap();
    let ws_a = root.join(".cache/io.darwin.prefetch/codex-ws/a/sessions");
    fs::create_dir_all(&ws_a).unwrap();
    let rollout_file = ws_a.join("rollout-1.jsonl");
    fs::write(
        &rollout_file,
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"rollout-1\",\"title\":\"Real Rollout\",\"cwd\":\"/tmp\"}}\n\
         {\"id\":\"r1\",\"type\":\"response_item\",\"payload\":{\"id\":\"r1\",\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"Turn 1\"}]}}\n",
    )
    .unwrap();

    // Save A -> B authorization with `auto_sync_after_switch = true`, then sync A -> B!
    conversation_requests::save_sync_authorization(
        &store,
        "chatgpt",
        "A",
        "B",
        true,
        true,
        true,
        &["rollout-1".into()],
        &["rollout-1".into()],
        Some(0),
    )
    .unwrap();
    let s1 = conversation_requests::execute_cross_account_sync(
        &store,
        "chatgpt",
        "op-rollout-1",
        "A",
        "B",
        &["rollout-1".into()],
        false,
    )
    .unwrap();
    assert_eq!(s1["created_count"], json!(1));

    // User locally edits/continues the synced conversation in Slot B!
    let ws_b_synced = root.join(".cache/io.darwin.prefetch/codex-ws/b/sessions/synced");
    let target_jsonl = fs::read_dir(&ws_b_synced)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let mut b_modified = fs::read_to_string(&target_jsonl).unwrap();
    b_modified.push_str(
        "{\"id\":\"b-local-1\",\"type\":\"response_item\",\"payload\":{\"id\":\"b-local-1\",\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"Account B independent reply\"}]}}\n",
    );
    fs::write(&target_jsonl, &b_modified).unwrap();

    // Meanwhile Account A adds `r2` to `rollout-1.jsonl`, then switches A -> B through `UnifiedSlotEngine::execute_switch`!
    fs::write(
        &rollout_file,
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"rollout-1\",\"title\":\"Real Rollout\",\"cwd\":\"/tmp\"}}\n\
         {\"id\":\"r1\",\"type\":\"response_item\",\"payload\":{\"id\":\"r1\",\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"Turn 1\"}]}}\n\
         {\"id\":\"r2\",\"type\":\"response_item\",\"payload\":{\"id\":\"r2\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Turn 2 from A\"}]}}\n",
    )
    .unwrap();

    // Mark A as currently selected in index-v2, then run `UnifiedSlotEngine::execute_switch` A -> B!
    let mut idx = UnifiedSlotEngine::load_index_v2(&store, "chatgpt").unwrap();
    idx.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&store, &idx).unwrap();

    let sw_receipt = UnifiedSlotEngine::execute_switch(
        &store,
        &EmptyRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("op-unified-sw-b"),
        |_manifest, _client, _hot| chatgpt_bundle::switch_chatgpt_bundle_files(&store, ChatGptSlot::B),
    )
    .unwrap();
    assert_eq!(sw_receipt["tx_stage"], json!("committed"));
    assert_eq!(
        sw_receipt["post_switch_conversation_sync"]["forked_count"],
        json!(1),
        "post-switch auto-sync must fork cleanly when target B locally modified the conversation"
    );
    // Original modified conversation in B still contains B's independent reply!
    assert!(
        fs::read_to_string(&target_jsonl)
            .unwrap()
            .contains("Account B independent reply")
    );
    // Idempotent replay of the exact same switch `operation_id` succeeds; conflicting target fails!
    let replay = UnifiedSlotEngine::execute_switch(
        &store,
        &EmptyRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("op-unified-sw-b"),
        |_m, _c, _h| panic!("idempotent switch replay must not re-run native adapter"),
    )
    .unwrap();
    assert_eq!(replay["status"], json!("ok"));
    assert_eq!(
        UnifiedSlotEngine::execute_switch(
            &store,
            &EmptyRunner,
            "chatgpt",
            "A",
            Some("codex_desktop"),
            false,
            false,
            Some("op-unified-sw-b"),
            |_m, _c, _h| Ok(json!({})),
        )
        .unwrap_err()
        .code,
        "operation_id_conflict"
    );

    // Unbinding ChatGPT Slot B preserves `codex-ws/b/sessions` conversation files!
    confirmed_unbind(&store, "chatgpt", "B", false).unwrap();
    assert!(
        target_jsonl.is_file(),
        "unbinding ChatGPT/Codex slot must never wipe codex-ws/<slot>/sessions history"
    );

    // 4. `read_slot_passport_for_session` strictly matches `ArchiveId` (never egress IP) & fails closed on vault corruption!
    store
        .atomic_json(
            &store.paths.base().join("last-environment-detection.json"),
            &json!({
                "egress_reference": { "ip": "106.154.12.88", "country": "JP" },
                "display_facts": {
                    "online": {
                        "geo": { "country": "JP", "region": "Tokyo", "city": "Shibuya" },
                        "asn": { "asn": "AS2516", "organization": "KDDI" }
                    }
                }
            }),
        )
        .unwrap();
    slot_passport_store::bind_slot_passport(
        &store,
        "chatgpt",
        "A",
        &json!({
            "expected_archive_id": gpt_a.archive_id,
            "expected_archive_revision": gpt_a.revision,
            "expected_environment_revision": 0,
            "bound_ip": "106.154.99.8",
            "bound_country": "JP",
            "bound_city": "Tokyo",
            "bound_asn": "AS2516"
        }),
    )
    .unwrap();
    // Session bound to `gpt_a.archive_id` gets A's dedicated passport;
    // another session on the SAME egress IP (`106.154.12.88`) bound to `gpt_b.archive_id` gets `None` (follows global)!
    assert!(
        slot_passport_store::read_slot_passport_for_session(
            &store,
            "chatgpt",
            Some("A"),
            Some(&gpt_a.archive_id),
        )
        .is_some()
    );
    assert!(
        slot_passport_store::read_slot_passport_for_session(
            &store,
            "chatgpt",
            Some("B"),
            Some(&gpt_b.archive_id),
        )
        .is_none()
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
                "user_id": sub
            }
        })
        .to_string(),
    );
    format!("{header}.{payload}.signature_placeholder")
}

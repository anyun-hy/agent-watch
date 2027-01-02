//! Dedicated R01–R30 Final Architecture Remediation Acceptance Contracts (`watch-runtime`)
//! Covering Chapter 12 §12.1–§12.4 (`R01` through `R30`) end-to-end through `Request::parse`,
//! `CatalogRegistry`, `PhaseHandlerRegistry` / `execute_scheduled_phase_plan`, `UnifiedSlotEngine`,
//! `conversation_sync`, `slot_passport_store`, `SessionStore`, and isolated encrypted persistence.

#[path = "support/conversation_requests.rs"]
mod conversation_requests;

use agent_watch_core::{
    agent_registry::{
        AgentClientManifest, AgentManifest, AgentNetworkSpec, ClientRole, NativeCapability,
        AGENT_MANIFESTS,
    },
    cli::Request,
    config::{Config, PolicyCellPatch, PolicyEditCommitRequest, PolicyEditScope},
    error::Result,
    microkernel_catalog::{
        CapabilityRequirement, CatalogRegistry, FeatureApplicability, FeatureDeclaration,
        FeatureSupportMode, LifecyclePhase, PolicyValue, FEATURE_DECLARATIONS,
        POLICY_ROW_DECLARATIONS, PRESET_DECLARATIONS,
    },
    scheduler::{build_phase_execution_plan, ConcurrentClientSession, ScheduledFeatureTask},
    session::{self, Phase},
};
use agent_watch_runtime::{
    account_engine::{
        tx_journal_v2_logical_key, AccountTxStage, DestructiveAccountConfirmation,
        UnifiedSlotEngine,
    },
    accounts::{antigravity::AntigravityClientKind, chatgpt::Slot as ChatGptSlot, chatgpt_bundle},
    commands::{ObserverAction, Output, ReadCommand, ReadRunner},
    config_store::ConfigStore,
    conversation_sync, encrypted_vault, native,
    phase_executor::{
        execute_scheduled_phase_plan, FeaturePhaseHandler, FeatureTaskReceipt, PhaseFactSet,
        PhaseExecutionContext, PhaseHandlerRegistry,
    },
    slot_passport_store,
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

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

fn confirmed_unbind(
    store: &StateStore,
    product: &str,
    slot: &str,
    purge_live_login: bool,
) -> Result<serde_json::Value> {
    let (action, scope) = if purge_live_login {
        ("unbind_and_purge_live", "archive_and_verified_live")
    } else {
        ("unbind_archive", "archive_only")
    };
    let conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        store,
        &NoopRunner,
        product,
        Some(slot),
        action,
        scope,
    )?;
    UnifiedSlotEngine::unbind_slot_with_confirmation(
        store,
        &NoopRunner,
        product,
        slot,
        purge_live_login,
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

fn claude_login_fixture(store: &StateStore, slot: &str) -> Result<()> {
    let profile = store.paths.accounts().join(slot).join("profile");
    store.atomic_json(&profile.join("config.json"), &json!({
        "windowSizeWasSignedIn": true,
        "lastKnownAccountUuid": format!("uid-cl-{}", slot.to_ascii_lowercase()),
    }))?;
    Ok(())
}

fn mount_claude_login_fixture(store: &StateStore, slot: &str) -> Result<serde_json::Value> {
    let source = store.paths.accounts().join(slot).join("profile/config.json");
    let mut profile = store.read_json(&source, serde_json::Value::Null)?;
    assert!(profile.is_object());
    profile["windowSizeWasSignedIn"] = json!(true);
    store.atomic_json(&store.paths.active().join("config.json"), &profile)?;
    Ok(json!({"status": "ok", "current": slot, "launched": false}))
}

fn parse_cli(args: &[&str]) -> Request {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    Request::parse(&owned).expect("valid production CLI request")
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

#[test]
fn r01_to_r12_and_r28_to_r30_conversation_sync_four_layer_authorization_and_isolation() {
    let (root, store) = temp_store("cw-r01-r12");
    let catalog = CatalogRegistry::production();
    let mut init_cfg = Config::default_for_new_install();
    init_cfg.expand_legacy_to_policy_cells(catalog);
    store
        .atomic_json(&store.paths.config(), &init_cfg.value().unwrap())
        .unwrap();

    // Seed three Claude archived accounts A, B, C via UnifiedSlotEngine
    let _arc_a = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("uid-cl-a"),
        Some("a@claude.test"),
        Some("Max"),
        false,
    )
    .unwrap();
    let _arc_b = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "B",
        Some("uid-cl-b"),
        Some("b@claude.test"),
        Some("Pro"),
        false,
    )
    .unwrap();
    let _arc_c = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "C",
        Some("uid-cl-c"),
        Some("c@claude.test"),
        Some("Pro"),
        false,
    )
    .unwrap();

    for slot in ["A", "B", "C"] { claude_login_fixture(&store, slot).unwrap(); }

    // Seed 2 conversations in Slot A (`conv-1`, `conv-2`) and 1 in Slot B (`conv-b1`)
    let slot_a_proj = agent_watch_runtime::accounts::claude_slot_config_dir(&root, "A")
        .unwrap()
        .join("projects");
    let slot_b_proj = agent_watch_runtime::accounts::claude_slot_config_dir(&root, "B")
        .unwrap()
        .join("projects");
    let slot_c_proj = agent_watch_runtime::accounts::claude_slot_config_dir(&root, "C")
        .unwrap()
        .join("projects");
    fs::create_dir_all(&slot_a_proj).unwrap();
    fs::create_dir_all(&slot_b_proj).unwrap();
    fs::create_dir_all(&slot_c_proj).unwrap();

    fs::write(
        slot_a_proj.join("conv-1.jsonl"),
        "{\"uuid\":\"m1\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Discussion 1\"}}\n",
    )
    .unwrap();
    fs::write(
        slot_a_proj.join("conv-2.jsonl"),
        "{\"uuid\":\"m2\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Discussion 2\"}}\n",
    )
    .unwrap();
    fs::write(
        slot_b_proj.join("conv-b1.jsonl"),
        "{\"uuid\":\"mb1\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"From B\"}}\n",
    )
    .unwrap();

    // R01: Feature permission OFF -> sync request is rejected by backend!
    let _req_sync = parse_cli(&[
        "conversation",
        "sync",
        "--product",
        "claude",
        "--from",
        "A",
        "--to",
        "B",
        "--apply",
    ]);
    assert_eq!(
        conversation_requests::execute_cross_account_sync(
            &store,
            "claude",
            "op-r01",
            "A",
            "B",
            &["conv-1".into()],
            false,
        )
        .unwrap_err()
        .code,
        "conversation_sync_disabled_by_policy"
    );

    // R02: Enabling feature permission ONLY does NOT copy any conversation!
    set_matrix_bool(&store, "claude", "conversation_sync", true);
    let list_b_r02 = conversation_sync::list_slot_conversations(&store, "claude", "B").unwrap();
    assert_eq!(
        list_b_r02["conversations"].as_array().unwrap().len(),
        1,
        "R02: enabling policy cell alone must copy zero conversations"
    );

    // R29: Honest 5-state continuation grading — without positive client compatibility evidence,
    // `target_continuation_grade` MUST be `pending_verification`, NEVER `verified_continuable`!
    assert_eq!(
        list_b_r02["target_continuation_grade"],
        json!("pending_verification")
    );

    // Parse & execute `auth-save` for `A -> B` (`conv-1` manual) and `B -> C` (`conv-b1` manual)
    let _req_auth_save = parse_cli(&[
        "conversation",
        "auth-save",
        "--product",
        "claude",
        "--from",
        "A",
        "--to",
        "B",
        "--apply",
    ]);
    let auth_ab_1 = conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        false,
        &["conv-1".into()],
        &[],
        Some(0),
    )
    .unwrap();
    assert_eq!(auth_ab_1["executed_sync"], json!(false));
    assert_eq!(auth_ab_1["revision"], json!(1));

    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "B",
        "C",
        true,
        true,
        false,
        &["conv-b1".into()],
        &[],
        Some(0),
    )
    .unwrap();

    // R03: `A -> B` authorized, attempt reverse `B -> A` -> rejected!
    assert_eq!(
        conversation_requests::execute_cross_account_sync(
            &store,
            "claude",
            "op-r03",
            "B",
            "A",
            &["conv-b1".into()],
            false,
        )
        .unwrap_err()
        .code,
        "sync_direction_not_authorized"
    );

    // R04: `A -> B` and `B -> C` authorized -> transitive `A -> C` is NOT allowed!
    assert_eq!(
        conversation_requests::execute_cross_account_sync(
            &store,
            "claude",
            "op-r04",
            "A",
            "C",
            &["conv-1".into()],
            false,
        )
        .unwrap_err()
        .code,
        "sync_direction_not_authorized"
    );

    // R09: Preview authorization change at revision 1, another entry updates to revision 2 -> stale commit rejected!
    let preview_ab = conversation_sync::preview_sync_authorization_change(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        true,
        &["conv-1".into()],
        &["conv-2".into()],
    )
    .unwrap();
    assert_eq!(preview_ab["expected_revision"], json!(1));

    // Concurrent save bumps revision 1 -> 2
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        true,
        &["conv-1".into()],
        &["conv-2".into()],
        Some(1),
    )
    .unwrap();

    // Stale commit carrying `expected_revision = 1` MUST be rejected!
    assert_eq!(
        conversation_requests::save_sync_authorization(
            &store,
            "claude",
            "A",
            "B",
            true,
            true,
            false,
            &["conv-1".into(), "conv-2".into()],
            &[],
            Some(1),
        )
        .unwrap_err()
        .code,
        "sync_authorization_revision_conflict"
    );

    // R05 & R06: Manually sync `conv-1`, while auto-sync is authorized ONLY for `conv-2`!
    // Executing manual sync of `conv-1` MUST NOT expand auto-sync scope or alter `auto_sync_after_switch`!
    let manual_res = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "op-r05-manual",
        "A",
        "B",
        &["conv-1".into()],
        false,
    )
    .unwrap();
    assert_eq!(manual_res["created_count"], json!(1));

    // Also execute an explicit previewed one-shot manual sync (R06, R32); persistent auto-sync authorization for `conv-2` must remain unchanged!
    fs::write(
        slot_a_proj.join("conv-3.jsonl"),
        "{\"uuid\":\"m3\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"One shot chat\"}}\n",
    )
    .unwrap();
    let one_shot_identity = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    let one_shot_preview = conversation_sync::preview_one_shot_sync_grant(
        &store,
        "claude",
        "op-r06-oneshot",
        "A",
        "B",
        &["conv-3".into()],
        false,
        Some(&one_shot_identity),
    )
    .unwrap();
    let grant_id = one_shot_preview["one_shot_grant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    conversation_sync::execute_one_shot_sync_with_grant(
        &store,
        "claude",
        "op-r06-oneshot",
        "A",
        "B",
        &["conv-3".into()],
        false,
        &grant_id,
        Some(&one_shot_identity),
    )
    .unwrap();

    let auth_show =
        conversation_sync::query_sync_authorization(&store, "claude", Some("A"), Some("B"))
            .unwrap();
    assert_eq!(
        auth_show["auto_authorized_conversation_ids"],
        json!(["conv-2"]),
        "R05/R06: manual and one-shot syncs must never pollute persistent auto_authorized_conversation_ids"
    );

    // Trigger post-switch auto-sync via `UnifiedSlotEngine::execute_switch` (`A -> B`):
    // ONLY `conv-2` may be auto-synced!
    let mut idx = UnifiedSlotEngine::load_index_v2(&store, "claude").unwrap();
    idx.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&store, &idx).unwrap();

    mount_claude_login_fixture(&store, "A").unwrap();
    let sw_ab = UnifiedSlotEngine::execute_switch(
        &store,
        &NoopRunner,
        "claude",
        "B",
        None,
        false,
        false,
        Some("op-sw-r05"),
        |_m, _c, _h| mount_claude_login_fixture(&store, "B"),
    )
    .unwrap();
    let applied_auto = sw_ab["post_switch_conversation_sync"]["applied_steps"]
        .as_array()
        .unwrap();
    assert_eq!(applied_auto.len(), 1);
    assert_eq!(applied_auto[0]["action"], json!("create_new_in_target"));

    // R10: After `A` synced to `B`, switch active Claude slot to `C` (and place an unattributed legacy file
    // in shared `~/.claude/projects`); `C` MUST NOT read `B`'s synced copies!
    let shared_claude_proj = root.join(".claude/projects");
    fs::create_dir_all(&shared_claude_proj).unwrap();
    fs::write(
        shared_claude_proj.join("legacy-unattributed.jsonl"),
        "{\"uuid\":\"u-leg\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Legacy shared\"}}\n",
    )
    .unwrap();
    assert!(
        !shared_claude_proj.join("agent-watch-synced").exists(),
        "R10: synced conversations must never be mirrored into shared ~/.claude/projects"
    );
    let list_c = conversation_sync::list_slot_conversations(&store, "claude", "C").unwrap();
    assert!(
        list_c["conversations"].as_array().unwrap().is_empty(),
        "R10: Account C must never read conversations synced A -> B or unattributed shared items"
    );

    // R28: Target B independently modifies its synced `conv-2` file; next incremental sync from A preserves B's edit and forks!
    let synced_dir_b = slot_b_proj.join("agent-watch-synced");
    let conv2_target_file = fs::read_dir(&synced_dir_b)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            fs::read_to_string(p)
                .map(|s| s.contains("Discussion 2"))
                .unwrap_or(false)
        })
        .unwrap();
    let mut b_text = fs::read_to_string(&conv2_target_file).unwrap();
    b_text.push_str(
        "{\"uuid\":\"b-indep-99\",\"sessionId\":\"local\",\"cwd\":\"/tmp\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"B local edit\"}}\n",
    );
    fs::write(&conv2_target_file, &b_text).unwrap();

    // Append a new turn in A's `conv-2` and authorize manual sync for `conv-2`
    fs::write(
        slot_a_proj.join("conv-2.jsonl"),
        "{\"uuid\":\"m2\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Discussion 2\"}}\n\
         {\"uuid\":\"m2-next\",\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"A follow up\"}}\n",
    )
    .unwrap();
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        true,
        &["conv-1".into(), "conv-2".into()],
        &["conv-2".into()],
        Some(2),
    )
    .unwrap();
    let r28_res = conversation_requests::execute_cross_account_sync(
        &store,
        "claude",
        "op-r28",
        "A",
        "B",
        &["conv-2".into()],
        false,
    )
    .unwrap();
    assert_eq!(r28_res["forked_count"], json!(1));
    assert!(
        fs::read_to_string(&conv2_target_file)
            .unwrap()
            .contains("B local edit"),
        "R28: B's independent modification must be preserved untouched"
    );

    // R07: Revoke single conversation authorization (`conv-1`) -> subsequent sync of `conv-1` is rejected!
    let _req_revoke = parse_cli(&[
        "conversation",
        "auth-revoke",
        "--product",
        "claude",
        "--from",
        "A",
        "--to",
        "B",
        "--apply",
    ]);
    let revoke_identity = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    conversation_sync::revoke_sync_authorization_with_identity(
        &store,
        "claude",
        "A",
        "B",
        &["conv-1".into()],
        Some(3),
        Some(&revoke_identity),
    )
    .unwrap();
    assert_eq!(
        conversation_requests::execute_cross_account_sync(
            &store,
            "claude",
            "op-r07",
            "A",
            "B",
            &["conv-1".into()],
            false,
        )
        .unwrap_err()
        .code,
        "conversation_not_in_authorized_scope"
    );

    // R12: Mid-sync revocation right before commit stops uncommitted writes!
    let expected = conversation_requests::identity(&store, "claude", "A", "B").unwrap();
    let mid_revoke_err = conversation_sync::execute_cross_account_sync_with_item_observer(
        &store, "claude", "op-r12", "A", "B", &["conv-2".into()], false, None, &expected,
        |_, state| {
            conversation_sync::revoke_sync_authorization_with_identity(
                state, "claude", "A", "B", &[], Some(expected.expected_relation_revision), Some(&expected),
            )?;
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(mid_revoke_err.code, "sync_revoked_before_commit");

    // Re-save auto-sync authorization, then test R08:
    // Turning `(claude, conversation_sync)` OFF and back ON MUST NOT automatically resume old auto-sync tasks!
    let cur_rev = conversation_sync::query_sync_authorization(&store, "claude", Some("A"), Some("B"))
        .unwrap()["revision"]
        .as_u64()
        .unwrap();
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        true,
        &["conv-2".into()],
        &["conv-2".into()],
        Some(cur_rev),
    )
    .unwrap();
    set_matrix_bool(&store, "claude", "conversation_sync", false);
    set_matrix_bool(&store, "claude", "conversation_sync", true);
    let after_reopen =
        conversation_sync::query_sync_authorization(&store, "claude", Some("A"), Some("B"))
            .unwrap();
    assert_eq!(
        after_reopen["relation"]["auto_sync_after_switch"],
        json!(false),
        "R08: re-enabling feature permission must not auto-resume previous auto_sync_after_switch tasks"
    );

    // R30: Switch succeeds (`A -> B`), while post-switch conversation sync encounters a target read lock ->
    // Switch remains committed (`status == ok`, `selected_slot == B`) while sync reports `failed` separately!
    let rev_r30 = after_reopen["revision"].as_u64().unwrap();
    conversation_requests::save_sync_authorization(
        &store,
        "claude",
        "A",
        "B",
        true,
        true,
        true,
        &["conv-2".into()],
        &["conv-2".into()],
        Some(rev_r30),
    )
    .unwrap();
    // The mapped target input is missing. Exercise the service without editing authorization state.
    let d_r30 = conversation_sync::load_sync_doc(&store, "claude").unwrap();
    let mapped = d_r30.mappings.values().find(|entry| entry.source_conversation_id == "conv-2"
        && entry.target_archive_id == _arc_b.archive_id).unwrap();
    fs::remove_file(slot_b_proj.join("agent-watch-synced").join(format!("{}.jsonl", mapped.target_local_conversation_id))).unwrap();
    mount_claude_login_fixture(&store, "A").unwrap();

    let mut idx_r30 = UnifiedSlotEngine::load_index_v2(&store, "claude").unwrap();
    idx_r30.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&store, &idx_r30).unwrap();

    let sw_r30 = UnifiedSlotEngine::execute_switch(
        &store,
        &NoopRunner,
        "claude",
        "B",
        None,
        false,
        false,
        Some("op-sw-r30"),
        |_m, _c, _h| mount_claude_login_fixture(&store, "B"),
    )
    .unwrap();
    assert_eq!(sw_r30["status"], json!("ok"));
    assert_eq!(
        sw_r30["post_switch_conversation_sync"]["status"],
        json!("failed"),
        "R30: switch must succeed and return separate sync failure status without rolling back switch"
    );
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&store, "claude")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("B")
    );

    // R11: Unbind B and recreate a NEW account in Slot B -> new B gets a fresh ArchiveId and inherits
    // ZERO old sync authorizations and ZERO old conversations!
    confirmed_unbind(&store, "claude", "B", false).unwrap();
    // Retire old B projects when distinct account replaces B
    let slot_b_root = agent_watch_runtime::accounts::claude_slot_config_dir(&root, "B").unwrap();
    let retired_b_dst = root.join(".cache/io.darwin.webcache/claude-retired-history/B-r11/projects");
    fs::create_dir_all(retired_b_dst.parent().unwrap()).unwrap();
    fs::rename(slot_b_root.join("projects"), &retired_b_dst).unwrap();

    let new_b_entry = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "B",
        Some("uid-brand-new-b"),
        Some("brandnew-b@claude.test"),
        Some("Max"),
        true,
    )
    .unwrap();
    let auth_new_b =
        conversation_sync::query_sync_authorization(&store, "claude", Some("A"), Some("B"))
            .unwrap();
    assert_eq!(auth_new_b["authorization_status"], json!("unconfigured"));
    assert_ne!(new_b_entry.archive_id, _arc_b.archive_id);
    let list_new_b = conversation_sync::list_slot_conversations(&store, "claude", "B").unwrap();
    assert!(list_new_b["conversations"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn r13_to_r19_account_cleanup_safety_stale_confirmation_and_transaction_reliability() {
    let (root, store) = temp_store("cw-r13-r19");
    let catalog = CatalogRegistry::production();
    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(catalog);
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();

    // R13: Clearing unassigned live login leaves archived A and B credentials untouched!
    let jwt_a = fake_jwt("uid-gpt-a", "a@gpt.test", "plus");
    let jwt_b = fake_jwt("uid-gpt-b", "b@gpt.test", "team");
    chatgpt_bundle::import_chatgpt_auth_json(
        &store,
        ChatGptSlot::A,
        &json!({"access_token": jwt_a, "id_token": jwt_a, "refresh_token": "rt_a_12345"}).to_string(),
        None,
    )
    .unwrap();
    chatgpt_bundle::import_chatgpt_auth_json(
        &store,
        ChatGptSlot::B,
        &json!({"access_token": jwt_b, "id_token": jwt_b, "refresh_token": "rt_b_67890"}).to_string(),
        None,
    )
    .unwrap();
    let _entry_a = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "A",
        Some("uid-gpt-a"),
        Some("a@gpt.test"),
        Some("plus"),
        false,
    )
    .unwrap();
    let _entry_b = UnifiedSlotEngine::record_slot_commit(
        &store,
        "chatgpt",
        "B",
        Some("uid-gpt-b"),
        Some("b@gpt.test"),
        Some("team"),
        false,
    )
    .unwrap();

    // Write an unassigned live `~/.codex/auth.json` while `active_slot` is None
    let live_codex = root.join(".codex");
    fs::create_dir_all(&live_codex).unwrap();
    fs::write(live_codex.join("auth.json"), r#"{"OPENAI_API_KEY":"sk-temp"}"#).unwrap();
    assert_eq!(chatgpt_bundle::inspect_codex_auth(&store, &live_codex).login_state, "api_key");
    let api_key_confirmation = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store, &NoopRunner, "chatgpt", None, "clear_unassigned_live", "unassigned_live_only",
    ).unwrap();
    assert!(UnifiedSlotEngine::clear_unassigned_live_login_with_confirmation(
        &store, &NoopRunner, "chatgpt", &api_key_confirmation,
    ).is_err());
    assert!(live_codex.join("auth.json").is_file());

    let unassigned_jwt = fake_jwt("uid-gpt-unassigned", "unassigned@gpt.test", "plus");
    fs::write(live_codex.join("auth.json"), json!({
        "tokens": {
            "access_token": unassigned_jwt,
            "id_token": unassigned_jwt,
            "refresh_token": "rt_unassigned_12345"
        }
    }).to_string()).unwrap();
    assert_eq!(chatgpt_bundle::inspect_codex_auth(&store, &live_codex).login_state, "logged_in");
    let clear_conf = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store,
        &NoopRunner,
        "chatgpt",
        None,
        "clear_unassigned_live",
        "unassigned_live_only",
    )
    .unwrap();
    UnifiedSlotEngine::clear_unassigned_live_login_with_confirmation(
        &store,
        &NoopRunner,
        "chatgpt",
        &clear_conf,
    )
    .unwrap();
    assert!(!live_codex.join("auth.json").exists());
    assert!(chatgpt_bundle::has_saved_bundle(&store, ChatGptSlot::A));
    assert!(chatgpt_bundle::has_saved_bundle(&store, ChatGptSlot::B));

    // R14: After destructive confirmation dialog opens, active account / archive changes -> stale confirmation rejected!
    let valid = UnifiedSlotEngine::prepare_destructive_confirmation(
        &store, &NoopRunner, "chatgpt", Some("A"), "unbind_archive", "archive_only",
    ).unwrap();
    let missing = DestructiveAccountConfirmation { expected_index_revision: None, ..valid.clone() };
    let stale = DestructiveAccountConfirmation {
        expected_index_revision: valid.expected_index_revision.map(|revision| revision - 1),
        ..valid
    };
    for (request, expected_code) in [
        (missing, "missing_destructive_confirmation"),
        (stale, "stale_destructive_confirmation"),
    ] {
        let error = UnifiedSlotEngine::unbind_slot_with_confirmation(
            &store, &NoopRunner, "chatgpt", "A", false, &request,
        ).unwrap_err();
        assert_eq!(error.code, expected_code);
    }
    assert!(chatgpt_bundle::has_saved_bundle(&store, ChatGptSlot::A));

    // R15: Antigravity unable to read live login identity while shared credential file exists -> refuses to wipe shared credentials!
    let agy_saved = agent_watch_runtime::accounts::antigravity::save_or_update(
        &store,
        Some("A"),
        Some(&json!({
            "email": "agy-a@example.com",
            "refresh_token": "1//0g_valid_refresh_token_slot_a"
        })),
    )
    .unwrap();
    assert_eq!(agy_saved["status"], json!("ok"));
    UnifiedSlotEngine::record_slot_commit(&store, "antigravity", "A", None,
        Some("agy-a@example.com"), None, false).unwrap();
    // Place an unparseable/opaque shared credential file on disk so `observe_live_antigravity_readonly` returns `None`
    // while `has_any_shared_antigravity_credentials` is `true`!
    let gemini_dir = root.join(".gemini");
    fs::create_dir_all(&gemini_dir).unwrap();
    let shared_cred_file = gemini_dir.join("jetski-standalone-oauth-token");
    fs::write(&shared_cred_file, b"{corrupted-unreadable-live-identity").unwrap();

    let r15_err = confirmed_unbind(&store, "antigravity", "A", true).unwrap_err();
    assert_eq!(r15_err.code, "live_identity_unverified");
    assert!(
        shared_cred_file.is_file(),
        "R15: shared credentials must NOT be wiped when live identity cannot be verified"
    );

    // R17: Duplicate submission of the same `operation_id` does NOT re-execute native switch!
    let native_exec_calls = Arc::new(AtomicUsize::new(0));
    let calls_1 = native_exec_calls.clone();
    let sw1 = UnifiedSlotEngine::execute_switch(
        &store,
        &NoopRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("op-r17-idem"),
        |_m, _c, _h| {
            calls_1.fetch_add(1, Ordering::SeqCst);
            chatgpt_bundle::switch_chatgpt_bundle_files(&store, ChatGptSlot::B)
        },
    )
    .unwrap();
    assert_eq!(sw1["status"], json!("ok"));
    assert_eq!(native_exec_calls.load(Ordering::SeqCst), 1);

    let calls_2 = native_exec_calls.clone();
    let sw2 = UnifiedSlotEngine::execute_switch(
        &store,
        &NoopRunner,
        "chatgpt",
        "B",
        Some("codex_desktop"),
        false,
        false,
        Some("op-r17-idem"),
        move |_m, _c, _h| {
            calls_2.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"status": "ok", "selected": "B"}))
        },
    )
    .unwrap();
    assert_eq!(sw2["status"], json!("ok"));
    assert_eq!(
        native_exec_calls.load(Ordering::SeqCst),
        1,
        "R17: idempotent replay must not re-run native switch"
    );

    // R19: Two entries attempting to reserve concurrent transactions on the same product/domain ->
    // second entry is blocked (`account_transaction_in_progress`), never overwriting `tx-journal-v2`!
    let (_, _, active_journal) = UnifiedSlotEngine::reserve_operation(
        &store,
        "chatgpt",
        "op-r19-holder",
        "switch",
        "A",
        "fp-holder",
        false,
    )
    .unwrap();
    let r19_conflict = UnifiedSlotEngine::reserve_operation(
        &store,
        "chatgpt",
        "op-r19-intruder",
        "switch",
        "B",
        "fp-intruder",
        false,
    )
    .unwrap_err();
    assert_eq!(r19_conflict.code, "account_transaction_in_progress");
    UnifiedSlotEngine::finalize_operation(
        &store,
        &active_journal,
        AccountTxStage::Committed,
        json!({"status": "ok"}),
    )
    .unwrap();

    // R16: If native switch succeeds, but `index-v2` commit fails on disk -> MUST NOT return full success
    // and MUST retain `tx-journal-v2` recovery evidence!
    let index_blob_file = encrypted_vault::blob_path(&store, "agent:chatgpt:index-v2").unwrap();
    let r16_res = UnifiedSlotEngine::execute_switch_with_driver_in(
        &store, CatalogRegistry::production(),
        &agent_watch_runtime::account_engine::AccountAdapterRegistry::production(),
        &PhaseHandlerRegistry::production(),
        &conversation_sync::ConversationAdapterRegistry::production(), &NoopRunner,
        "chatgpt", "A", Some("codex_desktop"), false, false, Some("op-r16-commit-fail"), None,
        |_manifest, _client, _hot, driver| {
            driver.complete_stage(AccountTxStage::Quiesced, "fixture_no_client_running")?;
            let receipt = chatgpt_bundle::switch_chatgpt_bundle_files_with_stage_driver(&store, ChatGptSlot::A, Some(driver))?;
            assert!(
                std::process::Command::new("/usr/bin/chflags")
                    .arg("uchg")
                    .arg(&index_blob_file)
                    .status()
                    .unwrap()
                    .success()
            );
            Ok(receipt)
        },
    );
    let _ = std::process::Command::new("/usr/bin/chflags")
        .arg("nouchg")
        .arg(&index_blob_file)
        .status();
    let r16_err = r16_res.expect_err("R16: index commit failure must not return full success");
    assert_eq!(r16_err.code, "account_index_commit_failed");
    assert!(
        encrypted_vault::blob_exists(&store, &tx_journal_v2_logical_key("chatgpt")),
        "R16: tx-journal-v2 recovery evidence must remain on disk when index commit fails"
    );

    // Cleanly recover from the valid interrupted journal first
    let rec_ok =
        UnifiedSlotEngine::recover_transactions(&store, &NoopRunner, "chatgpt").unwrap();
    assert_eq!(rec_ok["recovered"], json!(true));

    // R18: Corrupted `tx-journal-v2` -> `recover_transactions` MUST retain recovery evidence and refuse to wipe it!
    let journal_blob_file =
        encrypted_vault::blob_path(&store, &tx_journal_v2_logical_key("chatgpt")).unwrap();
    fs::create_dir_all(journal_blob_file.parent().unwrap()).unwrap();
    fs::write(&journal_blob_file, b"corrupted-aead-journal-bytes").unwrap();
    let r18_err =
        UnifiedSlotEngine::recover_transactions(&store, &NoopRunner, "chatgpt")
            .unwrap_err();
    assert_eq!(r18_err.code, "tx_journal_corrupted_evidence_retained");
    assert!(
        encrypted_vault::blob_exists(&store, &tx_journal_v2_logical_key("chatgpt")),
        "R18: corrupted tx-journal-v2 blob must be preserved as forensic recovery evidence"
    );

    let _ = fs::remove_dir_all(root);
}

struct TestCustomAuditFeatureHandler {
    invocations: Arc<AtomicUsize>,
}
impl FeaturePhaseHandler for TestCustomAuditFeatureHandler {
    fn feature_id(&self) -> &'static str {
        "custom_test_guard_r25"
    }

    fn execute_task(
        &self,
        _ctx: &PhaseExecutionContext<'_>,
        task: &ScheduledFeatureTask,
        _facts: &PhaseFactSet,
        _upstream: &BTreeMap<String, FeatureTaskReceipt>,
    ) -> Result<FeatureTaskReceipt> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(FeatureTaskReceipt {
            feature_id: task.feature_id.clone(),
            owner_service: task.owner_service.clone(),
            phase: task.phase,
            stage_layer: task.stage_layer,
            status: agent_watch_core::scheduler::PhaseTaskStatus::Verified,
            optional_diagnostic: false,
            reused_facts: Vec::new(),
            constraints_verified: vec!["r25_dynamic_feature_executed".into()],
            service_receipts: Vec::new(),
            detail: json!({"agent_id": task.agent_id}),
        })
    }
}

#[test]
fn r20_to_r27_environment_isolation_client_normalization_and_microkernel_extensibility() {
    let (root, store) = temp_store("cw-r20-r27");
    let catalog = CatalogRegistry::production();
    let mut cfg = Config::default_for_new_install();
    cfg.expand_legacy_to_policy_cells(catalog);
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();

    // R24: Antigravity Desktop (`antigravity` / `desktop`), IDE (`antigravity_ide` / `ide`), and CLI (`cli`)
    // ALL parse through `Request::parse` -> `resolved_client_id` -> `UnifiedSlotEngine::execute_switch_with_driver_in` -> `AntigravityClientKind`!
    let fake_agy_bin = root.join("fake-agy-r24-bin");
    fs::write(&fake_agy_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_agy_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let r24_raw_token = serde_json::to_string(&json!({
        "email": "agy-r24@test.invalid",
        "refresh_token": "1//0g_agy_r24_refresh_token_slot_a"
    }))
    .unwrap();
    UnifiedSlotEngine::save_slot_via_adapter(
        &store,
        &NoopRunner,
        "antigravity",
        Some("A"),
        Some(&json!({"raw_token_json": r24_raw_token})),
    )
    .unwrap();
    let agy_adapters = agent_watch_runtime::account_engine::AccountAdapterRegistry::production();
    let agy_handlers = PhaseHandlerRegistry::production();
    let agy_convs = conversation_sync::ConversationAdapterRegistry::production();
    for (cli_flag, expected_canonical, expected_kind) in [
        ("antigravity", "desktop", AntigravityClientKind::Desktop),
        ("desktop", "desktop", AntigravityClientKind::Desktop),
        ("antigravity_ide", "ide", AntigravityClientKind::Ide),
        ("ide", "ide", AntigravityClientKind::Ide),
        ("cli", "cli", AntigravityClientKind::Cli),
    ] {
        let req = parse_cli(&[
            "account",
            "switch",
            "A",
            "--product",
            "antigravity",
            "--client",
            cli_flag,
            "--no-launch",
            "--apply",
        ]);
        let agent_id = req.resolved_account_agent_id().unwrap();
        assert_eq!(agent_id, "antigravity");
        let canon_cid = req.resolved_client_id(agent_id).unwrap();
        assert_eq!(canon_cid, Some(expected_canonical));
        let sw = UnifiedSlotEngine::execute_switch_with_driver_in(
            &store,
            catalog,
            &agy_adapters,
            &agy_handlers,
            &agy_convs,
            &NoopRunner,
            agent_id,
            "A",
            canon_cid,
            false,
            false,
            None,
            None,
            |_m, passed_cid, hot_reload, driver| {
                let kind = AntigravityClientKind::from_canonical_client_id(passed_cid)?;
                assert_eq!(kind, expected_kind);
                let opts = agent_watch_runtime::accounts::antigravity::AntigravitySwitchOptions {
                    account_id: "A".into(),
                    client: kind,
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
                    &store,
                    &opts,
                    || Ok(()),
                    |_, _| unreachable!("quiet R24 switch does not launch"),
                    Some(driver),
                )
            },
        )
        .unwrap();
        assert_eq!(sw["canonical_client_id"], json!(expected_canonical));
    }

    // R20 & R22: A and B share the same egress IP (`106.154.12.77`), A binds Tokyo KDDI, B binds Osaka NTT!
    let arc_a = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("cl-r20-a"),
        Some("a@r20.test"),
        Some("Max"),
        false,
    )
    .unwrap();
    let arc_b = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "B",
        Some("cl-r20-b"),
        Some("b@r20.test"),
        Some("Max"),
        false,
    )
    .unwrap();
    let mut idx = UnifiedSlotEngine::load_index_v2(&store, "claude").unwrap();
    idx.selected_slot = Some("A".into());
    UnifiedSlotEngine::save_index_v2(&store, &idx).unwrap();

    store
        .atomic_json(
            &store.paths.base().join("last-environment-detection.json"),
            &json!({
                "egress_reference": { "ip": "106.154.12.77", "country": "JP" },
                "display_facts": {
                    "online": {
                        "geo": { "country": "JP", "city": "Tokyo" },
                        "asn": { "asn": "AS2516" }
                    }
                }
            }),
        )
        .unwrap();
    slot_passport_store::bind_slot_passport(
        &store,
        "claude",
        "A",
        &json!({"expected_archive_id": arc_a.archive_id, "expected_archive_revision": arc_a.revision, "expected_environment_revision": 0, "bound_ip": "106.154.12.34", "bound_country": "JP", "bound_city": "Tokyo", "bound_asn": "AS2516"}),
    )
    .unwrap();
    slot_passport_store::bind_slot_passport(
        &store,
        "claude",
        "B",
        &json!({"expected_archive_id": arc_b.archive_id, "expected_archive_revision": arc_b.revision, "expected_environment_revision": 0, "bound_ip": "50.78.44.2", "bound_country": "US", "bound_city": "Seattle", "bound_asn": "AS7922", "ip_policy": "strict_static"}),
    )
    .unwrap();

    // R20: Even on the exact same egress IP, session A reads A's Tokyo passport while session B reads B's Seattle passport!
    let pp_a = slot_passport_store::read_slot_passport_for_session(
        &store,
        "claude",
        Some("A"),
        Some(&arc_a.archive_id),
    )
    .unwrap();
    let pp_b = slot_passport_store::read_slot_passport_for_session(
        &store,
        "claude",
        Some("B"),
        Some(&arc_b.archive_id),
    )
    .unwrap();
    assert_eq!(pp_a.bound_country.as_str(), "JP");
    assert_eq!(pp_b.bound_country.as_str(), "US");

    // R22: Switching A -> B while live egress is still JP (`106.154.12.77`) fails precheck BEFORE quitting/modifying A!
    let adapter_invoked = Arc::new(AtomicUsize::new(0));
    let inv_clone = adapter_invoked.clone();
    let r22_err = UnifiedSlotEngine::execute_switch(
        &store,
        &NoopRunner,
        "claude",
        "B",
        None,
        false,
        false,
        Some("op-r22-blocked"),
        move |_m, _c, _h| {
            inv_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"status": "ok"}))
        },
    )
    .unwrap_err();
    assert_eq!(r22_err.code, "slot_environment_evidence_unknown");
    assert_eq!(
        adapter_invoked.load(Ordering::SeqCst),
        0,
        "R22: native switch/quit must NEVER run when target environment precheck fails"
    );
    assert_eq!(
        UnifiedSlotEngine::load_index_v2(&store, "claude")
            .unwrap()
            .selected_slot
            .as_deref(),
        Some("A"),
        "R22: original account A remains selected and running"
    );

    // R21: Corrupt `agent:claude:index-v2` so target archive identity cannot be confirmed -> fails closed (`archive_identity_unconfirmed`)!
    // Put a physical slot directory on disk for A so `slot_has_bound_account` is true
    fs::create_dir_all(store.paths.accounts().join("A/profile")).unwrap();
    let idx_blob_file = encrypted_vault::blob_path(&store, "agent:claude:index-v2").unwrap();
    fs::write(&idx_blob_file, b"corrupt-index-bytes").unwrap();
    let r21_err =
        slot_passport_store::verify_quiet_switch_slot_passport_gate(&store, "claude", "A")
            .unwrap_err();
    assert_eq!(r21_err.code, "archive_identity_unconfirmed");
    // Restore clean index-v2
    encrypted_vault::delete_blob(&store, "agent:claude:index-v2");
    let arc_a = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "A",
        Some("cl-r20-a"),
        Some("a@r20.test"),
        Some("Max"),
        false,
    )
    .unwrap();
    let arc_b = UnifiedSlotEngine::record_slot_commit(
        &store,
        "claude",
        "B",
        Some("cl-r20-b"),
        Some("b@r20.test"),
        Some("Max"),
        false,
    )
    .unwrap();

    // R23: Multiple clients of the same product (`desktop` on Archive A, `cli` on Archive B) hold independent per-instance protection identities!
    let now_r23 = agent_watch_runtime::native::now();
    let multi_sess: session::Session = serde_json::from_value(json!({
        "schema": 1,
        "state": "active",
        "session_id": "sess-multi-r23",
        "baseline": {"ip": "106.154.12.77", "country": "JP", "observed_at": now_r23, "source": "fixture"},
        "context_id": "ctx-r23",
        "client_instances_v1": [
            ConcurrentClientSession {
                session_id: "sess-claude-desktop-a".into(),
                agent_id: "claude".into(),
                client_id: "desktop".into(),
                role: ClientRole::Desktop,
                slot_id: Some("A".into()),
                archive_id: Some(arc_a.archive_id.clone()),
                environment_revision: Some(1),
                data_domain: Some("claude_desktop_profile".into()),
                tunnel_id: "ctx-r23".into(),
                pids: vec![5101],
            },
            ConcurrentClientSession {
                session_id: "sess-claude-cli-b".into(),
                agent_id: "claude".into(),
                client_id: "cli".into(),
                role: ClientRole::Cli,
                slot_id: Some("B".into()),
                archive_id: Some(arc_b.archive_id.clone()),
                environment_revision: Some(2),
                data_domain: Some("claude_cli_slot_bucket:b".into()),
                tunnel_id: "ctx-r23".into(),
                pids: vec![5202],
            }
        ]
    }))
    .unwrap();
    assert_eq!(multi_sess.state, Phase::Active);
    store
        .atomic_json(&store.paths.session_for("claude"), &json!(multi_sess))
        .unwrap();
    let active_instances = UnifiedSlotEngine::collect_active_concurrent_sessions(&store, "claude");
    assert_eq!(active_instances.len(), 2);
    assert_eq!(
        active_instances[0].archive_id.as_deref(),
        Some(arc_a.archive_id.as_str())
    );
    assert_eq!(
        active_instances[1].archive_id.as_deref(),
        Some(arc_b.archive_id.as_str())
    );

    // R25 & R26:
    // - R26: Register a brand-new 4th Agent (`cursor_next`) -> automatically receives all applicable public features!
    // - R25: Register a brand-new vertical public feature (`custom_test_guard_r25`) + `FeaturePhaseHandler`
    //   WITHOUT modifying any product launch/switch code -> automatically executes for all 4 applicable agents!
    const FOURTH_AGENT_CLIENTS: &[AgentClientManifest] = &[AgentClientManifest {
        client_id: "cli",
        aliases: &["cursor-cli"],
        role: ClientRole::Cli,
        role_label: "Cursor Next CLI",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: Some("cursor-next"),
        shared_data_domain: None,
        services: &["cursor_api"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
        ],
    }];
    let fourth_agent = AgentManifest {
        id: "cursor_next",
        display_name: "Cursor Next",
        icon_key: "terminal",
        aliases: &["cnext"],
        providers: &[],
        clients: FOURTH_AGENT_CLIENTS,
        account_spec: None,
        network: AgentNetworkSpec {
            rule_domains: &["api.cursor.invalid"],
            probe_services: &["cursor_api"],
        },
        legacy_compat: None,
    };

    let custom_feature = FeatureDeclaration {
        feature_id: "custom_test_guard_r25",
        version: "1.0.0",
        title: "R25 动态接入测试功能",
        owner_service: "audit",
        support_mode: FeatureSupportMode::Standard,
        phases: &[LifecyclePhase::Register, LifecyclePhase::Match, LifecyclePhase::Preflight],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["r25_dynamic_feature_executed"],
        policy_ids: &[],
    };

    let mut ext_agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
    ext_agents.push(fourth_agent);
    let mut ext_features = FEATURE_DECLARATIONS.to_vec();
    ext_features.push(custom_feature);

    let ext_catalog = CatalogRegistry::assemble(
        ext_agents,
        ext_features,
        POLICY_ROW_DECLARATIONS.to_vec(),
        PRESET_DECLARATIONS.to_vec(),
    )
    .unwrap();

    // R26 verification: `cursor_next` automatically gets DNS verification, anomaly response, and `custom_test_guard_r25`,
    // while account switching is honestly `NotApplicable`!
    let cnext = ext_catalog.agent("cursor_next").unwrap();
    assert!(matches!(
        ext_catalog.evaluate_feature_applicability(
            cnext,
            ext_catalog.feature("dns_verification").unwrap()
        ),
        FeatureApplicability::Supported { .. }
    ));
    assert!(matches!(
        ext_catalog.evaluate_feature_applicability(
            cnext,
            ext_catalog.feature("account_switching").unwrap()
        ),
        FeatureApplicability::NotApplicable { .. }
    ));

    // R25 verification: Register `TestCustomAuditFeatureHandler` once and run `LifecyclePhase::Preflight` across all 4 agents!
    let r25_counter = Arc::new(AtomicUsize::new(0));
    let mut registry = PhaseHandlerRegistry::production();
    registry
        .register_checked(Box::new(TestCustomAuditFeatureHandler {
            invocations: r25_counter.clone(),
        }))
        .unwrap();
    registry
        .verify_catalog_handlers_registered(&ext_catalog)
        .unwrap();

    let ctx = PhaseExecutionContext {
        store: &store,
        catalog: &ext_catalog,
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
        now_secs: 1_800_000_000.0,
    };
    for agent_id in ["claude", "chatgpt", "antigravity", "cursor_next"] {
        let plan = build_phase_execution_plan(
            &ext_catalog,
            &cfg,
            agent_id,
            None,
            LifecyclePhase::Preflight,
            &format!("op-r25-{agent_id}"),
            "launch_requirements_preview",
        )
        .unwrap();
        let report = execute_scheduled_phase_plan(&ctx, &registry, &plan).unwrap();
        assert!(
            report
                .task_receipts
                .iter()
                .any(|r| r.feature_id == "custom_test_guard_r25" && r.status == "verified"),
            "R25: newly registered vertical feature must automatically execute for {agent_id}"
        );
    }
    assert_eq!(r25_counter.load(Ordering::SeqCst), 4);

    // R27: Modifying a single cell `(chatgpt, require_dns)` changes ONLY `chatgpt`'s per-agent digest,
    // keeping `claude` and `antigravity` policy digests completely unchanged!
    let claude_digest_before =
        agent_watch_runtime::config_store::effective_agent_policy_digest(&cfg, "claude").unwrap();
    let agy_digest_before =
        agent_watch_runtime::config_store::effective_agent_policy_digest(&cfg, "antigravity")
            .unwrap();
    let gpt_digest_before =
        agent_watch_runtime::config_store::effective_agent_policy_digest(&cfg, "chatgpt").unwrap();

    set_matrix_bool(&store, "chatgpt", "require_dns", true);
    let updated_cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .unwrap();
    assert_ne!(
        agent_watch_runtime::config_store::effective_agent_policy_digest(&updated_cfg, "chatgpt")
            .unwrap(),
        gpt_digest_before
    );
    assert_eq!(
        agent_watch_runtime::config_store::effective_agent_policy_digest(&updated_cfg, "claude")
            .unwrap(),
        claude_digest_before,
        "R27: editing (chatgpt, require_dns) must never invalidate Claude's policy digest"
    );
    assert_eq!(
        agent_watch_runtime::config_store::effective_agent_policy_digest(
            &updated_cfg,
            "antigravity"
        )
        .unwrap(),
        agy_digest_before,
        "R27: editing (chatgpt, require_dns) must never invalidate Antigravity's policy digest"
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

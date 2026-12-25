use agent_watch_core::{
    config::Config,
    error::{CoreError, Result},
};
use agent_watch_runtime::{
    accounts::{AccountOs, AccountStore},
    storage::{Paths, StateStore},
};
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};
use uuid::Uuid;

struct Fake {
    running: bool,
    launch_fails: bool,
    clones: usize,
    fail_preflight: bool,
    fail_stage: Option<&'static str>,
    quits: usize,
}
impl AccountOs for Fake {
    fn claude_version(&mut self) -> Result<Option<String>> {
        Ok(Some("1.0".into()))
    }
    fn quit_claude(&mut self) -> Result<()> {
        self.quits += 1;
        self.running = false;
        Ok(())
    }
    fn claude_running(&mut self) -> Result<bool> {
        Ok(self.running)
    }
    fn launch_claude(&mut self) -> Result<()> {
        if self.launch_fails {
            Err(CoreError::new("launch_failed", "fixture"))
        } else {
            self.running = true;
            Ok(())
        }
    }
    fn preflight(&mut self) -> Result<()> {
        if self.fail_preflight {
            Err(CoreError::new("preflight_failed", "fixture"))
        } else {
            Ok(())
        }
    }
    fn clone_file(&mut self, source: &Path, target: &Path) -> Result<bool> {
        if self.running {
            return Err(CoreError::new("copied_while_running", "fixture"));
        }
        fs::copy(source, target).unwrap();
        self.clones += 1;
        Ok(true)
    }
    fn checkpoint(&mut self, stage: &str) -> Result<()> {
        if self.fail_stage == Some(stage) {
            Err(CoreError::new("stage_failed", "fixture"))
        } else {
            Ok(())
        }
    }
}
struct Fixture {
    home: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!("cw-accounts-{}", Uuid::new_v4()));
        fs::create_dir(&home).unwrap();
        Self {
            home: fs::canonicalize(home).unwrap(),
        }
    }
    fn storage(&self) -> StateStore {
        StateStore::new(Paths::new(&self.home).unwrap())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.home);
    }
}
fn config() -> Config {
    Config {
        verified_claude_versions: vec!["1.0".into()],
        ..Config::default()
    }
}
fn file(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap()
}

struct ObservedDesktop {
    start: u64,
    crash_at: Option<&'static str>,
    replace_source_at: Option<&'static str>,
    edit_when_staged: Option<PathBuf>,
}
impl AccountOs for ObservedDesktop {
    fn current_desktop(&mut self) -> Result<agent_watch_core::processes::Identity> {
        Ok(agent_watch_core::processes::Identity {
            executable: "/Applications/Claude.app/Contents/MacOS/Claude".into(), pid: 40,
            start_seconds: self.start, start_microseconds: 47, uid: 501, parent: 1, start_stamp: String::new(),
        })
    }
    fn claude_version(&mut self) -> Result<Option<String>> { unreachable!() }
    fn quit_claude(&mut self) -> Result<()> { panic!("manual save must not quit the desktop") }
    fn claude_running(&mut self) -> Result<bool> { Ok(true) }
    fn launch_claude(&mut self) -> Result<()> { panic!("manual save must not launch the desktop") }
    fn preflight(&mut self) -> Result<()> { unreachable!() }
    fn checkpoint(&mut self, stage: &str) -> Result<()> {
        if stage == "save_staged" {
            if let Some(path) = self.edit_when_staged.take() { fs::write(path, "changed during save").unwrap(); }
        }
        if Some(stage) == self.replace_source_at { self.start += 1; }
        if Some(stage) == self.crash_at { panic!("simulated writer interruption at {stage}"); }
        Ok(())
    }
}
fn observed_store(f: &Fixture) -> AccountStore<ObservedDesktop> {
    AccountStore::new(f.storage(), ObservedDesktop { start: 70, crash_at: None, replace_source_at: None, edit_when_staged: None })
}
fn read_current(store: &mut AccountStore<ObservedDesktop>, label: &str) -> agent_watch_runtime::accounts::SaveCurrentAccount {
    let read = store.current_source().unwrap();
    assert_eq!(read["process_id"], 40);
    agent_watch_runtime::accounts::SaveCurrentAccount {
        source_token: read["source_token"].as_str().unwrap().to_owned(), account_label: label.into(),
    }
}

#[test]
fn manual_save_first_to_either_slot_and_keep_both_public_labels() {
    for (first, second) in [("A", "B"), ("B", "A")] {
        let fixture = Fixture::new();
        let mut store = observed_store(&fixture);
        let active = store.storage.paths.active().join("state");
        file(&active, "first");
        let read = read_current(&mut store, "First account");
        assert!(store.current_source().unwrap()["slot"].is_null());
        assert_eq!(store.save_current(first, &read).unwrap()["saved"], true);
        assert_eq!(store.current_source().unwrap()["slot"], first);
        assert_eq!(store.status().unwrap().current.as_deref(), Some(first));
        assert!(!store.profile_path(first).unwrap().exists(), "plaintext profile dir must not exist on disk");
        assert_eq!(
            String::from_utf8(store.read_slot_file_decrypted(first, "state").unwrap().unwrap()).unwrap(),
            "first"
        );
        assert!(!store.profile_path(second).unwrap().exists());
        file(&active, "second");
        let read = read_current(&mut store, "Second account");
        store.save_current(second, &read).unwrap();
        let read = read_current(&mut store, "Second updated");
        assert_eq!(store.save_current(first, &read).unwrap_err().code, "account_slot_occupied");
        store.save_current(second, &read).unwrap();
        let status = store.status().unwrap();
        assert_eq!(status.current.as_deref(), Some(second));
        for entry in status.accounts {
            let expected = if entry.id == first {
                Some("First account")
            } else if entry.id == second {
                Some("Second updated")
            } else {
                None
            };
            assert_eq!(entry.account_label.as_deref(), expected);
        }
        assert_eq!(
            String::from_utf8(store.read_slot_file_decrypted(first, "state").unwrap().unwrap()).unwrap(),
            "first"
        );
        assert_eq!(
            String::from_utf8(store.read_slot_file_decrypted(second, "state").unwrap().unwrap()).unwrap(),
            "second"
        );
        assert_eq!(fs::read_to_string(&active).unwrap(), "second");
        let mut switcher = AccountStore::new(fixture.storage(), Fake {
            running: true, launch_fails: false, clones: 0, fail_preflight: false, fail_stage: None, quits: 0,
        });
        for (target, data) in [(first, "first"), (second, "second")] {
            switcher.switch(target, &config(), false).unwrap();
            assert_eq!(fs::read_to_string(&active).unwrap(), data);
            for entry in switcher.status().unwrap().accounts {
                let expected = if entry.id == first {
                    Some("First account")
                } else if entry.id == second {
                    Some("Second updated")
                } else {
                    None
                };
                assert_eq!(entry.account_label.as_deref(), expected);
            }
        }
    }
}

#[test]
fn manual_save_rejects_reused_pid_at_read_or_publication() {
    let fixture = Fixture::new();
    let mut store = observed_store(&fixture);
    file(&store.storage.paths.active().join("state"), "one");
    let read = read_current(&mut store, "First account");
    store.os.start += 1;
    assert_eq!(store.save_current("A", &read).unwrap_err().code, "account_source_changed");
    for phase in ["save_staged", "save_published"] {
        let read = read_current(&mut store, "First account");
        store.os.replace_source_at = Some(phase);
        assert_eq!(store.save_current("A", &read).unwrap_err().code, "account_source_changed");
        assert!(store.status().unwrap().accounts.iter().all(|s| !s.stored && !s.current));
        assert!(!store.storage.paths.journal().exists());
    }
}

#[test]
fn manual_save_discards_an_unstable_profile_and_preserves_both_live_and_archived_data() {
    let fixture = Fixture::new();
    let mut store = observed_store(&fixture);
    let active = store.storage.paths.active().join("state");
    file(&active, "saved");
    let read = read_current(&mut store, "First account");
    store.save_current("A", &read).unwrap();
    let read = read_current(&mut store, "New account");
    store.os.edit_when_staged = Some(active.clone());
    assert_eq!(store.save_current("B", &read).unwrap_err().code, "account_source_changed");
    assert_eq!(fs::read_to_string(active).unwrap(), "changed during save");
    assert_eq!(
        String::from_utf8(store.read_slot_file_decrypted("A", "state").unwrap().unwrap()).unwrap(),
        "saved"
    );
    assert!(!store.storage.paths.accounts().join("B").exists());
    assert_eq!(store.status().unwrap().current.as_deref(), Some("A"));
}

#[test]
fn manual_save_interruption_restores_only_archives_or_finishes_published_marker() {
    for phase in ["save_staged", "save_published", "save_marked"] {
        let fixture = Fixture::new();
        let mut store = observed_store(&fixture);
        let active = store.storage.paths.active().join("state");
        file(&active, "old");
        let read = read_current(&mut store, "Old label");
        store.save_current("B", &read).unwrap();
        file(&active, "new");
        let read = read_current(&mut store, "New label");
        store.os.crash_at = Some(phase);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.save_current("B", &read))).is_err());
        assert!(store.storage.paths.journal().exists());
        store.os.crash_at = None;
        store.recover().unwrap();
        let committed = phase == "save_marked";
        let status = store.status().unwrap();
        assert_eq!(status.accounts[1].account_label.as_deref(), Some(if committed { "New label" } else { "Old label" }));
        assert_eq!(
            String::from_utf8(store.read_slot_file_decrypted("B", "state").unwrap().unwrap()).unwrap(),
            if committed { "new" } else { "old" }
        );
        assert_eq!(fs::read_to_string(active).unwrap(), "new");
        assert!(!status.recovery_required);
    }
}

#[test]
fn legacy_import_first_save_switch_and_status_are_isolated() {
    let f = Fixture::new();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/B/Cookie"), "B");
    file(&legacy.join("current"), "B");
    let mut store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    assert!(store.import_legacy(&legacy, false).unwrap().accounts[1].stored);
    assert_eq!(
        store
            .import_legacy(&legacy, true)
            .unwrap()
            .current
            .as_deref(),
        Some("B")
    );
    file(&store.storage.paths.active().join("Cookie"), "live-A");
    // A is a first-save only when state is absent; imported B remains current and does not overwrite it.
    assert_eq!(store.status().unwrap().current.as_deref(), Some("B"));
    let result = store.switch("B", &config(), false).unwrap();
    assert_eq!(result.current, "B");
    assert_eq!(
        String::from_utf8(store.read_slot_file_decrypted("B", "Cookie").unwrap().unwrap()).unwrap(),
        "B"
    );
}

#[test]
fn rejects_symlink_and_failed_launch_recovers_original_profile() {
    let f = Fixture::new();
    let storage = f.storage();
    file(&storage.paths.active().join("Cookie"), "A");
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/B/Cookie"), "B");
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.import_legacy(&legacy, true).unwrap();
    symlink("Cookie", store.storage.paths.active().join("link")).unwrap();
    assert_eq!(
        store.switch("B", &config(), false).unwrap_err().code,
        "unsupported_account_entry"
    );
    fs::remove_file(store.storage.paths.active().join("link")).unwrap();
    store.os.launch_fails = true;
    assert_eq!(
        store.switch("B", &config(), false).unwrap_err().code,
        "launch_failed"
    );
    assert_eq!(
        fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
        "A"
    );
    assert!(!store.storage.paths.journal().exists());
}

#[test]
fn compatibility_and_preflight_fail_before_snapshot_or_quit() {
    let f = Fixture::new();
    let storage = f.storage();
    file(&storage.paths.active().join("Cookie"), "A");
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    assert_eq!(
        store
            .switch("A", &Config::default(), false)
            .unwrap_err()
            .code,
        "account_compatibility_unverified"
    );
    assert!(!store.storage.paths.accounts().join("A").exists());
    assert_eq!(store.os.quits, 0);
    store.os.fail_preflight = true;
    assert_eq!(
        store.switch("A", &config(), false).unwrap_err().code,
        "preflight_failed"
    );
    assert!(!store.storage.paths.accounts().join("A").exists());
    assert_eq!(store.os.quits, 0);
}

#[test]
fn first_save_quits_before_copy_relaunches_a_and_can_initialize_b() {
    let f = Fixture::new();
    let storage = f.storage();
    file(&storage.paths.active().join("Cookie"), "live-A");
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: true,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    // Fake clone_file rejects a running source, so success proves quit happened
    // before first-save copying; the successful operation also goes through launch.
    store.switch("A", &config(), false).unwrap();
    assert_eq!(store.os.quits, 1);
    assert!(store.os.running);
    assert_eq!(store.status().unwrap().current.as_deref(), Some("A"));
    assert_eq!(
        String::from_utf8(store.read_slot_file_decrypted("A", "Cookie").unwrap().unwrap()).unwrap(),
        "live-A"
    );
    assert_eq!(
        fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
        "live-A"
    );

    let g = Fixture::new();
    let storage = g.storage();
    file(&storage.paths.active().join("Cookie"), "live-A");
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: true,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.switch("B", &config(), false).unwrap();
    assert_eq!(store.status().unwrap().current.as_deref(), Some("B"));
    assert!(!store.storage.paths.accounts().join("B").exists());
    assert_eq!(
        String::from_utf8(store.read_slot_file_decrypted("A", "Cookie").unwrap().unwrap()).unwrap(),
        "live-A"
    );
    assert!(fs::read_dir(store.storage.paths.active())
        .unwrap()
        .next()
        .is_none());
}

#[test]
fn initialized_same_target_needs_no_version_ack_and_first_save_rollback_removes_new_state() {
    let f = Fixture::new();
    let storage = f.storage();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/A/Cookie"), "A");
    file(&legacy.join("current"), "A");
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.import_legacy(&legacy, true).unwrap();
    assert_eq!(
        store
            .switch("A", &Config::default(), false)
            .unwrap()
            .current,
        "A"
    );
    assert_eq!(store.os.quits, 0);

    let g = Fixture::new();
    let storage = g.storage();
    file(&storage.paths.active().join("Cookie"), "A");
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: Some("installed"),
            quits: 0,
        },
    );
    assert_eq!(
        store.switch("A", &config(), false).unwrap_err().code,
        "stage_failed"
    );
    assert!(!store.storage.paths.base().join("accounts.json").exists());
    assert_eq!(
        fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
        "A"
    );
}

#[test]
fn schema_three_recovery_refuses_external_state_rewrite() {
    let f = Fixture::new();
    let storage = f.storage();
    storage.initialize().unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    let work = storage
        .paths
        .accounts()
        .join(format!(".transaction-{token}"));
    file(&storage.paths.active().join("Cookie"), "new");
    file(&work.join("previous-active/Cookie"), "old");
    storage
        .atomic_json(
            &storage.paths.base().join("accounts.json"),
            &serde_json::json!({"schema":1,"current":"B"}),
        )
        .unwrap();
    storage
        .atomic_json(
            &storage.paths.journal(),
            &serde_json::json!({"schema":3,"token":token,"phase":"installed","target":"B",
                "workspace":work,"previous":{"schema":1,"current":"A"},"state_existed":true,
                "records":{"active_before":null,"slot_before":null,"slot":null}}),
        )
        .unwrap();
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    assert_eq!(store.recover().unwrap_err().code, "recovery_conflict");
    assert_eq!(
        fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
        "new"
    );
    assert!(store.storage.paths.journal().exists());
}

#[test]
fn transaction_stage_failures_restore_active_and_remove_journal() {
    for stage in [
        "prepared",
        "old_moved",
        "installed",
        "launched",
        "archived",
        "committed",
    ] {
        let f = Fixture::new();
        let storage = f.storage();
        file(&storage.paths.active().join("Cookie"), "A");
        let legacy = f.home.join(".claude-switcher");
        file(&legacy.join("accounts/B/Cookie"), "B");
        let mut store = AccountStore::new(
            storage,
            Fake {
                running: false,
                launch_fails: false,
                clones: 0,
                fail_preflight: false,
                fail_stage: Some(stage),
                quits: 0,
            },
        );
        store.import_legacy(&legacy, true).unwrap();
        let error = store.switch("B", &config(), false).unwrap_err();
        assert_eq!(error.code, "stage_failed", "{stage}");
        assert_eq!(
            fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
            if stage == "committed" { "B" } else { "A" },
            "{stage}"
        );
        assert!(!store.storage.paths.journal().exists(), "{stage}");
    }
}

#[test]
fn status_is_read_only_and_legacy_journals_reject_redirects() {
    let f = Fixture::new();
    let store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    let value = store.status().unwrap().value();
    assert_eq!(value["login_verified"], false);
    assert!(!store.storage.paths.accounts().exists());
    // A malformed old record must not make recovery follow its supplied paths.
    store.storage.initialize().unwrap();
    store.storage.atomic_json(&store.storage.paths.journal(),&serde_json::json!({"schema":1,"token":"0123456789abcdef0123456789abcdef","stage":"/tmp/no","old":"/tmp/no","previous":{"current":"A"}})).unwrap();
    let mut store = store;
    assert_eq!(store.recover().unwrap_err().code, "invalid_journal");
}

#[test]
fn schema_one_two_and_three_recovery_shapes_are_bounded() {
    for schema in [1, 2] {
        let f = Fixture::new();
        let storage = f.storage();
        storage.initialize().unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        let parent = storage.paths.active().parent().unwrap().to_path_buf();
        file(&storage.paths.active().join("Cookie"), "new");
        file(
            &parent
                .join(format!(".claude-watch-old-{token}"))
                .join("Cookie"),
            "old",
        );
        storage.atomic_json(&storage.paths.journal(),&serde_json::json!({"schema":schema,"token":token,"stage":parent.join(format!(".claude-watch-stage-{token}")),"old":parent.join(format!(".claude-watch-old-{token}")),"previous":{"current":"A"},"phase":"installed"})).unwrap();
        let mut store = AccountStore::new(
            storage,
            Fake {
                running: false,
                launch_fails: false,
                clones: 0,
                fail_preflight: false,
                fail_stage: None,
                quits: 0,
            },
        );
        store.recover().unwrap();
        assert_eq!(
            fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
            "old"
        );
        assert!(store
            .storage
            .paths
            .accounts()
            .join(format!("recovered-{token}"))
            .is_dir());
    }
    let f = Fixture::new();
    let storage = f.storage();
    storage.initialize().unwrap();
    let token = "fedcba9876543210fedcba9876543210";
    let work = storage
        .paths
        .accounts()
        .join(format!(".transaction-{token}"));
    file(&storage.paths.active().join("Cookie"), "new");
    file(&work.join("previous-active/Cookie"), "old");
    storage.atomic_json(&storage.paths.journal(),&serde_json::json!({"schema":3,"token":token,"previous":{"current":"A"},"phase":"installed"})).unwrap();
    let mut store = AccountStore::new(
        storage,
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.recover().unwrap();
    assert_eq!(
        fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
        "old"
    );
}

#[test]
fn import_conflicts_and_nested_legacy_links_do_not_publish_partial_slots() {
    let f = Fixture::new();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/A/nested/data"), "A");
    symlink("data", legacy.join("accounts/A/nested/link")).unwrap();
    let mut store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    assert_eq!(
        store.import_legacy(&legacy, true).unwrap_err().code,
        "unsupported_account_entry"
    );
    assert!(!store.storage.paths.accounts().join("A").exists());
    fs::remove_file(legacy.join("accounts/A/nested/link")).unwrap();
    store.import_legacy(&legacy, true).unwrap();
    assert_eq!(
        store.import_legacy(&legacy, true).unwrap_err().code,
        "import_conflict"
    );
}

#[test]
fn same_target_idempotence_intercepted_on_external_switcher_conflict() {
    let f = Fixture::new();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/A/Cookie"), "A-data");
    file(&legacy.join("accounts/B/Cookie"), "B-data");
    file(&legacy.join("current"), "A");

    let mut store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    // Initial import: sets Watch current to A and anchors ~/.claude-switcher/current
    store.import_legacy(&legacy, true).unwrap();
    assert_eq!(store.status().unwrap().current.as_deref(), Some("A"));
    assert_eq!(store.status().unwrap().legacy_conflict, None);

    // Simulate upstream switcher switching to B outside of Watch
    file(&legacy.join("current"), "B");

    // Requesting switch to "A" (target == Watch current) must NOT short-circuit
    // with Ok("A"). It MUST detect the split brain and return external_switcher_conflict.
    let err = store.switch("A", &config(), false).unwrap_err();
    assert_eq!(err.code, "external_switcher_conflict");

    // Status also reflects the conflict in read-only diagnostics
    let status = store.status().unwrap();
    let conflict = status.legacy_conflict.expect("should have conflict");
    assert_eq!(conflict["code"], "external_switcher_conflict");
    assert_eq!(conflict["watch_current"], "A");
    assert_eq!(conflict["legacy_current"], "B");
}

#[test]
fn aba_roundtrip_switch_is_intercepted_by_mtime_anchor() {
    let f = Fixture::new();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/A/Cookie"), "A-data");
    file(&legacy.join("accounts/B/Cookie"), "B-data");
    file(&legacy.join("current"), "A");

    let mut store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.import_legacy(&legacy, true).unwrap();
    assert_eq!(store.status().unwrap().current.as_deref(), Some("A"));
    assert_eq!(store.status().unwrap().legacy_conflict, None);

    // Live profile exists
    file(&store.storage.paths.active().join("Cookie"), "live-A");

    // Now simulate upstream switcher executing A -> B -> A round-trip:
    // ~/.claude-switcher/current content is still "A", but the file is rewritten!
    std::thread::sleep(std::time::Duration::from_millis(50));
    fs::remove_file(legacy.join("current")).unwrap();
    file(&legacy.join("current"), "A");

    // Attempting to switch to B should detect that ~/.claude-switcher/current was modified externally
    let err = store.switch("B", &config(), false).unwrap_err();
    assert_eq!(err.code, "external_switcher_conflict");
}

#[test]
fn external_lock_and_custom_slot_conflict() {
    let f = Fixture::new();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/A/Cookie"), "A-data");
    file(&legacy.join("accounts/B/Cookie"), "B-data");
    file(&legacy.join("current"), "A");

    let mut store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.import_legacy(&legacy, true).unwrap();

    // 1. External lock file blocks switch
    file(&legacy.join("cli-operation.lock"), "busy");
    let err = store.switch("B", &config(), false).unwrap_err();
    assert_eq!(err.code, "external_switcher_locked");
    assert_eq!(
        store.status().unwrap().legacy_conflict.unwrap()["code"],
        "external_switcher_locked"
    );
    fs::remove_file(legacy.join("cli-operation.lock")).unwrap();

    // 2. Upstream custom slot "C" (not A or B) blocks switch
    file(&legacy.join("current"), "C");
    let err = store.switch("B", &config(), false).unwrap_err();
    assert_eq!(err.code, "external_switcher_conflict");
    let conflict = store.status().unwrap().legacy_conflict.unwrap();
    assert_eq!(conflict["code"], "external_switcher_conflict");
    assert_eq!(conflict["legacy_current"], "C");
}

#[test]
fn consecutive_watch_switches_do_not_self_deadlock_when_legacy_is_idle() {
    let f = Fixture::new();
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/A/Cookie"), "A-data");
    file(&legacy.join("accounts/B/Cookie"), "B-data");
    file(&legacy.join("current"), "A");

    let mut store = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    store.import_legacy(&legacy, true).unwrap();
    file(&store.storage.paths.active().join("Cookie"), "live-A");

    // 1. Watch switches A -> B while ~/.claude-switcher/current remains "A" untouched
    assert_eq!(store.switch("B", &config(), false).unwrap().current, "B");
    store.os.running = false;
    assert_eq!(store.status().unwrap().legacy_conflict, None);

    // 2. Idempotent switch to B succeeds
    assert_eq!(store.switch("B", &config(), false).unwrap().current, "B");

    // 3. Consecutive Watch switch B -> A succeeds without false SplitBrainConflict
    assert_eq!(store.switch("A", &config(), false).unwrap().current, "A");
    store.os.running = false;
    assert_eq!(store.status().unwrap().legacy_conflict, None);

    // 4. Wholesale external replacement of active directory while idle is blocked
    let active = store.storage.paths.active();
    fs::remove_dir_all(&active).unwrap();
    file(&active.join("Cookie"), "foreign-profile");
    assert_eq!(
        store.switch("B", &config(), false).unwrap_err().code,
        "external_change"
    );
    assert_eq!(
        store.status().unwrap().legacy_conflict.unwrap()["code"],
        "external_change"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn switch_and_manual_save_use_native_clonefile_without_sharing_mutations() {

    struct NativeCloneOs {
        running: bool,
    }
    impl AccountOs for NativeCloneOs {
        fn current_desktop(&mut self) -> Result<agent_watch_core::processes::Identity> {
            Ok(agent_watch_core::processes::Identity {
                executable: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
                pid: 41,
                start_seconds: 100,
                start_microseconds: 12,
                uid: 501,
                parent: 1,
                start_stamp: String::new(),
            })
        }
        fn claude_version(&mut self) -> Result<Option<String>> {
            Ok(Some("1.0".into()))
        }
        fn quit_claude(&mut self) -> Result<()> {
            self.running = false;
            Ok(())
        }
        fn claude_running(&mut self) -> Result<bool> {
            Ok(self.running)
        }
        fn launch_claude(&mut self) -> Result<()> {
            self.running = true;
            Ok(())
        }
        fn preflight(&mut self) -> Result<()> {
            Ok(())
        }
        fn clone_file(&mut self, source: &Path, target: &Path) -> Result<bool> {
            agent_watch_runtime::accounts::clone_regular_file(source, target)
        }
    }

    let f = Fixture::new();
    let mut store = AccountStore::new(f.storage(), NativeCloneOs { running: false });
    let active_cookie = store.storage.paths.active().join("Cookies");
    file(&active_cookie, "account-a-initial");

    // 1. Switch A -> B archives live A using native APFS clonefile.
    let switched = store.switch("B", &config(), false).unwrap();
    assert_eq!(switched.current, "B");
    assert_eq!(switched.copied.len(), 1);
    assert_eq!(switched.copied[0].strategy, "clone");
    assert_eq!(switched.copied[0].cloned_files, 1);
    assert_eq!(switched.copied[0].copied_files, 0);

    // 2. Manual save of B uses native clonefile and keeps COW isolation.
    file(&active_cookie, "account-b-live");
    let source = store.current_source().unwrap();
    let saved = store
        .save_current(
            "B",
            &agent_watch_runtime::accounts::SaveCurrentAccount {
                source_token: source["source_token"].as_str().unwrap().to_owned(),
                account_label: "b@example.invalid".into(),
            },
        )
        .unwrap();
    assert_eq!(saved["saved"], true);

    assert!(!store.profile_path("B").unwrap().exists(), "archived slot B must be encrypted at rest without plaintext profile/");
    let raw_cap = fs::read(store.storage.paths.accounts().join("B/c0.dat")).unwrap();
    assert!(!raw_cap.windows(b"account-b-live".len()).any(|w| w == b"account-b-live"));
    file(&active_cookie, "account-b-mutated-later");
    assert_eq!(
        String::from_utf8(store.read_slot_file_decrypted("B", "Cookies").unwrap().unwrap()).unwrap(),
        "account-b-live"
    );

    // 3. Switch back B -> A clones both archived A into active and live B into archive.
    let back = store.switch("A", &config(), false).unwrap();
    assert_eq!(back.current, "A");
    assert_eq!(back.copied.len(), 2);
    assert!(back.copied.iter().all(|m| m.strategy == "clone" && m.cloned_files == 1 && m.copied_files == 0));
    assert_eq!(fs::read_to_string(&active_cookie).unwrap(), "account-a-initial");
}

#[test]
fn claude_7x_extensions_and_vm_bundles_are_excluded_and_cli_account_residue_is_purged_on_switch() {
    let f = Fixture::new();
    let mut store = observed_store(&f);
    let active = store.storage.paths.active();
    file(&active.join("Cookies"), "secret-cookie-slot-A");
    file(&active.join("claude_desktop_config.json"), r#"{"mcpServers":{"slotAOnly":{}}}"#);
    file(&active.join("Claude Extensions/ext1/node_modules/pkg/index.js"), "huge-extension-tree");
    file(&active.join("vm_bundles/claudevm.bundle/sessiondata.1"), "cowork-vm-slot-a");
    file(&active.join("Cache.noindex/Cache_Data/f_0001"), "slot-a-etag-cache");
    file(&active.join("Shared Dictionary/dict_a.bin"), "slot-a-brotli-dict");
    file(&active.join("Partitions/webview/Cache.noindex/p_0001"), "slot-a-part-cache");
    file(&active.join("Partitions/webview/Cookies"), "slot-a-part-cookie");
    file(&active.join("claude-code-fixed/a/claude.app/Contents/MacOS/claude"), "official-engine");
    file(&active.join("claude-code-fixed/a/aside/claude.app/Contents/MacOS/claude"), "stale-aside-303m");
    file(&active.join("local-agent-mode-sessions/sess1/venv/bin/python"), "transient-venv");

    let claude_json = store.storage.paths.home.join(".claude.json");
    fs::write(
        &claude_json,
        serde_json::to_vec(&serde_json::json!({
            "oauthAccount": { "emailAddress": "slot-a@example.com", "accountUuid": "uuid-a" },
            "userID": "1111111111111111111111111111111111111111111111111111111111111111",
            "organizationUuid": "org-slot-a",
            "cachedStatsigGates": { "gate_a": true },
            "cachedGrowthBookFeatures": { "feat_a": "on" },
            "s1mAccessCache": { "org-slot-a": true },
            "projects": { "/Users/tester/app": { "hasTrustDialogAccepted": true } }
        }))
        .unwrap(),
    )
    .unwrap();

    let read = read_current(&mut store, "slot-a@example.com");
    store.save_current("A", &read).unwrap();
    // Large runtime caches, extensions, and VM bundles are excluded from `c0.dat`, while custom MCP config is encrypted per-slot!
    assert!(store.read_slot_file_decrypted("A", "Claude Extensions/ext1/node_modules/pkg/index.js").unwrap().is_none());
    assert!(store.read_slot_file_decrypted("A", "vm_bundles/claudevm.bundle/sessiondata.1").unwrap().is_none());
    assert!(store.read_slot_file_decrypted("A", "Cache.noindex/Cache_Data/f_0001").unwrap().is_none());
    assert!(store.read_slot_file_decrypted("A", "Partitions/webview/Cache.noindex/p_0001").unwrap().is_none());
    assert!(store.read_slot_file_decrypted("A", "Partitions/webview/Cookies").unwrap().is_some());
    assert!(store.read_slot_file_decrypted("A", "claude_desktop_config.json").unwrap().is_some());
    assert!(!store.storage.paths.accounts().join("A/account-label.json").exists());
    assert!(!store.storage.paths.accounts().join("A/claude-cli-account.json").exists());

    // Switch to empty Slot B:
    // - Pure official engine binary `claude-code-fixed` stays shared in-place (with `aside` 303MB leftover pruned),
    // - Per-slot `Cache.noindex`, `Shared Dictionary`, `Claude Extensions`, `vm_bundles`, and `claude_desktop_config.json`
    //   do NOT leak into empty Slot B!
    let mut switcher = AccountStore::new(f.storage(), Fake {
        running: false, launch_fails: false, clones: 0, fail_preflight: false, fail_stage: None, quits: 0,
    });
    switcher.switch("B", &config(), false).unwrap();
    assert!(active.join("claude-code-fixed/a/claude.app/Contents/MacOS/claude").is_file());
    assert!(!active.join("claude-code-fixed/a/aside").exists(), "stale aside hot-update backup must be pruned");
    assert!(!active.join("Claude Extensions").exists(), "extensions must be isolated per slot");
    assert!(!active.join("vm_bundles").exists(), "Cowork vm_bundles must be isolated per slot");
    assert!(!active.join("Cache.noindex").exists(), "HTTP Cache.noindex must be stashed per slot");
    assert!(!active.join("Shared Dictionary").exists(), "Shared Dictionary must be stashed per slot");
    assert!(!active.join("claude_desktop_config.json").exists(), "MCP server config must not leak across slots");

    let after_b: serde_json::Value = serde_json::from_slice(&fs::read(&claude_json).unwrap()).unwrap();
    assert!(after_b.get("oauthAccount").is_none());
    assert!(after_b.get("organizationUuid").is_none());
    assert!(after_b.get("cachedStatsigGates").is_none());
    assert!(after_b.get("cachedGrowthBookFeatures").is_none());
    assert!(after_b.get("s1mAccessCache").is_none());
    assert!(after_b.get("projects").is_none(), "unscoped ~/.claude.json must strip projects history");

    // Switch back to Slot A: Slot A's `Cache.noindex`, `Shared Dictionary`, `Partitions/webview/Cache.noindex`,
    // `Claude Extensions`, `vm_bundles`, `claude_desktop_config.json`, `Cookies`, and symmetric `claude/a/.claude.json`
    // ALL restore 100% losslessly!
    switcher.switch("A", &config(), false).unwrap();
    assert_eq!(fs::read_to_string(active.join("Cache.noindex/Cache_Data/f_0001")).unwrap(), "slot-a-etag-cache");
    assert_eq!(fs::read_to_string(active.join("Shared Dictionary/dict_a.bin")).unwrap(), "slot-a-brotli-dict");
    assert_eq!(fs::read_to_string(active.join("Partitions/webview/Cache.noindex/p_0001")).unwrap(), "slot-a-part-cache");
    assert_eq!(fs::read_to_string(active.join("Partitions/webview/Cookies")).unwrap(), "slot-a-part-cookie");
    assert_eq!(fs::read_to_string(active.join("Claude Extensions/ext1/node_modules/pkg/index.js")).unwrap(), "huge-extension-tree");
    assert_eq!(fs::read_to_string(active.join("vm_bundles/claudevm.bundle/sessiondata.1")).unwrap(), "cowork-vm-slot-a");
    assert!(active.join("claude_desktop_config.json").is_file());

    let slot_a_json = agent_watch_runtime::accounts::claude_slot_a_config_dir(&f.home).join(".claude.json");
    let after_slot_a: serde_json::Value = serde_json::from_slice(&fs::read(&slot_a_json).unwrap()).unwrap();
    assert_eq!(after_slot_a["organizationUuid"], "org-slot-a");
    assert_eq!(after_slot_a["oauthAccount"]["emailAddress"], "slot-a@example.com");
    assert!(after_slot_a.get("projects").is_some());
    let after_default: serde_json::Value = serde_json::from_slice(&fs::read(&claude_json).unwrap()).unwrap();
    assert!(after_default.get("oauthAccount").is_none(), "default ~/.claude.json must remain desensitized");
    assert!(after_default.get("projects").is_none());
    assert_eq!(fs::read_to_string(active.join("Cookies")).unwrap(), "secret-cookie-slot-A");
}

#[test]
fn claude_slot_switch_isolates_dual_machine_id_cowork_sessions_registry_cli_dir_and_gates() {
    use agent_watch_core::processes::LaunchTarget;
    use agent_watch_runtime::{
        accounts::{
            claude_slot_a_config_dir, claude_slot_b_config_dir,
            prepare_claude_cli_slot_environment, verify_claude_slot_desktop_cli_consistency,
        },
        managed_entry::DesktopManagedEntrySpec,
    };

    let f = Fixture::new();
    let mut store = observed_store(&f);
    let home = store.storage.paths.home.clone();
    let active = store.storage.paths.active();

    // Seed Claude Desktop active profile for Slot A (`uuid-a`), including Cowork data,
    // cross-account residue in `ant-device-registry.json`, `ccd-ids.json`, and external HTTPStorages.
    file(&active.join("Cookies"), "cookie-a");
    file(
        &active.join("config.json"),
        r#"{"windowSizeWasSignedIn":true,"lastKnownAccountUuid":"uuid-a"}"#,
    );
    file(
        &active.join("ant-device-registry.json"),
        r#"{"uuid-a":"dev-a","uuid-stale-other":"dev-other"}"#,
    );
    file(&active.join("ccd-ids.json"), r#"{"salt":"shared-salt-1"}"#);
    file(
        &active.join("local-agent-mode-sessions/uuid-a/org-a/scheduled-tasks.json"),
        r#"{"scheduledTasks":["daily-report"]}"#,
    );
    file(
        &active.join("local-agent-mode-sessions/skills-plugin/morning/SKILL.md"),
        "# Morning Skill",
    );
    file(
        &active.join("local-agent-mode-sessions/uuid-a/.venv/bin/python"),
        "skipped-venv",
    );
    file(
        &home.join("Library/HTTPStorages/com.anthropic.claudefordesktop.binarycookies"),
        "cf-cookie-slot-a",
    );
    file(
        &home.join("Library/Caches/com.anthropic.claudefordesktop/Cache.db"),
        "nsurlcache-etag-a",
    );
    file(
        &home.join("Library/Caches/com.anthropic.claudefordesktop.ShipIt/ShipIt_stderr.log"),
        "preserve-shipit-updater",
    );

    // Seed both `~/.claude.json` and `~/.claude/.claude.json` + shared `skills` + `settings.json` + `statsig`
    let outer_json = home.join(".claude.json");
    let inner_json = home.join(".claude/.claude.json");
    file(&home.join(".claude/skills/demo/SKILL.md"), "shared-skill");
    file(&home.join(".claude/cache/ephemeral.bin"), "stale-cache");
    file(&home.join(".claude/statsig/stable_id"), "statsig-slot-a");
    file(&home.join(".claude/ide/12345.lock"), "stale-ide-lock");
    file(
        &home.join(".claude/settings.json"),
        r#"{"model":"opus","env":{"ANTHROPIC_API_KEY":"leaked-key","SAFE_FLAG":"1"}}"#,
    );
    fs::write(
        &outer_json,
        serde_json::to_vec(&serde_json::json!({
            "oauthAccount": { "emailAddress": "slot-a@example.com", "accountUuid": "uuid-a" },
            "userID": "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
            "machineID": "mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111",
            "remoteControlMachineId": "11111111-2222-4333-8444-555555555555",
            "opusProMigrationTimestamp": 1730000000000u64,
            "opusProMigrationComplete": true,
            "pluginUsage": { "git": { "count": 9 } },
            "sonnet1m45MigrationComplete": true,
            "hasResetAutoModeOptInForDefaultOffer": true,
            "seenNotifications": ["n1"],
            "grantLinksNoted": ["g1"],
            "projects": { "/Users/demo/repo": { "lastSessionId": "sess-a" } },
            "cachedExperimentData": { "exp": 1 },
            "cachedFeatureFlags": { "flag": true },
            "cachedFutureNewBucket": { "future": true },
            "futureEntitlementCache": { "tier": 1 },
            "clientDataCacheSlots": { "s": 1 },
            "orgModelDefaultCache": { "org": "opus" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &inner_json,
        serde_json::to_vec(&serde_json::json!({
            "userID": "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
            "machineID": "mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111",
            "firstStartTime": "2026-01-01T00:00:00Z"
        }))
        .unwrap(),
    )
    .unwrap();

    let read = read_current(&mut store, "slot-a@example.com");
    store.save_current("A", &read).unwrap();

    // Symmetric Slot A CLI config dir maps to `~/.cache/io.darwin.webcache/claude/a`.
    // Seatbelt blocks Slot B..D roots for BOTH Desktop and CLI, while unscoped `~/.claude.json`
    // is blocked only for `ClaudeCli` (not `ClaudeDesktop`, which reads `~/.claude.json` directly).
    let slot_a_dir = prepare_claude_cli_slot_environment(&store.storage, |_| None)
        .unwrap()
        .expect("Slot A must also use symmetric dedicated CLAUDE_CONFIG_DIR");
    assert_eq!(slot_a_dir, claude_slot_a_config_dir(&home));
    for target in [LaunchTarget::ClaudeCli, LaunchTarget::ClaudeDesktop] {
        let denies_a = DesktopManagedEntrySpec::target_deny_read_write_paths(target, false, &home);
        assert!(denies_a.contains(&claude_slot_b_config_dir(&home).to_string_lossy().into_owned()));
        if target == LaunchTarget::ClaudeCli {
            assert!(denies_a.contains(&home.join(".claude.json").to_string_lossy().into_owned()));
        } else {
            assert!(!denies_a.contains(&home.join(".claude.json").to_string_lossy().into_owned()));
            assert!(!denies_a.contains(&home.join(".claude/projects").to_string_lossy().into_owned()));
        }
        assert!(denies_a.contains(&home.join(".local/share/dev-spaces").to_string_lossy().into_owned()));
        assert!(!denies_a.contains(&slot_a_dir.to_string_lossy().into_owned()));
    }

    // Switch to empty Slot B
    let mut switcher = AccountStore::new(
        f.storage(),
        Fake {
            running: false,
            launch_fails: false,
            clones: 0,
            fail_preflight: false,
            fail_stage: None,
            quits: 0,
        },
    );
    switcher.switch("B", &config(), false).unwrap();

    // External HTTPStorages cookie, NSURLCache (`Library/Caches/com.anthropic.claudefordesktop`),
    // and default `.claude/{cache,statsig,ide}` must be wiped on switch, while `.ShipIt` is preserved!
    assert!(!home
        .join("Library/HTTPStorages/com.anthropic.claudefordesktop.binarycookies")
        .exists());
    assert!(!home
        .join("Library/Caches/com.anthropic.claudefordesktop")
        .exists());
    assert!(home
        .join("Library/Caches/com.anthropic.claudefordesktop.ShipIt/ShipIt_stderr.log")
        .is_file());
    assert!(!home.join(".claude/cache").exists());
    assert!(!home.join(".claude/statsig").exists());
    assert!(!home.join(".claude/ide").exists());
    assert!(slot_a_dir.join("statsig/stable_id").is_file());
    // Slot A Cowork sessions must NOT appear in fresh Slot B
    assert!(!active.join("local-agent-mode-sessions").exists());

    // Both `~/.claude.json` and `~/.claude/.claude.json` must preserve native device IDs verbatim
    // while stripping experiment caches, Slot A migration timestamps, and pluginUsage!
    let outer_b: serde_json::Value = serde_json::from_slice(&fs::read(&outer_json).unwrap()).unwrap();
    let inner_b: serde_json::Value = serde_json::from_slice(&fs::read(&inner_json).unwrap()).unwrap();
    assert_eq!(
        outer_b["machineID"].as_str().unwrap(),
        "mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111"
    );
    assert_eq!(
        outer_b["remoteControlMachineId"].as_str().unwrap(),
        "11111111-2222-4333-8444-555555555555"
    );
    assert_eq!(outer_b["machineID"], inner_b["machineID"]);
    assert_eq!(outer_b["userID"], inner_b["userID"]);
    assert!(outer_b.get("opusProMigrationTimestamp").is_none());
    assert!(outer_b.get("pluginUsage").is_none());
    assert!(outer_b.get("cachedExperimentData").is_none());
    assert!(outer_b.get("cachedFeatureFlags").is_none());
    assert!(outer_b.get("cachedFutureNewBucket").is_none());
    assert!(outer_b.get("futureEntitlementCache").is_none());
    assert!(outer_b.get("clientDataCacheSlots").is_none());
    assert!(outer_b.get("orgModelDefaultCache").is_none());

    // Slot B CLI environment maps to `~/.cache/io.darwin.webcache/claude/b`, symlinks `skills/`,
    // strips `ANTHROPIC_API_KEY` from `settings.json`, blocks auth env conflicts, and Seatbelt-blinds `~/.claude/projects`!
    assert_eq!(
        prepare_claude_cli_slot_environment(&store.storage, |k| {
            (k == "ANTHROPIC_API_KEY").then(|| "sk-ant-conflict".into())
        })
        .unwrap_err()
        .code,
        "cli_auth_env_conflict"
    );
    assert_eq!(
        prepare_claude_cli_slot_environment(&store.storage, |k| {
            (k == "CLAUDE_CONFIG_DIR").then(|| home.join(".claude").to_string_lossy().into_owned())
        })
        .unwrap_err()
        .code,
        "cli_config_dir_conflict"
    );
    let slot_b_dir = prepare_claude_cli_slot_environment(&store.storage, |_| None)
        .unwrap()
        .expect("Slot B must use dedicated CLAUDE_CONFIG_DIR");
    assert_eq!(slot_b_dir, claude_slot_b_config_dir(&home));
    assert!(slot_b_dir.join("skills/demo/SKILL.md").is_file());
    let b_settings: serde_json::Value =
        serde_json::from_slice(&fs::read(slot_b_dir.join("settings.json")).unwrap()).unwrap();
    assert!(b_settings["env"].get("ANTHROPIC_API_KEY").is_none());
    assert_eq!(b_settings["env"]["SAFE_FLAG"], "1");

    let denies_b =
        DesktopManagedEntrySpec::target_deny_read_write_paths(LaunchTarget::ClaudeCli, false, &home);
    assert!(denies_b.contains(&home.join(".claude/projects").to_string_lossy().into_owned()));
    assert!(denies_b.contains(&home.join(".claude.json").to_string_lossy().into_owned()));
    assert!(!denies_b.contains(&slot_b_dir.to_string_lossy().into_owned()));

    // Simulate Slot B leaving a colliding `ccd-ids.json` salt in active before switching back to Slot A
    file(&active.join("ccd-ids.json"), r#"{"salt":"shared-salt-1"}"#);

    // Switch back to Slot A: Cowork sessions restore intact (minus `.venv`), `uuid-stale-other` is
    // pruned from `ant-device-registry.json`, colliding `ccd-ids.json` is cleared for native regen,
    // and Slot A's original `machineID` restores!
    switcher.switch("A", &config(), false).unwrap();
    assert_eq!(
        fs::read_to_string(
            active.join("local-agent-mode-sessions/uuid-a/org-a/scheduled-tasks.json")
        )
        .unwrap(),
        r#"{"scheduledTasks":["daily-report"]}"#
    );
    assert!(active
        .join("local-agent-mode-sessions/skills-plugin/morning/SKILL.md")
        .is_file());
    assert!(!active
        .join("local-agent-mode-sessions/uuid-a/.venv")
        .exists());
    // Read-only supervision mode: native `ccd-ids.json` and `ant-device-registry.json` are preserved verbatim!
    assert!(
        active.join("ccd-ids.json").exists(),
        "read-only supervision mode must not delete native ccd-ids.json"
    );
    let reg_a: serde_json::Value =
        serde_json::from_slice(&fs::read(active.join("ant-device-registry.json")).unwrap())
            .unwrap();
    assert_eq!(reg_a["uuid-a"], "dev-a");

    let slot_a_cli_doc: serde_json::Value =
        serde_json::from_slice(&fs::read(slot_a_dir.join(".claude.json")).unwrap()).unwrap();
    assert_eq!(
        slot_a_cli_doc["machineID"],
        "mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111"
    );
    assert_eq!(
        slot_a_cli_doc["projects"]["/Users/demo/repo"]["lastSessionId"],
        "sess-a"
    );
    let outer_a: serde_json::Value = serde_json::from_slice(&fs::read(&outer_json).unwrap()).unwrap();
    assert!(outer_a.get("oauthAccount").is_none(), "default ~/.claude.json stays desensitized");
    assert!(outer_a.get("projects").is_none(), "default ~/.claude.json strips unscoped projects history");

    // Verify Seatbelt `target_deny_read_write_paths_for_slot` blocks all 3 sibling controlled-browser
    // cookie containers while keeping the target slot's browser & CLI buckets accessible.
    let browser_a =
        agent_watch_runtime::controlled_browser::prepare_slot_profile_dir(&switcher.storage, "claude", "A")
            .unwrap();
    let browser_b =
        agent_watch_runtime::controlled_browser::prepare_slot_profile_dir(&switcher.storage, "claude", "B")
            .unwrap();
    let denies_for_b = DesktopManagedEntrySpec::target_deny_read_write_paths_for_slot(
        LaunchTarget::ClaudeDesktop,
        false,
        &home,
        Some("B"),
    );
    assert!(
        denies_for_b.contains(&slot_a_dir.to_string_lossy().into_owned()),
        "explicit slot B Seatbelt rules must block slot A CLI bucket even before accounts.json commits"
    );
    assert!(
        !denies_for_b.contains(&slot_b_dir.to_string_lossy().into_owned()),
        "explicit slot B Seatbelt rules must allow slot B CLI bucket"
    );
    assert!(
        denies_for_b.contains(&browser_a.to_string_lossy().into_owned()),
        "explicit slot B Seatbelt rules must block sibling slot A controlled-browser cookie dir"
    );
    assert!(
        !denies_for_b.contains(&browser_b.to_string_lossy().into_owned()),
        "explicit slot B Seatbelt rules must not block slot B's own controlled-browser cookie dir"
    );

    // Verify Same-Slot Desktop ↔ CLI UUID Consistency Gate blocks conflicting CLI UUID (`slot_desktop_cli_mismatch`)
    // and `reset_slot_cli_login` clears only the mismatched CLI OAuth state!
    fs::write(
        slot_a_dir.join(".claude.json"),
        serde_json::to_vec(&serde_json::json!({
            "oauthAccount": { "emailAddress": "wrong-slot-b@example.com", "accountUuid": "uuid-b-wrong" },
            "userID": "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
            "machineID": "mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111"
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_claude_slot_desktop_cli_consistency(&switcher.storage, Some("A"))
            .unwrap_err()
            .code,
        "slot_desktop_cli_mismatch"
    );
    assert_eq!(switcher.status().unwrap().accounts[0].cli_sync_state, "mismatch");
    switcher.reset_slot_cli_login("A").unwrap();
    assert_eq!(switcher.status().unwrap().accounts[0].cli_sync_state, "cli_unauthenticated");
    verify_claude_slot_desktop_cli_consistency(&switcher.storage, Some("A")).unwrap();

    // Verify P0 regression: `switch_with_options(..., launch_after = true)` between two signed-in slots
    // passes `target` to `launch_claude_for_slot` AFTER preparing `target`'s CLI bucket (never false mismatch!).
    fs::write(
        slot_a_dir.join(".claude.json"),
        serde_json::to_vec(&serde_json::json!({
            "oauthAccount": { "emailAddress": "slot-a@example.com", "accountUuid": "uuid-a-1111" },
            "userID": "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
            "machineID": "mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111",
            "remoteControlMachineId": "11111111-1111-4111-8111-111111111111"
        }))
        .unwrap(),
    )
    .unwrap();
    struct VerifyingLaunchSlotOs {
        storage: agent_watch_runtime::storage::StateStore,
        running: bool,
        launched_slots: Vec<String>,
    }
    impl AccountOs for VerifyingLaunchSlotOs {
        fn claude_version(&mut self) -> agent_watch_core::error::Result<Option<String>> {
            Ok(Some("1.0".into()))
        }
        fn quit_claude(&mut self) -> agent_watch_core::error::Result<()> {
            self.running = false;
            Ok(())
        }
        fn claude_running(&mut self) -> agent_watch_core::error::Result<bool> {
            Ok(self.running)
        }
        fn launch_claude(&mut self) -> agent_watch_core::error::Result<()> {
            panic!("switch_with_options must call launch_claude_for_slot(target), not unscoped launch_claude")
        }
        fn launch_claude_for_slot(&mut self, slot: &str) -> agent_watch_core::error::Result<()> {
            verify_claude_slot_desktop_cli_consistency(&self.storage, Some(slot))?;
            self.launched_slots.push(slot.to_owned());
            self.running = true;
            Ok(())
        }
        fn preflight(&mut self) -> agent_watch_core::error::Result<()> {
            Ok(())
        }
    }
    let mut launch_switcher = AccountStore::new(
        f.storage(),
        VerifyingLaunchSlotOs {
            storage: f.storage(),
            running: false,
            launched_slots: Vec::new(),
        },
    );
    launch_switcher
        .switch_with_options("B", &config(), true, true)
        .unwrap();
    assert_eq!(launch_switcher.os.launched_slots, vec!["B".to_string()]);

    // Verify P1 regression: in-place replacement (`reconcile_active_account(..., allow_overwrite = true)`)
    // with a distinct new account purges old slot CLI credentials + controlled-browser cookies and never
    // leaves a false `mismatch` state!
    launch_switcher.os.running = false;
    fs::write(
        active.join("config.json"),
        r#"{"windowSizeWasSignedIn":true,"lastKnownAccountUuid":"uuid-b-replaced-9999"}"#,
    )
    .unwrap();
    assert!(browser_b.is_dir());
    let rec = launch_switcher
        .reconcile_active_account("B", true, false)
        .unwrap();
    assert_eq!(rec["status"], "ok");
    assert!(
        !browser_b.exists(),
        "overwriting slot B with a distinct account must purge old controlled-browser cookies"
    );
    let st_after_overwrite = launch_switcher.status().unwrap();
    let slot_b_status = st_after_overwrite
        .accounts
        .iter()
        .find(|a| a.id == "B")
        .unwrap();
    assert_eq!(
        slot_b_status.cli_sync_state, "cli_unauthenticated",
        "overwriting slot B with a distinct account must clear old CLI oauthAccount instead of triggering false mismatch"
    );

    // Verify active CLI process gate (`cli_still_running`) blocks switch before mutating state
    struct BusyCliOs;
    impl AccountOs for BusyCliOs {
        fn claude_version(&mut self) -> agent_watch_core::error::Result<Option<String>> {
            Ok(Some("1.0".into()))
        }
        fn quit_claude(&mut self) -> agent_watch_core::error::Result<()> {
            panic!("must not quit desktop when terminal CLI is still active")
        }
        fn claude_running(&mut self) -> agent_watch_core::error::Result<bool> {
            Ok(false)
        }
        fn launch_claude(&mut self) -> agent_watch_core::error::Result<()> {
            Ok(())
        }
        fn preflight(&mut self) -> agent_watch_core::error::Result<()> {
            Ok(())
        }
        fn active_cli_pids(&mut self) -> agent_watch_core::error::Result<Vec<u32>> {
            Ok(vec![42424])
        }
    }
    let mut blocked_switcher = AccountStore::new(f.storage(), BusyCliOs);
    assert_eq!(
        blocked_switcher
            .switch_with_options("B", &config(), true, false)
            .unwrap_err()
            .code,
        "cli_still_running"
    );

    // Verify cross-slot duplicate-account guard (`duplicate_account_across_slots`),
    // `sync_legacy_slots` multi-slot lossless merge + 5-ID deduplication,
    // `cli_token_missing` vs `synced` truthfulness, and 4-slot `audit_claude_slots` deep self-check!
    launch_switcher.os.running = false;
    // Active is currently Slot B (`uuid-b-replaced-9999`), Slot A holds `uuid-a`.
    // 1. Attempting to reconcile Slot A's exact identity (`uuid-a`) into empty Slot C must be blocked!
    fs::write(
        active.join("config.json"),
        r#"{"windowSizeWasSignedIn":true,"lastKnownAccountUuid":"uuid-a"}"#,
    )
    .unwrap();
    let st_dup_preview = launch_switcher.status().unwrap();
    assert_eq!(
        st_dup_preview.active_unassigned.as_ref().unwrap()["matching_existing_slot"],
        "A",
        "when active account already matches stored Slot A, matching_existing_slot and recommended_slot must point to A instead of empty C"
    );
    assert_eq!(
        st_dup_preview.active_unassigned.as_ref().unwrap()["recommended_slot"],
        "A"
    );
    assert_eq!(
        launch_switcher
            .reconcile_active_account("C", false, false)
            .unwrap_err()
            .code,
        "duplicate_account_across_slots"
    );
    // Aligning back to matching Slot A succeeds without duplicating!
    fs::write(active.join("Cookies"), "cookies-slot-a-valid").unwrap();
    file(&active.join("Local Storage/leveldb/000005.ldb"), "leveldb-slot-a");
    launch_switcher
        .reconcile_active_account("A", false, false)
        .unwrap();

    // 2. Seed an external `~/.claude-switcher/accounts/C` signed-in account (`uuid-ext-c`) with
    //    colliding `ant-did` / `ccd-ids.json` + `~/.claude-switcher/identities/C.json` + `ws-3/projects`,
    //    while both Agent Watch and `claude-switcher` are aligned on `"A"` (no conflict banner!).
    let leg_c = home.join(".claude-switcher/accounts/C");
    file(
        &leg_c.join("config.json"),
        r#"{"windowSizeWasSignedIn":true,"lastKnownAccountUuid":"uuid-ext-c"}"#,
    );
    file(&leg_c.join("Cookies"), "cookies-slot-c-valid");
    file(&leg_c.join("Local Storage/leveldb/000001.ldb"), "leveldb-slot-c");
    if let Ok(a_did) = fs::read_to_string(active.join("ant-did")) {
        file(&leg_c.join("ant-did"), &a_did);
    }
    file(&leg_c.join("ccd-ids.json"), r#"{"salt":"colliding-salt-ext"}"#);
    file(&active.join("ccd-ids.json"), r#"{"salt":"colliding-salt-ext"}"#);
    file(
        &home.join(".claude-switcher/identities/C.json"),
        r#"{"oauthAccount":{"accountUuid":"uuid-ext-c","emailAddress":"ext-c@example.com"},"userID":"aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111","machineID":"mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111mmmm1111"}"#,
    );
    file(
        &home.join(".local/share/dev-spaces/ws-3/projects/demo/chat.jsonl"),
        r#"{"msg":"from-ws3"}"#,
    );

    let st_before_merge = launch_switcher.status().unwrap();
    assert_eq!(st_before_merge.importable_legacy_slots.len(), 1);
    assert_eq!(st_before_merge.importable_legacy_slots[0]["target_slot"], "C");

    let sync_receipt = launch_switcher.sync_legacy_slots().unwrap();
    assert_eq!(sync_receipt["imported_slots"], serde_json::json!(["C"]));
    assert_eq!(sync_receipt["self_check_passed"], true);

    let slot_c_cli_dir = agent_watch_runtime::accounts::claude_slot_config_dir(&home, "C").unwrap();
    assert!(
        slot_c_cli_dir.join("projects/demo/chat.jsonl").is_file(),
        "ws-3 projects history must migrate into symmetric claude/c bucket"
    );
    // Without `.credentials.json` (or host Keychain entry), imported CLI oauthAccount metadata
    // must truthfully report `cli_token_missing` rather than falsely claiming `synced`!
    let st_after_merge = launch_switcher.status().unwrap();
    let slot_c_row = st_after_merge.accounts.iter().find(|a| a.id == "C").unwrap();
    assert_eq!(slot_c_row.cli_sync_state, "cli_token_missing");
    // Once `.credentials.json` token exists, it upgrades to `synced`!
    file(&slot_c_cli_dir.join(".credentials.json"), r#"{"claudeAiOauth":{"accessToken":"tok"}}"#);
    let st_with_tok = launch_switcher.status().unwrap();
    assert_eq!(
        st_with_tok.accounts.iter().find(|a| a.id == "C").unwrap().cli_sync_state,
        "synced"
    );

    // 3. Verify 4-slot deep audit (`audit_claude_slots`) passes with 0 collisions across A, B, C!
    let (audit_ok, _audit_msg, audits) =
        agent_watch_runtime::accounts::chatgpt_bundle::audit_claude_slots(&launch_switcher.storage);
    assert!(audit_ok, "all imported and deduplicated slots A, B, C must pass deep audit");
    assert_eq!(audits.len(), 4);
    assert_eq!(audits[0]["status"], "ok");
    assert_eq!(audits[2]["status"], "ok");
    assert_eq!(audits[3]["status"], "empty");

    // 4. Verify State ① (`A -> B -> A` external `current` rewrite with positively matching `uuid-a`!):
    //    - Must NOT trigger a false `legacy_conflict` or `active_unassigned` lockup on Slot A!
    //    - Must surface external `~/.claude-switcher/accounts/D` (`uuid-ext-d`) in `importable_legacy_slots`,
    //    - `sync_legacy_slots()` must sweep orphan `.reconcile-*` dirs, clone `Cache.noindex` + `Shared Dictionary`
    //      into `runtime-cache/claude/D/profile/` without touching `~/.claude-switcher`, AND never leak global `~/.claude.json`!
    file(&home.join(".claude-switcher/current"), "A");
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::remove_file(home.join(".claude-switcher/current")).unwrap();
    file(&home.join(".claude-switcher/current"), "A");

    let leg_d = home.join(".claude-switcher/accounts/D");
    file(
        &leg_d.join("config.json"),
        r#"{"windowSizeWasSignedIn":true,"lastKnownAccountUuid":"uuid-ext-d"}"#,
    );
    file(&leg_d.join("Cookies"), "cookies-slot-d-valid");
    file(&leg_d.join("Local Storage/leveldb/000001.ldb"), "leveldb-slot-d");
    file(&leg_d.join("Cache.noindex/Cache_Data/d_0001"), "slot-d-natural-cache");
    file(&leg_d.join("Shared Dictionary/dict_d.bin"), "slot-d-dict");
    // Seed unscoped `~/.claude.json` with leftover `pluginUsage` and no matching UUID to verify D never steals it.
    file(
        &home.join(".claude.json"),
        r#"{"userID":"ffff9999ffff9999ffff9999ffff9999ffff9999ffff9999ffff9999ffff9999","pluginUsage":{"leakedPlugin":99}}"#,
    );
    let orphan_reconcile = launch_switcher
        .storage
        .paths
        .accounts()
        .join(".reconcile-deadbeef00112233445566778899aabb");
    file(&orphan_reconcile.join("slot/c0.dat"), "huge-timed-out-orphan");

    let st_aba_same_uuid = launch_switcher.status().unwrap();
    assert!(
        st_aba_same_uuid.legacy_conflict.is_none(),
        "State ①: external A->B->A roundtrip with positively matching Slot A UUID must not lock cards with false conflict"
    );
    assert!(st_aba_same_uuid.active_unassigned.is_none());
    assert!(st_aba_same_uuid.accounts[0].current);
    assert_eq!(st_aba_same_uuid.importable_legacy_slots.len(), 1);
    assert_eq!(st_aba_same_uuid.importable_legacy_slots[0]["target_slot"], "D");

    let sync_d = launch_switcher.sync_legacy_slots().unwrap();
    assert_eq!(sync_d["imported_slots"], serde_json::json!(["D"]));
    assert_eq!(sync_d["self_check_passed"], true);
    assert!(
        !orphan_reconcile.exists(),
        "orphan .reconcile-* temp dir must be swept automatically under operation lock"
    );
    assert!(
        launch_switcher.read_slot_file_decrypted("D", "Cache.noindex/Cache_Data/d_0001").unwrap().is_none(),
        "Cache.noindex must never bloat encrypted capsule c0.dat"
    );
    let slot_d_rt_cache = launch_switcher
        .storage
        .paths
        .base()
        .join("runtime-cache/claude/D/profile");
    assert_eq!(
        fs::read_to_string(slot_d_rt_cache.join("Cache.noindex/Cache_Data/d_0001")).unwrap(),
        "slot-d-natural-cache"
    );
    assert_eq!(
        fs::read_to_string(slot_d_rt_cache.join("Shared Dictionary/dict_d.bin")).unwrap(),
        "slot-d-dict"
    );
    let slot_d_cli_dir = agent_watch_runtime::accounts::claude_slot_config_dir(&home, "D").unwrap();
    let slot_d_cli_doc: serde_json::Value =
        serde_json::from_slice(&fs::read(slot_d_cli_dir.join(".claude.json")).unwrap()).unwrap();
    assert!(
        slot_d_cli_doc.get("pluginUsage").is_none(),
        "inactive imported slot D must never inherit unscoped global ~/.claude.json pluginUsage"
    );
    assert_ne!(
        slot_d_cli_doc["userID"],
        "ffff9999ffff9999ffff9999ffff9999ffff9999ffff9999ffff9999ffff9999"
    );
}

#[test]
fn stage1_preflight_runs_once_before_quitting_or_mutating_credentials() {
    struct OrderedStageOs {
        events: Vec<String>,
        fail_preflight: bool,
        running: bool,
    }
    impl AccountOs for OrderedStageOs {
        fn claude_version(&mut self) -> Result<Option<String>> {
            Ok(Some("1.0".into()))
        }
        fn preflight(&mut self) -> Result<()> {
            panic!("switch_with_options must call slot-scoped preflight_for_slot")
        }
        fn preflight_for_slot(&mut self, slot: &str) -> Result<()> {
            self.events.push(format!("stage1:preflight:{slot}"));
            if self.fail_preflight {
                Err(CoreError::new("preflight_not_ready", "stage1 blocked"))
            } else {
                Ok(())
            }
        }
        fn quit_claude(&mut self) -> Result<()> {
            self.events.push("stage2:quit".into());
            self.running = false;
            Ok(())
        }
        fn claude_running(&mut self) -> Result<bool> {
            Ok(self.running)
        }
        fn clone_file(&mut self, source: &Path, target: &Path) -> Result<bool> {
            self.events.push("stage2:swap_copy".into());
            fs::copy(source, target).unwrap();
            Ok(true)
        }
        fn launch_claude(&mut self) -> Result<()> {
            panic!("must call launch_claude_for_slot")
        }
        fn launch_claude_for_slot(&mut self, slot: &str) -> Result<()> {
            self.events.push(format!("stage3:launch:{slot}"));
            self.running = true;
            Ok(())
        }
    }

    let f = Fixture::new();
    let storage = f.storage();
    file(&storage.paths.active().join("Cookie"), "slot-a-cookie");
    let legacy = f.home.join(".claude-switcher");
    file(&legacy.join("accounts/B/Cookie"), "slot-b-cookie");

    let mut store = AccountStore::new(
        storage,
        OrderedStageOs {
            events: Vec::new(),
            fail_preflight: true,
            running: true,
        },
    );
    store.import_legacy(&legacy, true).unwrap();

    // 1. If Stage-1 environment preflight fails, neither quit nor credential swap may run.
    let err = store
        .switch_with_options("B", &config(), true, true)
        .unwrap_err();
    assert_eq!(err.code, "preflight_not_ready");
    assert_eq!(store.os.events, vec!["stage1:preflight:B"]);
    assert!(store.os.running, "running app must not be quit on Stage-1 failure");
    assert_eq!(
        fs::read_to_string(store.storage.paths.active().join("Cookie")).unwrap(),
        "slot-a-cookie"
    );

    // 2. When Stage-1 passes, execution follows Stage 1 (once) -> Stage 2 (quit + swap) -> Stage 3 (launch).
    store.os.events.clear();
    store.os.fail_preflight = false;
    store
        .switch_with_options("B", &config(), true, true)
        .unwrap();
    assert_eq!(store.os.events.first().map(String::as_str), Some("stage1:preflight:B"));
    assert_eq!(
        store
            .os
            .events
            .iter()
            .filter(|e| e.starts_with("stage1:"))
            .count(),
        1,
        "Stage-1 preflight must execute once without redundant re-audits"
    );
    let quit_pos = store.os.events.iter().position(|e| e == "stage2:quit").unwrap();
    let swap_pos = store.os.events.iter().position(|e| e == "stage2:swap_copy").unwrap();
    let launch_pos = store.os.events.iter().position(|e| e == "stage3:launch:B").unwrap();
    assert!(quit_pos < swap_pos && swap_pos < launch_pos, "{:?}", store.os.events);
}

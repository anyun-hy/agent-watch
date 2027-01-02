use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
struct Home(PathBuf);
impl Home {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("cw-engine-contract-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&p).unwrap();
        Self(fs::canonicalize(p).unwrap())
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn call(home: &Home, args: &[&str], input: Option<Value>) -> (i32, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-watch-engine"));
    command
        .args(["--home", home.0.to_str().unwrap()])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&input).unwrap())
            .unwrap();
    } else {
        drop(child.stdin.take());
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}
#[test]
fn process_exit_force_requires_matching_explicit_confirmation() {
    let home = Home::new();
    let plan = json!({"schema":1,"force":true,"request_id":uuid::Uuid::new_v4().to_string(),
        "family":"openai","desktop_only":false,"uid":501,"created_at":1.0,"protected":[],"targets":[]});
    let (_, denied) = call(&home, &["process-exit", "apply", "--force"], Some(plan.clone()));
    assert_eq!(denied["code"], "explicit_apply_required");
    let (_, denied) = call(&home, &["process-exit", "apply", "--apply"], Some(plan.clone()));
    assert_eq!(denied["code"], "exit_action_mismatch");
    let mut normal = plan;
    normal["force"] = json!(false);
    let (_, denied) = call(&home, &["process-exit", "apply", "--apply", "--force"], Some(normal));
    assert_eq!(denied["code"], "exit_action_mismatch");
    assert!(!home.0.join("Library").exists(), "rejected requests cannot create runtime state");
}

#[test]
fn event_commands_are_bounded_readonly_or_apply_only_and_keep_sensitive_payloads_out() {
    let home = Home::new();
    let query = json!({"filter":"all","query":"","offset":0});
    let (code, empty) = call(&home, &["event-history"], Some(query.clone()));
    assert_eq!(code, 0);
    assert_eq!(empty["total"], 0);
    assert!(!home.0.join("Library").exists());
    let input = json!({"kind":"dns","source":"ipleak","outcome":"incomplete","reason":"timeout",
        "stage":"dns","elapsed_seconds":2.0});
    let (code, failure) = call(&home, &["event-diagnostic"], Some(input.clone()));
    assert_eq!(code, 4);
    assert_eq!(failure["code"], "explicit_apply_required");
    assert!(!home.0.join("Library").exists());
    let mut unsafe_input = input.clone();
    unsafe_input["message"] = json!("private-token");
    assert_eq!(call(&home, &["event-diagnostic", "--apply"], Some(unsafe_input)).0, 4);
    let (code, saved) = call(&home, &["event-diagnostic", "--apply"], Some(input));
    assert_eq!(code, 0);
    assert_eq!(saved["recorded"], true);
    let (_, result) = call(&home, &["event-history"], Some(query));
    assert_eq!(result["total"], 1);
    assert_eq!(result["events"][0]["severity"], "warning");
    let raw = fs::read_to_string(home.0.join("Library/Application Support/AgentWatch/switcher/diagnostic-events.jsonl")).unwrap();
    assert!(!raw.contains("private-token"));
    assert!(!raw.contains(":null"));
}
#[test]
fn guard_diagnostic_writes_only_bounded_telemetry_and_preserves_live_state() {
    let home = Home::new();
    let base = home
        .0
        .join("Library/Application Support/AgentWatch/switcher");
    fs::create_dir_all(&base).unwrap();
    let protected = ["config.json", "guard-heartbeat.json", "last-audit.json"];
    for name in protected {
        fs::write(base.join(name), b"fixture-protected-data").unwrap();
    }
    let tag_config = home.0.join("fixture-tag/config.yaml");
    fs::create_dir_all(tag_config.parent().unwrap()).unwrap();
    fs::write(&tag_config, b"fixture-tag-settings").unwrap();
    let phase = json!({"decision":"ok","backend_healthy":true,"backend_native":true,
        "backend_reason":"confirmed","enabled":true,"guard_enabled":true,"sampled_at":1000.0,
        "backend_heartbeat_status":"ok","backend_heartbeat_age_seconds":1.0,
        "guard_heartbeat_status":"ok","guard_heartbeat_age_seconds":2.0,"policy_matches":true});
    let mut round =
        json!({"observation_id":uuid::Uuid::new_v4().to_string(),"before":phase,"after":phase});
    round["after"]["decision"] = json!("unknown");
    let (code, error) = call(&home, &["guard-diagnostic"], Some(round.clone()));
    assert_eq!(code, 4);
    assert_eq!(error["code"], "explicit_apply_required");
    let mut unsafe_round = round.clone();
    unsafe_round["after"]["node"] = json!("private-token");
    assert_eq!(
        call(&home, &["guard-diagnostic", "--apply"], Some(unsafe_round)).0,
        4
    );
    assert!(!base.join("diagnostic-events.jsonl").exists());
    let (code, result) = call(&home, &["guard-diagnostic", "--apply"], Some(round));
    assert_eq!(code, 0);
    assert_eq!(result["recorded"], true);
    for name in protected {
        assert_eq!(
            fs::read(base.join(name)).unwrap(),
            b"fixture-protected-data"
        );
    }
    assert_eq!(fs::read(tag_config).unwrap(), b"fixture-tag-settings");
    let (_, history) = call(
        &home,
        &["event-history"],
        Some(json!({"filter":"attention","query":"保护后台","offset":0})),
    );
    assert_eq!(history["total"], 1);
    assert_eq!(history["events"][0]["severity"], "warning");
    let log = fs::read_to_string(base.join("diagnostic-events.jsonl")).unwrap();
    assert!(!log.contains("private-token"));
}
#[test]
fn actual_engine_local_commands_preserve_readonly_and_apply_contracts() {
    let home = Home::new();
    let (code, config) = call(&home, &["config", "show"], None);
    assert_eq!(code, 0);
    assert_eq!(config["enabled"], true);
    assert!(!home.0.join("Library").exists());
    let (code, missing_err) = call(&home, &["account", "status"], None);
    assert_eq!(code, 4);
    assert_eq!(missing_err["code"], "missing_target");
    assert!(!home.0.join("Library").exists());
    let (code, status) = call(&home, &["account", "status", "--product", "claude"], None);
    assert_eq!(code, 0);
    assert_eq!(status["current"], Value::Null);
    assert_eq!(status["login_verified"], false);
    assert!(!home.0.join("Library").exists());
    let (code, error) = call(&home, &["config", "set"], Some(json!({"enabled":false})));
    assert_eq!(code, 4);
    assert_eq!(error["code"], "explicit_apply_required");
    assert!(!home.0.join("Library").exists());
    let (code, saved) = call(
        &home,
        &["config", "set", "--apply"],
        Some(json!({"enabled":false})),
    );
    assert_eq!(code, 0);
    assert_eq!(saved["config"]["enabled"], false);
    let (code, enabled) = call(&home, &["config", "enabled"], None);
    assert_eq!(code, 3);
    assert_eq!(enabled["enabled"], false);
}
#[test]
fn actual_engine_rejects_unknown_controls_and_atomically_replaces_regular_exports_while_rejecting_symlinks() {
    let home = Home::new();
    let (code, error) = call(&home, &["launch", "--skip-check"], None);
    assert_eq!(code, 2);
    assert_eq!(error["code"], "invalid_arguments");
    let target = home.0.join("existing.json");
    fs::write(&target, b"old-placeholder").unwrap();
    let _ = call(
        &home,
        &["event-diagnostic", "--apply"],
        Some(json!({
            "kind": "dns",
            "source": "ipleak",
            "outcome": "incomplete",
            "reason": "timeout",
            "stage": "dns",
            "elapsed_seconds": 1.5
        })),
    );
    let (code, ok) = call(&home, &["logs", "--export", target.to_str().unwrap()], None);
    assert_eq!(code, 0, "{ok}");
    assert_eq!(ok["status"], "ok");
    let replaced_raw = fs::read_to_string(&target).unwrap();
    let replaced: Value = serde_json::from_str(&replaced_raw).unwrap();
    assert_eq!(replaced["schema"], 1);
    assert_eq!(replaced["sensitive_fields"], "excluded");
    assert!(replaced["events"].is_array());
    for forbidden in ["access_token", "refresh_token", "sessionKey", "bound_audit_token"] {
        assert!(!replaced_raw.contains(forbidden), "unexpected {forbidden} in logs export");
    }

    let symlink_target = home.0.join("symlink.json");
    std::os::unix::fs::symlink(&target, &symlink_target).unwrap();
    let (code, err) = call(
        &home,
        &["logs", "--export", symlink_target.to_str().unwrap()],
        None,
    );
    assert_eq!(code, 4);
    assert_eq!(err["code"], "unsafe_export_path");

    let (rel_code, rel_err) = call(&home, &["logs", "--export", "relative-export.json"], None);
    assert_eq!(rel_code, 4);
    assert_eq!(rel_err["code"], "unsafe_export_path");
}

#[test]
fn native_mutation_commands_require_apply_before_sampling_or_writing() {
    let home = Home::new();
    for args in [
        vec!["launch"],
        vec!["account", "switch", "A", "--product", "claude"],
        vec!["account", "recover", "--product", "claude"],
        vec!["dns-leak-record"],
        vec!["webrtc-risk-record"],
    ] {
        let (code, error) = call(&home, &args, None);
        assert_eq!(code, 4, "{args:?}");
        assert_eq!(
            error["code"], "explicit_apply_required",
            "{args:?}: {error}"
        );
        assert!(!home.0.join("Library").exists());
    }
    for missing_prod in [
        vec!["account", "status"],
        vec!["account", "switch", "A", "--apply"],
        vec!["account", "recover", "--apply"],
        vec!["account", "import"],
        vec!["account", "prune-cli"],
    ] {
        let (code, error) = call(&home, &missing_prod, None);
        assert_ne!(code, 0, "{missing_prod:?}");
        assert_eq!(error["code"], "missing_target", "{missing_prod:?}: {error}");
        assert!(!home.0.join("Library").exists());
    }
    let (code, preview) = call(&home, &["account", "import", "--product", "claude"], None);
    assert_eq!(code, 0, "{preview}");
    assert_eq!(preview["login_verified"], false);
    assert!(!home.0.join("Library").exists());
    let (code, prune_preview) = call(&home, &["account", "prune-cli", "--product", "claude"], None);
    assert_eq!(code, 0, "{prune_preview}");
    assert_eq!(prune_preview["applied"], false);
    assert_eq!(prune_preview["freed_bytes"], 0);
    assert!(!home.0.join("Library").exists());
}

#[test]
fn updater_without_a_pinned_source_never_downloads_or_creates_runtime_state() {
    let home = Home::new();
    if agent_watch_core::release_source::builtin_release_source().is_some() {
        // When an official built-in release source is embedded, a partial custom
        // override (URL without matching public key) must still fail closed as
        // unavailable without downloading or writing runtime state.
        let base = home.0.join("Library/Application Support/AgentWatch/switcher");
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("config.json"),
            r#"{"update_url":"https://updates.example/manifest.json","update_public_key":""}"#,
        )
        .unwrap();
        let (code, value) = call(&home, &["update"], None);
        assert_eq!(code, 0);
        assert_eq!(value["status"], "unavailable");
    } else {
        let (code, value) = call(&home, &["update"], None);
        assert_eq!(code, 0);
        assert_eq!(value["status"], "unavailable");
        assert!(!home.0.join("Library").exists());
    }
    let clean = Home::new();
    let (code, value) = call(&clean, &["update", "--auto", "--apply"], None);
    assert_eq!(code, 0);
    assert_eq!(value["status"], "disabled");
    assert!(!clean.0.join("Library").exists());
    let (code, value) = call(&clean, &["update", "--recover"], None);
    assert_eq!(code, 4);
    assert_eq!(value["code"], "explicit_apply_required");
}

#[test]
fn gateway_control_subcommands_reject_invalid_transaction_and_disallowed_admin_verbs() {
    let direct = |args: &[&str]| -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_agent-watch-engine"))
            .args(args)
            .output()
            .unwrap();
        let text = if out.stdout.is_empty() { out.stderr } else { out.stdout };
        (
            out.status.code().unwrap_or(1),
            serde_json::from_slice(&text).unwrap(),
        )
    };
    let (code, value) = direct(&["gateway-commit-transaction"]);
    assert_eq!(code, 2);
    assert_eq!(value["code"], "invalid_arguments");
    let (code, value) = direct(&["gateway-commit-transaction", "not-hex-32"]);
    assert_eq!(code, 4);
    assert_eq!(value["code"], "gateway_commit_failed");
    let (code, value) = direct(&["gateway-admin", "uninstall"]);
    assert_eq!(code, 4);
    assert_eq!(value["code"], "gateway_admin_failed");
    let (code, value) = direct(&["gateway-admin", "timezone", "../etc/passwd"]);
    assert_eq!(code, 4);
    assert_eq!(value["code"], "gateway_admin_failed");
}

#[test]
fn application_installer_rejects_missing_or_relative_sources_before_writes() {
    let home = Home::new();
    let (code, value) = call(&home, &["app-install"], None);
    assert_eq!(code, 2);
    assert_eq!(value["code"], "invalid_arguments");
    let (code, value) = call(
        &home,
        &["app-install", "--source", "relative.app", "--apply"],
        None,
    );
    assert_eq!(code, 4);
    assert_eq!(value["code"], "invalid_source");
    assert!(!home.0.join("Library").exists());
}

#[test]
fn retired_baseline_and_bypass_paths_cannot_write_or_authorize_launch() {
    let home = Home::new();
    for args in [
        vec!["baseline", "--apply"],
        vec!["baseline-data"],
        vec!["preflight", "--allow-changes"],
        vec!["launch-desktop", "--apply", "--allow-changes"],
        vec!["dns-check", "--expected-resolvers", "1.1.1.1"],
        vec!["dns-check", "--browser-report", "/tmp/old-report"],
    ] {
        let (code, value) = call(&home, &args, None);
        assert_eq!(code, 2, "{args:?}: {value}");
        assert_eq!(value["grants_launch_permission"], false);
        assert!(!home.0.join("Library").exists());
    }
    let (code, value) = call(&home, &["launch-desktop"], None);
    assert_eq!(code, 4);
    assert_eq!(value["code"], "explicit_apply_required");
    assert!(!home.0.join("Library").exists());
}

#[test]
fn native_check_commands_ignore_old_baselines_and_return_non_authorizing_audits() {
    let home = Home::new();
    let base = home.0.join("Library/Application Support/AgentWatch");
    fs::create_dir_all(base.join("switcher")).unwrap();
    fs::create_dir_all(base.join("state")).unwrap();
    fs::write(
        base.join("switcher/config.json"),
        br#"{"online_enabled":false}"#,
    )
    .unwrap();
    let old = base.join("state/baseline.conf");
    fs::write(&old, b"invalid old baseline\nformat=1\n").unwrap();
    let expected_16_ids = [
        "proxy",
        "tun",
        "egress",
        "ip_history",
        "timezone",
        "locale",
        "location",
        "browser_location",
        "ipv6",
        "dns",
        "stun",
        "guard",
        "routing",
        "language",
        "asn",
        "reachability",
    ];
    for command in ["preflight", "audit"] {
        let (code, value) = call(&home, &[command, "--no-report"], None);
        assert_eq!(
            code,
            if command == "preflight" { 4 } else { 0 },
            "{command}: {value}"
        );
        assert_eq!(value["grants_launch_permission"], false);
        assert_eq!(value["purpose"], "launch_requirements_preview");
        let rows = value["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 16);
        let actual_ids: Vec<&str> = rows.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(actual_ids, expected_16_ids, "{command} row IDs");
        for row in rows {
            assert!(
                matches!(row["state"].as_str(), Some("ok" | "fail" | "warn" | "unknown")),
                "unexpected row state: {row}"
            );
            assert!(row["name"].as_str().is_some_and(|s| !s.is_empty()));
        }
        assert!(value["observation_id"].is_string());
        assert!(value["context_transition"].is_object());
        assert_eq!(fs::read(&old).unwrap(), b"invalid old baseline\nformat=1\n");
    }
    let (gpt_code, gpt_detail) = call(
        &home,
        &["checkdetail", "--target", "chatgpt-desktop", "--no-report"],
        None,
    );
    assert_eq!(gpt_code, 0, "{gpt_detail}");
    let gpt_ids: Vec<&str> = gpt_detail["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let expected_gpt_base = [
        "proxy",
        "tun",
        "egress",
        "ip_history",
        "timezone",
        "locale",
        "location",
        "browser_location",
        "ipv6",
        "dns",
        "stun",
        "guard",
        "routing",
        "asn",
    ];
    assert_eq!(&gpt_ids[..expected_gpt_base.len()], &expected_gpt_base);
    assert!(gpt_ids[expected_gpt_base.len()..]
        .iter()
        .all(|id| matches!(*id, "desktop_compatibility" | "chatgpt_reachability")));
    assert!(!gpt_ids.contains(&"language") && !gpt_ids.contains(&"reachability"));
    assert_eq!(gpt_detail["launch_target"], "chatgpt-desktop");
    assert_eq!(gpt_detail["authorization_scope"], "observation");
    assert_eq!(gpt_detail["grants_launch_permission"], false);
    let (code, environment) = call(&home, &["environment"], None);
    assert_eq!(code, 0, "{environment}");
    let preview = &environment["chatgpt_policy_evaluation"];
    assert_eq!(preview["launch_target"], "chatgpt-desktop");
    assert_eq!(preview["grants_launch_permission"], false);
    for key in ["observation_id", "context_id", "observed_at", "expires_at"] {
        assert_eq!(preview[key], environment[key], "{key}");
    }
    for (command, count) in [("proxy-check", 3), ("dns-check", 1)] {
        let (code, value) = call(&home, &[command], None);
        assert!([0, 3, 4].contains(&code), "{command}: {value}");
        assert_eq!(value["purpose"], "scoped_detection");
        assert_eq!(value["grants_launch_permission"], false);
        assert!(value.get("ready").is_none());
        assert_eq!(value["rows"].as_array().unwrap().len(), count);
        assert!(value["observation_id"].is_string());
        assert_eq!(fs::read(&old).unwrap(), b"invalid old baseline\nformat=1\n");
    }
    assert!(!base.join("switcher/last-audit.json").exists());
    assert!(!base.join("switcher/session-guard.json").exists());
}

#[test]
fn launch_target_is_explicit_and_cannot_bypass_apply_or_use_arbitrary_apps() {
    let home = Home::new();
    for target in ["claude-desktop", "codex-desktop", "chatgpt-desktop"] {
        let (code, value) = call(&home, &["launch", "--target", target], None);
        assert_eq!(code, 4);
        assert_eq!(value["code"], "explicit_apply_required");
    }
    let (code, value) = call(&home, &["launch", "--target", "safari", "--apply"], None);
    assert_eq!(code, 2);
    assert_eq!(value["code"], "invalid_arguments");
    assert!(!home.0.join("Library").exists());
    let (code, value) = call(
        &home,
        &["checkdetail", "--target", "codex-desktop", "--no-report"],
        None,
    );
    assert_eq!(code, 0);
    assert_eq!(value["launch_target"], "codex-desktop");
    assert_eq!(value["grants_launch_permission"], false);
    assert!(!home.0.join("Library").exists());
}

#[test]
fn cli_targets_need_parent_apply_and_cannot_borrow_it_from_opaque_child_args() {
    let home = Home::new();
    for target in ["claude-cli", "codex-cli"] {
        let (code, value) = call(
            &home,
            &[
                "launch",
                "--target",
                target,
                "--",
                "--apply",
                "--home",
                "/not-the-parent-home",
            ],
            None,
        );
        assert_eq!(code, 4);
        assert_eq!(value["code"], "explicit_apply_required");
        assert!(!home.0.join("Library").exists());
        let (code, value) = call(
            &home,
            &["checkdetail", "--target", target, "--no-report"],
            None,
        );
        assert_eq!(code, 0);
        assert_eq!(value["grants_launch_permission"], false);
        assert!(value["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "cli_proxy"));
    }
}

#[test]
fn receipt_diagnostic_command_preserves_run_and_rejects_private_fields() {
    let home = Home::new(); let run = uuid::Uuid::new_v4().to_string();
    let input = json!({"kind":"dns","outcome":"rejected","code":"dns_context_changed","run_id":run});
    assert_eq!(call(&home, &["receipt-diagnostic", "--apply"], Some(input.clone())).0, 0);
    for (kind, code) in [("dns", "busy"), ("dns", "invalid_dns_receipt"), ("webrtc", "webrtc_context_unavailable")] {
        let item = json!({"kind":kind,"outcome":"rejected","code":code,"run_id":run});
        assert_eq!(call(&home, &["receipt-diagnostic", "--apply"], Some(item)).0, 0);
    }
    let accepted = json!({"kind":"dns","outcome":"accepted","code":"none","run_id":run});
    assert_eq!(call(&home, &["receipt-diagnostic", "--apply"], Some(accepted)).0, 0);
    let mut private = input.clone(); private["message"] = json!("private 203.0.113.9");
    assert_ne!(call(&home, &["receipt-diagnostic", "--apply"], Some(private)).0, 0);
    let (_, history) = call(&home, &["event-history"], Some(json!({"filter":"all","query":"","offset":0})));
    assert_eq!(history["total"], 5);
    assert!(history.to_string().contains("回执未接受"));
    assert!(history.to_string().contains("不代表检测通过"));
    assert!(history.to_string().contains("webrtc_context_unavailable"));
    assert!(history.to_string().contains("dns_context_changed"));
    assert!(history.to_string().contains(&run));
    assert!(!history.to_string().contains("203.0.113.9"));
}

#[test]
fn environment_confirm_baseline_initializes_missing_file_clears_ip_history_and_unlocks_same_ip_sessions() {
    let home = Home::new();
    let base = home.0.join("Library/Application Support/AgentWatch");
    fs::create_dir_all(base.join("switcher")).unwrap();
    let confirmed_path = base.join("switcher/confirmed-environment.json");
    let history_path = base.join("switcher/ip-history.json");
    let session_path = base.join("switcher/session-guard.json");
    let openai_session_path = base.join("switcher/session-guard-openai.json");

    // 1. Auto-initializes `confirmed-environment.json` when missing instead of failing with `baseline_missing`!
    let (code, _) = call(&home, &["environment", "--confirm-baseline", "--ip", "1.1.1.1"], None);
    assert_ne!(code, 0);
    let (code, init_val) = call(
        &home,
        &["environment", "--confirm-baseline", "--apply", "--ip", "1.1.1.1"],
        None,
    );
    assert_eq!(code, 0, "{init_val}");
    assert!(confirmed_path.is_file());
    let created: Value = serde_json::from_str(&fs::read_to_string(&confirmed_path).unwrap()).unwrap();
    assert_eq!(created["values"]["ip"], "1.1.1.1");
    assert!(created["policy"].as_str().is_some_and(|s| !s.is_empty()));

    // 2. Seed polluted 2h IP churn history (including an older `1.1.1.1` run at `990.0` BEFORE
    // intermediate `114.114.114.114` / `8.8.4.4` churn, followed by the uninterrupted active
    // `1.1.1.1` run starting at `1020.0`) + locked Claude & OpenAI sessions on `1.1.1.1`.
    // Confirming `1.1.1.1` must scrub all other IPs, preserve `1020.0` as `first_seen` without
    // erroneously crossing `8.8.4.4` back to `990.0` / `1000.0`, and unlock both sessions!
    fs::write(
        &history_path,
        br#"[{"time":990.0,"ip":"1.1.1.1"},{"time":1000.0,"ip":"114.114.114.114"},{"time":1010.0,"ip":"8.8.4.4"},{"time":1020.0,"ip":"1.1.1.1"},{"time":1030.0,"ip":"1.1.1.1"}]"#,
    )
    .unwrap();
    fs::write(
        &session_path,
        br#"{"state":"locked","session_id":"claude-locked","baseline":{"ip":"1.1.1.1","country":"JP","observed_at":1000.0},"reason":{"code":"egress_ip_changed"}}"#,
    )
    .unwrap();
    fs::write(
        &openai_session_path,
        br#"{"state":"locked","session_id":"openai-locked","baseline":{"ip":"1.1.1.1","country":"JP","observed_at":1000.0},"reason":{"code":"egress_ip_changed"}}"#,
    )
    .unwrap();

    let (code, same_ip_val) = call(
        &home,
        &["environment", "--confirm-baseline", "--apply", "--ip", "1.1.1.1"],
        None,
    );
    assert_eq!(code, 0, "{same_ip_val}");
    assert_eq!(same_ip_val["status"], "ok");
    assert_eq!(same_ip_val["confirmed_ip"], "1.1.1.1");

    let cleaned_history: Value =
        serde_json::from_str(&fs::read_to_string(&history_path).unwrap()).unwrap();
    let arr = cleaned_history.as_array().unwrap();
    assert_eq!(arr.len(), 2, "{cleaned_history}");
    assert!(arr.iter().all(|entry| entry["ip"] == "1.1.1.1"));
    assert_eq!(arr[0]["time"], json!(1020.0));
    assert!(arr[1]["time"].as_f64().is_some_and(|t| t > 1030.0));

    for path in [&session_path, &openai_session_path] {
        let s: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(s["state"], "ended");
        assert_eq!(s["baseline"]["ip"], "1.1.1.1");
        assert!(s.get("reason").is_none());
    }

    // Re-confirming the same uninterrupted baseline IP keeps the `1020.0` `first_seen` anchor intact.
    let (code, reconfirm_val) = call(
        &home,
        &["environment", "--confirm-baseline", "--apply", "--ip", "1.1.1.1"],
        None,
    );
    assert_eq!(code, 0, "{reconfirm_val}");
    let reconfirmed_history: Value =
        serde_json::from_str(&fs::read_to_string(&history_path).unwrap()).unwrap();
    let reconfirmed_arr = reconfirmed_history.as_array().unwrap();
    assert_eq!(reconfirmed_arr.len(), 2, "{reconfirmed_history}");
    assert_eq!(reconfirmed_arr[0]["ip"], "1.1.1.1");
    assert_eq!(reconfirmed_arr[0]["time"], json!(1020.0));

    // 3. Cross-IP regression: start from an older `9.9.9.9` baseline (`observed_at: 500.0`,
    // `accepted_at: 500.0`) and `locked` / `ended` sessions on `9.9.9.9` (`observed_at: 500.0`),
    // switch to `1.1.1.1` at `1020.0`, and confirm `1.1.1.1` TWICE in a row. Neither confirmation
    // (nor legacy v4.6.17 state where `observed_at: 500.0` lingered under `1.1.1.1`) may leak
    // `500.0` into `1.1.1.1`'s `first_seen` (`1020.0`).
    fs::write(
        &confirmed_path,
        serde_json::to_vec(&json!({
            "schema": 1,
            "observed_at": 500.0,
            "accepted_at": 500.0,
            "confirmed_at": 500.0,
            "policy": created["policy"],
            "values": { "ip": "9.9.9.9", "country": "JP" },
            "sources": { "ip": "onboarding" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &history_path,
        br#"[{"time":500.0,"ip":"9.9.9.9"},{"time":1020.0,"ip":"1.1.1.1"}]"#,
    )
    .unwrap();
    fs::write(
        &session_path,
        br#"{"state":"locked","session_id":"claude-old-ip","baseline":{"ip":"9.9.9.9","country":"JP","observed_at":500.0},"reason":{"code":"egress_ip_changed"}}"#,
    )
    .unwrap();
    fs::write(
        &openai_session_path,
        br#"{"state":"ended","session_id":"openai-old-ip","baseline":{"ip":"9.9.9.9","country":"JP","observed_at":500.0}}"#,
    )
    .unwrap();

    for round in 1..=2 {
        let (code, val) = call(
            &home,
            &["environment", "--confirm-baseline", "--apply", "--ip", "1.1.1.1"],
            None,
        );
        assert_eq!(code, 0, "round {round}: {val}");
        let hist: Value =
            serde_json::from_str(&fs::read_to_string(&history_path).unwrap()).unwrap();
        let hist_arr = hist.as_array().unwrap();
        assert_eq!(hist_arr.len(), 2, "round {round}: {hist}");
        assert_eq!(hist_arr[0]["ip"], "1.1.1.1");
        assert_eq!(hist_arr[0]["time"], json!(1020.0), "round {round}: {hist}");
    }
    let updated_confirmed: Value =
        serde_json::from_str(&fs::read_to_string(&confirmed_path).unwrap()).unwrap();
    assert!(updated_confirmed.get("accepted_at").is_none());
    assert!(updated_confirmed["observed_at"]
        .as_f64()
        .is_some_and(|t| t > 1020.0));
    for path in [&session_path, &openai_session_path] {
        let s: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(s["baseline"]["ip"], "1.1.1.1");
        assert!(s["baseline"]["observed_at"]
            .as_f64()
            .is_some_and(|t| t > 1020.0));
    }

    // Legacy v4.6.17 upgraded-disk simulation: `confirmed-environment.json` and `ended` session
    // were already rewritten to `1.1.1.1` by v4.6.17 while retaining `observed_at: 500.0`.
    fs::write(
        &confirmed_path,
        serde_json::to_vec(&json!({
            "schema": 1,
            "observed_at": 500.0,
            "accepted_at": 500.0,
            "confirmed_at": 1500.0,
            "policy": created["policy"],
            "values": { "ip": "1.1.1.1", "country": "JP" },
            "sources": { "ip": "主公手动核准新出口基准" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &session_path,
        br#"{"state":"ended","session_id":"claude-v4617","baseline":{"ip":"1.1.1.1","country":"JP","observed_at":500.0}}"#,
    )
    .unwrap();
    fs::write(
        &history_path,
        br#"[{"time":1020.0,"ip":"1.1.1.1"},{"time":1500.0,"ip":"1.1.1.1"}]"#,
    )
    .unwrap();
    let (code, legacy_val) = call(
        &home,
        &["environment", "--confirm-baseline", "--apply", "--ip", "1.1.1.1"],
        None,
    );
    assert_eq!(code, 0, "{legacy_val}");
    let legacy_hist: Value =
        serde_json::from_str(&fs::read_to_string(&history_path).unwrap()).unwrap();
    assert_eq!(legacy_hist[0]["time"], json!(1020.0), "{legacy_hist}");

    // 5. External VPN expectation node sync: when `config.json` has an existing PF kernel
    // `vpn_expectation` pointing to an older node (`JP-03`), confirming baseline on `JP-11`
    // atomically updates both `config.json` and `confirmed-environment.json` `vpn_expectation`.
    let config_path = base.join("switcher/config.json");
    let mut cfg = agent_watch_core::config::Config::default_for_new_install();
    cfg.network_backend = Some(agent_watch_core::channel::NetworkBackendKind::PfKernel);
    cfg.country = "US".into();
    cfg.proxy_mode = "tag".into();
    cfg.proxy_url = "http://127.0.0.1:7890".into();
    cfg.proxy_group = "GLOBAL".into();
    let mut old_exp = agent_watch_core::vpn::VpnExpectation::unconfigured();
    old_exp.configured = true;
    old_exp.proxy_mode = "tag".into();
    old_exp.proxy_url = "http://127.0.0.1:7890".into();
    old_exp.proxy_group = "GLOBAL".into();
    old_exp.running_mode = Some("global".into());
    old_exp.require_tun = Some(true);
    old_exp.expected_node = Some("JP-03".into());
    old_exp.expected_chain = vec!["GLOBAL".into(), "JP-03".into()];
    cfg.vpn_expectation = Some(old_exp);
    fs::write(&config_path, serde_json::to_vec(&cfg.value().unwrap()).unwrap()).unwrap();
    fs::write(
        base.join("switcher/last-environment-detection.json"),
        serde_json::to_vec(&json!({
            "observed_at": 1500.0,
            "egress_reference": { "ip": "1.1.1.1", "country": "JP", "observed_at": 1500.0 },
            "display_facts": { "local": { "tag": { "api": { "selected_node": "JP-11" } } } }
        }))
        .unwrap(),
    )
    .unwrap();

    let (code, sync_val) = call(
        &home,
        &["environment", "--confirm-baseline", "--apply", "--ip", "1.1.1.1"],
        None,
    );
    assert_eq!(code, 0, "{sync_val}");
    let synced_cfg: Value = serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(synced_cfg["country"], "JP");
    assert_eq!(synced_cfg["vpn_expectation"]["expected_node"], "JP-11");
    assert_eq!(synced_cfg["vpn_expectation"]["expected_chain"], json!([]));
    let synced_confirmed: Value =
        serde_json::from_str(&fs::read_to_string(&confirmed_path).unwrap()).unwrap();
    assert_eq!(synced_confirmed["values"]["node"], "JP-11");
    assert_eq!(synced_confirmed["vpn_expectation"]["expected_node"], "JP-11");
}

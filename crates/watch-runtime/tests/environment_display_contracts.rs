use agent_watch_runtime::{
    audit_store::{
        merge_ip_history_preserving_active_anchor, scrub_ip_history_for_confirmed_baseline,
    },
    environment_display::receipt,
    events::{EventFields, EventStore, VpnAuditRecord},
    storage::{Paths, StateStore},
};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
use uuid::Uuid;

const NOW: f64 = 1_700_000_000.0;

fn store() -> (PathBuf, StateStore) {
    let home = std::env::temp_dir().join(format!("cw-environment-display-{}", Uuid::new_v4()));
    fs::create_dir(&home).unwrap();
    let store = StateStore::new(Paths::new(&home).unwrap());
    (home, store)
}

fn row(id: &str, state: &str) -> Value {
    json!({"id":id,"state":state,"detail":format!("{id} detail"),"required":true})
}

fn audit() -> Value {
    json!({
        "observed_at": NOW,
        "expires_at": NOW + 17.0,
        "context_id": "ctx",
        "ready": true,
        "blocked": [],
        "rows": [row("egress", "ok"), row("timezone", "ok"), row("locale", "ok"), row("asn", "ok"), row("guard", "ok"), row("ip_history", "ok")],
        "display_facts": {
            "network": {"service":"Wi-Fi"},
            "local": {"proxy":"ok","tun":"ok","mode":"tag","timezone":"Asia/Tokyo","locale":"ja_JP","date_format":{"state":"available"},"context_transition":{"state":"stable"},"tag":{"entry":{"state":"verified","endpoint":"127.0.0.1:7890"}}},
            "online": {"trace":{"ip":"1.1.1.1","loc":"JP"},"geo":{"ip":"1.1.1.1","country":"JP","timezone":"Asia/Tokyo"},"asn":{"number":2516,"organization":"KDDI","queried_at":NOW - 1.0},"source_times":{"geo":NOW - 2.0,"asn":NOW - 1.0}}
        }
    })
}

fn session() -> Value {
    json!({"state":"idle"})
}

#[test]
fn no_record_reads_cache_but_never_creates_or_rewrites_it() {
    let (home, store) = store();
    let path = store.paths.base().join("environment-valid-samples.json");
    let out = receipt(&store, audit(), session(), false).unwrap();
    assert!(!path.exists());
    assert_eq!(out["rows"][0]["current"], "1.1.1.1 / \u{1F1EF}\u{1F1F5} JP");

    let mut saved = audit();
    let first = receipt(&store, saved.clone(), session(), true).unwrap();
    assert!(path.exists());
    let before = fs::read_to_string(&path).unwrap();
    saved["rows"][0]["state"] = json!("unknown");
    saved["display_facts"]["online"]["query_errors"] =
        json!({"trace":{"source":"fixture","message":"offline"}});
    let cached = receipt(&store, saved, session(), false).unwrap();
    assert_eq!(cached["rows"][0]["state"], "cached");
    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    assert_eq!(first["expires_at"], json!(NOW + 300.0));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn receipt_keeps_same_round_display_window_without_mutating_launch_audit() {
    let (home, store) = store();
    let launch_audit = audit();
    let out = receipt(&store, launch_audit.clone(), session(), false).unwrap();
    assert_eq!(launch_audit["expires_at"], json!(NOW + 17.0));
    assert_eq!(out["observed_at"], json!(NOW));
    assert_eq!(out["expires_at"], json!(NOW + 300.0));
    assert_eq!(out["audit_expires_at"], launch_audit["expires_at"]);
    assert_eq!(out["policy_evaluation"]["observed_at"], json!(NOW));
    assert_eq!(out["policy_evaluation"]["expires_at"], json!(NOW + 300.0));
    assert_eq!(out["policy_evaluation"]["grants_launch_permission"], false);
    // The UI receipt keeps the curated display subset consumed by the mode
    // card and summary strip; the raw local snapshot never crosses IPC.
    assert!(out["display_facts"].is_object());
    assert_eq!(out["display_facts"]["online"]["geo"]["country"], json!("JP"));
    assert_eq!(out["display_facts"]["online"]["geo"]["timezone"], json!("Asia/Tokyo"));
    assert!(out["display_facts"]["local"].get("proxy").is_none());
    assert!(out["display_facts"]["local"].get("timezone").is_none());
    assert!(out["policy_evaluation"].get("display_facts").is_none());
    assert_eq!(out["rows"][0]["current"], "1.1.1.1 / \u{1F1EF}\u{1F1F5} JP");
    let _ = fs::remove_dir_all(home);
}

#[test]
fn every_service_card_reports_the_same_way_for_the_same_measurement() {
    let (home, store) = store();
    let service = |source: &str, code: i64| {
        json!({"source":source,"status":"ok","transport_reached":true,"http_status":code})
    };
    let mut observed = audit();
    // Both services answered: claude.ai with a challenge page, the API with a
    // missing key. Neither is a failure — the probe carries no credentials.
    observed["rows"].as_array_mut().unwrap().push(json!({
        "id":"reachability","state":"ok","required":true,
        "service_responses":{
            "claude":service("https://claude.ai/",403),
            "api":service("https://api.anthropic.com/v1/models",401)
        }
    }));
    observed["rows"].as_array_mut().unwrap().push(json!({
        "id":"chatgpt_reachability","state":"ok","required":false,
        "service_responses":{
            "chatgpt":service("https://chatgpt.com/",403),
            "openai_api":service("https://api.openai.com/v1/models",401)
        }
    }));
    let current = |value: &Value, id: &str| {
        value["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()["current"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    };
    let answered = receipt(&store, observed.clone(), session(), false).unwrap();
    let claude = current(&answered, "reachability");
    let chatgpt = current(&answered, "chatgpt_reachability");
    assert_eq!(claude, "网页：已响应 HTTP 403 · API：已响应 HTTP 401");
    // Same measurement, same sentence: the two cards must not drift apart.
    assert_eq!(claude, chatgpt);

    // One endpoint silent, one answering: the difference is visible, and the
    // wording still matches between the two services.
    let mut silent = observed.clone();
    for row in silent["rows"].as_array_mut().unwrap() {
        for key in ["claude", "chatgpt"] {
            if row["service_responses"][key].is_object() {
                row["service_responses"][key]["status"] = json!("unknown");
                row["service_responses"][key]["transport_reached"] = json!(false);
                row["service_responses"][key]["http_status"] = Value::Null;
                row["service_responses"][key]["error"] = json!("timeout: connect");
            }
        }
    }
    let partial = receipt(&store, silent, session(), false).unwrap();
    let claude = current(&partial, "reachability");
    assert_eq!(claude, "网页：无响应 · API：已响应 HTTP 401");
    assert_eq!(claude, current(&partial, "chatgpt_reachability"));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn initialization_receipt_evidence_uses_current_backend_receipts_not_display_cache() {
    let (home, store) = store();
    let mut observed = audit();
    observed["display_facts"]["online"]["dns"] = json!({
        "state":"unknown", "receipt":{"context_id":"new", "finished_at":NOW-5.0},
        "display_receipt":{"context_id":"old", "finished_at":NOW-20.0}
    });
    observed["display_facts"]["online"]["webrtc"] = json!({
        "state":"ok", "receipt":{"context_id":"new", "sampled_at":NOW-3.0}
    });
    let out = receipt(&store, observed, session(), false).unwrap();
    assert_eq!(out["initialization_receipts"]["dns"]["state"], "unknown");
    assert_eq!(out["initialization_receipts"]["dns"]["context_id"], "new");
    assert_eq!(
        out["initialization_receipts"]["dns"]["sampled_at"],
        json!(NOW - 5.0)
    );
    assert_eq!(out["initialization_receipts"]["webrtc"]["state"], "ok");
    assert_eq!(
        out["initialization_receipts"]["webrtc"]["context_id"],
        "new"
    );
    assert_eq!(
        out["initialization_receipts"]["webrtc"]["sampled_at"],
        json!(NOW - 3.0)
    );
    let _ = fs::remove_dir_all(home);
}

#[test]
fn conflicts_never_fall_back_and_session_baseline_remains_visible() {
    let (home, store) = store();
    receipt(&store, audit(), session(), true).unwrap();
    let mut conflict = audit();
    conflict["rows"][0]["state"] = json!("unknown");
    conflict["display_facts"]["online"]["geo"]["ip"] = json!("8.8.8.8");
    conflict["display_facts"]["online"]["query_errors"] =
        json!({"trace":{"source":"fixture","message":"offline"}});
    let active = json!({"state":"active","baseline":{"ip":"9.9.9.9"}});
    let out = receipt(&store, conflict, active, false).unwrap();
    assert_ne!(out["rows"][0]["state"], "cached");
    let history = out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "ip_history")
        .unwrap();
    assert_eq!(history["state"], "fail");
    assert_eq!(history["reference"], "会话基准 9.9.9.9");
    let _ = fs::remove_dir_all(home);
}

#[test]
fn future_or_non_ok_cache_samples_are_not_valid_display_evidence() {
    let (home, store) = store();
    receipt(&store, audit(), session(), true).unwrap();
    let path = store.paths.base().join("environment-valid-samples.json");
    let mut saved = store.read_json(&path, Value::Null).unwrap();
    saved["rows"]["egress"]["sampled_at"] = json!(NOW + 1.0);
    saved["rows"]["egress"]["row"]["state"] = json!("ok");
    store.atomic_json(&path, &saved).unwrap();
    let mut failed = audit();
    failed["rows"][0]["state"] = json!("unknown");
    failed["display_facts"]["online"]["query_errors"] =
        json!({"trace":{"source":"fixture","message":"offline"}});
    assert_ne!(
        receipt(&store, failed, session(), false).unwrap()["rows"][0]["state"],
        "cached"
    );
    let _ = fs::remove_dir_all(home);
}

#[test]
fn sampling_gap_can_show_same_context_cache_but_never_refreshes_or_extends_it() {
    let (home, store) = store();
    receipt(&store, audit(), session(), true).unwrap();
    let path = store.paths.base().join("environment-valid-samples.json");
    let before = fs::read_to_string(&path).unwrap();
    let mut missing = audit();
    missing["observed_at"] = json!(NOW + 120.0);
    missing["context_transition"] = json!({"state":"sampling_unavailable"});
    missing["rows"][0]["state"] = json!("unknown");
    missing["display_facts"]["online"]["query_errors"] =
        json!({"trace":{"source":"fixture","message":"temporary"}});
    let result = receipt(&store, missing, session(), true).unwrap();
    assert_eq!(result["rows"][0]["state"], "cached");
    assert_eq!(result["rows"][0]["sampled_at"], json!(NOW - 2.0));
    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    assert_ne!(result["policy_evaluation"]["rows"][0]["state"], "cached");
    let _ = fs::remove_dir_all(home);
}

#[test]
fn cache_expires_without_reusing_or_rewriting_the_old_timestamp() {
    let (home, store) = store();
    receipt(&store, audit(), session(), true).unwrap();
    let mut stale = audit();
    stale["observed_at"] = json!(NOW + 301.0);
    stale["rows"][0]["state"] = json!("unknown");
    stale["display_facts"]["online"]["query_errors"] =
        json!({"trace":{"source":"fixture","message":"temporary"}});
    let result = receipt(&store, stale, session(), false).unwrap();
    assert_ne!(result["rows"][0]["state"], "cached");
    assert_ne!(result["rows"][0]["sampled_at"], json!(NOW + 301.0));
    let _ = fs::remove_dir_all(home);
}

/// A reused observation is a pass whose sample is minutes old — a STUN
/// receipt hit or a cached ASN answer — not a fresh probe.  Saying so keeps
/// the page honest instead of showing a fresh clock next to stale evidence.
/// The two channels differ in where the old clock lives: the four online
/// rows take it from `source_times` (a cache hit clones the original entry,
/// so `queried_at` trails the round; RIPEstat alone caches for 24 h), while
/// every other row keeps the `sampled_at` the audit already carried.  The
/// audit never writes `sampled_at` onto the asn row itself, so asserting
/// through the row would test a path production never takes.
#[test]
fn a_reused_observation_is_marked_while_a_fresh_round_is_not() {
    let (home, store) = store();
    let mut reused = audit();
    reused["display_facts"]["online"]["source_times"]["asn"] = json!(NOW - 240.0);
    // A STUN receipt hit keeps the receipt's own sample time on the row.
    reused["rows"].as_array_mut().unwrap().push(json!(
        {"id":"stun","state":"ok","detail":"stun detail","required":true,"sampled_at":NOW - 240.0}
    ));
    let out = receipt(&store, reused, session(), false).unwrap();
    let rows = out["rows"].as_array().unwrap();
    let asn = rows.iter().find(|r| r["id"] == "asn").unwrap();
    assert_eq!(asn["state"], "ok");
    assert_eq!(asn["sample_reused"], json!(true));
    let stun = rows.iter().find(|r| r["id"] == "stun").unwrap();
    assert_eq!(stun["state"], "ok");
    assert_eq!(stun["sample_reused"], json!(true));
    let fresh = receipt(&store, audit(), session(), false).unwrap();
    let asn = fresh["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "asn")
        .unwrap();
    assert!(asn.get("sample_reused").is_none());
    let _ = fs::remove_dir_all(home);
}

/// The environment page must carry the card detail the Python reference
/// rendered: STUN candidates, DNS resolver exits, proxy node selection,
/// measured proxy candidates and the online-failure footer.  These are the
/// fields the Rust migration originally dropped.
#[test]
fn cards_carry_stun_dns_proxy_and_candidate_detail_not_blank_or_empty() {
    let (home, store) = store();
    let mut observed = audit();
    // Enrich local facts: a selected TAG node, measured candidates, and the
    // controller selection the proxy card appends.
    observed["display_facts"]["local"]["tag"]["api"] = json!({
        "mode": "rule", "selected_node": "日本 01", "global_node": ""
    });
    observed["display_facts"]["local"]["candidates"] = json!(["tag"]);
    // The audit must carry the proxy and dns rows for `present_rows` to enrich
    // them; the real audit always emits these, the minimal fixture does not.
    observed["rows"].as_array_mut().unwrap().push(json!(
        {"id":"proxy","state":"ok","detail":"proxy detail","required":true}
    ));
    observed["rows"].as_array_mut().unwrap().push(json!(
        {"id":"dns","state":"ok","detail":"dns detail","required":true}
    ));
    // A STUN receipt with one accepted public candidate.
    observed["rows"].as_array_mut().unwrap().push(json!({
        "id": "stun", "state": "ok", "required": true,
        "stun_probe": {"observations": [
            {"status": "ok", "accepted": true, "address": "8.8.8.8", "server": "s1"}
        ]}
    }));
    // A DNS status with a resolver exit and country.
    observed["display_facts"]["online"]["dns"] = json!({
        "state": "ok", "detail": "DNS 泄漏检测完成",
        "display_receipt": {"finished_at": NOW - 3.0,
            "dns": {"egress_ips": ["8.8.8.8"], "countries": ["JP"]},
            "http": {"countries": ["JP"]}},
        "receipt": {"finished_at": NOW - 3.0}
    });

    let out = receipt(&store, observed, session(), false).unwrap();
    let rows = out["rows"].as_array().unwrap();
    let by_id = |id: &str| rows.iter().find(|r| r["id"] == id).unwrap();

    let stun = by_id("stun");
    assert!(stun["current"].as_str().unwrap_or("").contains("8.8.8.8"));
    assert!(stun["source"]
        .as_str()
        .unwrap_or("")
        .contains("不等于 Claude 实际 socket"));

    let dns = by_id("dns");
    assert!(dns["current"].as_str().unwrap_or("").contains("8.8.8.8"));
    assert!(dns["current"].as_str().unwrap_or("").contains("JP"));
    assert!(dns.get("sampled_at").is_some());

    let proxy = by_id("proxy");
    // The proxy card names kernel and entry only; node selection moved to the
    // 代理模式 / IP 一致性 cards by user decision.
    assert!(proxy["current"]
        .as_str()
        .unwrap_or("")
        .contains("tag · 127.0.0.1:7890"));
    assert!(!proxy["current"].as_str().unwrap_or("").contains("日本 01"));

    let history = by_id("ip_history");
    assert!(history["current"]
        .as_str()
        .unwrap_or("")
        .contains("1.1.1.1 / \u{1F1EF}\u{1F1F5} JP"));
    assert!(history["current"]
        .as_str()
        .unwrap_or("")
        .contains("线路 日本 01"));

    assert_eq!(out["candidates"], json!(["tag"]));
    let _ = fs::remove_dir_all(home);
}

/// An online-detection failure must appear in the footer message, matching the
/// Python behaviour that explained why the round fell back to local facts.
#[test]
fn footer_message_appends_online_detection_failure_reason() {
    let (home, store) = store();
    let mut observed = audit();
    observed["display_facts"]["online"]["query_errors"] =
        json!({"egress": {"source": "Cloudflare trace", "message": "未完成"}});
    let out = receipt(&store, observed, session(), false).unwrap();
    assert!(out["message"].as_str().unwrap_or("").contains("未完成"));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn ip_history_enriches_change_timestamps_and_recent_runs() {
    let (home, store) = store();
    fs::create_dir_all(store.paths.base()).unwrap();
    store
        .atomic_json(
            &store.paths.base().join("confirmed-environment.json"),
            &json!({
                "confirmed_at": NOW - 7200.0,
                "values": {
                    "ip": "106.178.154.248",
                    "node": "日本家宽 11|3x JP"
                }
            }),
        )
        .unwrap();
    store
        .atomic_json(
            &store.paths.base().join("ip-history.json"),
            &json!([
                {"time": NOW - 9000.0, "ip": "1.0.0.1"},
                {"time": NOW - 7200.0, "ip": "106.178.154.248"},
                {"time": NOW - 600.0,  "ip": "106.178.154.248"},
                {"time": NOW - 120.0,  "ip": "106.178.150.201"},
                {"time": NOW - 10.0,   "ip": "106.178.150.201"}
            ]),
        )
        .unwrap();
    let mut observed = audit();
    observed["display_facts"]["online"]["trace"]["ip"] = json!("106.178.150.201");
    let out = receipt(&store, observed, session(), false).unwrap();
    let history = out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "ip_history")
        .unwrap();
    assert_eq!(history["state"], json!("warn"));
    assert_eq!(history["confirmed_ip"], json!("106.178.154.248"));
    assert_eq!(history["confirmed_at"], json!(NOW - 7200.0));
    assert_eq!(history["last_baseline_seen_at"], json!(NOW - 600.0));
    assert_eq!(history["changed_detected_at"], json!(NOW - 120.0));
    let entries = history["history_entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["role"], json!("current"));
    assert_eq!(entries[0]["ip"], json!("106.178.150.201"));
    assert_eq!(entries[0]["first_seen"], json!(NOW - 120.0));
    assert_eq!(entries[0]["last_seen"], json!(NOW - 10.0));
    assert_eq!(entries[1]["role"], json!("confirmed_baseline"));
    assert_eq!(entries[1]["ip"], json!("106.178.154.248"));
    assert_eq!(entries[1]["last_seen"], json!(NOW - 600.0));
    assert_eq!(entries[2]["role"], json!("history"));
    assert_eq!(entries[2]["ip"], json!("1.0.0.1"));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn unmanaged_session_state_surfaces_explicit_unprotected_warning_instead_of_verifying() {
    let (home, store) = store();
    let unmanaged_session = json!({
        "state": "unmanaged",
        "phase": "ended",
        "sampled_at": NOW,
        "reason": {
            "code": "unmanaged_existing_processes",
            "detail": "检测到未经受控门禁核验的客户端进程，尚未完成 PF 内核双锚点保护核验",
        }
    });
    let out = receipt(&store, audit(), unmanaged_session, false).unwrap();
    let guard = out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "guard")
        .unwrap();
    assert_eq!(guard["state"], json!("warn"));
    assert_eq!(guard["current"], json!("外部启动 · 待门禁核验"));
    assert_eq!(out["policy_evaluation"]["ready"], json!(false));
    assert!(out["policy_evaluation"]["blocked"]
        .as_array()
        .unwrap()
        .contains(&json!("guard")));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn idle_session_never_masks_ip_history_churn_fail_and_same_ip_locked_session_exposes_lock_and_blocks_ip_history() {
    let (home, store) = store();
    fs::create_dir_all(store.paths.base()).unwrap();
    store
        .atomic_json(
            &store.paths.base().join("confirmed-environment.json"),
            &json!({
                "confirmed_at": NOW - 3600.0,
                "values": { "ip": "1.1.1.1", "node": "JP-1" }
            }),
        )
        .unwrap();

    // 1. In `idle` state, an `audit` `ip_history == "fail"` (2h >= 3 IP churn) must stay `"fail"` (`required == true`)
    // even when current IP matches `confirmed_ip`!
    let mut churn_audit = audit();
    for r in churn_audit["rows"].as_array_mut().unwrap() {
        if r["id"] == "ip_history" {
            r["state"] = json!("fail");
            r["detail"] = json!("2 小时内观测到 3 个不同出口 IP，已熔断锁死启动");
            r["required"] = json!(true);
        }
    }
    let churn_out = receipt(&store, churn_audit, session(), false).unwrap();
    let churn_row = churn_out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "ip_history")
        .unwrap();
    assert_eq!(churn_row["state"], json!("fail"));
    assert_eq!(churn_row["required"], json!(true));
    assert_eq!(churn_out["policy_evaluation"]["ready"], json!(false));
    assert!(churn_out["policy_evaluation"]["blocked"]
        .as_array()
        .unwrap()
        .contains(&json!("ip_history")));

    // 2. When `session` is `"locked"` on the SAME IP (`1.1.1.1`), `session_guard` exposes both
    // `state == "locked"` and `phase == "locked"`, and both `guard` and `ip_history` stay `"fail"` (`required == true`).
    let locked_same_ip = json!({
        "state": "locked",
        "baseline": { "ip": "1.1.1.1" },
        "reason": { "code": "egress_ip_changed", "detail": "运行中出口曾发生瞬时跳变" }
    });
    let locked_out = receipt(&store, audit(), locked_same_ip, false).unwrap();
    assert_eq!(locked_out["session_guard"]["state"], json!("locked"));
    assert_eq!(locked_out["session_guard"]["phase"], json!("locked"));
    assert_eq!(
        locked_out["policy_evaluation"]["session_guard"]["state"],
        json!("locked")
    );
    let locked_ip_row = locked_out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "ip_history")
        .unwrap();
    assert_eq!(locked_ip_row["state"], json!("fail"));
    assert_eq!(locked_ip_row["required"], json!(true));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn active_ip_first_seen_anchor_survives_beyond_48h_rolling_window_and_overflow_compaction() {
    let (home, store) = store();
    fs::create_dir_all(store.paths.base()).unwrap();
    let five_days_ago = NOW - 5.0 * 86_400.0;
    let six_days_ago = NOW - 6.0 * 86_400.0;
    store
        .atomic_json(
            &store.paths.base().join("confirmed-environment.json"),
            &json!({
                "confirmed_at": NOW - 3600.0,
                "values": { "ip": "1.1.1.1", "node": "日本家宽 01" }
            }),
        )
        .unwrap();

    let existing = json!([
        {"time": six_days_ago, "ip": "8.8.8.8"},
        {"time": five_days_ago, "ip": "1.1.1.1"},
        {"time": NOW - 3.0 * 86_400.0, "ip": "1.1.1.1"},
        {"time": NOW - 3600.0, "ip": "1.1.1.1"}
    ]);
    let merged =
        merge_ip_history_preserving_active_anchor(&existing, "1.1.1.1", NOW, 1.0).unwrap();
    // Expired other-IP history (>48h) is pruned, while the 5-day-old `first_seen` anchor of
    // the uninterrupted active `1.1.1.1` segment is preserved at index 0.
    assert!(merged.iter().all(|entry| entry["ip"] == "1.1.1.1"));
    assert_eq!(merged[0]["time"], json!(five_days_ago));
    assert_eq!(merged.last().unwrap()["time"], json!(NOW));

    // Sub-second duplicate sample within `dedup_within_secs` is suppressed.
    assert!(
        merge_ip_history_preserving_active_anchor(&json!(merged), "1.1.1.1", NOW + 0.4, 1.0)
            .is_none()
    );

    // Even when > 2,048 recent same-IP samples arrive within the last 2 hours, compaction
    // never evicts the 5-day-old `first_seen` anchor of the active trailing segment.
    let mut dense: Vec<Value> = vec![json!({"time": five_days_ago, "ip": "1.1.1.1"})];
    for idx in 0..2_100 {
        dense.push(json!({
            "time": (NOW - 3_000.0) + f64::from(idx),
            "ip": "1.1.1.1"
        }));
    }
    let compacted =
        merge_ip_history_preserving_active_anchor(&json!(dense), "1.1.1.1", NOW, 0.0).unwrap();
    assert!(compacted.len() <= 2_048);
    assert_eq!(compacted[0]["ip"], json!("1.1.1.1"));
    assert_eq!(compacted[0]["time"], json!(five_days_ago));

    store
        .atomic_json(&store.paths.base().join("ip-history.json"), &json!(merged))
        .unwrap();
    let out = receipt(&store, audit(), session(), false).unwrap();
    let ip_row = out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "ip_history")
        .unwrap();
    let entries = ip_row["history_entries"].as_array().unwrap();
    let current_entry = entries.iter().find(|e| e["role"] == "current").unwrap();
    assert_eq!(current_entry["ip"], json!("1.1.1.1"));
    assert_eq!(current_entry["first_seen"], json!(five_days_ago));
    assert_eq!(current_entry["last_seen"], json!(NOW));
    let baseline_entry = entries
        .iter()
        .find(|e| e["role"] == "confirmed_baseline")
        .unwrap();
    assert_eq!(baseline_entry["first_seen"], json!(five_days_ago));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn truncated_single_entry_ip_history_recovers_continuous_start_from_vpn_transition_events_without_crossing_other_ip() {
    let (home, store) = store();
    fs::create_dir_all(store.paths.base()).unwrap();
    let twelve_hours_ago = NOW - 12.0 * 3600.0;
    let ten_hours_ago = NOW - 10.0 * 3600.0;
    let eight_hours_ago = NOW - 8.0 * 3600.0;
    let four_hours_ago = NOW - 4.0 * 3600.0;
    let truncated_at = NOW - 600.0;

    store
        .atomic_json(
            &store.paths.base().join("confirmed-environment.json"),
            &json!({
                "confirmed_at": truncated_at,
                "values": { "ip": "1.1.1.1", "node": "日本家宽 01" }
            }),
        )
        .unwrap();
    // Simulate an `ip-history.json` truncated to a single recent record (e.g. today 15:18).
    store
        .atomic_json(
            &store.paths.base().join("ip-history.json"),
            &json!([{"time": truncated_at, "ip": "1.1.1.1"}]),
        )
        .unwrap();

    let events = EventStore::new(store.clone());
    let append_vpn = |at: f64, transition: &str, prev_ip: Option<&str>, curr_ip: Option<&str>| {
        events
            .append(
                "vpn-transition",
                EventFields {
                    operation: Some("channel_supervisor".into()),
                    action: Some(transition.into()),
                    status: Some("ok".into()),
                    vpn_audit: Some(VpnAuditRecord {
                        transition: transition.into(),
                        vpn_mode: Some("external".into()),
                        previous_ip: prev_ip.map(str::to_owned),
                        current_ip: curr_ip.map(str::to_owned),
                        previous_country: prev_ip.map(|_| "JP".into()),
                        current_country: curr_ip.map(|_| "JP".into()),
                        gate_action: Some("permitted".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                at,
            )
            .unwrap();
    };

    // 12h ago: `1.1.1.1` was used in an earlier session, then 10h ago switched to `8.8.4.4`,
    // then 8h ago switched back to `1.1.1.1` and stayed on `1.1.1.1` through 4h ago & now.
    append_vpn(twelve_hours_ago, "egress_changed", None, Some("1.1.1.1"));
    append_vpn(
        ten_hours_ago,
        "egress_changed",
        Some("1.1.1.1"),
        Some("8.8.4.4"),
    );
    append_vpn(
        eight_hours_ago,
        "egress_changed",
        Some("8.8.4.4"),
        Some("1.1.1.1"),
    );
    append_vpn(
        four_hours_ago,
        "matched_recovered",
        Some("1.1.1.1"),
        Some("1.1.1.1"),
    );

    let out = receipt(&store, audit(), session(), false).unwrap();
    let ip_row = out["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "ip_history")
        .unwrap();
    let entries = ip_row["history_entries"].as_array().unwrap();
    let current_entry = entries.iter().find(|e| e["role"] == "current").unwrap();
    assert_eq!(current_entry["ip"], json!("1.1.1.1"));
    assert_eq!(current_entry["first_seen"], json!(eight_hours_ago));
    assert_eq!(current_entry["last_seen"], json!(truncated_at));
    let baseline_entry = entries
        .iter()
        .find(|e| e["role"] == "confirmed_baseline")
        .unwrap();
    assert_eq!(baseline_entry["first_seen"], json!(eight_hours_ago));

    // Also verify `scrub_ip_history_for_confirmed_baseline` recovers `eight_hours_ago` from
    // `events.jsonl` and rejects stale same-IP candidates (`twelve_hours_ago`) older than the
    // `8.8.4.4 -> 1.1.1.1` transition boundary!
    let scrubbed = scrub_ip_history_for_confirmed_baseline(
        &store,
        &json!([{"time": truncated_at, "ip": "1.1.1.1"}]),
        "1.1.1.1",
        &[twelve_hours_ago],
        NOW,
    );
    assert_eq!(scrubbed.len(), 2);
    assert_eq!(scrubbed[0]["ip"], json!("1.1.1.1"));
    assert_eq!(scrubbed[0]["time"], json!(eight_hours_ago));
    assert_eq!(scrubbed[1]["time"], json!(NOW));

    let _ = fs::remove_dir_all(home);
}

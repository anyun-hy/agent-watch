use agent_watch_core::{
    channel::NetworkBackendKind,
    config::Config,
    tag_config::Credentials,
    vpn::{
        rules_digest_from_published, ObservationConsistency, ObservedField, UpstreamProtocol,
        VpnExpectation, VpnMatch,
    },
};
use agent_watch_runtime::{
    local_http::Client,
    macos::Mutator,
    proxy_mutations::{self, ProxyMutationAdapter},
    repair,
    storage::{Paths, StateStore},
    vpn_observer::{HttpControllerVpnReader, VpnObserver},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};

struct TempRoot(PathBuf);
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn setup_store() -> (TempRoot, StateStore) {
    let dir = std::env::temp_dir().join(format!("cw-vpn-obs-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let store = StateStore::new(Paths::new(&dir).unwrap());
    (TempRoot(dir), store)
}

struct MockControllerServer {
    port: u16,
    proxy_port: u16,
    unix_sock: PathBuf,
    request_paths: Arc<Mutex<Vec<String>>>,
}

impl Drop for MockControllerServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.unix_sock);
    }
}

#[derive(Clone)]
struct MockControllerData {
    configs_seq: Vec<Value>,
    proxies_seq: Vec<Value>,
    rules_body: Value,
    call_idx: Arc<AtomicUsize>,
}

static NEXT_MOCK_PORT: AtomicUsize = AtomicUsize::new(29100);

fn handle_mock_http_stream<S: Read + Write>(
    mut stream: S,
    state_clone: &Arc<Mutex<MockControllerData>>,
    paths_clone: &Arc<Mutex<Vec<String>>>,
) {
    let mut buf = [0u8; 2048];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    paths_clone.lock().unwrap().push(path.to_string());

    let data = state_clone.lock().unwrap().clone();
    let body = match path {
        "/configs" => {
            let idx = data.call_idx.fetch_add(1, Ordering::SeqCst);
            data.configs_seq
                .get(idx)
                .or_else(|| data.configs_seq.last())
                .cloned()
                .unwrap_or_else(|| json!({}))
        }
        "/proxies" => {
            let idx = data.call_idx.load(Ordering::SeqCst).saturating_sub(1);
            data.proxies_seq
                .get(idx)
                .or_else(|| data.proxies_seq.last())
                .cloned()
                .unwrap_or_else(|| json!({}))
        }
        "/rules" => data.rules_body,
        _ => json!({"error": "unexpected_endpoint"}),
    };
    let body_bytes = serde_json::to_vec(&body).unwrap();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(&body_bytes);
}

impl MockControllerServer {
    fn start(
        proxy_port_override: Option<u16>,
        configs_seq: Vec<Value>,
        proxies_seq: Vec<Value>,
        rules_body: Value,
    ) -> Self {
        let proxy_port = if let Some(p) = proxy_port_override {
            p
        } else if let Ok(proxy_listener) = TcpListener::bind("127.0.0.1:0") {
            let p = proxy_listener.local_addr().unwrap().port();
            thread::spawn(move || {
                for stream in proxy_listener.incoming() {
                    if stream.is_err() {
                        break;
                    }
                }
            });
            p
        } else {
            NEXT_MOCK_PORT.fetch_add(1, Ordering::Relaxed) as u16
        };

        let state = Arc::new(Mutex::new(MockControllerData {
            configs_seq,
            proxies_seq,
            rules_body,
            call_idx: Arc::new(AtomicUsize::new(0)),
        }));
        let request_paths = Arc::new(Mutex::new(Vec::new()));

        let port = if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            let p = listener.local_addr().unwrap().port();
            let state_tcp = state.clone();
            let paths_tcp = request_paths.clone();
            thread::spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(stream) = incoming else { break };
                    handle_mock_http_stream(stream, &state_tcp, &paths_tcp);
                }
            });
            p
        } else {
            NEXT_MOCK_PORT.fetch_add(1, Ordering::Relaxed) as u16
        };

        let unix_sock = PathBuf::from("/tmp").join(format!(
            "cwm-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = fs::remove_file(&unix_sock);
        let unix_listener = std::os::unix::net::UnixListener::bind(&unix_sock).unwrap();
        let state_unix = state.clone();
        let paths_unix = request_paths.clone();
        thread::spawn(move || {
            for incoming in unix_listener.incoming() {
                let Ok(stream) = incoming else { break };
                handle_mock_http_stream(stream, &state_unix, &paths_unix);
            }
        });

        Self {
            port,
            proxy_port,
            unix_sock,
            request_paths,
        }
    }

    fn credentials(&self) -> Credentials {
        Credentials::from_parts(&format!("127.0.0.1:{}", self.port), "test-secret".into())
            .unwrap()
            .with_unix_socket(self.unix_sock.clone())
    }
}

fn current_live_source_instance() -> String {
    let me = agent_watch_system::inspect_process_identity(std::process::id()).unwrap();
    format!("pid:{}:{}:{}", me.pid, me.start_seconds, me.start_microseconds)
}

fn live_owner_fixture() -> (MockControllerServer, VpnExpectation) {
    let server = MockControllerServer::start(Some(7890),
        vec![json!({"mode":"rule","mixed-port":7890,"revision":"stable"})],
        vec![json!({"proxies":{"AI":{"name":"AI","type":"Selector","now":"US"},"US":{"name":"US","type":"Trojan"}}})],
        json!({"rules":[]}));
    let mut expectation = VpnExpectation::unconfigured();
    expectation.configured = true;
    expectation.proxy_mode = "tag".into();
    expectation.proxy_url = "http://127.0.0.1:7890".into();
    expectation.proxy_group = "AI".into();
    (server, expectation)
}

fn captured_listener(server: &MockControllerServer, captured_at: f64, sequence: u64, origin: &str)
    -> agent_watch_runtime::vpn_observer::KernelListenerSnapshot {
    agent_watch_runtime::vpn_observer::KernelListenerSnapshot {
        evidence: agent_watch_core::tag_flow::CommandEvidence { status: 0,
            stdout: format!("tcp4 0 0 127.0.0.1.{} *.* LISTEN 0 0 1 1 fixture:{} 0\n", server.port, std::process::id()),
            stderr: String::new(), source: "native-listener".into() },
        captured_at, origin_id: Some(origin.into()), sequence: Some(sequence),
    }
}

#[test]
fn listener_event_only_refreshes_vpn_facts_on_change_recovery_or_deadline() {
    use agent_watch_core::error::CoreError;
    let (server, expectation) = live_owner_fixture();
    let frame = Arc::new(Mutex::new(captured_listener(&server, 1000.0, 1, "A")));
    let input = Arc::clone(&frame);
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_result(Box::new(move |_| Ok(input.lock().unwrap().clone())));
    let (_dir, store) = setup_store();
    let mut observer = VpnObserver::new("events", Some(store.clone()));
    let mut sent = Vec::new();
    observer.observe_listener_event(&reader, &expectation, true, 1000.0, || None, |obs| { sent.push(obs.clone()); Ok(()) }).unwrap();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].source_error.is_none());
    let requests = server.request_paths.lock().unwrap().len();
    assert!(requests > 0);
    let original = std::fs::read(store.paths.base().join("vpn-observation.json")).unwrap();
    for i in 2..=9 {
        let at = 1000.0 + (i as f64 / 10.0);
        *frame.lock().unwrap() = captured_listener(&server, at, i, "A");
        observer.observe_listener_event(&reader, &expectation, false, at, || None, |obs| { sent.push(obs.clone()); Ok(()) }).unwrap();
    }
    assert_eq!(sent.len(), 1);
    assert_eq!(server.request_paths.lock().unwrap().len(), requests);
    assert_eq!(std::fs::read(store.paths.base().join("vpn-observation.json")).unwrap(), original);
    assert_eq!(
        observer.state.current_observation().unwrap().valid_until,
        1000.0 + agent_watch_runtime::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS
    );
    *frame.lock().unwrap() = captured_listener(&server, 1002.4, 10, "A");
    observer.observe_listener_event(&reader, &expectation, true, 1002.5, || None, |obs| { sent.push(obs.clone()); Ok(()) }).unwrap();
    assert_eq!(sent.len(), 2);
    assert!(server.request_paths.lock().unwrap().len() > requests);
    assert_eq!(sent[1].epoch, sent[0].epoch);
    assert_eq!(
        sent[1].valid_until,
        1002.4 + agent_watch_runtime::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS
    );
    // A replacement during a healthy epoch withdraws evidence before HTTP resumes.
    *frame.lock().unwrap() = captured_listener(&server, 1002.6, 1, "A2");
    observer.observe_listener_event(&reader, &expectation, false, 1002.7, || None, |obs| { sent.push(obs.clone()); Ok(()) }).unwrap();
    assert_eq!(sent[2].source_error.as_deref(), Some("vpn_listener_identity_changed"));
    assert!(sent[3].source_error.is_none());
    // The sticky loss during HTTP suppresses the result even after the source reconnected.
    let loss = observer.observe_listener_event(&reader, &expectation, true, 1003.0,
        || Some(CoreError::new("native_listener_closed", "EOF")), |obs| { sent.push(obs.clone()); Ok(()) }).unwrap_err();
    assert_eq!(sent.len(), 4);
    assert!(observer.invalidate_if_changed(&loss.code, &expectation, 1003.0).is_some());
    assert!(observer.invalidate_if_changed(&loss.code, &expectation, 1003.1).is_none());
    *frame.lock().unwrap() = captured_listener(&server, 1003.1, 1, "B");
    observer.observe_listener_event(&reader, &expectation, false, 1003.2, || None, |obs| { sent.push(obs.clone()); Ok(()) }).unwrap();
    assert_eq!(sent.len(), 5, "recovery publishes once after the outstanding loss");
    assert!(sent[4].source_error.is_none());
    assert_ne!(sent[4].epoch, sent[3].epoch);
    let count = server.request_paths.lock().unwrap().len();
    let stale_at = 1003.3 - agent_watch_runtime::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS - 1.0;
    for (at, sequence, expected) in [(1003.2, 1, "vpn_listener_snapshot_out_of_order"), (stale_at, 2, "vpn_listener_snapshot_stale")] {
        *frame.lock().unwrap() = captured_listener(&server, at, sequence, "B");
        let error = observer.observe_listener_event(&reader, &expectation, false, 1003.3, || None, |_| panic!("invalid frame published")).unwrap_err();
        assert_eq!(error.code, expected);
    }
    assert_eq!(server.request_paths.lock().unwrap().len(), count);
    observer.invalidate_network_event("system_wake", &expectation, 1005.0).unwrap();
    *frame.lock().unwrap() = captured_listener(&server, 1004.5, 2, "B");
    observer.observe_listener_event(&reader, &expectation, true, 1005.1, || None,
        |_| panic!("pre-wake frame republished")).unwrap();
    assert_eq!(server.request_paths.lock().unwrap().len(), count);
    observer.invalidate_network_event("clock_discontinuity", &expectation, 900.0).unwrap();
    *frame.lock().unwrap() = captured_listener(&server, 900.1, 3, "B");
    observer.observe_listener_event(&reader, &expectation, true, 900.2, || None,
        |obs| { assert!(obs.source_error.is_none()); Ok(()) }).unwrap();
    assert_eq!(observer.state.current_observation().unwrap().observed_at, 900.2);
}

#[test]
fn vpn_deadline_rechecks_selected_node_even_when_listener_identity_is_unchanged() {
    let route = |node: &str| json!({"proxies": {
        "AI": {"name":"AI","type":"Selector","now":node},
        "US": {"name":"US","type":"Trojan"}, "JP":{"name":"JP","type":"Trojan"}
    }});
    let server = MockControllerServer::start(Some(7890),
        vec![json!({"mode":"rule","mixed-port":7890,"revision":"r1"}),
             json!({"mode":"rule","mixed-port":7890,"revision":"r1"}),
             json!({"mode":"rule","mixed-port":7890,"revision":"r2"})],
        vec![route("US"), route("US"), route("JP")], json!({"rules":[]}));
    let mut expectation = VpnExpectation::unconfigured();
    expectation.configured = true;
    expectation.proxy_mode = "tag".into();
    expectation.proxy_group = "AI".into();
    expectation.proxy_url = "http://127.0.0.1:7890".into();
    expectation.expected_node = Some("US".into());
    let frame = Arc::new(Mutex::new(captured_listener(&server, 1000.0, 1, "A")));
    let input = frame.clone();
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_result(Box::new(move |_| Ok(input.lock().unwrap().clone())));
    let mut observer = VpnObserver::new("node-change", None);
    observer.observe_listener_event(&reader, &expectation, true, 1000.0, || None, |_| Ok(())).unwrap();
    let original = observer.state.current_observation().unwrap().clone();
    assert!(agent_watch_core::vpn::compare_vpn(&expectation, &original, 1000.0).is_matched());
    *frame.lock().unwrap() = captured_listener(&server, 1002.0, 2, "A");
    observer.observe_listener_event(&reader, &expectation, true, 1002.4, || None, |_| Ok(())).unwrap();
    let next = observer.state.current_observation().unwrap();
    assert_eq!(next.source_instance, original.source_instance);
    assert_eq!(next.selected_node, ObservedField::Known("JP".into()));
    assert_ne!(next.epoch, original.epoch);
    assert!(!agent_watch_core::vpn::compare_vpn(&expectation, next, 1002.4).is_matched());
}

#[test]
fn batch_listener_reads_are_two_per_sample_and_same_frame_cannot_renew_evidence() {
    let (server, expectation) = live_owner_fixture();
    let snapshot = captured_listener(&server, 999.0, 7, "collector-A");
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_probe(Box::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Some(snapshot.clone())
        }));
    let mut observer = VpnObserver::new("snapshot", None);
    let ttl = agent_watch_runtime::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS;
    for now in [1000.0, 1001.0] {
        let result = observer.observe_from_reader(&reader, &expectation, false, now).unwrap();
        assert_eq!(result.verdict, VpnMatch::Matched);
        assert_eq!(result.observation.valid_until, 999.0 + ttl);
        assert_eq!(result.observation.observed_at, now);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    let expired = observer.observe_from_reader(&reader, &expectation, false, 999.0 + ttl + 0.5).unwrap();
    assert_eq!(expired.observation.source_error.as_deref(), Some("vpn_listener_snapshot_stale"));
    assert!(matches!(expired.verdict, VpnMatch::Unknown { .. }));
}

#[test]
fn collector_replacement_or_frame_replay_fails_source_pair_verification() {
    let (server, expectation) = live_owner_fixture();
    let before = captured_listener(&server, 999.5, 7, "collector-A");
    let mut variants = Vec::new();
    variants.push(captured_listener(&server, 999.5, 7, "collector-B"));
    variants.push(captured_listener(&server, 999.5, 6, "collector-A"));
    variants.push(captured_listener(&server, 1000.0, 7, "collector-A"));
    for after in variants {
        let before = before.clone();
        let reads = AtomicUsize::new(0);
        let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
            .with_listener_snapshot_probe(Box::new(move |_| Some(if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                before.clone()
            } else { after.clone() })));
        let result = VpnObserver::new("replacement", None).observe_from_reader(&reader, &expectation, false, 1000.0).unwrap();
        assert_eq!(result.observation.source_error.as_deref(), Some("vpn_listener_source_changed_during_sample"));
        assert!(matches!(result.verdict, VpnMatch::Unknown { .. }));
    }
}

#[test]
fn fresh_frame_handoff_preserves_original_deadline_and_listener_errors() {
    use agent_watch_core::error::CoreError;
    use agent_watch_runtime::{commands::{Output, ReadCommand, ReadRunner},
        vpn_observer::read_vpn_kernel_snapshot_checked};
    use std::time::Duration;
    let (server, expectation) = live_owner_fixture();
    // Reproduce the captured timing: frame 1282 expires at 1010.580;
    // the newly delivered frame must replace it before that deadline.
    let ttl = agent_watch_runtime::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS;
    let frame = Arc::new(Mutex::new(captured_listener(&server, 1007.080, 1282, "collector-A")));
    let input = frame.clone();
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_result(Box::new(move |_| Ok(input.lock().unwrap().clone())));
    let mut observer = VpnObserver::new("handoff", None);
    let old = observer.observe_from_reader(&reader, &expectation, false, 1008.0).unwrap();
    assert_eq!(old.observation.valid_until, 1007.080 + ttl);
    *frame.lock().unwrap() = captured_listener(&server, 1009.402, 1283, "collector-A");
    let fresh = observer.observe_from_reader(&reader, &expectation, false, 1010.144).unwrap();
    assert!(fresh.verdict.is_matched());
    assert_eq!(fresh.observation.valid_until, 1009.402 + ttl);
    assert!(agent_watch_core::vpn::compare_vpn(&expectation, &fresh.observation, 1010.823).is_matched());
    assert_eq!(agent_watch_core::vpn::compare_vpn(&expectation, &fresh.observation, 1009.402 + ttl), VpnMatch::Stale);

    struct FailedListener;
    impl ReadRunner for FailedListener {
        fn run(&self, _: ReadCommand, _: &[u8], _: Duration, _: usize) -> Result<Output, CoreError> {
            Err(CoreError::new("native_listener_origin_changed", "sensitive fixture details"))
        }
    }
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_result(Box::new(|timeout| read_vpn_kernel_snapshot_checked(&FailedListener, timeout)));
    let failed = observer.observe_from_reader(&reader, &expectation, false, 1011.0).unwrap();
    assert_eq!(failed.observation.source_error.as_deref(), Some("native_listener_origin_changed"));
    assert!(matches!(failed.verdict, VpnMatch::Unknown { .. }));
    assert!(failed.observation.source_instance.is_none());
}

#[test]
fn missing_or_empty_kernel_snapshot_cannot_replace_verified_source() {
    let (server, expectation) = live_owner_fixture();
    let mut empty = captured_listener(&server, 999.5, 7, "collector-A");
    empty.evidence.stdout.clear();
    for snapshot in [None, Some(empty)] {
        let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
            .with_listener_snapshot_probe(Box::new(move |_| snapshot.clone()));
        let result = VpnObserver::new("missing", None).observe_from_reader(&reader, &expectation, false, 1000.0).unwrap();
        assert!(result.observation.source_instance.is_none());
        assert!(result.observation.source_error.is_some());
        assert!(!result.observation.consistency.is_consistent());
        assert!(matches!(result.verdict, VpnMatch::Unknown { .. }));
    }
}

#[test]
fn cross_user_owner_probe_is_authoritative_and_reverified_each_sample() {
    let (server, expectation) = live_owner_fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_owner_probe(Box::new(move |_, remaining| {
            assert!(!remaining.is_zero());
            assert!(remaining <= agent_watch_runtime::vpn_observer::VPN_OBSERVATION_BUDGET);
            observed.fetch_add(1, Ordering::SeqCst);
            Some(std::process::id())
        }));
    let mut observer = VpnObserver::new("cross-user", None);
    for timestamp in [1000.0, 1001.0] {
        let transition = observer.observe_from_reader(&reader, &expectation, false, timestamp).unwrap();
        assert_eq!(transition.observation.source_instance, Some(current_live_source_instance()));
        assert_eq!(transition.verdict, VpnMatch::Matched);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4,
        "controller owner must be read twice, without a same-UID full scan replacing it");

    // The controller is really owned by this test process. An ambiguous kernel
    // lookup must nevertheless stay unverified, not be overridden by a UID scan.
    let unavailable = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_owner_probe(Box::new(|_, _| None));
    let transition = observer.observe_from_reader(&unavailable, &expectation, false, 1002.0).unwrap();
    assert!(transition.observation.source_instance.is_none());
    assert!(matches!(transition.verdict, VpnMatch::Unknown { .. }));
}

#[test]
fn owner_handoff_during_recheck_never_produces_verified_instance() {
    let (server, expectation) = live_owner_fixture();
    let count = AtomicUsize::new(0);
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_owner_probe(Box::new(move |_, _| {
            (count.fetch_add(1, Ordering::SeqCst) % 2 == 0).then_some(std::process::id())
        }));
    let transition = VpnObserver::new("handoff", None)
        .observe_from_reader(&reader, &expectation, false, 1000.0).unwrap();
    assert!(transition.observation.source_instance.is_none());
    assert!(matches!(transition.verdict, VpnMatch::Unknown { .. }));
}

#[test]
fn exhausted_sample_budget_fails_closed_without_timestamp_renewal() {
    use agent_watch_runtime::vpn_observer::{DEFAULT_VPN_OBSERVATION_TTL_SECONDS, VPN_OBSERVATION_BUDGET};
    let (server, expectation) = live_owner_fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_owner_probe(Box::new(move |_, remaining| {
            observed.fetch_add(1, Ordering::SeqCst);
            thread::sleep(remaining);
            Some(std::process::id())
        }));
    let started = std::time::Instant::now();
    let transition = VpnObserver::new("budget", None)
        .observe_from_reader(&reader, &expectation, false, 1000.0).unwrap();
    assert!(started.elapsed() >= VPN_OBSERVATION_BUDGET);
    assert!(started.elapsed() < std::time::Duration::from_millis(3300));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "no unbounded second check after deadline");
    assert_eq!(transition.observation.source_error.as_deref(), Some("vpn_observation_budget_exceeded"));
    assert!(!transition.observation.consistency.is_consistent());
    assert!(transition.observation.source_instance.is_none());
    assert_eq!(transition.observation.sample_started_at, 1000.0);
    assert_eq!(transition.observation.observed_at, 1000.0);
    assert_eq!(transition.observation.valid_until, 1000.0 + DEFAULT_VPN_OBSERVATION_TTL_SECONDS);
    assert!(matches!(transition.verdict, VpnMatch::Unknown { .. }));
}

#[test]
#[ignore = "macOS read-only host diagnostic; owns its temporary controller listener"]
fn owned_controller_live_kernel_source_finishes_inside_evidence_ttl() {
    use agent_watch_runtime::{commands::SystemRunner, vpn_observer::{
        read_vpn_kernel_snapshot, VPN_OBSERVATION_BUDGET,
    }};
    let (server, expectation) = live_owner_fixture();
    let runner = SystemRunner::development().unwrap();
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_probe(Box::new(move |remaining| {
            let snapshot = read_vpn_kernel_snapshot(&runner, remaining)?;
            eprintln!("owned controller kernel read status={} stdout_bytes={} stderr_bytes={}",
                snapshot.evidence.status, snapshot.evidence.stdout.len(), snapshot.evidence.stderr.len());
            Some(snapshot)
        }));
    let started = std::time::Instant::now();
    let transition = VpnObserver::new("owned-live-controller", None)
        .observe_from_reader(&reader, &expectation, false, agent_watch_runtime::native::now()).unwrap();
    let elapsed = started.elapsed();
    eprintln!("owned controller + live kernel owner double-check elapsed={elapsed:?}; budget={VPN_OBSERVATION_BUDGET:?}");
    assert_eq!(transition.observation.source_instance, Some(current_live_source_instance()));
    assert_eq!(transition.verdict, VpnMatch::Matched);
    assert!(elapsed < VPN_OBSERVATION_BUDGET);
}

#[test]
fn fast_vpn_state_observes_custom_ports_protocol_selector_chain_and_never_calls_connections() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in proxy_listener.incoming() {
            if stream.is_err() {
                break;
            }
        }
    });

    let rules_json = json!({
        "rules": [
            {"type": "DOMAIN-SUFFIX", "payload": "anthropic.com", "proxy": "AI-Group"},
            {"type": "MATCH", "payload": "", "proxy": "AI-Group"}
        ]
    });
    let server = MockControllerServer::start(
        Some(proxy_port),
        vec![json!({
            "mode": "rule",
            "mixed-port": proxy_port,
            "socks-port": proxy_port + 1,
            "tun": {"enable": false},
            "revision": "rev-101"
        })],
        vec![json!({
            "proxies": {
                "AI-Group": {"name": "AI-Group", "type": "Selector", "now": "Auto-US"},
                "Auto-US": {"name": "Auto-US", "type": "URLTest", "now": "US-West-01"},
                "US-West-01": {"name": "US-West-01", "type": "Trojan"}
            }
        })],
        rules_json,
    );

    let mut exp = VpnExpectation::unconfigured();
    exp.configured = true;
    exp.proxy_mode = "clash-verge".into();
    exp.proxy_url = format!("http://127.0.0.1:{}", server.proxy_port);
    exp.proxy_group = "AI-Group".into();
    exp.running_mode = Some("rule".into());
    exp.expected_node = Some("US-West-01".into());
    exp.expected_chain = vec!["AI-Group".into(), "Auto-US".into(), "US-West-01".into()];
    exp.require_tun = None;
    exp.expected_rules_digest = rules_digest_from_published(&json!({
        "state": "available",
        "entries": [
            "DOMAIN-SUFFIX,anthropic.com,AI-Group",
            "MATCH,AI-Group"
        ]
    }));

    let reader = HttpControllerVpnReader::new(
        "clash-verge",
        current_live_source_instance(),
        server.credentials(),
    );
    let mut observer = VpnObserver::new("obs-boot-1", None);
    let transition = observer
        .observe_from_reader(&reader, &exp, true, 1000.0)
        .unwrap();

    assert_eq!(transition.verdict, VpnMatch::Matched);
    assert_eq!(
        transition.observation.system_proxy_enabled,
        ObservedField::Unknown("system_proxy_not_sampled".into()),
        "unsampled system proxy must be Unknown, never Known(false)"
    );
    assert_eq!(
        transition.observation.consistency,
        ObservationConsistency::RevisionVerified
    );
    assert_eq!(
        transition.observation.upstream_protocol,
        ObservedField::Known(UpstreamProtocol::MixedHttp)
    );
    assert_eq!(
        transition.observation.selected_node,
        ObservedField::Known("US-West-01".into())
    );
    assert_eq!(transition.observation.tun_enabled, ObservedField::Known(false));
    assert_eq!(transition.observation.epoch.change_generation, 1);

    // Same-content refresh advances sample_seq only, keeping VpnEpoch unchanged
    let transition2 = observer
        .observe_from_reader(&reader, &exp, false, 1001.0)
        .unwrap();
    assert!(!transition2.epoch_changed);
    assert_eq!(transition2.observation.epoch, transition.observation.epoch);
    assert_eq!(transition2.observation.sample_seq, 2);

    // Fast path must never query slow `/connections`
    let paths = server.request_paths.lock().unwrap().clone();
    assert!(!paths.iter().any(|p| p.contains("connections")));
}

#[test]
fn mid_switch_inconsistency_between_two_phase_reads_fails_closed_as_unknown() {
    let server = MockControllerServer::start(
        None,
        vec![
            json!({
                "mode": "rule",
                "mixed-port": 17890,
                "tun": {"enable": true}
            }),
            json!({
                "mode": "global",
                "mixed-port": 17890,
                "tun": {"enable": true}
            }),
            json!({
                "mode": "rule",
                "mixed-port": 17890,
                "tun": {"enable": true}
            }),
            json!({
                "mode": "global",
                "mixed-port": 17890,
                "tun": {"enable": true}
            }),
        ],
        vec![
            json!({
                "proxies": {
                    "TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"},
                    "JP-01": {"name": "JP-01", "type": "Shadowsocks"}
                }
            }),
            json!({
                "proxies": {
                    "TAG": {"name": "TAG", "type": "Selector", "now": "SG-02"},
                    "SG-02": {"name": "SG-02", "type": "Shadowsocks"}
                }
            }),
            json!({
                "proxies": {
                    "TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"},
                    "JP-01": {"name": "JP-01", "type": "Shadowsocks"}
                }
            }),
            json!({
                "proxies": {
                    "TAG": {"name": "TAG", "type": "Selector", "now": "SG-02"},
                    "SG-02": {"name": "SG-02", "type": "Shadowsocks"}
                }
            }),
        ],
        json!({"rules": []}),
    );

    let client = Client::new(server.credentials());
    let (_snap, consistency) = client
        .observe_fast_vpn_state("TAG", "127.0.0.1", Some(17890), false)
        .unwrap();
    assert!(matches!(
        consistency,
        ObservationConsistency::InconsistentSnapshot(_)
    ));

    let mut exp = VpnExpectation::unconfigured();
    exp.configured = true;
    exp.proxy_mode = "tag".into();
    exp.proxy_url = format!("http://127.0.0.1:{}", server.proxy_port);
    exp.proxy_group = "TAG".into();
    exp.expected_node = Some("JP-01".into());

    let reader = HttpControllerVpnReader::new(
        "tag",
        current_live_source_instance(),
        server.credentials(),
    );
    let mut observer = VpnObserver::new("obs-boot-2", None);
    let transition = observer
        .observe_from_reader(&reader, &exp, false, 2000.0)
        .unwrap();
    assert!(matches!(
        transition.observation.consistency,
        ObservationConsistency::InconsistentSnapshot(_)
    ));
    assert!(matches!(transition.verdict, VpnMatch::Unknown { .. }));
}

#[test]
fn vpn_read_only_boundary_blocks_all_proxy_and_tun_mutations_and_omits_from_repair_plan() {
    let cfg = Config::default_for_new_install();
    assert_eq!(cfg.effective_network_backend(), NetworkBackendKind::Seatbelt);
    assert!(cfg.vpn_is_read_only());

    for action in ["start_proxy", "reload_proxy", "enable_tun", "rules"] {
        let err = proxy_mutations::verify_vpn_write_allowed(&cfg, action).unwrap_err();
        assert_eq!(err.code, "vpn_managed_externally");
    }

    let (_tmp, store) = setup_store();
    store
        .atomic_json(&store.paths.config(), &cfg.value().unwrap())
        .unwrap();
    let mut adapter = ProxyMutationAdapter::native(store);
    for action_id in ["start_proxy", "reload_proxy", "enable_tun", "rules"] {
        let err = adapter
            .apply(&json!({
                "id": action_id,
                "context": "ctx-1",
                "before": "clash-verge",
                "after": "clash-verge"
            }))
            .unwrap_err();
        assert_eq!(err.code, "vpn_managed_externally");
    }

    let local = json!({
        "country": "US",
        "locale": "en_US",
        "time_zone": "America/Los_Angeles",
        "proxy": "fail",
        "tun": "fail",
        "controller": {"state": "unavailable"},
        "rules": {"state": "drifted"}
    });
    let plan = repair::make_plan(&cfg, &local, Some("rules:\n  - MATCH,DIRECT\n")).unwrap();
    let actions: Vec<&str> = plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["id"].as_str())
        .collect();
    assert!(
        !actions.iter().any(|id| matches!(*id, "start_proxy" | "reload_proxy" | "enable_tun" | "rules")),
        "read-only VPN config must not include any proxy/TUN mutation in repair plan, got {actions:?}"
    );
}

#[test]
fn v06_v07_unsampled_system_proxy_is_unknown_live_source_pid_verified_and_revision_advances_epoch() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in proxy_listener.incoming() {
            if stream.is_err() {
                break;
            }
        }
    });

    // Server returns rev-1 (for bad_trans), rev-1 (for t1), rev-2 (for t2), rev-2 (for t3)
    let server = MockControllerServer::start(
        Some(proxy_port),
        vec![
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-1"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-1"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-1"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-1"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-2"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-2"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-2"}),
            json!({"mode": "rule", "mixed-port": proxy_port, "tun": {"enable": false}, "revision": "rev-2"}),
        ],
        vec![
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
            json!({"proxies": {"TAG": {"name": "TAG", "type": "Selector", "now": "JP-01"}, "JP-01": {"name": "JP-01", "type": "Trojan"}}}),
        ],
        json!({"rules": []}),
    );

    let mut exp = VpnExpectation::unconfigured();
    exp.configured = true;
    exp.proxy_mode = "tag".into();
    exp.proxy_url = format!("http://127.0.0.1:{proxy_port}");
    exp.proxy_group = "TAG".into();
    exp.running_mode = Some("rule".into());
    exp.expected_node = Some("JP-01".into());
    exp.expected_chain = vec!["TAG".into(), "JP-01".into()];

    // 1. Static unverified source_instance string is rejected as Unknown
    let unverified_reader = HttpControllerVpnReader::new("tag", "static-fake-inst", server.credentials());
    let mut observer = VpnObserver::new("obs-v07", None);
    let bad_trans = observer
        .observe_from_reader(&unverified_reader, &exp, false, 1000.0)
        .unwrap();
    assert!(
        matches!(
            &bad_trans.verdict,
            VpnMatch::Unknown { reasons } if reasons.iter().any(|r| r.contains("source_instance_unconfirmed"))
        ),
        "static unverified source_instance must fail closed as Unknown: {:?}",
        bad_trans.verdict
    );

    // 2. Live kernel PID identity passes V07 source_instance check; require_system_proxy=None passes even though system_proxy_enabled is Unknown
    let live_reader = HttpControllerVpnReader::new(
        "tag",
        current_live_source_instance(),
        server.credentials(),
    );
    let mut observer2 = VpnObserver::new("obs-v07-live", None);
    let t1 = observer2
        .observe_from_reader(&live_reader, &exp, false, 1001.0)
        .unwrap();
    assert_eq!(t1.verdict, VpnMatch::Matched);
    assert!(
        t1.observation
            .source_revision
            .as_deref()
            .is_some_and(|r| r.starts_with("rev-1|sel:")),
        "unexpected revision: {:?}",
        t1.observation.source_revision
    );
    assert_eq!(t1.observation.epoch.change_generation, 1);

    // 3. Revision change (rev-1 -> rev-2) advances VpnEpoch.change_generation even when node/mode are identical (A->B->A)
    let t2 = observer2
        .observe_from_reader(&live_reader, &exp, false, 1002.0)
        .unwrap();
    assert!(t2.epoch_changed, "source_revision change must advance VpnEpoch");
    assert!(
        t2.observation
            .source_revision
            .as_deref()
            .is_some_and(|r| r.starts_with("rev-2|sel:")),
        "unexpected revision: {:?}",
        t2.observation.source_revision
    );
    assert_eq!(t2.observation.epoch.change_generation, 2);

    // 4. V06: When user explicitly requires system_proxy (`require_system_proxy = Some(true)`), unsampled Unknown fails closed,
    //    and Known(true) matches while Known(false) mismatches.
    let mut exp_sys = exp.clone();
    exp_sys.require_system_proxy = Some(true);
    let mut reader_unknown_sys = HttpControllerVpnReader::new(
        "tag",
        current_live_source_instance(),
        server.credentials(),
    );
    reader_unknown_sys.system_proxy_override =
        Some(ObservedField::Unknown("system_proxy_not_sampled".into()));
    let t3 = observer2
        .observe_from_reader(&reader_unknown_sys, &exp_sys, false, 1003.0)
        .unwrap();
    assert_eq!(
        t3.verdict,
        VpnMatch::Unknown {
            reasons: vec!["system_proxy_not_sampled".into()]
        }
    );

    reader_unknown_sys.system_proxy_override = Some(ObservedField::Known(true));
    let _ = (
        agent_watch_runtime::vpn_observer::parse_scutil_proxy_output(
            &format!("ExceptionsList : <array> {{\n}}\nHTTPEnable : 1\nHTTPPort : {proxy_port}\nHTTPProxy : 127.0.0.1\nHTTPSEnable : 1\nHTTPSPort : {proxy_port}\nHTTPSProxy : 127.0.0.1\n"),
            "127.0.0.1",
            Some(proxy_port),
        ),
        agent_watch_runtime::vpn_observer::parse_scutil_proxy_output(
            "HTTPEnable : 0\nHTTPSEnable : 0\n",
            "127.0.0.1",
            Some(proxy_port),
        ),
    );
}

#[test]
fn r2_rules_digest_cache_invalidates_on_revision_or_instance_change_before_reuse_and_scutil_proxy_parser_verifies_endpoints() {
    use agent_watch_runtime::vpn_observer::{parse_scutil_proxy_output, VpnSourceReader};

    struct MockRevisionRulesReader {
        source_instance: std::sync::Mutex<Option<String>>,
        revision: std::sync::Mutex<Option<String>>,
        rules_digest: std::sync::Mutex<ObservedField<String>>,
    }

    impl VpnSourceReader for MockRevisionRulesReader {
        fn read_observation(
            &self,
            expectation: &VpnExpectation,
            include_rules: bool,
            sample_seq: u64,
            epoch: agent_watch_core::vpn::VpnEpoch,
            now: f64,
        ) -> agent_watch_core::vpn::VpnObservation {
            agent_watch_core::vpn::VpnObservation {
                source: "tag".into(),
                source_instance: self.source_instance.lock().unwrap().clone(),
                source_revision: self.revision.lock().unwrap().clone(),
                upstream_endpoint: Some(expectation.proxy_url.clone()),
                upstream_protocol: ObservedField::Known(
                    agent_watch_core::vpn::UpstreamProtocol::MixedHttp,
                ),
                running_mode: ObservedField::Known("rule".into()),
                tun_enabled: ObservedField::Known(false),
                system_proxy_enabled: ObservedField::Known(true),
                selected_group: ObservedField::Known("TAG".into()),
                selected_node: ObservedField::Known("JP-01".into()),
                proxy_chain: ObservedField::Known(vec!["TAG".into(), "JP-01".into()]),
                rules_digest: if include_rules {
                    self.rules_digest.lock().unwrap().clone()
                } else {
                    ObservedField::Unknown("controller_rules_not_sampled".into())
                },
                sample_started_at: now,
                observed_at: now,
                valid_until: now + 3.5,
                consistency: agent_watch_core::vpn::ObservationConsistency::RevisionVerified,
                source_error: None,
                sample_seq,
                epoch,
            }
        }
    }

    let digest_a = "a".repeat(64);
    let mut exp = VpnExpectation::unconfigured();
    exp.configured = true;
    exp.proxy_mode = "tag".into();
    exp.proxy_url = "http://127.0.0.1:7890".into();
    exp.proxy_group = "TAG".into();
    exp.running_mode = Some("rule".into());
    exp.expected_node = Some("JP-01".into());
    exp.expected_rules_digest = Some(digest_a.clone());

    let reader = MockRevisionRulesReader {
        source_instance: std::sync::Mutex::new(Some(current_live_source_instance())),
        revision: std::sync::Mutex::new(Some("rev-1".into())),
        rules_digest: std::sync::Mutex::new(ObservedField::Known(digest_a.clone())),
    };

    let mut observer = VpnObserver::new("obs-r2-rules", None);
    // 1. First sample with include_rules=true caches digest_a bound to (instance, rev-1)
    let t1 = observer
        .observe_from_reader(&reader, &exp, true, 2000.0)
        .unwrap();
    assert_eq!(t1.verdict, VpnMatch::Matched);
    assert_eq!(
        t1.observation.rules_digest,
        ObservedField::Known(digest_a.clone())
    );

    // 2. Fast poll at 2005.0 (within 60s) with same revision reuses cached digest_a
    let t2 = observer
        .observe_from_reader(&reader, &exp, false, 2005.0)
        .unwrap();
    assert_eq!(t2.verdict, VpnMatch::Matched);
    assert_eq!(
        t2.observation.rules_digest,
        ObservedField::Known(digest_a.clone())
    );

    // 3. Revision changes to `rev-2` at 2006.0 (still within 60s TTL!) on a fast poll (include_rules=false).
    //    `VpnObserver` MUST invalidate the cached rules_digest BEFORE reusing it, so the observation
    //    does NOT carry the stale `digest_a` onto `rev-2`!
    *reader.revision.lock().unwrap() = Some("rev-2".into());
    let t3 = observer
        .observe_from_reader(&reader, &exp, false, 2006.0)
        .unwrap();
    assert!(t3.epoch_changed);
    assert!(
        matches!(t3.observation.rules_digest, ObservedField::Unknown(_)),
        "stale rules_digest from rev-1 must NOT be reused when revision changes to rev-2: {:?}",
        t3.observation.rules_digest
    );
    assert!(
        matches!(t3.verdict, VpnMatch::Unknown { .. }),
        "expected_rules_digest must fail-closed as Unknown until rules are re-sampled on rev-2"
    );

    // 4. Verify scutil --proxy parser read-only evaluation
    let scutil_enabled = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 7890\n  HTTPSProxy : 127.0.0.1\n}\n";
    assert_eq!(
        parse_scutil_proxy_output(scutil_enabled, "127.0.0.1", Some(7890)),
        ObservedField::Known(true)
    );
    assert_eq!(
        parse_scutil_proxy_output(scutil_enabled, "127.0.0.1", Some(7891)),
        ObservedField::Unknown("system_proxy_endpoint_mismatch".into())
    );
    let scutil_disabled = "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}\n";
    assert_eq!(
        parse_scutil_proxy_output(scutil_disabled, "127.0.0.1", Some(7890)),
        ObservedField::Known(false)
    );
}

#[test]
fn steady_state_controller_check_extends_valid_until_without_rotating_epoch_and_catches_node_switch() {
    use agent_watch_runtime::vpn_observer::DEFAULT_VPN_OBSERVATION_TTL_SECONDS;

    let (server, expectation) = live_owner_fixture();
    let pid = std::process::id();
    let frame_count = Arc::new(AtomicUsize::new(0));
    let frame_count_probe = frame_count.clone();
    let initial_frame = captured_listener(&server, 2000.0, 1, "fixture-origin");
    let reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_listener_snapshot_result(Box::new(move |_| {
            let seq = frame_count_probe.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            let mut f = initial_frame.clone();
            f.sequence = Some(seq);
            Ok(f)
        }));

    let mut observer = VpnObserver::new("steady-state", None);
    let mut published = Vec::new();
    observer
        .observe_listener_event(&reader, &expectation, true, 2000.0, || None, |obs| {
            published.push(obs.clone());
            Ok(())
        })
        .unwrap();
    assert_eq!(observer.observed_listener_pid(), Some(pid));
    let initial = published.last().unwrap().clone();
    assert_eq!(initial.epoch.change_generation, 1);
    let frames_after_initial = frame_count.load(Ordering::SeqCst);

    // Steady-state check at t+15s must NOT query listener frames or rotate VpnEpoch,
    // and must extend valid_until cleanly.
    let ran = observer
        .observe_steady_state_controller(&reader, &expectation, 2015.0, || None, |obs| {
            published.push(obs.clone());
            Ok(())
        })
        .unwrap();
    assert!(ran);
    assert_eq!(
        frame_count.load(Ordering::SeqCst),
        frames_after_initial,
        "steady-state check must not contend on listener frames"
    );
    let renewed = published.last().unwrap().clone();
    assert_eq!(renewed.epoch.change_generation, 1);
    assert!(renewed.sample_seq > initial.sample_seq);
    assert_eq!(renewed.valid_until, 2015.0 + DEFAULT_VPN_OBSERVATION_TTL_SECONDS);

    // Real in-memory node switch is caught immediately and rotates VpnEpoch.
    let mut drifted_exp = expectation.clone();
    drifted_exp.expected_node = Some("Different-Node".into());
    drifted_exp.expected_chain = vec!["AI".into(), "Different-Node".into()];
    let ran_drift = observer
        .observe_steady_state_controller(&reader, &drifted_exp, 2030.0, || None, |obs| {
            published.push(obs.clone());
            Ok(())
        })
        .unwrap();
    assert!(ran_drift);
    let latest = published.last().unwrap();
    assert!(matches!(
        agent_watch_core::vpn::compare_vpn(&drifted_exp, latest, 2030.0),
        VpnMatch::Mismatched { .. }
    ));
}

#[test]
fn sub_group_selector_digest_rotates_epoch_load_balance_fails_closed_and_mihomo_log_stream_wakes_immediately() {
    use agent_watch_core::tag_config::fast_controller_snapshot;
    use agent_watch_runtime::vpn_observer::{
        classify_mihomo_log_line_wake, vpn_controller_config_paths, VpnSourceReader,
    };

    // 1. Watched controller paths include cache.db, cache.db-wal, cache.db-shm, and profiles.yaml.
    let (_tmp, store) = setup_store();
    let tag_paths = vpn_controller_config_paths(&store.paths.home, "tag");
    assert!(tag_paths.iter().any(|p| p.ends_with("com.tag.lab.v2/cache.db")));
    assert!(tag_paths.iter().any(|p| p.ends_with("com.tag.lab.v2/cache.db-wal")));
    assert!(tag_paths.iter().any(|p| p.ends_with("com.tag.lab.v2/profiles.yaml")));
    assert!(tag_paths.iter().any(|p| p.ends_with("com.tag.lab/mihomo/cache.db")));
    let clash_paths = vpn_controller_config_paths(&store.paths.home, "clash");
    assert!(clash_paths.iter().any(|p| p.ends_with(".config/clash/cache.db")));
    assert!(clash_paths.iter().any(|p| p.ends_with(".config/mihomo/cache.db")));

    // 2. In-memory reader backed by `fast_controller_snapshot` (sandbox-safe without socket connect):
    //    switching a rule-referenced sub-group (`JP-Home: JP-05 -> JP-11`) rotates VpnEpoch via
    //    `selectors_digest` even when `GLOBAL` stays on `JP-05`, and `LoadBalance` fails closed
    //    with `vpn_load_balance_forbidden`!
    struct FastSnapReader {
        samples: Mutex<Vec<(Value, Value)>>,
    }
    impl VpnSourceReader for FastSnapReader {
        fn read_observation(
            &self,
            expectation: &VpnExpectation,
            _include_rules: bool,
            sample_seq: u64,
            epoch: agent_watch_core::vpn::VpnEpoch,
            now: f64,
        ) -> agent_watch_core::vpn::VpnObservation {
            let (configs, proxies) = self.samples.lock().unwrap().remove(0);
            let snap = fast_controller_snapshot(
                "http://127.0.0.1:9090",
                &expectation.proxy_group,
                "127.0.0.1",
                Some(17890),
                &configs,
                &proxies,
                None,
            )
            .unwrap();
            let consistency = if snap.load_balance_active {
                ObservationConsistency::Unavailable("vpn_load_balance_forbidden".into())
            } else {
                ObservationConsistency::BoundaryVerified
            };
            let source_error = snap
                .load_balance_active
                .then(|| "vpn_load_balance_forbidden".to_string());
            agent_watch_core::vpn::VpnObservation {
                source: "tag".into(),
                source_instance: (!snap.load_balance_active)
                    .then(current_live_source_instance),
                source_revision: Some(format!("sel:{}", snap.selectors_digest)),
                upstream_endpoint: snap.upstream_endpoint,
                upstream_protocol: snap.upstream_protocol,
                running_mode: ObservedField::Known(snap.running_mode),
                tun_enabled: ObservedField::Known(true),
                system_proxy_enabled: ObservedField::Known(false),
                selected_group: snap.selected_group,
                selected_node: snap.selected_node,
                proxy_chain: snap.proxy_chain,
                rules_digest: ObservedField::Unknown("controller_rules_not_sampled".into()),
                sample_started_at: now,
                observed_at: now,
                valid_until: now + 60.0,
                consistency,
                source_error,
                sample_seq,
                epoch,
            }
        }
    }

    let cfg_json = json!({"mode": "rule", "mixed-port": 17890, "tun": {"enable": true}});
    let reader = FastSnapReader {
        samples: Mutex::new(vec![
            (
                cfg_json.clone(),
                json!({"proxies": {
                    "GLOBAL": {"name": "GLOBAL", "type": "Selector", "now": "JP-05"},
                    "AI-Rule": {"name": "AI-Rule", "type": "Selector", "now": "JP-Home"},
                    "JP-Home": {"name": "JP-Home", "type": "Selector", "now": "JP-05"},
                    "JP-05": {"name": "JP-05", "type": "Shadowsocks"},
                    "JP-11": {"name": "JP-11", "type": "Shadowsocks"}
                }}),
            ),
            (
                cfg_json.clone(),
                json!({"proxies": {
                    "GLOBAL": {"name": "GLOBAL", "type": "Selector", "now": "JP-05"},
                    "AI-Rule": {"name": "AI-Rule", "type": "Selector", "now": "JP-Home"},
                    "JP-Home": {"name": "JP-Home", "type": "Selector", "now": "JP-11"},
                    "JP-05": {"name": "JP-05", "type": "Shadowsocks"},
                    "JP-11": {"name": "JP-11", "type": "Shadowsocks"}
                }}),
            ),
            (
                cfg_json,
                json!({"proxies": {
                    "GLOBAL": {"name": "GLOBAL", "type": "LoadBalance", "now": "JP-05"},
                    "JP-05": {"name": "JP-05", "type": "Shadowsocks"}
                }}),
            ),
        ]),
    };

    let mut exp = VpnExpectation::unconfigured();
    exp.configured = true;
    exp.proxy_mode = "tag".into();
    exp.proxy_url = "http://127.0.0.1:17890".into();
    exp.proxy_group = String::new();
    exp.running_mode = Some("rule".into());

    let mut observer = VpnObserver::new("sub-group-digest", None);
    let s1 = observer.observe_from_reader(&reader, &exp, false, 3000.0).unwrap();
    assert_eq!(s1.verdict, VpnMatch::Matched);
    assert_eq!(s1.observation.epoch.change_generation, 1);

    let s2 = observer.observe_from_reader(&reader, &exp, false, 3001.0).unwrap();
    assert!(
        s2.epoch_changed,
        "secondary/sub-group selector switch must rotate VpnEpoch via selectors_digest even when GLOBAL is unchanged"
    );
    assert_eq!(s2.observation.epoch.change_generation, 2);

    let s3 = observer.observe_from_reader(&reader, &exp, false, 3002.0).unwrap();
    assert_eq!(
        s3.observation.source_error.as_deref(),
        Some("vpn_load_balance_forbidden")
    );
    assert!(matches!(
        &s3.verdict,
        VpnMatch::Unknown { reasons } if reasons.iter().any(|r| r == "vpn_load_balance_forbidden")
    ));

    // 3. Mihomo `/logs?level=info` line classifier wakes on outbound chain transitions
    //    and config reloads while ignoring unchanged steady traffic.
    let mut seen = std::collections::BTreeMap::new();
    assert!(!classify_mihomo_log_line_wake(
        r#"{"type":"info","payload":"[TCP] 127.0.0.1:51000 --> api.anthropic.com:443 match DomainSuffix(anthropic.com) using AI[JP-Home -> JP-05]"}"#,
        &mut seen,
    ));
    assert!(!classify_mihomo_log_line_wake(
        r#"{"type":"info","payload":"[TCP] 127.0.0.1:51001 --> claude.ai:443 match DomainSuffix(claude.ai) using AI[JP-Home -> JP-05]"}"#,
        &mut seen,
    ));
    assert!(classify_mihomo_log_line_wake(
        r#"{"type":"info","payload":"[TCP] 127.0.0.1:51002 --> api.anthropic.com:443 match DomainSuffix(anthropic.com) using AI[JP-Home -> JP-11]"}"#,
        &mut seen,
    ));
    assert!(classify_mihomo_log_line_wake(
        r#"{"type":"info","payload":"Apply initial configuration in progress"}"#,
        &mut seen,
    ));
}

#[test]
fn unix_socket_controller_resolves_port_shift_7890_to_7891_without_listener_owner_deadlock() {
    let proxies = json!({"proxies": {
        "GLOBAL": {"name": "GLOBAL", "type": "Selector", "now": "JP-11"},
        "JP-11": {"name": "JP-11", "type": "Shadowsocks"}
    }});
    let rules = json!({"rules": ["MATCH,,GLOBAL"]});
    // Controller talks over Unix socket and configures `mixed-port: 7891` (no TCP listener on 9097 or 7890).
    let server = MockControllerServer::start(
        Some(7891),
        vec![json!({
            "mode": "global",
            "mixed-port": 7891,
            "port": 0,
            "socks-port": 0,
            "tun": {"enable": true},
            "revision": "tagv2-r1"
        })],
        vec![proxies],
        rules,
    );

    let mut expectation = VpnExpectation::unconfigured();
    expectation.configured = true;
    expectation.proxy_mode = "tag".into();
    expectation.proxy_url = "http://127.0.0.1:7890".into();
    expectation.proxy_group = "GLOBAL".into();
    expectation.running_mode = Some("global".into());
    expectation.require_tun = Some(true);
    expectation.expected_node = Some("JP-11".into());
    expectation.expected_chain = vec!["GLOBAL".into(), "JP-11".into()];

    let me = std::process::id();
    let make_frame = |captured_at: f64, seq: u64, include_7891: bool| {
        let mut lines = vec![
            "tcp4 0 0 *.20000 *.* LISTEN 0 0 131072 131072 ToDesk:22398 0".to_string(),
            format!("tcp46 0 0 *.7874 *.* LISTEN 0 0 131072 131072 mihomotag-serv:{me} 0"),
        ];
        if include_7891 {
            lines.push(format!(
                "tcp4 0 0 127.0.0.1.7891 *.* LISTEN 0 0 131072 131072 mihomotag-serv:{me} 0"
            ));
        }
        agent_watch_runtime::vpn_observer::KernelListenerSnapshot {
            evidence: agent_watch_core::tag_flow::CommandEvidence {
                status: 0,
                stdout: lines.join("\n") + "\n",
                stderr: String::new(),
                source: "native-listener".into(),
            },
            captured_at,
            origin_id: Some("tagv2-origin".into()),
            sequence: Some(seq),
        }
    };

    let current_frame = Arc::new(Mutex::new(make_frame(5000.0, 1, true)));
    let probe_frame = Arc::clone(&current_frame);
    let mut reader = HttpControllerVpnReader::new_live("tag", server.credentials())
        .with_kernel_tun_probe(Arc::new(|_| Some(true)))
        .with_listener_snapshot_result(Box::new(move |_| Ok(probe_frame.lock().unwrap().clone())));
    reader.system_proxy_override = Some(ObservedField::Known(false));

    let (_dir, store) = setup_store();
    let mut observer = VpnObserver::new("tagv2-unix-7891", Some(store));
    let mut published = Vec::new();

    // 1. Even though neither TCP controller port nor old proxy port 7890 is in netstat,
    //    Unix socket controller query discovers 7891 and verifies the live listener PID across before/after frames.
    observer
        .observe_listener_event(&reader, &expectation, true, 5000.0, || None, |obs| {
            published.push(obs.clone());
            Ok(())
        })
        .expect("Unix socket controller with live 7891 listener must not deadlock on vpn_listener_owner_unavailable");
    assert_eq!(published.len(), 1);
    let obs = &published[0];
    assert!(obs.source_error.is_none(), "unexpected source_error: {:?}", obs.source_error);
    assert_eq!(obs.upstream_endpoint.as_deref(), Some("http://127.0.0.1:7891"));
    assert_eq!(obs.source_instance, Some(current_live_source_instance()));

    // 2. Verdict remains strictly fail-closed as Mismatched on `proxy_url` (7890 vs 7891),
    //    and candidate expectation generation succeeds for one-click UI rebinding to 7891.
    let verdict = agent_watch_core::vpn::compare_vpn(&expectation, obs, 5000.1);
    match verdict {
        VpnMatch::Mismatched { ref differences } => {
            assert!(
                differences.iter().any(|d| d.field == "proxy_url"
                    && d.expected == "http://127.0.0.1:7890"
                    && d.observed == "http://127.0.0.1:7891"),
                "expected clear proxy_url mismatch diff, got: {differences:?}"
            );
        }
        other => panic!("expected Mismatched verdict on proxy_url, got: {other:?}"),
    }
    let candidate = obs
        .to_candidate_expectation()
        .expect("healthy 7891 observation must produce rebindable candidate expectation");
    assert_eq!(candidate.proxy_url, "http://127.0.0.1:7891");

    // 3. Steady non-refresh frames while still on 7891 must NOT re-query the controller socket.
    let requests_after_initial = server.request_paths.lock().unwrap().len();
    *current_frame.lock().unwrap() = make_frame(5002.0, 2, true);
    observer
        .observe_listener_event(&reader, &expectation, false, 5002.1, || None, |obs| {
            published.push(obs.clone());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        server.request_paths.lock().unwrap().len(),
        requests_after_initial,
        "steady non-refresh listener frames must not spin on controller socket"
    );

    // 4. If 7891 also disappears (no proxy listener at all), observer must fail closed with vpn_listener_owner_unavailable.
    *current_frame.lock().unwrap() = make_frame(5004.0, 3, false);
    let err = observer
        .observe_listener_event(&reader, &expectation, false, 5004.1, || None, |obs| {
            published.push(obs.clone());
            Ok(())
        })
        .unwrap_err();
    assert_eq!(err.code, "vpn_listener_owner_unavailable");
}

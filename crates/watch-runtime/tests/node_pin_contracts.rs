use agent_watch_core::{config::Config, vpn::VpnExpectation};
use agent_watch_runtime::{
    sampler::{pinned_node, selection_drift},
    storage::{Paths, StateStore},
};
use std::{fs, path::PathBuf};
use uuid::Uuid;

struct Home {
    path: PathBuf,
}
impl Home {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("cw-node-pin-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
    fn paths(&self) -> Paths {
        Paths::new(&self.path).unwrap()
    }
    fn write_legacy_baseline(&self, text: &str) {
        let paths = self.paths();
        let store = StateStore::new(paths.clone());
        let dir = paths.watch().join("state");
        fs::create_dir_all(&dir).unwrap();
        store
            .atomic_bytes(&dir.join("baseline.conf"), text.as_bytes(), 0o600)
            .unwrap();
    }
    fn write_config_expectation(&self, configured: bool, group: &str, expected_node: Option<&str>) {
        let paths = self.paths();
        let store = StateStore::new(paths.clone());
        let mut cfg = Config::default_for_new_install();
        cfg.proxy_mode = "tag".into();
        cfg.proxy_url = "http://127.0.0.1:7890".into();
        cfg.proxy_group = group.into();
        cfg.vpn_expectation = Some(VpnExpectation {
            configured,
            proxy_mode: "tag".into(),
            proxy_url: "http://127.0.0.1:7890".into(),
            proxy_group: group.into(),
            expected_node: expected_node.map(str::to_owned),
            ..VpnExpectation::default()
        });
        store
            .atomic_json(&paths.config(), &cfg.value().unwrap())
            .unwrap();
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn configured_vpn_expectation_pins_expected_node_and_ignores_legacy_baseline_conf() {
    let home = Home::new();
    home.write_legacy_baseline("format=2\ntimezone=Asia/Tokyo\ntag_group=GLOBAL\ntag_node=zombie-day1-node\n");
    // Without `config.json` `vpn_expectation`, legacy `baseline.conf` never pins a node.
    assert_eq!(pinned_node(&home.paths(), "GLOBAL"), "");

    // Configured expectation with explicit node pins that node.
    home.write_config_expectation(true, "GLOBAL", Some("node-b"));
    assert_eq!(pinned_node(&home.paths(), "GLOBAL"), "node-b");

    // Choosing "不锁定具体节点" (`expected_node: None`) clears the pin even when `baseline.conf` still exists!
    home.write_config_expectation(true, "GLOBAL", None);
    assert_eq!(pinned_node(&home.paths(), "GLOBAL"), "");
}

#[test]
fn a_group_mismatch_never_pins() {
    let home = Home::new();
    home.write_config_expectation(true, "PROXY", Some("node-a"));
    assert_eq!(pinned_node(&home.paths(), "GLOBAL"), "");
}

#[test]
fn a_missing_or_unconfigured_expectation_yields_no_pin() {
    let home = Home::new();
    assert_eq!(pinned_node(&home.paths(), "GLOBAL"), "");
    home.write_config_expectation(false, "GLOBAL", Some("node-a"));
    assert_eq!(pinned_node(&home.paths(), "GLOBAL"), "");
}

#[test]
fn an_empty_request_group_matches_the_global_pin() {
    let home = Home::new();
    home.write_config_expectation(true, "GLOBAL", Some("node-a"));
    assert_eq!(pinned_node(&home.paths(), ""), "node-a");
}

#[test]
fn drift_requires_both_a_pin_and_a_resolved_selection() {
    // Same node: no drift.
    assert!(!selection_drift("node-a", "node-a"));
    // A real drift: both sides name a real node and they differ.
    assert!(selection_drift("node-a", "node-b"));
    // Guard rail against the historical false-kill path: a pinned expectation
    // with an unresolvable (null) selection is unknown, never a change.
    assert!(!selection_drift("node-a", ""));
    // Without a pin there is nothing to compare against.
    assert!(!selection_drift("", "node-b"));
    assert!(!selection_drift("", ""));
}

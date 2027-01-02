use crate::channel::NetworkBackendKind;
use crate::error::{CoreError, Result};
pub use crate::microkernel_catalog::PolicyValue;
use crate::microkernel_catalog::{
    canonical_policy_id, CatalogRegistry, CellApplicability, FeatureApplicability,
    PolicyRowDeclaration,
};
use crate::network::public_unicast;
use crate::pf_policy::{PfDirectAllowEntry, PfLanPolicy, MACOS_STAFF_GID};
use crate::policy::PolicyCatalog;
use crate::processes::Provider;
use crate::vpn::VpnExpectation;
use crate::vpn_profile::{ManagedVpnConfig, VpnSourceMode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
use url::Url;

pub const MAX_POLICY_MATRIX_AGENTS: usize = 512;
pub const MAX_POLICY_MATRIX_ROWS_PER_AGENT: usize = 512;
pub const MAX_ATOMIC_POLICY_CELL_EDITS: usize = 25_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema: u32,
    pub enabled: bool,
    pub proxy_mode: String,
    pub proxy_group: String,
    pub proxy_url: String,
    pub country: String,
    pub timezone: String,
    pub locale: String,
    pub network_service: String,
    pub online_enabled: bool,
    pub require_ipv6_off: bool,
    pub require_english: bool,
    pub require_stun: bool,
    pub require_dns: bool,
    pub require_pinned_rules: bool,
    #[serde(default)]
    pub require_residential_asn: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_require_ipv6_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_require_stun: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_require_dns: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_require_pinned_rules: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_location_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_require_location_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_browser_location_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_require_browser_location_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_require_ipv6_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_require_stun: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_require_dns: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_require_pinned_rules: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_require_location_off: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agy_require_browser_location_off: Option<bool>,
    pub guard_enabled: bool,
    pub timezone_watchdog: bool,
    pub auto_update: bool,
    pub auto_check_on_open: bool,
    pub return_to_overview_after_launch: bool,
    #[serde(default = "default_true")]
    pub block_external_bypasses: bool,
    pub expected_egress: Vec<String>,
    pub expected_resolvers: Vec<String>,
    /// Legacy prelaunch history policy. It never permits changing a running session's IP.
    pub allow_ip_change: bool,
    /// Per-criterion disposition keyed by each AI service family's own
    /// `{prefix}_close_{criterion}` keys, declared in `PolicyCatalog`.
    ///
    /// Flattened so the on-disk shape is one flat object: a family added to
    /// the catalog extends this map without a new field. Unknown keys are
    /// rejected in `from_value`, which checks every incoming key against the
    /// default document, so flattening silently collecting them is not
    /// reachable.
    #[serde(flatten)]
    pub policy_actions: BTreeMap<String, String>,
    /// The exact OpenAI policy keys explicitly re-approved for Force.
    /// Absence means a pre-migration Force string cannot grant SIGKILL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpt_force_approved_v1: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_backend: Option<NetworkBackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pf_lan_policy: Option<PfLanPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pf_lan_allow_targets: Vec<PfDirectAllowEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pf_exempt_gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pf_keep_windows_on_cutoff: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_expectation: Option<VpnExpectation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_source_mode: Option<VpnSourceMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_vpn: Option<ManagedVpnConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_adopt_claude_desktop: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_adopt_openai_desktop: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_adopt_antigravity_desktop: Option<bool>,
    /// Extensible per-agent privilege and gate checkbox overrides (`"{prefix}_{flag}": bool`)
    /// validated against `agent_registry::AGENT_MANIFESTS`. Allows each existing and future
    /// AI agent to configure independent privileges & network gates with zero cross-agent leakage.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agent_flags: BTreeMap<String, bool>,
    pub update_url: String,
    pub update_public_key: String,
    pub verified_claude_versions: Vec<String>,
    /// Monotonic configuration document revision for optimistic concurrency (`revision_conflict`, §4.4, §4.6).
    /// Omitted on `Config::default()` so historical pinned heartbeat SHA-256 digests remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Authoritative sparse 2D policy matrix `policy_cells[agent_id][policy_id]` (§4.1).
    /// Single source of truth for all `(AgentId, PolicyId)` user selections once migrated to schema 4.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub policy_cells: BTreeMap<String, BTreeMap<String, PolicyValue>>,
    /// Per-agent explicit `"force"` confirmations (`force_approved_cells[agent_id] = [policy_id, ...]`).
    /// Scoped strictly to the confirmed product and row; never copied across columns by presets (§4.5).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub force_approved_cells: BTreeMap<String, Vec<String>>,
    /// Monotonic per-agent conversation-sync policy generation (`conversation_sync_policy_epochs[agent_id]`).
    /// Incremented atomically inside `commit_policy_edit` whenever `(agent_id, "conversation_sync")`
    /// transitions `true -> false`, invalidating all prior auto-sync authorizations even if the sync
    /// vault is temporarily unwritable or the process crashes mid-toggle (R34).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conversation_sync_policy_epochs: BTreeMap<String, u64>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            schema: 1,
            enabled: true,
            proxy_mode: "auto".into(),
            proxy_group: String::new(),
            proxy_url: String::new(),
            country: String::new(),
            timezone: String::new(),
            locale: String::new(),
            network_service: "Wi-Fi".into(),
            online_enabled: true,
            require_ipv6_off: true,
            require_english: true,
            require_stun: false,
            require_dns: false,
            require_pinned_rules: false,
            require_residential_asn: false,
            gpt_require_ipv6_off: None,
            gpt_require_stun: None,
            gpt_require_dns: None,
            gpt_require_pinned_rules: None,
            require_location_off: None,
            gpt_require_location_off: None,
            require_browser_location_off: None,
            gpt_require_browser_location_off: None,
            agy_require_ipv6_off: None,
            agy_require_stun: None,
            agy_require_dns: None,
            agy_require_pinned_rules: None,
            agy_require_location_off: None,
            agy_require_browser_location_off: None,
            guard_enabled: false,
            timezone_watchdog: false,
            auto_update: false,
            auto_check_on_open: true,
            return_to_overview_after_launch: false,
            block_external_bypasses: true,
            expected_egress: Vec::new(),
            expected_resolvers: Vec::new(),
            allow_ip_change: true,
            policy_actions: PolicyCatalog::default_actions(),
            gpt_force_approved_v1: Vec::new(),
            network_backend: None,
            pf_lan_policy: None,
            pf_lan_allow_targets: Vec::new(),
            pf_exempt_gid: None,
            pf_keep_windows_on_cutoff: None,
            vpn_expectation: None,
            vpn_source_mode: None,
            managed_vpn: None,
            auto_adopt_claude_desktop: None,
            auto_adopt_openai_desktop: None,
            auto_adopt_antigravity_desktop: None,
            agent_flags: BTreeMap::new(),
            update_url: String::new(),
            update_public_key: String::new(),
            verified_claude_versions: Vec::new(),
            revision: None,
            policy_cells: BTreeMap::new(),
            force_approved_cells: BTreeMap::new(),
            conversation_sync_policy_epochs: BTreeMap::new(),
        }
    }
}
fn default_true() -> bool {
    true
}

fn invalid(detail: &str) -> CoreError {
    CoreError::new("invalid_config", detail)
}

impl Config {
    pub fn default_for_new_install() -> Self {
        Self::default_for_new_install_in(CatalogRegistry::production())
    }

    /// Pure capability- and catalog-driven Schema-4 initial configuration (R88):
    /// - Zero `agent.id == ...` product-name branches; any newly registered Agent receives
    ///   identical capability-derived cells.
    /// - Zero unconfirmed `"force"` pre-approvals (`force_approved_cells` is strictly empty
    ///   until the user confirms a preset, onboarding plan, or `apply-cells` commit).
    pub fn default_for_new_install_in(catalog: &CatalogRegistry) -> Self {
        let mut policy_cells: BTreeMap<String, BTreeMap<String, PolicyValue>> = BTreeMap::new();

        for agent in catalog.agents() {
            let has_gui_client = agent.clients.iter().any(|c| {
                matches!(
                    c.role,
                    crate::agent_registry::ClientRole::Desktop
                        | crate::agent_registry::ClientRole::Ide
                )
            });
            let supports_hot_reload =
                agent.has_capability(crate::agent_registry::NativeCapability::AccountHotReload);

            for row in catalog.policies() {
                if !catalog.evaluate_cell_applicability(agent, row).is_editable() {
                    continue;
                }
                let val = if let Some(crit) = row.risk_criterion_id {
                    Some(PolicyValue::Text(
                        catalog.unset_risk_action_fallback(agent, crit),
                    ))
                } else {
                    match row.policy_id {
                        "strict_heartbeat" => Some(PolicyValue::Bool(has_gui_client)),
                        "require_exit_on_switch" => Some(PolicyValue::Bool(!supports_hot_reload)),
                        "require_system_location_off"
                        | "require_browser_location_off"
                        | "require_ipv6_off" => Some(PolicyValue::Bool(true)),
                        "conversation_sync" => None,
                        _ => Some(row.unset_effective_fallback.clone()),
                    }
                };
                if let Some(v) = val {
                    policy_cells
                        .entry(agent.id.to_owned())
                        .or_default()
                        .insert(row.policy_id.to_owned(), v);
                }
            }
        }

        Self {
            schema: 4,
            revision: Some(1),
            network_backend: Some(NetworkBackendKind::PfKernel),
            policy_cells,
            force_approved_cells: BTreeMap::new(),
            ..Self::default()
        }
    }

    pub fn set_policy_cell(
        &mut self,
        agent_id: &str,
        policy_id: &str,
        value: PolicyValue,
    ) {
        let canonical = canonical_policy_id(policy_id);
        self.policy_cells
            .entry(agent_id.to_owned())
            .or_default()
            .insert(canonical.to_owned(), value);
    }

    pub fn any_agent_requires_ipv6_off(&self) -> bool {
        if self.is_matrix_authoritative() {
            let catalog = CatalogRegistry::production();
            catalog
                .agents()
                .iter()
                .any(|a| self.effective_bool_policy_in(catalog, a.id, "require_ipv6_off"))
        } else {
            self.require_ipv6_off
                || self.gpt_require_ipv6_off == Some(true)
                || self.agy_require_ipv6_off == Some(true)
        }
    }

    pub fn effective_network_backend(&self) -> NetworkBackendKind {
        match self.network_backend {
            Some(NetworkBackendKind::PfKernel) => NetworkBackendKind::PfKernel,
            _ => NetworkBackendKind::PfKernel,
        }
    }

    pub fn effective_pf_lan_policy(&self) -> PfLanPolicy {
        self.pf_lan_policy.unwrap_or_default()
    }

    pub fn effective_pf_keep_windows_on_cutoff(&self) -> bool {
        self.pf_keep_windows_on_cutoff.unwrap_or(true)
    }

    pub fn requires_backend_migration_setup(&self) -> bool {
        (self.schema < 2 && self.network_backend.is_none())
            || self.network_backend == Some(NetworkBackendKind::NetworkExtension)
    }

    pub fn effective_vpn_source_mode(&self) -> VpnSourceMode {
        self.vpn_source_mode.unwrap_or_else(|| {
            if self.proxy_mode == "managed-vpn" {
                VpnSourceMode::Managed
            } else {
                VpnSourceMode::External
            }
        })
    }

    pub fn managed_relays_via_host_vpn(&self) -> bool {
        self.effective_vpn_source_mode() == VpnSourceMode::Managed
            && self
                .managed_vpn
                .as_ref()
                .is_some_and(|m| m.relay_via_host_vpn)
    }

    pub fn vpn_is_read_only(&self) -> bool {
        self.effective_vpn_source_mode() == VpnSourceMode::External
    }

    pub fn is_matrix_authoritative(&self) -> bool {
        self.schema >= 4 || !self.policy_cells.is_empty()
    }

    pub fn effective_revision(&self) -> u64 {
        self.revision.unwrap_or(0)
    }

    pub fn stored_cell_value(&self, agent_id: &str, policy_id: &str) -> Option<&PolicyValue> {
        let canonical = canonical_policy_id(policy_id);
        self.policy_cells
            .get(agent_id)
            .and_then(|row_map| row_map.get(canonical))
    }

    pub fn is_force_cell_approved(&self, agent_id: &str, policy_id: &str) -> bool {
        let canonical = canonical_policy_id(policy_id);
        if self
            .force_approved_cells
            .get(agent_id)
            .is_some_and(|list| list.iter().any(|p| p == canonical))
        {
            return true;
        }
        // Historical schema 1-3 compatibility before v4 migration:
        if !self.is_matrix_authoritative() {
            if matches!(agent_id, "claude" | "antigravity") {
                return true;
            }
            if agent_id == "chatgpt" {
                if let Some(crit) = canonical.strip_prefix("risk_action.") {
                    let key = format!("gpt_close_{crit}");
                    return self.gpt_force_approved_v1.contains(&key);
                }
            }
        }
        false
    }

    ///Isolated historical schema 1–3 compatibility reader (§8.2).
    /// Used ONLY to read unmigrated schema 1–3 documents or expand them once into `policy_cells`.
    pub fn legacy_compat_cell_value(
        &self,
        catalog: &CatalogRegistry,
        agent_id: &str,
        policy_id: &str,
    ) -> Option<PolicyValue> {
        let agent = catalog.agent(agent_id)?;
        let canonical = canonical_policy_id(policy_id);
        let row = catalog.policy(canonical)?;
        if !catalog.evaluate_cell_applicability(agent, row).is_editable() {
            return None;
        }
        if let Some(crit) = row.risk_criterion_id {
            let fam_id = agent.policy_family_id();
            let act = if PolicyCatalog::family(fam_id).is_some() {
                self.legacy_family_action(fam_id, crit)
            } else {
                catalog.unset_risk_action_fallback(agent, crit)
            };
            return Some(PolicyValue::Text(act));
        }

        if let (Some(prefix), Some(suffix)) = (agent.legacy_config_prefix(), row.legacy_flag_suffix)
        {
            let flag_key = format!("{prefix}_{suffix}");
            if let Some(&v) = self.agent_flags.get(&flag_key) {
                return Some(PolicyValue::Bool(v));
            }
        }

        let val = match canonical {
            "strict_heartbeat" => agent.id == "claude",
            "require_english" => {
                if agent.id == "claude" {
                    self.require_english
                } else {
                    false
                }
            }
            "require_exit_on_switch" => agent.id != "antigravity",
            "require_same_account" => agent.id == "claude",
            "confirm_new_version" => agent.id == "claude",
            "adopt_external" => match agent.id {
                "claude" => self.auto_adopt_claude_desktop.unwrap_or(false),
                "chatgpt" => self.auto_adopt_openai_desktop.unwrap_or(false),
                "antigravity" => self.auto_adopt_antigravity_desktop.unwrap_or(false),
                _ => false,
            },
            "require_residential_asn" => {
                if agent.id == "claude" {
                    self.require_residential_asn
                } else {
                    false
                }
            }
            "require_system_location_off" => match agent.id {
                "chatgpt" => self
                    .gpt_require_location_off
                    .unwrap_or_else(|| self.effective_require_location_off()),
                "antigravity" => self
                    .agy_require_location_off
                    .unwrap_or_else(|| self.effective_require_location_off()),
                "claude" => self.effective_require_location_off(),
                _ => false,
            },
            "require_browser_location_off" => match agent.id {
                "chatgpt" => self
                    .gpt_require_browser_location_off
                    .unwrap_or_else(|| self.effective_require_browser_location_off()),
                "antigravity" => self
                    .agy_require_browser_location_off
                    .unwrap_or_else(|| self.effective_require_browser_location_off()),
                "claude" => self.effective_require_browser_location_off(),
                _ => false,
            },
            "require_ipv6_off" => match agent.id {
                "chatgpt" => self.gpt_require_ipv6_off.unwrap_or(self.require_ipv6_off),
                "antigravity" => self.agy_require_ipv6_off.unwrap_or(self.require_ipv6_off),
                "claude" => self.require_ipv6_off,
                _ => false,
            },
            "require_routing" => match agent.id {
                "chatgpt" => self
                    .gpt_require_pinned_rules
                    .unwrap_or(self.require_pinned_rules),
                "antigravity" => self
                    .agy_require_pinned_rules
                    .unwrap_or(self.require_pinned_rules),
                "claude" => self.require_pinned_rules,
                _ => false,
            },
            "require_dns" => match agent.id {
                "chatgpt" => self.gpt_require_dns.unwrap_or(self.require_dns),
                "antigravity" => self.agy_require_dns.unwrap_or(self.require_dns),
                "claude" => self.require_dns,
                _ => false,
            },
            "require_webrtc" => match agent.id {
                "chatgpt" => self.gpt_require_stun.unwrap_or(self.require_stun),
                "antigravity" => self.agy_require_stun.unwrap_or(self.require_stun),
                "claude" => self.require_stun,
                _ => false,
            },
            "conversation_sync" => return None,
            _ => return None,
        };
        Some(PolicyValue::Bool(val))
    }

    /// One-time migration from schema 1–3 flat fields into authoritative `schema = 4`
    /// `policy_cells[agent_id][policy_id]` with zero cross-column inheritance and zero dual-write (§8.2).
    pub fn expand_legacy_to_policy_cells(&mut self, catalog: &CatalogRegistry) {
        if self.schema >= 4 {
            if self.revision.is_none() {
                self.revision = Some(1);
            }
            return;
        }
        let snapshot = self.clone();
        let mut next_cells = snapshot.policy_cells.clone();
        let mut next_force = snapshot.force_approved_cells.clone();

        for agent in catalog.agents() {
            for row in catalog.policies() {
                let already_set = next_cells
                    .get(agent.id)
                    .is_some_and(|m| m.contains_key(row.policy_id));
                if already_set {
                    continue;
                }
                if let Some(val) = snapshot.legacy_compat_cell_value(catalog, agent.id, row.policy_id)
                {
                    if val.as_str() == Some("force") {
                        let entry = next_force.entry(agent.id.to_owned()).or_default();
                        if !entry.iter().any(|p| p == row.policy_id) {
                            entry.push(row.policy_id.to_owned());
                            entry.sort();
                        }
                    }
                    next_cells
                        .entry(agent.id.to_owned())
                        .or_default()
                        .insert(row.policy_id.to_owned(), val);
                }
            }
        }

        self.schema = 4;
        self.network_backend = Some(NetworkBackendKind::PfKernel);
        self.revision = Some(self.revision.unwrap_or(0).max(1));
        self.policy_cells = next_cells;
        self.force_approved_cells = next_force;

        // Retire legacy per-agent flat fields so old and new keys are never dual-written (§2.2, §8.2).
        self.gpt_require_ipv6_off = None;
        self.gpt_require_stun = None;
        self.gpt_require_dns = None;
        self.gpt_require_pinned_rules = None;
        self.require_location_off = None;
        self.gpt_require_location_off = None;
        self.require_browser_location_off = None;
        self.gpt_require_browser_location_off = None;
        self.agy_require_ipv6_off = None;
        self.agy_require_stun = None;
        self.agy_require_dns = None;
        self.agy_require_pinned_rules = None;
        self.agy_require_location_off = None;
        self.agy_require_browser_location_off = None;
        self.auto_adopt_claude_desktop = None;
        self.auto_adopt_openai_desktop = None;
        self.auto_adopt_antigravity_desktop = None;
        self.agent_flags.clear();
        self.gpt_force_approved_v1.clear();
        self.policy_actions = PolicyCatalog::default_actions();
    }

    /// Resolves the effective value of `(agent_id, policy_id)` against `catalog`.
    /// When `is_matrix_authoritative()` is true, missing cells NEVER inherit from legacy global/Claude keys.
    pub fn effective_cell_value_in(
        &self,
        catalog: &CatalogRegistry,
        agent_id: &str,
        policy_id: &str,
    ) -> Option<PolicyValue> {
        let agent = catalog.agent(agent_id)?;
        let canonical = canonical_policy_id(policy_id);
        let row = catalog.policy(canonical)?;
        let app = catalog.evaluate_cell_applicability(agent, row);
        if !app.is_editable() {
            return None;
        }

        if let Some(stored) = self.stored_cell_value(agent.id, canonical) {
            if let Some(crit) = row.risk_criterion_id {
                let raw_act = stored.as_str().unwrap_or("warn");
                return Some(PolicyValue::Text(self.sanitize_performable_risk_action(
                    catalog, agent, canonical, crit, raw_act, &app,
                )));
            }
            return Some(stored.clone());
        }

        if !self.is_matrix_authoritative() {
            return self.legacy_compat_cell_value(catalog, agent.id, canonical);
        }

        // Unset cell in authoritative matrix mode (§4.1):
        if let Some(crit) = row.risk_criterion_id {
            let fallback = catalog.unset_risk_action_fallback(agent, crit);
            Some(PolicyValue::Text(self.sanitize_performable_risk_action(
                catalog, agent, canonical, crit, &fallback, &app,
            )))
        } else {
            Some(row.unset_effective_fallback.clone())
        }
    }

    fn sanitize_performable_risk_action(
        &self,
        _catalog: &CatalogRegistry,
        agent: &crate::agent_registry::AgentManifest,
        canonical_policy_id: &str,
        _crit: &str,
        candidate: &str,
        app: &CellApplicability,
    ) -> String {
        let allowed = app.allowed_enum_values().unwrap_or(&[]);
        let mut chosen = if allowed.is_empty() || allowed.iter().any(|a| a == candidate) {
            candidate.to_owned()
        } else {
            allowed
                .last()
                .cloned()
                .unwrap_or_else(|| "warn".to_owned())
        };
        if chosen == "force" && !self.is_force_cell_approved(agent.id, canonical_policy_id) {
            chosen = if allowed.iter().any(|a| a == "close") {
                "close".to_owned()
            } else {
                "warn".to_owned()
            };
        }
        chosen
    }

    pub fn effective_bool_policy_in(
        &self,
        catalog: &CatalogRegistry,
        agent_id: &str,
        policy_id: &str,
    ) -> bool {
        self.effective_cell_value_in(catalog, agent_id, policy_id)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    pub fn effective_bool_policy(&self, agent_id: &str, policy_id: &str) -> bool {
        self.effective_bool_policy_in(CatalogRegistry::production(), agent_id, policy_id)
    }

    fn target_agent_id(target: crate::processes::LaunchTarget) -> Option<&'static str> {
        crate::agent_registry::try_manifest_for_target(target).map(|(m, _)| m.id)
    }

    pub fn auto_adopt_desktop_for_family(&self, family: &str) -> bool {
        let catalog = CatalogRegistry::production();
        if let Some(agent) = catalog
            .agent(family)
            .or_else(|| crate::agent_registry::lookup_agent_manifest(family))
        {
            return self.effective_bool_policy_in(catalog, agent.id, "adopt_external");
        }
        false
    }

    pub fn conversation_sync_enabled_for_agent(&self, agent_id: &str) -> bool {
        self.effective_bool_policy(agent_id, "conversation_sync")
    }

    pub fn conversation_sync_enabled_for_agent_in(
        &self,
        catalog: &CatalogRegistry,
        agent_id: &str,
    ) -> bool {
        self.effective_bool_policy_in(catalog, agent_id, "conversation_sync")
    }

    /// Current monotonic conversation-sync permission epoch for `agent_id` (R34).
    pub fn conversation_sync_policy_epoch(&self, agent_id: &str) -> u64 {
        *self
            .conversation_sync_policy_epochs
            .get(agent_id)
            .unwrap_or(&0)
    }

    pub fn require_guard_lease_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        if !self.is_matrix_authoritative()
            && !self
                .agent_flags
                .contains_key(&format!("{aid}_require_guard_lease"))
        {
            return target.protected();
        }
        if target.cli()
            && crate::agent_registry::lookup_agent_manifest(aid).is_some_and(|m| {
                m.clients.iter().any(|c| {
                    matches!(
                        c.role,
                        crate::agent_registry::ClientRole::Desktop
                            | crate::agent_registry::ClientRole::Ide
                    )
                })
            })
        {
            // When a product has both GUI and CLI clients, `strict_heartbeat` gates supervised GUI launch
            // while standalone CLI continues to enforce kernel identity & PF lease checks (§4.3).
            return false;
        }
        self.effective_bool_policy(aid, "strict_heartbeat")
    }

    pub fn require_english_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_english")
    }

    pub fn require_exit_before_switch_for_agent(&self, agent_id: &str) -> bool {
        self.require_exit_before_switch_for_agent_in(CatalogRegistry::production(), agent_id)
    }

    pub fn require_exit_before_switch_for_agent_in(
        &self,
        catalog: &CatalogRegistry,
        agent_id: &str,
    ) -> bool {
        let Some(agent) = catalog
            .agent(agent_id)
            .or_else(|| crate::agent_registry::lookup_agent_manifest(agent_id))
        else {
            return true;
        };
        // Even if the user unchecked `require_exit_on_switch`, a product without
        // native `AccountHotReload` MUST still quiesce/exit before switching (§3.3, §4.2, T21).
        if !agent.has_capability(crate::agent_registry::NativeCapability::AccountHotReload) {
            return true;
        }
        self.effective_cell_value_in(catalog, agent.id, "require_exit_on_switch")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    }

    pub fn require_desktop_cli_same_account_for_agent(&self, agent_id: &str) -> bool {
        let catalog = CatalogRegistry::production();
        let Some(agent) = catalog
            .agent(agent_id)
            .or_else(|| crate::agent_registry::lookup_agent_manifest(agent_id))
        else {
            return false;
        };
        self.effective_bool_policy_in(catalog, agent.id, "require_same_account")
    }

    pub fn require_verified_version_for_agent(&self, agent_id: &str) -> bool {
        let catalog = CatalogRegistry::production();
        let Some(agent) = catalog
            .agent(agent_id)
            .or_else(|| crate::agent_registry::lookup_agent_manifest(agent_id))
        else {
            return false;
        };
        self.effective_bool_policy_in(catalog, agent.id, "confirm_new_version")
    }

    pub fn require_residential_asn_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_residential_asn")
    }

    pub fn is_openai_target(target: crate::processes::LaunchTarget) -> bool {
        matches!(
            target.provider(),
            Provider::Codex | Provider::Chatgpt | Provider::Openai
        )
    }

    pub fn is_antigravity_target(target: crate::processes::LaunchTarget) -> bool {
        matches!(
            target.provider(),
            Provider::Antigravity | Provider::AntigravityIde
        )
    }

    pub fn require_ipv6_off_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_ipv6_off")
    }

    pub fn require_dns_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_dns")
    }

    pub fn require_stun_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_webrtc")
    }

    pub fn require_pinned_rules_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_routing")
    }

    pub fn effective_require_location_off(&self) -> bool {
        self.require_location_off.unwrap_or(true)
    }

    pub fn require_location_off_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_system_location_off")
    }

    pub fn effective_require_browser_location_off(&self) -> bool {
        self.require_browser_location_off.unwrap_or(true)
    }

    pub fn require_browser_location_off_for(&self, target: crate::processes::LaunchTarget) -> bool {
        let Some(aid) = Self::target_agent_id(target) else {
            return false;
        };
        self.effective_bool_policy(aid, "require_browser_location_off")
    }

    /// Resolves effective policy scoped strictly to one `(agent_id, client_id)` (§4.2, T11).
    pub fn resolve_effective_client_policy(
        &self,
        catalog: &CatalogRegistry,
        agent_id: &str,
        client_id: &str,
    ) -> Result<EffectiveClientPolicy> {
        let (agent, Some(client)) = catalog.resolve_target(Some(agent_id), Some(client_id), true)?
        else {
            return Err(CoreError::new("unknown_client", "未找到指定客户端"));
        };
        let mut applicable_features = Vec::new();
        for feat in catalog.features() {
            match catalog.evaluate_feature_applicability(agent, feat) {
                FeatureApplicability::Supported { affected_clients }
                | FeatureApplicability::Required { affected_clients }
                | FeatureApplicability::PerAccountVerified { affected_clients }
                | FeatureApplicability::WarnOnly {
                    affected_clients, ..
                } if affected_clients.iter().any(|c| c == client.client_id) => {
                    applicable_features.push(feat.feature_id.to_owned());
                }
                _ => {}
            }
        }
        let mut cells = BTreeMap::new();
        let mut capability_gaps = Vec::new();
        for row in catalog.policies() {
            let app = catalog.evaluate_cell_applicability(agent, row);
            match &app {
                CellApplicability::Supported {
                    affected_clients, ..
                } => {
                    if affected_clients.iter().any(|c| c == client.client_id) {
                        if let Some(val) =
                            self.effective_cell_value_in(catalog, agent.id, row.policy_id)
                        {
                            cells.insert(row.policy_id.to_owned(), val);
                        }
                    }
                }
                CellApplicability::PartiallySupported {
                    affected_clients,
                    missing_clients,
                    reason_code,
                    ..
                } => {
                    if affected_clients.iter().any(|c| c == client.client_id) {
                        if let Some(val) =
                            self.effective_cell_value_in(catalog, agent.id, row.policy_id)
                        {
                            cells.insert(row.policy_id.to_owned(), val);
                        }
                    } else if missing_clients.iter().any(|c| c == client.client_id)
                        && self
                            .stored_cell_value(agent.id, row.policy_id)
                            .and_then(|v| v.as_bool())
                            == Some(true)
                    {
                        capability_gaps.push((row.policy_id.to_owned(), reason_code.clone()));
                    }
                }
                CellApplicability::Unsupported { reason_code } => {
                    if self
                        .stored_cell_value(agent.id, row.policy_id)
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    {
                        capability_gaps.push((row.policy_id.to_owned(), reason_code.clone()));
                    }
                }
                CellApplicability::NotApplicable { .. } => {}
            }
        }
        Ok(EffectiveClientPolicy {
            agent_id: agent.id.to_owned(),
            client_id: client.client_id.to_owned(),
            role: client.role.as_str().to_owned(),
            applicable_features,
            cells,
            capability_gaps,
        })
    }

    /// 4-way matrix read projection (`all`, `--agent`, `--policy`, `--agent --policy`) (§4.1, §10.1, T26).
    pub fn query_policy_matrix(
        &self,
        catalog: &CatalogRegistry,
        filter_agent: Option<&str>,
        filter_policy: Option<&str>,
    ) -> Result<PolicyMatrixProjection> {
        let selected_agents: Vec<&crate::agent_registry::AgentManifest> = match filter_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => vec![catalog.require_agent(Some(raw))?],
            None => catalog.agents().iter().collect(),
        };

        let selected_policies: Vec<&PolicyRowDeclaration> = match filter_policy
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let row = catalog.policy(raw).ok_or_else(|| {
                    CoreError::new(
                        "unknown_policy",
                        &format!("未知或未注册的权限行标识: '{raw}'"),
                    )
                })?;
                vec![row]
            }
            None => catalog.policies().iter().collect(),
        };

        let mut agents_out = Vec::with_capacity(selected_agents.len());
        let mut cells_out = BTreeMap::new();

        for agent in &selected_agents {
            let mut feat_map = BTreeMap::new();
            for feat in catalog.features() {
                feat_map.insert(
                    feat.feature_id.to_owned(),
                    catalog.evaluate_feature_applicability(agent, feat),
                );
            }
            let clients: Vec<ProjectedClientMeta> = agent
                .clients
                .iter()
                .map(|c| ProjectedClientMeta {
                    client_id: c.client_id.to_owned(),
                    role: c.role.as_str().to_owned(),
                    role_label: c.role_label.to_owned(),
                    launch_target: c.launch_target.map(|t| t.as_str().to_owned()),
                    shared_data_domain: c.shared_data_domain.map(str::to_owned),
                })
                .collect();
            agents_out.push(ProjectedAgentMeta {
                agent_id: agent.id.to_owned(),
                display_name: agent.display_name.to_owned(),
                icon_key: agent.icon_key.to_owned(),
                supports_accounts: agent.supports_accounts(),
                clients,
                feature_applicability: feat_map,
            });

            let mut row_cells = BTreeMap::new();
            for row in &selected_policies {
                let applicability = catalog.evaluate_cell_applicability(agent, row);
                let stored_value = self.stored_cell_value(agent.id, row.policy_id).cloned();
                let effective_value =
                    self.effective_cell_value_in(catalog, agent.id, row.policy_id);
                let selection_state = match (&applicability, &stored_value) {
                    (CellApplicability::Supported { .. } | CellApplicability::PartiallySupported { .. }, Some(_)) => {
                        "set"
                    }
                    (CellApplicability::Supported { .. } | CellApplicability::PartiallySupported { .. }, None) => {
                        if self.is_matrix_authoritative() {
                            "unset"
                        } else {
                            "legacy_projected"
                        }
                    }
                    (CellApplicability::Unsupported { .. }, Some(_))
                    | (CellApplicability::NotApplicable { .. }, Some(_)) => "stored_inactive",
                    (CellApplicability::Unsupported { .. }, None) => "unsupported",
                    (CellApplicability::NotApplicable { .. }, None) => "not_applicable",
                };
                row_cells.insert(
                    row.policy_id.to_owned(),
                    ProjectedPolicyCell {
                        selection_state: selection_state.to_owned(),
                        stored_value,
                        effective_value,
                        force_confirmed: self.is_force_cell_approved(agent.id, row.policy_id),
                        applicability,
                    },
                );
            }
            cells_out.insert(agent.id.to_owned(), row_cells);
        }

        let policies_out: Vec<ProjectedPolicyRowMeta> = selected_policies
            .into_iter()
            .map(|p| {
                let (choices, int_min, int_max, max_text_len) = match &p.domain {
                    crate::microkernel_catalog::PolicyValueDomain::Enum(opts) => (
                        opts.iter().map(|s| (*s).to_owned()).collect(),
                        None,
                        None,
                        None,
                    ),
                    crate::microkernel_catalog::PolicyValueDomain::IntRange { min, max } => {
                        (Vec::new(), Some(*min), Some(*max), None)
                    }
                    crate::microkernel_catalog::PolicyValueDomain::BoundedText { max_len } => {
                        (Vec::new(), None, None, Some(*max_len))
                    }
                    crate::microkernel_catalog::PolicyValueDomain::Boolean => {
                        (Vec::new(), None, None, None)
                    }
                };
                ProjectedPolicyRowMeta {
                    policy_id: p.policy_id.to_owned(),
                    feature_id: p.feature_id.to_owned(),
                    group: p.group.as_str().to_owned(),
                    title: p.title.to_owned(),
                    detail: p.detail.to_owned(),
                    symbol: p.symbol.to_owned(),
                    domain_kind: p.domain.kind_str().to_owned(),
                    enum_choices: choices,
                    int_min,
                    int_max,
                    max_text_len,
                    unset_fallback: Some(p.unset_effective_fallback.clone()),
                    confirm_required_values: p
                        .confirm_required_values
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                }
            })
            .collect();

        let presets_out: Vec<ProjectedPresetMeta> = catalog
            .presets()
            .iter()
            .map(|pr| ProjectedPresetMeta {
                preset_id: pr.preset_id.to_owned(),
                title: pr.title.to_owned(),
                summary: pr.summary.to_owned(),
                symbol: pr.symbol.to_owned(),
                suggested_risk_action: pr.suggested_risk_action.to_owned(),
            })
            .collect();

        Ok(PolicyMatrixProjection {
            catalog_revision: catalog.catalog_revision().to_owned(),
            saved_revision: self.effective_revision(),
            schema: self.schema,
            matrix_authoritative: self.is_matrix_authoritative(),
            agents: agents_out,
            policies: policies_out,
            presets: presets_out,
            cells: cells_out,
        })
    }

    pub fn from_value(value: Value) -> Result<Self> {
        let incoming = value.as_object().ok_or_else(|| invalid("配置必须是对象"))?;
        let mut defaults =
            serde_json::to_value(Self::default()).map_err(|_| invalid("无法构造默认配置"))?;
        let merged = defaults
            .as_object_mut()
            .ok_or_else(|| invalid("默认配置格式无效"))?;
        // The approval, schema-2, and schema-4 matrix fields are intentionally omitted
        // from the empty default document, keeping historical pinned policy digests stable.
        merged.insert("gpt_force_approved_v1".into(), serde_json::json!([]));
        merged.insert("network_backend".into(), Value::Null);
        merged.insert("pf_lan_policy".into(), Value::Null);
        merged.insert("pf_lan_allow_targets".into(), serde_json::json!([]));
        merged.insert("pf_exempt_gid".into(), Value::Null);
        merged.insert("pf_keep_windows_on_cutoff".into(), Value::Null);
        merged.insert("vpn_expectation".into(), Value::Null);
        merged.insert("vpn_source_mode".into(), Value::Null);
        merged.insert("managed_vpn".into(), Value::Null);
        merged.insert("agent_flags".into(), serde_json::json!({}));
        merged.insert("revision".into(), Value::Null);
        merged.insert("policy_cells".into(), serde_json::json!({}));
        merged.insert("force_approved_cells".into(), serde_json::json!({}));
        merged.insert(
            "conversation_sync_policy_epochs".into(),
            serde_json::json!({}),
        );
        for key in [
            "gpt_require_ipv6_off",
            "gpt_require_stun",
            "gpt_require_dns",
            "gpt_require_pinned_rules",
            "require_location_off",
            "gpt_require_location_off",
            "require_browser_location_off",
            "gpt_require_browser_location_off",
            "agy_require_ipv6_off",
            "agy_require_stun",
            "agy_require_dns",
            "agy_require_pinned_rules",
            "agy_require_location_off",
            "agy_require_browser_location_off",
            "auto_adopt_claude_desktop",
            "auto_adopt_openai_desktop",
            "auto_adopt_antigravity_desktop",
        ] {
            merged.insert(key.into(), Value::Null);
        }
        if incoming.keys().any(|k| !merged.contains_key(k)) {
            return Err(invalid("配置包含未知字段"));
        }
        let catalog = CatalogRegistry::production();
        for (key, value) in incoming {
            let default = &merged[key];
            if matches!(
                key.as_str(),
                "gpt_require_ipv6_off"
                    | "gpt_require_stun"
                    | "gpt_require_dns"
                    | "gpt_require_pinned_rules"
                    | "require_location_off"
                    | "gpt_require_location_off"
                    | "require_browser_location_off"
                    | "gpt_require_browser_location_off"
                    | "agy_require_ipv6_off"
                    | "agy_require_stun"
                    | "agy_require_dns"
                    | "agy_require_pinned_rules"
                    | "agy_require_location_off"
                    | "agy_require_browser_location_off"
                    | "auto_adopt_claude_desktop"
                    | "auto_adopt_openai_desktop"
                    | "auto_adopt_antigravity_desktop"
                    | "pf_keep_windows_on_cutoff"
            ) {
                if !value.is_null() && !value.is_boolean() {
                    return Err(invalid(&format!("{key} 必须是布尔值")));
                }
                continue;
            }
            if key == "revision" {
                if !value.is_null() && value.as_u64().is_none() {
                    return Err(invalid("revision 必须是正整数或空"));
                }
                continue;
            }
            if key == "policy_cells" {
                validate_raw_policy_cells(value, catalog)?;
                continue;
            }
            if key == "force_approved_cells" {
                validate_raw_force_approved_cells(value)?;
                continue;
            }
            if key == "conversation_sync_policy_epochs" {
                let Some(map) = value.as_object() else {
                    return Err(invalid("conversation_sync_policy_epochs 必须是对象"));
                };
                if map.len() > MAX_POLICY_MATRIX_AGENTS {
                    return Err(invalid("conversation_sync_policy_epochs 条目超出上限"));
                }
                for (ak, av) in map {
                    if ak.trim().is_empty() || ak.len() > 64 || av.as_u64().is_none() {
                        return Err(invalid("conversation_sync_policy_epochs 包含无效条目"));
                    }
                }
                continue;
            }
            if key == "agent_flags" {
                let Some(map) = value.as_object() else {
                    return Err(invalid("agent_flags 必须是布尔对象"));
                };
                if map.len() > MAX_POLICY_MATRIX_AGENTS * MAX_POLICY_MATRIX_ROWS_PER_AGENT {
                    return Err(invalid("agent_flags 条目超出上限"));
                }
                for (fk, fv) in map {
                    if crate::agent_registry::parse_legacy_agent_flag_key(fk).is_none()
                        || !fv.is_boolean()
                    {
                        return Err(invalid(&format!("无效的 Agent 特权开关配置: {fk}")));
                    }
                }
                continue;
            }
            if default.is_boolean() && !value.is_boolean() {
                return Err(invalid(&format!("{key} 必须是布尔值")));
            }
            if default.is_string() && value.as_str().is_none_or(|s| s.chars().count() > 16_384) {
                return Err(invalid(&format!("{key} 格式错误")));
            }
        }
        merged.extend(incoming.iter().map(|(k, v)| (k.clone(), v.clone())));
        for key in ["expected_egress", "expected_resolvers"] {
            let addresses = merged[key]
                .as_array()
                .filter(|v| v.len() <= 32)
                .ok_or_else(|| invalid("预期地址必须为 IP 列表"))?;
            let addresses = addresses
                .iter()
                .map(|v| {
                    v.as_str()
                        .and_then(public_unicast)
                        .ok_or_else(|| invalid("预期地址必须是有效公网 IP"))
                })
                .collect::<Result<BTreeSet<_>>>()?;
            merged.insert(
                key.into(),
                serde_json::to_value(addresses).map_err(|_| invalid("预期地址格式错误"))?,
            );
        }
        let versions = merged["verified_claude_versions"]
            .as_array()
            .filter(|v| v.len() <= 100)
            .ok_or_else(|| invalid("账号兼容性版本列表无效"))?;
        if versions.iter().any(|v| {
            v.as_str().is_none_or(|s| {
                s.is_empty()
                    || s.len() > 80
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
            })
        }) {
            return Err(invalid("账号兼容性版本列表无效"));
        }
        let mut result: Self =
            serde_json::from_value(defaults).map_err(|_| invalid("配置字段类型无效"))?;
        if !matches!(result.schema, 1..=4)
            || !matches!(
                result.proxy_mode.as_str(),
                "tag"
                    | "flclash"
                    | "clash-verge"
                    | "shadowrocket"
                    | "sing-box"
                    | "clashx"
                    | "surge"
                    | "auto"
                    | "managed-vpn"
            )
        {
            return Err(invalid("不支持的配置版本或代理类型"));
        }
        if result.schema >= 4 && !result.agent_flags.is_empty() {
            return Err(invalid("schema 4 矩阵配置禁止同时写入已退役的 agent_flags"));
        }
        if let Some(ref managed) = result.managed_vpn {
            managed.validate()?;
        }
        if result.pf_lan_allow_targets.len() > 32 {
            return Err(invalid("PF 局域网连接白名单条目超出 32 条上限"));
        }
        for entry in &result.pf_lan_allow_targets {
            entry.validate()?;
        }
        if let Some(gid) = result.pf_exempt_gid {
            if gid < 590 || gid == MACOS_STAFF_GID {
                return Err(invalid("PF 应用反向豁免组 GID 必须 >= 590 且不能与普通登录用户或 staff(20) 重合"));
            }
        }
        if result.schema >= 2
            && matches!(
                result.network_backend,
                None | Some(NetworkBackendKind::Seatbelt)
            )
        {
            let was_legacy_seatbelt = result.schema == 2
                || result.network_backend == Some(NetworkBackendKind::Seatbelt);
            if was_legacy_seatbelt
                && result.guard_enabled
                && result.effective_vpn_source_mode() == VpnSourceMode::External
            {
                let compatible_global_tun = result.vpn_expectation.as_ref().is_some_and(|exp| {
                    exp.configured
                        && exp
                            .running_mode
                            .as_deref()
                            .is_some_and(|m| m.eq_ignore_ascii_case("global"))
                        && exp.require_tun == Some(true)
                });
                if !compatible_global_tun {
                    result.guard_enabled = false;
                }
            }
            result.schema = result.schema.max(3);
            result.network_backend = Some(NetworkBackendKind::PfKernel);
        }
        if let Some(ref mut expectation) = result.vpn_expectation {
            if expectation.proxy_url.is_empty() && !result.proxy_url.is_empty() {
                expectation.proxy_url = result.proxy_url.clone();
            } else if result.proxy_url.is_empty() && !expectation.proxy_url.is_empty() {
                result.proxy_url = expectation.proxy_url.clone();
            }
            if expectation.proxy_mode.is_empty() && !result.proxy_mode.is_empty() {
                expectation.proxy_mode = result.proxy_mode.clone();
            }
            if expectation.proxy_group.is_empty() && !result.proxy_group.is_empty() {
                expectation.proxy_group = result.proxy_group.clone();
            }
            expectation.bind_top_level_authority(
                &result.proxy_mode,
                &result.proxy_url,
                &result.proxy_group,
            )?;
        }
        if !result.country.is_empty()
            && (result.country.len() != 2
                || !result.country.bytes().all(|c| c.is_ascii_uppercase()))
        {
            return Err(invalid("国家必须为两位大写代码"));
        }
        if !result.timezone.is_empty() {
            let parts: Vec<_> = result.timezone.split('/').collect();
            if parts.len() < 2
                || parts.iter().any(|v| {
                    v.is_empty()
                        || !v
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_+-".contains(&c))
                })
            {
                return Err(invalid("无效时区"));
            }
        }
        if !result.locale.is_empty() && !valid_locale(&result.locale) {
            return Err(invalid("无效地区格式"));
        }
        for name in [&result.proxy_group, &result.network_service] {
            if name.chars().count() > 256 || name.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
                return Err(invalid("代理组或网络服务名称无效"));
            }
        }
        if !result.update_url.is_empty() && !valid_https(&result.update_url) {
            return Err(invalid("更新源必须为不含凭据的 HTTPS 地址"));
        }
        if !result.proxy_url.is_empty() && !valid_loopback_proxy(&result.proxy_url) {
            return Err(invalid("诊断代理必须为数字回环 HTTP 入口"));
        }
        for family in PolicyCatalog::families() {
            for criterion in PolicyCatalog::keyed_criteria() {
                let key = family.key(criterion.id);
                let value = result.legacy_family_action(family.id, criterion.id);
                if !family.performable(&value) {
                    return Err(invalid(&format!("{key} 必须为 {}", family.actions.join("、"))));
                }
            }
        }
        let openai = PolicyCatalog::family("openai")
            .ok_or_else(|| invalid("OpenAI 策略目录不可用"))?;
        let keys = PolicyCatalog::keyed_criteria()
            .map(|criterion| openai.key(criterion.id))
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        if result.gpt_force_approved_v1.len() > keys.len()
            || result.gpt_force_approved_v1.iter().any(|key| {
                !keys.contains(key) || !seen.insert(key.clone())
            })
        {
            return Err(invalid("历史 Force 确认记录无效"));
        }
        result.gpt_force_approved_v1.retain(|key| {
            result.policy_actions.get(key).is_some_and(|action| action == "force")
        });
        result.gpt_force_approved_v1.sort();
        let approved = result.gpt_force_approved_v1.iter().cloned().collect::<BTreeSet<_>>();
        for key in &keys {
            if result.policy_actions.get(key).is_some_and(|value| value == "force")
                && !approved.contains(key)
            {
                result.policy_actions.insert(key.clone(), "close".into());
            }
        }
        // Normalize `force_approved_cells` so approvals only survive while that exact cell stays `"force"`.
        result.retain_valid_force_approvals();
        Ok(result)
    }

    fn retain_valid_force_approvals(&mut self) {
        let cells = &self.policy_cells;
        self.force_approved_cells.retain(|agent_id, list| {
            list.retain(|pid| {
                cells
                    .get(agent_id)
                    .and_then(|m| m.get(pid))
                    .and_then(|v| v.as_str())
                    == Some("force")
            });
            list.sort();
            list.dedup();
            !list.is_empty()
        });
    }

    fn legacy_family_action(&self, family: &str, criterion: &str) -> String {
        let Some(family) = PolicyCatalog::family(family) else {
            return String::new();
        };
        let key = family.key(criterion);
        let selected = self
            .policy_actions
            .get(&key)
            .cloned()
            .unwrap_or_else(|| PolicyCatalog::fallback_action(family, criterion).to_string());
        if family.id == "openai"
            && selected == "force"
            && !self.gpt_force_approved_v1.contains(&key)
        {
            "close".to_string()
        } else {
            selected
        }
    }

    pub fn allowed_actions(provider: Provider) -> &'static [&'static str] {
        PolicyCatalog::family_for(provider)
            .map(|family| family.actions)
            .unwrap_or(&["warn"])
    }

    /// Configured action of one agent/family and criterion, resolved via `policy_cells` when
    /// matrix-authoritative and via legacy `policy_actions` otherwise.
    pub fn action(&self, family_or_agent: &str, criterion: &str) -> String {
        let catalog = CatalogRegistry::production();
        if self.is_matrix_authoritative() {
            if let Some(agent) = catalog
                .agent(family_or_agent)
                .or_else(|| crate::agent_registry::lookup_agent_manifest(family_or_agent))
            {
                let pid = format!("risk_action.{criterion}");
                if let Some(val) = self.effective_cell_value_in(catalog, agent.id, &pid) {
                    if let Some(s) = val.as_str() {
                        return s.to_owned();
                    }
                }
            }
        }
        self.legacy_family_action(family_or_agent, criterion)
    }

    /// Resolves risk action for `(agent_id, risk_code)` in any `CatalogRegistry` (including synthetic test agents like `example_cli`).
    pub fn close_action_for_agent_in(
        &self,
        catalog: &CatalogRegistry,
        code: &str,
        agent_id: &str,
    ) -> String {
        let Some(agent) = catalog.agent(agent_id) else {
            return "warn".to_string();
        };
        let Some(criterion) = PolicyCatalog::criterion_for(code) else {
            return "warn".to_string();
        };
        let rank = |act: &str| -> usize {
            match act {
                "force" => 3,
                "close" => 2,
                "warn" => 1,
                _ => 0,
            }
        };
        let eval_single = |crit_id: &str| -> String {
            let pid = format!("risk_action.{crit_id}");
            self.effective_cell_value_in(catalog, agent.id, &pid)
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| catalog.unset_risk_action_fallback(agent, crit_id))
        };
        if criterion.combines.is_empty() {
            return eval_single(criterion.id);
        }
        let mut strictest = "warn".to_string();
        for part in criterion.combines {
            let candidate = eval_single(part);
            if rank(&candidate) > rank(&strictest) {
                strictest = candidate;
            }
        }
        strictest
    }

    pub fn close_action(&self, code: &str, provider: Provider) -> String {
        let catalog = CatalogRegistry::production();
        if self.is_matrix_authoritative() {
            if let Some(agent) = catalog
                .agents()
                .iter()
                .find(|a| a.providers.contains(&provider))
            {
                return self.close_action_for_agent_in(catalog, code, agent.id);
            }
        }
        let Some(family) = PolicyCatalog::family_for(provider) else {
            return "warn".to_string();
        };
        let Some(criterion) = PolicyCatalog::criterion_for(code) else {
            return "warn".to_string();
        };
        let performable = |value: String| -> String {
            if family.performable(&value) {
                value
            } else {
                family.fallback().to_string()
            }
        };
        if criterion.combines.is_empty() {
            return performable(self.action(family.id, criterion.id));
        }
        let mut strictest = String::new();
        for part in criterion.combines {
            let value = self.action(family.id, part);
            if strictest.is_empty() || family.severity(&value) > family.severity(&strictest) {
                strictest = value;
            }
        }
        performable(strictest)
    }

    pub fn value(&self) -> Result<Value> {
        serde_json::to_value(self).map_err(|_| invalid("配置无法序列化"))
    }

    /// Canonical JSON projection of shared network/tunnel/PF settings (excluding UI-only preferences,
    /// document `revision`, and per-agent `policy_cells`) (§2.3, §4.6).
    pub fn shared_network_protection_value(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "guard_enabled": self.guard_enabled,
            "network_backend": self.effective_network_backend(),
            "pf_lan_policy": self.effective_pf_lan_policy(),
            "pf_lan_allow_targets": self.pf_lan_allow_targets,
            "pf_exempt_gid": self.pf_exempt_gid,
            "pf_keep_windows_on_cutoff": self.effective_pf_keep_windows_on_cutoff(),
            "vpn_source_mode": self.effective_vpn_source_mode(),
            "managed_vpn": self.managed_vpn,
            "vpn_expectation": self.vpn_expectation,
            "proxy_mode": self.proxy_mode,
            "proxy_group": self.proxy_group,
            "proxy_url": self.proxy_url,
            "network_service": self.network_service,
            "online_enabled": self.online_enabled,
            "block_external_bypasses": self.block_external_bypasses,
            "expected_egress": self.expected_egress,
            "expected_resolvers": self.expected_resolvers,
            "allow_ip_change": self.allow_ip_change,
            "country": self.country,
            "timezone": self.timezone,
            "locale": self.locale,
        })
    }

    /// Canonical JSON projection of the effective policy affecting a single `agent_id` (§4.6, T06, T43).
    /// Changes to other agents' `policy_cells` or UI-only preferences (`return_to_overview_after_launch`,
    /// `auto_check_on_open`, `auto_update`, `timezone_watchdog`) NEVER alter this projection.
    pub fn effective_agent_policy_value(
        &self,
        catalog: &CatalogRegistry,
        family_or_agent: &str,
    ) -> Result<Value> {
        let agent = catalog
            .agent(family_or_agent)
            .or_else(|| crate::agent_registry::lookup_agent_manifest(family_or_agent))
            .ok_or_else(|| CoreError::new("unknown_agent", "未知产品标识"))?;
        let mut effective_cells = BTreeMap::new();
        for row in catalog.policies() {
            if let Some(val) = self.effective_cell_value_in(catalog, agent.id, row.policy_id) {
                effective_cells.insert(row.policy_id.to_owned(), val.to_json());
            }
        }
        let verified_versions = if agent.id == "claude"
            && self.effective_bool_policy_in(catalog, agent.id, "confirm_new_version")
        {
            self.verified_claude_versions.clone()
        } else {
            Vec::new()
        };
        Ok(json!({
            "agent_id": agent.id,
            "shared_protection": self.shared_network_protection_value(),
            "effective_cells": effective_cells,
            "verified_versions": verified_versions,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveClientPolicy {
    pub agent_id: String,
    pub client_id: String,
    pub role: String,
    pub applicable_features: Vec<String>,
    pub cells: BTreeMap<String, PolicyValue>,
    pub capability_gaps: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedClientMeta {
    pub client_id: String,
    pub role: String,
    pub role_label: String,
    pub launch_target: Option<String>,
    pub shared_data_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedAgentMeta {
    pub agent_id: String,
    pub display_name: String,
    pub icon_key: String,
    pub supports_accounts: bool,
    pub clients: Vec<ProjectedClientMeta>,
    pub feature_applicability: BTreeMap<String, FeatureApplicability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedPolicyRowMeta {
    pub policy_id: String,
    pub feature_id: String,
    pub group: String,
    pub title: String,
    pub detail: String,
    pub symbol: String,
    pub domain_kind: String,
    pub enum_choices: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub int_min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub int_max: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_text_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unset_fallback: Option<PolicyValue>,
    pub confirm_required_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedPresetMeta {
    pub preset_id: String,
    pub title: String,
    pub summary: String,
    pub symbol: String,
    pub suggested_risk_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedPolicyCell {
    pub selection_state: String,
    pub stored_value: Option<PolicyValue>,
    pub effective_value: Option<PolicyValue>,
    pub force_confirmed: bool,
    pub applicability: CellApplicability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMatrixProjection {
    pub catalog_revision: String,
    pub saved_revision: u64,
    pub schema: u32,
    pub matrix_authoritative: bool,
    pub agents: Vec<ProjectedAgentMeta>,
    pub policies: Vec<ProjectedPolicyRowMeta>,
    pub presets: Vec<ProjectedPresetMeta>,
    pub cells: BTreeMap<String, BTreeMap<String, ProjectedPolicyCell>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCellPatch {
    pub agent_id: String,
    pub policy_id: String,
    pub value: PolicyValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyEditScope {
    Cells {
        patches: Vec<PolicyCellPatch>,
    },
    RowBatch {
        policy_id: String,
        agent_ids: Vec<String>,
        value: PolicyValue,
    },
    ColumnPreset {
        agent_id: String,
        preset_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEditRequest {
    #[serde(default)]
    pub expected_catalog_revision: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    pub scope: PolicyEditScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCellDiff {
    pub agent_id: String,
    pub policy_id: String,
    pub old_value: Option<PolicyValue>,
    pub effective_old_value: Option<PolicyValue>,
    pub new_value: PolicyValue,
    pub affected_clients: Vec<String>,
    pub requires_confirmation: bool,
    pub closes_existing_protection: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyExcludedTarget {
    pub agent_id: String,
    pub policy_id: String,
    pub status: String,
    pub reason_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEditPreview {
    pub catalog_revision: String,
    pub base_revision: u64,
    pub proposal_digest: String,
    pub changes: Vec<PolicyCellDiff>,
    pub unchanged: Vec<PolicyCellPatch>,
    pub excluded: Vec<PolicyExcludedTarget>,
    pub uncovered_policies: Vec<String>,
    pub closing_protections: Vec<String>,
    pub required_force_confirmations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEditCommitRequest {
    pub expected_catalog_revision: String,
    pub expected_revision: u64,
    #[serde(default)]
    pub expected_proposal_digest: Option<String>,
    pub scope: PolicyEditScope,
    #[serde(default)]
    pub confirmed_force_cells: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEditCommitReceipt {
    pub catalog_revision: String,
    pub saved_revision: u64,
    pub noop: bool,
    pub applied_changes: Vec<PolicyCellDiff>,
    pub affected_agents: Vec<String>,
}

/// Computes an explicit, finite, non-wildcard `PolicyEditPreview` against `(config, catalog)` (§4.4, §4.5).
pub fn preview_policy_edit(
    config: &Config,
    catalog: &CatalogRegistry,
    request: &PolicyEditRequest,
) -> Result<PolicyEditPreview> {
    if let Some(ref expected_cat) = request.expected_catalog_revision {
        if expected_cat != catalog.catalog_revision() {
            return Err(CoreError::new(
                "catalog_revision_mismatch",
                "目录版本已更新，请重新生成预览差异后再提交",
            ));
        }
    }
    let current_rev = config.effective_revision();
    if let Some(expected_rev) = request.expected_revision {
        if expected_rev != current_rev {
            return Err(CoreError::new(
                "revision_conflict",
                &format!("配置已被其他操作更新（预期修订 {expected_rev}，当前修订 {current_rev}）"),
            ));
        }
    }

    // Materialize a working copy migrated to v4 semantics so `old_value` reflects actual active cells.
    let mut working = config.clone();
    working.expand_legacy_to_policy_cells(catalog);

    let mut candidate_patches: Vec<(String, String, PolicyValue, bool)> = Vec::new(); // (agent_id, policy_id, val, is_direct)
    let mut excluded = Vec::new();
    let mut uncovered_policies = Vec::new();

    match &request.scope {
        PolicyEditScope::Cells { patches } => {
            if patches.len() > MAX_ATOMIC_POLICY_CELL_EDITS {
                return Err(CoreError::new(
                    "batch_budget_exceeded",
                    &format!(
                        "单次原子批次最多允许修改 {MAX_ATOMIC_POLICY_CELL_EDITS} 个交叉点，禁止静默拆单或截断"
                    ),
                ));
            }
            let mut dedup = BTreeMap::<(String, String), PolicyValue>::new();
            for item in patches {
                let agent = catalog.require_agent(Some(&item.agent_id))?;
                let row = catalog.policy(&item.policy_id).ok_or_else(|| {
                    CoreError::new(
                        "unknown_policy",
                        &format!("未知或未注册的权限行标识: '{}'", item.policy_id),
                    )
                })?;
                let key = (agent.id.to_owned(), row.policy_id.to_owned());
                if let Some(prev) = dedup.get(&key) {
                    if prev != &item.value {
                        return Err(CoreError::new(
                            "conflicting_cell_edits",
                            &format!(
                                "同一批次中交叉点 ({}, {}) 存在冲突目标值",
                                agent.id, row.policy_id
                            ),
                        ));
                    }
                    continue;
                }
                dedup.insert(key, item.value.clone());
            }
            for ((aid, pid), val) in dedup {
                candidate_patches.push((aid, pid, val, true));
            }
        }
        PolicyEditScope::RowBatch {
            policy_id,
            agent_ids,
            value,
        } => {
            if agent_ids.len() > MAX_ATOMIC_POLICY_CELL_EDITS {
                return Err(CoreError::new(
                    "batch_budget_exceeded",
                    "整行批量编辑目标超出单次事务预算",
                ));
            }
            let row = catalog.policy(policy_id).ok_or_else(|| {
                CoreError::new(
                    "unknown_policy",
                    &format!("未知或未注册的权限行标识: '{policy_id}'"),
                )
            })?;
            let mut seen_agents = BTreeSet::new();
            for raw_aid in agent_ids {
                let agent = catalog.require_agent(Some(raw_aid))?;
                if !seen_agents.insert(agent.id) {
                    continue;
                }
                candidate_patches.push((
                    agent.id.to_owned(),
                    row.policy_id.to_owned(),
                    value.clone(),
                    false,
                ));
            }
        }
        PolicyEditScope::ColumnPreset {
            agent_id,
            preset_id,
        } => {
            let agent = catalog.require_agent(Some(agent_id))?;
            let preset = catalog.preset(preset_id).ok_or_else(|| {
                CoreError::new(
                    "unknown_preset",
                    &format!("未知或已移除的预设模板: '{preset_id}'"),
                )
            })?;
            let mut covered = BTreeSet::new();
            for &(pid, bval) in preset.suggestions {
                if let Some(row) = catalog.policy(pid) {
                    covered.insert(row.policy_id);
                    candidate_patches.push((
                        agent.id.to_owned(),
                        row.policy_id.to_owned(),
                        PolicyValue::Bool(bval),
                        false,
                    ));
                }
            }
            for row in catalog.policies() {
                if row.risk_criterion_id.is_some() {
                    covered.insert(row.policy_id);
                    // Session unconfirmed criterion preserves its dedicated default ("close") unless explicitly edited (§4.5).
                    let suggested = if row.risk_criterion_id == Some("session")
                        && preset.suggested_risk_action == "force"
                    {
                        "close"
                    } else {
                        preset.suggested_risk_action
                    };
                    candidate_patches.push((
                        agent.id.to_owned(),
                        row.policy_id.to_owned(),
                        PolicyValue::Text(suggested.to_owned()),
                        false,
                    ));
                } else if !covered.contains(row.policy_id) {
                    uncovered_policies.push(row.policy_id.to_owned());
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut unchanged = Vec::new();
    let mut closing_protections = Vec::new();
    let mut required_force_confirmations = Vec::new();

    // Build proposed map per agent to validate dependencies and conflicts before accepting
    let mut proposed_cells = working.policy_cells.clone();

    for (aid, pid, val, is_direct) in candidate_patches {
        let agent = catalog.require_agent(Some(&aid))?;
        let row = catalog
            .policy(&pid)
            .ok_or_else(|| CoreError::new("unknown_policy", "未知权限行"))?;
        let app = catalog.evaluate_cell_applicability(agent, row);

        if !app.is_editable() {
            let status = match &app {
                CellApplicability::NotApplicable { .. } => "not_applicable",
                _ => "unsupported",
            };
            let reason = app.reason_code().unwrap_or("not_applicable").to_owned();
            if is_direct {
                return Err(CoreError::new(
                    if status == "not_applicable" {
                        "policy_not_applicable"
                    } else {
                        "policy_unsupported"
                    },
                    &format!(
                        "交叉点 ({}, {}) 当前不可编辑 ({reason})",
                        agent.id, row.policy_id
                    ),
                ));
            }
            excluded.push(PolicyExcludedTarget {
                agent_id: agent.id.to_owned(),
                policy_id: row.policy_id.to_owned(),
                status: status.to_owned(),
                reason_code: reason,
            });
            continue;
        }

        if !row.domain.validate(&val, app.allowed_enum_values()) {
            if is_direct {
                return Err(CoreError::new(
                    "invalid_policy_value",
                    &format!("交叉点 ({}, {}) 的设定值超出允许范围", agent.id, row.policy_id),
                ));
            }
            excluded.push(PolicyExcludedTarget {
                agent_id: agent.id.to_owned(),
                policy_id: row.policy_id.to_owned(),
                status: "unperformable_value".into(),
                reason_code: "value_outside_allowed_agent_actions".into(),
            });
            continue;
        }

        let stored_old = working.stored_cell_value(agent.id, row.policy_id).cloned();
        let effective_old = working.effective_cell_value_in(catalog, agent.id, row.policy_id);

        if stored_old.as_ref() == Some(&val) {
            unchanged.push(PolicyCellPatch {
                agent_id: agent.id.to_owned(),
                policy_id: row.policy_id.to_owned(),
                value: val,
            });
            continue;
        }

        let closes_existing = match (&effective_old, &val) {
            (Some(PolicyValue::Bool(true)), PolicyValue::Bool(false)) => true,
            (Some(PolicyValue::Text(old_act)), PolicyValue::Text(new_act)) => {
                risk_severity_rank(new_act) < risk_severity_rank(old_act)
            }
            _ => false,
        };
        if closes_existing {
            closing_protections.push(format!("{}:{}", agent.id, row.policy_id));
        }

        let requires_confirmation = val
            .as_str()
            .is_some_and(|s| row.confirm_required_values.contains(&s))
            && !working.is_force_cell_approved(agent.id, row.policy_id);
        if requires_confirmation {
            required_force_confirmations.push(format!("{}:{}", agent.id, row.policy_id));
        }

        proposed_cells
            .entry(agent.id.to_owned())
            .or_default()
            .insert(row.policy_id.to_owned(), val.clone());

        changes.push(PolicyCellDiff {
            agent_id: agent.id.to_owned(),
            policy_id: row.policy_id.to_owned(),
            old_value: stored_old,
            effective_old_value: effective_old,
            new_value: val,
            affected_clients: app.affected_clients().to_vec(),
            requires_confirmation,
            closes_existing_protection: closes_existing,
        });
    }

    // Validate inter-policy dependencies and conflicts for every touched agent
    let touched_agents: BTreeSet<&str> = changes.iter().map(|c| c.agent_id.as_str()).collect();
    for aid in touched_agents {
        if let Some(agent_map) = proposed_cells.get(aid) {
            for row in catalog.policies() {
                let is_on = agent_map
                    .get(row.policy_id)
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !is_on {
                    continue;
                }
                for &dep in row.depends_on_policies {
                    let dep_on = agent_map
                        .get(dep)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if !dep_on {
                        return Err(CoreError::new(
                            "policy_dependency_unmet",
                            &format!(
                                "启用 ({aid}, {}) 需要先启用依赖项 {dep}",
                                row.policy_id
                            ),
                        ));
                    }
                }
                for &conf in row.conflicts_with_policies {
                    let conf_on = agent_map
                        .get(conf)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if conf_on {
                        return Err(CoreError::new(
                            "policy_conflict",
                            &format!("({aid}, {}) 与互斥项 {conf} 不能同时开启", row.policy_id),
                        ));
                    }
                }
            }
        }
    }

    let proposal_digest = compute_proposal_digest(
        catalog.catalog_revision(),
        current_rev,
        &changes,
        &excluded,
    );

    Ok(PolicyEditPreview {
        catalog_revision: catalog.catalog_revision().to_owned(),
        base_revision: current_rev,
        proposal_digest,
        changes,
        unchanged,
        excluded,
        uncovered_policies,
        closing_protections,
        required_force_confirmations,
    })
}

/// Applies a previewed `PolicyEditCommitRequest` atomically onto `Config`, returning the updated
/// `(Config, PolicyEditCommitReceipt)` without disk writes when `changes.is_empty()` (§4.4).
pub fn commit_policy_edit(
    config: &Config,
    catalog: &CatalogRegistry,
    commit: &PolicyEditCommitRequest,
) -> Result<(Config, PolicyEditCommitReceipt)> {
    let preview = preview_policy_edit(
        config,
        catalog,
        &PolicyEditRequest {
            expected_catalog_revision: Some(commit.expected_catalog_revision.clone()),
            expected_revision: Some(commit.expected_revision),
            scope: commit.scope.clone(),
        },
    )?;

    if let Some(ref exp_digest) = commit.expected_proposal_digest {
        if exp_digest != &preview.proposal_digest {
            return Err(CoreError::new(
                "proposal_mismatch",
                "提交的修改清单摘要与当前预览结果不一致，请重新确认差异",
            ));
        }
    }

    let confirmed_set: BTreeSet<&str> = commit
        .confirmed_force_cells
        .iter()
        .map(String::as_str)
        .collect();
    for req_cell in &preview.required_force_confirmations {
        if !confirmed_set.contains(req_cell.as_str()) {
            return Err(CoreError::new(
                "force_confirmation_required",
                &format!("新选择的强退动作 ({req_cell}) 需要显式确认"),
            ));
        }
    }
    for extra in &confirmed_set {
        let matches_target = preview.changes.iter().any(|c| {
            format!("{}:{}", c.agent_id, c.policy_id) == *extra
                && c.new_value.as_str() == Some("force")
        });
        if !matches_target {
            return Err(CoreError::new(
                "force_confirmation_invalid",
                &format!("Force 确认参数 '{extra}' 与本次实际设置为 force 的交叉点不一致"),
            ));
        }
    }

    if preview.changes.is_empty() {
        return Ok((
            config.clone(),
            PolicyEditCommitReceipt {
                catalog_revision: preview.catalog_revision,
                saved_revision: config.effective_revision(),
                noop: true,
                applied_changes: Vec::new(),
                affected_agents: Vec::new(),
            },
        ));
    }

    let mut next = config.clone();
    next.expand_legacy_to_policy_cells(catalog);

    let mut affected_agents_set = BTreeSet::new();
    for diff in &preview.changes {
        affected_agents_set.insert(diff.agent_id.clone());
        next.policy_cells
            .entry(diff.agent_id.clone())
            .or_default()
            .insert(diff.policy_id.clone(), diff.new_value.clone());
        if diff.new_value.as_str() == Some("force") {
            let list = next
                .force_approved_cells
                .entry(diff.agent_id.clone())
                .or_default();
            if !list.iter().any(|p| p == &diff.policy_id) {
                list.push(diff.policy_id.clone());
                list.sort();
            }
        }
        // R34: Turning `(agent_id, "conversation_sync")` OFF atomically bumps that agent's
        // persisted `conversation_sync_policy_epochs[agent_id]` inside the same Config commit,
        // permanently invalidating any older auto-sync permits across crashes or vault write errors.
        if diff.policy_id == "conversation_sync"
            && diff.effective_old_value == Some(PolicyValue::Bool(true))
            && diff.new_value == PolicyValue::Bool(false)
        {
            let ep = next
                .conversation_sync_policy_epochs
                .entry(diff.agent_id.clone())
                .or_insert(0);
            *ep = ep.saturating_add(1);
        }
    }
    next.retain_valid_force_approvals();
    let next_rev = config.effective_revision().saturating_add(1);
    next.revision = Some(next_rev);

    Ok((
        next,
        PolicyEditCommitReceipt {
            catalog_revision: preview.catalog_revision,
            saved_revision: next_rev,
            noop: false,
            applied_changes: preview.changes,
            affected_agents: affected_agents_set.into_iter().collect(),
        },
    ))
}

fn risk_severity_rank(act: &str) -> u8 {
    match act {
        "force" => 3,
        "close" => 2,
        "warn" => 1,
        _ => 0,
    }
}

fn compute_proposal_digest(
    catalog_revision: &str,
    base_revision: u64,
    changes: &[PolicyCellDiff],
    excluded: &[PolicyExcludedTarget],
) -> String {
    use sha2::{Digest, Sha256};
    let payload = json!({
        "cat": catalog_revision,
        "rev": base_revision,
        "changes": changes,
        "excluded": excluded,
    });
    let digest = Sha256::digest(payload.to_string().as_bytes());
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("prop-{hex}")
}

fn validate_raw_policy_cells(value: &Value, catalog: &CatalogRegistry) -> Result<()> {
    let Some(outer) = value.as_object() else {
        return Err(invalid("policy_cells 必须是二维键值对象"));
    };
    if outer.len() > MAX_POLICY_MATRIX_AGENTS {
        return Err(invalid("policy_cells 产品列数量超出上限"));
    }
    for (aid, row_val) in outer {
        if aid.is_empty()
            || aid.len() > 64
            || !aid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(invalid(&format!("policy_cells 包含非法产品标识: {aid}")));
        }
        let Some(inner) = row_val.as_object() else {
            return Err(invalid(&format!("policy_cells.{aid} 必须是对象")));
        };
        if inner.len() > MAX_POLICY_MATRIX_ROWS_PER_AGENT {
            return Err(invalid(&format!("policy_cells.{aid} 权限行数量超出上限")));
        }
        let known_agent = catalog.agent(aid);
        for (pid, cell_json) in inner {
            if pid.is_empty()
                || pid.len() > 80
                || !pid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(invalid(&format!("policy_cells.{aid} 包含非法权限行键: {pid}")));
            }
            let Some(pv) = PolicyValue::from_json(cell_json) else {
                return Err(invalid(&format!(
                    "policy_cells.{aid}.{pid} 值类型无效（仅支持布尔、字符串或整数）"
                )));
            };
            if let PolicyValue::Text(ref s) = pv {
                if s.chars().count() > 1024 || s.chars().any(char::is_control) {
                    return Err(invalid(&format!("policy_cells.{aid}.{pid} 文本值格式无效")));
                }
            }
            if let Some(row) = catalog.policy(pid) {
                let allowed_subset = known_agent.and_then(|ag| {
                    let app = catalog.evaluate_cell_applicability(ag, row);
                    if app.is_editable() {
                        app.allowed_enum_values().map(|s| s.to_vec())
                    } else {
                        None
                    }
                });
                if !row.domain.validate(&pv, allowed_subset.as_deref()) {
                    return Err(invalid(&format!(
                        "policy_cells.{aid}.{pid} 的配置值不符合该权限行值域"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_raw_force_approved_cells(value: &Value) -> Result<()> {
    let Some(outer) = value.as_object() else {
        return Err(invalid("force_approved_cells 必须是对象"));
    };
    if outer.len() > MAX_POLICY_MATRIX_AGENTS {
        return Err(invalid("force_approved_cells 条目超出上限"));
    }
    for (aid, arr_val) in outer {
        if aid.is_empty() || aid.len() > 64 {
            return Err(invalid("force_approved_cells 产品标识无效"));
        }
        let Some(arr) = arr_val.as_array() else {
            return Err(invalid("force_approved_cells 列表格式无效"));
        };
        if arr.len() > MAX_POLICY_MATRIX_ROWS_PER_AGENT
            || arr
                .iter()
                .any(|v| v.as_str().is_none_or(|s| s.is_empty() || s.len() > 80))
        {
            return Err(invalid("force_approved_cells 权限标识无效"));
        }
    }
    Ok(())
}

fn valid_locale(value: &str) -> bool {
    let (base, options) = value
        .split_once('@')
        .map_or((value, None), |(base, options)| (base, Some(options)));
    if options.is_some_and(|v| {
        v.is_empty()
            || !v
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_=;".contains(&c))
    }) {
        return false;
    }
    let Some((language, country)) = base.split_once('_') else {
        return false;
    };
    (2..=3).contains(&language.len())
        && language.bytes().all(|c| c.is_ascii_lowercase())
        && country.len() == 2
        && country.bytes().all(|c| c.is_ascii_uppercase())
}
pub fn valid_https(value: &str) -> bool {
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some((scheme, authority)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.starts_with('/')
        || authority.contains('\\')
    {
        return false;
    }
    Url::parse(value).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
    })
}
pub fn valid_loopback_proxy(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.scheme() != "http"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    let Some((_, authority_path)) = value.split_once("://") else {
        return false;
    };
    let (authority, path) = authority_path
        .split_once('/')
        .map_or((authority_path, ""), |(a, p)| (a, p));
    if !path.is_empty() || authority.contains('@') {
        return false;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(host);
    port.parse::<u16>().is_ok_and(|port| port > 0)
        && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn defaults_and_explicit_disable_survive_roundtrip() {
        let default = Config::from_value(json!({})).unwrap();
        assert!(default.enabled && default.online_enabled);
        assert!(!default.guard_enabled && !default.timezone_watchdog);
        assert_eq!(default.proxy_mode, "auto");
        assert!(default.country.is_empty());
        let disabled = Config::from_value(json!({"enabled":false,"guard_enabled":false})).unwrap();
        assert!(!disabled.enabled && !disabled.guard_enabled);
        assert_eq!(
            Config::from_value(disabled.value().unwrap()).unwrap(),
            disabled
        );
    }
    #[test]
    fn types_names_and_regions_are_validated() {
        for bad in [
            json!({"unknown":true}),
            json!({"schema":true}),
            json!({"schema":1.0}),
            json!({"enabled":1}),
            json!({"country":"jp"}),
            json!({"timezone":"../Tokyo"}),
            json!({"locale":"ja_jp"}),
            json!({"network_service":"Wi-Fi\nother"}),
            json!({"verified_claude_versions":["bad version"]}),
        ] {
            assert_eq!(Config::from_value(bad).unwrap_err().code, "invalid_config");
        }
        assert!(Config::from_value(
            json!({"country":"JP","timezone":"Asia/Tokyo","locale":"en_JP@calendar=gregorian"})
        )
        .is_ok());
    }
    #[test]
    fn proxy_must_be_explicit_numeric_loopback() {
        for good in [
            "http://127.0.0.1:7890",
            "http://127.0.0.1:80/",
            "http://[::1]:7890/",
        ] {
            assert!(valid_loopback_proxy(good), "{good}");
        }
        for bad in [
            "http://localhost:7890",
            "http://127.1:7890",
            "http://0x7f000001:7890",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:7890/./",
            "http://user@127.0.0.1:7890",
            "socks5://127.0.0.1:7890",
        ] {
            assert!(!valid_loopback_proxy(bad), "{bad}");
        }
    }
    #[test]
    fn addresses_are_deduplicated_and_multicast_is_not_an_exit() {
        let good =
            Config::from_value(json!({"expected_egress":["8.8.8.8","1.1.1.1","8.8.8.8"]})).unwrap();
        assert_eq!(good.expected_egress, ["1.1.1.1", "8.8.8.8"]);
        for value in ["224.0.0.1", "192.168.1.1", "ff02::1"] {
            assert!(Config::from_value(json!({"expected_resolvers":[value]})).is_err());
        }
    }
    #[test]
    fn https_requires_a_real_authority_and_no_credentials() {
        for good in [
            "https://example.test/releases",
            "https://example.test/releases?channel=stable",
        ] {
            assert!(valid_https(good));
        }
        for bad in [
            "http://example.test",
            "https:///example.test",
            "https:example.test",
            "https://user:secret@example.test",
            "https://example.test/#fragment",
            "https://example.test/\npath",
        ] {
            assert!(!valid_https(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod protection_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn probe_blocking_defaults_to_off_and_policy_defaults_to_force() {
        let config = Config::from_value(json!({})).unwrap();
        assert!(!config.require_dns && !config.require_stun);
        for criterion in ["ip", "cn", "dns", "webrtc"] {
            // Claude defaults to "force" as declared by its policy family contract.
            // OpenAI defaults to "close" (normal process exit).
            assert_eq!(config.action("claude", criterion), "force");
            assert_eq!(config.action("openai", criterion), "close");
        }

        // Explicit user configuration requesting close on Claude is respected
        let explicit_close = Config::from_value(json!({
            "claude_close_ip": "close",
            "claude_close_cn": "warn"
        })).unwrap();
        assert_eq!(explicit_close.action("claude", "ip"), "close");
        assert_eq!(explicit_close.action("claude", "cn"), "warn");
        assert_eq!(explicit_close.action("claude", "dns"), "force"); // unconfigured remains default force
    }
    #[test]
    fn close_actions_accept_only_the_three_documented_values() {
        let warn = Config::from_value(json!({
            "claude_close_ip":"warn","claude_close_cn":"close",
            "claude_close_dns":"warn","claude_close_webrtc":"close"
        }))
        .unwrap();
        assert_eq!(warn.action("claude", "ip"), "warn");
        assert_eq!(warn.action("claude", "cn"), "close");
        for bad in [
            json!({"claude_close_ip":"kill"}),
            json!({"claude_close_dns":"FORCE"}),
            json!({"claude_close_webrtc":true}),
        ] {
            assert_eq!(Config::from_value(bad).unwrap_err().code, "invalid_config");
        }
    }
    #[test]
    fn gpt_policy_closes_by_default_and_is_configured_independently() {
        let config = Config::from_value(json!({})).unwrap();
        for code in [
            "egress_ip_changed",
            "egress_country_cn",
            "dns_egress_changed",
            "webrtc_egress_changed",
        ] {
            assert_eq!(config.close_action(code, Provider::Codex), "close");
            assert_eq!(config.close_action(code, Provider::Chatgpt), "close");
            assert_eq!(config.close_action(code, Provider::Claude), "force");
        }
        // Each service reads only its own family: setting one never moves
        // the other.
        let split = Config::from_value(json!({"claude_close_cn":"warn","gpt_close_ip":"warn"})).unwrap();
        assert_eq!(split.close_action("egress_country_cn", Provider::Claude), "warn");
        assert_eq!(split.close_action("egress_ip_changed", Provider::Chatgpt), "warn");
        assert_eq!(split.close_action("egress_ip_changed", Provider::Claude), "force");
        assert_eq!(split.close_action("egress_country_cn", Provider::Codex), "close");

        // When Claude is explicitly configured for close, it returns close
        let explicit_claude_close = Config::from_value(json!({
            "claude_close_ip": "close",
            "claude_close_cn": "warn"
        })).unwrap();
        assert_eq!(explicit_claude_close.close_action("egress_ip_changed", Provider::Claude), "close");
        assert_eq!(explicit_claude_close.close_action("egress_country_cn", Provider::Claude), "warn");
        assert_eq!(explicit_claude_close.close_action("egress_ip_changed", Provider::Chatgpt), "close");
        // Codes are resolved inside the family, and the stricter of two
        // drifting probe families wins.
        let strict =
            Config::from_value(json!({"claude_close_dns":"warn","claude_close_webrtc":"close"}))
                .unwrap();
        assert_eq!(
            strict.close_action("dns_and_webrtc_egress_changed", Provider::Claude),
            "close"
        );
        // A legacy OpenAI Force value is not new explicit consent.
        let legacy =
            Config::from_value(json!({"gpt_close_cn":"force","gpt_close_ip":"close"})).unwrap();
        assert_eq!(legacy.close_action("egress_country_cn", Provider::Codex), "close");
        let forced = Config::from_value(json!({
            "gpt_close_cn":"force","gpt_close_ip":"close",
            "gpt_force_approved_v1":["gpt_close_cn"]
        })).unwrap();
        assert_eq!(forced.close_action("egress_country_cn", Provider::Codex), "force");
        assert_eq!(forced.close_action("egress_ip_changed", Provider::Chatgpt), "close");
        for bad in [
            json!({"gpt_close_ip":"kill"}),
            json!({"gpt_close_cn":true}),
            json!({"gpt_close_cn":"FORCE"}),
        ] {
            assert_eq!(Config::from_value(bad).unwrap_err().code, "invalid_config");
        }
        // Even a manually constructed stale configuration has no OpenAI
        // Force authority without its per-key grant.
        let mut stale = Config::default();
        stale
            .policy_actions
            .insert("gpt_close_webrtc".into(), "force".into());
        assert_eq!(stale.close_action("webrtc_egress_changed", Provider::Codex), "close");
        assert_eq!(stale.close_action("webrtc_egress_changed", Provider::Claude), "force");
    }
    #[test]
    fn a_family_added_to_the_catalog_is_validated_and_resolved_without_an_edit() {
        // The catalog is the single declaration: every family in it is
        // defaulted, validated against its own actions, and resolvable.
        for family in PolicyCatalog::families() {
            for criterion in PolicyCatalog::keyed_criteria() {
                let config = Config::from_value(json!({})).unwrap();
                // A criterion may pin its own default (an unestablished
                // session keeps the historical normal exit even where the
                // family defaults to something stricter), so the declared
                // fallback — not the family default alone — is the contract.
                assert_eq!(
                    config.action(family.id, criterion.id),
                    PolicyCatalog::fallback_action(family, criterion.id)
                );
                for action in family.actions {
                    let key = family.key(criterion.id);
                    let stored = Config::from_value(json!({ key: action })).unwrap();
                    assert_eq!(
                        stored.action(family.id, criterion.id),
                        if family.id == "openai" && *action == "force" { "close" } else { *action }
                    );
                }
                let rejected = family.key(criterion.id);
                assert_eq!(
                    Config::from_value(json!({ rejected: "kill" })).unwrap_err().code,
                    "invalid_config"
                );
            }
        }
        // An undeclared family's key is not a config field at all.
        assert_eq!(
            Config::from_value(json!({"gemini_close_ip": "warn"}))
                .unwrap_err()
                .code,
            "invalid_config"
        );
    }
    #[test]
    fn saved_configuration_preserves_explicit_actions_and_does_not_revert_to_default_close() {
        let original = Config::from_value(json!({
            "claude_close_ip": "force",
            "claude_close_cn": "close",
            "gpt_close_cn": "warn"
        })).unwrap();

        let serialized = original.value().unwrap();
        assert_eq!(serialized["claude_close_ip"], "force");
        assert_eq!(serialized["claude_close_cn"], "close");
        assert_eq!(serialized["gpt_close_cn"], "warn");

        let reloaded = Config::from_value(serialized).unwrap();
        assert_eq!(reloaded.action("claude", "ip"), "force");
        assert_eq!(reloaded.action("claude", "cn"), "close");
        assert_eq!(reloaded.action("openai", "cn"), "warn");
        // Unconfigured fields remain their family default ("force" for Claude, "close" for OpenAI)
        assert_eq!(reloaded.action("claude", "dns"), "force");
        assert_eq!(reloaded.action("openai", "ip"), "close");
    }

    #[test]
    fn openai_prelaunch_requirements_fall_back_to_global_and_override_independently() {
        use crate::processes::LaunchTarget;

        let defaults = Config::from_value(json!({
            "require_ipv6_off": true,
            "require_dns": true,
            "require_stun": false,
            "require_pinned_rules": true
        }))
        .unwrap();
        assert!(defaults.require_ipv6_off_for(LaunchTarget::ClaudeDesktop));
        assert!(defaults.require_ipv6_off_for(LaunchTarget::ChatgptDesktop));
        assert!(defaults.require_dns_for(LaunchTarget::CodexDesktop));
        assert!(!defaults.require_stun_for(LaunchTarget::ChatgptDesktop));
        assert!(defaults.require_pinned_rules_for(LaunchTarget::CodexCli));

        let customized = Config::from_value(json!({
            "require_ipv6_off": true,
            "require_dns": true,
            "require_stun": false,
            "require_pinned_rules": true,
            "gpt_require_ipv6_off": false,
            "gpt_require_dns": false,
            "gpt_require_stun": true,
            "gpt_require_pinned_rules": false
        }))
        .unwrap();
        assert!(customized.require_ipv6_off_for(LaunchTarget::ClaudeDesktop));
        assert!(!customized.require_ipv6_off_for(LaunchTarget::ChatgptDesktop));
        assert!(customized.require_dns_for(LaunchTarget::ClaudeDesktop));
        assert!(!customized.require_dns_for(LaunchTarget::CodexDesktop));
        assert!(!customized.require_stun_for(LaunchTarget::ClaudeDesktop));
        assert!(customized.require_stun_for(LaunchTarget::ChatgptDesktop));
        assert!(customized.require_pinned_rules_for(LaunchTarget::ClaudeDesktop));
        assert!(!customized.require_pinned_rules_for(LaunchTarget::CodexDesktop));
    }

    #[test]
    fn new_install_defaults_all_agents_by_capability_without_unconfirmed_force_grants() {
        let new_install = Config::default_for_new_install();
        assert_eq!(new_install.schema, 4);
        assert!(new_install.is_matrix_authoritative());
        assert!(new_install.force_approved_cells.is_empty());
        assert!(new_install.gpt_force_approved_v1.is_empty());
        for code in [
            "egress_ip_changed",
            "egress_country_cn",
            "egress_country_changed",
            "egress_city_changed",
            "egress_asn_changed",
            "egress_hosting_risk",
            "dns_egress_changed",
            "webrtc_egress_changed",
        ] {
            assert_eq!(new_install.close_action(code, Provider::Claude), "close", "{code}");
            assert_eq!(new_install.close_action(code, Provider::Chatgpt), "close", "{code}");
            assert_eq!(new_install.close_action(code, Provider::Codex), "close", "{code}");
            assert_eq!(new_install.close_action(code, Provider::Antigravity), "close", "{code}");
        }
        let roundtripped = Config::from_value(new_install.value().unwrap()).unwrap();
        assert_eq!(roundtripped, new_install);
    }

    #[test]
    fn block_external_bypasses_defaults_true_and_supports_explicit_toggle() {
        assert!(Config::default().block_external_bypasses);
        assert!(Config::default_for_new_install().block_external_bypasses);
        let legacy_missing = Config::from_value(json!({"schema": 1})).unwrap();
        assert!(legacy_missing.block_external_bypasses);

        let explicit_off = Config::from_value(json!({"block_external_bypasses": false})).unwrap();
        assert!(!explicit_off.block_external_bypasses);
        assert_eq!(
            Config::from_value(explicit_off.value().unwrap()).unwrap(),
            explicit_off
        );
        assert_eq!(
            Config::from_value(json!({"block_external_bypasses": "no"}))
                .unwrap_err()
                .code,
            "invalid_config"
        );
    }

    #[test]
    fn require_residential_asn_defaults_false_and_supports_explicit_toggle() {
        assert!(!Config::default().require_residential_asn);
        assert!(!Config::default_for_new_install().require_residential_asn);
        let default_parsed = Config::from_value(json!({})).unwrap();
        assert!(!default_parsed.require_residential_asn);
        assert_eq!(
            default_parsed.value().unwrap()["require_residential_asn"],
            json!(false)
        );

        let enabled = Config::from_value(json!({"require_residential_asn": true})).unwrap();
        assert!(enabled.require_residential_asn);
        let serialized = enabled.value().unwrap();
        assert_eq!(serialized["require_residential_asn"], json!(true));
        assert_eq!(Config::from_value(serialized).unwrap(), enabled);

        for bad in [
            json!({"require_residential_asn": "yes"}),
            json!({"require_residential_asn": 1}),
            json!({"require_residential_asn": null}),
        ] {
            assert_eq!(Config::from_value(bad).unwrap_err().code, "invalid_config");
        }
    }
}

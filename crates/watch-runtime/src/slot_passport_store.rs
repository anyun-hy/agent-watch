//! Persistent `0600` store and authoritative launch-gate integration for per-slot
//! IP, ISP/ASN, city, VPN node, and host environment bindings (`SlotEnvironmentPassport`).
//!
//! Stored inside `~/Library/Application Support/AgentWatch/slot-bindings.json`, which is
//! itself protected by kernel Seatbelt `(deny file-read* file-write*)` against all AI clients.

use crate::{
    config_store::ConfigStore,
    ip_intel_collector::host_system_timezone,
    managed_vpn,
    native,
    storage::StateStore,
    vpn_vault::VpnVaultStore,
};
use agent_watch_core::{
    error::{CoreError, Result},
    microkernel_catalog::CatalogRegistry,
    network::public_unicast,
    processes::LaunchTarget,
    region::locale_for,
    slot_passport::{
        canonical_city, evaluate_slot_passport_with_siblings, ipv4_or_v6_prefixes, normalize_asn,
        validate_no_siblings_collision, EnvironmentVerificationState, LiveSlotObservation,
        SlotEnvironmentPassport, SlotIpPolicy, SlotPassportBlocker, SlotPassportVerdict,
    },
    vpn_profile::VpnSourceMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct SlotBindingsDoc {
    schema: u32,
    bindings: BTreeMap<String, SlotEnvironmentPassport>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    retired_binding_revisions: BTreeMap<String, u64>,
    #[serde(skip)]
    read_degraded: bool,
}

const SLOT_BINDINGS_KEY: &str = "slot-bindings-v1";

fn legacy_store_path(store: &StateStore) -> PathBuf {
    store.paths.base().join("slot-bindings.json")
}

fn normalize_product_in<'a>(
    catalog: &'a agent_watch_core::microkernel_catalog::CatalogRegistry,
    raw: &str,
) -> Result<&'a str> {
    catalog.require_agent(Some(raw)).map(|m| m.id)
}

fn normalize_slot_for_product_in<'a>(
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    prod: &str,
    raw: &'a str,
) -> Result<&'a str> {
    let trimmed = raw.trim();
    if adapters.require(catalog, prod)?.valid_slot_reference(trimmed) {
        Ok(trimmed)
    } else {
        Err(CoreError::new("invalid_account", "账号槽位标识无效"))
    }
}

fn normalize_product(raw: &str) -> Result<&'static str> {
    agent_watch_core::agent_registry::lookup_agent_manifest(raw)
        .map(|m| m.id)
        .ok_or_else(|| {
            CoreError::new(
                "invalid_product",
                "产品标识无效，未在 AgentManifest 注册表中登记",
            )
        })
}

fn normalize_slot_for_product<'a>(prod: &str, raw: &'a str) -> Result<&'a str> {
    let trimmed = raw.trim();
    if crate::account_engine::UnifiedSlotEngine::adapter_for(prod)?.valid_slot_reference(trimmed) {
        Ok(trimmed)
    } else {
        Err(CoreError::new("invalid_account", "账号槽位标识无效"))
    }
}

fn sibling_slots_for_doc(doc: &SlotBindingsDoc, prod: &str, slot: &str) -> Vec<String> {
    let prefix = format!("{prod}:");
    let mut out: Vec<String> = doc
        .bindings
        .keys()
        .filter_map(|k| k.strip_prefix(&prefix))
        .filter(|&s| s != slot)
        .map(str::to_owned)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn key_for(product: &str, slot: &str) -> String {
    format!("{product}:{slot}")
}

fn normalize_doc_cities(doc: &mut SlotBindingsDoc) -> bool {
    let mut changed = false;
    for passport in doc.bindings.values_mut() {
        let next_city = canonical_city(
            Some(passport.bound_country.as_str()),
            passport.bound_region.as_deref(),
            passport.bound_city.as_deref(),
        );
        if let Some(ref norm) = next_city {
            if passport.bound_city.as_deref() != Some(norm.as_str()) {
                passport.bound_city = Some(norm.clone());
                if passport.bound_region.is_none()
                    && passport.bound_country.eq_ignore_ascii_case("JP")
                    && norm == "Tokyo"
                {
                    passport.bound_region = Some("Tokyo".into());
                }
                changed = true;
            }
        }
    }
    changed
}

fn load_doc(store: &StateStore) -> SlotBindingsDoc {
    match crate::encrypted_vault::read_blob_json::<SlotBindingsDoc>(store, SLOT_BINDINGS_KEY) {
        Ok(Some(mut doc)) => {
            let _ = normalize_doc_cities(&mut doc);
            return doc;
        }
        Ok(None) => {}
        Err(_) => {
            // Preserve the unreadable encrypted blob; mark degraded so callers cannot wipe it.
            return SlotBindingsDoc {
                schema: 1,
                read_degraded: true,
                ..Default::default()
            };
        }
    }
    let legacy = legacy_store_path(store);
    if store.guarded(&legacy).is_ok() && legacy.is_file() {
        if let Some(mut doc) = store
            .read_json(&legacy, json!({}))
            .ok()
            .and_then(|v| serde_json::from_value::<SlotBindingsDoc>(v).ok())
        {
            normalize_doc_cities(&mut doc);
            return doc;
        }
    }
    SlotBindingsDoc {
        schema: 1,
        ..Default::default()
    }
}

/// Explicit 6-state account environment binding & resolution classification (§8.2, R20–R22, R71).
#[derive(Debug, Clone, PartialEq)]
pub enum SlotEnvironmentBindingState {
    /// Product is not registered in the supplied `CatalogRegistry`.
    UnknownProduct(String),
    /// Slot has no dedicated environment binding; follows global environment.
    FollowGlobal,
    /// Slot has a verified dedicated environment bound to the live `ArchiveId`.
    DedicatedConfigured(Box<SlotEnvironmentPassport>),
    /// Dedicated environment exists and matches live `ArchiveId`, but live network/host does not satisfy it.
    DedicatedMismatch {
        passport: Box<SlotEnvironmentPassport>,
        summary: String,
    },
    /// Environment vault (`slot-bindings-v1`) failed decryption or integrity check; pause admission!
    EnvironmentReadFailed(String),
    /// Archive index `index-v2` could not be read or slot holds an account whose `ArchiveId` cannot be confirmed; pause admission!
    ArchiveIdentityUnconfirmed(String),
    /// Historical passport was bound to a retired `ArchiveId` (`old_arc != new_arc` or slot unbound); quarantined.
    HistoricalBindingQuarantined {
        passport_archive_id: String,
        live_archive_id: Option<String>,
    },
}

impl SlotEnvironmentBindingState {
    pub const fn status_code(&self) -> &'static str {
        match self {
            Self::UnknownProduct(_) => "unknown_agent",
            Self::FollowGlobal => "follow_global",
            Self::DedicatedConfigured(_) => "dedicated_configured",
            Self::DedicatedMismatch { .. } => "dedicated_mismatch",
            Self::EnvironmentReadFailed(_) => "environment_read_failed",
            Self::ArchiveIdentityUnconfirmed(_) => "archive_identity_unconfirmed",
            Self::HistoricalBindingQuarantined { .. } => "historical_binding_quarantined",
        }
    }
}

/// Typed lookup outcome distinguishing `Bound`, `FollowGlobal`, `UnknownAgent`,
/// `ArchiveMismatch`, `Retired`, and `StorageError` (R71).
#[derive(Debug, Clone, PartialEq)]
pub enum PassportLookupOutcome {
    Bound(Box<SlotEnvironmentPassport>),
    FollowGlobal,
    UnknownAgent(String),
    ArchiveMismatch {
        passport_archive_id: String,
        live_archive_id: Option<String>,
    },
    Retired(String),
    StorageError(CoreError),
}

fn load_doc_strict(store: &StateStore) -> Result<SlotBindingsDoc> {
    let doc = load_doc(store);
    if doc.read_degraded {
        return Err(CoreError::new(
            "slot_passport_vault_unreadable",
            "账号专属环境护照金库无法读取或解密，已按安全闭锁原则拒绝放行（请先修复金库密钥或恢复状态）",
        ));
    }
    Ok(doc)
}

/// Evaluates whether `entry` matches the live `ArchiveId` of `(prod, sl)` under strict fail-closed rules (§8.2, R21):
/// - If `index-v2` is corrupted/unreadable -> `Err(archive_identity_unconfirmed)` (NEVER treat as `None`!);
/// - If `entry.archive_id == Some(bound_arc)` and `live_arc == Some(cur_arc)`:
///   - `bound_arc == cur_arc` -> `Ok(Some(entry))`
///   - `bound_arc != cur_arc` -> `Ok(None)` (`HistoricalBindingQuarantined`, new account follows global unless bound)
/// - If `entry.archive_id == Some(_)` and `live_arc == None`:
///   - If `slot_has_bound_account(store, prod, sl)` is true, an account exists on disk whose `ArchiveId`
///     could NOT be confirmed -> `Err(archive_identity_unconfirmed)` (NEVER reuse old passport AND NEVER silently allow!);
///   - If the slot is genuinely empty/unbound -> `Ok(None)` (`HistoricalBindingQuarantined`).
fn evaluate_passport_archive_binding_strict<'a>(
    store: &StateStore,
    prod: &str,
    sl: &str,
    entry: &'a SlotEnvironmentPassport,
) -> Result<Option<&'a SlotEnvironmentPassport>> {
    evaluate_passport_archive_binding_strict_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(),
        prod,
        sl,
        entry,
    )
}

fn evaluate_passport_archive_binding_strict_in<'a>(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    prod: &str,
    sl: &str,
    entry: &'a SlotEnvironmentPassport,
) -> Result<Option<&'a SlotEnvironmentPassport>> {
    let idx = crate::account_engine::UnifiedSlotEngine::load_index_v2_in(store, catalog, prod)
        .map_err(|e| {
            CoreError::new(
                "archive_identity_unconfirmed",
                &format!("无法读取产品 {prod} 的归档身份索引 ({})，已暂停环境准入", e.message),
            )
        })?;
    let current_arc = idx
        .stored_slots
        .get(sl)
        .filter(|e| e.stored)
        .map(|e| e.archive_id.clone());
    match (&entry.archive_id, &current_arc) {
        (Some(bound_arc), Some(live_arc)) => {
            if bound_arc == live_arc {
                Ok(Some(entry))
            } else {
                Ok(None)
            }
        }
        (Some(_), None) => {
            if slot_has_bound_account_in(store, catalog, adapters, prod, sl) {
                Err(CoreError::new(
                    "archive_identity_unconfirmed",
                    &format!(
                        "槽位 {sl} 存在本地账号资料但无法确认当前稳定归档身份 (ArchiveId)，已暂停环境关联与放行"
                    ),
                ))
            } else {
                Ok(None)
            }
        }
        (None, _) => Ok(None),
    }
}

/// Inspects the exact `SlotEnvironmentBindingState` for `(product, slot)` (§8.2, R71).
pub fn inspect_slot_environment_binding_state(
    store: &StateStore,
    product: &str,
    slot: &str,
) -> SlotEnvironmentBindingState {
    inspect_slot_environment_binding_state_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(),
        product,
        slot,
    )
}

pub fn inspect_slot_environment_binding_state_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
) -> SlotEnvironmentBindingState {
    let Ok(prod) = normalize_product_in(catalog, product) else {
        return SlotEnvironmentBindingState::UnknownProduct(product.trim().to_owned());
    };
    let Ok(sl) = normalize_slot_for_product_in(catalog, adapters, prod, slot) else {
        return SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed(
            "无效的账号槽位标识".into(),
        );
    };
    let doc = match load_doc_strict(store) {
        Ok(d) => d,
        Err(e) => return SlotEnvironmentBindingState::EnvironmentReadFailed(e.message),
    };
    let idx = match crate::account_engine::UnifiedSlotEngine::load_index_v2_in(store, catalog, prod)
    {
        Ok(i) => i,
        Err(e) => return SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed(e.message),
    };
    let Some(entry) = doc.bindings.get(&key_for(prod, sl)).filter(|p| p.enabled) else {
        return SlotEnvironmentBindingState::FollowGlobal;
    };
    match evaluate_passport_archive_binding_strict_in(store, catalog, adapters, prod, sl, entry) {
        Ok(Some(matched)) => {
            let siblings = effective_siblings_for_gate_in(store, catalog, adapters, &doc, prod, sl);
            let obs = collect_live_observation(store, None, None);
            let has_signal = obs.egress_ip.is_some()
                || obs.active_node_name.is_some()
                || obs.active_managed_node_id.is_some();
            if has_signal {
                let verdict = evaluate_slot_passport_with_siblings(matched, &obs, &siblings);
                if !verdict.passed {
                    return SlotEnvironmentBindingState::DedicatedMismatch {
                        passport: Box::new(matched.clone()),
                        summary: verdict.summary,
                    };
                }
            }
            SlotEnvironmentBindingState::DedicatedConfigured(Box::new(matched.clone()))
        }
        Ok(None) => SlotEnvironmentBindingState::HistoricalBindingQuarantined {
            passport_archive_id: entry.archive_id.clone().unwrap_or_default(),
            live_archive_id: idx
                .stored_slots
                .get(sl)
                .filter(|e| e.stored)
                .map(|e| e.archive_id.clone()),
        },
        Err(e) => SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed(e.message),
    }
}

fn passport_matches_live_slot_archive(
    store: &StateStore,
    prod: &str,
    sl: &str,
    entry: &SlotEnvironmentPassport,
) -> bool {
    matches!(
        evaluate_passport_archive_binding_strict(store, prod, sl, entry),
        Ok(Some(_))
    )
}

fn save_doc(store: &StateStore, doc: &SlotBindingsDoc) -> Result<()> {
    if doc.read_degraded {
        return Err(CoreError::new(
            "slot_passport_vault_unreadable",
            "环境护照金库当前无法读取或解密，已拒绝覆写以防丢失既有绑定",
        ));
    }
    let mut next = doc.clone();
    next.schema = 1;
    crate::encrypted_vault::write_blob_json(store, SLOT_BINDINGS_KEY, &next)?;
    let legacy = legacy_store_path(store);
    if legacy.exists() {
        crate::encrypted_vault::scrub_and_remove_file(&legacy);
    }
    Ok(())
}

pub fn lookup_slot_passport_outcome_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    bound_slot: Option<&str>,
    bound_archive_id: Option<&str>,
) -> PassportLookupOutcome {
    let Some(manifest) = catalog.agent(product) else {
        return PassportLookupOutcome::UnknownAgent(product.trim().to_owned());
    };
    let prod = manifest.id;
    let doc = match load_doc_strict(store) {
        Ok(d) => d,
        Err(e) => return PassportLookupOutcome::StorageError(e),
    };
    let index = match crate::account_engine::UnifiedSlotEngine::load_index_v2_in(store, catalog, prod)
    {
        Ok(i) => i,
        Err(e) => return PassportLookupOutcome::StorageError(e),
    };
    if let Some(arc_id) = bound_archive_id.map(str::trim).filter(|s| !s.is_empty()) {
        if doc.retired_binding_revisions.contains_key(arc_id) {
            return PassportLookupOutcome::Retired(arc_id.to_owned());
        }
        let normalized_bound_slot = bound_slot
            .map(|raw_sl| normalize_slot_for_product_in(catalog, adapters, prod, raw_sl))
            .transpose();
        let norm_sl_opt = match normalized_bound_slot {
            Ok(s) => s,
            Err(e) => return PassportLookupOutcome::StorageError(e),
        };
        let archived = index.stored_slots.values().any(|entry| {
            entry.stored
                && entry.archive_id == arc_id
                && norm_sl_opt.is_none_or(|slot| slot == entry.slot_id)
        });
        if !archived {
            if let Some(sl) = norm_sl_opt {
                if let Some(live_entry) = index.stored_slots.get(sl).filter(|e| e.stored) {
                    if live_entry.archive_id != arc_id {
                        return PassportLookupOutcome::ArchiveMismatch {
                            passport_archive_id: arc_id.to_owned(),
                            live_archive_id: Some(live_entry.archive_id.clone()),
                        };
                    }
                }
            }
            return PassportLookupOutcome::Retired(arc_id.to_owned());
        }
        if let Some(found) = doc
            .bindings
            .values()
            .find(|p| p.enabled && p.product == prod && p.archive_id.as_deref() == Some(arc_id))
        {
            return PassportLookupOutcome::Bound(Box::new(found.clone()));
        }
        return PassportLookupOutcome::FollowGlobal;
    }
    if let Some(raw_sl) = bound_slot {
        let sl = match normalize_slot_for_product_in(catalog, adapters, prod, raw_sl) {
            Ok(s) => s,
            Err(e) => return PassportLookupOutcome::StorageError(e),
        };
        let Some(entry) = doc.bindings.get(&key_for(prod, sl)).filter(|p| p.enabled) else {
            return PassportLookupOutcome::FollowGlobal;
        };
        return match evaluate_passport_archive_binding_strict_in(
            store, catalog, adapters, prod, sl, entry,
        ) {
            Ok(Some(matched)) => PassportLookupOutcome::Bound(Box::new(matched.clone())),
            Ok(None) => PassportLookupOutcome::ArchiveMismatch {
                passport_archive_id: entry.archive_id.clone().unwrap_or_default(),
                live_archive_id: index
                    .stored_slots
                    .get(sl)
                    .filter(|e| e.stored)
                    .map(|e| e.archive_id.clone()),
            },
            Err(e) => PassportLookupOutcome::StorageError(e),
        };
    }
    PassportLookupOutcome::FollowGlobal
}

pub fn read_slot_passport_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
) -> Option<SlotEnvironmentPassport> {
    match lookup_slot_passport_outcome_in(store, catalog, adapters, product, Some(slot), None) {
        PassportLookupOutcome::Bound(p) => Some(*p),
        _ => None,
    }
}

pub fn read_slot_passport(
    store: &StateStore,
    product: &str,
    slot: &str,
) -> Option<SlotEnvironmentPassport> {
    read_slot_passport_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(),
        product,
        slot,
    )
}

/// Resolves the dedicated passport for an active supervised session strictly by its bound
/// `archive_id` (or `(bound_slot, bound_archive_id)`), NEVER guessing by egress IP (§1.3, §8.1, T30–T32).
pub fn read_slot_passport_for_session(
    store: &StateStore,
    product: &str,
    bound_slot: Option<&str>,
    bound_archive_id: Option<&str>,
) -> Option<SlotEnvironmentPassport> {
    read_slot_passport_for_session_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        product,
        bound_slot,
        bound_archive_id,
    )
}

pub fn read_slot_passport_for_session_in<'a>(
    store: &StateStore,
    catalog: &'a agent_watch_core::microkernel_catalog::CatalogRegistry,
    product: &str,
    bound_slot: Option<&str>,
    bound_archive_id: Option<&str>,
) -> Option<SlotEnvironmentPassport> {
    let prod = catalog.require_agent(Some(product)).ok()?.id;
    let doc = load_doc_strict(store).ok()?;
    let index =
        crate::account_engine::UnifiedSlotEngine::load_index_v2_in(store, catalog, prod).ok()?;
    if let Some(arc_id) = bound_archive_id.map(str::trim).filter(|s| !s.is_empty()) {
        let archived = index.stored_slots.values().any(|entry| {
            entry.stored && entry.archive_id == arc_id && bound_slot.is_none_or(|slot| slot == entry.slot_id)
        });
        if !archived { return None; }
        return doc.bindings.values()
            .find(|p| p.enabled && p.product == prod && p.archive_id.as_deref() == Some(arc_id))
            .cloned();
    }
    if let Some(raw_sl) = bound_slot.map(str::trim).filter(|s| !s.is_empty()) {
        let entry = doc.bindings.get(&key_for(prod, raw_sl)).filter(|p| p.enabled)?;
        let live_arc = index
            .stored_slots
            .get(raw_sl)
            .filter(|e| e.stored)
            .map(|e| e.archive_id.as_str());
        if entry.archive_id.as_deref().is_some() && entry.archive_id.as_deref() == live_arc {
            return Some(entry.clone());
        }
    }
    None
}

pub fn read_slot_passport_value_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
) -> Option<Value> {
    read_slot_passport_in(store, catalog, adapters, product, slot)
        .and_then(|p| serde_json::to_value(p).ok())
}

pub fn read_slot_passport_value(store: &StateStore, product: &str, slot: &str) -> Option<Value> {
    read_slot_passport(store, product, slot).and_then(|p| serde_json::to_value(p).ok())
}

pub fn list_bound_slot_passports_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    product: &str,
) -> Vec<(String, SlotEnvironmentPassport)> {
    let Ok(prod) = normalize_product_in(catalog, product) else {
        return Vec::new();
    };
    let prefix = format!("{prod}:");
    load_doc(store)
        .bindings
        .into_iter()
        .filter_map(|(k, p)| {
            let sl = k.strip_prefix(&prefix)?.to_owned();
            p.enabled.then_some((sl, p))
        })
        .collect()
}

pub fn list_bound_slot_passports(
    store: &StateStore,
    product: &str,
) -> Vec<(String, SlotEnvironmentPassport)> {
    list_bound_slot_passports_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        product,
    )
}

pub fn migrate_slot_passport_key_unlocked(
    store: &StateStore,
    product: &str,
    old_slot: &str,
    new_slot: &str,
) {
    if old_slot.trim().is_empty() || new_slot.trim().is_empty() || old_slot == new_slot {
        return;
    }
    let Ok(prod) = normalize_product(product) else {
        return;
    };
    let Ok(mut doc) = load_doc_strict(store) else { return; };
    let old_key = key_for(prod, old_slot.trim());
    let new_key = key_for(prod, new_slot.trim());
    if let Some(mut entry) = doc.bindings.remove(&old_key) {
        if !doc.bindings.contains_key(&new_key) {
            entry.slot = new_slot.trim().to_owned();
            doc.bindings.insert(new_key, entry);
        }
        let _ = save_doc(store, &doc);
    }
}

/// Builds a `LiveSlotObservation` from an optional in-flight `audit` + `egress` pair
/// (during controlled launch) or from the latest recorded detection + runtime state.
pub fn collect_live_observation(
    store: &StateStore,
    audit_override: Option<&Value>,
    egress_override: Option<&Value>,
) -> LiveSlotObservation {
    let last_detect = store
        .read_json(
            &store.paths.base().join("last-environment-detection.json"),
            Value::Null,
        )
        .unwrap_or(Value::Null);
    let confirmed_env = store
        .read_json(
            &store.paths.base().join("confirmed-environment.json"),
            Value::Null,
        )
        .unwrap_or(Value::Null);
    let source_audit = audit_override.unwrap_or(&last_detect);

    let egress_ip = egress_override
        .and_then(|e| e.get("ip").and_then(Value::as_str))
        .or_else(|| {
            source_audit
                .pointer("/egress_reference/ip")
                .and_then(Value::as_str)
        })
        .or_else(|| {
            source_audit
                .pointer("/display_facts/online/trace/ip")
                .and_then(Value::as_str)
        })
        .and_then(public_unicast);

    let can_use_last_detect = audit_override.is_none() && egress_override.is_none();

    let egress_country = egress_override
        .and_then(|e| e.get("country").and_then(Value::as_str))
        .or_else(|| {
            source_audit
                .pointer("/egress_reference/country")
                .and_then(Value::as_str)
        })
        .or_else(|| {
            source_audit
                .pointer("/display_facts/online/geo/country")
                .and_then(Value::as_str)
        })
        .or_else(|| {
            source_audit
                .pointer("/display_facts/online/trace/loc")
                .and_then(Value::as_str)
        })
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    fn authoritative_geo_city(doc: &Value) -> Option<&str> {
        doc.pointer("/display_facts/online/geo/city")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
    fn fallback_ip_intel_city(doc: &Value) -> Option<&str> {
        [
            "/ip_intel/data/location/city",
            "/display_facts/online/ip_intel/data/location/city",
            "/ip_intel/data/city",
            "/display_facts/online/ip_intel/data/city",
        ]
        .into_iter()
        .find_map(|ptr| {
            doc.pointer(ptr)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    }
    fn region_from_doc(doc: &Value) -> Option<&str> {
        [
            "/display_facts/online/geo/region",
            "/display_facts/online/geo/regionName",
            "/ip_intel/data/location/state",
            "/ip_intel/data/region",
            "/display_facts/online/ip_intel/data/location/state",
            "/display_facts/online/ip_intel/data/region",
        ]
        .into_iter()
        .find_map(|ptr| {
            doc.pointer(ptr)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    }
    let egress_region = egress_override
        .and_then(|e| {
            e.get("region")
                .or_else(|| e.get("state"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| region_from_doc(source_audit))
        .or_else(|| can_use_last_detect.then(|| region_from_doc(&last_detect)).flatten())
        .map(str::to_owned);

    let raw_egress_city = egress_override
        .and_then(|e| e.get("city").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| authoritative_geo_city(source_audit))
        .or_else(|| can_use_last_detect.then(|| authoritative_geo_city(&last_detect)).flatten())
        .or_else(|| fallback_ip_intel_city(source_audit))
        .or_else(|| can_use_last_detect.then(|| fallback_ip_intel_city(&last_detect)).flatten())
        .map(str::to_owned);

    let egress_city = canonical_city(
        egress_country.as_deref(),
        egress_region.as_deref(),
        raw_egress_city.as_deref(),
    )
    .or(raw_egress_city);

    let asn_from_val = |v: &Value| -> Option<String> {
        v.as_str()
            .map(str::to_owned)
            .or_else(|| v.as_u64().filter(|&n| n > 0).map(|n| format!("AS{n}")))
            .or_else(|| v.as_i64().filter(|&n| n > 0).map(|n| format!("AS{n}")))
    };
    let asn_from_doc = |doc: &Value| -> Option<String> {
        [
            "/display_facts/online/asn/number",
            "/display_facts/online/asn/asn",
            "/ip_intel/data/asn/asn",
            "/display_facts/online/ip_intel/data/asn/asn",
        ]
        .into_iter()
        .find_map(|ptr| doc.pointer(ptr).and_then(asn_from_val))
    };
    let raw_asn = egress_override
        .and_then(|e| e.get("asn"))
        .and_then(asn_from_val)
        .or_else(|| asn_from_doc(source_audit))
        .or_else(|| can_use_last_detect.then(|| asn_from_doc(&last_detect)).flatten());
    let egress_asn = normalize_asn(raw_asn.as_deref());

    let doc_is_hosting = |doc: &Value| -> bool {
        [
            "/display_facts/online/geo/hosting",
            "/display_facts/online/geo/is_datacenter",
            "/display_facts/online/geo/proxy",
            "/display_facts/online/geo/tor",
            "/ip_intel/data/is_datacenter",
            "/ip_intel/data/is_proxy",
            "/ip_intel/data/is_vpn",
            "/ip_intel/data/is_tor",
            "/display_facts/online/ip_intel/data/is_datacenter",
            "/display_facts/online/ip_intel/data/is_proxy",
            "/display_facts/online/ip_intel/data/is_vpn",
            "/display_facts/online/ip_intel/data/is_tor",
        ]
        .into_iter()
        .any(|ptr| doc.pointer(ptr).and_then(Value::as_bool) == Some(true))
            || [
                "/ip_intel/data/company/type",
                "/ip_intel/data/asn/type",
                "/display_facts/online/ip_intel/data/company/type",
                "/display_facts/online/ip_intel/data/asn/type",
            ]
            .into_iter()
            .any(|ptr| {
                doc.pointer(ptr)
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("hosting"))
            })
    };
    let is_hosting = egress_override
        .and_then(|e| e.get("is_hosting").or_else(|| e.get("hosting")))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            doc_is_hosting(source_audit) || (can_use_last_detect && doc_is_hosting(&last_detect))
        });

    let system_timezone = source_audit
        .pointer("/display_facts/local/timezone")
        .and_then(Value::as_str)
        .or_else(|| confirmed_env.pointer("/values/timezone").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(host_system_timezone);

    let system_locale = source_audit
        .pointer("/display_facts/local/locale")
        .and_then(Value::as_str)
        .or_else(|| confirmed_env.pointer("/values/locale").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .ok();
    let is_managed = cfg
        .as_ref()
        .is_some_and(|c| c.effective_vpn_source_mode() == VpnSourceMode::Managed);
    let vpn_mode = if is_managed { "managed" } else { "external" }.to_string();

    let (active_node_name, active_managed_node_id) = if is_managed {
        let rt = managed_vpn::read_runtime_state(store);
        let sel_id = rt.node_id.or_else(|| {
            cfg.as_ref()
                .and_then(|c| c.managed_vpn.as_ref())
                .and_then(|m| m.selected_node_id.clone())
        });
        let vault_name = sel_id.as_deref().and_then(|id| {
            VpnVaultStore::new(store.clone())
                .load()
                .ok()
                .and_then(|d| d.nodes.into_iter().find(|n| n.id == id).map(|n| n.name))
        });
        (rt.node_name.or(vault_name), sel_id)
    } else {
        let api = source_audit
            .pointer("/display_facts/local/tag/api")
            .or_else(|| can_use_last_detect.then(|| last_detect.pointer("/display_facts/local/tag/api")).flatten());
        let mode = api
            .and_then(|a| a.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let node = if mode == "global" {
            api.and_then(|a| a.get("global_node")).and_then(Value::as_str)
        } else {
            api.and_then(|a| a.get("selected_node"))
                .and_then(Value::as_str)
        };
        (
            node.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            None,
        )
    };

    LiveSlotObservation {
        egress_ip,
        egress_country,
        egress_city,
        egress_region,
        egress_asn,
        is_hosting,
        system_timezone,
        system_locale,
        vpn_mode,
        active_node_name,
        active_managed_node_id,
    }
}

/// Binds an account slot (`A` or `B`) to the current live network & environment
/// (with optional UI `ip_intel` city/ASN/ISP hints or explicit overrides), enforcing
/// cross-slot IP & VPN-node non-collision.
pub fn bind_slot_passport(
    store: &StateStore,
    product: &str,
    slot: &str,
    input: &Value,
) -> Result<Value> {
    bind_slot_passport_in(
        store, agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(), product, slot, input,
    )
}

pub fn bind_slot_passport_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
    input: &Value,
) -> Result<Value> {
    use crate::account_engine::{account_tx_lock_name, tx_journal_v2_logical_key, AccountTxJournalV2, UnifiedSlotEngine};
    let adapter = adapters.require(catalog, product)?;
    let prod = adapter.descriptor().id;
    let _tx = store.lock(&account_tx_lock_name(prod), None)?;
    let _op = store.lock("operation", None)?;
    if crate::encrypted_vault::read_blob_json::<AccountTxJournalV2>(store, &tx_journal_v2_logical_key(prod))?.is_some() {
        return Err(CoreError::new("account_transaction_in_progress", "账号事务尚未完成，环境写入已暂停"));
    }
    let resolved = adapter.resolve_slot_key(store, slot)?;
    let sl = resolved.as_str();
    if !adapter.valid_slot_reference(sl) {
        return Err(CoreError::new("invalid_account", "账号槽位标识无效"));
    }
    let archive = UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(store, catalog, prod, sl)?
        .ok_or_else(|| CoreError::new("archive_identity_unconfirmed", "保存独立环境前必须确认账号归档"))?;
    let expected_archive_id = input["expected_archive_id"].as_str();
    let expected_archive_revision = input["expected_archive_revision"].as_u64();
    let expected_environment_revision = input["expected_environment_revision"].as_u64();
    if expected_archive_id.is_none() || expected_archive_revision.is_none() || expected_environment_revision.is_none() {
        return Err(CoreError::new("missing_environment_expectation", "保存独立环境必须携带所见归档与环境修订"));
    }
    let mut doc = load_doc_strict(store)?;
    let existing = doc.bindings.get(&key_for(prod, sl))
        .filter(|passport| passport.archive_id.as_deref() == Some(archive.archive_id.as_str()))
        .cloned();
    let env_revision = existing.as_ref().map_or_else(
        || doc.retired_binding_revisions.get(&archive.archive_id).copied().unwrap_or(0),
        |passport| passport.environment_revision,
    );
    if expected_archive_id != Some(archive.archive_id.as_str())
        || expected_archive_revision != Some(archive.revision)
        || expected_environment_revision != Some(env_revision)
    {
        return Err(CoreError::new("stale_environment_expectation", "账号或独立环境已变更，请重新打开编辑界面"));
    }
    let last_detect = store
        .read_json(
            &store.paths.base().join("last-environment-detection.json"),
            Value::Null,
        )
        .unwrap_or(Value::Null);
    let confirmed_env = store
        .read_json(
            &store.paths.base().join("confirmed-environment.json"),
            Value::Null,
        )
        .unwrap_or(Value::Null);
    let live = collect_live_observation(store, None, None);
    if input
        .get("is_hosting")
        .and_then(Value::as_bool)
        .unwrap_or(live.is_hosting)
    {
        return Err(CoreError::new(
            "slot_hosting_forbidden",
            "宿主网络异常：当前出口命中云机房/数据中心/代理标记，不符合真实家庭宽带常驻轨迹，禁止绑定为常驻槽位。",
        ));
    }
    let ip_policy = SlotIpPolicy::parse(input.get("ip_policy").and_then(Value::as_str));

    let raw_ip = input
        .get("bound_ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(live.egress_ip)
        .or_else(|| {
            confirmed_env
                .pointer("/values/ip")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let bound_ip = match raw_ip {
        Some(ip) => Some(
            public_unicast(&ip)
                .ok_or_else(|| CoreError::new("invalid_ip", "绑定的出口 IP 必须为有效公网单播地址"))?,
        ),
        None => {
            return Err(CoreError::new(
                "slot_bind_missing_egress",
                "尚未检测到当前出口公网 IP，请先点击「检测环境」取得当前出口后再绑定槽位。",
            ));
        }
    };

    let bound_country = input
        .get("bound_country")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2)
        .or(live.egress_country)
        .or_else(|| {
            confirmed_env
                .pointer("/values/country")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| s.len() == 2)
        })
        .ok_or_else(|| {
            CoreError::new(
                "slot_bind_missing_country",
                "尚未识别当前出口所属国家/地区，请先执行一次环境检测再绑定。",
            )
        })?;
    if bound_country == "CN" {
        return Err(CoreError::new(
            "slot_bind_cn_forbidden",
            "禁止将中国大陆（CN）出口绑定为受保护 AI 账号槽位环境。",
        ));
    }

    let same_existing_country = existing
        .as_ref()
        .is_some_and(|p| p.bound_country.eq_ignore_ascii_case(&bound_country));
    let same_existing_ip = existing
        .as_ref()
        .is_some_and(|p| p.bound_ip == bound_ip);

    let bound_region = live
        .egress_region
        .or_else(|| {
            input
                .get("bound_region")
                .or_else(|| input.get("region"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            same_existing_country
                .then(|| existing.as_ref().and_then(|p| p.bound_region.clone()))
                .flatten()
        });

    let raw_bound_city = live
        .egress_city
        .or_else(|| {
            input
                .get("bound_city")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            same_existing_country
                .then(|| existing.as_ref().and_then(|p| p.bound_city.clone()))
                .flatten()
        });

    let bound_city = canonical_city(
        Some(&bound_country),
        bound_region.as_deref(),
        raw_bound_city.as_deref(),
    )
    .or(raw_bound_city);

    let bound_asn = normalize_asn(
        input
            .get("bound_asn")
            .and_then(Value::as_str)
            .or(live.egress_asn.as_deref()),
    )
    .or_else(|| {
        same_existing_country
            .then(|| existing.as_ref().and_then(|p| p.bound_asn.clone()))
            .flatten()
    });

    let detected_isp = [
        "/display_facts/online/asn/organization",
        "/ip_intel/data/company_name",
        "/ip_intel/data/asOrganization",
        "/display_facts/online/ip_intel/data/company_name",
        "/display_facts/online/ip_intel/data/asOrganization",
    ]
    .into_iter()
    .find_map(|ptr| {
        last_detect
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    let bound_isp = input
        .get("bound_isp")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(detected_isp)
        .map(|s| s.chars().take(96).collect::<String>())
        .or_else(|| {
            (same_existing_ip || same_existing_country)
                .then(|| existing.as_ref().and_then(|p| p.bound_isp.clone()))
                .flatten()
        });

    let bound_timezone = input
        .get("bound_timezone")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(live.system_timezone)
        .or_else(|| {
            confirmed_env
                .pointer("/values/timezone")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            same_existing_country
                .then(|| existing.as_ref().map(|p| p.bound_timezone.clone()))
                .flatten()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    let bound_locale = input
        .get("bound_locale")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(live.system_locale)
        .or_else(|| {
            confirmed_env
                .pointer("/values/locale")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            same_existing_country
                .then(|| existing.as_ref().map(|p| p.bound_locale.clone()))
                .flatten()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| locale_for(&bound_country).unwrap_or("en_US").into());

    let vpn_mode = input
        .get("vpn_mode")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "external" | "managed"))
        .unwrap_or(&live.vpn_mode)
        .to_string();

    let bound_node_name = input
        .get("bound_node_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(live.active_node_name);

    let bound_managed_node_id = input
        .get("bound_managed_node_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(live.active_managed_node_id);

    let (bound_cidr24, bound_cidr16) = bound_ip
        .as_deref()
        .and_then(ipv4_or_v6_prefixes)
        .map(|(a, b)| (Some(a), Some(b)))
        .unwrap_or((None, None));

    let passport = SlotEnvironmentPassport {
        schema: 2,
        product: prod.into(),
        slot: sl.into(),
        archive_id: Some(archive.archive_id),
        environment_mode: "dedicated".into(),
        environment_revision: env_revision.saturating_add(1),
        enabled: true,
        ip_policy,
        bound_ip: bound_ip.clone(),
        bound_cidr24,
        bound_cidr16,
        bound_country: bound_country.clone(),
        bound_city: bound_city.clone(),
        bound_region,
        bound_asn: bound_asn.clone(),
        bound_isp,
        bound_timezone,
        bound_locale,
        vpn_mode,
        bound_node_name: bound_node_name.clone(),
        bound_managed_node_id,
        updated_at: native::now(),
    };

    let siblings: Vec<SlotEnvironmentPassport> = sibling_slots_for_doc(&doc, prod, sl)
        .into_iter()
        .filter_map(|sib_id| doc.bindings.get(&key_for(prod, &sib_id)).cloned())
        .collect();
    validate_no_siblings_collision(&passport, &siblings)?;

    if let Some(id) = &passport.archive_id { doc.retired_binding_revisions.remove(id); }
    doc.bindings.insert(key_for(prod, sl), passport.clone());
    save_doc(store, &doc)?;

    let loc_label = [
        Some(bound_country.as_str()),
        bound_city.as_deref(),
        bound_asn.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");

    let prod_title = adapter.descriptor().display_name;

    Ok(json!({
        "status": "ok",
        "product": prod,
        "slot": sl,
        "slot_passport": passport,
        "message": format!(
            "已为 {} 账号/槽位 {} 绑定专属防封环境（{} · IP {}）。启动或切号前将按此设定强制逐项核验。",
            prod_title,
            sl,
            loc_label,
            bound_ip.unwrap_or_default()
        ),
    }))
}

/// Removes a slot passport while the caller already holds `store.lock("operation", None)`.
/// Retires only passports bound to the confirmed retired archive under the operation lock.
pub(crate) fn remove_slot_passport_for_retired_archive_unlocked(
    store: &StateStore, product: &str, retired_archive_id: &str,
) -> Result<bool> {
    if retired_archive_id.is_empty() {
        return Err(CoreError::new("archive_identity_unconfirmed", "缺少待退役归档身份"));
    }
    let mut doc = load_doc_strict(store)?;
    let before = doc.bindings.len();
    doc.bindings.retain(|_, passport| {
        passport.product != product || passport.archive_id.as_deref() != Some(retired_archive_id)
    });
    let removed = doc.bindings.len() != before;
    let had_retired_revision = doc.retired_binding_revisions.remove(retired_archive_id).is_some();
    if removed || had_retired_revision { save_doc(store, &doc)?; }
    Ok(removed)
}

pub fn slot_has_bound_account_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
) -> bool {
    let Ok(prod) = normalize_product_in(catalog, product) else {
        return false;
    };
    let Ok(sl) = normalize_slot_for_product_in(catalog, adapters, prod, slot) else {
        return false;
    };
    adapters
        .require(catalog, prod)
        .is_ok_and(|adapter| adapter.has_legacy_slot(store, sl))
        || crate::account_engine::UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
            store, catalog, prod, sl,
        )
        .is_ok_and(|entry| entry.is_some())
}

/// True when `slot` (`"A"`..`"D"` or Antigravity account ID) currently holds an archived
/// credential capsule or is the active bound slot for `product`.
pub fn slot_has_bound_account(store: &StateStore, product: &str, slot: &str) -> bool {
    slot_has_bound_account_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(),
        product,
        slot,
    )
}

fn effective_siblings_for_gate_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    doc: &SlotBindingsDoc,
    prod: &str,
    target_slot: &str,
) -> Vec<SlotEnvironmentPassport> {
    let target_has_account = slot_has_bound_account_in(store, catalog, adapters, prod, target_slot);
    sibling_slots_for_doc(doc, prod, target_slot)
        .into_iter()
        .filter_map(|sib_id| {
            let sib = doc.bindings.get(&key_for(prod, &sib_id)).filter(|p| p.enabled)?;
            let sibling_has_account =
                slot_has_bound_account_in(store, catalog, adapters, prod, &sib_id);
            if target_has_account && !sibling_has_account {
                None
            } else {
                Some(sib.clone())
            }
        })
        .collect()
}

pub(crate) fn unbind_slot_passport_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
    expected_archive_id: &str,
    expected_revision: u64,
) -> Result<Value> {
    let prod = normalize_product_in(catalog, product)?;
    let sl = normalize_slot_for_product_in(catalog, adapters, prod, slot)?;
    let _op = store.lock("operation", None)?;
    let mut doc = load_doc_strict(store)?;
    let key = key_for(prod, sl);
    let current = doc.bindings.get(&key).filter(|passport| {
        passport.archive_id.as_deref() == Some(expected_archive_id)
    });
    let revision = current.map_or_else(
        || doc.retired_binding_revisions.get(expected_archive_id).copied().unwrap_or(0),
        |passport| passport.environment_revision,
    );
    if expected_revision != revision {
        return Err(CoreError::new("stale_environment_expectation", "独立环境已经变更，请重新确认解绑"));
    }
    if current.is_some() {
        doc.bindings.remove(&key);
        doc.retired_binding_revisions.insert(expected_archive_id.to_owned(), revision.saturating_add(1));
        save_doc(store, &doc)?;
    }
    Ok(json!({
        "status": "ok",
        "product": prod,
        "slot": sl,
        "slot_passport": Value::Null,
        "message": format!("已解除 {sl} 的专属 IP 与环境绑定（恢复使用全局环境设置）。"),
    }))
}

#[cfg(test)]
pub(crate) fn unbind_slot_passport(
    store: &StateStore, product: &str, slot: &str, expected_archive_id: &str, expected_revision: u64,
) -> Result<Value> {
    unbind_slot_passport_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(),
        product,
        slot,
        expected_archive_id,
        expected_revision,
    )
}

pub fn check_slot_passport_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    slot: &str,
    extra_obs: Option<&Value>,
) -> Result<Value> {
    let prod = normalize_product_in(catalog, product)?;
    let sl = normalize_slot_for_product_in(catalog, adapters, prod, slot)?;
    let eval = evaluate_slot_environment_five_state_in(
        store,
        catalog,
        adapters,
        prod,
        Some(sl),
        None,
        None,
        None,
        extra_obs,
    );
    if eval.state == EnvironmentVerificationState::Error {
        return Err(CoreError::new(
            eval.error_code
                .as_deref()
                .unwrap_or("slot_passport_vault_unreadable"),
            &eval.verdict.summary,
        ));
    }
    let env_state = match eval.state {
        EnvironmentVerificationState::Passed => "dedicated_configured",
        EnvironmentVerificationState::Failed => "dedicated_mismatch",
        EnvironmentVerificationState::Unknown => "dedicated_unknown_facts",
        EnvironmentVerificationState::NotApplicable => eval.binding_state.status_code(),
        EnvironmentVerificationState::Error => "environment_read_failed",
    };
    let archive = crate::account_engine::UnifiedSlotEngine::lookup_committed_archive_slot_readonly_in(
        store, catalog, prod, sl,
    )?;
    let doc = load_doc_strict(store)?;
    let expectation = archive.filter(|entry| eval.resolved_archive_id.as_deref() == Some(entry.archive_id.as_str()))
        .map(|entry| json!({
            "expected_archive_id": entry.archive_id,
            "expected_archive_revision": entry.revision,
            "expected_environment_revision": eval.passport.as_ref().map_or_else(
                || doc.retired_binding_revisions.get(&entry.archive_id).copied().unwrap_or(0),
                |passport| passport.environment_revision,
            ),
        }));
    Ok(json!({
        "status": "ok",
        "product": prod,
        "slot": sl,
        "environment_state": env_state,
        "write_expectation": expectation,
        "verification_state": eval.state.as_str(),
        "configured": eval.verdict.configured,
        "passed": eval.verdict.passed,
        "slot_passport": eval.passport,
        "verdict": eval.verdict,
        "observation": eval.observation,
    }))
}

pub fn check_slot_passport(
    store: &StateStore,
    product: &str,
    slot: &str,
    extra_obs: Option<&Value>,
) -> Result<Value> {
    check_slot_passport_in(
        store,
        agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(),
        product,
        slot,
        extra_obs,
    )
}

/// Unified 5-state account environment evaluation result shared across ordinary launch,
/// quiet switch, hot reload, automatic recovery, external client adoption, and background supervision (R40).
#[derive(Debug, Clone)]
pub struct SlotEnvironmentEvaluation {
    pub state: EnvironmentVerificationState,
    pub binding_state: SlotEnvironmentBindingState,
    pub resolved_slot: Option<String>,
    pub resolved_archive_id: Option<String>,
    pub passport: Option<SlotEnvironmentPassport>,
    pub verdict: SlotPassportVerdict,
    pub observation: LiveSlotObservation,
    pub error_code: Option<String>,
}

fn enrich_observation_with_extra(mut obs: LiveSlotObservation, extra_obs: Option<&Value>) -> LiveSlotObservation {
    if let Some(extra) = extra_obs {
        if obs.egress_ip.is_none() {
            obs.egress_ip = extra
                .get("ip")
                .or_else(|| extra.get("egress_ip"))
                .and_then(Value::as_str)
                .and_then(public_unicast);
        }
        if obs.egress_country.is_none() {
            obs.egress_country = extra
                .get("country")
                .or_else(|| extra.get("egress_country"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| s.len() == 2);
        }
        if obs.egress_region.is_none() {
            obs.egress_region = extra
                .get("region")
                .or_else(|| extra.get("state"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if obs.egress_city.is_none() {
            obs.egress_city = extra
                .get("city")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        obs.egress_city = canonical_city(
            obs.egress_country.as_deref(),
            obs.egress_region.as_deref(),
            obs.egress_city.as_deref(),
        )
        .or(obs.egress_city);
        if obs.egress_asn.is_none() {
            obs.egress_asn = normalize_asn(extra.get("asn").and_then(Value::as_str));
        }
        if !obs.is_hosting
            && extra
                .get("is_hosting")
                .or_else(|| extra.get("hosting"))
                .and_then(Value::as_bool)
                == Some(true)
        {
            obs.is_hosting = true;
        }
    }
    obs
}

fn error_evaluation(
    binding_state: SlotEnvironmentBindingState,
    code: &str,
    message: String,
    obs: LiveSlotObservation,
) -> SlotEnvironmentEvaluation {
    SlotEnvironmentEvaluation {
        state: EnvironmentVerificationState::Error,
        binding_state,
        resolved_slot: None,
        resolved_archive_id: None,
        passport: None,
        verdict: SlotPassportVerdict {
            configured: false,
            passed: false,
            state: EnvironmentVerificationState::Error,
            ip_policy: "error".into(),
            subnet_note: None,
            blockers: vec![SlotPassportBlocker {
                code: code.to_owned(),
                field: "environment_vault".into(),
                expected: "可读且归档身份一致".into(),
                observed: "读取失败或归档未确认".into(),
                detail: message.clone(),
            }],
            summary: message,
        },
        observation: obs,
        error_code: Some(code.to_owned()),
    }
}

/// Evaluates the exact 5-state (`Passed | Failed | Unknown | NotApplicable | Error`) environment
/// requirement for `(product, explicit_slot, explicit_archive_id)` (R40):
/// - Never borrows global environment when a dedicated passport fails to read (`Error`);
/// - Never treats missing live IP/country/city/ASN facts as `Passed` (`Unknown`);
/// - Binds strictly by `ArchiveId` so two accounts on the same egress IP never inherit each other's settings.
pub fn evaluate_slot_environment_five_state(
    store: &StateStore,
    product: &str,
    explicit_slot: Option<&str>,
    explicit_archive_id: Option<&str>,
    audit: Option<&Value>,
    egress: Option<&Value>,
    extra_obs: Option<&Value>,
) -> SlotEnvironmentEvaluation {
    evaluate_slot_environment_five_state_in(
        store, agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(), product,
        explicit_slot, explicit_archive_id, audit, egress, extra_obs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_slot_environment_five_state_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    explicit_slot: Option<&str>,
    explicit_archive_id: Option<&str>,
    audit: Option<&Value>,
    egress: Option<&Value>,
    extra_obs: Option<&Value>,
) -> SlotEnvironmentEvaluation {
    let obs = enrich_observation_with_extra(collect_live_observation(store, audit, egress), extra_obs);
    let manifest = match catalog.agent(product) {
        Some(m) => m,
        None => {
            return error_evaluation(
                SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed("未知产品".into()),
                "invalid_product",
                format!("未知的产品标识: '{product}'"),
                obs,
            );
        }
    };
    if !manifest.supports_accounts() {
        return SlotEnvironmentEvaluation {
            state: EnvironmentVerificationState::NotApplicable,
            binding_state: SlotEnvironmentBindingState::FollowGlobal,
            resolved_slot: None,
            resolved_archive_id: None,
            passport: None,
            verdict: SlotPassportVerdict {
                configured: false,
                passed: true,
                state: EnvironmentVerificationState::NotApplicable,
                ip_policy: "none".into(),
                subnet_note: None,
                blockers: Vec::new(),
                summary: "该产品无账号归档机制，不适用账号独立环境".into(),
            },
            observation: obs,
            error_code: None,
        };
    }
    let prod = manifest.id;
    let adapter = match adapters.require(catalog, prod) {
        Ok(adapter) => adapter,
        Err(error) => return error_evaluation(
            SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed(error.message.clone()),
            &error.code, error.message, obs,
        ),
    };
    let doc = match load_doc_strict(store) {
        Ok(d) => d,
        Err(e) => {
            return error_evaluation(
                SlotEnvironmentBindingState::EnvironmentReadFailed(e.message.clone()),
                &e.code,
                e.message,
                obs,
            );
        }
    };
    let idx = match crate::account_engine::UnifiedSlotEngine::load_index_v2_in(store, catalog, prod) {
        Ok(i) => i,
        Err(e) => {
            return error_evaluation(
                SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed(e.message.clone()),
                "archive_identity_unconfirmed",
                format!("无法读取产品 {prod} 的归档身份索引 ({})，已拒绝降级为全局环境", e.message),
                obs,
            );
        }
    };

    let resolved_slot = match explicit_slot {
        Some(raw) => match adapter.resolve_slot_key(store, raw) {
            Ok(slot) if adapter.valid_slot_reference(&slot) => Some(slot),
            _ => return error_evaluation(
                SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed("槽位无效".into()),
                "invalid_account", "无法核验目标账号槽位".into(), obs,
            ),
        },
        None => explicit_archive_id.and_then(|archive| {
            idx.stored_slots.values().find(|entry| entry.stored && entry.archive_id == archive)
                .map(|entry| entry.slot_id.clone())
        }).or_else(|| adapter.active_slot_hint(store)),
    };
    let live_arc = resolved_slot.as_ref().and_then(|slot| {
        idx.stored_slots.get(slot).filter(|entry| entry.stored).map(|entry| entry.archive_id.clone())
    });
    if explicit_archive_id.is_some_and(|archive| live_arc.as_deref() != Some(archive)) {
        return error_evaluation(
            SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed("归档未绑定到当前槽位".into()),
            "archive_identity_unconfirmed", "指定归档与当前账号槽位不一致".into(), obs,
        );
    }
    if live_arc.is_none() && resolved_slot.as_ref().is_some_and(|slot| adapter.has_legacy_slot(store, slot)) {
        return error_evaluation(
            SlotEnvironmentBindingState::ArchiveIdentityUnconfirmed("旧账号归档待确认".into()),
            "archive_identity_unconfirmed", "无法确认账号的稳定归档身份".into(), obs,
        );
    }

    let raw_entry = resolved_slot.as_ref().and_then(|slot| {
        doc.bindings.get(&key_for(prod, slot)).filter(|passport| passport.enabled)
    });
    let matched_opt = raw_entry.filter(|passport| {
        live_arc.is_some() && passport.archive_id == live_arc
    });

    let Some(passport) = matched_opt else {
        let b_state = if let Some(stale) = raw_entry {
            SlotEnvironmentBindingState::HistoricalBindingQuarantined {
                passport_archive_id: stale.archive_id.clone().unwrap_or_default(),
                live_archive_id: live_arc.clone(),
            }
        } else {
            SlotEnvironmentBindingState::FollowGlobal
        };
        return SlotEnvironmentEvaluation {
            state: EnvironmentVerificationState::NotApplicable,
            binding_state: b_state,
            resolved_slot: resolved_slot.clone(),
            resolved_archive_id: live_arc,
            passport: None,
            verdict: SlotPassportVerdict {
                configured: false,
                passed: true,
                state: EnvironmentVerificationState::NotApplicable,
                ip_policy: "none".into(),
                subnet_note: None,
                blockers: Vec::new(),
                summary: "当前槽位未配置专属环境（沿用全局环境设置）".into(),
            },
            observation: obs,
            error_code: None,
        };
    };

    let siblings = idx.stored_slots.values()
        .filter(|entry| entry.stored && Some(&entry.slot_id) != resolved_slot.as_ref())
        .filter_map(|entry| doc.bindings.get(&key_for(prod, &entry.slot_id))
            .filter(|binding| binding.enabled && binding.archive_id.as_deref() == Some(&entry.archive_id))
            .cloned())
        .collect::<Vec<_>>();
    let verdict = evaluate_slot_passport_with_siblings(passport, &obs, &siblings);
    let binding_state = if verdict.passed {
        SlotEnvironmentBindingState::DedicatedConfigured(Box::new(passport.clone()))
    } else {
        SlotEnvironmentBindingState::DedicatedMismatch {
            passport: Box::new(passport.clone()),
            summary: verdict.summary.clone(),
        }
    };
    SlotEnvironmentEvaluation {
        state: verdict.state,
        binding_state,
        resolved_slot: resolved_slot.clone(),
        resolved_archive_id: live_arc,
        passport: Some(passport.clone()),
        verdict,
        observation: obs,
        error_code: None,
    }
}

/// Enforces `SlotEnvironmentPassport` during quiet slot switches (`--no-launch`) and hot switches
/// using the unified 5-state evaluator (R40).
/// NEVER silently allows switching when a dedicated environment is configured and live egress facts
/// are missing (`Unknown`) or unreadable (`Error`) — blocks switch to preserve original account A!
pub fn verify_quiet_switch_slot_passport_gate(
    store: &StateStore,
    product: &str,
    target_slot: &str,
) -> Result<()> {
    verify_quiet_switch_slot_passport_gate_in(
        store, agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
        &crate::account_engine::AccountAdapterRegistry::production(), product, target_slot,
    )
}

pub fn verify_quiet_switch_slot_passport_gate_in(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    adapters: &crate::account_engine::AccountAdapterRegistry,
    product: &str,
    target_slot: &str,
) -> Result<()> {
    let live_egress = recent_switch_egress(store).map(|sample| json!(sample));
    let eval = evaluate_slot_environment_five_state_in(
        store, catalog, adapters, product, Some(target_slot), None, Some(&Value::Null), live_egress.as_ref(), None,
    );
    match eval.state {
        EnvironmentVerificationState::Passed | EnvironmentVerificationState::NotApplicable => Ok(()),
        EnvironmentVerificationState::Unknown => Err(CoreError::new(
            "slot_environment_evidence_unknown",
            &format!(
                "目标槽位已绑定独立环境，但缺少必要的实时网络/出口观测事实（{}），已拒绝切换并保留原账号",
                eval.verdict.summary
            ),
        )),
        EnvironmentVerificationState::Failed => {
            Err(CoreError::new("slot_environment_mismatch", &eval.verdict.summary))
        }
        EnvironmentVerificationState::Error => Err(CoreError::new(
            eval.error_code
                .as_deref()
                .unwrap_or("slot_passport_vault_unreadable"),
            &eval.verdict.summary,
        )),
    }
}

/// Reads the supervisor's independently collected host-wide exit observation for switch admission.
pub fn recent_switch_egress(store: &StateStore) -> Option<crate::egress_watch::LiveEgressSnapshot> {
    let frame = crate::channel_policy_status::read_frame(store);
    if !crate::channel_policy_status::producer_is_current(&frame) { return None; }
    let now = crate::native::now();
    let fresh = |at: f64| at.is_finite() && at > 0.0 && (-1.0..=30.0).contains(&(now - at));
    if !frame["captured_at"].as_f64().is_some_and(fresh) { return None; }
    let sample: crate::egress_watch::LiveEgressSnapshot = serde_json::from_value(frame["live_egress"].clone()).ok()?;
    let observation: agent_watch_core::vpn::VpnObservation =
        serde_json::from_value(frame.pointer("/vpn_supervision/observation")?.clone()).ok()?;
    let mode = ConfigStore { storage: store.clone() }.load().ok()?.effective_vpn_source_mode();
    let mode = if mode == VpnSourceMode::Managed { "managed" } else { "external" };
    let epoch = crate::egress_watch::format_vpn_epoch_id(Some(&observation.epoch))?;
    if !fresh(sample.observed_at) || sample.vpn_mode != mode
        || !observation.is_fresh(now) || !observation.consistency.is_consistent()
        || observation.source_error.is_some() || sample.vpn_epoch_id.as_deref() != Some(&epoch)
        || !observation.selected_node.known().is_some_and(|node| sample.selected_node.as_ref() == Some(node))
        || sample.context_id.as_ref().is_none_or(|id| id.trim().is_empty())
        || public_unicast(&sample.ip).is_none()
    {
        return None;
    }
    Some(sample)
}

/// Enforces `SlotEnvironmentPassport` inside the controlled-launch gate using the unified 5-state evaluator (R40).
pub fn verify_launch_slot_passport_gate(
    store: &StateStore,
    target: LaunchTarget,
    explicit_slot: Option<&str>,
    audit: &Value,
    egress: &Value,
) -> Result<()> {
    let prod = agent_watch_core::agent_registry::try_manifest_for_target(target)
        .map(|(m, _)| m.id)
        .ok_or_else(|| CoreError::new("unknown_client", "目标客户端未注册"))?;
    let eval = evaluate_slot_environment_five_state(
        store,
        prod,
        explicit_slot,
        None,
        Some(audit),
        Some(egress),
        None,
    );
    match eval.state {
        EnvironmentVerificationState::Passed | EnvironmentVerificationState::NotApplicable => Ok(()),
        EnvironmentVerificationState::Unknown => Err(CoreError::new(
            "slot_environment_evidence_unknown",
            &eval.verdict.summary,
        )),
        EnvironmentVerificationState::Failed => {
            Err(CoreError::new("slot_environment_mismatch", &eval.verdict.summary))
        }
        EnvironmentVerificationState::Error => Err(CoreError::new(
            eval.error_code
                .as_deref()
                .unwrap_or("slot_passport_vault_unreadable"),
            &eval.verdict.summary,
        )),
    }
}

/// Detailed per-instance environment drift report so isolated client instances (`Desktop A`,
/// `CLI B`, `CLI C`, `Web D`) are invalidated independently without tearing down healthy siblings,
/// while shared-tunnel failures impact every dependent instance (R72).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnvironmentDriftReport {
    pub primary_risk_code: Option<String>,
    pub impacted_instance_ids: Vec<String>,
    pub unaffected_instance_ids: Vec<String>,
    pub shared_family_session_impacted: bool,
    pub instance_reasons: BTreeMap<String, String>,
}

/// Evaluates every active client instance in `session` independently against its own bound
/// `ArchiveId` and `environment_revision` (R72, R86).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_supervised_session_instance_environment_drift(
    store: &StateStore,
    family: &str,
    session: &agent_watch_core::session::Session,
    exit_ip: &str,
    exit_country: &str,
    obs_city: Option<&str>,
    obs_region: Option<&str>,
    obs_asn: Option<&str>,
    obs_hosting: bool,
) -> SessionEnvironmentDriftReport {
    evaluate_supervised_session_instance_environment_drift_in(
        store,
        CatalogRegistry::production(),
        family,
        session,
        exit_ip,
        exit_country,
        obs_city,
        obs_region,
        obs_asn,
        obs_hosting,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_supervised_session_instance_environment_drift_in(
    store: &StateStore,
    catalog: &CatalogRegistry,
    family: &str,
    session: &agent_watch_core::session::Session,
    exit_ip: &str,
    exit_country: &str,
    obs_city: Option<&str>,
    obs_region: Option<&str>,
    obs_asn: Option<&str>,
    obs_hosting: bool,
) -> SessionEnvironmentDriftReport {
    let manifest = catalog
        .agent(family)
        .or_else(|| {
            if family == "openai" {
                catalog.agent("chatgpt")
            } else {
                None
            }
        })
        .or_else(|| agent_watch_core::agent_registry::lookup_agent_manifest(family));
    let Some(manifest) = manifest else {
        return SessionEnvironmentDriftReport {
            primary_risk_code: None,
            impacted_instance_ids: Vec::new(),
            unaffected_instance_ids: Vec::new(),
            shared_family_session_impacted: false,
            instance_reasons: BTreeMap::new(),
        };
    };
    let prod = manifest.id;
    let extra_obs = json!({
        "ip": exit_ip,
        "country": exit_country,
        "city": obs_city,
        "region": obs_region,
        "asn": obs_asn,
        "is_hosting": obs_hosting,
    });

    if load_doc_strict(store).is_err() {
        return SessionEnvironmentDriftReport {
            primary_risk_code: Some("slot_passport_vault_unreadable".into()),
            impacted_instance_ids: vec![session.session_id.clone()],
            unaffected_instance_ids: Vec::new(),
            shared_family_session_impacted: true,
            instance_reasons: BTreeMap::from([(
                session.session_id.clone(),
                "slot_passport_vault_unreadable".into(),
            )]),
        };
    }

    let check_one = |slot_opt: Option<&str>,
                     arc_opt: Option<&str>,
                     bound_rev_opt: Option<u64>|
     -> Option<String> {
        let eval = evaluate_slot_environment_five_state(
            store,
            prod,
            slot_opt,
            arc_opt,
            Some(&Value::Null),
            Some(&extra_obs),
            None,
        );
        if eval.state == EnvironmentVerificationState::Error {
            return Some(
                eval.error_code
                    .unwrap_or_else(|| "slot_passport_vault_unreadable".into()),
            );
        }
        let current_rev = eval.passport.as_ref().map(|p| p.environment_revision);
        if let Some(bound_rev) = bound_rev_opt {
            if current_rev != Some(bound_rev) {
                return Some("slot_environment_revision_changed".into());
            }
        } else if current_rev.is_some() && eval.state != EnvironmentVerificationState::Passed {
            return Some("slot_environment_revision_changed".into());
        }
        match eval.state {
            EnvironmentVerificationState::Passed | EnvironmentVerificationState::NotApplicable => {
                None
            }
            EnvironmentVerificationState::Failed => Some(
                eval.verdict
                    .blockers
                    .first()
                    .map(|b| b.code.clone())
                    .unwrap_or_else(|| "slot_environment_mismatch".into()),
            ),
            EnvironmentVerificationState::Unknown => {
                Some("slot_environment_evidence_unknown".into())
            }
            EnvironmentVerificationState::Error => Some("slot_passport_vault_unreadable".into()),
        }
    };

    let mut impacted_instance_ids = Vec::new();
    let mut unaffected_instance_ids = Vec::new();
    let mut instance_reasons = BTreeMap::new();
    let mut shared_family_session_impacted = false;
    let mut primary_risk_code: Option<String> = None;

    let explicit_instances: Vec<agent_watch_core::scheduler::ConcurrentClientSession> = session
        .extra
        .get(crate::session_store::SESSION_CLIENT_INSTANCES_KEY)
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    if !explicit_instances.is_empty() {
        let primary_prefix = format!("{}:", session.session_id);
        for inst in explicit_instances {
            if inst.agent_id != prod {
                continue;
            }
            let client_is_isolated = manifest
                .clients
                .iter()
                .find(|c| c.client_id == inst.client_id)
                .is_some_and(|c| {
                    (c.role == agent_watch_core::agent_registry::ClientRole::Web
                        && c.capabilities.contains(
                            &agent_watch_core::agent_registry::NativeCapability::ControlledWebContainer,
                        ))
                        || (c.role == agent_watch_core::agent_registry::ClientRole::Cli
                            && c.capabilities.contains(
                                &agent_watch_core::agent_registry::NativeCapability::IsolatedConcurrentCli,
                            ))
                })
                || inst
                    .data_domain
                    .as_deref()
                    .is_some_and(|d| d.contains("_isolated_") || d.contains("webcache"));
            let is_primary_shared =
                inst.session_id.starts_with(&primary_prefix) || !client_is_isolated;

            if inst.slot_id.is_none() && inst.archive_id.is_none() {
                unaffected_instance_ids.push(inst.session_id);
                continue;
            }
            if let Some(code) = check_one(
                inst.slot_id.as_deref(),
                inst.archive_id.as_deref(),
                inst.environment_revision,
            ) {
                if primary_risk_code.is_none() {
                    primary_risk_code = Some(code.clone());
                }
                if is_primary_shared {
                    shared_family_session_impacted = true;
                }
                impacted_instance_ids.push(inst.session_id.clone());
                instance_reasons.insert(inst.session_id, code);
            } else {
                unaffected_instance_ids.push(inst.session_id);
            }
        }
        return SessionEnvironmentDriftReport {
            primary_risk_code,
            impacted_instance_ids,
            unaffected_instance_ids,
            shared_family_session_impacted,
            instance_reasons,
        };
    }

    let primary_slot = session
        .extra
        .get(crate::session_store::SESSION_BOUND_SLOT_KEY)
        .and_then(Value::as_str);
    let primary_arc = session
        .extra
        .get(crate::session_store::SESSION_BOUND_ARCHIVE_KEY)
        .and_then(Value::as_str);
    let primary_rev = session
        .extra
        .get(crate::session_store::SESSION_BOUND_ENV_REV_KEY)
        .and_then(Value::as_u64);
    if primary_slot.is_some() || primary_arc.is_some() {
        if let Some(code) = check_one(primary_slot, primary_arc, primary_rev) {
            return SessionEnvironmentDriftReport {
                primary_risk_code: Some(code.clone()),
                impacted_instance_ids: vec![session.session_id.clone()],
                unaffected_instance_ids: Vec::new(),
                shared_family_session_impacted: true,
                instance_reasons: BTreeMap::from([(session.session_id.clone(), code)]),
            };
        }
    }
    SessionEnvironmentDriftReport {
        primary_risk_code: None,
        impacted_instance_ids: Vec::new(),
        unaffected_instance_ids: vec![session.session_id.clone()],
        shared_family_session_impacted: false,
        instance_reasons: BTreeMap::new(),
    }
}

fn resolve_slot_reference(
    store: &StateStore,
    product: &str,
    explicit_slot: Option<&str>,
) -> Result<Option<String>> {
    let adapter = crate::account_engine::UnifiedSlotEngine::adapter_for(product)?;
    match explicit_slot {
        Some(slot) => adapter.resolve_slot_key(store, slot).map(Some),
        None => Ok(adapter.active_slot_hint(store)),
    }
}

/// Resolves the enabled `SlotEnvironmentPassport` bound to `explicit_slot` (when provided)
/// or the currently active slot of `target`'s product family.
pub fn resolve_effective_slot_passport(
    store: &StateStore,
    target: LaunchTarget,
    explicit_slot: Option<&str>,
) -> Option<SlotEnvironmentPassport> {
    let (agent, _) = agent_watch_core::agent_registry::try_manifest_for_target(target)?;
    let prod = agent.id;
    let resolved_slot = resolve_slot_reference(store, prod, explicit_slot).ok()?;
    let slot_id = resolved_slot
        .as_deref()
        .and_then(|s| normalize_slot_for_product(prod, s).ok())?;
    let doc = load_doc_strict(store).ok()?;
    doc.bindings
        .get(&key_for(prod, slot_id))
        .filter(|p| p.enabled && passport_matches_live_slot_archive(store, prod, slot_id, p))
        .cloned()
}

/// Resolves `(resolved_slot_id, resolved_archive_id, verified_passport)` for `target` under
/// strict vault-readability checks (failing closed if `slot-bindings-v1` is unreadable/corrupted).
pub fn resolve_launch_slot_and_archive_strict(
    store: &StateStore,
    target: LaunchTarget,
    explicit_slot: Option<&str>,
) -> Result<(
    Option<String>,
    Option<String>,
    Option<SlotEnvironmentPassport>,
)> {
    let doc = load_doc_strict(store)?;
    let (agent, _) = agent_watch_core::agent_registry::try_manifest_for_target(target)
        .ok_or_else(|| CoreError::new("unknown_client", "目标客户端未注册"))?;
    let prod = agent.id;
    let Some(slot_id) = resolve_slot_reference(store, prod, explicit_slot)? else {
        return Ok((None, None, None));
    };
    normalize_slot_for_product(prod, &slot_id)?;
    // §8.2, R21: Fail closed if `index-v2` is unreadable or if `slot_id` holds an account whose
    // `ArchiveId` cannot be confirmed!
    let _ = crate::account_engine::UnifiedSlotEngine::load_index_v2(store, prod).map_err(|e| {
        CoreError::new(
            "archive_identity_unconfirmed",
            &format!("目标产品 {prod} 的归档身份索引无法读取 ({})，已拒绝放行", e.message),
        )
    })?;
    let archive_id =
        crate::account_engine::UnifiedSlotEngine::current_archive_id_for_slot(store, prod, &slot_id);
    if archive_id.is_none() && slot_has_bound_account(store, prod, &slot_id) {
        return Err(CoreError::new(
            "archive_identity_unconfirmed",
            &format!("无法确认槽位 {slot_id} 的稳定归档身份 (ArchiveId)，已按闭锁原则拒绝放行"),
        ));
    }
    let passport = match doc.bindings.get(&key_for(prod, &slot_id)).filter(|p| p.enabled) {
        Some(entry) => evaluate_passport_archive_binding_strict(store, prod, &slot_id, entry)?
            .cloned(),
        None => None,
    };
    Ok((Some(slot_id), archive_id, passport))
}



#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;
    use uuid::Uuid;

    fn bind_expected(store: &StateStore, product: &str, slot: &str, mut input: Value) -> Result<Value> {
        use crate::account_engine::UnifiedSlotEngine;
        let archive = match UnifiedSlotEngine::lookup_committed_archive_slot_readonly(store, product, slot)? {
            Some(entry) => entry,
            None => UnifiedSlotEngine::record_slot_commit(store, product, slot, Some(slot), None, None, false)?,
        };
        input["expected_archive_id"] = json!(archive.archive_id);
        input["expected_archive_revision"] = json!(archive.revision);
        input["expected_environment_revision"] = json!(read_slot_passport(store, product, slot)
            .map_or(0, |p| p.environment_revision));
        bind_slot_passport(store, product, slot, &input)
    }

    #[test]
    fn r51_quiet_switch_requires_live_supervisor_evidence_for_a_bound_archive() {
        use agent_watch_core::vpn::{ObservationConsistency, ObservedField, VpnEpoch, VpnObservation};
        let root = std::env::temp_dir().join(format!("watch-switch-evidence-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.initialize().unwrap();
        bind_expected(&store, "claude", "A", json!({"bound_ip":"106.154.12.34", "bound_country":"JP"})).unwrap();
        store.atomic_json(&store.paths.base().join("last-environment-detection.json"), &json!({
            "egress_reference":{"ip":"106.154.12.34","country":"JP"}, "observed_at":crate::native::now(),
        })).unwrap();
        assert_eq!(verify_quiet_switch_slot_passport_gate(&store, "claude", "A").unwrap_err().code,
            "slot_environment_evidence_unknown");

        let now = crate::native::now();
        let observation = VpnObservation {
            source: "fixture".into(), source_instance: None, source_revision: None,
            upstream_endpoint: None, upstream_protocol: ObservedField::default(), running_mode: ObservedField::default(),
            tun_enabled: ObservedField::default(), system_proxy_enabled: ObservedField::default(),
            selected_group: ObservedField::default(), selected_node: ObservedField::Known("fixture-node".into()),
            proxy_chain: ObservedField::default(), rules_digest: ObservedField::default(),
            sample_started_at: now - 0.1, observed_at: now, valid_until: now + 30.0,
            consistency: ObservationConsistency::BoundaryVerified, source_error: None,
            sample_seq: 1, epoch: VpnEpoch::new("fixture-boot", 7),
        };
        let path = store.paths.watch().join(crate::channel_policy_status::FRAME_PATH);
        let mut frame = json!({"producer_identity":crate::channel_policy_status::current_producer_identity(),
            "captured_at":now,"vpn_supervision":{"observation":observation},"live_egress":{
                "ip":"106.154.12.34","country":"JP","city":null,"asn":null,"is_hosting":false,
                "observed_at":now,"vpn_mode":"external","selected_node":"fixture-node","proxy_chain":[],
                "context_id":"fixture-context","vpn_epoch_id":"fixture-boot:7"
            }});
        store.atomic_json(&path, &frame).unwrap();
        verify_quiet_switch_slot_passport_gate(&store, "claude", "A").unwrap();
        frame["live_egress"]["vpn_epoch_id"] = json!("fixture-boot:6");
        store.atomic_json(&path, &frame).unwrap();
        assert_eq!(verify_quiet_switch_slot_passport_gate(&store, "claude", "A").unwrap_err().code,
            "slot_environment_evidence_unknown");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn bind_slot_passport_persists_blocks_sibling_collision_and_evaluates_live_observation() {
        let root = std::env::temp_dir().join(format!("cw-slot-passport-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.initialize().unwrap();

        // Write simulated `last-environment-detection.json` for JP Tokyo KDDI
        store
            .atomic_json(
                &store.paths.base().join("last-environment-detection.json"),
                &json!({
                    "egress_reference": { "ip": "106.154.12.34", "country": "JP" },
                    "display_facts": {
                        "local": {
                            "timezone": "Asia/Tokyo",
                            "locale": "en_JP",
                            "tag": { "api": { "mode": "rule", "selected_node": "🇯🇵 日本家宽 01" } }
                        },
                        "online": {
                            "geo": { "country": "JP", "city": "Tokyo" },
                            "asn": { "asn": "AS2516" }
                        }
                    }
                }),
            )
            .unwrap();

        let res_a = bind_expected(
            &store,
            "claude",
            "A",
            json!({ "ip_policy": "same_isp_city" }),
        )
        .unwrap();
        assert_eq!(res_a["status"], "ok");
        assert_eq!(res_a["slot_passport"]["bound_city"], "Tokyo");
        assert_eq!(res_a["slot_passport"]["bound_asn"], "AS2516");

        // Binding Slot B on the same node/IP as Slot A is allowed (device/container isolation handles multi-account).
        let res_b = bind_expected(&store, "claude", "B", json!({})).unwrap();
        assert_eq!(res_b["status"], "ok");
        {
            let passport = read_slot_passport(&store, "claude", "B").unwrap();
            unbind_slot_passport(&store, "claude", "B", passport.archive_id.as_deref().unwrap(),
                passport.environment_revision).unwrap()
        };

        // Check Slot A passes on same-ISP Tokyo redial (`106.154.99.8`)
        store
            .atomic_json(
                &store.paths.base().join("last-environment-detection.json"),
                &json!({
                    "egress_reference": { "ip": "106.154.99.8", "country": "JP" },
                    "display_facts": {
                        "local": {
                            "timezone": "Asia/Tokyo",
                            "locale": "en_JP",
                            "tag": { "api": { "mode": "rule", "selected_node": "🇯🇵 日本家宽 01" } }
                        },
                        "online": {
                            "geo": { "country": "JP", "city": "Tokyo" },
                            "asn": { "asn": "2516" }
                        }
                    }
                }),
            )
            .unwrap();
        let chk_ok = check_slot_passport(&store, "claude", "A", None).unwrap();
        assert_eq!(chk_ok["passed"], true);

        // Hosting / datacenter fallback MUST fail `check_slot_passport` with `slot_hosting_forbidden`!
        let chk_hosting = check_slot_passport(
            &store,
            "claude",
            "A",
            Some(&json!({ "is_hosting": true })),
        )
        .unwrap();
        assert_eq!(chk_hosting["passed"], false);
        assert_eq!(chk_hosting["verdict"]["blockers"][0]["code"], "slot_hosting_forbidden");

        // Unbind cleans up cleanly
        let unb = {
            let passport = read_slot_passport(&store, "claude", "A").unwrap();
            unbind_slot_passport(&store, "claude", "A", passport.archive_id.as_deref().unwrap(),
                passport.environment_revision).unwrap()
        };
        assert_eq!(unb["status"], "ok");
        assert!(read_slot_passport(&store, "claude", "A").is_none());

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn bind_slot_passport_prefers_authoritative_online_geo_city_over_ui_ward_and_passes_launch_gate() {
        let root = std::env::temp_dir().join(format!("cw-slot-city-align-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.initialize().unwrap();

        let detection_doc = json!({
            "egress_reference": { "ip": "222.10.88.38", "country": "JP" },
            "ip_intel": {
                "data": {
                    "city": "Hatsudai",
                    "location": { "city": "Tokyo", "state": "Tokyo" }
                }
            },
            "display_facts": {
                "local": {
                    "timezone": "Asia/Tokyo",
                    "locale": "en_JP",
                    "tag": { "api": { "mode": "rule", "selected_node": "🇯🇵 日本家宽 01" } }
                },
                "online": {
                    "geo": { "country": "JP", "city": "Tokyo" },
                    "asn": { "asn": "AS2516" }
                }
            }
        });
        store
            .atomic_json(
                &store.paths.base().join("last-environment-detection.json"),
                &detection_doc,
            )
            .unwrap();

        // Frontend sends ipapi.is ward `Hatsudai` + `bound_region: "Tokyo"`;
        // Rust MUST store authoritative `bound_city = "Tokyo"` and `bound_region = "Tokyo"`.
        let res = bind_expected(
            &store,
            "claude",
            "A",
            json!({
                "ip_policy": "same_isp_city",
                "bound_city": "Hatsudai",
                "bound_region": "Tokyo"
            }),
        )
        .unwrap();
        assert_eq!(res["status"], "ok");
        assert_eq!(res["slot_passport"]["bound_city"], "Tokyo");
        assert_eq!(res["slot_passport"]["bound_region"], "Tokyo");

        let persisted = read_slot_passport(&store, "claude", "A").unwrap();
        assert_eq!(persisted.bound_city.as_deref(), Some("Tokyo"));
        assert_eq!(persisted.bound_region.as_deref(), Some("Tokyo"));

        // Controlled launch preflight on the same IP `222.10.88.38` passes!
        verify_launch_slot_passport_gate(
            &store,
            LaunchTarget::ClaudeDesktop,
            Some("A"),
            &detection_doc,
            &json!({ "ip": "222.10.88.38", "country": "JP" }),
        )
        .unwrap();

        // Even if a pre-existing legacy binding had `bound_city = "Hatsudai"` when `online.geo.city`
        // was temporarily absent, `check_slot_passport` (with `extra_obs.region`) and
        // `verify_launch_slot_passport_gate` pass on both same-IP and Tokyo broadband redial!
        store
            .atomic_json(
                &store.paths.base().join("last-environment-detection.json"),
                &json!({
                    "egress_reference": { "ip": "222.10.88.38", "country": "JP" },
                    "display_facts": {
                        "local": {
                            "timezone": "Asia/Tokyo",
                            "locale": "en_JP",
                            "tag": { "api": { "mode": "rule", "selected_node": "🇯🇵 日本家宽 01" } }
                        },
                        "online": {
                            "geo": { "country": "JP" },
                            "asn": { "asn": "AS2516" }
                        }
                    }
                }),
            )
            .unwrap();
        let ward_bound = bind_expected(
            &store,
            "claude",
            "A",
            json!({
                "ip_policy": "same_isp_city",
                "bound_city": "Hatsudai",
                "bound_region": "Tokyo"
            }),
        )
        .unwrap();
        assert_eq!(ward_bound["slot_passport"]["bound_city"], "Tokyo");
        assert_eq!(ward_bound["slot_passport"]["bound_region"], "Tokyo");

        let extra_chk = check_slot_passport(
            &store,
            "claude",
            "A",
            Some(&json!({ "city": "Shibuya", "region": "Tokyo" })),
        )
        .unwrap();
        assert_eq!(extra_chk["passed"], true);
        assert_eq!(extra_chk["observation"]["egress_city"], "Tokyo");
        assert_eq!(extra_chk["observation"]["egress_region"], "Tokyo");

        verify_launch_slot_passport_gate(
            &store,
            LaunchTarget::ClaudeDesktop,
            Some("A"),
            &detection_doc,
            &json!({ "ip": "222.10.88.38", "country": "JP" }),
        )
        .unwrap();

        let redial_audit = json!({
            "egress_reference": { "ip": "222.10.91.12", "country": "JP" },
            "display_facts": {
                "local": {
                    "timezone": "Asia/Tokyo",
                    "locale": "en_JP",
                    "tag": { "api": { "mode": "rule", "selected_node": "🇯🇵 日本家宽 01" } }
                },
                "online": {
                    "geo": { "country": "JP", "city": "Tokyo" },
                    "asn": { "asn": "AS2516" }
                }
            }
        });
        verify_launch_slot_passport_gate(
            &store,
            LaunchTarget::ClaudeDesktop,
            Some("A"),
            &redial_audit,
            &json!({ "ip": "222.10.91.12", "country": "JP" }),
        )
        .unwrap();

        // Checking, quiet-switching (`--no-launch`), or launching unconfigured Slot B while VPN
        // is on Slot A's bound IP/node is permitted and NEVER leaks Slot A's passport into Slot B!
        let chk_b = check_slot_passport(&store, "claude", "B", None).unwrap();
        assert_eq!(chk_b["configured"], false);
        assert_eq!(chk_b["passed"], true);
        assert!(chk_b["slot_passport"].is_null());
        verify_quiet_switch_slot_passport_gate(&store, "claude", "B").unwrap();
        verify_launch_slot_passport_gate(
            &store,
            LaunchTarget::ClaudeDesktop,
            Some("B"),
            &redial_audit,
            &json!({ "ip": "222.10.91.12", "country": "JP" }),
        )
        .unwrap();

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn empty_sibling_orphan_passport_never_locks_out_populated_active_slot() {
        let root = std::env::temp_dir().join(format!("cw-orphan-sibling-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        store.initialize().unwrap();

        let detection_doc = json!({
            "egress_reference": { "ip": "218.221.20.14", "country": "JP" },
            "display_facts": {
                "local": {
                    "timezone": "Asia/Tokyo",
                    "locale": "ja_JP",
                    "tag": { "api": { "mode": "rule", "selected_node": "🇯🇵 日本家宽 10丨3x JP" } }
                },
                "online": {
                    "geo": { "country": "JP", "city": "Tokyo", "region": "Tokyo" },
                    "asn": { "asn": "AS2527" }
                }
            }
        });
        store
            .atomic_json(
                &store.paths.base().join("last-environment-detection.json"),
                &detection_doc,
            )
            .unwrap();

        // Bind Slot B's passport while Slot B is completely empty, while Slot A has a real active account.
        bind_expected(
            &store,
            "chatgpt",
            "B",
            json!({ "ip_policy": "same_isp_city" }),
        )
        .unwrap();
        crate::encrypted_vault::write_blob_json(
            &store,
            "chatgpt:bundle-state-v1",
            &json!({ "schema": 1, "active_slot": "A", "updated_at": 1000.0 }),
        )
        .unwrap();
        let mut index = crate::account_engine::UnifiedSlotEngine::load_index_v2(&store, "chatgpt").unwrap();
        index.stored_slots.remove("B");
        crate::account_engine::UnifiedSlotEngine::save_index_v2(&store, &index).unwrap();
        crate::account_engine::UnifiedSlotEngine::record_slot_commit(&store, "chatgpt", "A", Some("account-a"), None, None, false).unwrap();
        assert!(slot_has_bound_account(&store, "chatgpt", "A"));
        assert!(!slot_has_bound_account(&store, "chatgpt", "B"));

        // Launching or checking populated Slot A on `218.221.20.14` MUST NOT be blocked by empty Slot B!
        let chk_a = check_slot_passport(&store, "chatgpt", "A", None).unwrap();
        assert_eq!(chk_a["passed"], true);
        verify_quiet_switch_slot_passport_gate(&store, "chatgpt", "A").unwrap();
        verify_launch_slot_passport_gate(
            &store,
            LaunchTarget::ChatgptDesktop,
            Some("A"),
            &detection_doc,
            &json!({ "ip": "218.221.20.14", "country": "JP" }),
        )
        .unwrap();

        let _ = std::fs::remove_dir_all(root);
    }
}

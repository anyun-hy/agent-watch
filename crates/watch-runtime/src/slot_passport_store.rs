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
    network::public_unicast,
    processes::LaunchTarget,
    region::locale_for,
    slot_passport::{
        canonical_city, evaluate_slot_passport_with_siblings, ipv4_or_v6_prefixes, normalize_asn,
        validate_no_siblings_collision, LiveSlotObservation, SlotEnvironmentPassport, SlotIpPolicy,
        SlotPassportVerdict,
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
    #[serde(skip)]
    read_degraded: bool,
}

const SLOT_BINDINGS_KEY: &str = "slot-bindings-v1";

fn legacy_store_path(store: &StateStore) -> PathBuf {
    store.paths.base().join("slot-bindings.json")
}

fn normalize_product(raw: &str) -> Result<&'static str> {
    match raw.trim() {
        "claude" => Ok("claude"),
        "chatgpt" | "openai" => Ok("chatgpt"),
        "antigravity" => Ok("antigravity"),
        _ => Err(CoreError::new(
            "invalid_product",
            "产品标识必须为 claude、chatgpt 或 antigravity",
        )),
    }
}

fn normalize_slot(raw: &str) -> Result<&'static str> {
    match raw.trim() {
        "A" => Ok("A"),
        "B" => Ok("B"),
        "C" => Ok("C"),
        "D" => Ok("D"),
        _ => Err(CoreError::new("invalid_account", "账号槽位必须为 A、B、C 或 D")),
    }
}

fn normalize_slot_for_product<'a>(prod: &str, raw: &'a str) -> Result<&'a str> {
    let trimmed = raw.trim();
    if prod == "antigravity" {
        if !trimmed.is_empty()
            && trimmed.len() <= 128
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            Ok(trimmed)
        } else {
            Err(CoreError::new("invalid_account", "Antigravity 账号标识无效"))
        }
    } else {
        normalize_slot(trimmed)
    }
}

fn sibling_slots_for_doc(doc: &SlotBindingsDoc, prod: &str, slot: &str) -> Vec<String> {
    if prod == "antigravity" {
        let prefix = format!("{prod}:");
        doc.bindings
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter(|&s| s != slot)
            .map(str::to_owned)
            .collect()
    } else {
        agent_watch_core::account::ACCOUNT_SLOTS
            .into_iter()
            .filter(|&s| s != slot)
            .map(str::to_owned)
            .collect()
    }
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
                bindings: BTreeMap::new(),
                read_degraded: true,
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
            if let Ok(_guard) = store.lock("operation", None) {
                if !crate::encrypted_vault::blob_exists(store, SLOT_BINDINGS_KEY)
                    && crate::encrypted_vault::write_blob_json(store, SLOT_BINDINGS_KEY, &doc)
                        .is_ok()
                {
                    crate::encrypted_vault::scrub_and_remove_file(&legacy);
                }
            }
            return doc;
        }
    }
    SlotBindingsDoc {
        schema: 1,
        bindings: BTreeMap::new(),
        read_degraded: false,
    }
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

pub fn read_slot_passport(
    store: &StateStore,
    product: &str,
    slot: &str,
) -> Option<SlotEnvironmentPassport> {
    let prod = normalize_product(product).ok()?;
    let sl = normalize_slot_for_product(prod, slot).ok()?;
    load_doc(store)
        .bindings
        .get(&key_for(prod, sl))
        .filter(|p| p.enabled)
        .cloned()
}

pub fn read_slot_passport_value(store: &StateStore, product: &str, slot: &str) -> Option<Value> {
    read_slot_passport(store, product, slot).and_then(|p| serde_json::to_value(p).ok())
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
    let mut doc = load_doc(store);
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

    let last_detect_ip = last_detect
        .pointer("/egress_reference/ip")
        .or_else(|| last_detect.pointer("/display_facts/online/trace/ip"))
        .and_then(Value::as_str)
        .and_then(public_unicast);
    let can_use_last_detect =
        audit_override.is_none() || (egress_ip.is_some() && egress_ip == last_detect_ip);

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
            .or_else(|| last_detect.pointer("/display_facts/local/tag/api"));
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
    let prod = normalize_product(product)?;
    let sl = normalize_slot_for_product(prod, slot)?;
    let _op = store.lock("operation", None)?;

    let mut doc = load_doc(store);
    let existing = doc.bindings.get(&key_for(prod, sl)).cloned();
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
        schema: 1,
        product: prod.into(),
        slot: sl.into(),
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

    let prod_title = match prod {
        "claude" => "Claude",
        "antigravity" => "Antigravity",
        _ => "ChatGPT / Codex",
    };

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
pub(crate) fn remove_slot_passport_unlocked(
    store: &StateStore,
    product: &str,
    slot: &str,
) -> Result<bool> {
    let prod = normalize_product(product)?;
    let sl = normalize_slot_for_product(prod, slot)?;
    let mut doc = load_doc(store);
    let existed = doc.bindings.remove(&key_for(prod, sl)).is_some();
    if existed {
        save_doc(store, &doc)?;
    }
    Ok(existed)
}

/// True when `slot` (`"A"`..`"D"` or Antigravity account ID) currently holds an archived
/// credential capsule or is the active bound slot for `product`.
pub fn slot_has_bound_account(store: &StateStore, product: &str, slot: &str) -> bool {
    let Ok(prod) = normalize_product(product) else {
        return false;
    };
    let Ok(sl) = normalize_slot_for_product(prod, slot) else {
        return false;
    };
    if prod == "antigravity" {
        crate::accounts::antigravity::has_stored_account(store, sl)
    } else if prod == "claude" {
        let slot_dir = store.paths.accounts().join(sl);
        slot_dir.join("c0.dat").is_file()
            || slot_dir.join("profile").is_dir()
            || crate::accounts::active_claude_slot_for_home(&store.paths.home).as_deref()
                == Some(sl)
    } else {
        let Ok(parsed_slot) = crate::accounts::chatgpt::Slot::parse(Some(sl)) else {
            return false;
        };
        crate::accounts::chatgpt_bundle::has_saved_bundle(store, parsed_slot)
            || crate::accounts::chatgpt_bundle::read_bundle_state(store)
                .active_slot
                .as_deref()
                == Some(sl)
            || crate::accounts::chatgpt::slot_has_legacy_binding(store, parsed_slot)
    }
}

/// Returns all enabled sibling passports where cross-slot collision is meaningful:
/// an orphaned `slot_passport` on a completely empty sibling slot must never lock out
/// a populated active/archived target slot.
fn effective_siblings_for_gate(
    store: &StateStore,
    doc: &SlotBindingsDoc,
    prod: &str,
    target_slot: &str,
) -> Vec<SlotEnvironmentPassport> {
    let target_has_account = slot_has_bound_account(store, prod, target_slot);
    sibling_slots_for_doc(doc, prod, target_slot)
        .into_iter()
        .filter_map(|sib_id| {
            let sib = doc.bindings.get(&key_for(prod, &sib_id)).filter(|p| p.enabled)?;
            let sibling_has_account = slot_has_bound_account(store, prod, &sib_id);
            if target_has_account && !sibling_has_account {
                None
            } else {
                Some(sib.clone())
            }
        })
        .collect()
}

pub fn unbind_slot_passport(store: &StateStore, product: &str, slot: &str) -> Result<Value> {
    let prod = normalize_product(product)?;
    let sl = normalize_slot_for_product(prod, slot)?;
    let _op = store.lock("operation", None)?;
    let _ = remove_slot_passport_unlocked(store, prod, sl)?;
    Ok(json!({
        "status": "ok",
        "product": prod,
        "slot": sl,
        "slot_passport": Value::Null,
        "message": format!("已解除 {sl} 的专属 IP 与环境绑定（恢复使用全局环境设置）。"),
    }))
}

pub fn check_slot_passport(
    store: &StateStore,
    product: &str,
    slot: &str,
    extra_obs: Option<&Value>,
) -> Result<Value> {
    let prod = normalize_product(product)?;
    let sl = normalize_slot_for_product(prod, slot)?;
    let doc = load_doc(store);
    let mut obs = collect_live_observation(store, None, None);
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
    let siblings = effective_siblings_for_gate(store, &doc, prod, sl);
    let Some(passport) = doc.bindings.get(&key_for(prod, sl)).filter(|p| p.enabled) else {
        return Ok(json!({
            "status": "ok",
            "product": prod,
            "slot": sl,
            "configured": false,
            "passed": true,
            "slot_passport": Value::Null,
            "verdict": SlotPassportVerdict {
                configured: false,
                passed: true,
                ip_policy: "none".into(),
                subnet_note: None,
                blockers: Vec::new(),
                summary: "当前槽位未配置专属环境（沿用全局环境设置）".into(),
            },
            "observation": obs,
        }));
    };
    let verdict = evaluate_slot_passport_with_siblings(passport, &obs, &siblings);
    Ok(json!({
        "status": "ok",
        "product": prod,
        "slot": sl,
        "configured": true,
        "passed": verdict.passed,
        "slot_passport": passport,
        "verdict": verdict,
        "observation": obs,
    }))
}

/// Resolves the enabled `SlotEnvironmentPassport` bound to `explicit_slot` (when provided)
/// or the currently active slot of `target`'s product family.
pub fn resolve_effective_slot_passport(
    store: &StateStore,
    target: LaunchTarget,
    explicit_slot: Option<&str>,
) -> Option<SlotEnvironmentPassport> {
    let is_antigravity = matches!(
        target,
        LaunchTarget::AntigravityDesktop
            | LaunchTarget::AntigravityIde
            | LaunchTarget::AntigravityCli
    );
    let is_openai = matches!(
        target,
        LaunchTarget::ChatgptDesktop | LaunchTarget::CodexDesktop | LaunchTarget::CodexCli
    );
    let prod = if is_antigravity {
        "antigravity"
    } else if is_openai {
        "chatgpt"
    } else {
        "claude"
    };
    let resolved_slot: Option<String> = if let Some(s) = explicit_slot {
        Some(if is_antigravity {
            crate::accounts::antigravity::resolve_slot_letter_for_store(store, s)
                .unwrap_or_else(|| s.trim().to_ascii_uppercase())
        } else {
            s.to_owned()
        })
    } else if is_antigravity {
        crate::accounts::antigravity::active_antigravity_slot_for_store(store)
    } else if is_openai {
        crate::accounts::chatgpt_bundle::read_bundle_state(store)
            .active_slot
            .or_else(|| {
                crate::accounts::chatgpt::selection(store)
                    .ok()
                    .flatten()
                    .map(|s| s.slot.label().to_string())
            })
    } else {
        crate::accounts::active_claude_slot_for_home(&store.paths.home).or_else(|| {
            store
                .read_json(&store.paths.accounts().join("state.json"), Value::Null)
                .ok()
                .and_then(|v| v.get("current").and_then(Value::as_str).map(str::to_owned))
        })
    };
    let slot_id = resolved_slot
        .as_deref()
        .and_then(|s| normalize_slot_for_product(prod, s).ok())?;
    let doc = load_doc(store);
    doc.bindings
        .get(&key_for(prod, slot_id))
        .filter(|p| p.enabled)
        .cloned()
}

/// Enforces `SlotEnvironmentPassport` during quiet slot switches (`--no-launch`)
/// whenever live VPN/egress state is observable.
pub fn verify_quiet_switch_slot_passport_gate(
    store: &StateStore,
    product: &str,
    target_slot: &str,
) -> Result<()> {
    let prod = normalize_product(product)?;
    let slot_id = normalize_slot_for_product(prod, target_slot)?;
    let doc = load_doc(store);
    let Some(passport) = doc.bindings.get(&key_for(prod, slot_id)).filter(|p| p.enabled) else {
        return Ok(());
    };
    let siblings = effective_siblings_for_gate(store, &doc, prod, slot_id);
    let obs = collect_live_observation(store, None, None);
    let has_live_signal = obs.egress_ip.is_some()
        || obs.active_node_name.is_some()
        || obs.active_managed_node_id.is_some();
    if !has_live_signal {
        return Ok(());
    }
    let verdict = evaluate_slot_passport_with_siblings(passport, &obs, &siblings);
    if !verdict.passed {
        return Err(CoreError::new("slot_environment_mismatch", &verdict.summary));
    }
    Ok(())
}

/// Resolves which slot (`A`..`D`) is currently active for `target` and enforces its
/// `SlotEnvironmentPassport` (if enabled) inside the Rust controlled-launch gate!
pub fn verify_launch_slot_passport_gate(
    store: &StateStore,
    target: LaunchTarget,
    explicit_slot: Option<&str>,
    audit: &Value,
    egress: &Value,
) -> Result<()> {
    let Some(passport) = resolve_effective_slot_passport(store, target, explicit_slot) else {
        return Ok(());
    };
    let doc = load_doc(store);
    let siblings = effective_siblings_for_gate(store, &doc, &passport.product, &passport.slot);
    let obs = collect_live_observation(store, Some(audit), Some(egress));
    let verdict = evaluate_slot_passport_with_siblings(&passport, &obs, &siblings);
    if !verdict.passed {
        return Err(CoreError::new("slot_environment_mismatch", &verdict.summary));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;
    use uuid::Uuid;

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

        let res_a = bind_slot_passport(
            &store,
            "claude",
            "A",
            &json!({ "ip_policy": "same_isp_city" }),
        )
        .unwrap();
        assert_eq!(res_a["status"], "ok");
        assert_eq!(res_a["slot_passport"]["bound_city"], "Tokyo");
        assert_eq!(res_a["slot_passport"]["bound_asn"], "AS2516");

        // Binding Slot B on the same node/IP as Slot A is allowed (device/container isolation handles multi-account).
        let res_b = bind_slot_passport(&store, "claude", "B", &json!({})).unwrap();
        assert_eq!(res_b["status"], "ok");
        unbind_slot_passport(&store, "claude", "B").unwrap();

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
        let unb = unbind_slot_passport(&store, "claude", "A").unwrap();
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
        let res = bind_slot_passport(
            &store,
            "claude",
            "A",
            &json!({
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
        let ward_bound = bind_slot_passport(
            &store,
            "claude",
            "A",
            &json!({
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
        bind_slot_passport(
            &store,
            "chatgpt",
            "B",
            &json!({ "ip_policy": "same_isp_city" }),
        )
        .unwrap();
        crate::encrypted_vault::write_blob_json(
            &store,
            "chatgpt:bundle-state-v1",
            &json!({ "schema": 1, "active_slot": "A", "updated_at": 1000.0 }),
        )
        .unwrap();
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

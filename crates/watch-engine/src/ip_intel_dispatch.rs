//! Read-only dispatch for pure-Rust multi-source IP risk & routing intelligence (`ip-intel`).
//!
//! Enforces strict controlled-proxy isolation: when Managed Built-in VPN mode is active,
//! requests strictly route through the private `watch-vpn-core` tunnel and fail closed
//! if the tunnel is down (never leaking over direct host routing or external proxy).

use agent_watch_core::{
    cli::Request,
    error::{CoreError, Result},
    vpn::VpnObservation,
};
use agent_watch_runtime::{
    bgp_topology_collector::collect_bgp_topology,
    config_store::ConfigStore,
    ip_intel_collector::collect_ip_intel,
    network_client::{NetworkClient, UreqTransport},
    storage::{Paths, StateStore},
    vpn_observer::{resolve_effective_probe_route, EffectiveProbeRoute},
};
use serde_json::{json, Value};
use std::sync::Arc;

pub fn resolve_controlled_probe_route(storage: &StateStore) -> std::result::Result<EffectiveProbeRoute, String> {
    let cfg = ConfigStore {
        storage: storage.clone(),
    }
    .load()
    .unwrap_or_default();
    let stored_obs = storage
        .read_json(&storage.paths.base().join("vpn-observation.json"), Value::Null)
        .ok()
        .and_then(|v| serde_json::from_value::<VpnObservation>(v).ok())
        .filter(|o| o.is_fresh(agent_watch_runtime::native::now()));
    match resolve_effective_probe_route(storage, &cfg, stored_obs.as_ref()) {
        EffectiveProbeRoute::ManagedInactiveFailClosed { reason } => Err(reason),
        other => Ok(other),
    }
}

pub fn dispatch(request: &Request, paths: Paths) -> Result<Option<Value>> {
    if request.command != "ip-intel" && request.command != "bgp-topology" {
        return Ok(None);
    }
    let storage = StateStore::new(paths);
    let active_proxy = match resolve_controlled_probe_route(&storage) {
        Ok(EffectiveProbeRoute::ManagedProxy { endpoint, .. })
        | Ok(EffectiveProbeRoute::ExternalProxy { endpoint, .. }) => Some(endpoint),
        Ok(EffectiveProbeRoute::ExternalPureTun { .. }) | Ok(EffectiveProbeRoute::DirectHost) => {
            None
        }
        Ok(EffectiveProbeRoute::ManagedInactiveFailClosed { reason }) | Err(reason) => {
            return Ok(Some(json!({
                "schema": 1,
                "status": "error",
                "query": request.value("ip").unwrap_or(""),
                "ip": request.value("ip").unwrap_or(""),
                "error": reason,
            })));
        }
    };
    let client = NetworkClient::new(Arc::new(UreqTransport), active_proxy)
        .map_err(|error| CoreError::new(&error.code, &error.detail))?
        .with_state_store(storage)
        .with_force_refresh(request.flag("refresh"));
    if request.command == "bgp-topology" {
        return Ok(Some(collect_bgp_topology(
            &client,
            request.value("ip"),
            request.value("date"),
        )));
    }
    Ok(Some(collect_ip_intel(&client, request.value("ip"), None)))
}

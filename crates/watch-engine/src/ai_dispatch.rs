//! Read-only dispatch for the monitor's pure-Rust AI & edge-protocol probe (`ai-probe`).
use crate::ip_intel_dispatch::resolve_controlled_probe_route;
use agent_watch_core::{
    cli::Request,
    error::{CoreError, Result},
};
use agent_watch_runtime::{
    ai_probe,
    network_client::{NetworkClient, UreqTransport},
    storage::{Paths, StateStore},
    vpn_observer::EffectiveProbeRoute,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

pub fn dispatch(request: &Request, paths: Paths) -> Result<Option<Value>> {
    if request.command != "ai-probe" {
        return Ok(None);
    }
    let service = request
        .value("service")
        .ok_or_else(|| CoreError::new("invalid_arguments", "AI 诊断需要 --service"))?;
    if !matches!(service, "claude" | "gpt" | "all") {
        return Err(CoreError::new("invalid_arguments", "AI 诊断服务无效"));
    }
    let storage = StateStore::new(paths);
    let (active_proxy, timeout_secs) = match resolve_controlled_probe_route(&storage) {
        Ok(EffectiveProbeRoute::ManagedProxy { endpoint, .. })
        | Ok(EffectiveProbeRoute::ExternalProxy { endpoint, .. }) => (Some(endpoint), 6),
        Ok(EffectiveProbeRoute::ExternalPureTun { .. }) => (None, 6),
        Ok(EffectiveProbeRoute::DirectHost) => (None, 3),
        Ok(EffectiveProbeRoute::ManagedInactiveFailClosed { reason }) | Err(reason) => {
            let now = agent_watch_runtime::native::now();
            return Ok(Some(json!({
                "service": service,
                "status": "error",
                "startedAt": now,
                "finishedAt": now,
                "exitIP": "",
                "claudeExitIP": "",
                "gptExitIP": "",
                "referenceIP": "",
                "exitSource": "",
                "countryCode": "",
                "country": "",
                "region": "",
                "city": "",
                "organization": "",
                "ipTimezone": "",
                "endpoints": [],
                "errors": [{"stage": "proxy", "code": "managed_vpn_inactive", "message": reason}],
                "details": []
            })));
        }
    };
    let client = NetworkClient::new(Arc::new(UreqTransport), active_proxy)
        .map_err(|error| CoreError::new(&error.code, &error.detail))?
        .with_timeout(Duration::from_secs(timeout_secs))
        .with_connect_timeout(Duration::from_secs(timeout_secs.min(3)));
    Ok(Some(ai_probe::production(client, service)))
}

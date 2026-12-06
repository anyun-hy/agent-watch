//! CLI & GUI command dispatch for Managed Built-in VPN (`watch-vpn-core`).
//!
//! All secret material (node UUIDs, passwords, Reality keys, service tokens)
//! remains confined inside `vpn-vault.json` (`0600`). Every returned JSON payload
//! is strictly redacted.

use agent_watch_core::{
    cli::Request,
    error::{CoreError, Result},
    vpn_profile::{
        parse_nodes_from_text, ManagedVpnProviderKind, NormalizedOutboundNode, OutboundProtocol,
        VpnSourceMode,
    },
};
use agent_watch_runtime::{
    config_store::ConfigStore,
    managed_vpn,
    native,
    storage::{Paths, StateStore},
    vpn_observer,
    vpn_vault::VpnVaultStore,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Read;
use std::thread;
use std::time::{Duration, Instant};

const MAX_VPN_INPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnSwitchOutcome {
    verified_ready: bool,
    verdict: Option<String>,
    runtime_state: Option<String>,
    message: String,
}

fn evaluate_vpn_switch_status(
    mode: VpnSourceMode,
    verdict: Option<&str>,
    runtime_state: Option<&str>,
    runtime_error: Option<&str>,
    selected_node_name: Option<&str>,
) -> VpnSwitchOutcome {
    match mode {
        VpnSourceMode::Managed => {
            if runtime_state == Some("running") && verdict == Some("matched") {
                let node_suffix = selected_node_name
                    .filter(|s| !s.trim().is_empty())
                    .map(|n| format!("（节点：{n}）"))
                    .unwrap_or_default();
                VpnSwitchOutcome {
                    verified_ready: true,
                    verdict: verdict.map(str::to_owned),
                    runtime_state: runtime_state.map(str::to_owned),
                    message: format!("已启用独立内置 VPN{node_suffix}，端到端连通核验通过"),
                }
            } else if runtime_state == Some("error") || runtime_state == Some("core_missing") {
                let detail = runtime_error
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("独立内置 VPN 启动或连通性核验失败");
                VpnSwitchOutcome {
                    verified_ready: false,
                    verdict: verdict.map(str::to_owned),
                    runtime_state: runtime_state.map(str::to_owned),
                    message: format!("{detail}，受控网关保持阻断（未放行）"),
                }
            } else {
                VpnSwitchOutcome {
                    verified_ready: false,
                    verdict: verdict.map(str::to_owned),
                    runtime_state: runtime_state.map(str::to_owned),
                    message: "已切换至独立内置 VPN，后台正在核验远端节点连通性（核验通过前保持阻断不放行）".into(),
                }
            }
        }
        VpnSourceMode::External => match verdict {
            Some("matched") => VpnSwitchOutcome {
                verified_ready: true,
                verdict: Some("matched".into()),
                runtime_state: runtime_state.map(str::to_owned),
                message: "已切回复用本机外部 VPN，当前 VPN 已启用且匹配预期".into(),
            },
            Some("mismatched") => VpnSwitchOutcome {
                verified_ready: false,
                verdict: Some("mismatched".into()),
                runtime_state: runtime_state.map(str::to_owned),
                message: "已切回复用本机外部 VPN，但当前节点、模式或虚拟网卡偏离预期，受控网关保持阻断（未放行）".into(),
            },
            _ => VpnSwitchOutcome {
                verified_ready: false,
                verdict: verdict.map(str::to_owned),
                runtime_state: runtime_state.map(str::to_owned),
                message: "已切回复用本机外部 VPN，但当前未确认本机 VPN 已启用，受控网关保持阻断（未放行）".into(),
            },
        },
    }
}

fn await_vpn_switch_verification(
    storage: &StateStore,
    mode: VpnSourceMode,
    expected_mode_name: &str,
    selected_node_name: Option<&str>,
    wait_budget: Duration,
) -> VpnSwitchOutcome {
    let frame_path = storage
        .paths
        .watch()
        .join(agent_watch_runtime::channel_policy_status::FRAME_PATH);
    let started_at = native::now();
    let deadline = Instant::now() + wait_budget;

    let read_current = || -> (Option<String>, Option<String>, Option<String>, bool) {
        let runtime = managed_vpn::read_runtime_state(storage);
        let rt_state = Some(runtime.state.clone());
        let rt_err = runtime.error_message.clone();
        let frame = storage.read_json(&frame_path, Value::Null).unwrap_or(Value::Null);
        let captured_at = frame["captured_at"].as_f64().unwrap_or(0.0);
        let vpn_sup = &frame["vpn_supervision"];
        let obs_source = vpn_sup["observation"]["source"].as_str().unwrap_or("");
        let verdict = vpn_sup["vpn_match"]["verdict"].as_str().map(str::to_owned);
        let fresh_enough = captured_at + 0.05 >= started_at;
        let matches_mode = if mode == VpnSourceMode::Managed {
            obs_source == "managed-vpn" || runtime.state == "error" || runtime.state == "core_missing"
        } else {
            obs_source != "managed-vpn" && runtime.mode == "external"
        };
        let settled = match mode {
            VpnSourceMode::Managed => {
                (runtime.state == "running" && verdict.as_deref() == Some("matched") && fresh_enough)
                    || (matches!(runtime.state.as_str(), "error" | "core_missing")
                        && runtime.updated_at + 0.05 >= started_at)
            }
            VpnSourceMode::External => {
                fresh_enough
                    && matches_mode
                    && matches!(verdict.as_deref(), Some("matched" | "mismatched"))
            }
        };
        let _ = expected_mode_name;
        (verdict, rt_state, rt_err, settled)
    };

    if wait_budget.is_zero() {
        let (verdict, rt_state, rt_err, _) = read_current();
        return evaluate_vpn_switch_status(
            mode,
            verdict.as_deref(),
            rt_state.as_deref(),
            rt_err.as_deref(),
            selected_node_name,
        );
    }

    loop {
        let (verdict, rt_state, rt_err, settled) = read_current();
        if settled || Instant::now() >= deadline {
            return evaluate_vpn_switch_status(
                mode,
                verdict.as_deref(),
                rt_state.as_deref(),
                rt_err.as_deref(),
                selected_node_name,
            );
        }
        thread::sleep(Duration::from_millis(120));
    }
}

fn read_stdin_text(limit: usize) -> Result<String> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| CoreError::new("input_unavailable", "输入不可读取"))?;
    if buf.len() > limit {
        return Err(CoreError::new("oversize_input", "输入超过资源上限"));
    }
    String::from_utf8(buf).map_err(|_| CoreError::new("invalid_input", "输入不是有效的 UTF-8 文本"))
}

fn maybe_auto_sync_legacy_ss_subscriptions(
    vault: &VpnVaultStore,
    targets: &mut [NormalizedOutboundNode],
) -> bool {
    let candidate_subs: BTreeSet<String> = targets
        .iter()
        .filter(|n| n.protocol == OutboundProtocol::Shadowsocks && n.plugin.is_none())
        .filter_map(|n| n.source_id.as_deref())
        .filter(|sid| sid.starts_with("sub-"))
        .map(str::to_owned)
        .collect();
    if candidate_subs.is_empty() {
        return false;
    }
    let Ok(snapshot) = vault.load() else {
        return false;
    };
    let now_secs = native::now().max(0.0) as u64;
    let mut synced_subs = BTreeSet::new();
    for sub_id in candidate_subs {
        if !snapshot.subscriptions.iter().any(|s| s.id == sub_id) {
            continue;
        }
        let ss_in_sub: Vec<&NormalizedOutboundNode> = snapshot
            .nodes
            .iter()
            .filter(|n| {
                n.source_id.as_deref() == Some(sub_id.as_str())
                    && n.protocol == OutboundProtocol::Shadowsocks
            })
            .collect();
        if !ss_in_sub.is_empty() && ss_in_sub.iter().all(|n| n.plugin.is_none()) {
            if vault.sync_subscription(&sub_id, now_secs).is_ok() {
                synced_subs.insert(sub_id);
            }
        }
    }
    if synced_subs.is_empty() {
        return false;
    }
    let Ok(refreshed) = vault.load() else {
        return false;
    };
    for target in targets.iter_mut() {
        let Some(sid) = target.source_id.as_deref() else {
            continue;
        };
        if !synced_subs.contains(sid) {
            continue;
        }
        if let Some(updated) = refreshed
            .nodes
            .iter()
            .find(|n| n.id == target.id)
            .or_else(|| {
                refreshed
                    .nodes
                    .iter()
                    .find(|n| n.source_id.as_deref() == Some(sid) && n.name == target.name)
            })
            .or_else(|| refreshed.nodes.iter().find(|n| n.name == target.name))
        {
            *target = updated.clone();
        }
    }
    native::notify_channel_update();
    true
}

pub fn dispatch(request: &Request, paths: Paths) -> Result<Option<Value>> {
    if request.command != "vpn" {
        return Ok(None);
    }
    let storage = StateStore::new(paths);
    let config_store = ConfigStore {
        storage: storage.clone(),
    };
    let vault = VpnVaultStore::new(storage.clone());

    match request.action.as_deref().unwrap_or("status") {
        "status" => {
            let cfg = config_store.load().unwrap_or_default();
            let mode = cfg.effective_vpn_source_mode();
            let managed = cfg.managed_vpn.clone().unwrap_or_default();
            let runtime_state = managed_vpn::read_runtime_state(&storage);
            let core_info = managed_vpn::core_availability_summary(&storage);
            let nodes = vault.list_redacted_nodes()?;
            let subscriptions = vault.list_redacted_subscriptions()?;
            let service = vault.redacted_service_summary()?;
            let selected_node = managed
                .selected_node_id
                .as_deref()
                .and_then(|id| nodes.iter().find(|n| n.id == id).cloned());
            let active_phys_iface = managed_vpn::detect_active_physical_interface();
            let active_host_relay = managed_vpn::detect_active_host_relay_summary(&storage);
            let external_proxy_mode = cfg
                .vpn_expectation
                .as_ref()
                .map(|e| e.proxy_mode.as_str())
                .filter(|m| !m.trim().is_empty() && *m != "managed-vpn")
                .unwrap_or(cfg.proxy_mode.as_str());
            let external_controller =
                vpn_observer::inspect_external_controller_options(&storage, external_proxy_mode);
            Ok(Some(json!({
                "status": "ok",
                "mode": mode.as_str(),
                "managed_config": managed,
                "active_physical_interface": active_phys_iface,
                "active_host_relay": active_host_relay,
                "runtime": runtime_state,
                "core": core_info,
                "service": service,
                "subscriptions": subscriptions,
                "selected_node": selected_node,
                "node_count": nodes.len(),
                "nodes": nodes,
                "external_controller": external_controller,
            })))
        }
        "egress-route" => {
            request.require_apply()?;
            let relay_via_host = request.flag("relay-via-host-vpn");
            let saved = config_store.set_managed_vpn_relay_via_host_vpn(relay_via_host)?;
            native::notify_channel_update();
            let active_phys = managed_vpn::detect_active_physical_interface();
            let active_relay = managed_vpn::detect_active_host_relay_summary(&storage);
            let msg = if relay_via_host {
                match active_relay {
                    Some(ref target) => {
                        format!("已切换为「借道本机前置隧道（已对接 {target}）」。")
                    }
                    None => {
                        "已切换为「借道本机前置隧道」；当前尚未检测到外部 VPN 运行，请先启动外部前置 VPN（已阻断网卡直连）。".to_string()
                    }
                }
            } else {
                format!(
                    "已切换为「直走硬件网卡{}单跳直出（绕开外置 TUN 零套娃）」。",
                    active_phys
                        .as_deref()
                        .map(|i| format!(" ({i}) "))
                        .unwrap_or_else(|| " ".into())
                )
            };
            Ok(Some(json!({
                "status": "ok",
                "managed_config": saved.managed_vpn,
                "active_physical_interface": active_phys,
                "message": msg,
            })))
        }
        "nodes" => {
            let cfg = config_store.load().unwrap_or_default();
            let managed = cfg.managed_vpn.clone().unwrap_or_default();
            let nodes = vault.list_redacted_nodes()?;
            let subscriptions = vault.list_redacted_subscriptions()?;
            let service = vault.redacted_service_summary()?;
            Ok(Some(json!({
                "status": "ok",
                "selected_node_id": managed.selected_node_id,
                "node_count": nodes.len(),
                "nodes": nodes,
                "subscriptions": subscriptions,
                "service": service,
            })))
        }
        "mode" => {
            request.require_apply()?;
            let raw_mode = request
                .value("mode")
                .ok_or_else(|| CoreError::new("invalid_arguments", "切换模式需要 --mode external|managed"))?;
            let mode = VpnSourceMode::parse(raw_mode)?;
            let mut selected_node_name: Option<String> = None;
            if mode == VpnSourceMode::Managed {
                let _ = managed_vpn::locate_verified_core(&storage)?;
                let cfg = config_store.load().unwrap_or_default();
                let selected_id = cfg
                    .managed_vpn
                    .as_ref()
                    .and_then(|m| m.selected_node_id.as_deref())
                    .ok_or_else(|| {
                        CoreError::new(
                            "managed_vpn_node_unselected",
                            "尚未选定独立内置 VPN 节点；请先导入并选定节点后再启用独立内置 VPN",
                        )
                    })?;
                let node = vault.node_by_id(selected_id)?.ok_or_else(|| {
                    CoreError::new(
                        "managed_vpn_node_missing",
                        "当前选定的独立内置 VPN 节点已不存在，请重新选定节点后再启用",
                    )
                })?;
                selected_node_name = Some(node.name);
            }
            let saved = config_store.set_vpn_source_mode(mode)?;
            native::notify_channel_update();
            let wait_budget = if request.flag("no-wait") {
                Duration::ZERO
            } else if mode == VpnSourceMode::Managed {
                Duration::from_millis(5500)
            } else {
                Duration::from_millis(1800)
            };
            let outcome = await_vpn_switch_verification(
                &storage,
                mode,
                mode.as_str(),
                selected_node_name.as_deref(),
                wait_budget,
            );
            Ok(Some(json!({
                "status": "ok",
                "mode": saved.effective_vpn_source_mode().as_str(),
                "managed_config": saved.managed_vpn,
                "verified_ready": outcome.verified_ready,
                "verdict": outcome.verdict,
                "runtime_state": outcome.runtime_state,
                "message": outcome.message,
            })))
        }
        "import" => {
            let preview_only = request.flag("preview");
            if !preview_only {
                request.require_apply()?;
            }
            let provider = match request.value("provider") {
                Some(raw) => ManagedVpnProviderKind::parse(raw)?,
                None => ManagedVpnProviderKind::Custom,
            };
            let raw_input = read_stdin_text(MAX_VPN_INPUT_BYTES)?;
            let trimmed = raw_input.trim();
            if trimmed.is_empty() {
                return Err(CoreError::new("invalid_vpn_profile", "导入内容不能为空"));
            }

            // Accept either raw pasted YAML/URI text OR structured JSON `{"text": "...", "url": "...", "label": "..."}`.
            let mut label_override = request.value("label").map(str::to_owned);
            let (text_payload, remote_url) = if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                if let Some(obj) = v.as_object() {
                    if obj.contains_key("text") || obj.contains_key("url") {
                        let t = obj.get("text").and_then(Value::as_str).map(str::to_owned);
                        let u = obj.get("url").and_then(Value::as_str).map(str::to_owned);
                        if label_override.is_none() {
                            label_override = obj.get("label").and_then(Value::as_str).map(str::to_owned);
                        }
                        (t, u)
                    } else {
                        (Some(trimmed.to_string()), None)
                    }
                } else {
                    (Some(trimmed.to_string()), None)
                }
            } else if trimmed.starts_with("https://") && !trimmed.contains('\n') && !trimmed.contains(' ') {
                (None, Some(trimmed.to_string()))
            } else {
                (Some(trimmed.to_string()), None)
            };

            if preview_only {
                if let Some(url) = remote_url.filter(|u| !u.trim().is_empty()) {
                    let (resolved_label, quota, summaries) = vault.preview_remote_subscription(
                        &url,
                        label_override.as_deref(),
                        provider,
                    )?;
                    return Ok(Some(json!({
                        "status": "ok",
                        "preview": true,
                        "remote": true,
                        "subscription_label": resolved_label,
                        "quota": quota,
                        "count": summaries.len(),
                        "nodes": summaries,
                    })));
                }
                let text = text_payload.unwrap_or_default();
                let parsed = parse_nodes_from_text(&text, provider, Some("preview"))?;
                let summaries: Vec<_> = parsed.iter().map(|n| n.redacted_summary(None)).collect();
                return Ok(Some(json!({
                    "status": "ok",
                    "preview": true,
                    "count": summaries.len(),
                    "nodes": summaries,
                })));
            }

            let now_secs = native::now().max(0.0) as u64;
            let (imported_sub, imported) = if let Some(url) = remote_url.filter(|u| !u.trim().is_empty()) {
                let (sub, nodes) = vault.import_remote_subscription(
                    &url,
                    label_override.as_deref(),
                    provider,
                    now_secs,
                )?;
                (Some(sub), nodes)
            } else {
                let text = text_payload.unwrap_or_default();
                (None, vault.import_text(&text, provider, Some("manual"), false)?)
            };

            // If no node was selected yet, auto-select the first newly imported node
            // (without forcing mode switch unless already in Managed mode).
            let mut cfg = config_store.load().unwrap_or_default();
            if cfg
                .managed_vpn
                .as_ref()
                .and_then(|m| m.selected_node_id.as_ref())
                .is_none()
            {
                if let Some(first) = imported.first() {
                    if let Ok(Some(node)) = vault.node_by_id(&first.id) {
                        let activate = cfg.effective_vpn_source_mode() == VpnSourceMode::Managed;
                        cfg = config_store.select_managed_vpn_node(&node, activate)?;
                    }
                }
            }
            native::notify_channel_update();
            let subscriptions = vault.list_redacted_subscriptions()?;
            Ok(Some(json!({
                "status": "ok",
                "count": imported.len(),
                "nodes": imported,
                "subscription": imported_sub,
                "subscriptions": subscriptions,
                "selected_node_id": cfg.managed_vpn.and_then(|m| m.selected_node_id),
                "message": format!("已安全导入 {} 个可用节点（凭据已存入 0600 私密库）", imported.len()),
            })))
        }
        "select" => {
            request.require_apply()?;
            let id = request
                .value("id")
                .ok_or_else(|| CoreError::new("invalid_arguments", "切换节点需要 --id"))?;
            let node = vault
                .node_by_id(id)?
                .ok_or_else(|| CoreError::new("vpn_node_not_found", "未找到指定的内置 VPN 节点"))?;
            let activate = request.value("mode").is_none_or(|m| m != "keep");
            if activate {
                let _ = managed_vpn::locate_verified_core(&storage)?;
            }
            let saved = config_store.select_managed_vpn_node(&node, activate)?;
            native::notify_channel_update();
            if activate {
                let wait_budget = if request.flag("no-wait") {
                    Duration::ZERO
                } else {
                    Duration::from_millis(5500)
                };
                let outcome = await_vpn_switch_verification(
                    &storage,
                    VpnSourceMode::Managed,
                    VpnSourceMode::Managed.as_str(),
                    Some(&node.name),
                    wait_budget,
                );
                Ok(Some(json!({
                    "status": "ok",
                    "mode": saved.effective_vpn_source_mode().as_str(),
                    "selected_node": node.redacted_summary(None),
                    "verified_ready": outcome.verified_ready,
                    "verdict": outcome.verdict,
                    "runtime_state": outcome.runtime_state,
                    "message": outcome.message,
                })))
            } else {
                Ok(Some(json!({
                    "status": "ok",
                    "mode": saved.effective_vpn_source_mode().as_str(),
                    "selected_node": node.redacted_summary(None),
                    "verified_ready": false,
                    "message": format!("已选定候选节点「{}」，点击「核验并启用独立内置 VPN」即可验证连通并切换", node.name),
                })))
            }
        }
        "delete" => {
            request.require_apply()?;
            let id = request
                .value("id")
                .ok_or_else(|| CoreError::new("invalid_arguments", "删除节点需要 --id"))?;
            let removed = vault.delete_node(id)?;
            let _ = config_store.clear_selected_managed_node_if_matches(id)?;
            native::notify_channel_update();
            Ok(Some(json!({
                "status": "ok",
                "removed": removed,
                "id": id,
                "message": if removed { "已删除节点并清除凭据" } else { "节点不存在" }
            })))
        }
        "probe" => {
            let id = request
                .value("id")
                .ok_or_else(|| CoreError::new("invalid_arguments", "节点测速需要 --id"))?;
            let node = vault
                .node_by_id(id)?
                .ok_or_else(|| CoreError::new("vpn_node_not_found", "未找到指定的内置 VPN 节点"))?;
            let mut single = [node];
            let _ = maybe_auto_sync_legacy_ss_subscriptions(&vault, &mut single);
            let [node] = single;
            let stats = managed_vpn::probe_managed_node(&storage, &node)?;
            Ok(Some(json!({
                "status": "ok",
                "id": node.id,
                "name": node.name,
                "probe": stats,
            })))
        }
        "probe-batch" => {
            let raw = read_stdin_text(64 * 1024).unwrap_or_default();
            let requested_ids: Vec<String> = serde_json::from_str::<Value>(raw.trim())
                .ok()
                .and_then(|v| {
                    v.get("ids").and_then(Value::as_array).map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                })
                .unwrap_or_default();
            let all_vault = vault.load()?;
            let mut targets = Vec::new();
            if requested_ids.is_empty() {
                targets.extend(all_vault.nodes.into_iter().take(64));
            } else {
                for id in requested_ids {
                    if let Some(node) = all_vault.nodes.iter().find(|n| n.id == id) {
                        targets.push(node.clone());
                        if targets.len() >= 64 {
                            break;
                        }
                    }
                }
            }
            let _ = maybe_auto_sync_legacy_ss_subscriptions(&vault, &mut targets);
            let results = managed_vpn::probe_managed_nodes_batch(&storage, &targets)?;
            let rows: Vec<Value> = results
                .iter()
                .map(|(id, probe)| json!({ "id": id, "probe": probe }))
                .collect();
            Ok(Some(json!({
                "status": "ok",
                "count": rows.len(),
                "results": rows,
                "message": format!("已完成 {} 个节点热连接测速", rows.len()),
            })))
        }
        "sub-sync" => {
            request.require_apply()?;
            let id = request
                .value("id")
                .ok_or_else(|| CoreError::new("invalid_arguments", "更新订阅需要 --id"))?;
            let now_secs = native::now().max(0.0) as u64;
            let (subscription, nodes) = vault.sync_subscription(id, now_secs)?;
            let cfg = config_store.load().unwrap_or_default();
            if let Some(selected_id) = cfg
                .managed_vpn
                .as_ref()
                .and_then(|m| m.selected_node_id.as_deref())
            {
                if vault.node_by_id(selected_id)?.is_none()
                    && cfg.effective_vpn_source_mode() != VpnSourceMode::Managed
                {
                    let _ = config_store.clear_selected_managed_node_if_matches(selected_id);
                }
            }
            native::notify_channel_update();
            Ok(Some(json!({
                "status": "ok",
                "subscription": subscription,
                "count": nodes.len(),
                "nodes": nodes,
                "message": format!("订阅「{}」已更新，共 {} 个可用节点", subscription.label, nodes.len()),
            })))
        }
        "sub-delete" => {
            request.require_apply()?;
            let id = request
                .value("id")
                .ok_or_else(|| CoreError::new("invalid_arguments", "删除订阅需要 --id"))?;
            let cfg = config_store.load().unwrap_or_default();
            if cfg.effective_vpn_source_mode() == VpnSourceMode::Managed {
                if let Some(selected_id) = cfg
                    .managed_vpn
                    .as_ref()
                    .and_then(|m| m.selected_node_id.as_deref())
                {
                    if let Some(node) = vault.node_by_id(selected_id)? {
                        if node.source_id.as_deref() == Some(id) {
                            return Err(CoreError::new(
                                "vpn_subscription_in_use",
                                "当前正在使用该订阅下的节点运行独立内置 VPN；请先切换节点或切回外部 VPN 后再删除订阅",
                            ));
                        }
                    }
                }
            }
            let (removed, removed_ids) = vault.delete_subscription(id)?;
            for nid in &removed_ids {
                let _ = config_store.clear_selected_managed_node_if_matches(nid);
            }
            native::notify_channel_update();
            let subscriptions = vault.list_redacted_subscriptions()?;
            Ok(Some(json!({
                "status": "ok",
                "removed": removed,
                "id": id,
                "subscriptions": subscriptions,
                "message": if removed { "已删除订阅源及关联节点" } else { "订阅源不存在" },
            })))
        }
        "service-set" => {
            request.require_apply()?;
            let raw = read_stdin_text(32 * 1024)?;
            let payload: Value = agent_watch_runtime::storage::strict_json(raw.as_bytes())?;
            let url = payload["url"]
                .as_str()
                .ok_or_else(|| CoreError::new("invalid_vpn_service", "缺少自带 VPN 服务接入地址"))?;
            let token = payload.get("token").and_then(Value::as_str);
            let label = payload.get("label").and_then(Value::as_str);
            let service = vault.set_builtin_service(url, token, label)?;
            Ok(Some(json!({
                "status": "ok",
                "service": service,
                "message": "已保存自带 VPN 服务接入配置（授权码仅存于本机 0600 私密库）",
            })))
        }
        "service-sync" => {
            request.require_apply()?;
            let now_secs = native::now().max(0.0) as u64;
            let result = vault.sync_builtin_service(now_secs)?;
            native::notify_channel_update();
            Ok(Some(result))
        }
        "service-clear" => {
            request.require_apply()?;
            vault.clear_builtin_service()?;
            let cfg = config_store.load().unwrap_or_default();
            if let Some(selected_id) = cfg
                .managed_vpn
                .as_ref()
                .and_then(|m| m.selected_node_id.as_deref())
            {
                if vault.node_by_id(selected_id)?.is_none() {
                    let _ = config_store.clear_selected_managed_node_if_matches(selected_id);
                }
            }
            native::notify_channel_update();
            Ok(Some(json!({
                "status": "ok",
                "message": "已清除自带 VPN 服务配置与同步节点",
            })))
        }
        _ => Err(CoreError::new("invalid_arguments", "未知的 vpn 子命令")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_mode_switch_rejects_unselected_node_without_mutating_config() {
        let root = std::env::temp_dir().join(format!("cw-vpn-dispatch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let paths = Paths::new(&root).unwrap();
        let storage = StateStore::new(paths.clone());
        let store = ConfigStore {
            storage: storage.clone(),
        };
        store.set_vpn_source_mode(VpnSourceMode::External).unwrap();

        let req = Request::parse(&[
            "vpn".into(),
            "mode".into(),
            "--mode".into(),
            "managed".into(),
            "--apply".into(),
            "--no-wait".into(),
        ])
        .unwrap();
        let err = dispatch(&req, paths).unwrap_err();
        assert!(
            matches!(
                err.code.as_str(),
                "managed_vpn_node_unselected" | "managed_vpn_core_missing"
            ),
            "unexpected error code: {}",
            err.code
        );
        assert_eq!(
            store.load().unwrap().effective_vpn_source_mode(),
            VpnSourceMode::External,
            "failed mode switch must never flip config to managed"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn vpn_switch_status_never_reports_verified_ready_unless_matched() {
        let ext_unknown = evaluate_vpn_switch_status(
            VpnSourceMode::External,
            Some("unknown"),
            Some("inactive"),
            None,
            None,
        );
        assert!(!ext_unknown.verified_ready);
        assert!(ext_unknown.message.contains("保持阻断"));

        let ext_mismatch = evaluate_vpn_switch_status(
            VpnSourceMode::External,
            Some("mismatched"),
            Some("inactive"),
            None,
            None,
        );
        assert!(!ext_mismatch.verified_ready);

        let ext_matched = evaluate_vpn_switch_status(
            VpnSourceMode::External,
            Some("matched"),
            Some("inactive"),
            None,
            None,
        );
        assert!(ext_matched.verified_ready);

        let managed_verifying = evaluate_vpn_switch_status(
            VpnSourceMode::Managed,
            Some("unknown"),
            Some("verifying"),
            None,
            Some("Node-A"),
        );
        assert!(!managed_verifying.verified_ready);

        let managed_failed = evaluate_vpn_switch_status(
            VpnSourceMode::Managed,
            Some("unknown"),
            Some("error"),
            Some("远端握手失败"),
            Some("Node-A"),
        );
        assert!(!managed_failed.verified_ready);
        assert!(managed_failed.message.contains("保持阻断"));

        let managed_ready = evaluate_vpn_switch_status(
            VpnSourceMode::Managed,
            Some("matched"),
            Some("running"),
            None,
            Some("Node-A"),
        );
        assert!(managed_ready.verified_ready);
    }

    #[test]
    fn vpn_status_exposes_external_controller_options_when_live_or_offline() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let root = std::env::temp_dir().join(format!("cw-vpn-ext-{}", &uuid::Uuid::new_v4().to_string()[..8]));
        std::fs::create_dir_all(&root).unwrap();
        let paths = Paths::new(&root).unwrap();
        let req = Request::parse(&["vpn".into(), "status".into()]).unwrap();

        // 1. Offline fallback when no controller config exists in isolated temp home
        let offline_resp = dispatch(&req, paths.clone()).unwrap().unwrap();
        assert!(offline_resp["external_controller"].is_object());
        assert!(offline_resp["external_controller"]["groups"].is_array());

        // 2. Live Unix-socket controller configured under isolated temp home
        let sock_path = root.join("mihomo.sock");
        if let Ok(listener) = UnixListener::bind(&sock_path) {
            let can_connect_local = std::os::unix::net::UnixStream::connect(&sock_path).is_ok();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let srv = std::thread::spawn(move || {
                let _ = listener.set_nonblocking(true);
                while !stop_srv.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                            let mut buf = [0u8; 2048];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            if n == 0 {
                                continue;
                            }
                            let req_str = String::from_utf8_lossy(&buf[..n]);
                            let body = if req_str.contains("GET /proxies") {
                                r#"{"proxies":{"GLOBAL":{"type":"Selector","now":"🇯🇵 日本家宽 11丨3x JP","all":["🇯🇵 日本家宽 11丨3x JP","DIRECT"]},"🇯🇵 日本家宽 11丨3x JP":{"type":"Shadowsocks"}}}"#
                            } else {
                                r#"{"mode":"global","mixed-port":7897,"tun":{"enable":false}}"#
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            let tag_dir = root.join("Library/Application Support/com.tag.lab.v2");
            std::fs::create_dir_all(&tag_dir).unwrap();
            std::fs::write(
                tag_dir.join("config.yaml"),
                format!(
                    "external-controller-unix: {}\nsecret: \"\"\n",
                    sock_path.display()
                ),
            )
            .unwrap();

            let live_resp = dispatch(&req, paths).unwrap().unwrap();
            stop.store(true, Ordering::Release);
            let _ = srv.join();

            if can_connect_local {
                let ext = &live_resp["external_controller"];
                assert_eq!(ext["available"], true);
                assert_eq!(ext["client_label"], "TAG (Mihomo)");
                assert_eq!(ext["current_mode"], "global");
                assert_eq!(ext["tun_enabled"], false);
                assert_eq!(ext["active_group"], "GLOBAL");
                assert_eq!(ext["active_node"], "🇯🇵 日本家宽 11丨3x JP");
                let groups = ext["groups"].as_array().unwrap();
                assert_eq!(groups.len(), 1);
                assert_eq!(groups[0]["name"], "GLOBAL");
                assert_eq!(groups[0]["resolved_leaf"], "🇯🇵 日本家宽 11丨3x JP");
                assert_eq!(groups[0]["nodes"], json!(["🇯🇵 日本家宽 11丨3x JP"]));
            }
        }

        std::fs::remove_dir_all(root).unwrap();
    }
}

//! Shared monitor presentation. A cache becomes current only after its producer is verified.
use crate::{
    commands::{ReadCommand, ReadRunner},
    events::{Event, EventStore},
    native::{self, Observer},
    sampler::ProcessRound,
    storage::{sha256, strict_json, StateStore},
};
use agent_watch_core::{
    error::{CoreError, Result},
    processes::Identity,
    tag_flow,
};
use serde_json::{json, Value};
use serde::Deserialize;
use std::time::Duration;

pub const VERSION: &str = match option_env!("APP_VERSION") {
    Some(v) => v,
    None => "5.2.3",
};
pub const MONITORED: [&str; 5] = [
    "claude",
    "codex",
    "chatgpt",
    "antigravity",
    "antigravity-ide",
];
pub fn endpoint(value: &Value) -> String {
    let Some(row) = value.as_array().filter(|v| v.len() == 2) else {
        return "未确认".into();
    };
    let Some(ip) = row[0].as_str() else {
        return "未确认".into();
    };
    let Some(port) = row[1].as_u64().filter(|v| *v > 0 && *v < 65536) else {
        return "未确认".into();
    };
    if ip.parse::<std::net::IpAddr>().is_err() {
        return "未确认".into();
    }
    format!(
        "{}:{port}",
        if ip.contains(':') {
            format!("[{ip}]")
        } else {
            ip.into()
        }
    )
}
fn count(v: &Value, key: &str) -> Option<u64> {
    v[key].as_u64()
}
pub fn connection_observation(raw: &Value, observed: f64) -> Value {
    let bad = |detail: &str| json!({"schema":1,"roundID":"","observedAt":0,"collectorState":"unknown","targetCount":0,"parsedCount":0,"acceptedCount":0,"correlatedCount":0,"unconfirmedCount":0,"dropped":{},"detail":detail,"uiFilteredCount":0,"uiDropped":{}});
    let Some(round) = raw["round_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 128)
    else {
        return bad("连接采样回执缺失或无效");
    };
    let Some(time) = raw["observed_at"]
        .as_f64()
        .filter(|v| v.is_finite() && *v > 0.0 && (*v - observed).abs() <= 5.0)
    else {
        return bad("连接采样与代理回合不一致");
    };
    let Some(state) = raw["collector_state"]
        .as_str()
        .filter(|s| ["ok", "empty", "partial", "failed", "no_targets", "unknown"].contains(s))
    else {
        return bad("连接采样状态无效");
    };
    let Some((targets, parsed, accepted, correlated, unknown)) = count(raw, "target_count")
        .zip(count(raw, "parsed_count"))
        .zip(count(raw, "accepted_count"))
        .zip(count(raw, "correlated_count"))
        .zip(count(raw, "unconfirmed_count"))
        .map(|((((a, b), c), d), e)| (a, b, c, d, e))
    else {
        return bad("连接采样计数无效");
    };
    let exited = match raw.get("confirmed_exited_count") {
        None => 0,
        Some(value) => match value.as_u64() {
            Some(value) if value <= targets => value,
            _ => return bad("已退出目标计数无效"),
        },
    };
    if (targets > 0 && exited == targets && (parsed > 0 || accepted > 0))
        || accepted > parsed
        || correlated.saturating_add(unknown) > accepted
        || (targets == 0 && parsed + accepted + correlated + unknown > 0)
        || (state == "no_targets" && targets != 0)
        || (state == "empty" && (targets == 0 || parsed != 0 || accepted != 0))
        || (state == "ok" && accepted == 0)
    {
        return bad("连接采样计数关系无效");
    }
    let Some(dropped) = raw["dropped"].as_object().filter(|m| {
        m.iter()
            .all(|(k, v)| !k.is_empty() && k.len() <= 80 && v.as_u64().is_some())
    }) else {
        return bad("连接丢弃计数无效");
    };
    let process_exited = match raw.get("process_confirmed_exited_count") { None => 0, Some(value) => match value.as_u64() { Some(n) if n <= u32::MAX as u64 => n, _ => return bad("进程退出计数无效") } };
    let process_reasons = match raw.get("process_reason_counts") {
        None => json!({}),
        Some(value) => {
            let Some(map) = value.as_object() else { return bad("进程采样原因无效") };
            if map.iter().any(|(k,v)| !["inventory_partial","inventory_truncated","inventory_count_mismatch","identity_unavailable","inventory_deadline","bundle_identity_unavailable","root_arguments_unavailable","cli_alias_snapshot_unstable","other"].contains(&k.as_str()) || v.as_u64().is_none_or(|n| n > u32::MAX as u64)) { return bad("进程采样原因无效"); }
            value.clone()
        }
    };
    let state = if ["ok", "empty", "no_targets"].contains(&state)
        && dropped.values().any(|v| v.as_u64().is_some_and(|n| n > 0))
    {
        "partial"
    } else {
        state
    };
    json!({"schema":1,"roundID":round,"observedAt":time,"collectorState":state,"targetCount":targets,"parsedCount":parsed,"acceptedCount":accepted,"correlatedCount":correlated,"unconfirmedCount":unknown,
        "confirmedExitedCount":exited,"processConfirmedExitedCount":process_exited,"processReasonCounts":process_reasons,"dropped":dropped,"detail":raw["detail"].as_str().unwrap_or(""),"uiFilteredCount":0,"uiDropped":{}})
}
pub fn proxy(raw: &Value) -> Option<Value> {
    if raw["schema"] != 1 || !raw["entry"].is_object() || !raw["api"].is_object() {
        return None;
    }
    let observed = raw["observed_epoch"].as_f64().filter(|v| v.is_finite())?;
    let entry = &raw["entry"];
    let api = &raw["api"];
    let owner = entry["owners"]
        .as_array()
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or(json!({}));
    let mut flows = Vec::new();
    for flow in raw["flows"].as_array().into_iter().flatten() {
        let Some(pid) = flow["pid"].as_u64() else {
            continue;
        };
        let local = endpoint(&flow["local"]);
        let peer = endpoint(&flow["peer"]);
        let protocol = flow["protocol"].as_str().unwrap_or("").to_ascii_uppercase();
        let id = serde_json::to_vec(&json!([
            pid,
            protocol,
            local,
            peer,
            flow["connection_id"].as_str().unwrap_or("")
        ]))
        .ok()?;
        let destination = tag_flow::destination_evidence(
            &json!({"destinationIP":flow["destination_ip"],"destinationPort":flow["destination_port"],"destinationGeoIP":flow["destination_country"]}),
        );
        let chains: Vec<_> = flow["chains"]
            .as_array()
            .into_iter()
            .flatten()
            .rev()
            .filter_map(Value::as_str)
            .collect();
        flows.push(json!({"id":format!("{pid}|{}",&sha256(&id)[..20]),"pid":pid,"host":flow["host"].as_str().filter(|v|!v.is_empty()).unwrap_or(&peer),"peer":peer,"local":local,"protocol":protocol,
            "path":flow["path"].as_str().unwrap_or(""),"interface":flow["interface"].as_str().unwrap_or(""),"destinationIP":destination[0],"destinationPort":destination[1],"destinationIPState":destination[2],"destinationCountry":destination[3],
            "flow_kind":flow["flow_kind"].as_str(),"association":flow["association"].as_str().unwrap_or("unconfirmed"),"policy":flow["policy"].as_str().unwrap_or("unconfirmed"),"reason":flow["reason"].as_str().unwrap_or(""),"chains":chains}));
    }
    Some(
        json!({"backendVersion":raw.get("monitor_version").unwrap_or(&json!(VERSION)),"monitoredApps":raw.get("monitored_apps").unwrap_or(&json!(MONITORED)),"observedAt":observed,
        "entryState":entry["state"].as_str().unwrap_or("unconfirmed"),"entryReason":entry["reason"].as_str().unwrap_or(""),"entrySource":entry["source"].as_str().unwrap_or(""),"endpoint":entry["endpoint"].as_str().unwrap_or("http://127.0.0.1:7890"),
        "listenerPID":owner["pid"],"listenerPath":owner["executable"].as_str().unwrap_or(""),"listenerStarted":if entry["state"]=="verified"{owner.get("stamp").cloned().unwrap_or(Value::Null)}else{Value::Null},
        "apiState":api["state"].as_str().unwrap_or("unavailable"),"apiReason":api["reason"].as_str().unwrap_or(""),"mode":api["mode"].as_str().unwrap_or(""),"coversProxy":(api["covers_7890"]==true || api["covers_7897"]==true || api["covers_verified_entry"]==true),
        "expectedGroup":raw["expected_group"].as_str().unwrap_or(""),"expectedNode":raw["expected_node"].as_str().unwrap_or(""),"selectedNode":api["selected_node"].as_str().unwrap_or(""),"globalNode":api["global_node"].as_str().unwrap_or(""),
        "pinned":raw["pinned"]==true,"selectionChanged":raw["selection_changed"]==true,"flows":flows,"connectionObservation":connection_observation(&raw["connection_observation"],observed)}),
    )
}
pub fn process_rows(round: &ProcessRound, active: &[u32]) -> Vec<Value> {
    round.targets.iter().map(|p|{
    let kind=serde_json::to_value(p.kind).unwrap_or(json!("unknown"));let mut row=json!({"id":format!("{}|{}",p.identity.pid,p.identity.start_stamp),"pid":p.identity.pid,"started":p.identity.start_stamp,"kind":kind,"authorized":active.contains(&p.identity.pid),
        "uid":p.identity.uid,"startSeconds":p.identity.start_seconds,"startMicroseconds":p.identity.start_microseconds,"executable":p.identity.executable});
    if let Some(found)=round.match_evidence.get(&p.identity.pid).filter(|found| found.identity.same_process(&p.identity)) {
        row["matchReason"]=json!(found.reason); row["matchRootReason"]=json!(found.root_reason); row["matchParent"]=json!(found.parent); row["matchRoot"]=json!(found.root);
    }
    if let Some(role)=round.roles.get(p.identity.pid.to_string()){if role["started"]==p.identity.start_stamp{for key in ["runtimeRole","serviceName","roleEvidence"]{row[key]=role[key].clone();}}}row
}).collect()
}

fn guard_phase_summary(name: &str, phase: &crate::guard_diagnostics::GuardPhase) -> String {
    let decision = match phase.decision.as_str() {
        "ok" => "已确认",
        "disabled" => "未启用",
        "unknown" => "未确认",
        _ => "不可用",
    };
    let backend = match phase.backend_reason.as_str() {
        "confirmed" => "后台身份已确认",
        "sample_not_ok" => "后台采样未正常",
        "heartbeat_unreadable" => "后台心跳不可读",
        "heartbeat_encoding" => "后台心跳编码无效",
        "heartbeat_stale" => "后台心跳过期或时间异常",
        "process_sample_failed" => "进程采样失败",
        "pid_invalid" | "pid_unconfirmed" | "uid_invalid" | "identity_mismatch"
        | "job_unconfirmed" => "后台身份或任务未确认",
        "time_invalid" => "后台心跳时间无效",
        "legacy_backend" => "旧版后台",
        _ => "后台原因未取得",
    };
    let heartbeat = match phase.guard_heartbeat_status.as_str() {
        "ok" => "正常",
        "degraded" => "降级",
        "unknown" => "未知",
        "disabled" => "停用",
        "missing" => "缺失",
        "unreadable" => "不可读",
        _ => "无效",
    };
    let age = |value: Option<f64>| match value {
        Some(n) if n < 0.0 => format!("未来 {:.1} 秒", -n),
        Some(n) => format!("{n:.1} 秒前"),
        None => "未知".into(),
    };
    let guard_age = age(phase.guard_heartbeat_age_seconds);
    let backend_age = age(phase.backend_heartbeat_age_seconds);
    let policy = match phase.policy_matches {
        Some(true) => "一致",
        Some(false) => "不一致",
        None => "未知",
    };
    let enabled = if phase.enabled && phase.guard_enabled {
        "启用"
    } else {
        "未启用"
    };
    let backend_status = match phase.backend_heartbeat_status.as_str() {
        "ok" => "正常",
        "error" => "错误",
        "missing" => "缺失",
        "unreadable" => "不可读",
        _ => "无效",
    };
    let code = phase
        .guard_heartbeat_code
        .as_deref()
        .map(|value| format!("（{value}）"))
        .unwrap_or_default();
    format!("{name}判定：{decision}（{backend}）；判定后附读：后台心跳 {backend_status} / {backend_age}，保护心跳 {heartbeat}{code} / {guard_age}，策略 {policy}，保护 {enabled}")
}
fn guard_decision_label(phase: &crate::guard_diagnostics::GuardPhase) -> &'static str {
    match phase.decision.as_str() {
        "ok" => "已确认",
        "disabled" => "未启用",
        "unknown" => "未确认",
        _ => "不可用",
    }
}
pub(crate) fn present_event(e: Event) -> Value {
    let (title, mut severity, category) = match e.category.as_str() {
        "traffic-counter" => ("流量采样", "info", "network"),
        "sensitive-open-descriptor" => ("敏感目录文件描述符", "warning", "process"),
        "unauthorized-process" => ("发现未关联会话的进程", "warning", "process"),
        "launchd-label-candidate" => ("后台任务名称候选", "notice", "service"),
        "activity-unavailable" => ("活动采样未完成", "warning", "service"),
        "activity-recovered" => ("活动采样恢复", "info", "service"),
        "daemon-start" => ("监控服务已启动", "info", "service"),
        "daemon-stop" => ("监控服务已停止", "info", "service"),
        "controlled-launch" => ("受控启动", "info", "process"),
        "controlled-exit" => ("CLI已退出", "info", "process"),
        "alert-dispatched" => ("通知请求已提交系统", "notice", "service"),
        "alert-failed" => ("系统提醒发送失败", "warning", "service"),
        "dns-diagnostic" => ("DNS 检测", "info", "network"),
        "webrtc-diagnostic" => ("WebRTC 检测", "info", "network"),
        "guard-diagnostic" => ("保护后台心跳检查", "info", "service"),
        "channel-diagnostic" => ("受控网关执行记录", "info", "network"),
        "guard-decision" => ("会话保护判定", "info", "service"),
        "guard-stop" => ("会话保护退出", "info", "service"),
        "receipt-diagnostic" => ("检测回执提交", "info", "network"),
        "sampling-state" => ("采样状态变化", "info", "network"),
        "background-evidence" => ("后台保护证据更新", "info", "service"),
        "vpn-transition" => ("VPN 节点与通道状态变更", "notice", "network"),
        "gateway-block-summary" => ("受控网关阻断拦截汇总", "notice", "network"),
        "ai-connections-severed" => ("AI 隧道连接精准切断", "warning", "network"),
        _ => ("监控记录", "info", "service"),
    };
    let fields = &e.fields;
    if e.category == "guard-decision" && matches!(fields.status.as_deref(), Some("risk" | "locked")) { severity = "warning"; }
    if e.category == "vpn-transition" && matches!(fields.status.as_deref(), Some("blocked" | "mismatch" | "unavailable")) {
        severity = "warning";
    }
    if e.category == "receipt-diagnostic" && fields.status.as_deref() == Some("rejected") { severity = "warning"; }
    if e.category == "background-evidence" && fields.status.as_deref() == Some("risk") {
        severity = "error";
    }
    if matches!(e.category.as_str(), "dns-diagnostic" | "webrtc-diagnostic") {
        severity = match fields.status.as_deref() {
            Some("difference" | "incomplete") => "warning",
            _ => "info",
        };
    } else if e.category == "controlled-exit" && fields.code.as_deref().is_some_and(|s| s != "0") {
        severity = "warning";
    } else if e.category == "daemon-stop" && fields.status.as_deref() == Some("error") {
        severity = "error";
    } else if e.category == "guard-diagnostic" && fields.status.as_deref() == Some("disabled") {
        severity = "warning";
    }
    if matches!(fields.status.as_deref(), Some("error" | "failed" | "fail")) {
        severity = "error";
    } else if severity == "info"
        && matches!(
            fields.status.as_deref(),
            Some("timeout" | "partial" | "incomplete" | "blocked" | "unknown" | "degraded")
        )
    {
        severity = "warning";
    }
    let mut summary = Vec::new();
    let mut explanation = None;
    if let Some(family) = fields.family.as_deref() {
        let name = match family { "claude" => "Claude", "openai" => "ChatGPT / Codex", _ => "未确认应用" };
        summary.push(format!("应用：{name}"));
    }
    if let Some(diagnostic) = &fields.channel_diagnostic {
        summary.push(format!("组件：{} · 阶段：{}", diagnostic.component, diagnostic.stage));
        if let Some(failure) = &diagnostic.failure {
            severity = "error";
            summary.push(format!("{}（{}）", failure.reason, failure.code));
        }
        if let Some(health) = &diagnostic.log_health {
            if [health.dropped, health.write_failed, health.state_write_failed, health.health_write_failed].into_iter().any(|n| n > 0) {
                severity = "warning";
                summary.push(format!("日志不完整：丢弃 {}，写入失败 {}，状态保存失败 {}", health.dropped, health.write_failed, health.state_write_failed));
            }
        }
        if let Some(family) = &diagnostic.family { summary.push(format!("应用：{family}")); }
        if let Some(pid) = diagnostic.pid { summary.push(format!("PID {pid}")); }
        if let Some(seq) = diagnostic.command_seq { summary.push(format!("命令序号：{seq}")); }
        if let Some(flow) = &diagnostic.flow_id { summary.push(format!("连接：{flow}")); }
        if let Some(state) = &diagnostic.state { summary.push(format!("执行状态：{state}")); }
    }
    if let Some(audit) = &fields.vpn_audit {
        if let Some(mode) = audit.vpn_mode.as_deref() {
            let label = if mode == "managed" { "独立内置 VPN" } else { "复用外部 VPN" };
            summary.push(format!("模式：{label}"));
        }
        match (audit.previous_node.as_deref(), audit.current_node.as_deref()) {
            (Some(prev), Some(curr)) if prev != curr => {
                summary.push(format!("节点切换：{prev} → {curr}"));
            }
            (None, Some(curr)) => {
                summary.push(format!("当前节点：{curr}"));
            }
            (Some(prev), None) => {
                summary.push(format!("原节点：{prev} → 未确认"));
            }
            _ => {}
        }
        if let Some(expected) = audit.expected_node.as_deref() {
            if audit.current_node.as_deref() != Some(expected) {
                summary.push(format!("预期节点：{expected}"));
            }
        }
        let fmt_ep = |ip: Option<&str>, cc: Option<&str>| -> Option<String> {
            match (ip, cc) {
                (Some(ip), Some(cc)) => Some(format!("{ip}[{cc}]")),
                (Some(ip), None) => Some(ip.to_string()),
                (None, Some(cc)) => Some(format!("[{cc}]")),
                (None, None) => None,
            }
        };
        let prev_ep = fmt_ep(audit.previous_ip.as_deref(), audit.previous_country.as_deref());
        let curr_ep = fmt_ep(audit.current_ip.as_deref(), audit.current_country.as_deref());
        match (prev_ep, curr_ep) {
            (Some(prev), Some(curr)) if prev != curr => {
                summary.push(format!("出口：{prev} → {curr}"));
            }
            (_, Some(curr)) => {
                summary.push(format!("当前出口：{curr}"));
            }
            _ => {}
        }
        if let Some(action) = audit.gate_action.as_deref() {
            let action_label = match action {
                "revoked_preserve_process" => "已锁死受控网关（保留进程窗口）",
                "permitted" => "已核验恢复放行",
                "held_blocked" => "保持闭锁阻断",
                _ => action,
            };
            summary.push(format!("处置：{action_label}"));
        }
        if !audit.mismatch_fields.is_empty() {
            summary.push(format!("差异字段：{}", audit.mismatch_fields.join(", ")));
        }
    }
    if let Some(block_sum) = &fields.gateway_block_summary {
        summary.push(format!(
            "封锁窗口 {:.1} 秒 · 累计拦截 {} 次建连请求",
            block_sum.window_seconds, block_sum.total_blocked
        ));
        if !block_sum.targets.is_empty() {
            let mut pairs: Vec<(&String, &u32)> = block_sum.targets.iter().collect();
            pairs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            let top = pairs
                .into_iter()
                .take(6)
                .map(|(host, cnt)| format!("{host} ({cnt}次)"))
                .collect::<Vec<_>>()
                .join("、");
            summary.push(format!("拦截目标：{top}"));
        }
    }
    if title == "监控记录" {
        summary.push(format!("事件：{}", e.category));
    }
    if let Some(round) = &fields.guard_diagnostics {
        summary.push(format!(
            "检测前：{} · 检测后：{}",
            guard_decision_label(&round.before),
            guard_decision_label(&round.after)
        ));
        let elapsed = round.after.sampled_at - round.before.sampled_at;
        if elapsed >= 0.0 {
            summary.push(format!("两次附读间隔 {elapsed:.1} 秒"));
        } else {
            summary.push("两次附读时间倒退".into());
        }
        explanation = Some(format!(
            "{}\n{}\n心跳状态与年龄是各次判定后的附加读取，不代表判定瞬间。",
            guard_phase_summary("检测前", &round.before),
            guard_phase_summary("检测后", &round.after)
        ));
    }
    if let Some(source) = fields
        .action
        .as_deref()
        .filter(|_| e.category != "guard-diagnostic")
    {
        if matches!(e.category.as_str(), "dns-diagnostic" | "webrtc-diagnostic") {
            let source = match source {
                "netcoffee" => "Net.Coffee",
                "ipleak" => "IPLeak.net",
                "local" => "本机 WebRTC",
                other => other,
            };
            summary.push(format!("来源：{source}"));
        } else {
            let label = match (e.category.as_str(), source) {
                ("guard-stop", "request_post_action") => "退出请求（事后记录）",
                ("guard-stop", "retry_post_action") => "重试退出（事后记录）",
                ("guard-stop", "result_post_action") => "退出结果（事后记录）",
                ("guard-decision", "post_action") => "保护判定（事后记录）",
                ("sampling-state", "transition") => "状态变化",
                ("sampling-state", "summary") => "稳定期摘要",
                _ => source,
            };
            summary.push(format!("操作：{label}"));
        }
    }
    if let Some(status) = fields.status.as_deref() {
        let status = match status {
            "matched" => "本轮结果一致",
            "difference" => "本轮发现差异",
            "incomplete" => "本轮未完成",
            "ok" => "完成",
            "exited" => "已退出",
            "error" => "异常",
            "stopped" => "已停止",
            "unknown" => "未确认",
            "pending_verification" => "待核验",
            "disabled" => "未启用",
            "partial" => "部分完成",
            "sent" => "已发送",
            "accepted" if e.category == "receipt-diagnostic" => "回执已保存（不代表检测通过）",
            "rejected" if e.category == "receipt-diagnostic" => "回执未接受",
            "confirmed" => "已确认退出",
            "risk" => "已确认风险",
            "locked" => "会话已锁定",
            "running" => "运行中",
            "degraded" => "采样异常",
            "empty" => "完整空样本",
            "no_targets" => "无目标",
            "failed" if e.category == "guard-stop" => "退出失败",
            "failed" => "失败",
            other => other,
        };
        summary.push(format!("结果：{status}"));
    }
    if let Some(stage) = fields.stage.as_deref() {
        let stage = match stage {
            "dns" => "DNS 查询",
            "dns_images" => "DNS 权威查询轮次",
            "dns_records" => "DNS 记录读取",
            "http" => "HTTP 参考",
            "geoip" => "地址归属",
            "ice" => "ICE 采集",
            "collector" => "采集组件",
            other => other,
        };
        summary.push(format!("阶段：{stage}"));
    }
    if let Some(code) = fields
        .code
        .as_deref()
        .filter(|s| !matches!(*s, "matched" | "difference" | "none"))
    {
        let reason = match code {
            "timeout" => Some("超时"),
            "initial_audit_pending" => Some("等待首次审计"),
            "context_changed" => Some("网络上下文变化"),
            "component_missing" => Some("检测组件缺失"),
            "invalid_result" => Some("检测结果无效"),
            "page_failed" => Some("检测页面失败"),
            "script_failed" => Some("检测脚本失败"),
            "network_error" => Some("网络请求失败"),
            "incomplete" => Some("结果不完整"),
            "native_listener_worker_failed" => Some("系统监听通道中断"),
            "backend_error" => Some("后台执行异常"),
            "claude_still_running" | "target_still_running" => Some("退出后进程仍在运行"),
            "permission_denied" => Some("退出权限未确认"),
            "component_unavailable" => Some("退出组件不可用"),
            "identity_unconfirmed" => Some("进程身份未确认"),
            "force_requested" => Some("已向身份核验通过的进程发送强制退出请求"),
            "force_report_unavailable" => Some("进程已退出，强制步骤记录不可确认"),
            "vpn_expectation_mismatched" => Some("VPN 节点或模式偏离预期"),
            "vpn_observation_unknown" => Some("VPN 状态未确认或未启用"),
            "vpn_observation_stale" => Some("VPN 采样已过期"),
            "vpn_mode_switching" => Some("VPN 模式切换中"),
            "channel_recovered" => Some("通道核验恢复放行"),
            "managed_vpn_connectivity_failed" => Some("独立内置 VPN 远端连通失败"),
            "managed_vpn_verifying" => Some("正在核验独立内置 VPN 远端连通性"),
            "managed_vpn_node_unselected" => Some("尚未选定独立内置 VPN 节点"),
            _ => None,
        };
        if let Some(reason) = reason {
            summary.push(format!("原因：{reason}（{code}）"));
        } else if e.category == "controlled-exit" {
            summary.push(format!("退出码：{code}"));
        } else if e.category == "sensitive-open-descriptor" {
            summary.push(format!("类型：{code}"));
        } else {
            summary.push(format!("代码：{code}"));
        }
    }
    if let Some(previous) = &fields.previous_state {
        let label = match previous.as_str() { "ok" => "正常", "partial" => "部分完成", "running" => "运行中", "degraded" => "采样异常", "unknown" => "未确认", "safe" => "安全", "risk" => "风险", "locked" => "锁定", "empty" => "完整空样本", "no_targets" => "无目标", "failed" => "失败", "idle" => "待命", "disabled" => "未启用", "missing" => "无会话", "pending" => "建立中", "pending_verification" => "待核验", _ => "其他" };
        summary.push(format!("先前状态：{label}"));
    }
    if let Some(counts) = &fields.process_reason_counts {
        for (reason, count) in counts { if *count > 0 {
            let label = match reason.as_str() { "identity_unavailable" => "进程身份不可读", "inventory_deadline" => "进程枚举超时", "inventory_truncated" => "进程列表截断", "inventory_count_mismatch" => "进程数量不一致", "inventory_partial" => "进程枚举不完整", "bundle_identity_unavailable" => "应用身份不可读", "root_arguments_unavailable" => "入口参数不可读", "cli_alias_snapshot_unstable" => "CLI 别名变化中，待确认", _ => "其他进程原因" };
            summary.push(format!("{label}：{count}"));
        }}
    }
    if let Some(diag) = &fields.sampling_diagnostics {
        summary.push(format!("进程采样：{}，网络采样：{}{}，活动：{}，字节：{}", match diag.process_complete {Some(true)=>"完整",Some(false)=>"不完整",None=>"未知"}, match diag.network_quality {Some(true)=>"完整",Some(false)=>"不完整",None=>"未知"}, match diag.network_reused {Some(true)=>"（复用）",Some(false)=>"（新采样）",None=>""}, diag.activity_state, diag.bytes_state));
        if diag.process_confirmed_exited_count > 0 { summary.push(format!("进程枚举确认退出：{}", diag.process_confirmed_exited_count)); }
        if let Some(code) = &diag.publisher_error_code { summary.push(format!("快照采样错误：{code}")); }
        for (reason,count) in &diag.activity_reasons { if *count > 0 { summary.push(format!("活动采样 {reason}：{count}")); } }
    }
    if let Some(count) = fields.confirmed_exited_count { summary.push(format!("确认退出目标：{count}")); }
    if let Some(counts) = &fields.reason_counts {
        for (reason, count) in counts {
            let label = match reason.as_str() {
                "process_exited" => "进程退出", "identity_changed" => "身份变化", "identity_unavailable" => "进程身份不可读", "missing_target_sample" => "目标缺样", "fd_inventory_unavailable" => "描述符不可读", "socket_deadline" => "采样超时", "socket_info_unavailable" => "套接字不可读", "fd_closed_during_sample" => "采样时句柄关闭", "fd_list_truncated" => "描述符列表截断", "foreign_socket_pid" => "套接字身份不符", "socket_sample_partial" => "采样不完整", _ => "其他原因",
            };
            if *count > 0 { summary.push(format!("{label}：{count}")); }
        }
    }
    if e.category == "guard-decision" {
        for (name, sample) in [("出口采样", fields.egress_sampled_at), ("DNS采样", fields.dns_sampled_at), ("WebRTC采样", fields.webrtc_sampled_at)] {
            summary.push(sample.map(|v| format!("{name}：本事件前 {:.1} 秒", (e.time - v).max(0.0))).unwrap_or_else(|| format!("{name}：未提供")));
        }
    }
    if let Some(pid) = fields.pid {
        summary.push(format!("PID {pid}"));
    }
    if let Some(count) = fields.count {
        if e.category == "guard-stop" {
            summary.push(format!("强制退出请求 {count} 项"));
        } else {
            summary.push(format!("数量 {count}"));
        }
    }
    if let Some(bytes) = fields.bytes_in {
        summary.push(format!("接收 {bytes} B"));
    }
    if let Some(bytes) = fields.bytes_out {
        summary.push(format!("发送 {bytes} B"));
    }
    if let Some(seconds) = fields.elapsed_seconds {
        summary.push(format!("{} {:.1} 秒", if e.category == "sampling-state" && fields.action.as_deref() == Some("summary") { "汇总区间" } else if e.category == "sampling-state" { "先前状态持续" } else { "耗时" }, seconds));
    }
    if let Some(version) = &fields.version {
        summary.push(format!("后台版本 {version}"));
    }
    if let Some(label) = &fields.service_label {
        summary.push(format!("后台任务：{label}"));
    }
    if let Some(operation) = &fields.operation {
        if !matches!(
            e.category.as_str(),
            "dns-diagnostic" | "webrtc-diagnostic" | "guard-diagnostic"
        ) {
            let label = match operation.as_str() { "health" => "总采样", "connection" => "连接采样", "guard_stop" => "保护状态通知", "guard_sampling" => "保护采样通知", "monitor_sampling" => "监控采样通知", "sensitive_file" => "敏感文件通知", _ => operation };
            summary.push(format!("来源：{label}"));
        }
    }
    let mut raw_fields = serde_json::to_value(fields).unwrap_or_default();
    if let Some(identity) = &e.build_identity {
        raw_fields["build_identity"] = json!(identity);
    }
    let raw = serde_json::to_string(&raw_fields).unwrap_or_default();
    let detail = if summary.is_empty() {
        "没有更多摘要，可展开原始记录。".to_string()
    } else {
        summary.join(" · ")
    };
    let id = if e.id.is_empty() {
        format!("{}|{}|{}", e.time, e.category, sha256(raw.as_bytes()))
    } else {
        e.id
    };
    json!({"id":id,"timestamp":format!("{:.0}",e.time),"epoch":e.time,"severity":severity,"category":category,"title":title,"detail":detail,"rawDetail":raw,"explanation":explanation})
}
type EventFileStamp = (u64, u64, i64, i64, i64, i64, u64);

struct CachedFormattedEvents {
    base: std::path::PathBuf,
    events_stamp: Option<EventFileStamp>,
    traffic_stamp: Option<EventFileStamp>,
    rows: Vec<Value>,
}

static LAST_FORMATTED_EVENTS: std::sync::Mutex<Option<CachedFormattedEvents>> =
    std::sync::Mutex::new(None);

fn event_file_stamp(path: &std::path::Path) -> std::result::Result<Option<EventFileStamp>, ()> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 2_000_000 {
                return Err(());
            }
            Ok(Some((
                meta.dev(),
                meta.ino(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
                meta.len(),
            )))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

pub fn events(store: &StateStore) -> Result<Vec<Value>> {
    let base = store.paths.base();
    let events_path = base.join("events.jsonl");
    let traffic_path = base.join("traffic-events.jsonl");
    store.guarded(&events_path)?;
    let stamps = event_file_stamp(&events_path)
        .ok()
        .zip(event_file_stamp(&traffic_path).ok());
    if let Some((ev_stamp, tr_stamp)) = stamps {
        let guard = LAST_FORMATTED_EVENTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref cached) = *guard {
            if cached.base == base
                && cached.events_stamp == ev_stamp
                && cached.traffic_stamp == tr_stamp
            {
                return Ok(cached.rows.clone());
            }
        }
    }
    let rows: Vec<Value> = EventStore::new(store.clone())
        .recent_non_traffic(100)?
        .into_iter()
        .rev()
        .map(present_event)
        .collect();
    if let Some((ev_stamp, tr_stamp)) = stamps {
        let mut guard = LAST_FORMATTED_EVENTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedFormattedEvents {
            base,
            events_stamp: ev_stamp,
            traffic_stamp: tr_stamp,
            rows: rows.clone(),
        });
    }
    Ok(rows)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventHistoryQuery {
    pub filter: String,
    pub query: String,
    pub offset: usize,
}
/// Filter the entire retained history before applying the fixed page size.
pub fn event_history(store: &StateStore, query: &EventHistoryQuery) -> Result<Value> {
    if !matches!(
        query.filter.as_str(),
        "key" | "all" | "attention" | "network" | "process" | "sample"
    ) || query.query.len() > 512
    {
        return Err(CoreError::new("invalid_event_query", "事件筛选条件无效"));
    }
    let history = EventStore::new(store.clone()).history()?;
    let term = query.query.trim().to_lowercase();
    let mut page = Vec::new();
    let mut total = 0usize;
    for e in history.events {
        let sample = matches!(e.category.as_str(), "traffic-counter" | "sampling-state");
        let is_guard_diag = e.category == "guard-diagnostic";
        let value = present_event(e);
        let severity = value["severity"].as_str().unwrap_or("");
        let category = value["category"].as_str().unwrap_or("");
        let routine_heartbeat = is_guard_diag && severity == "info";
        let selected = match query.filter.as_str() {
            "key" => !sample && !routine_heartbeat,
            "all" => true,
            "attention" => matches!(severity, "notice" | "warning" | "error"),
            "network" => category == "network" && !sample,
            "process" => category == "process",
            "sample" => sample,
            _ => false,
        };
        let contains = term.is_empty()
            || ["title", "detail", "rawDetail", "explanation", "timestamp"]
                .iter()
                .any(|key| {
                    value[*key]
                        .as_str()
                        .is_some_and(|s| s.to_lowercase().contains(&term))
                });
        if selected && contains {
            if total >= query.offset && page.len() < 100 {
                page.push(value);
            }
            total += 1;
        }
    }
    let next = query.offset.saturating_add(page.len());
    Ok(
        json!({"status":"ok","events":page,"total":total,"nextOffset":next,"hasMore":next < total,"invalidRecords":history.invalid_records}),
    )
}
pub fn managed_proxy_snapshot(store: &StateStore, observed_at: f64) -> Option<Value> {
    let cfg = crate::config_store::ConfigStore {
        storage: store.clone(),
    }
    .load()
    .ok()?;
    if cfg.effective_vpn_source_mode() != agent_watch_core::vpn_profile::VpnSourceMode::Managed {
        return None;
    }
    let st = crate::managed_vpn::read_runtime_state(store);
    let live_ep = crate::managed_vpn::active_upstream_endpoint(store);
    let running = live_ep.is_some();
    let (node_name, endpoint, _) =
        crate::managed_vpn::managed_tag_projection(&cfg, &st, live_ep.as_deref());
    let listener_path = st
        .kernel_identity
        .as_ref()
        .map(|k| k.executable_path.as_str())
        .unwrap_or("watch-vpn-core");
    let entry_reason = if running {
        "独立内置 VPN 内核已核验（无 TUN · 不影响本机 VPN）".to_string()
    } else {
        st.error_message
            .clone()
            .unwrap_or_else(|| "独立内置 VPN 尚未启动或尚未选定节点".into())
    };
    Some(json!({
        "backendVersion": VERSION,
        "monitoredApps": MONITORED,
        "observedAt": observed_at,
        "entryState": if running { "verified" } else { "unconfirmed" },
        "entryReason": entry_reason,
        "entrySource": "managed-vpn",
        "endpoint": endpoint,
        "listenerPID": st.pid,
        "listenerPath": listener_path,
        "listenerStarted": Value::Null,
        "apiState": if running { "available" } else { "unavailable" },
        "apiReason": if running { "" } else { "独立内置隧道未就绪" },
        "mode": "global",
        "coversProxy": running,
        "expectedGroup": "独立内置 VPN",
        "expectedNode": node_name,
        "selectedNode": node_name,
        "globalNode": node_name,
        "pinned": true,
        "selectionChanged": false,
        "flows": [],
        "connectionObservation": {
            "schema": 1,
            "roundID": "managed-vpn",
            "observedAt": observed_at,
            "collectorState": "no_targets",
            "targetCount": 0,
            "parsedCount": 0,
            "acceptedCount": 0,
            "correlatedCount": 0,
            "unconfirmedCount": 0,
            "confirmedExitedCount": 0,
            "processConfirmedExitedCount": 0,
            "processReasonCounts": {},
            "dropped": {},
            "detail": "独立内置 VPN 经受控沙盒网关直接承载，不依赖外部 TAG 连接表",
            "uiFilteredCount": 0,
            "uiDropped": {}
        }
    }))
}

pub fn assemble(
    store: &StateStore,
    round: &ProcessRound,
    tag: &Value,
    producer: &Identity,
    mode: &str,
    quality: bool,
    at: f64,
) -> Value {
    let mut snapshot = assemble_with_active(store, round, tag, producer, mode, quality, at, &[]);
    load_channel_events(store, &mut snapshot, false);
    snapshot
}

pub(crate) fn assemble_with_active(
    store: &StateStore, round: &ProcessRound, tag: &Value, producer: &Identity,
    mode: &str, quality: bool, at: f64, active: &[u32],
) -> Value {
    let agent = store
        .paths
        .home
        .join("Library/LaunchAgents/io.local.watchpanel.agent.plist");
    let installed = store.paths.watch().join("runtime/watch-engine").is_file() && agent.is_file();
    let (events, event_error) = match events(store) { Ok(events) => (events, None), Err(_) => (Vec::new(), Some("事件日志不可读取")) };
    let mut channel_supervision = crate::channel_history::runtime_frame(store);
    let mut rows = process_rows(round, active);
    let policy_cache = std::cell::OnceCell::new();
    for (row, target) in rows.iter_mut().zip(&round.targets) {
        row["protection"] = crate::channel_policy_status::process_protection_in_snapshot(
            store,
            &channel_supervision,
            &target.identity,
            target.kind,
            at,
            &policy_cache,
        );
    }
    let (channel_events, vpn_supervision) = channel_supervision
        .as_object_mut()
        .map(|frame| {
            (
                frame.remove("events"),
                frame.remove("vpn_supervision").unwrap_or(Value::Null),
            )
        })
        .unwrap_or((None, Value::Null));
    let has_separate_history = channel_supervision.get("event_history").is_some();
    let proxy_value = managed_proxy_snapshot(store, at).or_else(|| proxy(tag));
    let mut map = serde_json::Map::with_capacity(20);
    map.insert("capturedAt".into(), json!(at));
    map.insert(
        "health".into(),
        json!({
            "state": if quality { "running" } else { "degraded" },
            "mode": mode,
            "pid": producer.pid,
            "heartbeatAge": 0.0,
            "started": producer.start_stamp,
            "detail": if quality { "后台进程存活，采样心跳正常" } else { "部分监控采样需要检查" },
            "alerts": "开启"
        }),
    );
    map.insert("installed".into(), Value::Bool(installed));
    map.insert("autoStart".into(), Value::Bool(false));
    map.insert("keepAlive".into(), Value::Bool(false));
    map.insert(
        "hasBaseline".into(),
        Value::Bool(has_session_reference(store, at)),
    );
    map.insert("stderrBytes".into(), json!(0));
    map.insert("processes".into(), Value::Array(rows));
    map.insert(
        "targetDiscovery".into(),
        round.discovery.clone().unwrap_or(Value::Null),
    );
    map.insert("events".into(), Value::Array(events));
    map.insert("eventError".into(), json!(event_error));
    map.insert("proxy".into(), proxy_value.unwrap_or(Value::Null));
    map.insert("proxyError".into(), Value::Null);
    map.insert("channelSupervision".into(), channel_supervision);
    map.insert("vpnSupervision".into(), vpn_supervision);
    let catalog = agent_watch_core::microkernel_catalog::CatalogRegistry::production();
    map.insert("catalogRevision".into(), json!(catalog.catalog_revision()));
    map.insert(
        "agents".into(),
        build_dynamic_agents_snapshot(
            store,
            catalog,
            map.get("processes").and_then(Value::as_array),
            &map["channelSupervision"],
        ),
    );
    map.insert("backendVersion".into(), json!(VERSION));
    map.insert("monitoredApps".into(), json!(MONITORED));
    map.insert(
        "logPath".into(),
        json!(store.paths.base().join("events.jsonl")),
    );
    if !has_separate_history {
        map.insert(
            "channelEvents".into(),
            channel_events.unwrap_or_else(|| Value::Array(Vec::new())),
        );
    }
    Value::Object(map)
}

fn load_channel_events(store: &StateStore, snapshot: &mut Value, allow_live_fallback: bool) {
    if snapshot["channelSupervision"].get("event_history").is_some() {
        let loaded = crate::channel_history::events(store, &snapshot["channelSupervision"], true)
            .or_else(|err| {
                if allow_live_fallback {
                    crate::channel_history::events(store, &snapshot["channelSupervision"], false)
                } else {
                    Err(err)
                }
            });
        match loaded {
            Ok(events) => snapshot["channelEvents"] = events,
            Err(error) => {
                snapshot["channelEvents"] = json!([]);
                snapshot["channelEventsError"] = json!(error.code);
            }
        }
    }
}
/// Applies independently verified LaunchAgent registration facts without changing
/// the legacy monitor snapshot shape or its sampling-health interpretation.
pub fn with_registration(mut snapshot: Value, registration: &Value) -> Value {
    for key in ["installed", "autoStart", "keepAlive"] {
        snapshot[key] = json!(registration[key] == true);
    }
    snapshot
}
pub fn empty(store: &StateStore, at: f64, detail: &str) -> Value {
    let (events, event_error) = match events(store) { Ok(events) => (events, None), Err(_) => (Vec::new(), Some("事件日志不可读取")) };
    let catalog = agent_watch_core::microkernel_catalog::CatalogRegistry::production();
    json!({"capturedAt":at,"catalogRevision":catalog.catalog_revision(),"agents":build_dynamic_agents_snapshot(store,catalog,None,&Value::Null),"health":{"state":"unavailable","mode":"UNKNOWN","pid":Value::Null,"heartbeatAge":Value::Null,"started":"","detail":detail,"alerts":"未知"},
    "installed":store.paths.watch().join("runtime/watch-engine").is_file(),"autoStart":false,"keepAlive":false,"hasBaseline":has_session_reference(store,at),"stderrBytes":0,"processes":[],"events":events,"eventError":event_error,"proxy":Value::Null,"proxyError":detail,"backendVersion":Value::Null,"monitoredApps":[],"logPath":store.paths.base().join("events.jsonl")})
}

pub fn build_dynamic_agents_snapshot(
    store: &StateStore,
    catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
    processes: Option<&Vec<Value>>,
    channel_supervision: &Value,
) -> Value {
    use agent_watch_core::{
        agent_registry::{AgentClientManifest, ClientRole},
        processes::{Kind as ProcessKind, ProcessRole},
    };

    let client_matches_process_row =
        |agent: &agent_watch_core::agent_registry::AgentManifest,
         client: &AgentClientManifest,
         row: &Value|
         -> bool {
            if client.role == ClientRole::Web {
                return false;
            }
            if let Some(row_aid) = row
                .get("agentId")
                .or_else(|| row.get("agent_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let belongs = agent.id.eq_ignore_ascii_case(row_aid)
                    || agent
                        .aliases
                        .iter()
                        .any(|al| al.eq_ignore_ascii_case(row_aid));
                if !belongs {
                    return false;
                }
            }
            if let Some(cid) = row
                .get("clientId")
                .or_else(|| row.get("client_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if cid != client.client_id {
                    return false;
                }
                if row
                    .get("agentId")
                    .or_else(|| row.get("agent_id"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    return true;
                }
                // Without explicit `agentId`, a generic `clientId` (`"cli"`, `"desktop"`) must also
                // match the agent's verified `ProcessKind`, `bundleId`, or `cli_name` so cross-product
                // `"cli"` / `"desktop"` rows never bleed into another agent column (R70)!
            }
            if let Ok(proc_kind) = serde_json::from_value::<ProcessKind>(row["kind"].clone()) {
                if let Some(client_provider) = client.provider {
                    let role_matches = match client.role {
                        ClientRole::Cli => proc_kind.role() == ProcessRole::Cli,
                        ClientRole::Desktop | ClientRole::Ide => {
                            proc_kind.role() != ProcessRole::Cli
                        }
                        ClientRole::Web => false,
                    };
                    if proc_kind.provider() != client_provider || !role_matches {
                        return false;
                    }
                    if let Some(lt) = client.launch_target {
                        let expected_bundle = match lt {
                            agent_watch_core::processes::LaunchTarget::ChatgptDesktop => {
                                matches!(proc_kind, ProcessKind::ChatgptMain | ProcessKind::ChatgptHelper)
                            }
                            agent_watch_core::processes::LaunchTarget::CodexDesktop => {
                                matches!(proc_kind, ProcessKind::CodexMain | ProcessKind::CodexHelper)
                            }
                            agent_watch_core::processes::LaunchTarget::AntigravityDesktop => {
                                matches!(
                                    proc_kind,
                                    ProcessKind::AntigravityMain | ProcessKind::AntigravityHelper
                                )
                            }
                            agent_watch_core::processes::LaunchTarget::AntigravityIde => {
                                matches!(
                                    proc_kind,
                                    ProcessKind::AntigravityIdeMain
                                        | ProcessKind::AntigravityIdeHelper
                                )
                            }
                            _ => true,
                        };
                        return expected_bundle;
                    }
                    return true;
                }
            }
            if let Some(bundle_id) = client.bundle_id.filter(|s| !s.is_empty()) {
                if let Some(row_bid) = row
                    .get("bundleId")
                    .or_else(|| row.get("bundle_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return row_bid == bundle_id;
                }
            }
            let exe = row
                .get("executable")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !exe.is_empty() {
                if let Some(cli_name) = client.cli_name.filter(|s| !s.is_empty()) {
                    if client.role == ClientRole::Cli {
                        let fname = std::path::Path::new(exe)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("");
                        if fname == cli_name {
                            return true;
                        }
                    }
                }
            }
            false
        };

    let mut agents_map = serde_json::Map::new();
    for agent in catalog.agents() {
        let mut clients_map = serde_json::Map::new();
        for client in agent.clients {
            let mut pids = Vec::new();
            if let Some(proc_rows) = processes {
                for row in proc_rows {
                    if client_matches_process_row(agent, client, row) {
                        if let Some(pid) = row.get("pid").and_then(Value::as_u64) {
                            if !pids.contains(&pid) {
                                pids.push(pid);
                            }
                        }
                    }
                }
            }
            clients_map.insert(
                client.client_id.to_owned(),
                json!({
                    "client_id": client.client_id,
                    "role": client.role.as_str(),
                    "role_label": client.role_label,
                    "launch_target": client.launch_target.map(|t| t.as_str()),
                    "running_pids": pids,
                    "running": !pids.is_empty(),
                }),
            );
        }
        let idx_opt = if agent.supports_accounts() {
            crate::account_engine::UnifiedSlotEngine::load_index_v2_in(store, catalog, agent.id).ok()
        } else {
            None
        };
        let fam_sup = channel_supervision
            .get("families")
            .and_then(|f| f.get(agent.policy_family_id()))
            .cloned()
            .unwrap_or(Value::Null);
        agents_map.insert(
            agent.id.to_owned(),
            json!({
                "agent_id": agent.id,
                "display_name": agent.display_name,
                "supports_accounts": agent.supports_accounts(),
                "selected_slot": idx_opt.as_ref().and_then(|i| i.selected_slot.clone()),
                "index_revision": idx_opt.as_ref().map(|i| i.revision),
                "supervision": fam_sup,
                "clients": Value::Object(clients_map),
            }),
        );
    }
    Value::Object(agents_map)
}
fn has_session_reference(store: &StateStore, at: f64) -> bool {
    crate::session_store::SessionStore::new(store.clone())
        .load(at)
        .ok()
        .flatten()
        .is_some()
}
pub fn published_path(store: &StateStore) -> std::path::PathBuf {
    store.paths.watch().join("state/runtime-snapshot.json")
}
const SNAPSHOT_HEARTBEAT_WRITE_INTERVAL: Duration = Duration::from_secs(12);

struct LastPublishedSnapshot {
    path: std::path::PathBuf,
    producer: Identity,
    content_digest: [u8; 32],
    captured_at: f64,
    written_at: std::time::Instant,
}

static LAST_PUBLISHED_SNAPSHOT: std::sync::Mutex<Option<LastPublishedSnapshot>> =
    std::sync::Mutex::new(None);

fn hash_snapshot_content(hasher: &mut sha2::Sha256, value: &Value, parent: Option<&str>) {
    use sha2::Digest;
    match value {
        Value::Null => hasher.update([0u8]),
        Value::Bool(b) => hasher.update([1u8, u8::from(*b)]),
        Value::Number(n) => {
            hasher.update([2u8]);
            hasher.update(n.to_string().as_bytes());
            hasher.update([0u8]);
        }
        Value::String(s) => {
            hasher.update([3u8]);
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::Array(items) => {
            hasher.update([4u8]);
            hasher.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_snapshot_content(hasher, item, None);
            }
        }
        Value::Object(map) => {
            hasher.update([5u8]);
            let has_separate_history = parent.is_none()
                && map
                    .get("channelSupervision")
                    .and_then(|v| v.get("event_history"))
                    .is_some();
            for (k, v) in map {
                let skip = match (parent, k.as_str()) {
                    (None, "capturedAt") => true,
                    (None, "channelEvents") if has_separate_history => true,
                    (Some("health"), "heartbeatAge") => true,
                    (Some("channelSupervision"), "captured_at") => true,
                    (Some("vpnSupervision"), "captured_at") => true,
                    (Some("proxy"), "observedAt") => true,
                    (Some("connectionObservation"), "observedAt" | "roundID") => true,
                    (Some("activity"), "observed_at") => true,
                    (
                        Some("samplingDiagnostics"),
                        "process_sampled_at"
                            | "network_sampled_at"
                            | "network_round_id"
                            | "network_reused"
                            | "activity_sampled_at",
                    ) => true,
                    (
                        Some("observation"),
                        "observed_at" | "sample_started_at" | "valid_until" | "sample_seq",
                    ) => true,
                    _ => false,
                };
                if skip {
                    continue;
                }
                hasher.update((k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                let child_parent = match (parent, k.as_str()) {
                    (
                        None,
                        "health"
                            | "channelSupervision"
                            | "vpnSupervision"
                            | "proxy"
                            | "activity"
                            | "samplingDiagnostics",
                    ) => Some(k.as_str()),
                    (Some("proxy"), "connectionObservation") => Some("connectionObservation"),
                    (Some("vpnSupervision" | "channelSupervision"), "observation") => {
                        Some("observation")
                    }
                    _ => None,
                };
                hash_snapshot_content(hasher, v, child_parent);
            }
            hasher.update([6u8]);
        }
    }
}

fn snapshot_content_digest(snapshot: &Value) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hash_snapshot_content(&mut hasher, snapshot, None);
    hasher.finalize().into()
}

pub fn publish(store: &StateStore, snapshot: &Value, producer: &Identity) -> Result<()> {
    #[derive(serde::Serialize)]
    struct PublishedFrameRef<'a> {
        schema: u8,
        producer: &'a Identity,
        snapshot: &'a Value,
    }

    let path = published_path(store);
    let captured_at = snapshot["capturedAt"].as_f64();
    let content_digest = snapshot_content_digest(snapshot);
    {
        let cache = LAST_PUBLISHED_SNAPSHOT
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let (Some(prev), Some(cur_at)) = (cache.as_ref(), captured_at) {
            if prev.path == path
                && &prev.producer == producer
                && prev.content_digest == content_digest
                && cur_at.is_finite()
                && prev.captured_at.is_finite()
                && cur_at >= prev.captured_at
                && (cur_at - prev.captured_at) < SNAPSHOT_HEARTBEAT_WRITE_INTERVAL.as_secs_f64()
                && prev.written_at.elapsed() < SNAPSHOT_HEARTBEAT_WRITE_INTERVAL
                && path.is_file()
            {
                return Ok(());
            }
        }
    }

    let written = if snapshot["channelSupervision"].get("event_history").is_some()
        && snapshot.get("channelEvents").is_some()
    {
        if let Some(obj) = snapshot.as_object() {
            let mut trimmed = serde_json::Map::with_capacity(obj.len());
            for (k, v) in obj {
                if k != "channelEvents" {
                    trimmed.insert(k.clone(), v.clone());
                }
            }
            let trimmed_val = Value::Object(trimmed);
            let mut data = serde_json::to_vec(&PublishedFrameRef {
                schema: 1,
                producer,
                snapshot: &trimmed_val,
            })
            .map_err(|_| CoreError::new("invalid_state", "状态无法序列化"))?;
            data.push(b'\n');
            store.atomic_ephemeral_bytes(&path, &data, 0o600)
        } else {
            let mut data = serde_json::to_vec(&PublishedFrameRef {
                schema: 1,
                producer,
                snapshot,
            })
            .map_err(|_| CoreError::new("invalid_state", "状态无法序列化"))?;
            data.push(b'\n');
            store.atomic_ephemeral_bytes(&path, &data, 0o600)
        }
    } else {
        let mut data = serde_json::to_vec(&PublishedFrameRef {
            schema: 1,
            producer,
            snapshot,
        })
        .map_err(|_| CoreError::new("invalid_state", "状态无法序列化"))?;
        data.push(b'\n');
        store.atomic_ephemeral_bytes(&path, &data, 0o600)
    };
    written?;
    if let Some(cur_at) = captured_at.filter(|v| v.is_finite()) {
        let mut cache = LAST_PUBLISHED_SNAPSHOT
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *cache = Some(LastPublishedSnapshot {
            path,
            producer: producer.clone(),
            content_digest,
            captured_at: cur_at,
            written_at: std::time::Instant::now(),
        });
    }
    Ok(())
}
pub fn read<R: ReadRunner>(store: &StateStore, runner: &R, include_channel_events: bool) -> Result<Value> {
    let (mut result, merged_live) = read_verified_snapshot(store, runner)?;
    if include_channel_events {
        load_channel_events(store, &mut result, merged_live);
        if result["channelSupervision"]["event_history"] == "separate" && result.get("channelEventsError").is_some() {
            // Multiple publications may retire this reader's window during its
            // live identity checks. Reopen and verify the replacement once.
            let (mut latest, latest_merged) = read_verified_snapshot(store, runner)?;
            if latest["channelSupervision"]["snapshot_seq"] != result["channelSupervision"]["snapshot_seq"]
                || latest["channelSupervision"]["producer_boot_id"] != result["channelSupervision"]["producer_boot_id"] {
                load_channel_events(store, &mut latest, latest_merged);
                return Ok(latest);
            }
        }
    } else if let Some(object) = result.as_object_mut() {
        object.remove("channelEvents");
    }
    Ok(result)
}

fn merge_live_channel_supervision(
    store: &StateStore,
    producer: &Identity,
    at: f64,
    result: &mut Value,
) -> bool {
    let mut live_frame = crate::channel_policy_status::read_frame(store);
    let live_id = &live_frame["producer_identity"];
    let same_daemon = live_id["pid"].as_u64() == Some(u64::from(producer.pid))
        && live_id["uid"].as_u64() == Some(u64::from(producer.uid))
        && live_id["start_seconds"].as_u64() == Some(producer.start_seconds)
        && live_id["start_microseconds"].as_u64() == Some(u64::from(producer.start_microseconds))
        && live_id["executable_path"].as_str() == Some(producer.executable.as_str());
    if !same_daemon || !crate::channel_policy_status::producer_is_current(&live_frame) {
        return false;
    }
    let Some(live_at) = live_frame["captured_at"]
        .as_f64()
        .filter(|v| v.is_finite() && (0.0..=30.0).contains(&(at - *v)))
    else {
        return false;
    };
    let snap_sup = &result["channelSupervision"];
    let snap_boot = snap_sup["producer_boot_id"].as_str().unwrap_or("");
    let live_boot = live_frame["producer_boot_id"].as_str().unwrap_or("");
    let snap_seq = snap_sup["snapshot_seq"].as_u64().unwrap_or(0);
    let live_seq = live_frame["snapshot_seq"].as_u64().unwrap_or(0);
    let snap_at = snap_sup["captured_at"].as_f64().unwrap_or(0.0);
    let live_egress_changed = live_frame.get("live_egress") != snap_sup.get("live_egress")
        && live_frame.get("live_egress").is_some_and(Value::is_object);
    let fresher = !snap_sup.is_object()
        || live_boot != snap_boot
        || live_seq > snap_seq
        || (live_seq == snap_seq && (live_at > snap_at || live_egress_changed));
    if !fresher {
        return false;
    }
    let (channel_events, vpn_supervision) = live_frame
        .as_object_mut()
        .map(|frame| {
            (
                frame.remove("events"),
                frame.remove("vpn_supervision").unwrap_or(Value::Null),
            )
        })
        .unwrap_or((None, Value::Null));
    let has_separate_history = live_frame.get("event_history").is_some();
    result["channelSupervision"] = live_frame;
    result["vpnSupervision"] = vpn_supervision;
    if !has_separate_history {
        result["channelEvents"] = channel_events.unwrap_or_else(|| json!([]));
    } else if let Some(object) = result.as_object_mut() {
        object.remove("channelEvents");
    }
    true
}

struct CachedVerifiedProducer {
    watch_dir: std::path::PathBuf,
    uid: u32,
    worker: Identity,
    supervisor: Option<Identity>,
    verified_at: std::time::Instant,
}

static VERIFIED_LIVE_PRODUCER: std::sync::Mutex<Option<CachedVerifiedProducer>> =
    std::sync::Mutex::new(None);

fn read_verified_snapshot<R: ReadRunner>(store: &StateStore, runner: &R) -> Result<(Value, bool)> {
    let at = native::now();
    let Some(bytes) = store.read_bytes(&published_path(store), 8 * 1024 * 1024)? else {
        return Ok((empty(store, at, "后台尚未提供Rust采样快照"), false));
    };
    let mut raw = strict_json(&bytes)?;
    let schema_ok = matches!(raw["schema"].as_u64(), Some(1 | 2));
    let producer: Identity = serde_json::from_value(raw["producer"].take())
        .map_err(|_| CoreError::new("invalid_snapshot_producer", "快照生产者身份无效"))?;
    let snapshot = &raw["snapshot"];
    if !schema_ok
        || !producer.valid()
        || !snapshot["capturedAt"]
            .as_f64()
            .is_some_and(|v| v.is_finite() && (0.0..=30.0).contains(&(at - v)))
    {
        return Ok((empty(store, at, "后台快照已过期或字段无效"), false));
    }
    if runner.is_live_system_runner() {
        if agent_watch_system::effective_uid() != producer.uid {
            return Ok((empty(store, at, "后台快照不属于当前用户"), false));
        }
        if !runner
            .process_identity(producer.pid)
            .is_some_and(|p| p.same_process(&producer))
        {
            return Ok((empty(store, at, "后台进程启动身份未通过核对"), false));
        }
        let watch_dir = store.paths.watch();
        let cached_ok = {
            let guard = VERIFIED_LIVE_PRODUCER
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.as_ref().is_some_and(|c| {
                c.watch_dir == watch_dir
                    && c.uid == producer.uid
                    && c.worker.same_process(&producer)
                    && c.verified_at.elapsed() < Duration::from_secs(15)
                    && c.supervisor.as_ref().is_none_or(|sup| {
                        runner
                            .process_identity(sup.pid)
                            .is_some_and(|live| live.same_process(sup))
                    })
            })
        };
        if !cached_ok {
            if let Some(supervisor) =
                crate::native_listener::fast_verify_live_registered_worker(store, &producer)
            {
                let mut guard = VERIFIED_LIVE_PRODUCER
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = Some(CachedVerifiedProducer {
                    watch_dir,
                    uid: producer.uid,
                    worker: producer.clone(),
                    supervisor: Some(supervisor),
                    verified_at: std::time::Instant::now(),
                });
            } else {
                let job = runner.run(
                    ReadCommand::LaunchctlGuiAgent { uid: producer.uid },
                    &[],
                    Duration::from_secs(3),
                    256 * 1024,
                )?;
                let direct_job = job.status == 0
                    && crate::commands::loaded_agent_identity(job.text()?)
                        == Some(("running", producer.pid));
                if !direct_job
                    && !crate::native_listener::registered_worker(store, runner, producer.pid)
                {
                    return Ok((empty(store, at, "后台任务与快照生产者不一致"), false));
                }
                let mut guard = VERIFIED_LIVE_PRODUCER
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = Some(CachedVerifiedProducer {
                    watch_dir,
                    uid: producer.uid,
                    worker: producer.clone(),
                    supervisor: None,
                    verified_at: std::time::Instant::now(),
                });
            }
        }
    } else {
        let env = Observer { runner }.environment()?;
        if env["uid"] != producer.uid {
            return Ok((empty(store, at, "后台快照不属于当前用户"), false));
        }
        let job = runner.run(
            ReadCommand::LaunchctlGuiAgent { uid: producer.uid },
            &[],
            Duration::from_secs(3),
            256 * 1024,
        )?;
        let direct_job = job.status == 0
            && crate::commands::loaded_agent_identity(job.text()?) == Some(("running", producer.pid));
        if !direct_job && !crate::native_listener::registered_worker(store, runner, producer.pid) {
            return Ok((empty(store, at, "后台任务与快照生产者不一致"), false));
        }
        let current =
            Observer { runner }.identities(std::slice::from_ref(&producer), "snapshot-producer")?;
        if !current
            .get(&producer.pid)
            .is_some_and(|p| p.same_process(&producer))
        {
            return Ok((empty(store, at, "后台进程启动身份未通过核对"), false));
        }
    }
    let age = at - snapshot["capturedAt"].as_f64().unwrap();
    let mut result = raw["snapshot"].take();
    result["health"]["heartbeatAge"] = json!(age);
    let merged_live = merge_live_channel_supervision(store, &producer, at, &mut result);
    if let Some(managed_proxy) = managed_proxy_snapshot(store, at) {
        let live_obs = managed_proxy["observedAt"].as_f64().unwrap_or(0.0);
        let snap_obs = result["proxy"]["observedAt"].as_f64().unwrap_or(0.0);
        if result["proxy"]["entrySource"] != "managed-vpn" || live_obs > snap_obs {
            result["proxy"] = managed_proxy;
        }
    }
    Ok((result, merged_live))
}

#[cfg(test)]
mod guard_history_presentation_tests {
    use super::*;
    #[test]
    fn family_and_pending_verification_are_visible_in_history() {
        let event: Event = serde_json::from_value(json!({
            "id":"fixture", "time":1000.0, "category":"guard-decision",
            "family":"openai", "status":"pending_verification", "previous_state":"pending_verification",
            "code":"initial_audit_pending", "action":"post_action"
        })).unwrap();
        let rendered = present_event(event);
        let detail = rendered["detail"].as_str().unwrap();
        assert!(detail.contains("应用：ChatGPT / Codex"));
        assert!(detail.contains("结果：待核验"));
        assert!(detail.contains("先前状态：待核验"));
        assert!(detail.contains("等待首次审计"));
        assert_eq!(rendered["severity"], "info");
    }

    #[test]
    fn present_proxy_preserves_flow_kind_and_controlled_gateway_path() {
        let raw = json!({
            "schema": 1,
            "observed_epoch": 1000.0,
            "entry": {"state": "verified", "endpoint": "http://127.0.0.1:7890", "owners": []},
            "api": {"state": "available", "covers_7890": true, "mode": "rule"},
            "flows": [{
                "pid": 44,
                "protocol": "tcp",
                "local": ["127.0.0.1", 50213],
                "peer": ["127.0.0.1", 1023],
                "host": "chatgpt.com",
                "path": "controlled_gateway",
                "flow_kind": "core_platform",
                "association": "correlated",
                "policy": "match",
                "chains": ["JP11", "海外AI"],
                "connection_id": "conn-1",
                "destination_ip": "104.18.32.47",
                "destination_port": 443,
                "destination_country": "US"
            }],
            "connection_observation": {"schema": 1, "round_id": "r1", "observed_at": 1000.0, "collector_state": "ok"}
        });
        let presented = proxy(&raw).expect("presented proxy");
        let flow = &presented["flows"][0];
        assert_eq!(flow["path"], "controlled_gateway");
        assert_eq!(flow["flow_kind"], "core_platform");
        assert_eq!(flow["association"], "correlated");
        assert_eq!(flow["chains"], json!(["海外AI", "JP11"]));
    }

    #[test]
    fn managed_proxy_snapshot_projects_tunnel_state_and_returns_none_in_external_mode() {
        let root = std::env::temp_dir().join(format!("cw-snap-managed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(crate::storage::Paths::new(&root).unwrap());
        store.initialize().unwrap();

        // External mode (default) returns None so existing TAG snapshot behavior is untouched.
        assert!(managed_proxy_snapshot(&store, 1000.0).is_none());

        // Managed mode projects an explicit proxy snapshot even when no host VPN is installed.
        let cfg_store = crate::config_store::ConfigStore {
            storage: store.clone(),
        };
        cfg_store
            .set_vpn_source_mode(agent_watch_core::vpn_profile::VpnSourceMode::Managed)
            .unwrap();
        crate::managed_vpn::write_runtime_state(
            &store,
            &crate::managed_vpn::ManagedVpnRuntimeState {
                schema: 1,
                mode: "managed".into(),
                state: "inactive".into(),
                node_name: Some("UK Synthetic".into()),
                updated_at: 1000.0,
                ..Default::default()
            },
        );
        let projected = managed_proxy_snapshot(&store, 1000.0).expect("managed proxy snapshot");
        assert_eq!(projected["entrySource"], "managed-vpn");
        assert_eq!(projected["selectedNode"], "UK Synthetic");
        assert_eq!(projected["mode"], "global");
        assert_eq!(projected["pinned"], true);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn read_merges_fresher_same_process_channel_supervision_and_live_egress() {
        let root = std::env::temp_dir().join(format!("cw-snap-live-egress-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(crate::storage::Paths::new(&root).unwrap());
        store.initialize().unwrap();

        let kern = agent_watch_system::inspect_process_identity(std::process::id())
            .expect("self kernel identity");
        let self_id = Identity {
            pid: kern.pid,
            parent: 1,
            uid: kern.uid,
            executable: kern.executable_path.clone(),
            start_seconds: kern.start_seconds,
            start_microseconds: kern.start_microseconds,
            start_stamp: format!("{}.{}", kern.start_seconds, kern.start_microseconds),
        };
        let at = native::now();
        let initial = json!({
            "capturedAt": at,
            "health": {"state": "running", "pid": self_id.pid, "started": self_id.start_stamp},
            "channelSupervision": {
                "producer_boot_id": "boot-a",
                "snapshot_seq": 1,
                "captured_at": at - 1.0,
                "saved_policy_version": {"policy_digest": "p1", "guard_policy_digest": "g1"},
                "families": {}
            },
            "vpnSupervision": Value::Null
        });
        publish(&store, &initial, &self_id).unwrap();

        let live_frame = json!({
            "schema": 1,
            "producer_boot_id": "boot-a",
            "producer_identity": {
                "pid": kern.pid,
                "uid": kern.uid,
                "start_seconds": kern.start_seconds,
                "start_microseconds": kern.start_microseconds,
                "executable_path": kern.executable_path,
                "audit_token": kern.audit_token
            },
            "snapshot_seq": 2,
            "captured_at": at,
            "saved_policy_version": {"policy_digest": "p1", "guard_policy_digest": "g1"},
            "families": {},
            "vpn_supervision": {"captured_at": at, "network_backend": "tag"},
            "live_egress": {
                "ip": "106.178.135.200",
                "country": "JP",
                "city": "Tokyo",
                "asn": "AS2516 KDDI",
                "is_hosting": false,
                "observed_at": at,
                "vpn_mode": "rule",
                "selected_node": "日本家宽 11",
                "proxy_chain": ["海外AI", "日本家宽 11"],
                "context_id": "ctx-live-1",
                "vpn_epoch_id": "epoch-2"
            }
        });
        store
            .atomic_json(
                &store.paths.watch().join(crate::channel_policy_status::FRAME_PATH),
                &live_frame,
            )
            .unwrap();

        let mut merged = initial.clone();
        assert!(merge_live_channel_supervision(&store, &self_id, at, &mut merged));
        assert_eq!(merged["channelSupervision"]["snapshot_seq"], 2);
        assert_eq!(merged["channelSupervision"]["live_egress"]["ip"], "106.178.135.200");
        assert_eq!(merged["channelSupervision"]["live_egress"]["city"], "Tokyo");
        assert_eq!(
            merged["channelSupervision"]["live_egress"]["proxy_chain"],
            json!(["海外AI", "日本家宽 11"])
        );
        assert_eq!(merged["vpnSupervision"]["network_backend"], "tag");
        assert!(merged["channelSupervision"].get("vpn_supervision").is_none());

        let mut wrong_producer = self_id.clone();
        wrong_producer.pid = self_id.pid.saturating_add(99_999);
        let mut untouched = initial.clone();
        assert!(!merge_live_channel_supervision(
            &store,
            &wrong_producer,
            at,
            &mut untouched
        ));
        assert_eq!(untouched["channelSupervision"]["snapshot_seq"], 1);
        assert!(untouched["channelSupervision"].get("live_egress").is_none());

        std::fs::remove_dir_all(root).unwrap();
    }
}

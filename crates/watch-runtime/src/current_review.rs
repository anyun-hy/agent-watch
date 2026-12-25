//! Read-only current-state health & incident review (`current-review`).
//!
//! Aggregates live network/egress state, runtime environment & Seatbelt isolation,
//! multi-product slot & device fingerprint audits, current-cycle Watch events, and
//! only the latest active local client log tail (never scanning 14-day history,
//! never reading chat bodies, never touching macOS TCC-protected folders, and never
//! triggering process termination or Keychain prompts).

use crate::{
    accounts::{self, antigravity, chatgpt_bundle},
    channel_policy_status,
    config_store::ConfigStore,
    events::EventStore,
    managed_vpn, native,
    receipt_store::ReceiptStore,
    storage::{sha256, StateStore},
    target_discovery,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

const MAX_LOG_TAIL_BYTES: usize = 128 * 1024;
const ACTIVE_LOG_WINDOW_SECS: f64 = 24.0 * 3600.0;
const RECENT_EVENT_WINDOW_SECS: f64 = 24.0 * 3600.0;
const MAX_RESET_SNAPSHOTS: usize = 16;
const RESET_SNAPSHOT_RETENTION_SECS: f64 = 30.0 * 24.0 * 3600.0;
const RESET_SNAPSHOTS_FILE: &str = "reset-egress-snapshots.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct ResetEgressSnapshot {
    product: String,
    slot: String,
    ip_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    recorded_at: f64,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct ReviewFinding {
    id: String,
    category: &'static str,
    severity: &'static str, // "high" | "medium" | "ok"
    title: String,
    summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_redacted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_plain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<String>,
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

fn mask_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.*.*", o[0], o[1])
            }
            std::net::IpAddr::V6(v6) => {
                let segs = v6.segments();
                format!("{:x}:{:x}::*", segs[0], segs[1])
            }
        }
    } else {
        "[已脱敏]".into()
    }
}

fn mask_email(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return trimmed.to_owned();
    };
    let head: String = local.chars().take(2).collect();
    format!("{head}***@{domain}")
}

fn redact_path(home: &Path, raw: &str) -> String {
    let home_str = home.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(home_str.as_ref()) {
        format!("~{rest}")
    } else {
        raw.to_owned()
    }
}

fn latest_egress_from_disk(store: &StateStore) -> (Option<String>, Option<String>, Option<f64>) {
    let det = store
        .read_json(&store.paths.base().join("last-environment-detection.json"), Value::Null)
        .unwrap_or(Value::Null);
    let audit = store
        .read_json(&store.paths.base().join("last-audit.json"), Value::Null)
        .unwrap_or(Value::Null);

    for doc in [&det, &audit] {
        let ip = doc
            .pointer("/egress_reference/ip")
            .and_then(Value::as_str)
            .and_then(|s| agent_watch_core::network::public_unicast(s.trim()));
        if let Some(ip) = ip {
            let country = doc
                .pointer("/egress_reference/country")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty());
            let observed = doc
                .pointer("/egress_reference/observed_at")
                .or_else(|| doc.pointer("/observed_at"))
                .and_then(Value::as_f64);
            return (Some(ip), country, observed);
        }
    }

    if let Ok(hist) = store.read_json(&store.paths.base().join("ip-history.json"), json!([])) {
        if let Some(last) = hist.as_array().and_then(|a| a.last()) {
            if let Some(ip) = last
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|s| agent_watch_core::network::public_unicast(s.trim()))
            {
                let ts = last.get("time").and_then(Value::as_f64);
                return (Some(ip), None, ts);
            }
        }
    }

    (None, None, None)
}

/// Best-effort persistence of a pre-unbind/pre-reset egress IP SHA-256 hash so
/// `current_review` can warn if a newly bound/active slot hits the same exit IP.
pub fn record_pre_reset_egress_snapshot(
    store: &StateStore,
    product: &str,
    slot: &str,
    reason: &str,
) {
    let (Some(ip), country, _) = latest_egress_from_disk(store) else {
        return;
    };
    let now = native::now();
    if !now.is_finite() || now <= 0.0 {
        return;
    }
    let path = store.paths.base().join(RESET_SNAPSHOTS_FILE);
    let mut rows: Vec<ResetEgressSnapshot> = store
        .read_json(&path, json!([]))
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();

    let ip_hash = sha256(ip.as_bytes());
    rows.retain(|r| {
        (now - r.recorded_at) <= RESET_SNAPSHOT_RETENTION_SECS
            && !(r.product == product && r.slot == slot && r.ip_hash == ip_hash)
    });
    rows.push(ResetEgressSnapshot {
        product: product.to_owned(),
        slot: slot.to_owned(),
        ip_hash,
        country,
        recorded_at: now,
        reason: reason.to_owned(),
    });
    if rows.len() > MAX_RESET_SNAPSHOTS {
        let drop_n = rows.len() - MAX_RESET_SNAPSHOTS;
        rows.drain(0..drop_n);
    }
    let _ = store.atomic_json(&path, &json!(rows));
}

fn read_tail_text(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let len = meta.len() as usize;
    let mut file = OpenOptions::new().read(true).open(path).ok()?;
    if len > max_bytes {
        file.seek(SeekFrom::End(-(max_bytes as i64))).ok()?;
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes));
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn latest_active_log_in_dir(dir: &Path, now: f64) -> Option<(PathBuf, f64)> {
    let meta = fs::symlink_metadata(dir).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    let mut best: Option<(PathBuf, f64)> = None;
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten().take(128) {
        let path = entry.path();
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_file() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy().to_ascii_lowercase();
            if !(name_s.ends_with(".log") || name_s.ends_with(".txt")) {
                continue;
            }
            let Ok(modified) = m.modified() else {
                continue;
            };
            let secs = modified
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            if (now - secs) <= ACTIVE_LOG_WINDOW_SECS
                && best.as_ref().is_none_or(|(_, b)| secs > *b)
            {
                best = Some((path, secs));
            }
        }
    }
    best
}

fn match_log_risk_signals(content: &str) -> BTreeMap<&'static str, usize> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for line in content.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("account_hold")
            || lower.contains("account hold")
            || lower.contains("account_suspended")
            || lower.contains("organization has been disabled")
            || lower.contains("your account has been disabled")
        {
            *counts.entry("account_hold").or_insert(0) += 1;
        }
        if lower.contains("region_blocked")
            || lower.contains("unsupported_country")
            || lower.contains("not available in your country")
        {
            *counts.entry("region_blocked").or_insert(0) += 1;
        }
        if lower.contains("cf-chl")
            || lower.contains("just a moment")
            || lower.contains("attention required! | cloudflare")
        {
            *counts.entry("waf_challenge").or_insert(0) += 1;
        }
        if lower.contains("http/2 403")
            || lower.contains("status: 403")
            || lower.contains("status=403")
            || lower.contains("http/2 429")
            || lower.contains("status: 429")
            || lower.contains("status=429")
        {
            *counts.entry("http_403_429").or_insert(0) += 1;
        }
        if lower.contains("err_quic_protocol_error")
            || lower.contains("err_proxy_connection_failed")
            || lower.contains("err_tunnel_connection_failed")
            || lower.contains("err_network_changed")
        {
            *counts.entry("proxy_quic_error").or_insert(0) += 1;
        }
    }
    counts
}

fn collect_network_findings(
    store: &StateStore,
    now: f64,
    findings: &mut Vec<ReviewFinding>,
) -> Value {
    let cfg = (ConfigStore {
        storage: store.clone(),
    })
    .load()
    .unwrap_or_default();
    let (live_ip, live_country, observed_at) = latest_egress_from_disk(store);
    let frame = channel_policy_status::read_frame(store);
    let guard = channel_policy_status::guard_summary(&frame, &cfg, now);
    let vpn_mode = match cfg.effective_vpn_source_mode() {
        agent_watch_core::vpn_profile::VpnSourceMode::Managed => "managed",
        agent_watch_core::vpn_profile::VpnSourceMode::External => "external",
    };
    let managed_rt = managed_vpn::read_runtime_state(store);

    // 1. Egress IP & 2h IP churn check
    if let Some(ref ip) = live_ip {
        let country_str = live_country.as_deref().unwrap_or("??");
        let hist_raw = store
            .read_json(&store.paths.base().join("ip-history.json"), json!([]))
            .unwrap_or_else(|_| json!([]));
        let mut recent_ips = BTreeSet::new();
        for item in hist_raw.as_array().into_iter().flatten() {
            let t = item.get("time").and_then(Value::as_f64).unwrap_or(0.0);
            if (now - t) <= 7200.0 {
                if let Some(rip) = item.get("ip").and_then(Value::as_str) {
                    recent_ips.insert(rip.to_owned());
                }
            }
        }
        if country_str == "CN" {
            findings.push(ReviewFinding {
                id: "egress_cn".into(),
                category: "network",
                severity: "high",
                title: "当前实测出口为中国大陆 IP".into(),
                summary: "当前出口落在中国大陆，受控 AI 网关处于熔断/阻断态。".into(),
                evidence_redacted: Some(format!("出口 {} ({country_str})", mask_ip(ip))),
                evidence_plain: Some(format!("出口 {ip} ({country_str})")),
                remediation: Some("请先连接海外合规节点或启用独立内置 VPN 后再启动 AI 工具。".into()),
            });
        } else if recent_ips.len() >= 3 {
            findings.push(ReviewFinding {
                id: "egress_pool_churn".into(),
                category: "network",
                severity: "high",
                title: "近 2 小时内出口 IP 发生多次跳变".into(),
                summary: format!("2 小时内共观测到 {} 个不同出口 IP，疑似代理池或 load-balance 轮换。", recent_ips.len()),
                evidence_redacted: Some(format!("当前出口 {} ({country_str})", mask_ip(ip))),
                evidence_plain: Some(format!("当前出口 {ip} ({country_str}) · 2h 跳变 {} 个 IP", recent_ips.len())),
                remediation: Some("请改用固定单一节点，切勿在 AI 会话期间使用负载均衡策略组。".into()),
            });
        } else {
            findings.push(ReviewFinding {
                id: "egress_ok".into(),
                category: "network",
                severity: "ok",
                title: "当前公网出口正常".into(),
                summary: format!("当前出口属地 {country_str}，2 小时内出口稳定。"),
                evidence_redacted: Some(format!("出口 {} ({country_str})", mask_ip(ip))),
                evidence_plain: Some(format!("出口 {ip} ({country_str})")),
                remediation: None,
            });
        }

        // Check pre-reset egress IP collision
        let reset_path = store.paths.base().join(RESET_SNAPSHOTS_FILE);
        let reset_rows: Vec<ResetEgressSnapshot> = store
            .read_json(&reset_path, json!([]))
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let cur_hash = sha256(ip.as_bytes());
        if let Some(hit) = reset_rows.iter().rfind(|r| r.ip_hash == cur_hash) {
            findings.push(ReviewFinding {
                id: "reset_egress_collision".into(),
                category: "network",
                severity: "medium",
                title: "当前出口 IP 与近期解绑/重置前旧环境重合".into(),
                summary: format!(
                    "当前出口与此前解绑 {} 槽位 {} 时记录的出口 IP 相同，若旧环境曾异常封号请勿在新槽位复用。",
                    hit.product, hit.slot
                ),
                evidence_redacted: Some(format!("重合出口 {} ({})", mask_ip(ip), hit.country.as_deref().unwrap_or("??"))),
                evidence_plain: Some(format!("重合出口 {ip} ({})", hit.country.as_deref().unwrap_or("??"))),
                remediation: Some("建议切换独立住宅出口 IP 后再绑定新账号。".into()),
            });
        }
    } else {
        findings.push(ReviewFinding {
            id: "egress_missing".into(),
            category: "network",
            severity: "medium",
            title: "尚无本机持久化出口快照".into(),
            summary: "暂未读取到最近的实测出口记录，建议在总控台执行一次完整检测。".into(),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: Some("点击总控台「立即检测」刷新出口、DNS 与 STUN 证据。".into()),
        });
    }

    // 2. VPN mode & guard supervision summary
    let guard_status = guard["status"].as_str().unwrap_or("unknown");
    let vpn_match_state = frame.pointer("/vpn_supervision/vpn_match/state").and_then(Value::as_str);
    if vpn_mode == "managed" && managed_rt.state != "running" {
        findings.push(ReviewFinding {
            id: "managed_vpn_inactive".into(),
            category: "network",
            severity: "medium",
            title: "独立内置 VPN 当前未运行".into(),
            summary: format!("当前模式为独立内置 VPN，但运行时状态为 {}。", managed_rt.state),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: Some("前往「VPN 与路由」启动隧道节点后再启动受控应用。".into()),
        });
    } else if vpn_match_state == Some("mismatched") {
        findings.push(ReviewFinding {
            id: "vpn_mismatch".into(),
            category: "network",
            severity: "high",
            title: "外部 VPN 当前运行态偏离已保存基线".into(),
            summary: "受控网关已按策略阻断新直连并保护既有沙箱进程，请核对外部代理节点或策略组。".into(),
            evidence_redacted: Some(format!("guard_status={guard_status}")),
            evidence_plain: Some(format!("guard_status={guard_status}")),
            remediation: Some("切回原预期节点，或在确认安全后更新 VPN 监督基线。".into()),
        });
    } else if guard_status == "ready" || guard_status == "ok" {
        findings.push(ReviewFinding {
            id: "guard_ready".into(),
            category: "network",
            severity: "ok",
            title: "守护网关与 VPN 监督处于就绪状态".into(),
            summary: format!("通道模式：{vpn_mode} · 守护状态：{guard_status}"),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: None,
        });
    }

    // 3. DNS & WebRTC receipts
    let receipts = ReceiptStore {
        storage: store.clone(),
    };
    let (dns_r, rtc_r) = receipts.probe_receipts();
    for (label, receipt, stamp_key) in [
        ("DNS 递归防漏", &dns_r, "finished_at"),
        ("WebRTC / STUN 防漏", &rtc_r, "sampled_at"),
    ] {
        let cmp = receipt.pointer("/comparison/state").and_then(Value::as_str).unwrap_or("unknown");
        let ts = receipt.get(stamp_key).and_then(Value::as_f64);
        let stale = ts.is_none_or(|t| (now - t) > 3600.0);
        if cmp == "fail" {
            findings.push(ReviewFinding {
                id: format!("leak_{label}"),
                category: "network",
                severity: "high",
                title: format!("{label}存在偏差"),
                summary: receipt.pointer("/comparison/detail").and_then(Value::as_str).unwrap_or("检测到与出口不一致").to_owned(),
                evidence_redacted: None,
                evidence_plain: None,
                remediation: Some("检查代理 Fake-IP / TUN 或关闭系统 IPv6 与浏览器直连 UDP。".into()),
            });
        } else if stale || cmp == "unknown" {
            findings.push(ReviewFinding {
                id: format!("leak_stale_{label}"),
                category: "network",
                severity: "medium",
                title: format!("{label}回执已过期或待采样"),
                summary: "当前回执超过 1 小时或尚未完成采样。".into(),
                evidence_redacted: None,
                evidence_plain: None,
                remediation: Some("在总控台执行一次检测以更新最新证据。".into()),
            });
        }
    }

    json!({
        "vpn_mode": vpn_mode,
        "guard_status": guard_status,
        "egress_ip_redacted": live_ip.as_deref().map(mask_ip),
        "egress_ip_plain": live_ip,
        "egress_country": live_country,
        "egress_observed_at": observed_at,
    })
}

fn collect_environment_findings(
    store: &StateStore,
    findings: &mut Vec<ReviewFinding>,
) -> Value {
    let audit_doc = store
        .read_json(&store.paths.base().join("last-environment-detection.json"), Value::Null)
        .unwrap_or(Value::Null);
    let mut bad_checks = Vec::new();
    for row in audit_doc.get("rows").and_then(Value::as_array).into_iter().flatten() {
        let id = row.get("id").and_then(Value::as_str).unwrap_or("");
        let state = row.get("state").and_then(Value::as_str).unwrap_or("");
        if matches!(id, "timezone" | "locale" | "language" | "ipv6" | "location" | "browser_location" | "routing")
            && matches!(state, "fail" | "warn")
        {
            let name = row.get("name").and_then(Value::as_str).unwrap_or(id);
            let detail = row.get("detail").and_then(Value::as_str).unwrap_or("");
            bad_checks.push(format!("{name}: {detail}"));
        }
    }
    if !bad_checks.is_empty() {
        findings.push(ReviewFinding {
            id: "env_alignment_drift".into(),
            category: "environment",
            severity: "medium",
            title: "本机系统环境存在未对齐项".into(),
            summary: format!("共 {} 项环境基线需要核对（时区 / 地区 / 语言 / IPv6 / 定位 / 分流规则）。", bad_checks.len()),
            evidence_redacted: Some(bad_checks.join("；")),
            evidence_plain: Some(bad_checks.join("；")),
            remediation: Some("在总控台「环境设置」一键对齐本机时区、地区与 IPv6 设置。".into()),
        });
    } else if audit_doc.is_object() {
        findings.push(ReviewFinding {
            id: "env_alignment_ok".into(),
            category: "environment",
            severity: "ok",
            title: "本机时区、语言与网络环境已对齐".into(),
            summary: "最近一次环境审计的关键环境项均为通过状态。".into(),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: None,
        });
    }

    // Check unmanaged processes in current supervision frame
    let frame = channel_policy_status::read_frame(store);
    let mut unmanaged_families = Vec::new();
    if let Some(families) = frame.get("families").and_then(Value::as_object) {
        for (fam, val) in families {
            let unmanaged = val
                .get("unmanaged_member_pids")
                .and_then(Value::as_array)
                .map_or(0, |a| a.len());
            if unmanaged > 0 {
                unmanaged_families.push(format!("{fam} ({unmanaged} 个未受管进程)"));
            }
        }
    }
    if !unmanaged_families.is_empty() {
        findings.push(ReviewFinding {
            id: "unmanaged_ai_processes".into(),
            category: "environment",
            severity: "high",
            title: "检测到未经受控网关启动的外部 AI 进程".into(),
            summary: "外部直接启动的客户端不受 Seatbelt 网络隔离与 0 字节发包门禁约束。".into(),
            evidence_redacted: Some(unmanaged_families.join("、")),
            evidence_plain: Some(unmanaged_families.join("、")),
            remediation: Some("在「连接与事件」或「账号与切号」点击「以受控网关重启」接管。".into()),
        });
    }

    // Check Claude Desktop Preferences language posture (strictly non-TCC active Claude folder)
    let claude_prefs = store.paths.active().join("Preferences");
    if claude_prefs.is_file() && store.guarded(&claude_prefs).is_ok() {
        if let Ok(Some(bytes)) = store.read_bytes(&claude_prefs, 512 * 1024) {
            if let Ok(prefs) = serde_json::from_slice::<Value>(&bytes) {
                let accept_lang = prefs
                    .pointer("/intl/accept_languages")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let spell_dicts: Vec<&str> = prefs
                    .pointer("/spellcheck/dictionaries")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                let has_zh = accept_lang.to_ascii_lowercase().contains("zh")
                    || spell_dicts.iter().any(|d| d.to_ascii_lowercase().starts_with("zh"));
                if has_zh {
                    findings.push(ReviewFinding {
                        id: "claude_prefs_zh".into(),
                        category: "environment",
                        severity: "medium",
                        title: "Claude Desktop 当前 Preferences 含中文语言痕迹".into(),
                        summary: "桌面端 Chromium 首选项中的 accept_languages 或拼写词典包含中文区域标记。".into(),
                        evidence_redacted: Some(format!("accept_languages={accept_lang}")),
                        evidence_plain: Some(format!("accept_languages={accept_lang}")),
                        remediation: Some("确保系统首选语言为英文后重启受控 Claude Desktop。".into()),
                    });
                }
            }
        }
    }

    // Check inherited conflicting auth environment variables in current process context
    let conflict_vars: Vec<&str> = [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ]
    .into_iter()
    .filter(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    .collect();
    if !conflict_vars.is_empty() {
        findings.push(ReviewFinding {
            id: "inherited_auth_env".into(),
            category: "environment",
            severity: "medium",
            title: "当前宿主环境存在全局认证覆盖变量".into(),
            summary: format!("检测到环境变量 {}，若未通过受控入口清理可能干扰 CLI 账号隔离。", conflict_vars.join(", ")),
            evidence_redacted: Some(conflict_vars.join(", ")),
            evidence_plain: Some(conflict_vars.join(", ")),
            remediation: Some("请始终通过 Agent Watch 受控 CLI 入口启动终端工具，或清理 shell Profile 中的全局 Key。".into()),
        });
    }

    // Check multi-install discovery hints (`state/target-discovery.json`)
    if let Ok(disc) = target_discovery::read_runtime_snapshot(store) {
        if let Some(issues) = disc.get("selection_issues").and_then(Value::as_array) {
            let clean_issues: Vec<&str> = issues.iter().filter_map(Value::as_str).collect();
            if !clean_issues.is_empty() {
                findings.push(ReviewFinding {
                    id: "multiple_install_sources".into(),
                    category: "environment",
                    severity: "medium",
                    title: "目标软件安装来源存在提示".into(),
                    summary: clean_issues.join("；"),
                    evidence_redacted: None,
                    evidence_plain: None,
                    remediation: Some("建议在「账号与切号」清理旧版 CLI 或非 /Applications 副本。".into()),
                });
            }
        }
    }

    json!({
        "unmanaged_families": unmanaged_families,
        "inherited_auth_env_vars": conflict_vars,
    })
}

fn collect_account_findings(
    store: &StateStore,
    findings: &mut Vec<ReviewFinding>,
) -> Value {
    let (claude_ok, claude_summary, claude_audits) = chatgpt_bundle::audit_claude_slots(store);
    if !claude_ok {
        findings.push(ReviewFinding {
            id: "claude_slot_audit_fail".into(),
            category: "accounts",
            severity: "high",
            title: "Claude 槽位或设备指纹体检发现异常".into(),
            summary: claude_summary.clone(),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: Some("前往「账号与切号 → Claude 体检」查看冲突槽位并修复。".into()),
        });
    } else {
        findings.push(ReviewFinding {
            id: "claude_slot_audit_ok".into(),
            category: "accounts",
            severity: "ok",
            title: "Claude 槽位资料与原生标识检查通过".into(),
            summary: format!("{claude_summary}（监督模式：只读观测，不修改或伪造设备标识）"),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: None,
        });
    }

    let (gpt_ok, gpt_summary, gpt_audits) = chatgpt_bundle::audit_chatgpt_slots(store);
    if !gpt_ok {
        findings.push(ReviewFinding {
            id: "chatgpt_slot_audit_fail".into(),
            category: "accounts",
            severity: "high",
            title: "ChatGPT / Codex 槽位体检发现异常".into(),
            summary: gpt_summary.clone(),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: Some("前往「账号与切号 → ChatGPT / Codex 体检」查看冲突细节。".into()),
        });
    } else {
        findings.push(ReviewFinding {
            id: "chatgpt_slot_audit_ok".into(),
            category: "accounts",
            severity: "ok",
            title: "ChatGPT / Codex 槽位资料与指纹隔离正常".into(),
            summary: gpt_summary.clone(),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: None,
        });
    }

    let agy_status = antigravity::status(store).unwrap_or(Value::Null);
    let agy_count = agy_status
        .get("accounts")
        .and_then(Value::as_array)
        .map_or(0, |a| a.len());
    let agy_active_email = agy_status
        .get("current_email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if agy_count > 0 {
        findings.push(ReviewFinding {
            id: "antigravity_slot_ok".into(),
            category: "accounts",
            severity: "ok",
            title: "Antigravity 槽位状态正常（只读保留原生标识）".into(),
            summary: format!("已登记 {agy_count} 个 Antigravity 槽位；监督模式不生成、不改写原生设备标识。"),
            evidence_redacted: agy_active_email.map(mask_email),
            evidence_plain: agy_active_email.map(str::to_owned),
            remediation: None,
        });
    }

    // Check active Claude slot vs desktop/CLI label (redacted vs plain)
    let active_claude = accounts::inspect_claude_profile(store, &store.paths.active());
    let active_claude_email = active_claude.email.as_deref();

    json!({
        "claude_ok": claude_ok,
        "claude_summary": claude_summary,
        "claude_slot_count": claude_audits.iter().filter(|s| s["occupied"] == true).count(),
        "claude_active_redacted": active_claude_email.map(mask_email),
        "claude_active_plain": active_claude_email,
        "chatgpt_ok": gpt_ok,
        "chatgpt_summary": gpt_summary,
        "chatgpt_slot_count": gpt_audits.iter().filter(|s| s["occupied"] == true).count(),
        "antigravity_count": agy_count,
        "antigravity_active_redacted": agy_active_email.map(mask_email),
        "antigravity_active_plain": agy_active_email,
    })
}

fn collect_incident_findings(
    store: &StateStore,
    now: f64,
    findings: &mut Vec<ReviewFinding>,
) -> Value {
    let recent_events = EventStore::new(store.clone()).recent(60).unwrap_or_default();
    let mut recent_drift = 0usize;
    let mut recent_vpn_mismatch = 0usize;
    let mut recent_bypass = 0usize;
    let mut recent_force = 0usize;

    for ev in &recent_events {
        if (now - ev.time) > RECENT_EVENT_WINDOW_SECS {
            continue;
        }
        let cat = ev.category.as_str();
        let st = ev.fields.status.as_deref().unwrap_or("");
        let reason = ev.fields.code.as_deref().unwrap_or("");
        if cat == "bypass-blocked" || reason.contains("bypass") {
            recent_bypass += 1;
        } else if ev
            .fields
            .vpn_audit
            .as_ref()
            .is_some_and(|v| v.transition == "mismatch_blocked")
            || (cat == "vpn-transition" && st == "mismatch_blocked")
        {
            recent_vpn_mismatch += 1;
        } else if reason.contains("drift") || reason.contains("cn_egress") {
            recent_drift += 1;
        } else if ev.fields.action.as_deref() == Some("force") || st == "disconnect-and-force-quit" {
            recent_force += 1;
        }
    }

    if recent_bypass > 0 || recent_drift > 0 || recent_vpn_mismatch > 0 || recent_force > 0 {
        findings.push(ReviewFinding {
            id: "recent_watch_incidents".into(),
            category: "incidents",
            severity: if recent_drift > 0 || recent_bypass > 0 { "high" } else { "medium" },
            title: "当前周期内曾触发守护拦截或风控处置".into(),
            summary: format!(
                "近 24h 内记录：出口漂移/CN={} · VPN偏离阻断={} · 旁路拦截={} · 强退处置={}",
                recent_drift, recent_vpn_mismatch, recent_bypass, recent_force
            ),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: Some("在「连接与事件 → 事件时间线」核对触发时刻的节点与进程状态。".into()),
        });
    } else {
        findings.push(ReviewFinding {
            id: "recent_watch_clean".into(),
            category: "incidents",
            severity: "ok",
            title: "当前周期无异常守护拦截事件".into(),
            summary: "最近一个运行周期内未触发出口漂移、旁路拦截或强制断开动作。".into(),
            evidence_redacted: None,
            evidence_plain: None,
            remediation: None,
        });
    }

    // Scan ONLY the single latest active log file (<= 24h, tail <= 128 KiB) in non-TCC dirs
    let candidate_dirs = [
        store.paths.home.join("Library/Logs/Claude"),
        store.paths.home.join(".claude/debug"),
    ];
    let mut latest_file: Option<(PathBuf, f64)> = None;
    for dir in &candidate_dirs {
        if let Some((p, ts)) = latest_active_log_in_dir(dir, now) {
            if latest_file.as_ref().is_none_or(|(_, cur)| ts > *cur) {
                latest_file = Some((p, ts));
            }
        }
    }

    let mut scanned_path_redacted: Option<String> = None;
    let mut scanned_path_plain: Option<String> = None;
    let mut log_signals: BTreeMap<&'static str, usize> = BTreeMap::new();

    if let Some((path, _)) = latest_file {
        let p_str = path.to_string_lossy().into_owned();
        scanned_path_redacted = Some(redact_path(&store.paths.home, &p_str));
        scanned_path_plain = Some(p_str);
        if let Some(tail) = read_tail_text(&path, MAX_LOG_TAIL_BYTES) {
            log_signals = match_log_risk_signals(&tail);
        }
    }

    let hold_hits = log_signals.get("account_hold").copied().unwrap_or(0);
    let region_hits = log_signals.get("region_blocked").copied().unwrap_or(0);
    let waf_hits = log_signals.get("waf_challenge").copied().unwrap_or(0);
    let http_hits = log_signals.get("http_403_429").copied().unwrap_or(0);
    let net_hits = log_signals.get("proxy_quic_error").copied().unwrap_or(0);

    if hold_hits > 0 || region_hits > 0 {
        findings.push(ReviewFinding {
            id: "latest_log_account_risk".into(),
            category: "incidents",
            severity: "high",
            title: "当前最新客户端日志含账号/地区风控信号".into(),
            summary: format!("最新活跃日志尾部命中：account_hold={hold_hits} · region_blocked={region_hits}"),
            evidence_redacted: scanned_path_redacted.clone(),
            evidence_plain: scanned_path_plain.clone(),
            remediation: Some("立即暂停该账号操作并核对出口地区与账号状态，切勿在异常出口反复重试。".into()),
        });
    } else if waf_hits > 0 || http_hits > 0 || net_hits >= 3 {
        findings.push(ReviewFinding {
            id: "latest_log_transport_warn".into(),
            category: "incidents",
            severity: "medium",
            title: "当前最新客户端日志含质询或代理报错".into(),
            summary: format!("最新活跃日志尾部命中：WAF={waf_hits} · 403/429={http_hits} · 代理/QUIC错误={net_hits}"),
            evidence_redacted: scanned_path_redacted.clone(),
            evidence_plain: scanned_path_plain.clone(),
            remediation: Some("建议更换更纯净住宅节点或确认未启用 QUIC / 规则分流分裂。".into()),
        });
    }

    json!({
        "recent_drift": recent_drift,
        "recent_vpn_mismatch": recent_vpn_mismatch,
        "recent_bypass": recent_bypass,
        "recent_force": recent_force,
        "latest_log_redacted": scanned_path_redacted,
        "latest_log_plain": scanned_path_plain,
        "log_signals": log_signals,
    })
}

fn render_markdown(
    verdict: &str,
    generated_at: f64,
    findings: &[ReviewFinding],
    redacted: bool,
) -> String {
    let verdict_label = match verdict {
        "high_risk" => "高风险（建议先处置再使用）",
        "attention" => "需关注（存在提示项）",
        _ => "状态良好（当前四维检查通过）",
    };
    let mode_label = if redacted { "脱敏分享版" } else { "明文自用版" };
    let mut out = String::new();
    out.push_str(&format!("# Agent Watch 当前复盘报告（{mode_label}）\n\n"));
    out.push_str(&format!("- **总体结论**：{verdict_label}\n"));
    out.push_str(&format!("- **生成时间戳**：{generated_at:.0}\n\n"));

    let categories = [
        ("network", "一、网络与出口防漏"),
        ("environment", "二、运行环境与隔离边界"),
        ("accounts", "三、账号与本机设备指纹"),
        ("incidents", "四、当前周期事件与最新日志信号"),
    ];
    for (cat_id, heading) in categories {
        out.push_str(&format!("## {heading}\n\n"));
        for f in findings.iter().filter(|item| item.category == cat_id) {
            let icon = match f.severity {
                "high" => "[高风险]",
                "medium" => "[提示]",
                _ => "[通过]",
            };
            out.push_str(&format!("- **{icon} {}**：{}\n", f.title, f.summary));
            let ev = if redacted {
                f.evidence_redacted.as_deref()
            } else {
                f.evidence_plain.as_deref()
            };
            if let Some(ev) = ev.filter(|s| !s.is_empty()) {
                out.push_str(&format!("  - 证据：`{ev}`\n"));
            }
            if let Some(rem) = f.remediation.as_deref().filter(|s| !s.is_empty()) {
                out.push_str(&format!("  - 建议：{rem}\n"));
            }
        }
        out.push('\n');
    }

    out.push_str("## 五、外部非本机排查提醒\n\n");
    out.push_str("- 若本机四维均显示通过但账号仍受限，请同步排查：**出口 IP 历史信誉 / Stripe 支付卡 BIN 归属与风控 / 注册或验证手机号 / 对话或 API 触发 AUP 合规策略**。\n");
    out
}

/// Collects a read-only current-state health & incident review report across
/// network, environment, multi-account fingerprints, and active cycle signals.
pub fn collect(store: &StateStore) -> Value {
    let now = native::now();
    let mut findings: Vec<ReviewFinding> = Vec::new();

    let net_meta = collect_network_findings(store, now, &mut findings);
    let env_meta = collect_environment_findings(store, &mut findings);
    let acct_meta = collect_account_findings(store, &mut findings);
    let inc_meta = collect_incident_findings(store, now, &mut findings);

    findings.sort_by_key(|f| severity_rank(f.severity));

    let high_count = findings.iter().filter(|f| f.severity == "high").count();
    let medium_count = findings.iter().filter(|f| f.severity == "medium").count();
    let ok_count = findings.iter().filter(|f| f.severity == "ok").count();

    let verdict = if high_count > 0 {
        "high_risk"
    } else if medium_count > 0 {
        "attention"
    } else {
        "clean"
    };

    let markdown_redacted = render_markdown(verdict, now, &findings, true);
    let markdown_plain = render_markdown(verdict, now, &findings, false);

    json!({
        "schema": 1,
        "scope": "current",
        "generated_at": now,
        "verdict": verdict,
        "counts": {
            "high": high_count,
            "medium": medium_count,
            "ok": ok_count,
            "total": findings.len(),
        },
        "findings": findings,
        "context": {
            "network": net_meta,
            "environment": env_meta,
            "accounts": acct_meta,
            "incidents": inc_meta,
        },
        "markdown_redacted": markdown_redacted,
        "markdown_plain": markdown_plain,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;

    #[test]
    fn current_review_masks_sensitive_fields_in_redacted_markdown_and_detects_reset_ip_collision() {
        let dir = std::env::temp_dir().join(format!("cw-review-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("Library/Application Support/AgentWatch/switcher")).unwrap();
        let store = StateStore::new(Paths::new(&dir).unwrap());
        store.initialize().unwrap();

        store
            .atomic_json(
                &store.paths.base().join("last-environment-detection.json"),
                &json!({
                    "egress_reference": {
                        "ip": "106.178.146.167",
                        "country": "JP",
                        "observed_at": native::now(),
                    },
                    "rows": []
                }),
            )
            .unwrap();
        record_pre_reset_egress_snapshot(&store, "claude", "B", "unbind");

        let report = collect(&store);
        assert_eq!(report["schema"], 1);
        assert_eq!(report["scope"], "current");
        assert!(report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == "reset_egress_collision"));
        let md_redacted = report["markdown_redacted"].as_str().unwrap();
        assert!(!md_redacted.contains("106.178.146.167"));
        assert!(md_redacted.contains("106.178.*.*"));
        let md_plain = report["markdown_plain"].as_str().unwrap();
        assert!(md_plain.contains("106.178.146.167"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn match_log_risk_signals_detects_hold_and_proxy_errors() {
        let sample = "2026-12-24 INFO ok\nERROR: HTTP/2 403 account_hold\nERR_QUIC_PROTOCOL_ERROR\n";
        let counts = match_log_risk_signals(sample);
        assert_eq!(counts.get("account_hold"), Some(&1));
        assert_eq!(counts.get("http_403_429"), Some(&1));
        assert_eq!(counts.get("proxy_quic_error"), Some(&1));
    }
}

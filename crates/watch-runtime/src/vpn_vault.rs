//! Private `0600` vault for managed VPN node credentials, built-in VPN service
//! configuration, and remote subscription sync.
//!
//! Secrets (UUIDs, passwords, Reality keys, service tokens, subscription URLs)
//! never leave this file into `config.json`, logs, or UI snapshots.

use crate::storage::{sha256, StateStore};
use claude_watch_core::{
    error::{CoreError, Result},
    vpn_profile::{
        normalize_node_display_name, parse_nodes_from_text, parse_subscription_userinfo,
        ManagedVpnProviderKind, NodeProbeStats, NormalizedOutboundNode, RedactedNodeSummary,
        SubscriptionQuota,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, io::Read, path::PathBuf, time::Duration};
use url::Url;

const MAX_REMOTE_SUBSCRIPTION_BYTES: u64 = 2 * 1024 * 1024;
const REMOTE_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BuiltinServiceConfig {
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ManagedSubscriptionSource {
    pub id: String,
    pub label: String,
    /// Full remote subscription URL (SECRET: stays strictly inside `0600` `vpn-vault.json`).
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedSubscriptionSummary {
    pub id: String,
    pub label: String,
    pub host: String,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnVault {
    pub schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_service: Option<BuiltinServiceConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<ManagedSubscriptionSource>,
    #[serde(default)]
    pub nodes: Vec<NormalizedOutboundNode>,
    #[serde(default)]
    pub probe_stats: BTreeMap<String, NodeProbeStats>,
}

impl Default for VpnVault {
    fn default() -> Self {
        Self {
            schema: 1,
            builtin_service: None,
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            probe_stats: BTreeMap::new(),
        }
    }
}

pub struct VpnVaultStore {
    pub storage: StateStore,
}

impl VpnVaultStore {
    pub fn new(storage: StateStore) -> Self {
        Self { storage }
    }

    const BLOB_KEY: &'static str = "vpn-vault-v1";

    pub fn path(&self) -> PathBuf {
        crate::encrypted_vault::blob_path(&self.storage, Self::BLOB_KEY)
            .unwrap_or_else(|_| self.legacy_path())
    }

    pub fn legacy_path(&self) -> PathBuf {
        self.storage.paths.watch().join("vpn-vault.json")
    }

    pub fn load(&self) -> Result<VpnVault> {
        let mut vault = match crate::encrypted_vault::read_blob_json::<VpnVault>(
            &self.storage,
            Self::BLOB_KEY,
        ) {
            Ok(Some(v)) => v,
            Err(e) => return Err(e),
            Ok(None) => {
                let p = self.legacy_path();
                if !p.exists() {
                    return Ok(VpnVault::default());
                }
                let val = self.storage.read_json(&p, json!({}))?;
                let migrated: VpnVault = serde_json::from_value(val).map_err(|_| {
                    CoreError::new("vpn_vault_corrupted", "内置 VPN 私密凭据库格式无效")
                })?;
                if self.save_locked(&migrated).is_ok() {
                    crate::encrypted_vault::scrub_and_remove_file(&p);
                }
                migrated
            }
        };
        let mut repaired = false;
        for node in &mut vault.nodes {
            let clean = normalize_node_display_name(&node.name);
            if !clean.is_empty() && clean != node.name {
                node.name = clean;
                repaired = true;
            }
        }
        if repaired {
            let _ = self.save_locked(&vault);
        }
        Ok(vault)
    }

    fn save_locked(&self, vault: &VpnVault) -> Result<()> {
        crate::encrypted_vault::write_blob_json(&self.storage, Self::BLOB_KEY, vault)?;
        let legacy = self.legacy_path();
        if legacy.exists() {
            crate::encrypted_vault::scrub_and_remove_file(&legacy);
        }
        Ok(())
    }

    pub fn node_by_id(&self, id: &str) -> Result<Option<NormalizedOutboundNode>> {
        let vault = self.load()?;
        Ok(vault.nodes.into_iter().find(|n| n.id == id))
    }

    pub fn list_redacted_nodes(&self) -> Result<Vec<RedactedNodeSummary>> {
        let vault = self.load()?;
        Ok(vault
            .nodes
            .iter()
            .map(|n| n.redacted_summary(vault.probe_stats.get(&n.id).cloned()))
            .collect())
    }

    pub fn redacted_service_summary(&self) -> Result<Value> {
        let vault = self.load()?;
        Ok(redact_service(vault.builtin_service.as_ref()))
    }

    pub fn import_text(
        &self,
        raw: &str,
        provider_kind: ManagedVpnProviderKind,
        source_id: Option<&str>,
        replace_provider: bool,
    ) -> Result<Vec<RedactedNodeSummary>> {
        let parsed = parse_nodes_from_text(raw, provider_kind, source_id)?;
        self.upsert_nodes(parsed, provider_kind, replace_provider)
    }

    pub fn upsert_nodes(
        &self,
        incoming: Vec<NormalizedOutboundNode>,
        provider_kind: ManagedVpnProviderKind,
        replace_provider: bool,
    ) -> Result<Vec<RedactedNodeSummary>> {
        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        if replace_provider {
            vault.nodes.retain(|n| n.provider_kind != provider_kind);
        }
        let mut imported_summaries = Vec::with_capacity(incoming.len());
        for node in incoming {
            node.validate()?;
            let summary = node.redacted_summary(vault.probe_stats.get(&node.id).cloned());
            if let Some(existing) = vault.nodes.iter_mut().find(|n| n.id == node.id) {
                *existing = node;
            } else {
                vault.nodes.push(node);
            }
            imported_summaries.push(summary);
        }
        let valid_ids: std::collections::BTreeSet<String> =
            vault.nodes.iter().map(|n| n.id.clone()).collect();
        vault.probe_stats.retain(|id, _| valid_ids.contains(id));
        self.save_locked(&vault)?;
        Ok(imported_summaries)
    }

    pub fn delete_node(&self, id: &str) -> Result<bool> {
        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        let before = vault.nodes.len();
        vault.nodes.retain(|n| n.id != id);
        vault.probe_stats.remove(id);
        let removed = vault.nodes.len() != before;
        if removed {
            self.save_locked(&vault)?;
        }
        Ok(removed)
    }

    pub fn record_probe_stats(&self, node_id: &str, stats: NodeProbeStats) -> Result<()> {
        self.record_probe_stats_batch(&[(node_id.to_string(), stats)])
    }

    pub fn record_probe_stats_batch(&self, updates: &[(String, NodeProbeStats)]) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        let valid_ids: std::collections::BTreeSet<String> =
            vault.nodes.iter().map(|n| n.id.clone()).collect();
        let mut changed = false;
        for (node_id, stats) in updates {
            if valid_ids.contains(node_id) {
                let mut merged = stats.clone();
                if let (Some(new_ip), Some(prev)) =
                    (merged.egress_ip.as_deref(), vault.probe_stats.get(node_id))
                {
                    if prev.egress_ip.as_deref() == Some(new_ip) {
                        if merged.region.is_none() {
                            merged.region = prev.region.clone();
                        }
                        if merged.isp.is_none() {
                            merged.isp = prev.isp.clone();
                        }
                    }
                }
                vault.probe_stats.insert(node_id.clone(), merged);
                changed = true;
            }
        }
        if changed {
            self.save_locked(&vault)?;
        }
        Ok(())
    }

    pub fn list_redacted_subscriptions(&self) -> Result<Vec<RedactedSubscriptionSummary>> {
        let vault = self.load()?;
        Ok(vault
            .subscriptions
            .iter()
            .map(|sub| redact_subscription(sub, &vault.nodes))
            .collect())
    }

    pub fn set_builtin_service(
        &self,
        url: &str,
        token: Option<&str>,
        label: Option<&str>,
    ) -> Result<Value> {
        validate_service_url(url, false)?;
        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        let prev = vault.builtin_service.clone().unwrap_or_default();
        let next_token = match token {
            Some(t) if !t.trim().is_empty() => t.trim().to_string(),
            Some(_) => String::new(),
            None => prev.token,
        };
        if next_token.len() > 2048 || next_token.chars().any(char::is_control) {
            return Err(CoreError::new("invalid_vpn_service", "服务授权码格式无效"));
        }
        let next_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if !prev.label.is_empty() {
                    prev.label
                } else {
                    "自带 VPN 服务".into()
                }
            });
        let cfg = BuiltinServiceConfig {
            url: url.trim().to_string(),
            token: next_token,
            label: next_label,
            last_synced_at: prev.last_synced_at,
            last_error: None,
            notice: prev.notice,
        };
        let summary = redact_service(Some(&cfg));
        vault.builtin_service = Some(cfg);
        self.save_locked(&vault)?;
        Ok(summary)
    }

    pub fn clear_builtin_service(&self) -> Result<()> {
        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        vault.builtin_service = None;
        vault
            .nodes
            .retain(|n| n.provider_kind != ManagedVpnProviderKind::BuiltinService);
        let valid_ids: std::collections::BTreeSet<String> =
            vault.nodes.iter().map(|n| n.id.clone()).collect();
        vault.probe_stats.retain(|id, _| valid_ids.contains(id));
        self.save_locked(&vault)
    }

    /// Synchronize nodes from the configured built-in VPN service endpoint.
    /// Tries reachable local loopback proxies first, then falls back to direct HTTPS.
    pub fn sync_builtin_service(&self, now_secs: u64) -> Result<Value> {
        let vault = self.load()?;
        let service = vault.builtin_service.ok_or_else(|| {
            CoreError::new("vpn_service_unconfigured", "尚未配置自带 VPN 服务接入地址")
        })?;
        let proxies = candidate_subscription_proxies(&self.storage);
        self.sync_from_url_with_fetcher(&service, now_secs, |u, tok| {
            fetch_remote_text_via(u, tok, &proxies)
        })
    }

    pub fn preview_remote_subscription(
        &self,
        url: &str,
        label: Option<&str>,
        provider_kind: ManagedVpnProviderKind,
    ) -> Result<(String, Option<SubscriptionQuota>, Vec<RedactedNodeSummary>)> {
        let parsed_url = validate_service_url(url, false)?;
        let clean_url = parsed_url.as_str().to_string();
        let fallback_label = label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                parsed_url
                    .host_str()
                    .filter(|h| !h.is_empty())
                    .unwrap_or("远程订阅")
                    .to_string()
            });
        let proxies = candidate_subscription_proxies(&self.storage);
        let resp = fetch_remote_subscription_via(&clean_url, &proxies)?;
        let final_label = if label.map(str::trim).filter(|s| !s.is_empty()).is_some() {
            fallback_label
        } else {
            resp.profile_title
                .filter(|t| !t.trim().is_empty())
                .unwrap_or(fallback_label)
        };
        let parsed = parse_nodes_from_text(&resp.body, provider_kind, Some("preview"))?;
        let summaries: Vec<_> = parsed.iter().map(|n| n.redacted_summary(None)).collect();
        Ok((final_label, Some(resp.quota), summaries))
    }

    pub fn import_remote_subscription(
        &self,
        url: &str,
        label: Option<&str>,
        provider_kind: ManagedVpnProviderKind,
        now_secs: u64,
    ) -> Result<(RedactedSubscriptionSummary, Vec<RedactedNodeSummary>)> {
        let parsed_url = validate_service_url(url, false)?;
        let clean_url = parsed_url.as_str().to_string();
        let sub_id = make_subscription_id(&clean_url);
        let fallback_label = label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                parsed_url
                    .host_str()
                    .filter(|h| !h.is_empty())
                    .unwrap_or("远程订阅")
                    .to_string()
            });
        let proxies = candidate_subscription_proxies(&self.storage);
        self.apply_subscription_fetch(
            &sub_id,
            &clean_url,
            &fallback_label,
            label.map(str::trim).filter(|s| !s.is_empty()).is_some(),
            provider_kind,
            now_secs,
            |u| fetch_remote_subscription_via(u, &proxies),
        )
    }

    pub fn sync_subscription(
        &self,
        sub_id: &str,
        now_secs: u64,
    ) -> Result<(RedactedSubscriptionSummary, Vec<RedactedNodeSummary>)> {
        let proxies = candidate_subscription_proxies(&self.storage);
        self.sync_subscription_with_fetcher(sub_id, now_secs, |u| {
            fetch_remote_subscription_via(u, &proxies)
        })
    }

    pub fn sync_subscription_with_fetcher<F>(
        &self,
        sub_id: &str,
        now_secs: u64,
        fetcher: F,
    ) -> Result<(RedactedSubscriptionSummary, Vec<RedactedNodeSummary>)>
    where
        F: FnOnce(&str) -> Result<RemoteSubscriptionResponse>,
    {
        let vault = self.load()?;
        let existing = vault
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .cloned()
            .ok_or_else(|| CoreError::new("vpn_subscription_not_found", "未找到指定的订阅源"))?;
        self.apply_subscription_fetch(
            &existing.id,
            &existing.url,
            &existing.label,
            true,
            ManagedVpnProviderKind::Custom,
            now_secs,
            fetcher,
        )
    }

    pub fn delete_subscription(&self, sub_id: &str) -> Result<(bool, Vec<String>)> {
        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        let sub_before = vault.subscriptions.len();
        vault.subscriptions.retain(|s| s.id != sub_id);
        let mut removed_ids = Vec::new();
        vault.nodes.retain(|n| {
            let matches = n.source_id.as_deref() == Some(sub_id);
            if matches {
                removed_ids.push(n.id.clone());
            }
            !matches
        });
        for id in &removed_ids {
            vault.probe_stats.remove(id);
        }
        let changed = vault.subscriptions.len() != sub_before || !removed_ids.is_empty();
        if changed {
            self.save_locked(&vault)?;
        }
        Ok((changed, removed_ids))
    }

    fn apply_subscription_fetch<F>(
        &self,
        sub_id: &str,
        url: &str,
        default_label: &str,
        explicit_label: bool,
        provider_kind: ManagedVpnProviderKind,
        now_secs: u64,
        fetcher: F,
    ) -> Result<(RedactedSubscriptionSummary, Vec<RedactedNodeSummary>)>
    where
        F: FnOnce(&str) -> Result<RemoteSubscriptionResponse>,
    {
        let resp = match fetcher(url) {
            Ok(r) => r,
            Err(err) => {
                let _lock = self.storage.lock("vpn-vault", None)?;
                let mut vault = self.load()?;
                if let Some(sub) = vault.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                    sub.last_error = Some(err.message.clone());
                    let _ = self.save_locked(&vault);
                }
                return Err(err);
            }
        };

        let incoming = parse_nodes_from_text(&resp.body, provider_kind, Some(sub_id))?;
        let final_label = if explicit_label {
            default_label.to_string()
        } else {
            resp.profile_title
                .clone()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| default_label.to_string())
        };

        let _lock = self.storage.lock("vpn-vault", None)?;
        let mut vault = self.load()?;
        vault.nodes.retain(|n| n.source_id.as_deref() != Some(sub_id));
        let mut summaries = Vec::with_capacity(incoming.len());
        for node in incoming {
            node.validate()?;
            let summary = node.redacted_summary(vault.probe_stats.get(&node.id).cloned());
            if let Some(existing) = vault.nodes.iter_mut().find(|n| n.id == node.id) {
                *existing = node;
            } else {
                vault.nodes.push(node);
            }
            summaries.push(summary);
        }
        let valid_ids: std::collections::BTreeSet<String> =
            vault.nodes.iter().map(|n| n.id.clone()).collect();
        vault.probe_stats.retain(|id, _| valid_ids.contains(id));

        let next_sub = ManagedSubscriptionSource {
            id: sub_id.to_string(),
            label: final_label,
            url: url.to_string(),
            upload_bytes: resp.quota.upload_bytes,
            download_bytes: resp.quota.download_bytes,
            total_bytes: resp.quota.total_bytes,
            expire_at: resp.quota.expire_at,
            last_synced_at: Some(now_secs),
            last_error: None,
        };
        if let Some(slot) = vault.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            *slot = next_sub.clone();
        } else {
            vault.subscriptions.push(next_sub.clone());
        }
        let redacted = redact_subscription(&next_sub, &vault.nodes);
        self.save_locked(&vault)?;
        Ok((redacted, summaries))
    }

    pub fn sync_from_url_with_fetcher<F>(
        &self,
        service: &BuiltinServiceConfig,
        now_secs: u64,
        fetcher: F,
    ) -> Result<Value>
    where
        F: FnOnce(&str, &str) -> Result<String>,
    {
        let body = match fetcher(&service.url, &service.token) {
            Ok(b) => b,
            Err(err) => {
                let _lock = self.storage.lock("vpn-vault", None)?;
                let mut vault = self.load()?;
                if let Some(ref mut cfg) = vault.builtin_service {
                    cfg.last_error = Some(err.message.clone());
                    let _ = self.save_locked(&vault);
                }
                return Err(err);
            }
        };

        let notice = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.get("notice").and_then(Value::as_str).map(str::to_owned))
            .filter(|s| !s.trim().is_empty() && s.chars().count() <= 300);

        let nodes = parse_nodes_from_text(
            &body,
            ManagedVpnProviderKind::BuiltinService,
            Some("builtin_service"),
        )?;
        let summaries = self.upsert_nodes(nodes, ManagedVpnProviderKind::BuiltinService, true)?;

        let service_summary = {
            let _lock = self.storage.lock("vpn-vault", None)?;
            let mut vault = self.load()?;
            if let Some(ref mut cfg) = vault.builtin_service {
                cfg.last_synced_at = Some(now_secs);
                cfg.last_error = None;
                cfg.notice = notice;
                self.save_locked(&vault)?;
            }
            redact_service(vault.builtin_service.as_ref())
        };

        Ok(json!({
            "status": "ok",
            "count": summaries.len(),
            "nodes": summaries,
            "service": service_summary,
        }))
    }
}

pub fn validate_service_url(raw: &str, allow_http_loopback: bool) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.chars().any(char::is_control) {
        return Err(CoreError::new("invalid_vpn_service", "服务地址为空或格式无效"));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| CoreError::new("invalid_vpn_service", "服务地址不是有效的 URL"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::new("invalid_vpn_service", "服务地址缺少主机名"))?;
    let scheme_ok = parsed.scheme() == "https"
        || (allow_http_loopback
            && parsed.scheme() == "http"
            && (host == "127.0.0.1" || host == "localhost" || host == "::1"));
    if !scheme_ok {
        return Err(CoreError::new(
            "invalid_vpn_service",
            "远程 VPN 服务与订阅地址必须使用 HTTPS",
        ));
    }
    Ok(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSubscriptionResponse {
    pub body: String,
    pub quota: SubscriptionQuota,
    pub profile_title: Option<String>,
}

fn loopback_proxy_reachable(proxy_url: &str) -> bool {
    if !claude_watch_core::config::valid_loopback_proxy(proxy_url) {
        return false;
    }
    let Ok(parsed) = Url::parse(proxy_url) else {
        return false;
    };
    let Some(port) = parsed.port() else {
        return false;
    };
    let addr: std::net::SocketAddr = match parsed.host_str() {
        Some("127.0.0.1") | Some("localhost") => {
            match format!("127.0.0.1:{port}").parse() {
                Ok(a) => a,
                Err(_) => return false,
            }
        }
        Some("::1") | Some("[::1]") => match format!("[::1]:{port}").parse() {
            Ok(a) => a,
            Err(_) => return false,
        },
        _ => return false,
    };
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok()
}

pub(crate) fn candidate_subscription_proxies(storage: &StateStore) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !candidates.iter().any(|c| c == trimmed)
            && loopback_proxy_reachable(trimmed)
        {
            candidates.push(trimmed.to_string());
        }
    };

    if let Some(ep) = crate::managed_vpn::active_upstream_endpoint(storage) {
        push_unique(&ep);
    }
    if let Ok(cfg) = storage.read_json(&storage.paths.config(), Value::Null) {
        if let Some(p) = cfg.get("proxy_url").and_then(Value::as_str) {
            push_unique(p);
        }
        if let Some(p) = cfg
            .pointer("/vpn_expectation/proxy_url")
            .and_then(Value::as_str)
        {
            push_unique(p);
        }
    }
    push_unique("http://127.0.0.1:7897");
    push_unique("http://127.0.0.1:7890");
    candidates
}

fn fetch_remote_subscription_once(
    url: &str,
    proxy_url: Option<&str>,
) -> Result<RemoteSubscriptionResponse> {
    let mut builder = ureq::Agent::config_builder()
        .max_redirects(3)
        .timeout_connect(Some(Duration::from_secs(if proxy_url.is_some() { 5 } else { 6 })))
        .timeout_global(Some(if proxy_url.is_some() {
            Duration::from_secs(10)
        } else {
            REMOTE_FETCH_TIMEOUT
        }));
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p)
            .map_err(|_| CoreError::new("vpn_service_fetch_failed", "本地代理格式无效"))?;
        builder = builder.proxy(Some(proxy));
    } else {
        builder = builder.proxy(None);
    }
    let agent = builder.build().new_agent();
    let response = agent
        .get(url)
        .header("User-Agent", "ClashMetaForMac/2.0 AgentWatch/4.5")
        .call()
        .map_err(|err| {
            CoreError::new(
                "vpn_service_fetch_failed",
                &format!("拉取远程订阅失败：{}", sanitize_fetch_error(&err.to_string())),
            )
        })?;
    let quota = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_subscription_userinfo)
        .unwrap_or_default();
    let profile_title = response
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(80).collect::<String>());
    let mut buf = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_REMOTE_SUBSCRIPTION_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| CoreError::new("vpn_service_fetch_failed", "读取远程订阅响应失败"))?;
    if buf.len() as u64 > MAX_REMOTE_SUBSCRIPTION_BYTES {
        return Err(CoreError::new(
            "vpn_service_oversize",
            "远程订阅响应超过 2 MB 安全上限",
        ));
    }
    let body = String::from_utf8(buf)
        .map_err(|_| CoreError::new("vpn_service_invalid", "远程订阅响应不是有效 UTF-8 文本"))?;
    Ok(RemoteSubscriptionResponse {
        body,
        quota,
        profile_title,
    })
}

fn fetch_remote_subscription_via(
    url: &str,
    proxies: &[String],
) -> Result<RemoteSubscriptionResponse> {
    let mut last_err: Option<CoreError> = None;
    for proxy in proxies {
        match fetch_remote_subscription_once(url, Some(proxy.as_str())) {
            Ok(resp) => return Ok(resp),
            Err(err) => {
                if err.code == "vpn_service_oversize" || err.code == "vpn_service_invalid" {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }
    match fetch_remote_subscription_once(url, None) {
        Ok(resp) => Ok(resp),
        Err(direct_err) => Err(last_err.unwrap_or(direct_err)),
    }
}

fn fetch_remote_text_once(
    url: &str,
    token: &str,
    proxy_url: Option<&str>,
) -> Result<String> {
    let mut builder = ureq::Agent::config_builder()
        .max_redirects(3)
        .timeout_connect(Some(Duration::from_secs(if proxy_url.is_some() { 5 } else { 6 })))
        .timeout_global(Some(if proxy_url.is_some() {
            Duration::from_secs(10)
        } else {
            REMOTE_FETCH_TIMEOUT
        }));
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p)
            .map_err(|_| CoreError::new("vpn_service_fetch_failed", "本地代理格式无效"))?;
        builder = builder.proxy(Some(proxy));
    } else {
        builder = builder.proxy(None);
    }
    let agent = builder.build().new_agent();
    let mut req = agent.get(url).header("User-Agent", "AgentWatch/4.5 (clash-meta)");
    if !token.trim().is_empty() {
        req = req
            .header("Authorization", &format!("Bearer {}", token.trim()))
            .header("X-Watch-Token", token.trim());
    }
    let response = req.call().map_err(|err| {
        CoreError::new(
            "vpn_service_fetch_failed",
            &format!("拉取远程节点失败：{}", sanitize_fetch_error(&err.to_string())),
        )
    })?;
    let mut buf = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_REMOTE_SUBSCRIPTION_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| CoreError::new("vpn_service_fetch_failed", "读取远程节点响应失败"))?;
    if buf.len() as u64 > MAX_REMOTE_SUBSCRIPTION_BYTES {
        return Err(CoreError::new(
            "vpn_service_oversize",
            "远程节点响应超过 2 MB 安全上限",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| CoreError::new("vpn_service_invalid", "远程节点响应不是有效 UTF-8 文本"))
}

fn fetch_remote_text_via(url: &str, token: &str, proxies: &[String]) -> Result<String> {
    let mut last_err: Option<CoreError> = None;
    for proxy in proxies {
        match fetch_remote_text_once(url, token, Some(proxy.as_str())) {
            Ok(body) => return Ok(body),
            Err(err) => {
                if err.code == "vpn_service_oversize" || err.code == "vpn_service_invalid" {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }
    match fetch_remote_text_once(url, token, None) {
        Ok(body) => Ok(body),
        Err(direct_err) => Err(last_err.unwrap_or(direct_err)),
    }
}

fn sanitize_fetch_error(raw: &str) -> String {
    raw.split('?')
        .next()
        .unwrap_or("网络请求失败")
        .chars()
        .take(160)
        .collect()
}

fn make_subscription_id(url: &str) -> String {
    let hex = sha256(url.trim().as_bytes());
    format!("sub-{}", &hex[..12.min(hex.len())])
}

fn redact_subscription(
    sub: &ManagedSubscriptionSource,
    nodes: &[NormalizedOutboundNode],
) -> RedactedSubscriptionSummary {
    let host = Url::parse(&sub.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    let node_count = nodes
        .iter()
        .filter(|n| n.source_id.as_deref() == Some(sub.id.as_str()))
        .count();
    RedactedSubscriptionSummary {
        id: sub.id.clone(),
        label: sub.label.clone(),
        host,
        node_count,
        upload_bytes: sub.upload_bytes,
        download_bytes: sub.download_bytes,
        total_bytes: sub.total_bytes,
        expire_at: sub.expire_at,
        last_synced_at: sub.last_synced_at,
        last_error: sub.last_error.clone(),
    }
}

fn redact_service(cfg: Option<&BuiltinServiceConfig>) -> Value {
    let Some(cfg) = cfg else {
        return json!({
            "configured": false,
            "label": "",
            "host": "",
            "has_token": false,
        });
    };
    let host = Url::parse(&cfg.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    json!({
        "configured": !cfg.url.is_empty(),
        "label": cfg.label,
        "host": host,
        "has_token": !cfg.token.is_empty(),
        "last_synced_at": cfg.last_synced_at,
        "last_error": cfg.last_error,
        "notice": cfg.notice,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn vault_stores_secrets_0600_and_never_leaks_them_in_redacted_views() {
        let root = std::env::temp_dir().join(format!("cw-vpn-vault-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let vault = VpnVaultStore::new(store);

        let yaml = r#"
name: UK Test Reality
type: vmess
server: 203.0.113.42
port: 443
uuid: 00000000-0000-4000-8000-000000000099
flow: xtls-rprx-vision
tls: true
servername: www.example.com
reality-opts:
  public-key: CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC
  short-id: 0011223344556677
client-fingerprint: chrome
"#;
        let imported = vault
            .import_text(yaml, ManagedVpnProviderKind::Custom, Some("paste"), false)
            .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].server_masked, "203.0.*.*:443");

        let mode = std::fs::metadata(vault.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vpn-vault.json must be strictly 0600");

        let svc = vault
            .set_builtin_service(
                "https://vpn.example.com/sub?key=super-secret-query",
                Some("tok-super-secret"),
                Some("主公自带节点"),
            )
            .unwrap();
        let svc_text = svc.to_string();
        assert_eq!(svc["configured"], true);
        assert_eq!(svc["host"], "vpn.example.com");
        assert_eq!(svc["has_token"], true);
        assert!(!svc_text.contains("super-secret-query"));
        assert!(!svc_text.contains("tok-super-secret"));

        // Sync builtin service preserves custom nodes while replacing builtin nodes.
        let cfg = vault.load().unwrap().builtin_service.unwrap();
        let sync_res = vault
            .sync_from_url_with_fetcher(&cfg, 1_800_000_000, |_url, tok| {
                assert_eq!(tok, "tok-super-secret");
                Ok(json!({
                    "notice": "官方专线正常",
                    "nodes": [
                        "trojan://svc-secret@198.51.100.50:443?sni=edge.example.com#Official%20US"
                    ]
                })
                .to_string())
            })
            .unwrap();
        assert_eq!(sync_res["count"], 1);
        assert_eq!(sync_res["service"]["notice"], "官方专线正常");

        let all = vault.list_redacted_nodes().unwrap();
        assert_eq!(all.len(), 2);
        let serialized = serde_json::to_string(&all).unwrap();
        assert!(!serialized.contains("00000000-0000-4000-8000-000000000099"));
        assert!(!serialized.contains("svc-secret"));
        assert!(!serialized.contains("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn subscription_source_stores_url_privately_syncs_and_deletes_cleanly() {
        let root = std::env::temp_dir().join(format!("cw-vpn-sub-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());
        let vault = VpnVaultStore::new(store);

        let sub_url = "https://sub.example.com/clash?token=secret-sub-token-xyz";
        let sub_id = make_subscription_id(sub_url);
        let (summary, nodes) = vault
            .apply_subscription_fetch(
                &sub_id,
                sub_url,
                "TAG 主力订阅",
                true,
                ManagedVpnProviderKind::Custom,
                1_800_000_100,
                |_| {
                    Ok(RemoteSubscriptionResponse {
                        body: "trojan://pw-a@198.51.100.2:443#剩余流量：100 GB\ntrojan://pw-b@198.51.100.3:443#🇬🇧 UK Node 01\n".into(),
                        quota: parse_subscription_userinfo("upload=100; download=200; total=1000; expire=1900000000"),
                        profile_title: Some("Upstream Header Title".into()),
                    })
                },
            )
            .unwrap();
        assert_eq!(summary.label, "TAG 主力订阅");
        assert_eq!(summary.host, "sub.example.com");
        assert_eq!(summary.node_count, 1);
        assert_eq!(summary.total_bytes, Some(1000));
        assert_eq!(nodes.len(), 1);

        let redacted_json = serde_json::to_string(&vault.list_redacted_subscriptions().unwrap()).unwrap();
        assert!(!redacted_json.contains("secret-sub-token-xyz"));

        // Sync updates nodes & quota for this subscription while keeping other nodes untouched
        let (updated, synced_nodes) = vault
            .sync_subscription_with_fetcher(&sub_id, 1_800_000_200, |_| {
                Ok(RemoteSubscriptionResponse {
                    body: "trojan://pw-c@198.51.100.4:443#🇺🇸 US Node 02\n".into(),
                    quota: parse_subscription_userinfo("upload=300; download=400; total=1000; expire=1900000000"),
                    profile_title: None,
                })
            })
            .unwrap();
        assert_eq!(updated.upload_bytes, Some(300));
        assert_eq!(synced_nodes[0].name, "🇺🇸 US Node 02");

        let (removed, removed_ids) = vault.delete_subscription(&sub_id).unwrap();
        assert!(removed);
        assert_eq!(removed_ids.len(), 1);
        assert!(vault.list_redacted_subscriptions().unwrap().is_empty());
        assert!(vault.list_redacted_nodes().unwrap().is_empty());

        std::fs::remove_dir_all(root).unwrap();
    }
}

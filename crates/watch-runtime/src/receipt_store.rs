//! Persists receipts under the same observations lock used by the legacy backend.
//! The caller must supply a freshly sampled local context, not a saved target config.
use crate::storage::StateStore;
use claude_watch_core::{
    error::{CoreError, Result},
    receipts,
    risk::{self, SessionRiskInput},
};
use serde_json::{json, Value};

pub struct ReceiptStore {
    pub storage: StateStore,
}
impl ReceiptStore {
    pub(crate) fn lock_observations(&self) -> Result<crate::storage::OperationLock> {
        self.storage.lock("observations", None)
    }
    /// Collection reuse is checked against the persisted sample and its original time.
    pub fn probe_is_fresh(&self, kind: claude_watch_core::evidence::ProbeKind, context: &str,
        current_ip: Option<&str>, now: f64, since: Option<f64>) -> bool {
        use claude_watch_core::evidence::ProbeKind;
        let (file, stamp, context_key) = match kind {
            ProbeKind::Dns => ("dns-leak-receipt.json", "finished_at", "context"),
            ProbeKind::WebRtc => ("webrtc-risk-receipt.json", "sampled_at", "context_id"),
        };
        self.storage.read_json(&self.storage.paths.base().join(file), Value::Null).ok().is_some_and(|v| {
            let status = match kind {
                ProbeKind::Dns => self.dns_status_for_network(context, current_ip, false, now, |t| format!("{t:.0}")),
                ProbeKind::WebRtc => self.webrtc_status_for_network(context, current_ip, now),
            };
            let ip_mismatch = current_ip.is_some_and(|cur| {
                v.get("network_egress_ip").and_then(Value::as_str).is_some_and(|old| old != cur)
            });
            if ip_mismatch {
                return false;
            }
            matches!(status["state"].as_str(), Some("ok" | "fail")) && v["status"] == "complete"
                && v[context_key] == context && v[stamp].as_f64().is_some_and(|t|
                    ((0.0..kind.refresh_age()).contains(&(now - t)) || receipts::network_reusable(&v, context, current_ip))
                        && since.is_none_or(|s| t >= s))
        })
    }
    /// A UI projection of the same persisted evidence used by audits. Historical
    /// addresses are explicitly separate from the current verdict and expiry.
    pub fn evidence_item(&self, kind: claude_watch_core::evidence::ProbeKind,
        context: &str, purpose: claude_watch_core::evidence::EvidencePurpose,
        expected_ip: Option<&str>, current_ip: Option<&str>, now: f64) -> Result<Value> {
        use claude_watch_core::evidence::{EvidencePurpose, ProbeKind};
        let (dns, rtc) = self.probe_receipts();
        let receipt = if kind == ProbeKind::Dns { dns } else { rtc };
        let stored = receipt["schema"] == 1 && receipt["context_id"].as_str() == Some(context);
        let status = match kind {
            ProbeKind::Dns => self.dns_status_for_network(context, current_ip, purpose == EvidencePurpose::Launch, now, |t| format!("{t:.0}")),
            ProbeKind::WebRtc => receipts::webrtc_status_for_network(&receipt, context, current_ip, now),
        };
        let receipt = if stored { receipt } else { Value::Null };
        let sampled = receipt[if kind == ProbeKind::Dns { "finished_at" } else { "sampled_at" }].as_f64();
        let reusable = status["state"] == "ok" && receipts::network_reusable(&receipt, context, current_ip);
        let valid_until = if reusable { None } else { sampled.map(|v| v + purpose.max_age(kind)) };
        let within_age = reusable || sampled.is_some_and(|v| (0.0..=purpose.max_age(kind)).contains(&(now-v)));
        let state = if within_age { status["state"].as_str().unwrap_or("unknown") } else { "unknown" };
        let timeout = receipt["status"] == "timeout" || receipt["errors"].as_array().is_some_and(|v|
            v.iter().any(|e| matches!(e["code"].as_str(), Some("timeout" | "evidence_timeout"))));
        let code = if timeout { "timeout" } else if !within_age { "evidence_expired" }
            else { receipt.pointer("/comparison/reason").and_then(Value::as_str).unwrap_or(state) };
        let detail = if timeout { "本轮检测超时；历史结果仅供参考，不能代替本轮检测" }
            else if !within_age { "检测结果缺失或已过期，请重新检测" }
            else { status["detail"].as_str().unwrap_or("检测尚未完成") };
        let probe = Self::display_probe(kind, &receipt);
        let historical = if status["display_cached"] == true {
            Self::display_probe(kind, &status["display_receipt"])
        } else { Value::Null };
        let diagnostic = if kind == ProbeKind::WebRtc {
            receipts::expected_ip_diagnostic(&receipt["observations"], expected_ip.unwrap_or(""))?
        } else { Value::Null };
        Ok(json!({"state":state,"code":code,"detail":detail,"valid_until":valid_until,"validity":if reusable {"network"} else {"time"},
            "stored":stored,"receipt":receipt,"probe":probe,
            "display_probe":historical,"diagnostic":diagnostic}))
    }
    fn display_probe(kind: claude_watch_core::evidence::ProbeKind, receipt: &Value) -> Value {
        use claude_watch_core::evidence::ProbeKind;
        let Some(finished) = receipt[if kind == ProbeKind::Dns { "finished_at" } else { "sampled_at" }].as_f64() else { return Value::Null };
        let mut observations = receipt["observations"].as_array().cloned().unwrap_or_default();
        if let Some(locals) = receipt.get("local_observations").and_then(Value::as_array) {
            observations.extend(locals.iter().cloned());
        }
        let default_scope = match kind {
            ProbeKind::Dns => "原生多源权威 DNS 递归出口检测",
            ProbeKind::WebRtc => "原生 ICE 网卡与双栈 STUN 候选检测",
        };
        json!({"kind":kind.label(),"status":receipt["status"],
            "startedAt":receipt["started_at"].as_f64().unwrap_or(finished),"finishedAt":finished,
            "scope":receipt["scope"].as_str().unwrap_or(default_scope),
            "observations":observations,
            "errors":receipt["errors"].as_array().cloned().unwrap_or_default(),
            "contextChanged":receipt.pointer("/comparison/reason").is_some_and(|v| v=="context_changed"),"details":[]})
    }
    pub fn record_dns(
        &self,
        probe: &Value,
        local: &Value,
        expected: Option<&str>,
        now: f64,
    ) -> Result<Value> {
        let receipt = receipts::record_dns(probe, local, expected, now)?;
        let _lock = self.lock_observations()?;
        self.require_latest("dns-leak-receipt.json", "finished_at", &receipt)?;
        if self.retain_success("dns-leak-receipt.json", &receipt, now) { return Ok(receipt); }
        self.storage.atomic_json(
            &self.storage.paths.base().join("dns-leak-receipt.json"),
            &receipt,
        )?;
        if receipts::dns_last_valid(&receipt, receipt["context"].as_str().unwrap_or(""), now) {
            self.storage.atomic_json(
                &self.storage.paths.base().join("dns-leak-last-valid.json"),
                &receipt,
            )?;
        }
        Ok(receipt)
    }
    pub fn record_webrtc(
        &self,
        probe: &Value,
        local: &Value,
        expected: Option<&str>,
        now: f64,
    ) -> Result<Value> {
        let receipt = receipts::record_webrtc(probe, local, expected, now)?;
        let _lock = self.lock_observations()?;
        self.require_latest("webrtc-risk-receipt.json", "sampled_at", &receipt)?;
        if self.retain_success("webrtc-risk-receipt.json", &receipt, now) { return Ok(receipt); }
        self.storage.atomic_json(
            &self.storage.paths.base().join("webrtc-risk-receipt.json"),
            &receipt,
        )?;
        Ok(receipt)
    }
    // A failed sampler is not a new network verdict. Preserve the original
    // successful receipt and its time; callers report the failed attempt separately.
    fn retain_success(&self, file: &str, next: &Value, now: f64) -> bool {
        let state = next["comparison"]["state"].as_str().or_else(|| next["risk"]["state"].as_str());
        if state != Some("unknown") { return false; }
        let previous = self.storage.read_json(&self.storage.paths.base().join(file), Value::Null).unwrap_or(Value::Null);
        let context = next["context_id"].as_str().unwrap_or("");
        let ip = next["network_egress_ip"].as_str();
        let status = if file.starts_with("dns") {
            receipts::dns_status_for_network(&previous, &Value::Null, context, ip, false, now, |t| t.to_string())
        } else { receipts::webrtc_status_for_network(&previous, context, ip, now) };
        status["state"] == "ok" && receipts::network_reusable(&previous, context, ip)
    }
    pub fn record_stun(&self, probe: &Value, context: &str, now: f64) -> Result<Value> {
        self.record_stun_for_network(probe, context, None, now)
    }
    pub fn record_stun_for_network(
        &self,
        probe: &Value,
        context: &str,
        current_ip: Option<&str>,
        now: f64,
    ) -> Result<Value> {
        let receipt = receipts::record_stun_for_network(probe, context, current_ip, now)?;
        let _lock = self.lock_observations()?;
        self.require_latest("stun-receipt.json", "sampled_at", &receipt)?;
        self.storage.atomic_json(
            &self.storage.paths.base().join("stun-receipt.json"),
            &receipt,
        )?;
        Ok(receipt)
    }
    /// A fresh, context-bound observation is reused; anything else returns
    /// `None` so the caller probes again instead of presenting stale facts.
    pub fn stun_fact(&self, context: &str, now: f64) -> Option<Value> {
        self.stun_fact_for_network(context, None, now)
    }
    pub fn stun_fact_for_network(
        &self,
        context: &str,
        current_ip: Option<&str>,
        now: f64,
    ) -> Option<Value> {
        let receipt = self
            .storage
            .read_json(
                &self.storage.paths.base().join("stun-receipt.json"),
                json!({}),
            )
            .ok()?;
        receipts::stun_fact_for_network(&receipt, context, current_ip, now)
    }
    fn require_latest(&self, file: &str, time_key: &str, next: &Value) -> Result<()> {
        let previous = self
            .storage
            .read_json(&self.storage.paths.base().join(file), json!({}))?;
        if previous[time_key]
            .as_f64()
            .zip(next[time_key].as_f64())
            .is_some_and(|(old, new)| old > new)
        {
            return Err(CoreError::new(
                "superseded_receipt",
                "更晚的检测结果已保存，未用迟到结果覆盖",
            ));
        }
        if previous[time_key].as_f64() == next[time_key].as_f64()
            && previous.is_object()
            && previous != *next
        {
            let allow_ip_binding_upgrade = file == "stun-receipt.json"
                && previous.get("network_egress_ip").is_none()
                && next.get("network_egress_ip").is_some();
            let normalize = |value: &Value| {
                let mut value = value.clone();
                if let Some(object) = value.as_object_mut() {
                    for key in [
                        "recorded_at",
                        "observed_at",
                        "display_expires_at",
                        "launch_expires_at",
                    ] {
                        object.remove(key);
                    }
                    if allow_ip_binding_upgrade {
                        object.remove("network_egress_ip");
                    }
                }
                value
            };
            if normalize(&previous) != normalize(next) {
                return Err(CoreError::new(
                    "receipt_conflict",
                    "同一采样时间的回执内容冲突，未覆盖",
                ));
            }
        }
        Ok(())
    }
    pub fn dns_status(
        &self,
        context: &str,
        launch: bool,
        now: f64,
        stamp: impl Fn(f64) -> String,
    ) -> Value {
        self.dns_status_for_network(context, None, launch, now, stamp)
    }
    pub fn dns_status_for_network(&self, context: &str, current_ip: Option<&str>, launch: bool,
        now: f64, stamp: impl Fn(f64) -> String) -> Value {
        let receipt = self
            .storage
            .read_json(
                &self.storage.paths.base().join("dns-leak-receipt.json"),
                json!({}),
            )
            .unwrap_or_else(|_| json!({}));
        let cached = self
            .storage
            .read_json(
                &self.storage.paths.base().join("dns-leak-last-valid.json"),
                json!({}),
            )
            .unwrap_or_else(|_| json!({}));
        let mut status = receipts::dns_status_for_network(&receipt, &cached, context, current_ip, launch, now, stamp);
        status["network_state"] = json!(receipts::network_state(&receipt, context, current_ip));
        status
    }
    pub fn webrtc_status(&self, context: &str, now: f64) -> Value {
        self.webrtc_status_for_network(context, None, now)
    }
    pub fn webrtc_status_for_network(&self, context: &str, current_ip: Option<&str>, now: f64) -> Value {
        match self.storage.read_json(
            &self.storage.paths.base().join("webrtc-risk-receipt.json"),
            json!({}),
        ) {
            Ok(receipt) => {
                let mut status = receipts::webrtc_status_for_network(&receipt, context, current_ip, now);
                status["network_state"] = json!(receipts::network_state(&receipt, context, current_ip));
                status["receipt"] = receipt;
                status
            },
            Err(_) => json!({"state":"unknown","detail":"WebRTC 回执不可读取"}),
        }
    }
    /// The guard/launch path builds risk from persisted, context-bound receipts;
    /// callers cannot inject a bare `{state:"safe"}` value.
    /// Raw probe receipts used to fingerprint the exit path. Unlike the
    /// derived statuses these keep the original country and candidate lists.
    pub fn probe_receipts(&self) -> (Value, Value) {
        let dns = self
            .storage
            .read_json(
                &self.storage.paths.base().join("dns-leak-receipt.json"),
                json!({}),
            )
            .unwrap_or_else(|_| json!({}));
        let webrtc = self
            .storage
            .read_json(
                &self.storage.paths.base().join("webrtc-risk-receipt.json"),
                json!({}),
            )
            .unwrap_or_else(|_| json!({}));
        (dns, webrtc)
    }
    /// Running-session drift verdict against the baseline stored in the
    /// session extra map. Absolute probe verdicts no longer close sessions;
    /// only a change relative to the session's own baseline does.
    pub fn probe_drift_risk(&self, extra: &Value, now: f64) -> Value {
        self.probe_drift_risk_for_network(extra, None, None, now)
    }

    pub fn probe_drift_risk_for_network(
        &self,
        extra: &Value,
        context_id: Option<&str>,
        current_ip: Option<&str>,
        now: f64,
    ) -> Value {
        let empty: Vec<String> = Vec::new();
        let baseline_dns = extra
            .get("baseline_dns_countries")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| empty.clone());
        let baseline_webrtc = extra
            .get("baseline_webrtc_addresses")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| empty.clone());
        let (dns, webrtc) = self.probe_receipts();
        claude_watch_core::risk::probe_drift_for_network(
            &baseline_dns,
            &baseline_webrtc,
            &dns,
            &webrtc,
            context_id,
            current_ip,
            now,
        )
    }

    pub fn session_risk(&self, context: &str, current_ip: Option<&str>, now: f64) -> Value {
        let dns = self.dns_status_for_network(context, current_ip, true, now, |v| format!("{v:.0}"));
        let webrtc = self.webrtc_status_for_network(context, current_ip, now);
        let names = ["last-environment-detection.json", "last-audit.json"];
        let environment: Vec<_> = names
            .iter()
            .filter_map(|name| {
                self.storage
                    .read_json(&self.storage.paths.base().join(name), json!({}))
                    .ok()
            })
            .collect();
        risk::session_risk(&SessionRiskInput {
            dns: &dns,
            webrtc: &webrtc,
            environment_receipts: &environment,
            context_id: context,
            current_ip,
            now,
        })
    }
}

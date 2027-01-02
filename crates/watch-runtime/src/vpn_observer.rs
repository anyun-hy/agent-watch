//! Read-only VPN state observer and single authority for `VpnEpoch` / `sample_seq`.
//!
//! Watch never mutates VPN configuration, switches nodes/modes, or overwrites
//! `VpnExpectation` from observations. Same-content refreshes advance `sample_seq`
//! only; any effective VPN state change, source restart, or invalidation advances
//! `VpnEpoch.change_generation`.

use crate::{
    commands::{ReadCommand, ReadRunner},
    local_http::Client,
    storage::StateStore,
};
use agent_watch_core::{
    channel::CLOCK_ROLLBACK_TOLERANCE_SECONDS,
    error::{CoreError, Result},
    tag_config::Credentials,
    tag_flow::{listener_fallback_for_port, CommandEvidence},
    vpn::{
        compare_vpn, normalize_loopback_http_endpoint, ObservationConsistency, ObservedField,
        VpnEpoch, VpnExpectation, VpnMatch, VpnObservation,
    },
};
use std::time::{Duration, Instant};
use subprocess::{Exec, Job, Redirection};
use url::Url;
use uuid::Uuid;

pub const DEFAULT_VPN_OBSERVATION_TTL_SECONDS: f64 = 60.0;
pub const VPN_OBSERVATION_RENEWAL_LEAD_SECONDS: f64 = 15.0;
/// Leave time for publication and consumption inside the unchanged evidence TTL.
pub const VPN_OBSERVATION_BUDGET: Duration = Duration::from_millis(2500);
pub const RULES_CACHE_TTL_SECONDS: f64 = 60.0;

#[derive(Debug, Clone, PartialEq)]
pub struct VpnObservationTransition {
    pub observation: VpnObservation,
    pub verdict: VpnMatch,
    pub epoch_changed: bool,
    pub verdict_changed: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct CachedRulesDigest {
    source_instance: Option<String>,
    source_revision: Option<String>,
    digest: String,
    cached_at: f64,
}

/// Single authority for `VpnEpoch` (`observer_boot_id` + `change_generation`) and
/// `sample_seq`. Rejects stale or out-of-order samples and ensures that a
/// same-content refresh never rotates `VpnEpoch`.
#[derive(Debug, Clone)]
pub struct VpnObservationState {
    observer_boot_id: String,
    change_generation: u64,
    last_sample_seq: u64,
    current: Option<VpnObservation>,
    last_verdict: Option<VpnMatch>,
    cached_rules_digest: Option<CachedRulesDigest>,
}

impl Default for VpnObservationState {
    fn default() -> Self {
        Self::new(format!("vpn-obs-{}", Uuid::new_v4()))
    }
}

impl VpnObservationState {
    pub fn new(observer_boot_id: impl Into<String>) -> Self {
        let boot_id = observer_boot_id.into();
        let boot_id = if boot_id.trim().is_empty() {
            format!("vpn-obs-{}", Uuid::new_v4())
        } else {
            boot_id
        };
        Self {
            observer_boot_id: boot_id,
            change_generation: 1,
            last_sample_seq: 0,
            current: None,
            last_verdict: None,
            cached_rules_digest: None,
        }
    }

    pub fn observer_boot_id(&self) -> &str {
        &self.observer_boot_id
    }

    pub fn change_generation(&self) -> u64 {
        self.change_generation
    }

    pub fn last_sample_seq(&self) -> u64 {
        self.last_sample_seq
    }

    pub fn current_epoch(&self) -> VpnEpoch {
        VpnEpoch::new(self.observer_boot_id.clone(), self.change_generation)
    }

    pub fn current_observation(&self) -> Option<&VpnObservation> {
        self.current.as_ref()
    }

    pub fn allocate_sample_seq(&mut self) -> u64 {
        self.last_sample_seq = self.last_sample_seq.saturating_add(1);
        self.last_sample_seq
    }

    pub fn needs_rules_refresh(&self, expectation: &VpnExpectation, now: f64) -> bool {
        if expectation.expected_rules_digest.is_none() {
            return false;
        }
        match self.cached_rules_digest {
            Some(ref cached)
                if now.is_finite()
                    && cached.cached_at.is_finite()
                    && now >= cached.cached_at
                    && now + VPN_OBSERVATION_RENEWAL_LEAD_SECONDS < cached.cached_at + RULES_CACHE_TTL_SECONDS =>
            {
                if let Some(ref prev) = self.current {
                    if prev.source_instance != cached.source_instance
                        || prev.source_revision != cached.source_revision
                    {
                        return true;
                    }
                }
                false
            }
            _ => true,
        }
    }

    pub fn invalidate_rules_cache(&mut self) {
        self.cached_rules_digest = None;
    }

    /// Marks the current VPN observation as invalidated due to a network change,
    /// config file mutation, sleep/wake, or controller failure, immediately
    /// advancing `change_generation`.
    pub fn invalidate(
        &mut self,
        reason: impl Into<String>,
        expectation: &VpnExpectation,
        now: f64,
    ) -> VpnObservationTransition {
        let reason = reason.into();
        self.change_generation = self.change_generation.saturating_add(1);
        self.last_sample_seq = self.last_sample_seq.saturating_add(1);
        self.cached_rules_digest = None;
        let epoch = self.current_epoch();
        let obs = VpnObservation {
            source: expectation.proxy_mode.clone(),
            source_instance: None,
            source_revision: None,
            upstream_endpoint: None,
            upstream_protocol: ObservedField::Unknown(reason.clone()),
            running_mode: ObservedField::Unknown(reason.clone()),
            tun_enabled: ObservedField::Unknown(reason.clone()),
            system_proxy_enabled: ObservedField::Unknown(reason.clone()),
            selected_group: ObservedField::Unknown(reason.clone()),
            selected_node: ObservedField::Unknown(reason.clone()),
            proxy_chain: ObservedField::Unknown(reason.clone()),
            rules_digest: ObservedField::Unknown(reason.clone()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS,
            consistency: ObservationConsistency::Unavailable(reason.clone()),
            source_error: Some(reason),
            sample_seq: self.last_sample_seq,
            epoch,
        };
        let verdict = compare_vpn(expectation, &obs, now);
        let verdict_changed = self.last_verdict.as_ref() != Some(&verdict);
        self.current = Some(obs.clone());
        self.last_verdict = Some(verdict.clone());
        VpnObservationTransition {
            observation: obs,
            verdict,
            epoch_changed: true,
            verdict_changed,
        }
    }

    fn effective_fields_equal(a: &VpnObservation, b: &VpnObservation) -> bool {
        let revision_equal = match (&a.source_revision, &b.source_revision) {
            (Some(ra), Some(rb)) => ra == rb,
            (None, None) => true,
            _ => false,
        };
        a.source == b.source
            && a.source_instance == b.source_instance
            && revision_equal
            && a.upstream_endpoint == b.upstream_endpoint
            && a.upstream_protocol == b.upstream_protocol
            && a.running_mode == b.running_mode
            && a.tun_enabled == b.tun_enabled
            && a.system_proxy_enabled == b.system_proxy_enabled
            && a.selected_group == b.selected_group
            && a.selected_node == b.selected_node
            && a.proxy_chain == b.proxy_chain
            && a.rules_digest == b.rules_digest
            && a.source_error == b.source_error
            && a.consistency.is_consistent() == b.consistency.is_consistent()
    }

    fn confirmed_fields_changed(a: &VpnObservation, b: &VpnObservation) -> bool {
        fn known<T: PartialEq>(a: &ObservedField<T>, b: &ObservedField<T>) -> bool {
            matches!((a, b), (ObservedField::Known(a), ObservedField::Known(b)) if a != b)
        }
        fn present<T: PartialEq>(a: &Option<T>, b: &Option<T>) -> bool {
            matches!((a, b), (Some(a), Some(b)) if a != b)
        }
        a.source != b.source
            || present(&a.source_instance, &b.source_instance)
            || present(&a.source_revision, &b.source_revision)
            || present(&a.upstream_endpoint, &b.upstream_endpoint)
            || known(&a.upstream_protocol, &b.upstream_protocol)
            || known(&a.running_mode, &b.running_mode)
            || known(&a.tun_enabled, &b.tun_enabled)
            || known(&a.system_proxy_enabled, &b.system_proxy_enabled)
            || known(&a.selected_group, &b.selected_group)
            || known(&a.selected_node, &b.selected_node)
            || known(&a.proxy_chain, &b.proxy_chain)
            || known(&a.rules_digest, &b.rules_digest)
    }

    pub fn healthy(sample: &VpnObservation) -> bool {
        sample.consistency.is_consistent() && sample.source_error.is_none() && sample.source_instance.is_some()
    }

    /// Validates and applies a read-only observation sample.
    /// Rejects stale, out-of-order, or foreign-boot-id samples.
    pub fn apply_sample(
        &mut self,
        mut sample: VpnObservation,
        expectation: &VpnExpectation,
        now: f64,
    ) -> Result<VpnObservationTransition> {
        if !sample.epoch.observer_boot_id.is_empty()
            && sample.epoch.observer_boot_id != self.observer_boot_id
        {
            return Err(CoreError::new(
                "stale_observer_boot_id",
                "VPN 观测样本来自旧观察器实例，已拒绝",
            ));
        }
        if sample.sample_seq == 0 {
            sample.sample_seq = self.allocate_sample_seq();
        } else if sample.sample_seq <= self.last_sample_seq {
            return Err(CoreError::new(
                "stale_or_out_of_order_vpn_sample",
                "VPN 观测样本序号乱序或已过期，已拒绝",
            ));
        } else {
            self.last_sample_seq = sample.sample_seq;
        }

        if !now.is_finite()
            || !sample.sample_started_at.is_finite()
            || !sample.observed_at.is_finite()
            || !sample.valid_until.is_finite()
            || sample.sample_started_at <= 0.0
            || sample.observed_at < sample.sample_started_at
            || sample.valid_until <= sample.observed_at
            || sample.observed_at > now + CLOCK_ROLLBACK_TOLERANCE_SECONDS
        {
            return Err(CoreError::new(
                "invalid_vpn_sample_timestamps",
                "VPN 观测样本时间戳无效或晚于接收时钟，已拒绝",
            ));
        }

        let is_healthy = Self::healthy(&sample);
        if !is_healthy {
            self.cached_rules_digest = None;
        }

        // Invalidate cached rules_digest BEFORE reusing it if source_instance or base config
        // revision changed compared to either the previous observation or the cached entry itself.
        // Selector-only changes (`|sel:...`) rotate `VpnEpoch` via `effective_fields_equal`
        // without discarding a still-valid `/rules` digest when the rule table itself did not reload.
        fn base_rev(rev: &Option<String>) -> Option<&str> {
            rev.as_deref()
                .map(|s| s.split("|sel:").next().unwrap_or(""))
                .filter(|s| !s.is_empty())
        }
        let source_identity_changed = self.current.as_ref().is_some_and(|prev| {
            prev.source_instance != sample.source_instance
                || base_rev(&prev.source_revision) != base_rev(&sample.source_revision)
        }) || self.cached_rules_digest.as_ref().is_some_and(|cached| {
            cached.source_instance != sample.source_instance
                || base_rev(&cached.source_revision) != base_rev(&sample.source_revision)
        });
        if source_identity_changed {
            self.cached_rules_digest = None;
        }

        // Fill rules_digest from cache ONLY if still valid and bound to the same source_instance + source_revision
        if matches!(
            &sample.rules_digest,
            ObservedField::Unknown(reason) if reason == "controller_rules_not_sampled"
        ) {
            if let Some(ref cached) = self.cached_rules_digest {
                if now >= cached.cached_at && (now - cached.cached_at) < RULES_CACHE_TTL_SECONDS {
                    sample.rules_digest = ObservedField::Known(cached.digest.clone());
                    sample.valid_until = sample.valid_until.min(cached.cached_at + RULES_CACHE_TTL_SECONDS);
                }
            } else if source_identity_changed {
                sample.rules_digest =
                    ObservedField::Unknown("rules_digest_invalidated_on_source_change".into());
            }
        } else if let ObservedField::Known(ref digest) = sample.rules_digest {
            if is_healthy {
                self.cached_rules_digest = Some(CachedRulesDigest {
                    source_instance: sample.source_instance.clone(),
                    source_revision: sample.source_revision.clone(),
                    digest: digest.clone(),
                    cached_at: sample.observed_at,
                });
            }
        }

        let epoch_changed = match &self.current {
            None => {
                // First observation uses initial change_generation (1) if healthy,
                // or increments if unhealthy.
                if !is_healthy {
                    self.change_generation = self.change_generation.saturating_add(1);
                    true
                } else {
                    false
                }
            }
            Some(prev) => {
                // Re-establishing facts after the previous observation expired also rotates epoch
                // so any diagnostic/recovery started before the gap is invalidated.
                let prev_expired = !prev.is_fresh(sample.sample_started_at);
                let prev_healthy = Self::healthy(prev);
                // Evidence loss invalidates once; another failed read is not a
                // newly observed VPN change. Known changes still rotate even
                // during an outage, and recovery always needs a new epoch.
                let changed = if !prev_healthy && !is_healthy {
                    Self::confirmed_fields_changed(prev, &sample)
                } else {
                    prev_healthy != is_healthy || prev_expired || !Self::effective_fields_equal(prev, &sample)
                };
                if changed {
                    self.change_generation = self.change_generation.saturating_add(1);
                    true
                } else {
                    false
                }
            }
        };

        sample.epoch = self.current_epoch();
        let verdict = compare_vpn(expectation, &sample, now);
        let verdict_changed = self.last_verdict.as_ref() != Some(&verdict);
        self.current = Some(sample.clone());
        self.last_verdict = Some(verdict.clone());

        Ok(VpnObservationTransition {
            observation: sample,
            verdict,
            epoch_changed,
            verdict_changed,
        })
    }
}

pub trait VpnSourceReader: Send + Sync {
    fn read_observation(
        &self,
        expectation: &VpnExpectation,
        include_rules: bool,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
    ) -> VpnObservation;
}

pub type KernelTunProbe = std::sync::Arc<dyn Fn(Instant) -> Option<bool> + Send + Sync>;

/// Read-only HTTP controller reader that queries a local Mihomo/Clash controller
/// (`/configs`, `/proxies`, and optional `/rules`) without touching `/connections`
/// or modifying any external state.
pub struct HttpControllerVpnReader {
    pub source_name: String,
    pub source_instance_override: Option<String>,
    pub source_pid: Option<u32>,
    pub client: Client,
    pub tun_override: Option<ObservedField<bool>>,
    pub system_proxy_override: Option<ObservedField<bool>>,
    /// Preferred cross-user owner lookup, bounded by the remaining sample budget.
    pub listener_owner_probe: Option<ListenerOwnerProbe>,
    pub listener_snapshot_probe: Option<ListenerSnapshotProbe>,
    /// Optional live kernel `utun` route probe used to cross-verify controller
    /// `tun.enable == true` against macOS routing tables.
    pub kernel_tun_probe: Option<KernelTunProbe>,
}

impl HttpControllerVpnReader {
    pub fn new(
        source_name: impl Into<String>,
        source_instance: impl Into<String>,
        credentials: Credentials,
    ) -> Self {
        let inst = source_instance.into();
        Self {
            source_name: source_name.into(),
            source_instance_override: (!inst.trim().is_empty()).then_some(inst),
            source_pid: None,
            client: Client::new(credentials).with_timeout(Duration::from_millis(800)),
            tun_override: None,
            system_proxy_override: None,
            listener_owner_probe: None,
            listener_snapshot_probe: None,
            kernel_tun_probe: None,
        }
    }

    pub fn new_live(source_name: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            source_name: source_name.into(),
            source_instance_override: None,
            source_pid: None,
            client: Client::new(credentials).with_timeout(Duration::from_millis(800)),
            tun_override: None,
            system_proxy_override: None,
            listener_owner_probe: None,
            listener_snapshot_probe: None,
            kernel_tun_probe: None,
        }
    }

    pub fn with_keep_alive(mut self, keep_alive: bool) -> Self {
        self.client = self.client.with_keep_alive(keep_alive);
        self
    }

    pub fn with_kernel_tun_probe(mut self, probe: KernelTunProbe) -> Self {
        self.kernel_tun_probe = Some(probe);
        self
    }

    pub fn with_live_kernel_tun_probe(self) -> Self {
        self.with_keep_alive(true)
            .with_kernel_tun_probe(std::sync::Arc::new(sample_macos_kernel_tun_active))
    }

    pub fn with_listener_owner_probe(mut self, probe: ListenerOwnerProbe) -> Self {
        self.listener_owner_probe = Some(probe);
        self
    }

    pub fn with_listener_snapshot_probe(self, probe: Box<dyn Fn(Duration) -> Option<KernelListenerSnapshot> + Send + Sync>) -> Self {
        self.with_listener_snapshot_result(Box::new(move |timeout| probe(timeout)
            .ok_or_else(|| CoreError::new("vpn_listener_unavailable", "系统监听采样不可用"))))
    }

    pub fn with_listener_snapshot_result(mut self, probe: ListenerSnapshotProbe) -> Self {
        self.listener_snapshot_probe = Some(probe);
        self
    }

    pub fn with_source_pid(mut self, pid: u32) -> Self {
        self.source_pid = Some(pid);
        self
    }

    fn verify_source_instance(
        &self,
        upstream_endpoint: Option<&str>,
        probe: Option<&dyn Fn(u16, Duration) -> Option<u32>>,
        deadline: Instant,
    ) -> Option<String> {
        if Instant::now() >= deadline {
            return None;
        }
        if let Some(pid) = self.source_pid {
            let proc_id = agent_watch_system::inspect_process_identity(pid)?;
            return Some(format!(
                "pid:{}:{}:{}",
                proc_id.pid, proc_id.start_seconds, proc_id.start_microseconds
            ));
        }
        if let Some(ref raw) = self.source_instance_override {
            let rest = raw.strip_prefix("pid:")?;
            let parts: Vec<&str> = rest.split(':').collect();
            let pid = parts.first().and_then(|s| s.parse::<u32>().ok())?;
            let proc_id = agent_watch_system::inspect_process_identity(pid)?;
            if parts.len() >= 3 {
                let exp_sec = parts[1].parse::<u64>().ok()?;
                let exp_usec = parts[2].parse::<u32>().ok()?;
                if proc_id.start_seconds != exp_sec || proc_id.start_microseconds != exp_usec {
                    return None;
                }
            }
            return Some(format!(
                "pid:{}:{}:{}",
                proc_id.pid, proc_id.start_seconds, proc_id.start_microseconds
            ));
        }
        // The VPN core may run under another user (TAG starts Mihomo as root via
        // its privileged helper). Query the authoritative cross-user listener
        // evidence first; walking every same-UID process and FD cannot find it.
        // A missing/ambiguous owner fails closed instead of a slower, weaker
        // same-user fallback overriding the kernel result.
        let probe = probe?;
        let mut ports = Vec::new();
        if let Ok(url) = Url::parse(&self.client.base()) {
            ports.extend(url.host_str().filter(|h| is_loopback_host(h)).and(url.port()));
        }
        if let Some(up) = upstream_endpoint.and_then(|u| Url::parse(u).ok()) {
            ports.extend(up.host_str().filter(|h| is_loopback_host(h)).and(up.port()));
        }
        for port in ports {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return None; }
            let Some(pid) = probe(port, remaining) else { continue };
            let Some((seconds, micros)) = agent_watch_system::process_start_time_any_user(pid)
            else {
                continue;
            };
            // Re-read so a listener handoff or PID reuse in between fails closed.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return None; }
            if probe(port, remaining) != Some(pid)
                || agent_watch_system::process_start_time_any_user(pid) != Some((seconds, micros))
                || Instant::now() >= deadline
            {
                continue;
            }
            return Some(format!("pid:{pid}:{seconds}:{micros}"));
        }
        None
    }

    fn listener_owners_for(
        &self,
        snapshot: &KernelListenerSnapshot,
        upstreams: &[Option<&str>],
    ) -> Vec<(u16, Option<ListenerOwner>)> {
        let mut owners = Vec::new();
        for endpoint in std::iter::once(Some(self.client.base().as_str()))
            .chain(upstreams.iter().copied())
            .flatten()
        {
            let Some(port) = Url::parse(endpoint).ok().filter(|url| url.host_str().is_some_and(is_loopback_host))
                .and_then(|url| url.port()) else { continue };
            if owners.iter().any(|(previous, _)| *previous == port) { continue; }
            let owner = kernel_listener_owner(&snapshot.evidence, port).and_then(|pid| {
                let (seconds, micros) = agent_watch_system::process_start_time_any_user(pid)?;
                Some((pid, seconds, micros))
            });
            owners.push((port, owner));
        }
        owners
    }

    fn bind_snapshot_owner_for(
        &self,
        snapshot: &KernelListenerSnapshot,
        upstreams: &[Option<&str>],
    ) -> Option<(u16, u32, u64, u32)> {
        self.listener_owners_for(snapshot, upstreams).into_iter().find_map(|(port, owner)| {
            owner.map(|(pid, seconds, micros)| (port, pid, seconds, micros))
        })
    }

    fn verify_snapshot_pair_for(
        &self,
        before: Option<&KernelListenerSnapshot>,
        owner: Option<(u16, u32, u64, u32)>,
        after: Option<&KernelListenerSnapshot>,
        upstreams: &[Option<&str>],
        received_at: f64,
    ) -> std::result::Result<(String, f64), String> {
        let (Some(before), Some(after)) = (before, after) else { return Err("vpn_listener_unavailable".into()); };
        let valid_until = before.captured_at.min(after.captured_at) + DEFAULT_VPN_OBSERVATION_TTL_SECONDS;
        if !before.captured_at.is_finite() || !after.captured_at.is_finite()
            || before.captured_at <= 0.0 || after.captured_at <= 0.0
            || before.captured_at > received_at + CLOCK_ROLLBACK_TOLERANCE_SECONDS
            || after.captured_at > received_at + CLOCK_ROLLBACK_TOLERANCE_SECONDS
            || valid_until <= received_at
        { return Err("vpn_listener_snapshot_stale".into()); }
        if before.origin_id != after.origin_id
            || before.sequence.zip(after.sequence).is_some_and(|(a, b)| b < a || (a == b && before.captured_at != after.captured_at))
        { return Err("vpn_listener_source_changed_during_sample".into()); }
        let Some((port, pid, seconds, micros)) = owner else { return Err("vpn_listener_owner_unavailable".into()); };
        if self.bind_snapshot_owner_for(after, upstreams) != Some((port, pid, seconds, micros)) {
            return Err("vpn_listener_owner_changed_during_sample".into());
        }
        Ok((format!("pid:{pid}:{seconds}:{micros}"), valid_until))
    }
}

fn reconcile_system_proxy_samples(
    before: ObservedField<bool>, after: ObservedField<bool>, consistency: &mut ObservationConsistency,
) -> ObservedField<bool> {
    match (before, after) {
        (ObservedField::Known(a), ObservedField::Known(b)) if a != b => {
            *consistency = ObservationConsistency::InconsistentSnapshot("system_proxy_changed_during_sample".into());
            ObservedField::Unknown("system_proxy_inconsistent".into())
        }
        (ObservedField::Unknown(reason), _) | (_, ObservedField::Unknown(reason)) => {
            *consistency = ObservationConsistency::Unavailable(reason.clone());
            ObservedField::Unknown(reason)
        }
        (_, after) => after,
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Lazily resolves the single owner PID of a loopback TCP listener port.
pub type ListenerOwnerProbe = Box<dyn Fn(u16, Duration) -> Option<u32> + Send + Sync>;

pub type ListenerSnapshotProbe = Box<dyn Fn(Duration) -> Result<KernelListenerSnapshot> + Send + Sync>;

/// One kernel table, with its original capture time when supplied by the
/// authenticated native collector. Re-reading one frame does not renew it.
#[derive(Clone)]
pub struct KernelListenerSnapshot {
    pub evidence: CommandEvidence,
    pub captured_at: f64,
    pub origin_id: Option<String>,
    pub sequence: Option<u64>,
}

pub fn read_vpn_kernel_snapshot<R: ReadRunner + ?Sized>(runner: &R, timeout: Duration) -> Option<KernelListenerSnapshot> {
    read_vpn_kernel_snapshot_checked(runner, timeout).ok()
}

pub fn read_vpn_kernel_snapshot_checked<R: ReadRunner + ?Sized>(runner: &R, timeout: Duration) -> Result<KernelListenerSnapshot> {
    let invalid = || CoreError::new("vpn_listener_snapshot_invalid", "系统监听采样元数据无效");
    let started = crate::native::now();
    let evidence = read_kernel_listeners_checked(runner, timeout)?;
    if evidence.status != 0 || !evidence.stderr.trim().is_empty() {
        return Err(CoreError::new("vpn_listener_read_failed", "系统监听采样命令失败"));
    }
    let metadata = evidence.stdout.lines().find_map(|line| line.strip_prefix(crate::native_listener::FRAME_META_PREFIX));
    let (captured_at, origin_id, sequence) = if let Some(metadata) = metadata {
        let value = crate::storage::strict_json(metadata.as_bytes()).map_err(|_| invalid())?;
        let captured_at = value["captured_at"].as_f64().filter(|time| time.is_finite() && *time > 0.0).ok_or_else(invalid)?;
        let origin = value["origin_id"].as_str().filter(|id| !id.is_empty() && id.len() <= 256).ok_or_else(invalid)?.to_owned();
        let sequence = value["sequence"].as_u64().filter(|seq| *seq > 0).ok_or_else(invalid)?;
        (captured_at, Some(origin), Some(sequence))
    } else {
        // Plain netstat is a new bounded command, not a cached collector frame.
        (started, None, None)
    };
    Ok(KernelListenerSnapshot { evidence, captured_at, origin_id, sequence })
}

/// Single unambiguous owner PID of a loopback/wildcard TCP listener on `port`,
/// from the kernel listener table (`ReadCommand::Listeners`, which reports owners
/// across users). Returns `None` when the table is incomplete or ambiguous.
pub fn kernel_listener_owner(kernel: &CommandEvidence, port: u16) -> Option<u32> {
    let empty = CommandEvidence {
        status: 1,
        stdout: String::new(),
        stderr: String::new(),
        source: "lsof".into(),
    };
    let evidence = listener_fallback_for_port(empty, Some(kernel), port);
    listener_owner_at(&evidence, port, None)
}

/// The same owner parser for a fresh, port-targeted lsof observation.
pub(crate) fn listener_owner_at(evidence: &CommandEvidence, port: u16, address: Option<std::net::IpAddr>) -> Option<u32> {
    if evidence.status != 0 || !evidence.stderr.trim().is_empty() {
        return None;
    }
    let accepted = [
        format!("127.0.0.1:{port}"),
        format!("*:{port}"),
        format!("0.0.0.0:{port}"),
        format!("[::]:{port}"),
    ];
    let mut owners = std::collections::BTreeSet::new();
    let mut pid = None;
    for line in evidence.stdout.lines() {
        if let Some(raw) = line.strip_prefix('p') {
            pid = raw.parse::<u32>().ok().filter(|v| *v > 1);
        } else if let Some(endpoint) = line.strip_prefix('n') {
            let matches = address.map_or_else(|| accepted.iter().any(|value| value == endpoint), |expected|
                endpoint == format!("*:{port}") || agent_watch_core::tag_flow::parse_endpoint(endpoint).ok()
                    .is_some_and(|(host, actual_port)| actual_port == port && host.parse::<std::net::IpAddr>().is_ok_and(|actual|
                        actual == expected || (actual.is_unspecified() && actual.is_ipv4() == expected.is_ipv4()))));
            if matches {
                owners.insert(pid?);
            }
        }
    }
    (owners.len() == 1).then(|| owners.into_iter().next()).flatten()
}

pub(crate) fn kernel_listener_owner_at(kernel: &CommandEvidence, port: u16, address: std::net::IpAddr) -> Option<u32> {
    let empty = CommandEvidence { status:1, stdout:String::new(), stderr:String::new(), source:"lsof".into() };
    let evidence = agent_watch_core::tag_flow::listener_fallback_for_address(empty, Some(kernel), port, address);
    listener_owner_at(&evidence, port, Some(address))
}

/// Reads the kernel listener table once through `runner`.
pub fn read_kernel_listeners<R: ReadRunner + ?Sized>(runner: &R) -> Option<CommandEvidence> {
    read_kernel_listeners_with_timeout(runner, Duration::from_secs(3))
}

pub fn read_kernel_listeners_with_timeout<R: ReadRunner + ?Sized>(
    runner: &R,
    timeout: Duration,
) -> Option<CommandEvidence> {
    read_kernel_listeners_checked(runner, timeout).ok()
}

fn read_kernel_listeners_checked<R: ReadRunner + ?Sized>(runner: &R, timeout: Duration) -> Result<CommandEvidence> {
    if timeout.is_zero() { return Err(CoreError::new("command_timeout", "系统监听采样超时")); }
    let out = runner
        .run(ReadCommand::Listeners, &[], timeout.min(Duration::from_secs(3)), 4 * 1024 * 1024)?;
    Ok(CommandEvidence {
        status: out.status,
        stdout: out.text()?.into(),
        stderr: out.error_text()?.into(),
        source: "netstat".into(),
    })
}

fn compose_controller_source_revision(
    revision: Option<String>,
    selectors_digest: &str,
) -> Option<String> {
    let sel = selectors_digest.trim();
    match (revision.filter(|r| !r.trim().is_empty()), sel.is_empty()) {
        (Some(rev), false) => Some(format!("{rev}|sel:{sel}")),
        (None, false) => Some(format!("sel:{sel}")),
        (rev, true) => rev,
    }
}

fn is_yaml_credential_candidate(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

pub fn vpn_controller_config_paths(home: &std::path::Path, proxy_mode: &str) -> Vec<std::path::PathBuf> {
    let tag_paths = || {
        vec![
            home.join("Library/Application Support/com.tag.lab.v2/config.yaml"),
            home.join("Library/Application Support/com.tag.lab.v2/verge.yaml"),
            home.join("Library/Application Support/com.tag.lab/mihomo/runtime.yaml"),
            home.join("Library/Application Support/com.tag.lab.v2/profiles.yaml"),
            home.join("Library/Application Support/com.tag.lab.v2/cache.db"),
            home.join("Library/Application Support/com.tag.lab.v2/cache.db-wal"),
            home.join("Library/Application Support/com.tag.lab.v2/cache.db-shm"),
            home.join("Library/Application Support/com.tag.lab/mihomo/cache.db"),
            home.join("Library/Application Support/com.tag.lab/mihomo/cache.db-wal"),
            home.join("Library/Application Support/com.tag.lab/mihomo/cache.db-shm"),
        ]
    };
    let flclash_paths = || {
        vec![
            home.join("Library/Application Support/com.follow.clash/config.yaml"),
            home.join("Library/Application Support/com.follow.clash/profiles.yaml"),
        ]
    };
    let clash_paths = || {
        vec![
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"),
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml"),
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles.yaml"),
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/cache.db"),
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/cache.db-wal"),
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/cache.db-shm"),
            home.join("Library/Application Support/mihomo-party/config.yaml"),
            home.join("Library/Application Support/mihomo-party/mihomo.yaml"),
            home.join("Library/Application Support/mihomo-party/profile.yaml"),
            home.join(".config/clash-verge/clash-verge.yaml"),
            home.join(".config/clash-verge/profiles.yaml"),
            home.join(".config/clash-verge/cache.db"),
            home.join(".config/clash-verge/cache.db-wal"),
            home.join(".config/clash-verge/cache.db-shm"),
            home.join(".config/clash/config.yaml"),
            home.join(".config/clash/profiles.yaml"),
            home.join(".config/clash/cache.db"),
            home.join(".config/clash/cache.db-wal"),
            home.join(".config/clash/cache.db-shm"),
            home.join(".config/mihomo/config.yaml"),
            home.join(".config/mihomo/cache.db"),
            home.join(".config/mihomo/cache.db-wal"),
            home.join(".config/mihomo/cache.db-shm"),
        ]
    };
    match proxy_mode {
        "tag" => tag_paths(),
        "flclash" => flclash_paths(),
        "clash-verge" | "clash" | "clashx" => clash_paths(),
        _ => {
            let mut combined = tag_paths();
            combined.extend(flclash_paths());
            combined.extend(clash_paths());
            combined
        }
    }
}

/// Resolves read-only Clash/Mihomo controller credentials from the user's local VPN config files
/// without modifying any VPN/TAG configuration.
pub fn resolve_vpn_controller_credentials(
    storage: &StateStore,
    proxy_mode: &str,
) -> agent_watch_core::error::Result<agent_watch_core::tag_config::Credentials> {
    let home = &storage.paths.home;
    let candidates = vpn_controller_config_paths(home, proxy_mode);
    let uid = agent_watch_system::effective_uid();
    let socket_candidates = match proxy_mode {
        "tag" => vec![
            std::path::PathBuf::from(format!("/var/run/tag-service/users/{uid}/tag-mihomo.sock")),
            home.join("Library/Application Support/com.tag.lab.v2/clash.sock"),
        ],
        "flclash" => vec![home.join("Library/Application Support/com.follow.clash/clash.sock")],
        "clash-verge" | "clash" | "clashx" => vec![
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash.sock"),
            home.join("Library/Application Support/mihomo-party/clash.sock"),
            std::path::PathBuf::from("/var/run/clash.sock"),
            std::path::PathBuf::from("/var/run/mihomo.sock"),
        ],
        _ => vec![
            std::path::PathBuf::from(format!("/var/run/tag-service/users/{uid}/tag-mihomo.sock")),
            home.join("Library/Application Support/com.tag.lab.v2/clash.sock"),
            home.join("Library/Application Support/com.follow.clash/clash.sock"),
            home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash.sock"),
            home.join("Library/Application Support/mihomo-party/clash.sock"),
            std::path::PathBuf::from("/var/run/clash.sock"),
            std::path::PathBuf::from("/var/run/mihomo.sock"),
        ],
    };
    let live_socket = socket_candidates
        .into_iter()
        .find(|p| p.exists() && std::os::unix::net::UnixStream::connect(p).is_ok());

    for path in candidates.iter().filter(|p| is_yaml_credential_candidate(p)) {
        if let Ok(Some(bytes)) = storage.read_bytes(path, agent_watch_core::tag_config::CONFIG_LIMIT) {
            if let Ok(text) = String::from_utf8(bytes) {
                if let Ok(mut creds) = agent_watch_core::tag_config::controller_credentials(&text) {
                    if let Some(sock) = &live_socket {
                        let configured_dead = creds.unix_socket().map_or(true, |p| {
                            !p.exists() || std::os::unix::net::UnixStream::connect(p).is_err()
                        });
                        if configured_dead {
                            creds = creds.with_unix_socket(sock.clone());
                        }
                    }
                    return Ok(creds);
                }
            }
        }
    }
    if let Some(sock) = live_socket {
        if let Ok(creds) = agent_watch_core::tag_config::Credentials::from_parts("127.0.0.1:9097", String::new()) {
            return Ok(creds.with_unix_socket(sock));
        }
    }
    // Non-TAG external clients (e.g. FlClash / Sing-box / ClashX) may pass `-ext-ctl 127.0.0.1:9090`
    // via runtime flags without writing `external-controller` into `config.yaml`. Probe open loopback
    // controller ports strictly when the client directory exists or non-TAG mode is selected.
    if matches!(proxy_mode, "flclash" | "sing-box" | "clashx" | "clash-verge" | "auto") {
        let allow_port_probe = proxy_mode != "auto"
            || home.join("Library/Application Support/com.follow.clash").exists()
            || home.join("Library/Application Support/mihomo-party").exists()
            || std::path::Path::new("/Applications/FlClash.app").exists();
        if allow_port_probe {
            for port in [9090u16, 9097] {
                let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
                    let endpoint_str = format!("127.0.0.1:{port}");
                    if let Ok(probe_creds) = agent_watch_core::tag_config::Credentials::from_parts(
                        &endpoint_str,
                        String::new(),
                    ) {
                        if let Ok(cfg_json) = Client::new(probe_creds)
                            .with_timeout(Duration::from_millis(140))
                            .get("/configs")
                        {
                            if cfg_json.get("mode").is_some() || cfg_json.get("mixed-port").is_some() {
                                if let Ok(creds) = agent_watch_core::tag_config::Credentials::from_parts(
                                    &endpoint_str,
                                    String::new(),
                                ) {
                                    return Ok(creds);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Err(agent_watch_core::error::CoreError::new(
        "vpn_controller_credentials_unavailable",
        "未找到可读的本地 VPN 控制器配置",
    ))
}

/// Parses read-only `scutil --proxy` output and checks whether system HTTP/HTTPS/SOCKS proxy
/// is enabled and (if `expected_port` is provided) whether the enabled loopback proxy port
/// matches the expected VPN proxy port.
///
/// Safety invariant:
/// - If system proxy is genuinely disabled across all protocols, returns `Known(false)`.
/// - If system proxy is enabled and matches the expected endpoint, returns `Known(true)`.
/// - If system proxy is enabled on a mismatched endpoint/port, returns `Unknown("system_proxy_endpoint_mismatch")`
///   so that both `require_system_proxy = Some(false)` and `require_system_proxy = Some(true)`
///   fail closed without false-negative bypasses.
/// - If `scutil` output cannot be parsed, returns `Unknown("system_proxy_unavailable")`.
pub fn parse_scutil_proxy_output(
    text: &str,
    expected_host: &str,
    expected_port: Option<u16>,
) -> ObservedField<bool> {
    if !text.contains("<dictionary>") {
        return ObservedField::Unknown("system_proxy_unavailable".into());
    }
    let mut kv = std::collections::BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let http_en = kv.get("HTTPEnable").map(String::as_str) == Some("1");
    let https_en = kv.get("HTTPSEnable").map(String::as_str) == Some("1");
    let socks_en = kv.get("SOCKSEnable").map(String::as_str) == Some("1");
    if !http_en && !https_en && !socks_en {
        return ObservedField::Known(false);
    }
    if let Some(exp_port) = expected_port {
        let verify_protocol_endpoint = |en: bool, host_key: &str, port_key: &str| -> std::result::Result<(), ()> {
            if !en {
                return Ok(());
            }
            let host_ok = kv
                .get(host_key)
                .is_some_and(|h| {
                    let h = h.rsplit_once('@').map(|(_, rhs)| rhs).unwrap_or(h.as_str());
                    h == "127.0.0.1"
                        || h.eq_ignore_ascii_case("localhost")
                        || h.eq_ignore_ascii_case(expected_host)
                });
            let port_ok = kv
                .get(port_key)
                .and_then(|p| p.parse::<u16>().ok())
                .is_some_and(|p| p == exp_port);
            if host_ok && port_ok {
                Ok(())
            } else {
                Err(())
            }
        };

        if verify_protocol_endpoint(http_en, "HTTPProxy", "HTTPPort").is_err()
            || verify_protocol_endpoint(https_en, "HTTPSProxy", "HTTPSPort").is_err()
            || verify_protocol_endpoint(socks_en, "SOCKSProxy", "SOCKSPort").is_err()
        {
            return ObservedField::Unknown("system_proxy_endpoint_mismatch".into());
        }
    }
    ObservedField::Known(true)
}

fn parse_route_utun_active(text: &str) -> bool {
    text.lines().any(|line| {
        line.trim()
            .strip_prefix("interface:")
            .is_some_and(|iface| iface.trim().starts_with("utun"))
    })
}

/// Read-only macOS kernel routing check for the fake-IP / TUN takeover range
/// (`198.18.0.1`). Returns `Some(true)` if the route resolves through a `utun*`
/// interface, `Some(false)` if the command completed without a `utun` interface,
/// or `None` on command timeout/error (fail-closed).
pub fn sample_macos_kernel_tun_active(deadline: Instant) -> Option<bool> {
    let bounded = (Instant::now() + Duration::from_millis(120)).min(deadline);
    let command = Exec::cmd("/sbin/route")
        .args(&["-n", "get", "198.18.0.1"])
        .env("LC_ALL", "C");
    let text = bounded_proxy_output(command, bounded)?;
    Some(parse_route_utun_active(&text))
}

fn reconcile_tun_with_kernel_probe(
    controller_tun: ObservedField<bool>,
    probe: Option<&KernelTunProbe>,
    deadline: Instant,
) -> ObservedField<bool> {
    match (controller_tun, probe) {
        (ObservedField::Known(true), Some(probe)) => match probe(deadline) {
            Some(true) => ObservedField::Known(true),
            Some(false) => ObservedField::Known(false),
            None => ObservedField::Unknown("kernel_tun_unconfirmed".into()),
        },
        (other, _) => other,
    }
}

fn read_macos_scutil_proxy_raw(deadline: Instant) -> Option<String> {
    let command = Exec::cmd("/usr/sbin/scutil").args(&["--proxy"]).env("LC_ALL", "C");
    bounded_proxy_output(command, deadline)
}

fn evaluate_scutil_proxy_sample(
    raw: Option<&str>,
    host: &str,
    port: Option<u16>,
) -> ObservedField<bool> {
    match raw {
        Some(text) => parse_scutil_proxy_output(text, host, port),
        None => ObservedField::Unknown("system_proxy_unavailable".into()),
    }
}

fn resolve_observed_proxy_host_port<'a>(
    observed_upstream: Option<&str>,
    fallback_host: &'a str,
    fallback_port: Option<u16>,
) -> (String, Option<u16>) {
    if let Some(parsed) = observed_upstream
        .and_then(normalize_loopback_http_endpoint)
        .and_then(|u| Url::parse(&u).ok())
    {
        if let Some(host) = parsed.host_str() {
            return (host.to_string(), parsed.port());
        }
    }
    (fallback_host.to_string(), fallback_port)
}

fn sample_macos_system_proxy_readonly(
    expected_host: &str,
    expected_port: Option<u16>,
    deadline: Instant,
) -> ObservedField<bool> {
    let raw = read_macos_scutil_proxy_raw(deadline);
    evaluate_scutil_proxy_sample(raw.as_deref(), expected_host, expected_port)
}

fn bounded_proxy_output(command: Exec, deadline: Instant) -> Option<String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() { return None; }
    // Bound both output collection and process exit. Only this owned read-only
    // child is terminated on timeout; VPN processes/settings are never touched.
    let mut job = match command
        .stdout(Redirection::Pipe)
        .stderr(Redirection::Pipe)
        .start() {
        Ok(job) => job,
        Err(_) => return None,
    };
    let output = job.communicate().and_then(|comm| comm
        .limit_time(deadline.saturating_duration_since(Instant::now()))
        .limit_size(64 * 1024 + 1)
        .read());
    let Ok((stdout, stderr)) = output else {
        stop_proxy_reader(job);
        return None;
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    let status = if remaining.is_zero() { None } else { job.wait_timeout(remaining).ok().flatten() };
    if status.is_none() {
        stop_proxy_reader(job);
        return None;
    }
    if status.and_then(|status| status.code()) != Some(0)
        || stdout.len() + stderr.len() > 64 * 1024
        || !stderr.is_empty()
    {
        return None;
    }
    String::from_utf8(stdout).ok()
}

fn stop_proxy_reader(job: Job) {
    let _ = job.kill();
    if !matches!(job.wait_timeout(Duration::from_millis(50)), Ok(Some(_))) {
        job.detach();
    }
}

impl VpnSourceReader for HttpControllerVpnReader {
    fn read_observation(
        &self,
        expectation: &VpnExpectation,
        include_rules: bool,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
    ) -> VpnObservation {
        let first = self.read_observation_with_probes(
            expectation,
            include_rules,
            sample_seq,
            epoch.clone(),
            now,
            self.listener_owner_probe
                .as_deref()
                .map(|probe| probe as &dyn Fn(u16, Duration) -> Option<u32>),
            self.listener_snapshot_probe
                .as_deref()
                .map(|probe| probe as &dyn Fn(Duration) -> Result<KernelListenerSnapshot>),
            None,
        );
        if !VpnObservationState::healthy(&first) && self.client.base().contains("127.0.0.1") {
            std::thread::sleep(Duration::from_millis(60));
            let retry_now = crate::native::now().max(now);
            let second = self.read_observation_with_probes(
                expectation,
                include_rules,
                sample_seq,
                epoch,
                retry_now,
                self.listener_owner_probe
                    .as_deref()
                    .map(|probe| probe as &dyn Fn(u16, Duration) -> Option<u32>),
                self.listener_snapshot_probe
                    .as_deref()
                    .map(|probe| probe as &dyn Fn(Duration) -> Result<KernelListenerSnapshot>),
                None,
            );
            if VpnObservationState::healthy(&second) {
                return second;
            }
        }
        first
    }
}

impl HttpControllerVpnReader {
    /// The onboarding runner can be borrowed here, so both owner checks read
    /// fresh evidence instead of closing over one pre-sampled listener table.
    pub(crate) fn read_observation_with_snapshot_probe(
        &self, expectation: &VpnExpectation, include_rules: bool, sample_seq: u64,
        epoch: VpnEpoch, now: f64, probe: &dyn Fn(Duration) -> Option<KernelListenerSnapshot>,
    ) -> VpnObservation {
        self.read_observation_with_probes(expectation, include_rules, sample_seq, epoch, now, None,
            Some(&|timeout| probe(timeout).ok_or_else(|| CoreError::new("vpn_listener_unavailable", "系统监听采样不可用"))), None)
    }

    fn read_observation_with_probes(
        &self,
        expectation: &VpnExpectation,
        include_rules: bool,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
        probe: Option<&dyn Fn(u16, Duration) -> Option<u32>>,
        snapshot_probe: Option<&dyn Fn(Duration) -> Result<KernelListenerSnapshot>>,
        prefetched: Option<(Instant, KernelListenerSnapshot)>,
    ) -> VpnObservation {
        let started = prefetched.as_ref().map_or_else(Instant::now, |(start, _)| *start);
        let deadline = started + VPN_OBSERVATION_BUDGET;
        let parsed_proxy = normalize_loopback_http_endpoint(&expectation.proxy_url)
            .and_then(|u| Url::parse(&u).ok());
        let expected_host = parsed_proxy
            .as_ref()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "127.0.0.1".into());
        let expected_port = parsed_proxy.as_ref().and_then(Url::port);

        let before_result = prefetched.map(|(_, frame)| Ok(frame))
            .or_else(|| snapshot_probe.map(|probe| probe(deadline.saturating_duration_since(Instant::now()))));
        let before_listener = before_result.as_ref().and_then(|result| result.as_ref().ok());

        let pre_scutil_raw = if self.system_proxy_override.is_none() && expectation.require_system_proxy.is_some() {
            Some(read_macos_scutil_proxy_raw(deadline))
        } else {
            None
        };

        let mut observation = match self.client.observe_fast_vpn_state_before(
            &expectation.proxy_group,
            &expected_host,
            expected_port,
            include_rules,
            deadline,
        ) {
            Ok((snap, mut consistency)) => {
                let candidate_upstreams = [
                    snap.upstream_endpoint.as_deref(),
                    Some(expectation.proxy_url.as_str()),
                ];
                let before_owners = before_listener
                    .map(|snapshot| self.listener_owners_for(snapshot, &candidate_upstreams));
                let before_owner = before_owners.as_ref().and_then(|owners| {
                    owners.iter().find_map(|(port, owner)| {
                        owner.map(|(pid, seconds, micros)| (*port, pid, seconds, micros))
                    })
                });
                let (verified_instance, source_valid_until, listener_error) = if let Some(snapshot_probe) = snapshot_probe {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let after = (!remaining.is_zero()).then(|| snapshot_probe(remaining));
                    let failure = before_result.as_ref().and_then(|result| result.as_ref().err())
                        .or_else(|| after.as_ref().and_then(|result| result.as_ref().err()));
                    let verified = match failure {
                        Some(error) => Err(error.code.clone()),
                        None if after.as_ref().and_then(|result| result.as_ref().ok()).is_some_and(|frame|
                            before_owners.as_ref().is_some_and(|owners|
                                *owners != self.listener_owners_for(frame, &candidate_upstreams))) =>
                            Err("vpn_listener_owner_changed_during_sample".into()),
                        None => self.verify_snapshot_pair_for(before_listener, before_owner,
                            after.as_ref().and_then(|result| result.as_ref().ok()), &candidate_upstreams,
                            now + started.elapsed().as_secs_f64()),
                    };
                    match verified {
                        Ok((identity, valid_until)) => (Some(identity), Some(valid_until), None),
                        Err(reason) => (None, None, Some(reason)),
                    }
                } else {
                    (self.verify_source_instance(snap.upstream_endpoint.as_deref(), probe, deadline), None, None)
                };
                let (sys_host, sys_port) = resolve_observed_proxy_host_port(
                    snap.upstream_endpoint.as_deref(),
                    &expected_host,
                    expected_port,
                );
                let system_proxy_enabled = if let Some(ref ov) = self.system_proxy_override {
                    ov.clone()
                } else if let Some(ref pre_raw) = pre_scutil_raw {
                    let pre = evaluate_scutil_proxy_sample(pre_raw.as_deref(), &sys_host, sys_port);
                    let post = sample_macos_system_proxy_readonly(&sys_host, sys_port, deadline);
                    reconcile_system_proxy_samples(pre, post, &mut consistency)
                } else if self.kernel_tun_probe.is_some() {
                    match sample_macos_system_proxy_readonly(&sys_host, sys_port, deadline) {
                        ObservedField::Known(active) => ObservedField::Known(active),
                        ObservedField::Unknown(ref r) if r == "system_proxy_endpoint_mismatch" => {
                            ObservedField::Known(false)
                        }
                        other => other,
                    }
                } else {
                    ObservedField::Unknown("system_proxy_not_sampled".into())
                };
                if let Some(ref reason) = listener_error {
                    consistency = ObservationConsistency::Unavailable(reason.clone());
                } else if snap.load_balance_active {
                    consistency =
                        ObservationConsistency::Unavailable("vpn_load_balance_forbidden".into());
                }
                let source_error = listener_error
                    .or_else(|| {
                        snap.load_balance_active
                            .then(|| "vpn_load_balance_forbidden".to_string())
                    })
                    .or_else(|| match &consistency {
                        ObservationConsistency::Unavailable(reason) => Some(reason.clone()),
                        _ => None,
                    });
                let composed_revision =
                    compose_controller_source_revision(snap.revision, &snap.selectors_digest);
                VpnObservation {
                    source: self.source_name.clone(),
                    source_instance: if snap.load_balance_active {
                        None
                    } else {
                        verified_instance
                    },
                    source_revision: composed_revision,
                    upstream_endpoint: snap.upstream_endpoint,
                    upstream_protocol: snap.upstream_protocol,
                    running_mode: ObservedField::Known(snap.running_mode),
                    tun_enabled: self
                        .tun_override
                        .clone()
                        .unwrap_or_else(|| {
                            reconcile_tun_with_kernel_probe(
                                snap.tun_enabled,
                                self.kernel_tun_probe.as_ref(),
                                deadline,
                            )
                        }),
                    system_proxy_enabled,
                    selected_group: snap.selected_group,
                    selected_node: snap.selected_node,
                    proxy_chain: snap.proxy_chain,
                    rules_digest: snap.rules_digest,
                    sample_started_at: now,
                    observed_at: now,
                    valid_until: source_valid_until.unwrap_or(now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS)
                        .min(now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS),
                    consistency,
                    source_error,
                    sample_seq,
                    epoch,
                }
            }
            Err(err) => {
                let reason = match err {
                    crate::local_http::Error::Path => "controller_path_rejected".into(),
                    crate::local_http::Error::Timeout => "controller_timeout".into(),
                    crate::local_http::Error::Transport => "controller_transport_failed".into(),
                    crate::local_http::Error::Protocol => "controller_protocol_invalid".into(),
                    crate::local_http::Error::TooLarge => "controller_response_too_large".into(),
                    crate::local_http::Error::Json => "controller_json_invalid".into(),
                    crate::local_http::Error::Status(status) => format!("controller_http_status:{status}"),
                };
                VpnObservation {
                    source: self.source_name.clone(),
                    source_instance: None,
                    source_revision: None,
                    upstream_endpoint: None,
                    upstream_protocol: ObservedField::Unknown(reason.clone()),
                    running_mode: ObservedField::Unknown(reason.clone()),
                    tun_enabled: ObservedField::Unknown(reason.clone()),
                    system_proxy_enabled: ObservedField::Unknown(reason.clone()),
                    selected_group: ObservedField::Unknown(reason.clone()),
                    selected_node: ObservedField::Unknown(reason.clone()),
                    proxy_chain: ObservedField::Unknown(reason.clone()),
                    rules_digest: ObservedField::Unknown(reason.clone()),
                    sample_started_at: now,
                    observed_at: now,
                    valid_until: now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS,
                    consistency: ObservationConsistency::Unavailable(reason.clone()),
                    source_error: Some(reason),
                    sample_seq,
                    epoch,
                }
            }
        };
        // Keep original sample timestamps. Late complete/partial data must not
        // become fresh evidence simply because it has finally been published.
        if Instant::now() >= deadline {
            let reason = "vpn_observation_budget_exceeded".to_string();
            observation.source_instance = None;
            observation.consistency = ObservationConsistency::Unavailable(reason.clone());
            observation.source_error = Some(reason);
        } else if snapshot_probe.is_some() && observation.source_error.is_none()
            && observation.valid_until <= now + started.elapsed().as_secs_f64()
        {
            let reason = "vpn_listener_snapshot_stale".to_string();
            observation.source_instance = None;
            observation.consistency = ObservationConsistency::Unavailable(reason.clone());
            observation.source_error = Some(reason);
        }
        observation
    }

    fn read_steady_state_observation(
        &self,
        expectation: &VpnExpectation,
        expected_pid: u32,
        expected_birth: (u64, u32),
        include_rules: bool,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
    ) -> Result<VpnObservation> {
        let started = Instant::now();
        let deadline = started + VPN_OBSERVATION_BUDGET;
        if agent_watch_system::process_start_time_any_user(expected_pid) != Some(expected_birth) {
            return Err(CoreError::new(
                "vpn_listener_owner_changed_during_sample",
                "监听进程已退出或重启，需要完整重采",
            ));
        }
        let parsed_proxy = normalize_loopback_http_endpoint(&expectation.proxy_url)
            .and_then(|u| Url::parse(&u).ok());
        let expected_host = parsed_proxy
            .as_ref()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "127.0.0.1".into());
        let expected_port = parsed_proxy.as_ref().and_then(Url::port);

        let pre_scutil_raw = if self.system_proxy_override.is_none() && expectation.require_system_proxy.is_some() {
            Some(read_macos_scutil_proxy_raw(deadline))
        } else {
            None
        };

        let (snap, mut consistency) = self
            .client
            .observe_fast_vpn_state_before(
                &expectation.proxy_group,
                &expected_host,
                expected_port,
                include_rules,
                deadline,
            )
            .map_err(|err| {
                let code = match err {
                    crate::local_http::Error::Path => "controller_path_rejected".to_string(),
                    crate::local_http::Error::Timeout => "controller_timeout".to_string(),
                    crate::local_http::Error::Transport => "controller_transport_failed".to_string(),
                    crate::local_http::Error::Protocol => "controller_protocol_invalid".to_string(),
                    crate::local_http::Error::TooLarge => "controller_response_too_large".to_string(),
                    crate::local_http::Error::Json => "controller_json_invalid".to_string(),
                    crate::local_http::Error::Status(status) => format!("controller_http_status:{status}"),
                };
                CoreError::new(&code, "稳态控制器读取失败")
            })?;

        if Instant::now() >= deadline {
            return Err(CoreError::new("vpn_observation_budget_exceeded", "稳态 VPN 观测超出预算"));
        }
        if agent_watch_system::process_start_time_any_user(expected_pid) != Some(expected_birth) {
            return Err(CoreError::new(
                "vpn_listener_owner_changed_during_sample",
                "稳态读取期间监听进程发生变化",
            ));
        }
        let (sys_host, sys_port) = resolve_observed_proxy_host_port(
            snap.upstream_endpoint.as_deref(),
            &expected_host,
            expected_port,
        );
        let system_proxy_enabled = if let Some(ref ov) = self.system_proxy_override {
            ov.clone()
        } else if let Some(ref pre_raw) = pre_scutil_raw {
            let pre = evaluate_scutil_proxy_sample(pre_raw.as_deref(), &sys_host, sys_port);
            let post = sample_macos_system_proxy_readonly(&sys_host, sys_port, deadline);
            reconcile_system_proxy_samples(pre, post, &mut consistency)
        } else if self.kernel_tun_probe.is_some() {
            match sample_macos_system_proxy_readonly(&sys_host, sys_port, deadline) {
                ObservedField::Known(active) => ObservedField::Known(active),
                ObservedField::Unknown(ref r) if r == "system_proxy_endpoint_mismatch" => {
                    ObservedField::Known(false)
                }
                other => other,
            }
        } else {
            ObservedField::Unknown("system_proxy_not_sampled".into())
        };
        if let ObservationConsistency::Unavailable(ref reason)
            | ObservationConsistency::InconsistentSnapshot(ref reason) = consistency
        {
            return Err(CoreError::new(reason, "稳态 VPN 观测状态未确认"));
        }
        let composed_revision =
            compose_controller_source_revision(snap.revision, &snap.selectors_digest);
        if snap.load_balance_active {
            consistency = ObservationConsistency::Unavailable("vpn_load_balance_forbidden".into());
        }
        let (seconds, micros) = expected_birth;
        Ok(VpnObservation {
            source: self.source_name.clone(),
            source_instance: if snap.load_balance_active {
                None
            } else {
                Some(format!("pid:{expected_pid}:{seconds}:{micros}"))
            },
            source_revision: composed_revision,
            upstream_endpoint: snap.upstream_endpoint,
            upstream_protocol: snap.upstream_protocol,
            running_mode: ObservedField::Known(snap.running_mode),
            tun_enabled: self.tun_override.clone().unwrap_or_else(|| {
                reconcile_tun_with_kernel_probe(
                    snap.tun_enabled,
                    self.kernel_tun_probe.as_ref(),
                    deadline,
                )
            }),
            system_proxy_enabled,
            selected_group: snap.selected_group,
            selected_node: snap.selected_node,
            proxy_chain: snap.proxy_chain,
            rules_digest: snap.rules_digest,
            sample_started_at: now,
            observed_at: now,
            valid_until: now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS,
            consistency,
            source_error: snap
                .load_balance_active
                .then(|| "vpn_load_balance_forbidden".to_string()),
            sample_seq,
            epoch,
        })
    }
}

fn parse_source_instance_identity(instance: &str) -> Option<(u32, u64, u32)> {
    let mut parts = instance.split(':');
    if parts.next()? != "pid" {
        return None;
    }
    let pid = parts.next()?.parse::<u32>().ok().filter(|&p| p > 1)?;
    let seconds = parts.next()?.parse::<u64>().ok()?;
    let micros = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((pid, seconds, micros))
}

type ListenerOwner = (u32, u64, u32);

struct VpnListenerFrame {
    origin: Option<String>,
    sequence: Option<u64>,
    captured_at: f64,
    owners: Vec<(u16, Option<ListenerOwner>)>,
}

pub struct VpnObserver {
    pub state: VpnObservationState,
    pub storage: Option<StateStore>,
    listener_frame: Option<VpnListenerFrame>,
    listener_not_before: Option<f64>,
    last_persisted: std::sync::Mutex<Option<(VpnObservation, Instant)>>,
}

impl VpnObserver {
    pub fn new(observer_boot_id: impl Into<String>, storage: Option<StateStore>) -> Self {
        Self {
            state: VpnObservationState::new(observer_boot_id),
            listener_frame: None,
            listener_not_before: None,
            storage,
            last_persisted: std::sync::Mutex::new(None),
        }
    }

    pub fn observe_from_reader(
        &mut self,
        reader: &dyn VpnSourceReader,
        expectation: &VpnExpectation,
        force_rules_refresh: bool,
        now: f64,
    ) -> Result<VpnObservationTransition> {
        let include_rules = force_rules_refresh || self.state.needs_rules_refresh(expectation, now);
        let next_seq = self.state.last_sample_seq().saturating_add(1);
        let epoch = self.state.current_epoch();
        let sample = reader.read_observation(expectation, include_rules, next_seq, epoch, now);
        let transition = self.state.apply_sample(sample, expectation, now)?;
        self.persist_observation(&transition.observation);
        Ok(transition)
    }

    /// An authenticated frame wakes the observer. Only owner/source changes, recovery,
    /// explicit invalidation or the existing evidence deadline need controller reads.
    pub fn observe_listener_event(
        &mut self, reader: &HttpControllerVpnReader, expectation: &VpnExpectation,
        refresh: bool, now: f64, mut collector_loss: impl FnMut() -> Option<CoreError>,
        mut publish: impl FnMut(&VpnObservation) -> Result<()>,
    ) -> Result<()> {
        let started = Instant::now();
        let probe = reader.listener_snapshot_probe.as_deref()
            .ok_or_else(|| CoreError::new("vpn_listener_unavailable", "缺少监听证据来源"))?;
        let frame = probe(VPN_OBSERVATION_BUDGET)?;
        let received = now + started.elapsed().as_secs_f64();
        if !frame.captured_at.is_finite() || frame.captured_at <= 0.0
            || frame.captured_at > received + CLOCK_ROLLBACK_TOLERANCE_SECONDS
            || frame.captured_at + DEFAULT_VPN_OBSERVATION_TTL_SECONDS <= received {
            return Err(CoreError::new("vpn_listener_snapshot_stale", "监听证据已过期"));
        }
        if self.listener_not_before.is_some_and(|boundary| frame.captured_at < boundary) {
            // A file/network/wake event already withdrew this evidence. Wait for
            // the collector to supply a frame captured on the new side of it.
            return Ok(());
        }
        let known_upstream = self
            .state
            .current_observation()
            .and_then(|o| o.upstream_endpoint.clone());
        let owners = reader.listener_owners_for(
            &frame,
            &[known_upstream.as_deref(), Some(&expectation.proxy_url)],
        );
        let mut changed = false;
        if let Some(previous) = &self.listener_frame {
            let same_origin = previous.origin == frame.origin_id;
            let same_ports = owners.iter().map(|(port, _)| port).eq(previous.owners.iter().map(|(port, _)| port));
            if same_origin && previous.sequence.zip(frame.sequence).is_some_and(|(old, new)| {
                new < old || (frame.captured_at < previous.captured_at
                    && previous.captured_at <= received + CLOCK_ROLLBACK_TOLERANCE_SECONDS)
                    || (new == old && (frame.captured_at != previous.captured_at || (same_ports && owners != previous.owners)))
            }) {
                return Err(CoreError::new("vpn_listener_snapshot_out_of_order", "监听证据顺序无效"));
            }
            changed = !same_origin || owners != previous.owners;
        }
        let all_owners_missing = owners.iter().all(|(_, owner)| owner.is_none());
        if all_owners_missing && !reader.client.uses_unix_socket() {
            return Err(CoreError::new("vpn_listener_owner_unavailable", "无法确认监听进程身份"));
        }
        let frame_meta = (frame.origin_id.clone(), frame.sequence, frame.captured_at);
        let frame_for_post_resolve = all_owners_missing.then(|| frame.clone());
        if !all_owners_missing {
            self.listener_frame = Some(VpnListenerFrame {
                origin: frame_meta.0.clone(),
                sequence: frame_meta.1,
                captured_at: frame_meta.2,
                owners,
            });
            if changed && self.state.current_observation().is_some_and(VpnObservationState::healthy) {
                publish(&self.handle_invalidation_event("vpn_listener_identity_changed", expectation, received).observation)?;
            } else if !refresh && self.state.current_observation()
                .is_some_and(|obs| VpnObservationState::healthy(obs) && obs.is_fresh(received)) {
                return Ok(());
            }
        } else if self.state.current_observation().is_some_and(VpnObservationState::healthy) {
            publish(&self.handle_invalidation_event("vpn_listener_identity_changed", expectation, received).observation)?;
        }
        let sample = reader.read_observation_with_probes(expectation, self.state.needs_rules_refresh(expectation, now),
            self.state.last_sample_seq().saturating_add(1), self.state.current_epoch(), now, None,
            Some(probe), Some((started, frame)));
        // A complete frame and a failure can arrive while HTTP is outstanding.
        // Consume the sticky failure before accepting or persisting the result.
        if let Some(error) = collector_loss() { return Err(error); }
        if let Some(ref pre_frame) = frame_for_post_resolve {
            let resolved_owners = reader.listener_owners_for(
                pre_frame,
                &[sample.upstream_endpoint.as_deref(), Some(&expectation.proxy_url)],
            );
            if resolved_owners.iter().all(|(_, owner)| owner.is_none())
                || sample.source_error.is_some()
            {
                let code = sample
                    .source_error
                    .as_deref()
                    .unwrap_or("vpn_listener_owner_unavailable");
                return Err(CoreError::new(code, "无法确认监听进程身份"));
            }
            self.listener_frame = Some(VpnListenerFrame {
                origin: frame_meta.0,
                sequence: frame_meta.1,
                captured_at: frame_meta.2,
                owners: resolved_owners,
            });
        } else if sample.upstream_endpoint != known_upstream {
            if let Some(ref mut stored) = self.listener_frame {
                // Keep tracked ports synchronized when controller's actual upstream port changed.
                if let Some(new_port) = sample
                    .upstream_endpoint
                    .as_deref()
                    .and_then(|ep| Url::parse(ep).ok())
                    .filter(|url| url.host_str().is_some_and(is_loopback_host))
                    .and_then(|url| url.port())
                {
                    if !stored.owners.iter().any(|(p, _)| *p == new_port) {
                        if let Some((pid, sec, usec)) = sample
                            .source_instance
                            .as_deref()
                            .and_then(parse_source_instance_identity)
                        {
                            stored.owners.push((new_port, Some((pid, sec, usec))));
                        }
                    }
                }
            }
        }
        let received = now + started.elapsed().as_secs_f64();
        let transition = self.state.apply_sample(sample, expectation, received)?;
        publish(&transition.observation)?;
        self.persist_observation(&transition.observation);
        Ok(())
    }

    /// Verified listener PID of the currently healthy VPN observation, suitable
    /// for kernel `kqueue(EVFILT_PROC, NOTE_EXIT)` monitoring.
    pub fn observed_listener_pid(&self) -> Option<u32> {
        let obs = self.state.current_observation().filter(|o| VpnObservationState::healthy(o))?;
        let (pid, _, _) = parse_source_instance_identity(obs.source_instance.as_deref()?)?;
        Some(pid)
    }

    /// Lightweight steady-state verification against an already kernel-verified
    /// listener identity. Avoids contending on the shared `watch-native-collector`
    /// stream while still verifying kernel PID identity before/after controller HTTP
    /// reads and catching in-memory TAG node/mode switches immediately.
    ///
    /// Returns `Ok(true)` if steady-state verification succeeded and published a
    /// fresh observation, or `Ok(false)` if no prior kernel-verified listener
    /// identity is present (caller should run full listener-frame observation).
    pub fn observe_steady_state_controller(
        &mut self,
        reader: &HttpControllerVpnReader,
        expectation: &VpnExpectation,
        now: f64,
        mut collector_loss: impl FnMut() -> Option<CoreError>,
        mut publish: impl FnMut(&VpnObservation) -> Result<()>,
    ) -> Result<bool> {
        if self.listener_frame.is_none()
            || self.listener_not_before.is_some_and(|boundary| now < boundary)
        {
            return Ok(false);
        }
        let Some(prev) = self.state.current_observation().filter(|obs| VpnObservationState::healthy(obs)) else {
            return Ok(false);
        };
        let Some((pid, seconds, micros)) = prev
            .source_instance
            .as_deref()
            .and_then(parse_source_instance_identity)
        else {
            return Ok(false);
        };
        let started = Instant::now();
        let include_rules = self.state.needs_rules_refresh(expectation, now);
        let sample = reader.read_steady_state_observation(
            expectation,
            pid,
            (seconds, micros),
            include_rules,
            self.state.last_sample_seq().saturating_add(1),
            self.state.current_epoch(),
            now,
        )?;
        if let Some(error) = collector_loss() {
            return Err(error);
        }
        let received = now + started.elapsed().as_secs_f64();
        let transition = self.state.apply_sample(sample, expectation, received)?;
        publish(&transition.observation)?;
        self.persist_observation(&transition.observation);
        Ok(true)
    }

    pub fn invalidate_network_event(&mut self, reason: &str, expectation: &VpnExpectation, now: f64) -> Option<VpnObservation> {
        self.listener_not_before = Some(now);
        self.invalidate_if_changed(reason, expectation, now)
    }

    pub fn invalidate_if_changed(&mut self, reason: &str, expectation: &VpnExpectation, now: f64) -> Option<VpnObservation> {
        if self.state.current_observation().is_some_and(|obs| obs.source_error.as_deref() == Some(reason)
            && obs.source_instance.is_none()) {
            return None;
        }
        Some(self.handle_invalidation_event(reason, expectation, now).observation)
    }

    pub fn handle_invalidation_event(
        &mut self,
        reason: impl Into<String>,
        expectation: &VpnExpectation,
        now: f64,
    ) -> VpnObservationTransition {
        let transition = self.state.invalidate(reason, expectation, now);
        self.persist_observation(&transition.observation);
        transition
    }

    fn persist_observation(&self, observation: &VpnObservation) {
        if let Some(ref store) = self.storage {
            let path = store.paths.base().join("vpn-observation.json");
            {
                let guard = self
                    .last_persisted
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((ref prev, written_at)) = *guard {
                    if VpnObservationState::effective_fields_equal(prev, observation)
                        && prev.epoch == observation.epoch
                        && prev.consistency == observation.consistency
                        && observation.observed_at >= prev.observed_at
                        && (observation.observed_at - prev.observed_at) < 15.0
                        && written_at.elapsed() < Duration::from_secs(15)
                        && path.is_file()
                    {
                        return;
                    }
                }
            }
            if let Ok(val) = serde_json::to_value(observation) {
                if store.atomic_ephemeral_json(&path, &val).is_ok() {
                    *self
                        .last_persisted
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some((observation.clone(), Instant::now()));
                }
            }
        }
    }
}

/// Evaluates a single line from Mihomo's read-only `GET /logs?level=info` stream.
/// Returns `true` immediately when a config reload, selector/URLTest/Fallback transition,
/// or a changed outbound `using <Group>[<Hop>]` chain is observed, while ignoring
/// repetitive traffic lines whose resolved chain has not changed.
pub fn classify_mihomo_log_line_wake(
    raw_line: &str,
    seen_using_by_group: &mut std::collections::BTreeMap<String, String>,
) -> bool {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let payload = serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| v.get("payload").and_then(serde_json::Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_string());
    let lower = payload.to_ascii_lowercase();

    for keyword in [
        "parse config",
        "initial configuration",
        "reloading",
        "reload config",
        "selector",
        "urltest",
        "url-test",
        "fallback",
        "loadbalance",
        "load-balance",
        "changed to",
        "update proxy",
    ] {
        if lower.contains(keyword) {
            seen_using_by_group.clear();
            return true;
        }
    }

    if let Some((_, rhs)) = payload.rsplit_once(" using ") {
        let chain_expr = rhs.trim();
        if !chain_expr.is_empty() && chain_expr.len() <= 512 {
            let root = chain_expr
                .split('[')
                .next()
                .unwrap_or(chain_expr)
                .trim()
                .to_string();
            if seen_using_by_group.len() >= 128 && !seen_using_by_group.contains_key(&root) {
                seen_using_by_group.clear();
            }
            if let Some(prev) = seen_using_by_group.insert(root, chain_expr.to_string()) {
                if prev != chain_expr {
                    return true;
                }
            }
            if matches!(chain_expr, "DIRECT" | "REJECT" | "REJECT-DROP")
                && (lower.contains("anthropic.com")
                    || lower.contains("claude.ai")
                    || lower.contains("openai.com")
                    || lower.contains("chatgpt.com"))
            {
                return true;
            }
        }
    }
    false
}

enum ControllerStream {
    Unix(std::os::unix::net::UnixStream),
    Tcp(std::net::TcpStream),
}

impl ControllerStream {
    fn connect(creds: &agent_watch_core::tag_config::Credentials) -> std::io::Result<Self> {
        if let Some(sock) = creds.unix_socket() {
            if let Ok(stream) = std::os::unix::net::UnixStream::connect(sock) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                return Ok(Self::Unix(stream));
            }
        }
        let stream = std::net::TcpStream::connect_timeout(&creds.endpoint(), Duration::from_secs(1))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        Ok(Self::Tcp(stream))
    }

    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        match self {
            Self::Unix(s) => s.write_all(bytes),
            Self::Tcp(s) => s.write_all(bytes),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read as _;
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }

    fn shutdown(&self) {
        match self {
            Self::Unix(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

impl std::io::Read for ControllerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        ControllerStream::read(self, buf)
    }
}

/// Spawns a read-only Mihomo `/logs?level=info` streaming watcher that operates
/// whether AI apps are open or closed, invoking `on_wake` in `<5ms` whenever
/// Mihomo logs a config reload, group/URLTest/Fallback switch, or outbound chain change.
pub fn spawn_mihomo_log_stream_watcher<R, W>(
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    resolve_creds: R,
    mut on_wake: W,
) -> Result<std::thread::JoinHandle<()>>
where
    R: Fn() -> Option<agent_watch_core::tag_config::Credentials> + Send + 'static,
    W: FnMut() + Send + 'static,
{
    let path = "/logs?level=info";
    if !agent_watch_core::tag_config::is_allowed_stream_path(path) {
        return Err(CoreError::new("stream_path_disallowed", "控制接口日志流路径未允许"));
    }
    std::thread::Builder::new()
        .name("watch-mihomo-log-stream".into())
        .spawn(move || {
            use std::sync::atomic::Ordering;
            let mut backoff = Duration::from_millis(300);
            while !stop.load(Ordering::Acquire) {
                let Some(creds) = resolve_creds() else {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    continue;
                };

                let mut stream = match ControllerStream::connect(&creds) {
                    Ok(s) => s,
                    Err(_) => {
                        let deadline = Instant::now() + backoff;
                        while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                        continue;
                    }
                };

                let mut req = format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: keep-alive\r\n"
                );
                if let Some(auth) = creds.authorization() {
                    req.push_str(&format!("Authorization: {auth}\r\n"));
                }
                req.push_str("\r\n");

                if stream.write_all(req.as_bytes()).is_err() {
                    stream.shutdown();
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                    continue;
                }

                // Read HTTP response header via buffered reader (1 syscall instead of 300+)
                // while preserving any trailing chunk/log bytes already buffered for line streaming.
                use std::io::{BufRead as _, Read as _};
                let mut reader = std::io::BufReader::with_capacity(4096, stream);
                let mut status_ok = false;
                let mut header_ok = false;
                let mut header_bytes = 0usize;
                let mut first_line = true;
                let mut header_line = String::with_capacity(256);
                let head_deadline = Instant::now() + Duration::from_secs(2);
                while !stop.load(Ordering::Acquire)
                    && Instant::now() < head_deadline
                    && header_bytes < 8192
                {
                    match (&mut reader).take(8192).read_line(&mut header_line) {
                        Ok(0) => break,
                        Ok(n) => {
                            header_bytes = header_bytes.saturating_add(n);
                            if !header_line.ends_with('\n') {
                                if header_line.len() >= 8192 {
                                    break;
                                }
                                continue;
                            }
                            if first_line {
                                first_line = false;
                                status_ok = header_line.split_whitespace().nth(1) == Some("200");
                            }
                            if header_line == "\r\n" || header_line == "\n" {
                                header_ok = status_ok;
                                break;
                            }
                            header_line.clear();
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                }
                if !header_ok {
                    reader.get_ref().shutdown();
                    let deadline = Instant::now() + backoff.max(Duration::from_secs(1));
                    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                    continue;
                }

                backoff = Duration::from_millis(300);
                let mut seen_using = std::collections::BTreeMap::new();
                let mut line_buf = String::with_capacity(512);
                let mut skip_oversize_until_newline = false;
                let mut last_wake = Option::<Instant>::None;

                while !stop.load(Ordering::Acquire) {
                    let remaining_cap = 4096usize.saturating_sub(line_buf.len()).max(1) as u64;
                    match (&mut reader).take(remaining_cap).read_line(&mut line_buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            if line_buf.ends_with('\n') {
                                if !skip_oversize_until_newline {
                                    let trimmed = line_buf.trim_end_matches(['\r', '\n']);
                                    if classify_mihomo_log_line_wake(trimmed, &mut seen_using) {
                                        let debounced = last_wake.is_some_and(|at| {
                                            at.elapsed() < Duration::from_millis(25)
                                        });
                                        if !debounced {
                                            last_wake = Some(Instant::now());
                                            on_wake();
                                        }
                                    }
                                }
                                skip_oversize_until_newline = false;
                                line_buf.clear();
                            } else if line_buf.len() >= 4096 {
                                skip_oversize_until_newline = true;
                                line_buf.clear();
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                            skip_oversize_until_newline = false;
                            line_buf.clear();
                        }
                        Err(_) => break,
                    }
                }
                reader.get_ref().shutdown();
            }
        })
        .map_err(|_| CoreError::new("mihomo_log_stream_spawn_failed", "Mihomo 实时日志流监听启动失败"))
}

/// Fast synchronous (~1–2ms over local Unix socket / loopback) pre-dial check verifying
/// that the local VPN controller's current mode, selector digest across all groups,
/// resolved node/chain, and `load_balance_active == false` still match `expected`.
pub fn verify_controller_matches_observation(
    creds: agent_watch_core::tag_config::Credentials,
    group: &str,
    expected: &VpnObservation,
) -> std::result::Result<(), String> {
    let parsed_proxy = expected
        .upstream_endpoint
        .as_deref()
        .and_then(normalize_loopback_http_endpoint)
        .and_then(|u| Url::parse(&u).ok());
    let expected_host = parsed_proxy
        .as_ref()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "127.0.0.1".into());
    let expected_port = parsed_proxy.as_ref().and_then(Url::port);

    let client = crate::local_http::Client::new(creds).with_keep_alive(true);
    let deadline = Instant::now() + Duration::from_millis(600);
    let (snap, consistency) = client
        .observe_fast_vpn_state_before(group, &expected_host, expected_port, false, deadline)
        .map_err(|_| "controller_unreachable_before_dial".to_string())?;
    if !consistency.is_consistent() {
        return Err("controller_inconsistent_before_dial".into());
    }
    if snap.load_balance_active {
        return Err("vpn_load_balance_forbidden".into());
    }
    if expected.running_mode != ObservedField::Known(snap.running_mode) {
        return Err("vpn_mode_changed_before_dial".into());
    }
    if expected.selected_node != snap.selected_node || expected.proxy_chain != snap.proxy_chain {
        return Err("vpn_node_changed_before_dial".into());
    }
    let composed_rev = compose_controller_source_revision(snap.revision, &snap.selectors_digest);
    if expected.source_revision.is_some()
        && composed_rev.is_some()
        && expected.source_revision != composed_rev
    {
        return Err("vpn_selectors_changed_before_dial".into());
    }
    Ok(())
}

fn offline_external_controller_options() -> serde_json::Value {
    serde_json::json!({
        "available": false,
        "client_label": "外部客户端未就绪",
        "current_mode": serde_json::Value::Null,
        "tun_enabled": serde_json::Value::Null,
        "active_group": serde_json::Value::Null,
        "active_node": serde_json::Value::Null,
        "groups": [],
    })
}

fn is_builtin_non_proxy_leaf(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    )
}

fn is_controller_group_entry(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    if obj.get("all").and_then(serde_json::Value::as_array).is_some() {
        return true;
    }
    let Some(kind) = obj.get("type").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let norm: String = kind
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        norm.as_str(),
        "selector" | "urltest" | "fallback" | "loadbalance" | "relay"
    )
}

fn collect_group_leaf_nodes(
    proxies_map: &serde_json::Map<String, serde_json::Value>,
    group_name: &str,
    depth: usize,
    visited_groups: &mut std::collections::BTreeSet<String>,
    seen_leaves: &mut std::collections::BTreeSet<String>,
    out: &mut Vec<String>,
) {
    if depth > 6 || out.len() >= 512 {
        return;
    }
    let Some(obj) = proxies_map
        .get(group_name)
        .and_then(serde_json::Value::as_object)
    else {
        return;
    };
    let Some(all) = obj.get("all").and_then(serde_json::Value::as_array) else {
        return;
    };
    if !visited_groups.insert(group_name.to_string()) {
        return;
    }
    for item in all {
        let Some(child_name) = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if is_builtin_non_proxy_leaf(child_name)
            || agent_watch_core::vpn_profile::is_informational_pseudo_node(child_name)
        {
            continue;
        }
        if let Some(child_obj) = proxies_map
            .get(child_name)
            .and_then(serde_json::Value::as_object)
        {
            if is_controller_group_entry(child_obj) {
                if depth < 6 {
                    collect_group_leaf_nodes(
                        proxies_map,
                        child_name,
                        depth + 1,
                        visited_groups,
                        seen_leaves,
                        out,
                    );
                }
            } else if child_obj
                .get("type")
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                if seen_leaves.insert(child_name.to_string()) {
                    out.push(child_name.to_string());
                }
            }
        }
    }
}

fn external_group_sort_rank(name: &str) -> u8 {
    if name == "GLOBAL" {
        return 0;
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("ai")
        || lower.contains("claude")
        || lower.contains("gpt")
        || lower.contains("openai")
    {
        return 1;
    }
    2
}

pub(crate) fn build_external_controller_options_payload(
    client_label: &str,
    preferred_group: Option<&str>,
    configs: &serde_json::Value,
    proxies_payload: &serde_json::Value,
    kernel_tun: Option<bool>,
) -> serde_json::Value {
    let Some(proxies) = proxies_payload.get("proxies").filter(|v| v.is_object()) else {
        return offline_external_controller_options();
    };
    let Some(proxies_map) = proxies.as_object() else {
        return offline_external_controller_options();
    };

    let current_mode = configs
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|m| matches!(m.as_str(), "global" | "rule" | "direct"));

    let config_tun = configs
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(serde_json::Value::as_bool);
    let tun_enabled = match (config_tun, kernel_tun) {
        (Some(false), _) => Some(false),
        (Some(true), Some(active)) => Some(active),
        (Some(true), None) => Some(true),
        (None, active) => active,
    };

    struct GroupEntry {
        name: String,
        kind: Option<String>,
        now: Option<String>,
        resolved_leaf: Option<String>,
        nodes: Vec<String>,
    }

    let mut group_entries: Vec<GroupEntry> = Vec::new();
    for (group_name, val) in proxies_map {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if !is_controller_group_entry(obj) {
            continue;
        }
        let mut visited_groups = std::collections::BTreeSet::new();
        let mut seen_leaves = std::collections::BTreeSet::new();
        let mut nodes = Vec::new();
        collect_group_leaf_nodes(
            proxies_map,
            group_name,
            0,
            &mut visited_groups,
            &mut seen_leaves,
            &mut nodes,
        );
        let resolved_leaf = agent_watch_core::tag_config::resolve_chain(proxies, group_name)
            .and_then(|v| v.first().cloned());
        if let Some(ref leaf) = resolved_leaf {
            if !is_builtin_non_proxy_leaf(leaf)
                && !agent_watch_core::vpn_profile::is_informational_pseudo_node(leaf)
                && seen_leaves.insert(leaf.clone())
            {
                nodes.push(leaf.clone());
            }
        }
        if nodes.is_empty() {
            continue;
        }
        let kind = obj
            .get("type")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let now = obj
            .get("now")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        group_entries.push(GroupEntry {
            name: group_name.clone(),
            kind,
            now,
            resolved_leaf,
            nodes,
        });
    }

    group_entries.sort_by(|a, b| {
        external_group_sort_rank(&a.name)
            .cmp(&external_group_sort_rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });

    let pref = preferred_group.map(str::trim).filter(|s| !s.is_empty());
    let active_group = match current_mode.as_deref() {
        Some("global") => group_entries
            .iter()
            .find(|g| g.name == "GLOBAL")
            .or_else(|| group_entries.first())
            .map(|g| g.name.clone()),
        Some("rule") => pref
            .filter(|p| *p != "GLOBAL")
            .and_then(|p| group_entries.iter().find(|g| g.name == p))
            .or_else(|| {
                group_entries
                    .iter()
                    .find(|g| external_group_sort_rank(&g.name) == 1)
            })
            .or_else(|| {
                pref.and_then(|p| group_entries.iter().find(|g| g.name == p))
            })
            .or_else(|| group_entries.first())
            .map(|g| g.name.clone()),
        _ => group_entries.first().map(|g| g.name.clone()),
    };

    let active_node = if current_mode.as_deref() == Some("direct") {
        Some("DIRECT".to_string())
    } else {
        active_group
            .as_deref()
            .and_then(|g| {
                agent_watch_core::tag_config::resolve_chain(proxies, g)
                    .and_then(|v| v.first().cloned())
            })
            .or_else(|| {
                agent_watch_core::tag_config::resolve_chain(proxies, "GLOBAL")
                    .and_then(|v| v.first().cloned())
            })
    };

    let groups_json: Vec<serde_json::Value> = group_entries
        .into_iter()
        .map(|g| {
            serde_json::json!({
                "name": g.name,
                "kind": g.kind,
                "now": g.now,
                "resolved_leaf": g.resolved_leaf,
                "nodes": g.nodes,
            })
        })
        .collect();

    serde_json::json!({
        "available": true,
        "client_label": client_label,
        "current_mode": current_mode,
        "tun_enabled": tun_enabled,
        "active_group": active_group,
        "active_node": active_node,
        "groups": groups_json,
    })
}

/// Bounded (`<= 600ms`), strictly read-only inspection of the local TAG / Clash / Mihomo
/// controller to populate UI selector options and live external VPN status.
pub fn inspect_external_controller_options(
    storage: &StateStore,
    proxy_mode: &str,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_millis(600);
    let Ok(creds) = resolve_vpn_controller_credentials(storage, proxy_mode) else {
        return offline_external_controller_options();
    };
    let sock_str = creds
        .unix_socket()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let client_label = if proxy_mode.eq_ignore_ascii_case("tag") || sock_str.contains("tag") {
        "TAG (Mihomo)"
    } else if proxy_mode.eq_ignore_ascii_case("flclash") || sock_str.contains("com.follow.clash") {
        "FlClash (Mihomo)"
    } else if proxy_mode.eq_ignore_ascii_case("clash-verge") || sock_str.contains("clash-verge") {
        "Clash Verge (Mihomo)"
    } else if sock_str.contains("mihomo-party") {
        "Mihomo Party"
    } else if proxy_mode.eq_ignore_ascii_case("clash") || proxy_mode.eq_ignore_ascii_case("clashx") {
        "Clash (Mihomo)"
    } else if storage
        .paths
        .home
        .join("Library/Application Support/com.tag.lab.v2")
        .exists()
    {
        "TAG (Mihomo)"
    } else if storage
        .paths
        .home
        .join("Library/Application Support/com.follow.clash")
        .exists()
    {
        "FlClash (Mihomo)"
    } else if storage
        .paths
        .home
        .join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev")
        .exists()
    {
        "Clash Verge (Mihomo)"
    } else {
        "Clash / Mihomo"
    };

    let client = Client::new(creds).with_timeout(Duration::from_millis(500));
    if Instant::now() >= deadline {
        return offline_external_controller_options();
    }
    let Ok(configs) = client.get("/configs") else {
        return offline_external_controller_options();
    };
    if Instant::now() >= deadline {
        return offline_external_controller_options();
    }
    let Ok(proxies_payload) = client.get("/proxies") else {
        return offline_external_controller_options();
    };
    let kernel_tun = if Instant::now() < deadline {
        sample_macos_kernel_tun_active(deadline)
    } else {
        None
    };
    let preferred_group = (crate::config_store::ConfigStore {
        storage: storage.clone(),
    })
    .load()
    .ok()
    .and_then(|cfg| {
        cfg.vpn_expectation
            .map(|e| e.proxy_group)
            .filter(|g| !g.trim().is_empty())
            .or_else(|| (!cfg.proxy_group.trim().is_empty()).then_some(cfg.proxy_group))
    });

    build_external_controller_options_payload(
        client_label,
        preferred_group.as_deref(),
        &configs,
        &proxies_payload,
        kernel_tun,
    )
}

/// Parses read-only `scutil --proxy` output and returns an enabled loopback HTTP or HTTPS proxy
/// port (`127.0.0.1` / `localhost`), excluding `exclude_port` (`watch-vpn-core`'s own private port).
pub fn parse_scutil_enabled_http_loopback_port(text: &str, exclude_port: Option<u16>) -> Option<u16> {
    if !text.contains("<dictionary>") {
        return None;
    }
    let mut kv = std::collections::BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    for (en_key, host_key, port_key) in [
        ("HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
    ] {
        let enabled = kv.get(en_key).map(String::as_str) == Some("1");
        if !enabled {
            continue;
        }
        let host_ok = kv.get(host_key).is_some_and(|h| {
            let clean = h.rsplit_once('@').map(|(_, rhs)| rhs).unwrap_or(h.as_str());
            clean == "127.0.0.1" || clean.eq_ignore_ascii_case("localhost")
        });
        let port = kv
            .get(port_key)
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p > 0 && Some(p) != exclude_port);
        if host_ok {
            if let Some(p) = port {
                return Some(p);
            }
        }
    }
    None
}

fn managed_own_loopback_port(storage: &StateStore) -> Option<u16> {
    crate::managed_vpn::read_runtime_state(storage)
        .upstream_endpoint
        .as_deref()
        .and_then(normalize_loopback_http_endpoint)
        .and_then(|u| Url::parse(&u).ok())
        .and_then(|u| u.port())
}

fn tcp_loopback_port_reachable(port: u16, timeout: Duration) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, timeout).is_ok()
}

fn read_yaml_mode_for_source(storage: &StateStore, proxy_mode: &str) -> Option<&'static str> {
    if !matches!(proxy_mode, "flclash" | "clash-verge" | "clash" | "clashx" | "tag") {
        return None;
    }
    for path in vpn_controller_config_paths(&storage.paths.home, proxy_mode)
        .into_iter()
        .filter(|p| is_yaml_credential_candidate(p))
    {
        if let Ok(Some(bytes)) = storage.read_bytes(&path, agent_watch_core::tag_config::CONFIG_LIMIT) {
            if let Ok(text) = String::from_utf8(bytes) {
                if let Some(mode) = agent_watch_core::tag_config::parse_yaml_running_mode(&text) {
                    return Some(mode);
                }
            }
        }
    }
    None
}

fn discover_live_external_proxy_port(
    storage: &StateStore,
    configured_proxy_url: &str,
    proxy_mode: &str,
    scutil_port: Option<u16>,
    tun_active: bool,
    exclude_port: Option<u16>,
) -> Option<u16> {
    if let Some(p) = scutil_port.filter(|&p| Some(p) != exclude_port) {
        if tcp_loopback_port_reachable(p, Duration::from_millis(60)) {
            return Some(p);
        }
    }
    if !tun_active {
        return None;
    }
    // When host TUN (`utun*`) is active without system proxy, check controller `/configs` first,
    // then local YAML proxy ports, configured `proxy_url`, and well-known external VPN proxy ports.
    if let Ok(creds) = resolve_vpn_controller_credentials(storage, proxy_mode) {
        let client = Client::new(creds).with_timeout(Duration::from_millis(160));
        if let Ok(configs) = client.get("/configs") {
            let mode = configs.get("mode").and_then(serde_json::Value::as_str).unwrap_or("");
            if !mode.eq_ignore_ascii_case("direct") {
                for key in ["mixed-port", "port"] {
                    if let Some(p) = configs
                        .get(key)
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .filter(|&p| p > 0 && Some(p) != exclude_port)
                    {
                        if tcp_loopback_port_reachable(p, Duration::from_millis(60)) {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    let mut candidates: Vec<u16> = Vec::with_capacity(10);
    if matches!(proxy_mode, "flclash" | "clash-verge" | "clash" | "clashx" | "tag") {
        for path in vpn_controller_config_paths(&storage.paths.home, proxy_mode)
            .into_iter()
            .filter(|p| is_yaml_credential_candidate(p))
        {
            if let Ok(Some(bytes)) = storage.read_bytes(&path, agent_watch_core::tag_config::CONFIG_LIMIT) {
                if let Ok(text) = String::from_utf8(bytes) {
                    if agent_watch_core::tag_config::parse_yaml_running_mode(&text) == Some("direct") {
                        continue;
                    }
                    for p in agent_watch_core::tag_config::parse_yaml_proxy_ports(&text) {
                        if Some(p) != exclude_port && !candidates.contains(&p) {
                            candidates.push(p);
                        }
                    }
                }
            }
        }
    }
    if let Some(cfg_port) = normalize_loopback_http_endpoint(configured_proxy_url)
        .and_then(|u| Url::parse(&u).ok())
        .and_then(|u| u.port())
        .filter(|&p| p > 0 && Some(p) != exclude_port)
    {
        candidates.push(cfg_port);
    }
    for well_known in [7890u16, 7897, 47890, 6152, 1087, 10809] {
        if Some(well_known) != exclude_port && !candidates.contains(&well_known) {
            candidates.push(well_known);
        }
    }
    candidates
        .into_iter()
        .find(|&p| tcp_loopback_port_reachable(p, Duration::from_millis(50)))
}

/// Client-agnostic read-only external VPN reader for clients without an exposed Clash HTTP
/// controller (e.g. default-mode FlClash without `:9090`, Surge `:6152`, Shadowrocket, V2rayU,
/// Karing, and pure-TUN WireGuard / NetworkExtension VPNs).
pub struct SystemNetworkVpnReader {
    pub storage: StateStore,
    pub listener_snapshot_probe: Option<ListenerSnapshotProbe>,
}

impl SystemNetworkVpnReader {
    pub fn new(storage: StateStore) -> Self {
        Self {
            storage,
            listener_snapshot_probe: None,
        }
    }

    pub fn with_listener_snapshot_result(mut self, probe: ListenerSnapshotProbe) -> Self {
        self.listener_snapshot_probe = Some(probe);
        self
    }

    pub(crate) fn read_observation_with_snapshot_probe(
        &self,
        expectation: &VpnExpectation,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
        probe: &dyn Fn(Duration) -> Option<KernelListenerSnapshot>,
    ) -> VpnObservation {
        self.read_observation_inner(
            expectation,
            sample_seq,
            epoch,
            now,
            Some(&|timeout| {
                probe(timeout).ok_or_else(|| {
                    CoreError::new("vpn_listener_unavailable", "系统监听采样不可用")
                })
            }),
        )
    }

    fn read_observation_inner(
        &self,
        expectation: &VpnExpectation,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
        snapshot_probe: Option<&dyn Fn(Duration) -> Result<KernelListenerSnapshot>>,
    ) -> VpnObservation {
        let started = Instant::now();
        let deadline = started + Duration::from_millis(800);
        let source_name = if expectation.proxy_mode.trim().is_empty() {
            "auto".to_string()
        } else {
            expectation.proxy_mode.clone()
        };
        let exclude_port = managed_own_loopback_port(&self.storage);
        let raw_scutil = read_macos_scutil_proxy_raw(deadline);
        let scutil_port = raw_scutil
            .as_deref()
            .and_then(|t| parse_scutil_enabled_http_loopback_port(t, exclude_port));
        let active_tun_iface = crate::managed_vpn::detect_active_tunnel_interface();
        let tun_active = active_tun_iface.is_some();

        let explicit_port_only = expectation.configured
            && expectation.require_tun == Some(false)
            && expectation.require_system_proxy == Some(false);
        let proxy_port = discover_live_external_proxy_port(
            &self.storage,
            &expectation.proxy_url,
            &source_name,
            scutil_port,
            tun_active,
            exclude_port,
        )
        .or_else(|| {
            if !explicit_port_only {
                return None;
            }
            normalize_loopback_http_endpoint(&expectation.proxy_url)
                .and_then(|u| Url::parse(&u).ok())
                .and_then(|u| u.port())
                .filter(|&p| Some(p) != exclude_port && tcp_loopback_port_reachable(p, Duration::from_millis(60)))
        });

        let sys_proxy_field = match (&raw_scutil, proxy_port) {
            (Some(text), Some(port)) => parse_scutil_proxy_output(text, "127.0.0.1", Some(port)),
            (Some(text), None) => parse_scutil_proxy_output(text, "127.0.0.1", None),
            (None, _) => ObservedField::Unknown("system_proxy_unavailable".into()),
        };
        let sys_proxy_active = sys_proxy_field == ObservedField::Known(true);

        if let Some(port) = proxy_port {
            if sys_proxy_active || tun_active || explicit_port_only {
                let owner_identity = snapshot_probe
                    .and_then(|probe| probe(deadline.saturating_duration_since(Instant::now())).ok())
                    .and_then(|snap| kernel_listener_owner(&snap.evidence, port))
                    .and_then(|pid| {
                        let (sec, usec) = agent_watch_system::process_start_time_any_user(pid)?;
                        Some(format!("pid:{pid}:{sec}:{usec}"))
                    })
                    .unwrap_or_else(|| format!("system-proxy:127.0.0.1:{port}"));
                let mode_val = read_yaml_mode_for_source(&self.storage, &source_name)
                    .map(str::to_owned)
                    .or_else(|| expectation.running_mode.clone())
                    .unwrap_or_else(|| "rule".into());
                return VpnObservation {
                    source: source_name,
                    source_instance: Some(owner_identity),
                    source_revision: Some(format!("port:{port}|mode:{mode_val}|tun:{tun_active}|sys:{sys_proxy_active}")),
                    upstream_endpoint: Some(format!("http://127.0.0.1:{port}")),
                    upstream_protocol: ObservedField::Known(
                        agent_watch_core::vpn::UpstreamProtocol::MixedHttp,
                    ),
                    running_mode: ObservedField::Known(mode_val),
                    tun_enabled: ObservedField::Known(tun_active),
                    system_proxy_enabled: if sys_proxy_active {
                        ObservedField::Known(true)
                    } else {
                        ObservedField::Known(false)
                    },
                    selected_group: ObservedField::Unknown("controller_unavailable".into()),
                    selected_node: ObservedField::Unknown("controller_unavailable".into()),
                    proxy_chain: ObservedField::Unknown("controller_unavailable".into()),
                    rules_digest: ObservedField::Unknown("controller_unavailable".into()),
                    sample_started_at: now,
                    observed_at: now,
                    valid_until: now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS,
                    consistency: ObservationConsistency::RevisionVerified,
                    source_error: None,
                    sample_seq,
                    epoch,
                };
            }
        }

        if let Some(iface) = active_tun_iface {
            return VpnObservation {
                source: source_name,
                source_instance: Some(format!("kernel-tun:{iface}")),
                source_revision: Some(format!("tun:{iface}")),
                upstream_endpoint: None,
                upstream_protocol: ObservedField::Unknown("pure_tun_no_http_proxy".into()),
                running_mode: ObservedField::Known("rule".into()),
                tun_enabled: ObservedField::Known(true),
                system_proxy_enabled: ObservedField::Known(false),
                selected_group: ObservedField::Known("TUN".into()),
                selected_node: ObservedField::Known(format!("TUN ({iface})")),
                proxy_chain: ObservedField::Known(vec![format!("TUN ({iface})")]),
                rules_digest: ObservedField::Unknown("pure_tun_no_controller".into()),
                sample_started_at: now,
                observed_at: now,
                valid_until: now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS,
                consistency: ObservationConsistency::RevisionVerified,
                source_error: None,
                sample_seq,
                epoch,
            };
        }

        let reason = "external_vpn_inactive".to_string();
        VpnObservation {
            source: source_name,
            source_instance: None,
            source_revision: None,
            upstream_endpoint: None,
            upstream_protocol: ObservedField::Unknown(reason.clone()),
            running_mode: ObservedField::Unknown(reason.clone()),
            tun_enabled: ObservedField::Known(false),
            system_proxy_enabled: ObservedField::Known(false),
            selected_group: ObservedField::Unknown(reason.clone()),
            selected_node: ObservedField::Unknown(reason.clone()),
            proxy_chain: ObservedField::Unknown(reason.clone()),
            rules_digest: ObservedField::Unknown(reason.clone()),
            sample_started_at: now,
            observed_at: now,
            valid_until: now + DEFAULT_VPN_OBSERVATION_TTL_SECONDS,
            consistency: ObservationConsistency::Unavailable(reason.clone()),
            source_error: Some(reason),
            sample_seq,
            epoch,
        }
    }
}

impl VpnSourceReader for SystemNetworkVpnReader {
    fn read_observation(
        &self,
        expectation: &VpnExpectation,
        _include_rules: bool,
        sample_seq: u64,
        epoch: VpnEpoch,
        now: f64,
    ) -> VpnObservation {
        self.read_observation_inner(
            expectation,
            sample_seq,
            epoch,
            now,
            self.listener_snapshot_probe
                .as_deref()
                .map(|probe| probe as &dyn Fn(Duration) -> Result<KernelListenerSnapshot>),
        )
    }
}

/// Authoritative effective egress probe route shared across `EgressWatch`, `macos::online_facts`,
/// and `ip-intel` so protection, diagnostics, and UI never diverge on whether VPN is active or off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveProbeRoute {
    /// Built-in `watch-vpn-core` tunnel is healthy on its private loopback port.
    ManagedProxy {
        endpoint: String,
        selected_node: Option<String>,
    },
    /// Built-in `watch-vpn-core` mode is selected, but the private tunnel is stopped or unhealthy.
    /// Callers MUST fail closed (zero direct host requests, clear stale `live_egress`).
    ManagedInactiveFailClosed {
        reason: String,
    },
    /// External VPN (TAG, FlClash, Clash Verge, Surge, Shadowrocket, Sing-box, ClashX, V2rayU, etc.)
    /// is actively routing host traffic and exposes a verified loopback HTTP/Mixed proxy endpoint.
    ExternalProxy {
        endpoint: String,
        selected_node: Option<String>,
        proxy_chain: Vec<String>,
    },
    /// External pure-TUN / NetworkExtension VPN (WireGuard, Shadowrocket Pure-TUN, Mullvad, System VPN)
    /// has no local HTTP proxy port, but an active kernel `utun*`/`ipsec*`/`ppp*` default/public route.
    ExternalPureTun {
        interface: String,
    },
    /// External mode is selected and ALL external VPNs are turned off or idle in background
    /// (neither active `utun*` route nor enabled macOS `scutil --proxy`). Host is on physical NIC (`en0`).
    DirectHost,
}

#[derive(Debug, Clone, Default)]
pub struct HostNetworkFacts {
    pub managed_endpoint: Option<String>,
    pub managed_node_name: Option<String>,
    pub scutil_loopback_port: Option<u16>,
    pub active_tun_interface: Option<String>,
    pub discovered_external_port: Option<u16>,
}

/// Pure, deterministic route resolver given `Config`, optional live `VpnObservation`, and sampled
/// `HostNetworkFacts` (enabling thorough offline unit testing of all 5 route states).
pub fn resolve_effective_probe_route_from_facts(
    cfg: &agent_watch_core::config::Config,
    obs: Option<&VpnObservation>,
    facts: &HostNetworkFacts,
) -> EffectiveProbeRoute {
    let is_managed = cfg.effective_vpn_source_mode()
        == agent_watch_core::vpn_profile::VpnSourceMode::Managed;
    if is_managed {
        let obs_ep = obs
            .filter(|o| o.source == crate::managed_vpn::MANAGED_VPN_SOURCE && o.source_error.is_none())
            .and_then(|o| o.upstream_endpoint.as_deref())
            .and_then(normalize_loopback_http_endpoint);
        let ep = obs_ep.or_else(|| {
            facts
                .managed_endpoint
                .as_deref()
                .and_then(normalize_loopback_http_endpoint)
        });
        if let Some(endpoint) = ep {
            let selected_node = obs
                .filter(|o| o.source == crate::managed_vpn::MANAGED_VPN_SOURCE)
                .and_then(|o| o.selected_node.known().cloned())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| facts.managed_node_name.clone().filter(|s| !s.trim().is_empty()))
                .or_else(|| {
                    cfg.managed_vpn
                        .as_ref()
                        .map(|m| m.selected_node_name.clone())
                        .filter(|s| !s.trim().is_empty())
                });
            return EffectiveProbeRoute::ManagedProxy {
                endpoint,
                selected_node,
            };
        }
        return EffectiveProbeRoute::ManagedInactiveFailClosed {
            reason: "当前处于「独立内置 VPN」模式但独立隧道尚未启动；为保护隐私已拒绝回退本机网络探测".into(),
        };
    }

    let explicit_port_only = cfg.vpn_expectation.as_ref().is_some_and(|e| {
        e.configured && e.require_tun == Some(false) && e.require_system_proxy == Some(false)
    });

    if let Some(o) = obs.filter(|o| {
        o.source != crate::managed_vpn::MANAGED_VPN_SOURCE && o.source_error.is_none()
    }) {
        let is_direct_mode = o.running_mode == ObservedField::Known("direct".into());
        if !is_direct_mode {
            if let Some(endpoint) = o
                .upstream_endpoint
                .as_deref()
                .and_then(normalize_loopback_http_endpoint)
            {
                let both_off = o.tun_enabled == ObservedField::Known(false)
                    && o.system_proxy_enabled == ObservedField::Known(false);
                if !both_off || explicit_port_only {
                    let selected_node = o
                        .selected_node
                        .known()
                        .cloned()
                        .filter(|s| !s.trim().is_empty());
                    let proxy_chain = o.proxy_chain.known().cloned().unwrap_or_default();
                    return EffectiveProbeRoute::ExternalProxy {
                        endpoint,
                        selected_node,
                        proxy_chain,
                    };
                }
            } else if o.tun_enabled == ObservedField::Known(true) {
                let iface = o
                    .source_instance
                    .as_deref()
                    .and_then(|s| s.strip_prefix("kernel-tun:"))
                    .map(str::to_owned)
                    .or_else(|| facts.active_tun_interface.clone())
                    .unwrap_or_else(|| "utun".into());
                return EffectiveProbeRoute::ExternalPureTun { interface: iface };
            }
        }
    }

    if let Some(port) = facts.scutil_loopback_port {
        return EffectiveProbeRoute::ExternalProxy {
            endpoint: format!("http://127.0.0.1:{port}"),
            selected_node: None,
            proxy_chain: Vec::new(),
        };
    }
    if let Some(ref iface) = facts.active_tun_interface {
        if let Some(port) = facts.discovered_external_port {
            return EffectiveProbeRoute::ExternalProxy {
                endpoint: format!("http://127.0.0.1:{port}"),
                selected_node: None,
                proxy_chain: Vec::new(),
            };
        }
        return EffectiveProbeRoute::ExternalPureTun {
            interface: iface.clone(),
        };
    }
    if explicit_port_only {
        if let Some(port) = facts.discovered_external_port {
            return EffectiveProbeRoute::ExternalProxy {
                endpoint: format!("http://127.0.0.1:{port}"),
                selected_node: None,
                proxy_chain: Vec::new(),
            };
        }
    }
    if let Some(err) = obs
        .filter(|o| o.source != crate::managed_vpn::MANAGED_VPN_SOURCE)
        .and_then(|o| o.source_error.as_deref())
        .filter(|e| *e != "external_vpn_inactive")
    {
        return EffectiveProbeRoute::ManagedInactiveFailClosed {
            reason: format!(
                "外部 VPN 配置或控制器读取异常（{err}）；为防止绕过代理裸连已保持阻断，等待下一轮恢复"
            ),
        };
    }
    EffectiveProbeRoute::DirectHost
}

/// Zero-subprocess, non-blocking route resolver dedicated to the `claude-session-guard`
/// authority event loop (`deliver_event_at`). Consumes the already-sampled `VpnObservation`
/// from `vpn_observer_worker` (and `ManagedVpnRuntimeState` in Managed mode) without ever
/// spawning `scutil`, `route`, or loopback TCP connect probes on the heartbeat authority thread.
pub fn resolve_effective_probe_route_nonblocking(
    storage: &StateStore,
    cfg: &agent_watch_core::config::Config,
    obs: Option<&VpnObservation>,
) -> EffectiveProbeRoute {
    let is_managed = cfg.effective_vpn_source_mode()
        == agent_watch_core::vpn_profile::VpnSourceMode::Managed;
    if is_managed {
        let rt = crate::managed_vpn::read_runtime_state(storage);
        let facts = HostNetworkFacts {
            managed_endpoint: crate::managed_vpn::active_upstream_endpoint(storage),
            managed_node_name: rt.node_name,
            ..HostNetworkFacts::default()
        };
        return resolve_effective_probe_route_from_facts(cfg, obs, &facts);
    }
    let resolved = resolve_effective_probe_route_from_facts(cfg, obs, &HostNetworkFacts::default());
    if matches!(resolved, EffectiveProbeRoute::DirectHost) {
        let explicit_port_only = cfg.vpn_expectation.as_ref().is_some_and(|e| {
            e.configured && e.require_tun == Some(false) && e.require_system_proxy == Some(false)
        });
        let confirmed_direct_or_off = obs
            .filter(|o| o.source != crate::managed_vpn::MANAGED_VPN_SOURCE)
            .is_some_and(|o| {
                let direct_mode = o.source_error.is_none()
                    && o.running_mode == ObservedField::Known("direct".into());
                let both_off = !explicit_port_only
                    && (o.source_error.is_none()
                        || o.source_error.as_deref() == Some("external_vpn_inactive"))
                    && o.tun_enabled == ObservedField::Known(false)
                    && o.system_proxy_enabled == ObservedField::Known(false);
                direct_mode || both_off
            });
        if !confirmed_direct_or_off {
            return EffectiveProbeRoute::ManagedInactiveFailClosed {
                reason: "外部 VPN 观测尚未就绪或处于瞬时切换中；已拒绝回退本机直连探测".into(),
            };
        }
    }
    resolved
}

fn sample_cached_host_network_facts(
    storage: &StateStore,
    cfg: &agent_watch_core::config::Config,
) -> HostNetworkFacts {
    static FACTS_CACHE: std::sync::OnceLock<
        std::sync::Mutex<Option<(Instant, Option<u16>, String, String, bool, HostNetworkFacts)>>,
    > = std::sync::OnceLock::new();
    let cache = FACTS_CACHE.get_or_init(|| std::sync::Mutex::new(None));

    let exclude_port = managed_own_loopback_port(storage);
    let ext_mode = cfg
        .vpn_expectation
        .as_ref()
        .map(|e| e.proxy_mode.as_str())
        .filter(|m| !m.trim().is_empty() && *m != crate::managed_vpn::MANAGED_VPN_SOURCE)
        .unwrap_or(cfg.proxy_mode.as_str());
    let explicit_port_only = cfg.vpn_expectation.as_ref().is_some_and(|e| {
        e.configured && e.require_tun == Some(false) && e.require_system_proxy == Some(false)
    });

    if let Ok(guard) = cache.lock() {
        if let Some((at, prev_excl, ref prev_url, ref prev_mode, prev_port_only, ref cached)) =
            *guard
        {
            if at.elapsed() < Duration::from_millis(1500)
                && prev_excl == exclude_port
                && prev_url == &cfg.proxy_url
                && prev_mode == ext_mode
                && prev_port_only == explicit_port_only
            {
                return cached.clone();
            }
        }
    }

    let deadline = Instant::now() + Duration::from_millis(250);
    let scutil_port = read_macos_scutil_proxy_raw(deadline)
        .and_then(|t| parse_scutil_enabled_http_loopback_port(&t, exclude_port))
        .filter(|&p| tcp_loopback_port_reachable(p, Duration::from_millis(60)));
    let active_tun_interface = crate::managed_vpn::detect_active_tunnel_interface();
    let discovered_external_port = discover_live_external_proxy_port(
        storage,
        &cfg.proxy_url,
        ext_mode,
        scutil_port,
        active_tun_interface.is_some(),
        exclude_port,
    )
    .or_else(|| {
        if !explicit_port_only {
            return None;
        }
        normalize_loopback_http_endpoint(&cfg.proxy_url)
            .and_then(|u| Url::parse(&u).ok())
            .and_then(|u| u.port())
            .filter(|&p| {
                Some(p) != exclude_port && tcp_loopback_port_reachable(p, Duration::from_millis(60))
            })
    });

    let facts = HostNetworkFacts {
        managed_endpoint: None,
        managed_node_name: None,
        scutil_loopback_port: scutil_port,
        active_tun_interface,
        discovered_external_port,
    };
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((
            Instant::now(),
            exclude_port,
            cfg.proxy_url.clone(),
            ext_mode.to_string(),
            explicit_port_only,
            facts.clone(),
        ));
    }
    facts
}

/// Live host wrapper around `resolve_effective_probe_route_from_facts` for on-demand
/// foreground/CLI commands (`ip-intel`, `ai-probe`, `online_facts`, `coffee`, `dns-probe`).
pub fn resolve_effective_probe_route(
    storage: &StateStore,
    cfg: &agent_watch_core::config::Config,
    obs: Option<&VpnObservation>,
) -> EffectiveProbeRoute {
    let is_managed = cfg.effective_vpn_source_mode()
        == agent_watch_core::vpn_profile::VpnSourceMode::Managed;
    if is_managed {
        return resolve_effective_probe_route_nonblocking(storage, cfg, obs);
    }

    // Fast path 1: if `obs` already settles `ExternalProxy` or `ExternalPureTun` without needing
    // fresh subprocess probes, resolve immediately in 0ms!
    let quick_facts = HostNetworkFacts::default();
    let quick = resolve_effective_probe_route_from_facts(cfg, obs, &quick_facts);
    if matches!(
        quick,
        EffectiveProbeRoute::ExternalProxy { .. } | EffectiveProbeRoute::ExternalPureTun { .. }
    ) {
        return quick;
    }

    // Fast path 2: if `obs` is fresh and already confirmed both TUN=off and SystemProxy=off
    // (either an idle background daemon or `SystemNetworkVpnReader`'s `external_vpn_inactive`),
    // return `DirectHost` in 0ms without re-spawning `scutil` / `route`.
    let explicit_port_only = cfg.vpn_expectation.as_ref().is_some_and(|e| {
        e.configured && e.require_tun == Some(false) && e.require_system_proxy == Some(false)
    });
    if !explicit_port_only {
        if let Some(o) = obs.filter(|o| {
            o.source != crate::managed_vpn::MANAGED_VPN_SOURCE && o.is_fresh(crate::native::now())
        }) {
            let confirmed_both_off = (o.source_error.is_none()
                || o.source_error.as_deref() == Some("external_vpn_inactive"))
                && o.tun_enabled == ObservedField::Known(false)
                && o.system_proxy_enabled == ObservedField::Known(false);
            let confirmed_direct_mode =
                o.source_error.is_none() && o.running_mode == ObservedField::Known("direct".into());
            if confirmed_both_off || confirmed_direct_mode {
                return EffectiveProbeRoute::DirectHost;
            }
        }
    }

    let facts = sample_cached_host_network_facts(storage, cfg);
    resolve_effective_probe_route_from_facts(cfg, obs, &facts)
}

#[cfg(test)]
mod tests {
    use super::{kernel_listener_owner, CommandEvidence};

    #[test]
    fn failed_system_proxy_read_is_not_a_confirmed_change() {
        use super::{ObservedField, ObservationConsistency, reconcile_system_proxy_samples};
        for (before, after) in [
            (ObservedField::Known(true), ObservedField::Unknown("system_proxy_timeout".into())),
            (ObservedField::Unknown("system_proxy_timeout".into()), ObservedField::Known(true)),
        ] {
            let mut consistency = ObservationConsistency::RevisionVerified;
            let result = reconcile_system_proxy_samples(before, after, &mut consistency);
            assert_eq!(result, ObservedField::Unknown("system_proxy_timeout".into()));
            assert_eq!(consistency, ObservationConsistency::Unavailable("system_proxy_timeout".into()));
        }
        let mut consistency = ObservationConsistency::RevisionVerified;
        assert_eq!(reconcile_system_proxy_samples(ObservedField::Known(true), ObservedField::Known(false), &mut consistency),
            ObservedField::Unknown("system_proxy_inconsistent".into()));
        assert!(matches!(consistency, ObservationConsistency::InconsistentSnapshot(_)));
    }

    #[test]
    fn repeated_unavailable_samples_invalidate_once_but_known_changes_and_recovery_rotate() {
        use super::*;
        let mut state = VpnObservationState::new("stable-failure");
        let expectation = VpnExpectation::unconfigured();
        let first = state.invalidate("controller_timeout", &expectation, 1000.0);
        let mut failed = first.observation;
        failed.running_mode = ObservedField::Known("rule".into());
        let initial_epoch = failed.epoch.clone();
        for seq in 2..=12 {
            failed.sample_seq = seq;
            failed.sample_started_at = 1000.0 + (seq as f64 * 4.0);
            failed.observed_at = failed.sample_started_at;
            failed.valid_until = failed.observed_at + DEFAULT_VPN_OBSERVATION_TTL_SECONDS;
            failed.source_error = Some(format!("unavailable_attempt_{seq}"));
            let result = state.apply_sample(failed.clone(), &expectation, failed.observed_at).unwrap();
            assert!(!result.epoch_changed);
            assert_eq!(result.observation.epoch, initial_epoch);
            assert!(result.observation.source_error.is_some());
        }
        failed.sample_seq += 1;
        failed.running_mode = ObservedField::Known("global".into());
        let changed = state.apply_sample(failed.clone(), &expectation, failed.observed_at).unwrap();
        assert!(changed.epoch_changed, "confirmed facts still change during source failure");
        failed.sample_seq += 1;
        failed.consistency = ObservationConsistency::RevisionVerified;
        failed.source_error = None;
        failed.source_instance = Some("verified-live-source".into());
        assert!(state.apply_sample(failed.clone(), &expectation, failed.observed_at).unwrap().epoch_changed);
    }

    #[test]
    fn stalled_proxy_reader_is_bounded_and_terminated() {
        let started = std::time::Instant::now();
        let output = super::bounded_proxy_output(
            subprocess::Exec::cmd("/bin/sleep").args(&["5"]),
            started + std::time::Duration::from_millis(40),
        );
        assert!(output.is_none());
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    fn table(stdout: &str) -> CommandEvidence {
        CommandEvidence { status: 0, stdout: stdout.into(), stderr: String::new(), source: "netstat".into() }
    }

    #[test]
    fn kernel_listener_owner_reads_root_owned_tag_listener() {
        let t = table("tcp4 0 0 127.0.0.1.7890 *.* LISTEN 0 0 131072 131072 mihomo-universal:26032 00180 00000006\n\
                       tcp4 0 0 127.0.0.1.9090 *.* LISTEN 0 0 131072 131072 mihomo-universal:26032 00180 00000006\n\
                       tcp4 0 0 127.0.0.1.9090 127.0.0.1.61739 TIME_WAIT 0 0 1 1 mihomo-universal:26032 021b1\n");
        assert_eq!(kernel_listener_owner(&t, 9090), Some(26032));
        assert_eq!(kernel_listener_owner(&t, 7890), Some(26032));
        assert_eq!(kernel_listener_owner(&t, 1234), None);
    }

    #[test]
    fn kernel_listener_owner_fails_closed_on_ambiguous_or_incomplete_tables() {
        let two = table("tcp4 0 0 127.0.0.1.9090 *.* LISTEN 0 0 1 1 a:77 0\ntcp4 0 0 *.9090 *.* LISTEN 0 0 1 1 b:78 0\n");
        assert_eq!(kernel_listener_owner(&two, 9090), None);
        let ownerless = table("tcp4 0 0 127.0.0.1.9090 *.* LISTEN 0 0 1 1 0\n");
        assert_eq!(kernel_listener_owner(&ownerless, 9090), None);
        let mut failed = table("tcp4 0 0 127.0.0.1.9090 *.* LISTEN 0 0 1 1 a:77 0\n");
        failed.status = 1;
        assert_eq!(kernel_listener_owner(&failed, 9090), None);
        let empty = table("");
        assert_eq!(kernel_listener_owner(&empty, 9090), None);
    }

    #[test]
    fn controller_tun_true_with_inactive_kernel_utun_is_mismatched() {
        use super::*;
        use agent_watch_core::{
            tag_config::Credentials,
            vpn::{compare_vpn, VpnExpectation, VpnMatch},
        };
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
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
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let body = if req.contains("GET /proxies") {
                            r#"{"proxies":{"GLOBAL":{"now":"JP-Node","type":"Selector"},"JP-Node":{"type":"Shadowsocks"}}}"#
                        } else {
                            r#"{"mode":"global","mixed-port":7890,"tun":{"enable":true}}"#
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

        let creds = Credentials::from_parts(&addr.to_string(), String::new()).unwrap();
        let my_pid = std::process::id();
        let reader = HttpControllerVpnReader::new_live("tag", creds)
            .with_source_pid(my_pid)
            .with_kernel_tun_probe(Arc::new(|_| Some(false)));
        let reader = HttpControllerVpnReader {
            system_proxy_override: Some(ObservedField::Known(false)),
            ..reader
        };

        let expectation = VpnExpectation {
            configured: true,
            proxy_mode: "tag".into(),
            proxy_url: "http://127.0.0.1:7890".into(),
            proxy_group: "GLOBAL".into(),
            running_mode: Some("global".into()),
            require_tun: Some(true),
            require_system_proxy: Some(false),
            expected_node: Some("JP-Node".into()),
            expected_chain: vec![],
            expected_rules_digest: None,
        };
        let now = crate::native::now();
        let obs = reader.read_observation(&expectation, false, 1, VpnEpoch::new("boot-utun-test", 1), now);
        stop.store(true, Ordering::Release);
        let _ = srv.join();

        assert_eq!(obs.tun_enabled, ObservedField::Known(false));
        assert!(matches!(compare_vpn(&expectation, &obs, now), VpnMatch::Mismatched { .. }));
    }

    #[test]
    fn external_controller_options_recursively_expands_leaf_nodes_skips_utility_groups_and_sorts() {
        let configs = serde_json::json!({
            "mode": "rule",
            "tun": { "enable": true }
        });
        let proxies = serde_json::json!({
            "proxies": {
                "GLOBAL": {
                    "type": "Selector",
                    "now": "🙂 TAGSS",
                    "all": ["DIRECT", "🧲 海外AI", "🙂 TAGSS", "🎯 绕过代理"]
                },
                "🧲 海外AI": {
                    "type": "Selector",
                    "now": "🙂 TAGSS",
                    "all": ["🙂 TAGSS", "🇺🇸 美国原生 01"]
                },
                "🙂 TAGSS": {
                    "type": "URLTest",
                    "now": "🇯🇵 日本家宽 11丨3x JP",
                    "all": [
                        "剩余流量：286.1 GB",
                        "🇯🇵 日本家宽 05丨3x JP",
                        "🇯🇵 日本家宽 11丨3x JP",
                        "DIRECT"
                    ]
                },
                "🎯 绕过代理": {
                    "type": "Selector",
                    "now": "DIRECT",
                    "all": ["DIRECT", "REJECT"]
                },
                "🚧 屏蔽访问": {
                    "type": "Selector",
                    "now": "REJECT",
                    "all": ["REJECT", "PASS"]
                },
                "🇯🇵 日本家宽 05丨3x JP": { "type": "Shadowsocks" },
                "🇯🇵 日本家宽 11丨3x JP": { "type": "Shadowsocks" },
                "🇺🇸 美国原生 01": { "type": "Trojan" }
            }
        });

        let out = super::build_external_controller_options_payload(
            "TAG (Mihomo)",
            None,
            &configs,
            &proxies,
            Some(true),
        );
        assert_eq!(out["available"], true);
        assert_eq!(out["client_label"], "TAG (Mihomo)");
        assert_eq!(out["current_mode"], "rule");
        assert_eq!(out["tun_enabled"], true);
        assert_eq!(out["active_group"], "🧲 海外AI");
        assert_eq!(out["active_node"], "🇯🇵 日本家宽 11丨3x JP");

        let groups = out["groups"].as_array().unwrap();
        // Pure utility groups (`🎯 绕过代理`, `🚧 屏蔽访问`) are excluded.
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0]["name"], "GLOBAL");
        assert_eq!(groups[1]["name"], "🧲 海外AI");
        assert_eq!(groups[2]["name"], "🙂 TAGSS");

        // Nested groups are expanded to deduplicated leaf nodes, excluding DIRECT/REJECT/group names/pseudo-nodes.
        let ai_nodes: Vec<&str> = groups[1]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            ai_nodes,
            vec!["🇯🇵 日本家宽 05丨3x JP", "🇯🇵 日本家宽 11丨3x JP", "🇺🇸 美国原生 01"]
        );
        assert_eq!(groups[1]["now"], "🙂 TAGSS");
        assert_eq!(groups[1]["resolved_leaf"], "🇯🇵 日本家宽 11丨3x JP");

        // Offline fallback shape contract
        let offline = super::offline_external_controller_options();
        assert_eq!(offline["available"], false);
        assert_eq!(offline["client_label"], "外部客户端未就绪");
        assert!(offline["current_mode"].is_null());
        assert!(offline["tun_enabled"].is_null());
        assert!(offline["active_group"].is_null());
        assert!(offline["active_node"].is_null());
        assert_eq!(offline["groups"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn multi_client_recognition_and_effective_probe_route_matrix_cover_managed_all_external_and_direct_cn() {
        use super::{
            resolve_effective_probe_route_from_facts, vpn_controller_config_paths,
            EffectiveProbeRoute, HostNetworkFacts,
        };
        use agent_watch_core::{
            config::Config,
            vpn::{
                ObservationConsistency, ObservedField, UpstreamProtocol, VpnEpoch, VpnExpectation,
                VpnObservation,
            },
            vpn_profile::ManagedVpnConfig,
        };

        // 1. FlClash / Mihomo Party / ClashX Meta executable & controller path recognition
        assert_eq!(
            crate::macos::proxy_mode("/Applications/FlClash.app/Contents/MacOS/FlClashCore"),
            Some("flclash")
        );
        assert_eq!(
            crate::macos::proxy_mode("/Applications/FlClash.app/Contents/MacOS/FlClash"),
            None,
            "FlClash Flutter UI binary must not create ambiguous duplicate proxy candidates alongside FlClashCore"
        );
        assert_eq!(
            crate::macos::proxy_mode("/Applications/Mihomo Party.app/Contents/Resources/sidecar/mihomo"),
            Some("clash-verge")
        );
        assert_eq!(
            crate::macos::proxy_mode("/Applications/ClashX Meta.app/Contents/MacOS/ClashX Meta"),
            Some("clashx")
        );
        let fl_paths = vpn_controller_config_paths(std::path::Path::new("/Users/test"), "flclash");
        assert!(fl_paths
            .iter()
            .any(|p| p.ends_with("Library/Application Support/com.follow.clash/config.yaml")));

        let sample_obs = |source: &str,
                          ep: Option<&str>,
                          mode: &str,
                          tun: ObservedField<bool>,
                          sys: ObservedField<bool>| VpnObservation {
            source: source.into(),
            source_instance: Some("pid:123:1000:1".into()),
            source_revision: Some("rev1".into()),
            upstream_endpoint: ep.map(str::to_owned),
            upstream_protocol: ObservedField::Known(UpstreamProtocol::MixedHttp),
            running_mode: ObservedField::Known(mode.into()),
            tun_enabled: tun,
            system_proxy_enabled: sys,
            selected_group: ObservedField::Known("GLOBAL".into()),
            selected_node: ObservedField::Known("JP-Residential-11".into()),
            proxy_chain: ObservedField::Known(vec!["JP-Residential-11".into()]),
            rules_digest: ObservedField::Unknown("not_sampled".into()),
            sample_started_at: 1000.0,
            observed_at: 1000.0,
            valid_until: 1060.0,
            consistency: ObservationConsistency::RevisionVerified,
            source_error: None,
            sample_seq: 1,
            epoch: VpnEpoch::new("boot-route", 1),
        };

        // 2. Managed Built-in VPN: running -> ManagedProxy; stopped -> ManagedInactiveFailClosed (never leaks to 7890 or direct!)
        let mut managed_cfg = Config::default();
        managed_cfg.proxy_mode = "managed-vpn".into();
        managed_cfg.managed_vpn = Some(ManagedVpnConfig {
            enabled: true,
            selected_node_id: Some("n1".into()),
            selected_node_name: "Tokyo-Vless".into(),
            ..ManagedVpnConfig::default()
        });
        assert!(matches!(
            resolve_effective_probe_route_from_facts(
                &managed_cfg,
                None,
                &HostNetworkFacts {
                    scutil_loopback_port: Some(7890),
                    active_tun_interface: Some("utun4".into()),
                    ..HostNetworkFacts::default()
                }
            ),
            EffectiveProbeRoute::ManagedInactiveFailClosed { .. }
        ));
        assert_eq!(
            resolve_effective_probe_route_from_facts(
                &managed_cfg,
                None,
                &HostNetworkFacts {
                    managed_endpoint: Some("http://127.0.0.1:51234".into()),
                    managed_node_name: Some("Tokyo-Vless".into()),
                    ..HostNetworkFacts::default()
                }
            ),
            EffectiveProbeRoute::ManagedProxy {
                endpoint: "http://127.0.0.1:51234".into(),
                selected_node: Some("Tokyo-Vless".into()),
            }
        );

        // 3. External controller client (TAG / FlClash / Verge 7897) active vs idle background daemon (TUN=off && SystemProxy=off -> DirectHost!)
        let ext_cfg = Config::default();
        let active_verge = sample_obs(
            "clash-verge",
            Some("http://127.0.0.1:7897"),
            "rule",
            ObservedField::Known(true),
            ObservedField::Known(false),
        );
        assert_eq!(
            resolve_effective_probe_route_from_facts(&ext_cfg, Some(&active_verge), &HostNetworkFacts::default()),
            EffectiveProbeRoute::ExternalProxy {
                endpoint: "http://127.0.0.1:7897".into(),
                selected_node: Some("JP-Residential-11".into()),
                proxy_chain: vec!["JP-Residential-11".into()],
            }
        );
        let idle_tag_daemon = sample_obs(
            "tag",
            Some("http://127.0.0.1:7890"),
            "global",
            ObservedField::Known(false),
            ObservedField::Known(false),
        );
        assert_eq!(
            resolve_effective_probe_route_from_facts(&ext_cfg, Some(&idle_tag_daemon), &HostNetworkFacts::default()),
            EffectiveProbeRoute::DirectHost,
            "An idle background 7890 daemon with both TUN=off and SystemProxy=off must resolve to DirectHost"
        );

        // 4. Non-controller External VPNs: default-mode FlClash (47890) / Surge (6152) via scutil --proxy, and Pure-TUN WireGuard (utun6)
        assert_eq!(
            resolve_effective_probe_route_from_facts(
                &ext_cfg,
                None,
                &HostNetworkFacts {
                    scutil_loopback_port: Some(47890),
                    ..HostNetworkFacts::default()
                }
            ),
            EffectiveProbeRoute::ExternalProxy {
                endpoint: "http://127.0.0.1:47890".into(),
                selected_node: None,
                proxy_chain: Vec::new(),
            }
        );
        assert_eq!(
            resolve_effective_probe_route_from_facts(
                &ext_cfg,
                None,
                &HostNetworkFacts {
                    active_tun_interface: Some("utun6".into()),
                    discovered_external_port: None,
                    ..HostNetworkFacts::default()
                }
            ),
            EffectiveProbeRoute::ExternalPureTun {
                interface: "utun6".into()
            }
        );

        // 5. Explicit port-only VpnExpectation (`require_tun = Some(false), require_system_proxy = Some(false)`) stays honored
        let mut port_only_cfg = Config::default();
        port_only_cfg.proxy_mode = "tag".into();
        port_only_cfg.proxy_url = "http://127.0.0.1:7890".into();
        port_only_cfg.vpn_expectation = Some(VpnExpectation {
            configured: true,
            proxy_mode: "tag".into(),
            proxy_url: "http://127.0.0.1:7890".into(),
            require_tun: Some(false),
            require_system_proxy: Some(false),
            ..VpnExpectation::default()
        });
        assert!(matches!(
            resolve_effective_probe_route_from_facts(&port_only_cfg, Some(&idle_tag_daemon), &HostNetworkFacts::default()),
            EffectiveProbeRoute::ExternalProxy { ref endpoint, .. } if endpoint == "http://127.0.0.1:7890"
        ));

        // 6. Transient external VPN source_error (half-written YAML / controller timeout) MUST fail closed
        // and NEVER fall back to `DirectHost` bare-host probing!
        let mut jittered_obs = active_verge.clone();
        jittered_obs.source_error = Some("config_half_written_or_controller_timeout".into());
        assert!(
            matches!(
                resolve_effective_probe_route_from_facts(
                    &ext_cfg,
                    Some(&jittered_obs),
                    &HostNetworkFacts::default()
                ),
                EffectiveProbeRoute::ManagedInactiveFailClosed { .. }
            ),
            "Transient external VPN source_error must fail closed instead of falling back to DirectHost"
        );
    }
}

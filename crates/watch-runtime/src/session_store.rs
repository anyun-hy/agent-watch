use crate::storage::StateStore;
use agent_watch_core::channel::BoundProcessToken;
use agent_watch_core::error::{CoreError, Result};
use agent_watch_core::policy::PolicyCatalog;
use agent_watch_core::processes::{LaunchTarget, Provider};
use agent_watch_core::session::{self, CheckInput, Desktop, Launcher, Outcome, Phase, Session};
use serde_json::json;
use serde_json::Value;
use uuid::Uuid;

pub mod desktop_groups;
const CHANNEL_PROCESSES_KEY: &str = "channel_processes_v1";
pub(crate) const PREARMED_LAUNCH_AT_KEY: &str = "prearmed_launch_at";
pub(crate) const PREARMED_CONTROLLED_EGRESS_KEY: &str = "prearmed_controlled_egress";
pub(crate) const SESSION_BOUND_SLOT_KEY: &str = "bound_slot_id";
pub(crate) const SESSION_BOUND_ARCHIVE_KEY: &str = "bound_archive_id";
pub(crate) const SESSION_BOUND_ENV_REV_KEY: &str = "bound_environment_revision";
pub(crate) const SESSION_BOUND_CLIENT_KEY: &str = "bound_client_id";
pub(crate) const SESSION_BOUND_DATA_DOMAIN_KEY: &str = "bound_data_domain";
pub(crate) const SESSION_CLIENT_INSTANCES_KEY: &str = "client_instances_v1";
pub(crate) const PREARMED_LAUNCH_TTL: f64 = 15.0;

pub struct SessionStore {
    pub storage: StateStore,
    family: &'static str,
}
/// Keeps the Store's lock held through the caller's authorization boundary.
pub(crate) struct LockedSession<'a> {
    store: &'a SessionStore,
    _lock: crate::storage::OperationLock,
}
impl LockedSession<'_> {
    pub(crate) fn load(&self, now: f64) -> Result<Option<Session>> { self.store.load(now) }
    pub(crate) fn persist_recovery(&self, restored: &Session) -> Result<()> { self.store.save(restored) }
}
impl SessionStore {
    pub fn new(storage: StateStore) -> Self {
        Self {
            storage,
            family: "claude",
        }
    }
    /// Bind the store to one policy family so its session record and lock are
    /// kept apart from the other families the guard supervises. The default
    /// `new` remains the Claude family for backward compatibility with callers
    /// that manage a single supervised service (monitor snapshots, evidence).
    pub fn for_family(storage: StateStore, family: &'static str) -> Self {
        Self { storage, family }
    }
    fn session_path(&self) -> std::path::PathBuf {
        self.storage.paths.session_for(self.family)
    }
    fn lock_name(&self) -> String {
        if self.family == "claude" {
            "session-guard".to_string()
        } else {
            format!("session-guard-{}", self.family)
        }
    }
    pub(crate) fn lock(&self) -> Result<LockedSession<'_>> {
        Ok(LockedSession { store: self, _lock: self.storage.lock(&self.lock_name(), None)? })
    }
    pub fn load(&self, now: f64) -> Result<Option<Session>> {
        Self::load_for_family_key(&self.storage, self.family, now)
    }
    pub fn load_for_family_key(
        storage: &StateStore,
        family: &str,
        now: f64,
    ) -> Result<Option<Session>> {
        let value = storage.read_json(&storage.paths.session_for(family), Value::Null)?;
        if value.is_null() {
            return Ok(None);
        }
        let mut session: Session = serde_json::from_value(value)
            .map_err(|_| CoreError::new("invalid_session", "受控会话记录格式无效"))?;
        session.validate(now)?;
        desktop_groups::desktop_members(&session)?;
        Self::channel_processes(&session)?;
        if desktop_groups::has_desktop_group(&session) && family != "openai" {
            return Err(CoreError::new("invalid_session", "多桌面集合不属于此策略服务"));
        }
        Ok(Some(session))
    }
    fn save(&self, value: &Session) -> Result<()> {
        self.storage.atomic_json(
            &self.session_path(),
            &serde_json::to_value(value)
                .map_err(|_| CoreError::new("invalid_session", "受控会话无法序列化"))?,
        )
    }
    /// Low-level compatibility seam for in-crate transition tests. Production
    /// dispatchers must call `begin_verified`, which reconstructs risk from
    /// private receipts rather than accepting a caller-selected state.
    #[cfg(test)]
    fn begin(&self, audit: &Value, current: &Value, risk: &Value, now: f64) -> Result<Session> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let value = session::begin(audit, current, risk, &Uuid::new_v4().to_string(), now)?;
        self.save(&value)?;
        Ok(value)
    }
    /// Production entry point: risk evidence is reconstructed from the private
    /// receipt store, never accepted as a caller-provided safe boolean.
    pub fn begin_verified(
        &self,
        receipts: &crate::receipt_store::ReceiptStore,
        audit: &Value,
        current: &Value,
        now: f64,
    ) -> Result<Session> {
        self.begin_verified_inner(receipts, audit, current, now, None)
    }
    /// Every discovered family member needs the same fresh evidence, without
    /// inventing a desktop/launcher or requiring a controlled launch.
    pub(crate) fn begin_channel_verified(
        &self,
        receipts: &crate::receipt_store::ReceiptStore,
        audit: &Value,
        current: &Value,
        processes: &[BoundProcessToken],
        now: f64,
    ) -> Result<Session> {
        if processes.is_empty() || processes.len() > 2048
            || processes.iter().any(|p| !p.has_verified_audit_token()) {
            return Err(CoreError::new("channel_identity_unavailable", "通道缺少已验证进程身份"));
        }
        self.begin_verified_inner(receipts, audit, current, now, Some(processes))
    }
    /// Pre-arms an active verified channel session right after Stage-1 environment audit
    /// and Stage-2 credential preparation succeed, immediately BEFORE spawning the sandboxed
    /// target process, so the loopback gateway is already Permitted when the child's first
    /// packets arrive (~5-50ms after `exec`). If an Active session for the same `context_id`
    /// and `ip` already exists (e.g. a sibling CLI/Browser in the same family), preserves it
    /// untouched and returns `Ok(None)`.
    pub(crate) fn prearm_launch_verified(
        &self,
        receipts: &crate::receipt_store::ReceiptStore,
        audit: &Value,
        current: &Value,
        now: f64,
    ) -> Result<Option<String>> {
        if audit["grants_launch_permission"] == false
            || audit
                .get("purpose")
                .and_then(Value::as_str)
                .is_some_and(|purpose| {
                    matches!(
                        purpose,
                        "environment_detection" | "launch_requirements_preview"
                    )
                })
        {
            return Err(CoreError::new(
                "display_receipt_not_authority",
                "展示结果不能授予启动许可，必须重新执行完整预检",
            ));
        }
        self.require_audit_family_scope(audit, None, true)?;
        let context = audit
            .get("context_id")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CoreError::new("egress_unconfirmed", "审计回执缺少当前网络上下文"))?;
        let current_ip = current.get("ip").and_then(Value::as_str);
        let risk = receipts.session_risk(context, current_ip, now);
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        if let Ok(Some(existing)) = self.load(now) {
            if existing.state == Phase::Active
                && existing.context_id == context
                && existing.baseline.ip == current_ip.unwrap_or("")
            {
                return Ok(None);
            }
        }
        let mut session = session::begin(audit, current, &risk, &Uuid::new_v4().to_string(), now)?;
        Self::anchor_probe_baseline(&mut session, receipts, now);
        session.state = Phase::Active;
        session.bound_at = Some(now);
        session
            .extra
            .insert(PREARMED_LAUNCH_AT_KEY.into(), json!(now));
        self.stamp_bound_identity_and_warm_egress(&mut session, audit, context, current, now);
        let sid = session.session_id.clone();
        self.save(&session)?;
        Ok(Some(sid))
    }

    fn canonical_agent_id_for_family(&self) -> &'static str {
        if self.family == "openai" {
            "chatgpt"
        } else {
            self.family
        }
    }

    /// Maintains authoritative `client_instances_v1` inside `Session.extra` across launch prearm,
    /// desktop/CLI binding, external process adoption, reconciliation, and release (R72).
    fn upsert_bound_client_instance_record(
        &self,
        session: &mut Session,
        pids: &[u32],
    ) {
        let agent_id = self.canonical_agent_id_for_family();
        let Some(manifest) =
            agent_watch_core::microkernel_catalog::CatalogRegistry::production().agent(agent_id)
        else {
            return;
        };
        let client_id = session
            .extra
            .get(SESSION_BOUND_CLIENT_KEY)
            .and_then(Value::as_str)
            .and_then(|cid| manifest.clients.iter().find(|c| c.client_id == cid))
            .or_else(|| {
                let gui: Vec<_> = manifest
                    .clients
                    .iter()
                    .filter(|c| {
                        matches!(
                            c.role,
                            agent_watch_core::agent_registry::ClientRole::Desktop
                                | agent_watch_core::agent_registry::ClientRole::Ide
                        )
                    })
                    .collect();
                (gui.len() == 1).then(|| gui[0])
            });
        let Some(client_spec) = client_id else {
            return;
        };
        let slot_id = session
            .extra
            .get(SESSION_BOUND_SLOT_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned);
        let archive_id = session
            .extra
            .get(SESSION_BOUND_ARCHIVE_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned);
        let env_rev = session
            .extra
            .get(SESSION_BOUND_ENV_REV_KEY)
            .and_then(Value::as_u64);
        let data_domain = session
            .extra
            .get(SESSION_BOUND_DATA_DOMAIN_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| client_spec.shared_data_domain.map(str::to_owned));

        let mut instances: Vec<agent_watch_core::scheduler::ConcurrentClientSession> = session
            .extra
            .get(SESSION_CLIENT_INSTANCES_KEY)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let inst_id = format!("{}:{}", session.session_id, client_spec.client_id);
        let next = agent_watch_core::scheduler::ConcurrentClientSession {
            session_id: inst_id.clone(),
            agent_id: manifest.id.to_owned(),
            client_id: client_spec.client_id.to_owned(),
            role: client_spec.role,
            slot_id,
            archive_id,
            environment_revision: env_rev,
            data_domain,
            tunnel_id: session.context_id.clone(),
            pids: pids.to_vec(),
        };
        if let Some(existing) = instances.iter_mut().find(|i| i.session_id == inst_id) {
            *existing = next;
        } else {
            instances.push(next);
        }
        if let Ok(encoded) = serde_json::to_value(&instances) {
            session
                .extra
                .insert(SESSION_CLIENT_INSTANCES_KEY.into(), encoded);
        }
    }

    /// Production registration/update of an additional concurrent client instance (e.g. isolated CLI B/C
    /// or controlled Web container D) into the family's authoritative `SessionStore` (R72).
    pub fn upsert_concurrent_client_instance(
        &self,
        instance: agent_watch_core::scheduler::ConcurrentClientSession,
        now: f64,
    ) -> Result<()> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut cur) = self.load(now)? else {
            return Err(CoreError::new(
                "session_not_active",
                "当前无活动受控会话可挂载客户端实例记录",
            ));
        };
        let mut instances: Vec<agent_watch_core::scheduler::ConcurrentClientSession> = cur
            .extra
            .get(SESSION_CLIENT_INSTANCES_KEY)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if let Some(existing) = instances
            .iter_mut()
            .find(|i| i.session_id == instance.session_id)
        {
            *existing = instance;
        } else {
            instances.push(instance);
        }
        cur.extra.insert(
            SESSION_CLIENT_INSTANCES_KEY.into(),
            serde_json::to_value(&instances)
                .map_err(|_| CoreError::new("invalid_session", "客户端实例列表序列化失败"))?,
        );
        self.save(&cur)
    }

    /// Releases a specific `instance_id` only if `expected_archive_id` (when supplied) still matches,
    /// so a late release from a retired holder never tears down a newly bound occupant (R72).
    pub fn release_concurrent_client_instance(
        &self,
        instance_id: &str,
        expected_archive_id: Option<&str>,
        now: f64,
    ) -> Result<bool> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut cur) = self.load(now)? else {
            return Ok(false);
        };
        let mut instances: Vec<agent_watch_core::scheduler::ConcurrentClientSession> = cur
            .extra
            .get(SESSION_CLIENT_INSTANCES_KEY)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let before = instances.len();
        instances.retain(|inst| {
            if inst.session_id != instance_id {
                return true;
            }
            if let Some(exp_arc) = expected_archive_id {
                if inst.archive_id.as_deref() != Some(exp_arc) {
                    return true;
                }
            }
            false
        });
        let removed = instances.len() != before;
        if removed {
            cur.extra.insert(
                SESSION_CLIENT_INSTANCES_KEY.into(),
                serde_json::to_value(&instances)
                    .map_err(|_| CoreError::new("invalid_session", "客户端实例列表序列化失败"))?,
            );
            self.save(&cur)?;
        }
        Ok(removed)
    }

    /// Quarantines and detaches a drifted isolated concurrent client instance (`instance_id`)
    /// from both `client_instances_v1` and `channel_processes_v1` while preserving unaffected
    /// sibling instances (`Desktop A`, `CLI C`, `Web D`) and their shared `Session` (R86).
    pub fn quarantine_concurrent_client_instance(
        &self,
        instance_id: &str,
        reason_code: &str,
        now: f64,
    ) -> Result<Option<agent_watch_core::scheduler::ConcurrentClientSession>> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut cur) = self.load(now)? else {
            return Ok(None);
        };
        let mut instances: Vec<agent_watch_core::scheduler::ConcurrentClientSession> = cur
            .extra
            .get(SESSION_CLIENT_INSTANCES_KEY)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let Some(pos) = instances.iter().position(|i| i.session_id == instance_id) else {
            return Ok(None);
        };
        let removed_inst = instances.remove(pos);
        cur.extra.insert(
            SESSION_CLIENT_INSTANCES_KEY.into(),
            serde_json::to_value(&instances)
                .map_err(|_| CoreError::new("invalid_session", "客户端实例列表序列化失败"))?,
        );
        if !removed_inst.pids.is_empty() {
            if let Ok(Some(mut bound_procs)) = Self::channel_processes(&cur) {
                bound_procs.retain(|p| !removed_inst.pids.contains(&p.pid));
                if !bound_procs.is_empty() {
                    cur.extra
                        .insert(CHANNEL_PROCESSES_KEY.into(), json!(bound_procs));
                }
            }
        }
        let mut quarantined = cur
            .extra
            .get("quarantined_client_instances_v1")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        quarantined.push(json!({
            "instance_id": removed_inst.session_id,
            "client_id": removed_inst.client_id,
            "slot_id": removed_inst.slot_id,
            "archive_id": removed_inst.archive_id,
            "pids": removed_inst.pids,
            "reason_code": reason_code,
            "quarantined_at": now,
        }));
        if quarantined.len() > 32 {
            let overflow = quarantined.len() - 32;
            quarantined.drain(0..overflow);
        }
        cur.extra
            .insert("quarantined_client_instances_v1".into(), Value::Array(quarantined));
        self.save(&cur)?;
        Ok(Some(removed_inst))
    }

    fn stamp_bound_identity_and_warm_egress(
        &self,
        session: &mut Session,
        audit: &Value,
        context: &str,
        current: &Value,
        now: f64,
    ) {
        for key in [
            SESSION_BOUND_SLOT_KEY,
            SESSION_BOUND_ARCHIVE_KEY,
            SESSION_BOUND_ENV_REV_KEY,
            SESSION_BOUND_CLIENT_KEY,
            SESSION_BOUND_DATA_DOMAIN_KEY,
            "baseline_city",
            "baseline_asn",
        ] {
            if let Some(val) = audit.get(key).filter(|v| !v.is_null()) {
                session.extra.insert(key.into(), val.clone());
            }
        }
        // Derive canonical `(client_id, shared_data_domain)` from `launch_target` when omitted by caller
        if !session.extra.contains_key(SESSION_BOUND_CLIENT_KEY) {
            if let Some(lt) = audit
                .get("launch_target")
                .and_then(Value::as_str)
                .and_then(LaunchTarget::parse)
            {
                if let Some((_, client_spec)) =
                    agent_watch_core::agent_registry::try_manifest_for_target(lt)
                {
                    session.extra.insert(
                        SESSION_BOUND_CLIENT_KEY.into(),
                        json!(client_spec.client_id),
                    );
                    if let Some(dom) = client_spec.shared_data_domain {
                        session
                            .extra
                            .insert(SESSION_BOUND_DATA_DOMAIN_KEY.into(), json!(dom));
                    }
                }
            }
        }
        if let Some(warm_egress) = self.build_prearmed_controlled_egress(context, current, now) {
            session
                .extra
                .insert(PREARMED_CONTROLLED_EGRESS_KEY.into(), warm_egress);
        }
        self.upsert_bound_client_instance_record(session, &[]);
    }

    fn build_prearmed_controlled_egress(
        &self,
        context_id: &str,
        current: &Value,
        now: f64,
    ) -> Option<Value> {
        let cfg = (crate::config_store::ConfigStore {
            storage: self.storage.clone(),
        })
        .load()
        .ok()?;
        let policy_version =
            crate::channel_supervisor::ChannelSupervisor::compute_policy_version(&cfg).ok()?;
        let vpn_obs_val = self
            .storage
            .read_json(
                &self.storage.paths.base().join("vpn-observation.json"),
                Value::Null,
            )
            .ok()
            .filter(Value::is_object);
        let vpn_obs = vpn_obs_val
            .as_ref()
            .and_then(|v| serde_json::from_value::<agent_watch_core::vpn::VpnObservation>(v.clone()).ok());
        let upstream = cfg
            .vpn_expectation
            .as_ref()
            .filter(|e| e.configured && !e.proxy_url.trim().is_empty())
            .map(|e| e.proxy_url.clone())
            .or_else(|| (!cfg.proxy_url.trim().is_empty()).then(|| cfg.proxy_url.clone()))
            .or_else(|| {
                vpn_obs
                    .as_ref()
                    .and_then(|o| o.upstream_endpoint.clone())
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                crate::pf_enforcer::resolve_kernel_tunnel_and_lan_interfaces()
                    .ok()
                    .and_then(|(u, _)| u.map(|utun| format!("tun://{utun}")))
            })?;
        let ip = current.get("ip").and_then(Value::as_str)?.trim();
        let country = current.get("country").and_then(Value::as_str)?.trim();
        if ip.is_empty() || country.is_empty() {
            return None;
        }
        let mut obj = current.as_object().cloned().unwrap_or_default();
        obj.insert("ip".into(), json!(ip));
        obj.insert("country".into(), json!(country));
        obj.insert("family".into(), json!(self.family));
        obj.insert("upstream_endpoint".into(), json!(upstream));
        obj.insert("policy_version".into(), json!(policy_version));
        obj.insert("context_id".into(), json!(context_id));
        obj.insert("via_controlled_path".into(), json!(true));
        obj.insert("observed_at".into(), json!(now));
        obj.insert("backend".into(), json!(cfg.effective_network_backend()));
        if let Some(obs) = vpn_obs {
            obj.insert("vpn_epoch".into(), json!(obs.epoch));
        }
        Some(Value::Object(obj))
    }

    pub(crate) fn cancel_prearmed_launch(&self, session_id: &str, now: f64) {
        let Ok(_lock) = self.storage.lock(&self.lock_name(), None) else {
            return;
        };
        let Ok(Some(mut cur)) = self.load(now) else {
            return;
        };
        if cur.session_id == session_id && !cur.extra.contains_key(CHANNEL_PROCESSES_KEY) {
            cur.state = Phase::Ended;
            cur.extra.remove(PREARMED_LAUNCH_AT_KEY);
            cur.extra.remove(PREARMED_CONTROLLED_EGRESS_KEY);
            cur.extra.insert("ended_at".into(), json!(now));
            let _ = self.save(&cur);
        }
    }
    pub(crate) fn channel_processes(value: &Session) -> Result<Option<Vec<BoundProcessToken>>> {
        let Some(raw) = value.extra.get(CHANNEL_PROCESSES_KEY) else { return Ok(None); };
        let processes: Vec<BoundProcessToken> = serde_json::from_value(raw.clone())
            .map_err(|_| CoreError::new("invalid_session", "通道进程集合无效"))?;
        if processes.is_empty()
            || processes.len() > 2048 || processes.iter().any(|p| !p.has_verified_audit_token()) {
            return Err(CoreError::new("invalid_session", "通道进程身份无效"));
        }
        Ok(Some(processes))
    }
    pub(crate) fn reconcile_channel_processes(&self, processes: &[BoundProcessToken], now: f64) -> Result<()> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut value) = self.load(now)? else { return Ok(()); };
        if value.state == Phase::Ended { return Ok(()); }
        if processes.iter().any(|p| !p.has_verified_audit_token()) { return Ok(()); }
        let any_bound_alive = match Self::channel_processes(&value)? {
            Some(bound) => {
                let alive = bound
                    .iter()
                    .any(|p| processes.iter().any(|live| live == p || live.same_verified_kernel_identity(p)));
                if alive
                    && value.extra.contains_key(CHANNEL_PROCESSES_KEY)
                    && bound == processes
                    && value.desktop.is_none()
                    && value.launcher.is_none()
                    && !value.extra.contains_key(session::GROUP_KEY)
                {
                    return Ok(());
                }
                // An inventory sampled just before a fresh launch cannot yet list
                // the newly bound PIDs; keep the freshly bound session for the
                // prearm TTL instead of ending it, and let later inventories decide.
                let freshly_bound = value.state == Phase::Active
                    && value.bound_at.is_some_and(|at| {
                        now.is_finite() && at.is_finite() && (0.0..=PREARMED_LAUNCH_TTL).contains(&(now - at))
                    });
                if !alive && freshly_bound {
                    return Ok(());
                }
                alive
            }
            None if matches!(value.state, Phase::Active | Phase::Locked) => {
                let desktops = value.desktop_members()?;
                if desktops.is_empty() {
                    match value.launcher {
                        Some(ref launcher) => {
                            if value.state != Phase::Locked {
                                return Ok(());
                            }
                            processes.iter().any(|p| p.pid == launcher.pid)
                        }
                        None => {
                            if let Some(prearmed_at) = value
                                .extra
                                .get(PREARMED_LAUNCH_AT_KEY)
                                .and_then(Value::as_f64)
                            {
                                if processes.is_empty()
                                    && now.is_finite()
                                    && prearmed_at.is_finite()
                                    && (now - prearmed_at) > PREARMED_LAUNCH_TTL
                                {
                                    false
                                } else {
                                    return Ok(());
                                }
                            } else {
                                // Never clear a newly initialized session before any PID is bound.
                                return Ok(());
                            }
                        }
                    }
                } else {
                    processes.iter().any(|p| {
                        desktops.iter().any(|d| {
                            d.pid == p.pid
                                && d.start_seconds == p.start_seconds
                                && d.start_microseconds == p.start_microseconds
                        })
                    })
                }
            }
            None => return Ok(()),
        };
        if !any_bound_alive {
            // This ends only the stale permission record once all bound PIDs have
            // confirmed exited, never a process.
            value.state = Phase::Ended;
            value.extra.insert("ended_at".into(), json!(now));
            value.extra.remove(session::GROUP_RECHECK_KEY);
            value.extra.remove(session::GROUP_CONTINUITY_KEY);
            value.extra.remove(SESSION_CLIENT_INSTANCES_KEY);
        } else {
            value.extra.insert(CHANNEL_PROCESSES_KEY.into(), json!(processes));
            let live_pids: Vec<u32> = processes.iter().map(|p| p.pid).collect();
            if let Some(mut explicit) = value
                .extra
                .get(SESSION_CLIENT_INSTANCES_KEY)
                .and_then(|v| {
                    serde_json::from_value::<Vec<agent_watch_core::scheduler::ConcurrentClientSession>>(
                        v.clone(),
                    )
                    .ok()
                })
            {
                let primary_prefix = format!("{}:", value.session_id);
                for inst in &mut explicit {
                    if inst.session_id.starts_with(&primary_prefix) && inst.pids.is_empty() {
                        inst.pids = live_pids.clone();
                    } else if !inst.pids.is_empty() {
                        inst.pids.retain(|pid| live_pids.contains(pid));
                    }
                }
                explicit.retain(|inst| {
                    inst.session_id.starts_with(&primary_prefix) || !inst.pids.is_empty()
                });
                if let Ok(encoded) = serde_json::to_value(&explicit) {
                    value
                        .extra
                        .insert(SESSION_CLIENT_INSTANCES_KEY.into(), encoded);
                }
            } else {
                self.upsert_bound_client_instance_record(&mut value, &live_pids);
            }
            // These fields describe the old desktop lifecycle. Channel
            // continuity and UI membership now use the observed process set.
            value.desktop = None;
            value.launcher = None;
            for key in [session::GROUP_KEY, session::GROUP_RECHECK_KEY, session::GROUP_CONTINUITY_KEY] {
                value.extra.remove(key);
            }
        }
        self.save(&value)
    }
    fn begin_verified_inner(
        &self,
        receipts: &crate::receipt_store::ReceiptStore,
        audit: &Value,
        current: &Value,
        now: f64,
        channel_processes: Option<&[BoundProcessToken]>,
    ) -> Result<Session> {
        if audit["grants_launch_permission"] == false
            || audit
                .get("purpose")
                .and_then(Value::as_str)
                .is_some_and(|purpose| {
                    matches!(
                        purpose,
                        "environment_detection" | "launch_requirements_preview"
                    )
                })
        {
            return Err(CoreError::new(
                "display_receipt_not_authority",
                "展示结果不能授予启动许可，必须重新执行完整预检",
            ));
        }
        self.require_audit_family_scope(audit, None, channel_processes.is_some())?;
        let context = audit
            .get("context_id")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CoreError::new("egress_unconfirmed", "审计回执缺少当前网络上下文"))?;
        let current_ip = current.get("ip").and_then(Value::as_str);
        let risk = receipts.session_risk(context, current_ip, now);
        // Publish the pending session and its baseline once, under the same
        // lock. A second unlocked save could restore Pending over a concurrent
        // bind/lock/replacement made after the first save.
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let mut session = session::begin(audit, current, &risk, &Uuid::new_v4().to_string(), now)?;
        Self::anchor_probe_baseline(&mut session, receipts, now);
        self.stamp_bound_identity_and_warm_egress(&mut session, audit, context, current, now);
        if let Some(processes) = channel_processes {
            session.state = Phase::Active;
            session.bound_at = Some(now);
            session.extra.insert(CHANNEL_PROCESSES_KEY.into(), json!(processes));
            session.extra.insert("adopted_from".into(), json!("running_processes"));
            let live_pids: Vec<u32> = processes.iter().map(|p| p.pid).collect();
            self.upsert_bound_client_instance_record(&mut session, &live_pids);
        }
        self.save(&session)?;
        self.load(now)?
            .ok_or_else(|| CoreError::new("invalid_session", "受控会话持久化后读取失败"))
    }
    fn require_audit_family(&self, audit: &Value, provider: Option<Provider>) -> Result<()> {
        self.require_audit_family_scope(audit, provider, false)
    }
    fn require_audit_family_scope(&self, audit: &Value, provider: Option<Provider>, allow_cli: bool) -> Result<()> {
        let mismatch = || CoreError::new("launch_target_mismatch", "启动审计、会话服务与授权范围不一致");
        // Only a genuinely absent target has the legacy Claude meaning.
        // Invalid, unknown or CLI targets cannot create a desktop session.
        let target = match audit.get("launch_target") {
            None => LaunchTarget::ClaudeDesktop,
            Some(value) => value.as_str().and_then(LaunchTarget::parse).ok_or_else(mismatch)?,
        };
        if (target.cli() && !allow_cli)
            || PolicyCatalog::family_for(target.provider()).map(|f| f.id) != Some(self.family)
            || provider.is_some_and(|p| PolicyCatalog::family_for(p).map(|f| f.id) != Some(self.family))
        {
            return Err(mismatch());
        }
        Ok(())
    }
    fn anchor_probe_baseline(session: &mut Session, receipts: &crate::receipt_store::ReceiptStore, now: f64) {
        let (mut dns, mut webrtc) = receipts.probe_receipts();
        let usable = |value: &Value, context_key: &str, time_key: &str| {
            let within_window = value["status"] == "complete"
                && value[context_key].as_str() == Some(session.context_id.as_str())
                && value[time_key].as_f64().is_some_and(|at| at.is_finite()
                    && (0.0..=session::RISK_EVIDENCE_TTL).contains(&(now - at)));
            within_window
                || agent_watch_core::receipts::network_reusable(
                    value,
                    &session.context_id,
                    Some(session.baseline.ip.as_str()),
                )
        };
        if !usable(&dns, "context", "finished_at") { dns = Value::Null; }
        if !usable(&webrtc, "context_id", "sampled_at") { webrtc = Value::Null; }
        let (countries, addresses) = agent_watch_core::risk::probe_fingerprint(&dns, &webrtc);
        session.extra.insert("baseline_dns_countries".into(), json!(countries));
        session.extra.insert("baseline_webrtc_addresses".into(), json!(addresses));
    }
    pub fn bind_launcher(&self, id: &str, launcher: Launcher, now: f64) -> Result<Session> {
        if launcher.pid <= 1 || launcher.start.is_empty() || launcher.start.len() > 80 {
            return Err(CoreError::new(
                "launcher_identity_unavailable",
                "启动器身份未能确认",
            ));
        }
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let mut value = self.pending(id, now)?;
        value.launcher = Some(launcher);
        self.save(&value)?;
        Ok(value)
    }
    fn pending(&self, id: &str, now: f64) -> Result<Session> {
        self.load(now)?
            .filter(|v| v.state == Phase::Pending && v.session_id == id)
            .ok_or_else(|| CoreError::new("session_changed", "启动会话已变化，未绑定进程"))
    }
    pub fn bind_desktop(&self, id: &str, desktop: Desktop, now: f64) -> Result<Session> {
        if !desktop.valid() {
            return Err(CoreError::new(
                "desktop_identity_unavailable",
                "主进程启动身份不完整",
            ));
        }
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let mut value = self.pending(id, now)?;
        value.state = Phase::Active;
        value.bound_at = Some(now);
        let d_pid = desktop.pid;
        value.desktop = Some(desktop);
        self.upsert_bound_client_instance_record(&mut value, &[d_pid]);
        self.save(&value)?;
        Ok(value)
    }
    /// End only the session whose exact bound process was independently
    /// confirmed gone. A stale observation must not end a replacement session.
    pub fn end_desktop(
        &self,
        id: &str,
        desktop: &Desktop,
        now: f64,
        tree_pending: bool,
    ) -> Result<bool> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut value) = self.load(now)? else {
            return Ok(false);
        };
        if value.session_id != id
            || value.desktop.as_ref() != Some(desktop)
            || !matches!(
                value.state,
                Phase::Active | Phase::Rechecking | Phase::Locked
            )
            || value
                .extra
                .get("guard_checked_at")
                .and_then(Value::as_f64)
                .is_some_and(|at| at > now)
        {
            return Ok(false);
        }
        value.state = Phase::Ended;
        value.extra.insert("ended_at".into(), json!(now));
        value
            .extra
            .insert("exit_tree_pending".into(), json!(tree_pending));
        self.save(&value)?;
        Ok(true)
    }

    /// Bind the unique replacement provisionally. If the previous desktop
    /// tree was never observed empty, keep its known exit as the fast guard's
    /// baseline; otherwise a fresh sample establishes the new baseline.
    pub fn begin_recheck(&self, id: &str, desktop: Desktop, now: f64) -> Result<Option<Session>> {
        if !desktop.valid() {
            return Err(CoreError::new(
                "desktop_identity_unavailable",
                "新进程身份不完整",
            ));
        }
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut value) = self.load(now)? else {
            return Ok(None);
        };
        if value.session_id != id
            || value.state != Phase::Ended
            || desktop_groups::has_desktop_group(&value)
            || value.desktop.as_ref() == Some(&desktop)
        {
            return Ok(None);
        }
        let keep_previous_baseline = value.extra.get("exit_tree_pending") == Some(&json!(true))
            && value.extra.get("recheck_baseline_pending") != Some(&json!(true));
        value.session_id = Uuid::new_v4().to_string();
        value.state = Phase::Rechecking;
        value.desktop = Some(desktop);
        value.created_at = now;
        value.bound_at = Some(now);
        value.pending_deadline = now + session::RISK_EVIDENCE_TTL;
        value.launcher = None;
        value.unknown_count = 0;
        value.unknown_since = None;
        value.reason = None;
        value.last_reason = None;
        value.last_check = None;
        value.last_risk_state = None;
        value.locked_at = None;
        value.extra.remove("guard_checked_at");
        value.extra.remove("ended_at");
        value.extra.remove("exit_tree_pending");
        if keep_previous_baseline {
            value.extra.remove("recheck_baseline_pending");
        } else {
            value
                .extra
                .insert("recheck_baseline_pending".into(), json!(true));
        }
        self.save(&value)?;
        Ok(Some(value))
    }

    /// Update only the provisional evidence context; this never authorizes or
    /// changes the exit baseline and cannot modify a locked/newer session.
    pub fn recheck_context(
        &self,
        id: &str,
        desktop: &Desktop,
        context: &str,
        now: f64,
    ) -> Result<bool> {
        if context.is_empty() || context.len() > 160 {
            return Err(CoreError::new(
                "evidence_context_unconfirmed",
                "新进程网络上下文无效",
            ));
        }
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(mut current) = self.load(now)? else {
            return Ok(false);
        };
        let group_warning = if desktop_groups::group_rechecking(&current) && current.state == Phase::Locked {
            let config = crate::config_store::ConfigStore { storage: self.storage.clone() }.load()?;
            config.enabled && config.guard_enabled && current.reason.as_ref().is_some_and(|r| {
                config.close_action(&r.code, Provider::Codex) == "warn"
            })
        } else { false };
        if current.session_id != id
            || !(current.state == Phase::Rechecking || group_warning)
            || current.desktop.as_ref() != Some(desktop)
        {
            return Ok(false);
        }
        if current.context_id != context {
            current.context_id = context.to_owned();
            self.save(&current)?;
        }
        Ok(true)
    }

    /// Upgrade a still-current provisional process only after the same full
    /// audit and private receipt checks used by the normal launch path.
    pub fn complete_recheck(
        &self,
        id: &str,
        desktop: &Desktop,
        stamp: &str,
        audit: &Value,
        egress: &Value,
        now: f64,
        provider: Provider,
    ) -> Result<Option<Session>> {
        // Apply the same family boundary as initial creation, before either
        // a session record or an observation lease can be changed.
        self.require_audit_family(audit, Some(provider))?;
        // Policy writes use this lock. Keep it short and outside network work;
        // the fast guard does not acquire it.
        let _operation = self.storage.lock("operation", None)?;
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let Some(current) = self.load(now)? else {
            return Ok(None);
        };
        if current.session_id != id
            || current.state != Phase::Rechecking
            || desktop_groups::has_desktop_group(&current)
            || current.desktop.as_ref() != Some(desktop)
        {
            return Ok(None);
        }
        if !current.pending_deadline.is_finite() || now > current.pending_deadline {
            return Err(CoreError::new(
                "revalidation_timeout",
                "新进程完整校验已超时",
            ));
        }
        if current.extra.get("recheck_baseline_pending") == Some(&json!(true)) {
            return Err(CoreError::new(
                "egress_unconfirmed",
                "新进程出口基准尚未确认",
            ));
        }
        let config = crate::config_store::ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        let policy = crate::config_store::policy_digest(&config.value()?)?;
        if !config.enabled
            || !config.guard_enabled
            || !crate::audit_store::audit_matches_policy(audit, &policy)
        {
            return Err(CoreError::new(
                "revalidation_context_changed",
                "重新校验期间保护设置已变化",
            ));
        }
        let measured = session::Egress::fresh(egress, now, session::GUARD_EGRESS_TTL)
            .ok_or_else(|| CoreError::new("egress_unconfirmed", "新进程出口未确认"))?;
        if measured.observed_at < current.created_at
            || audit["observed_at"]
                .as_f64()
                .is_none_or(|at| at < current.created_at)
            || audit["egress_reference"]["checked_at"]
                .as_f64()
                .is_none_or(|at| at < current.created_at)
        {
            return Err(CoreError::new(
                "egress_unconfirmed",
                "新进程需要本次启动之后的完整采样",
            ));
        }
        if measured.ip != current.baseline.ip {
            return Err(CoreError::new(
                "egress_changed",
                "新进程出口与原会话基准不一致",
            ));
        }
        let context = audit["context_id"].as_str().unwrap_or("");
        let receipts = crate::receipt_store::ReceiptStore { storage: self.storage.clone() };
        let risk = receipts.session_risk(context, Some(&measured.ip), now);
        if ["dns", "webrtc"].iter().any(|kind| {
            risk["sources"][*kind]["observed_at"]
                .as_f64()
                .is_none_or(|at| !at.is_finite() || at < current.created_at)
        }) {
            return Err(CoreError::new(
                "risk_evidence_unavailable",
                "新进程需要重新采集 DNS 和 WebRTC 证据",
            ));
        }
        let mut verified = session::begin(audit, egress, &risk, id, now)?;
        verified.state = Phase::Active;
        verified.desktop = Some(desktop.clone());
        verified.bound_at = Some(now);
        Self::anchor_probe_baseline(&mut verified, &receipts, now);
        crate::lease_store::LeaseStore { storage: self.storage.clone() }
            .commit_desktops(&[(desktop.clone(), stamp.into())], now, provider, || self.save(&verified))?;
        Ok(Some(verified))
    }
    /// A stale probe may never overwrite or close a newer controlled session.
    #[cfg(test)]
    fn apply_check(&self, id: Option<&str>, input: &CheckInput) -> Result<Outcome> {
        if !input.now.is_finite() || input.now <= 0.0 {
            return Err(CoreError::new("clock_unavailable", "无法核对检测时间"));
        }
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        self.apply_check_locked(id, input, false)
    }
    fn apply_check_locked(
        &self,
        id: Option<&str>,
        input: &CheckInput,
        local_unknown: bool,
    ) -> Result<Outcome> {
        let current = self.load(input.now)?;
        if current.as_ref().map(|v| v.session_id.as_str()) != id {
            return Ok(Outcome::changed(input.now));
        }
        let Some(current) = current else {
            return Ok(Outcome::missing(input.now));
        };
        if current
            .extra
            .get("guard_checked_at")
            .and_then(Value::as_f64)
            .is_some_and(|previous| input.now <= previous)
        {
            return Err(CoreError::new(
                "superseded_check",
                "更晚的会话检测已保存，未用迟到结果覆盖",
            ));
        }
        let checked = session::check(&current, input);
        let mut outcome = if local_unknown && !matches!(checked.state.as_str(), "risk" | "locked") {
            session::uncertain(
                current.clone(),
                "proxy_or_tun_unconfirmed",
                "代理或TUN连续未能确认",
                input.now,
            )
        } else {
            checked
        };
        if let Some(value) = &outcome.session {
            let mut value = value.clone();
            value
                .extra
                .insert("guard_checked_at".into(), json!(input.now));
            if value != current {
                self.save(&value)?;
            }
            outcome.session = Some(value);
        }
        Ok(outcome)
    }
    /// Production guard entry point. It binds DNS/WebRTC/environment risk to
    /// the persisted session context and current egress before transitioning.
    pub fn check_verified(
        &self,
        receipts: &crate::receipt_store::ReceiptStore,
        id: Option<&str>,
        now: f64,
        launcher_live: bool,
        identity: agent_watch_core::session::Identity,
        egress: Value,
    ) -> Result<Outcome> {
        self.check_verified_local(receipts, id, now, launcher_live, identity, egress, false)
    }
    pub fn check_verified_local(
        &self,
        receipts: &crate::receipt_store::ReceiptStore,
        id: Option<&str>,
        now: f64,
        launcher_live: bool,
        identity: agent_watch_core::session::Identity,
        egress: Value,
        local_unknown: bool,
    ) -> Result<Outcome> {
        if !now.is_finite() || now <= 0.0 {
            return Err(CoreError::new("clock_unavailable", "无法核对检测时间"));
        }
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let current = self
            .load(now)?
            .filter(|v| Some(v.session_id.as_str()) == id);
        let immediate = current.as_ref().is_some_and(|s| {
            s.state == Phase::Locked
                || session::Egress::fresh(&egress, now, session::GUARD_EGRESS_TTL).is_some_and(
                    |e| {
                        (s.state != Phase::Rechecking || e.observed_at >= s.created_at)
                            && (e.country == "CN"
                                || (s.extra.get("recheck_baseline_pending") != Some(&json!(true))
                                    && e.ip != s.baseline.ip))
                    },
                )
        }) || identity == agent_watch_core::session::Identity::Changed;
        let risk = if immediate {
            json!({"state":"unknown"})
        } else {
            match current.as_ref() {
                // Running supervision compares probe exits against this
                // session's own baseline. The absolute probe verdict is a
                // display fact, not a close trigger.
                Some(session) => receipts.probe_drift_risk(
                    &serde_json::to_value(&session.extra).unwrap_or_else(|_| serde_json::json!({})),
                    now,
                ),
                None => json!({"state":"unknown"}),
            }
        };
        self.apply_check_locked(
            id,
            &CheckInput {
                now,
                launcher_live,
                identity,
                egress,
                risk,
            },
            local_unknown,
        )
    }
    pub fn close_if_current<T>(
        &self,
        id: Option<&str>,
        now: f64,
        closer: impl FnOnce() -> Result<T>,
    ) -> Result<Option<T>> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        if self.load(now)?.as_ref().map(|v| v.session_id.as_str()) != id {
            return Ok(None);
        }
        closer().map(Some)
    }
    /// A failed write must not allow a superseded probe to stop a newer observation.
    pub fn close_if_current_before<T>(
        &self,
        id: Option<&str>,
        now: f64,
        checked_at: f64,
        closer: impl FnOnce() -> Result<T>,
    ) -> Result<Option<T>> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let current = self.load(now)?;
        if current.as_ref().map(|v| v.session_id.as_str()) != id
            || current.as_ref().is_some_and(|v| {
                v.extra
                    .get("guard_checked_at")
                    .and_then(Value::as_f64)
                    .is_some_and(|t| {
                        t > checked_at || (t == checked_at && v.state != Phase::Locked)
                    })
            })
        {
            return Ok(None);
        }
        closer().map(Some)
    }
    pub fn mark_failure(
        &self,
        id: Option<&str>,
        now: f64,
        code: &str,
        detail: &str,
        confirmed: bool,
    ) -> Result<Outcome> {
        let _lock = self.storage.lock(&self.lock_name(), None)?;
        let current = self.load(now)?;
        if current.as_ref().map(|v| v.session_id.as_str()) != id {
            return Ok(Outcome::changed(now));
        }
        let Some(current) = current else {
            return Ok(Outcome::missing(now));
        };
        if current
            .extra
            .get("guard_checked_at")
            .and_then(Value::as_f64)
            .is_some_and(|t| now <= t)
        {
            return Err(CoreError::new("superseded_check", "更晚的会话检测已经保存"));
        }
        let mut outcome = if current.state == Phase::Locked {
            session::check(
                &current,
                &CheckInput {
                    now,
                    launcher_live: false,
                    identity: agent_watch_core::session::Identity::Unavailable,
                    egress: Value::Null,
                    risk: Value::Null,
                },
            )
        } else if confirmed {
            let locked = session::lock(current, code, detail, now, None, None);
            let reason = locked.reason.clone();
            Outcome {
                state: "risk".into(),
                reason,
                baseline: Some(locked.baseline.clone()),
                current: locked.last_check.clone(),
                risk_evidence: Some(locked.risk_evidence.clone()),
                session: Some(locked),
            }
        } else {
            session::uncertain(current, code, detail, now)
        };
        if let Some(session) = &mut outcome.session {
            session.extra.insert("guard_checked_at".into(), json!(now));
            self.save(session)?;
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod order_tests;

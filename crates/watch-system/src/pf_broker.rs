use crate::{launchd_gateway::GatewayInstallConfig, ProcessKernelIdentity};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const PF_CUTOFF_ANCHOR: &str = "com.apple/000.watchpanel.cutoff";
pub const PF_NIC_ANCHOR: &str = "com.apple/005.watchpanel.nic";
pub const EXTERNAL_CLAUDE_SWITCHER_ANCHOR: &str = "com.apple/000.claude-switcher";
pub const ADMIN_STATE_ROOT: &str = "/Library/Application Support/AgentWatch";
pub const PF_LEASE_STATE_PATH: &str = "/Library/Application Support/AgentWatch/pf_lease.json";
pub const TUN_LEASE_STATE_PATH: &str = "/Library/Application Support/AgentWatch/tun_lease.json";
pub const ROOT_VAULT_DIR: &str = "/Library/Application Support/AgentWatch/vault";
const ROOT_VPN_CORE_DIR: &str = "/Library/Application Support/AgentWatch/vpn-core";
const ROOT_VPN_CORE_BIN: &str = "/Library/Application Support/AgentWatch/vpn-core/watch-vpn-core";
pub const ROOT_MASTER_KEY_PATH: &str = "/Library/Application Support/AgentWatch/vault/master.key";
pub const ROOT_FROZEN_PATHS_PATH: &str = "/Library/Application Support/AgentWatch/vault/frozen_paths.json";
pub const PF_DAEMON_CRASH_GRACE: Duration = Duration::from_secs(5);
pub const PF_DAEMON_LEASE_TTL: Duration = Duration::from_secs(35);
const PFCTL_BIN: &str = "/sbin/pfctl";
const PFCTL_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PF_RULE_BYTES: usize = 16 * 1024;
const MASTER_KEY_LEN: usize = 32;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GatewayPfRequest {
    ApplyAnchors {
        claim_lease: bool,
        cutoff_rules: String,
        nic_rules: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kill_states_interface: Option<String>,
    },
    InspectAndRenew {
        renew_lease: bool,
    },
    ReleaseAll,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GatewayPfResponse {
    pub ok: bool,
    pub armed: bool,
    pub live_cutoff_sr: String,
    pub live_nic_sr: String,
    #[serde(default)]
    pub live_nic_sn: String,
    #[serde(default)]
    pub external_pf_active: bool,
    #[serde(default)]
    pub external_pf_allows_lan: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kernel_utuns: Vec<crate::KernelUtunInterface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GatewayVaultRequest {
    AcquireMasterKey {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        migrate_user_key_path: Option<String>,
        #[serde(default = "default_true_bool")]
        scrub_user_key: bool,
    },
    SyncSlotDirectoryFreeze {
        #[serde(default)]
        freeze_dirs: Vec<String>,
        #[serde(default)]
        unfreeze_dirs: Vec<String>,
    },
    RestoreAllToUser {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restore_user_key_path: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GatewayVaultResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key_hex: Option<String>,
    #[serde(default)]
    pub frozen_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedPfLease {
    schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pf_token: Option<String>,
    armed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedFrozenManifest {
    schema: u32,
    uid: u32,
    paths: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedVaultMeta {
    schema: u32,
    uid: u32,
}

struct ActivePfLease {
    armed: bool,
    release_pending: bool,
    pf_token: Option<String>,
    owner: Option<ProcessKernelIdentity>,
    last_renewed: Option<Instant>,
    owner_exit_detected_at: Option<Instant>,
    last_release_retry: Option<Instant>,
    last_verified_at: Option<Instant>,
    last_cutoff_rules: String,
    last_nic_rules: String,
    last_nic_nat_rules: String,
    last_external_pf_active: bool,
    last_external_pf_allows_lan: bool,
}

type PfAnchorFlushOp = fn() -> io::Result<()>;
type PfTokenReleaseOp = fn(&str) -> io::Result<()>;
type PfEnabledCheckOp = fn() -> io::Result<bool>;

fn default_flush_cutoff_op() -> io::Result<()> {
    if crate::effective_uid() == 0 {
        flush_anchor(PF_CUTOFF_ANCHOR)
    } else {
        Ok(())
    }
}

fn default_flush_nic_op() -> io::Result<()> {
    if crate::effective_uid() == 0 {
        flush_anchor(PF_NIC_ANCHOR)
    } else {
        Ok(())
    }
}

fn default_release_token_op(token: &str) -> io::Result<()> {
    if crate::effective_uid() == 0 {
        release_pf_token(token)
    } else {
        Ok(())
    }
}

fn default_check_pf_enabled_op() -> io::Result<bool> {
    if crate::effective_uid() == 0 {
        check_pf_global_enabled_and_root_anchor()
    } else {
        Ok(true)
    }
}

pub struct PfBrokerController {
    state_root: PathBuf,
    vault_custodian: Option<Arc<RootVaultCustodian>>,
    flush_cutoff_op: PfAnchorFlushOp,
    flush_nic_op: PfAnchorFlushOp,
    release_token_op: PfTokenReleaseOp,
    check_pf_enabled_op: PfEnabledCheckOp,
    uses_default_pfctl_ops: bool,
    inner: Mutex<ActivePfLease>,
    watchdog_wake: Condvar,
}

impl Default for PfBrokerController {
    fn default() -> Self {
        Self::new(PathBuf::from(ADMIN_STATE_ROOT))
    }
}

impl PfBrokerController {
    pub fn new(state_root: PathBuf) -> Self {
        Self {
            state_root,
            vault_custodian: None,
            flush_cutoff_op: default_flush_cutoff_op,
            flush_nic_op: default_flush_nic_op,
            release_token_op: default_release_token_op,
            check_pf_enabled_op: default_check_pf_enabled_op,
            uses_default_pfctl_ops: true,
            inner: Mutex::new(ActivePfLease {
                armed: false,
                release_pending: false,
                pf_token: None,
                owner: None,
                last_renewed: None,
                owner_exit_detected_at: None,
                last_release_retry: None,
                last_verified_at: None,
                last_cutoff_rules: String::new(),
                last_nic_rules: String::new(),
                last_nic_nat_rules: String::new(),
                last_external_pf_active: false,
                last_external_pf_allows_lan: false,
            }),
            watchdog_wake: Condvar::new(),
        }
    }

    pub fn with_vault_custodian(mut self, custodian: Arc<RootVaultCustodian>) -> Self {
        self.vault_custodian = Some(custodian);
        self
    }

    fn lease_file_path(&self) -> PathBuf {
        self.state_root.join("pf_lease.json")
    }

    pub fn flush_and_release_persisted_state(&self) -> bool {
        if crate::effective_uid() != 0 {
            return true;
        }
        let persisted_tok = self.load_persisted_lease().and_then(|p| p.pf_token);
        let c_ok = (self.flush_cutoff_op)().is_ok();
        let n_ok = (self.flush_nic_op)().is_ok();
        let mut t_ok = true;
        if let Some(ref tok) = persisted_tok {
            t_ok = (self.release_token_op)(tok).is_ok();
        }
        if c_ok && n_ok && t_ok {
            if let Ok(mut guard) = self.inner.lock() {
                guard.last_verified_at = None;
                guard.last_cutoff_rules.clear();
                guard.last_nic_rules.clear();
                guard.last_nic_nat_rules.clear();
            }
            let _ = fs::remove_file(self.lease_file_path());
            true
        } else {
            if let Ok(mut guard) = self.inner.lock() {
                guard.armed = true;
                guard.release_pending = true;
                guard.last_verified_at = None;
                guard.last_cutoff_rules.clear();
                guard.last_nic_rules.clear();
                guard.last_nic_nat_rules.clear();
                if !t_ok && guard.pf_token.is_none() {
                    guard.pf_token = persisted_tok;
                }
            }
            self.watchdog_wake.notify_all();
            false
        }
    }

    pub fn release_all_on_shutdown(&self) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _ = self.release_locked(&mut guard);
        drop(guard);
        let _ = self.flush_and_release_persisted_state();
    }

    pub fn spawn_watchdog(self: &Arc<Self>, stop: Arc<AtomicBool>) -> thread::JoinHandle<()> {
        let ctrl = Arc::clone(self);
        thread::Builder::new()
            .name("pf-lease-watchdog".into())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    ctrl.poll_watchdog_tick(Instant::now());
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let guard = match ctrl.inner.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    let wait = if guard.armed || guard.release_pending {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_secs(2)
                    };
                    let _ = ctrl.watchdog_wake.wait_timeout(guard, wait);
                }
            })
            .expect("spawn pf-lease-watchdog")
    }

    pub fn poll_watchdog_tick(&self, now: Instant) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if guard.release_pending {
            let due = guard
                .last_release_retry
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(2));
            if due {
                guard.last_release_retry = Some(now);
                let _ = self.release_locked(&mut guard);
            }
            return;
        }
        if !guard.armed {
            return;
        }
        let ttl_expired = guard
            .last_renewed
            .is_some_and(|at| now.saturating_duration_since(at) >= PF_DAEMON_LEASE_TTL);
        if let Some(owner) = guard.owner.as_ref() {
            if crate::bound_lifetime_exited(owner) {
                let first_dead = *guard.owner_exit_detected_at.get_or_insert(now);
                if now.saturating_duration_since(first_dead) >= PF_DAEMON_CRASH_GRACE {
                    let _ = self.release_locked(&mut guard);
                }
                return;
            }
            guard.owner_exit_detected_at = None;
        }
        if ttl_expired {
            let _ = self.release_locked(&mut guard);
        }
    }

    pub fn handle_request(
        &self,
        peer: &ProcessKernelIdentity,
        request: GatewayPfRequest,
    ) -> GatewayPfResponse {
        if crate::effective_uid() != 0 {
            return GatewayPfResponse {
                ok: false,
                error: Some("pf_broker_requires_root".into()),
                ..Default::default()
            };
        }
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match request {
            GatewayPfRequest::ApplyAnchors {
                claim_lease,
                cutoff_rules,
                nic_rules,
                kill_states_interface,
            } => {
                if let Err(err) = validate_pf_rules_input(&cutoff_rules, true)
                    .and_then(|()| validate_pf_rules_input(&nic_rules, false))
                {
                    return GatewayPfResponse {
                        ok: false,
                        armed: guard.armed,
                        error: Some(err.to_string()),
                        ..Default::default()
                    };
                }
                if let Some(ref iface) = kill_states_interface {
                    if !is_valid_utun_name(iface) {
                        return GatewayPfResponse {
                            ok: false,
                            armed: guard.armed,
                            error: Some("invalid_kill_states_interface".into()),
                            ..Default::default()
                        };
                    }
                }
                if !cutoff_rules.trim().is_empty() {
                    if let Err(err) = dry_run_pf_rules(&cutoff_rules) {
                        return GatewayPfResponse {
                            ok: false,
                            armed: guard.armed,
                            error: Some(format!("pf_cutoff_syntax_error:{err}")),
                            ..Default::default()
                        };
                    }
                }
                if let Err(err) = dry_run_pf_rules(&nic_rules) {
                    return GatewayPfResponse {
                        ok: false,
                        armed: guard.armed,
                        error: Some(format!("pf_nic_syntax_error:{err}")),
                        ..Default::default()
                    };
                }

                let was_armed = guard.armed;
                let pf_live = (self.check_pf_enabled_op)().unwrap_or(false);
                if guard.pf_token.is_none() || !pf_live {
                    if let Some(stale_tok) = guard.pf_token.take() {
                        let _ = (self.release_token_op)(&stale_tok);
                    }
                    match enable_pf_with_token() {
                        Ok(token) => {
                            if token.is_some() {
                                guard.pf_token = token;
                            }
                            guard.release_pending = false;
                            let _ = self.persist_lease(&guard);
                        }
                        Err(err) => {
                            return GatewayPfResponse {
                                ok: false,
                                armed: was_armed,
                                error: Some(format!("pf_enable_failed:{err}")),
                                ..Default::default()
                            };
                        }
                    }
                    if !(self.check_pf_enabled_op)().unwrap_or(false) {
                        if let Some(minted) = guard.pf_token.take() {
                            let _ = (self.release_token_op)(&minted);
                        }
                        if !was_armed {
                            let _ = fs::remove_file(self.lease_file_path());
                        }
                        return GatewayPfResponse {
                            ok: false,
                            armed: was_armed,
                            error: Some("pf_global_disabled_or_root_anchor_missing".into()),
                            ..Default::default()
                        };
                    }
                }

                let prev_cutoff_rules = if was_armed {
                    read_anchor_rules(PF_CUTOFF_ANCHOR).ok()
                } else {
                    None
                };
                let cutoff_res = if cutoff_rules.trim().is_empty() {
                    flush_anchor(PF_CUTOFF_ANCHOR)
                } else {
                    load_anchor(PF_CUTOFF_ANCHOR, &cutoff_rules)
                };
                if let Err(err) = cutoff_res {
                    if !was_armed {
                        let _ = self.release_locked(&mut guard);
                    }
                    return GatewayPfResponse {
                        ok: false,
                        armed: guard.armed,
                        error: Some(format!("pf_cutoff_load_failed:{err}")),
                        ..Default::default()
                    };
                }

                if let Err(err) = load_anchor(PF_NIC_ANCHOR, &nic_rules) {
                    if !was_armed {
                        let _ = self.release_locked(&mut guard);
                    } else if let Some(ref prev) = prev_cutoff_rules {
                        let _ = if prev.trim().is_empty() {
                            flush_anchor(PF_CUTOFF_ANCHOR)
                        } else {
                            load_anchor(PF_CUTOFF_ANCHOR, prev)
                        };
                    }
                    return GatewayPfResponse {
                        ok: false,
                        armed: guard.armed,
                        error: Some(format!("pf_nic_load_failed:{err}")),
                        ..Default::default()
                    };
                }

                let _ = kill_states_interface;

                guard.armed = true;
                if claim_lease || guard.owner.is_some() {
                    guard.release_pending = false;
                }
                if claim_lease {
                    guard.owner = Some(peer.clone());
                    guard.owner_exit_detected_at = None;
                }
                let is_owner = guard.owner.as_ref() == Some(peer);
                if claim_lease || !was_armed || is_owner {
                    guard.last_renewed = Some(Instant::now());
                } else if guard.last_renewed.is_none() {
                    // Never allow an armed anchor with no owner to become immortal.
                    guard.last_renewed = Some(Instant::now());
                }
                let _ = self.persist_lease(&guard);

                let live_cutoff_sr = read_anchor_rules(PF_CUTOFF_ANCHOR).unwrap_or_default();
                let live_nic_sr = read_anchor_rules(PF_NIC_ANCHOR).unwrap_or_default();
                let live_nic_sn = read_anchor_nat_rules(PF_NIC_ANCHOR).unwrap_or_default();
                let (external_pf_active, external_pf_allows_lan) = inspect_external_pf_coexistence();
                let kernel_utuns = crate::enumerate_kernel_utun_interfaces();
                guard.last_verified_at = Some(Instant::now());
                guard.last_cutoff_rules = live_cutoff_sr.clone();
                guard.last_nic_rules = live_nic_sr.clone();
                guard.last_nic_nat_rules = live_nic_sn.clone();
                guard.last_external_pf_active = external_pf_active;
                guard.last_external_pf_allows_lan = external_pf_allows_lan;
                self.watchdog_wake.notify_all();
                GatewayPfResponse {
                    ok: true,
                    armed: true,
                    live_cutoff_sr,
                    live_nic_sr,
                    live_nic_sn,
                    external_pf_active,
                    external_pf_allows_lan,
                    kernel_utuns,
                    error: None,
                }
            }
            GatewayPfRequest::InspectAndRenew { renew_lease } => {
                if guard.release_pending {
                    let _ = self.release_locked(&mut guard);
                    if guard.release_pending {
                        return GatewayPfResponse {
                            ok: false,
                            armed: guard.armed,
                            error: Some("pf_release_pending".into()),
                            ..Default::default()
                        };
                    }
                }
                let now = Instant::now();
                let kernel_utuns = crate::enumerate_kernel_utun_interfaces();
                if guard.armed
                    && self.uses_default_pfctl_ops
                    && guard
                        .last_verified_at
                        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(45))
                {
                    if guard.last_external_pf_active
                        || guard.last_verified_at.is_some_and(|t| {
                            now.saturating_duration_since(t) >= Duration::from_secs(3)
                        })
                    {
                        let (ext_active, ext_lan) = inspect_external_pf_coexistence();
                        guard.last_external_pf_active = ext_active;
                        guard.last_external_pf_allows_lan = ext_lan;
                    }
                    if renew_lease {
                        guard.owner = Some(peer.clone());
                        guard.last_renewed = Some(now);
                        guard.owner_exit_detected_at = None;
                    }
                    return GatewayPfResponse {
                        ok: true,
                        armed: true,
                        live_cutoff_sr: guard.last_cutoff_rules.clone(),
                        live_nic_sr: guard.last_nic_rules.clone(),
                        live_nic_sn: guard.last_nic_nat_rules.clone(),
                        external_pf_active: guard.last_external_pf_active,
                        external_pf_allows_lan: guard.last_external_pf_allows_lan,
                        kernel_utuns,
                        error: None,
                    };
                }
                if guard.armed && !(self.check_pf_enabled_op)().unwrap_or(true) {
                    guard.armed = false;
                    guard.pf_token = None;
                    guard.last_verified_at = None;
                    guard.last_cutoff_rules.clear();
                    guard.last_nic_rules.clear();
                    guard.last_nic_nat_rules.clear();
                    let _ = self.persist_lease(&guard);
                    return GatewayPfResponse {
                        ok: false,
                        armed: false,
                        kernel_utuns,
                        error: Some("pf_externally_disabled".into()),
                        ..Default::default()
                    };
                }
                if renew_lease && guard.armed && !guard.release_pending {
                    guard.owner = Some(peer.clone());
                    guard.last_renewed = Some(now);
                    guard.owner_exit_detected_at = None;
                }
                let live_cutoff_sr = read_anchor_rules(PF_CUTOFF_ANCHOR).unwrap_or_default();
                let live_nic_sr = read_anchor_rules(PF_NIC_ANCHOR).unwrap_or_default();
                let live_nic_sn = read_anchor_nat_rules(PF_NIC_ANCHOR).unwrap_or_default();
                let (external_pf_active, external_pf_allows_lan) = inspect_external_pf_coexistence();
                if guard.armed {
                    guard.last_verified_at = Some(Instant::now());
                    guard.last_cutoff_rules = live_cutoff_sr.clone();
                    guard.last_nic_rules = live_nic_sr.clone();
                    guard.last_nic_nat_rules = live_nic_sn.clone();
                    guard.last_external_pf_active = external_pf_active;
                    guard.last_external_pf_allows_lan = external_pf_allows_lan;
                }
                GatewayPfResponse {
                    ok: true,
                    armed: guard.armed,
                    live_cutoff_sr,
                    live_nic_sr,
                    live_nic_sn,
                    external_pf_active,
                    external_pf_allows_lan,
                    kernel_utuns,
                    error: None,
                }
            }
            GatewayPfRequest::ReleaseAll => match self.release_locked(&mut guard) {
                Ok(()) => GatewayPfResponse {
                    ok: true,
                    armed: false,
                    ..Default::default()
                },
                Err(err) => GatewayPfResponse {
                    ok: false,
                    armed: guard.armed,
                    error: Some(format!("pf_release_incomplete:{err}")),
                    ..Default::default()
                },
            },
        }
    }

    fn release_locked(&self, guard: &mut ActivePfLease) -> Result<(), String> {
        let mut errors: Vec<String> = Vec::new();
        if let Err(e) = (self.flush_cutoff_op)() {
            errors.push(format!("flush_cutoff:{e}"));
        }
        if let Err(e) = (self.flush_nic_op)() {
            errors.push(format!("flush_nic:{e}"));
        }
        if errors.is_empty() {
            if let Some(tok) = guard.pf_token.clone() {
                match (self.release_token_op)(&tok) {
                    Ok(()) => {
                        guard.pf_token = None;
                    }
                    Err(e) => {
                        errors.push(format!("release_token:{e}"));
                    }
                }
            }
        }
        if let Some(ref custodian) = self.vault_custodian {
            custodian.unfreeze_all_recorded_slots_best_effort();
        } else if crate::effective_uid() == 0 {
            RootVaultCustodian::new(self.state_root.join("vault"))
                .unfreeze_all_recorded_slots_best_effort();
        }
        guard.owner = None;
        guard.last_renewed = None;
        guard.owner_exit_detected_at = None;
        guard.last_verified_at = None;
        guard.last_cutoff_rules.clear();
        guard.last_nic_rules.clear();
        guard.last_nic_nat_rules.clear();
        if errors.is_empty() {
            guard.armed = false;
            guard.release_pending = false;
            let _ = fs::remove_file(self.lease_file_path());
            Ok(())
        } else {
            guard.armed = true;
            guard.release_pending = true;
            let _ = self.persist_lease(guard);
            Err(errors.join("; "))
        }
    }

    fn load_persisted_lease(&self) -> Option<PersistedPfLease> {
        let path = self.lease_file_path();
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != 0 || meta.len() > 4096 {
            return None;
        }
        let bytes = fs::read(&path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn persist_lease(&self, guard: &ActivePfLease) -> io::Result<()> {
        ensure_trusted_root_dir(&self.state_root, 0o755)?;
        let doc = PersistedPfLease {
            schema: 1,
            pf_token: guard.pf_token.clone(),
            armed: guard.armed,
        };
        atomic_write_root_file(&self.lease_file_path(), &serde_json::to_vec(&doc)?, 0o600)
    }
}

fn validate_pf_rules_input(rules: &str, allow_empty: bool) -> io::Result<()> {
    if !allow_empty && rules.trim().is_empty() {
        return Err(invalid("pf_rules_empty"));
    }
    if rules.len() > MAX_PF_RULE_BYTES {
        return Err(invalid("pf_rules_too_large"));
    }
    if rules
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\t')))
    {
        return Err(invalid("pf_rules_control_char"));
    }
    Ok(())
}

fn is_valid_utun_name(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("utun") else {
        return false;
    };
    !rest.is_empty() && rest.len() <= 4 && rest.bytes().all(|b| b.is_ascii_digit())
}

fn clean_pfctl() -> Command {
    let mut cmd = Command::new(PFCTL_BIN);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .current_dir("/private/tmp");
    cmd
}

fn run_pfctl_bounded(args: &[&str], stdin_input: Option<&str>) -> io::Result<(i32, String, String)> {
    let mut cmd = clean_pfctl();
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_input {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input.as_bytes());
        }
    }
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take(256 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take(64 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + PFCTL_TIMEOUT;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "pfctl_timed_out"));
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

fn dry_run_pf_rules(rules: &str) -> io::Result<()> {
    let (code, _, stderr) = run_pfctl_bounded(&["-o", "none", "-nvf", "-"], Some(rules))?;
    if code == 0 {
        Ok(())
    } else {
        Err(invalid(stderr.lines().last().unwrap_or("pfctl_dry_run_failed")))
    }
}

fn load_anchor(anchor: &str, rules: &str) -> io::Result<()> {
    let (code, _, stderr) = run_pfctl_bounded(&["-o", "none", "-a", anchor, "-f", "-"], Some(rules))?;
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            stderr.lines().last().unwrap_or("pfctl_load_failed").to_string(),
        ))
    }
}

fn check_pf_global_enabled_and_root_anchor() -> io::Result<bool> {
    let (info_code, info_out, info_err) = run_pfctl_bounded(&["-s", "info"], None)?;
    if info_code != 0 {
        return Ok(false);
    }
    let combined = format!("{info_out}\n{info_err}").to_ascii_lowercase();
    if !combined.contains("status: enabled") {
        return Ok(false);
    }
    let (sr_code, sr_out, _) = run_pfctl_bounded(&["-sr"], None)?;
    if sr_code != 0 {
        return Ok(false);
    }
    Ok(sr_out.contains("com.apple/*")
        || sr_out.contains("005.watchpanel.nic")
        || sr_out.contains("000.watchpanel.cutoff"))
}

fn flush_anchor(anchor: &str) -> io::Result<()> {
    let (code, _, _) = run_pfctl_bounded(&["-a", anchor, "-F", "all"], None)?;
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other("pfctl_flush_failed"))
    }
}

fn read_anchor_rules(anchor: &str) -> io::Result<String> {
    let (code, stdout, _) = run_pfctl_bounded(&["-a", anchor, "-sr"], None)?;
    if code == 0 {
        Ok(stdout)
    } else {
        Err(io::Error::other("pfctl_read_rules_failed"))
    }
}

fn read_anchor_nat_rules(anchor: &str) -> io::Result<String> {
    let (code, stdout, _) = run_pfctl_bounded(&["-a", anchor, "-sn"], None)?;
    if code == 0 {
        Ok(stdout)
    } else {
        Err(io::Error::other("pfctl_read_nat_rules_failed"))
    }
}

fn inspect_external_pf_coexistence() -> (bool, bool) {
    let Ok(sr) = read_anchor_rules(EXTERNAL_CLAUDE_SWITCHER_ANCHOR) else {
        return (false, false);
    };
    let active = sr.lines().any(|l| !l.trim().is_empty());
    let allows_lan = active
        && sr.lines().any(|l| {
            let t = l.trim();
            t.starts_with("pass out quick") && t.contains("<lan_v4>")
        });
    (active, allows_lan)
}

fn enable_pf_with_token() -> io::Result<Option<String>> {
    let (code, stdout, stderr) = run_pfctl_bounded(&["-E"], None)?;
    let combined = format!("{stdout}\n{stderr}");
    let token = parse_pf_enable_token(&combined);
    if code == 0 || token.is_some() || combined.contains("pf already enabled") {
        Ok(token)
    } else {
        Err(io::Error::other("pfctl_enable_failed"))
    }
}

pub fn parse_pf_enable_token(output: &str) -> Option<String> {
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("token") {
            let after = &line[idx + "token".len()..];
            if let Some((_, rhs)) = after.split_once(':') {
                let digits: String = rhs.chars().filter(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() && digits.len() <= 24 {
                    return Some(digits);
                }
            }
        }
    }
    None
}

fn release_pf_token(token: &str) -> io::Result<()> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    let (code, stdout, stderr) = run_pfctl_bounded(&["-X", token], None)?;
    if code == 0 {
        return Ok(());
    }
    let lower = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    if lower.contains("no such")
        || lower.contains("invalid argument")
        || lower.contains("not enabled")
        || lower.contains("already disabled")
    {
        return Ok(());
    }
    Err(io::Error::other("pfctl_token_release_failed"))
}

struct VaultFlockGuard(OwnedFd);

impl Drop for VaultFlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub struct RootVaultCustodian {
    vault_dir: PathBuf,
    lock: Mutex<()>,
}

impl Default for RootVaultCustodian {
    fn default() -> Self {
        Self::new(PathBuf::from(ROOT_VAULT_DIR))
    }
}

impl RootVaultCustodian {
    pub fn new(vault_dir: PathBuf) -> Self {
        Self {
            vault_dir,
            lock: Mutex::new(()),
        }
    }

    fn master_key_path(&self) -> PathBuf {
        self.vault_dir.join("master.key")
    }

    fn vault_meta_path(&self) -> PathBuf {
        self.vault_dir.join("meta.json")
    }

    fn frozen_manifest_path(&self) -> PathBuf {
        self.vault_dir.join("frozen_paths.json")
    }

    fn read_vault_meta_uid(&self, custodian_uid: u32) -> io::Result<Option<u32>> {
        let path = self.vault_meta_path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.uid() != custodian_uid
            || meta.len() > 4096
        {
            return Err(denied("vault meta file ownership invalid"));
        }
        let bytes = fs::read(&path)?;
        let doc: PersistedVaultMeta =
            serde_json::from_slice(&bytes).map_err(|_| invalid("vault meta json invalid"))?;
        Ok((doc.uid > 0).then_some(doc.uid))
    }

    fn write_vault_meta_uid(&self, approved_uid: u32) -> io::Result<()> {
        let doc = PersistedVaultMeta {
            schema: 1,
            uid: approved_uid,
        };
        atomic_write_root_file(&self.vault_meta_path(), &serde_json::to_vec(&doc)?, 0o600)
    }

    fn vault_flock_path(&self) -> PathBuf {
        self.vault_dir.join(".vault.lock")
    }

    fn acquire_cross_process_flock(&self) -> io::Result<VaultFlockGuard> {
        self.ensure_vault_dir()?;
        let lock_path = self.vault_flock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)?;
        let fd: OwnedFd = file.into();
        let st = fstat_fd(fd.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(denied("vault lock file must be regular file"));
        }
        if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(VaultFlockGuard(fd))
    }

    pub fn handle_request(
        &self,
        approved_uid: u32,
        request: GatewayVaultRequest,
    ) -> GatewayVaultResponse {
        if crate::effective_uid() != 0 || approved_uid == 0 {
            return GatewayVaultResponse {
                ok: false,
                error: Some("vault_custodian_requires_root_and_user_uid".into()),
                ..Default::default()
            };
        }
        let _guard = match self.lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _xproc = match self.acquire_cross_process_flock() {
            Ok(f) => f,
            Err(err) => {
                return GatewayVaultResponse {
                    ok: false,
                    error: Some(format!("vault_flock_failed:{err}")),
                    ..Default::default()
                };
            }
        };
        let (user_home, user_gid) = match lookup_passwd_home_and_gid(approved_uid) {
            Ok(v) => v,
            Err(err) => {
                return GatewayVaultResponse {
                    ok: false,
                    error: Some(format!("passwd_lookup_failed:{err}")),
                    ..Default::default()
                };
            }
        };
        match request {
            GatewayVaultRequest::AcquireMasterKey {
                migrate_user_key_path,
                scrub_user_key,
            } => match self.acquire_master_key_locked(
                approved_uid,
                &user_home,
                migrate_user_key_path.as_deref(),
                scrub_user_key,
            ) {
                Ok(hex) => GatewayVaultResponse {
                    ok: true,
                    master_key_hex: Some(hex),
                    frozen_count: self.load_manifest(approved_uid).paths.len(),
                    error: None,
                },
                Err(err) => GatewayVaultResponse {
                    ok: false,
                    error: Some(err.to_string()),
                    ..Default::default()
                },
            },
            GatewayVaultRequest::SyncSlotDirectoryFreeze {
                freeze_dirs,
                unfreeze_dirs,
            } => match self.sync_slot_freeze_locked(
                approved_uid,
                user_gid,
                &user_home,
                &freeze_dirs,
                &unfreeze_dirs,
            ) {
                Ok(count) => GatewayVaultResponse {
                    ok: true,
                    master_key_hex: None,
                    frozen_count: count,
                    error: None,
                },
                Err(err) => GatewayVaultResponse {
                    ok: false,
                    error: Some(err.to_string()),
                    ..Default::default()
                },
            },
            GatewayVaultRequest::RestoreAllToUser {
                restore_user_key_path,
            } => match self.restore_all_to_user_locked(
                approved_uid,
                user_gid,
                &user_home,
                restore_user_key_path.as_deref(),
            ) {
                Ok(()) => GatewayVaultResponse {
                    ok: true,
                    master_key_hex: None,
                    frozen_count: 0,
                    error: None,
                },
                Err(err) => GatewayVaultResponse {
                    ok: false,
                    error: Some(err.to_string()),
                    ..Default::default()
                },
            },
        }
    }

    fn ensure_vault_dir(&self) -> io::Result<()> {
        if let Some(parent) = self.vault_dir.parent() {
            ensure_trusted_root_dir(parent, 0o755)?;
        }
        ensure_trusted_root_dir(&self.vault_dir, 0o700)
    }

    fn acquire_master_key_locked(
        &self,
        approved_uid: u32,
        user_home: &Path,
        migrate_user_key_path: Option<&str>,
        scrub_user_key: bool,
    ) -> io::Result<String> {
        self.ensure_vault_dir()?;
        if let Some(owner_uid) = self.read_vault_meta_uid(0)? {
            if owner_uid != approved_uid {
                return Err(denied("vault master key belongs to a different user UID"));
            }
        }
        let root_key_path = self.master_key_path();
        let expected_user_m0 = user_home.join(".cache/io.darwin.prefetch/.m0");

        if let Some(raw_user_path) = migrate_user_key_path {
            if Path::new(raw_user_path) != expected_user_m0 {
                return Err(denied("user master key path outside approved vault container"));
            }
        }

        let existing_root = read_exact_root_key(&root_key_path)?;
        let existing_user = read_and_validate_anchored_user_key(user_home, approved_uid)?;
        let key_bytes = match (existing_root, existing_user) {
            (Some(rk), Some(uk)) if rk != uk => {
                return Err(denied(
                    "vault master key mismatch between root custodian and user .m0",
                ));
            }
            (Some(existing), _) => {
                self.write_vault_meta_uid(approved_uid)?;
                if scrub_user_key {
                    let _ = scrub_and_unlink_anchored_user_key(user_home, approved_uid);
                }
                existing
            }
            (None, Some(migrated)) => {
                atomic_write_root_file(&root_key_path, &migrated, 0o600)?;
                self.write_vault_meta_uid(approved_uid)?;
                if scrub_user_key {
                    let _ = scrub_and_unlink_anchored_user_key(user_home, approved_uid);
                }
                migrated
            }
            (None, None) => {
                if anchored_user_vault_has_encrypted_blobs(user_home, approved_uid) {
                    return Err(denied(
                        "refusing to generate new master key while encrypted vault blobs exist",
                    ));
                }
                let fresh = read_os_random_32()?;
                atomic_write_root_file(&root_key_path, &fresh, 0o600)?;
                self.write_vault_meta_uid(approved_uid)?;
                fresh
            }
        };

        Ok(encode_hex(&key_bytes))
    }

    fn sync_slot_freeze_locked(
        &self,
        approved_uid: u32,
        user_gid: u32,
        user_home: &Path,
        freeze_dirs: &[String],
        unfreeze_dirs: &[String],
    ) -> io::Result<usize> {
        if freeze_dirs.len() > 96 || unfreeze_dirs.len() > 96 {
            return Err(invalid("slot freeze directory batch exceeds limit"));
        }
        self.ensure_vault_dir()?;
        let existing_manifest = self.load_manifest_for_owner(approved_uid, 0);
        let mut manifest = existing_manifest.clone().unwrap_or(PersistedFrozenManifest {
            schema: 1,
            uid: approved_uid,
            paths: BTreeSet::new(),
        });

        let mut opened_unfreeze: Vec<(String, OwnedFd)> = Vec::new();
        for raw in unfreeze_dirs {
            let rel = validate_webcache_slot_rel_path(user_home, Path::new(raw))?;
            if let Some(fd) = open_anchored_user_dir_optional(user_home, &rel, approved_uid, true)? {
                opened_unfreeze.push((raw.clone(), fd));
            } else {
                manifest.paths.remove(raw);
            }
        }

        let mut opened_freeze: Vec<(String, OwnedFd)> = Vec::new();
        for raw in freeze_dirs {
            if unfreeze_dirs.iter().any(|u| u == raw) {
                continue;
            }
            let rel = validate_webcache_slot_rel_path(user_home, Path::new(raw))?;
            if let Some(fd) = open_anchored_user_dir_optional(user_home, &rel, approved_uid, true)? {
                manifest.paths.insert(raw.clone());
                opened_freeze.push((raw.clone(), fd));
            }
        }

        let mut unfreeze_err: Option<io::Error> = None;
        for (raw, fd) in &opened_unfreeze {
            match fchown_and_fchmod_dir_fd(fd, approved_uid, user_gid, 0o700) {
                Ok(()) => {
                    manifest.paths.remove(raw);
                }
                Err(e) => {
                    if unfreeze_err.is_none() {
                        unfreeze_err = Some(e);
                    }
                }
            }
        }

        let mut freeze_err: Option<io::Error> = None;
        for (raw, fd) in &opened_freeze {
            if let Err(e) = fchown_and_fchmod_dir_fd(fd, 0, 0, 0o700) {
                manifest.paths.remove(raw);
                if freeze_err.is_none() {
                    freeze_err = Some(e);
                }
            }
        }

        let manifest_unchanged = existing_manifest.as_ref().is_some_and(|prev| {
            prev.schema == manifest.schema
                && prev.uid == manifest.uid
                && prev.paths == manifest.paths
        }) && self.frozen_manifest_path().is_file();
        if !manifest_unchanged {
            self.save_manifest(&manifest)?;
        }
        if let Some(e) = unfreeze_err.or(freeze_err) {
            return Err(e);
        }

        Ok(manifest.paths.len())
    }

    pub fn unfreeze_all_recorded_slots_best_effort(&self) {
        self.unfreeze_all_slots_with_fallback_uid(None);
    }

    pub fn unfreeze_all_slots_with_fallback_uid(&self, fallback_uid: Option<u32>) {
        if crate::effective_uid() != 0 {
            return;
        }
        let _guard = match self.lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _xproc = self.acquire_cross_process_flock().ok();
        let manifest_opt = self.load_any_manifest_with_owner(0);
        let sweep_uid = manifest_opt
            .as_ref()
            .map(|m| m.uid)
            .filter(|&u| u > 0)
            .or_else(|| self.read_vault_meta_uid(0).ok().flatten())
            .or_else(|| fallback_uid.filter(|&u| u > 0));

        if let Some(mut manifest) = manifest_opt {
            if manifest.uid > 0 && !manifest.paths.is_empty() {
                if let Ok((user_home, user_gid)) = lookup_passwd_home_and_gid(manifest.uid) {
                    let mut changed = false;
                    for raw in manifest.paths.clone() {
                        match validate_webcache_slot_rel_path(&user_home, Path::new(&raw)) {
                            Ok(rel) => match open_anchored_user_dir_optional(
                                &user_home,
                                &rel,
                                manifest.uid,
                                true,
                            ) {
                                Ok(Some(fd)) => {
                                    if fchown_and_fchmod_dir_fd(&fd, manifest.uid, user_gid, 0o700)
                                        .is_ok()
                                    {
                                        manifest.paths.remove(&raw);
                                        changed = true;
                                    }
                                }
                                Ok(None) => {
                                    manifest.paths.remove(&raw);
                                    changed = true;
                                }
                                Err(_) => {}
                            },
                            Err(_) => {}
                        }
                    }
                    if changed && self.vault_dir.is_dir() {
                        let _ = self.save_manifest_with_owner(&manifest, 0);
                    }
                }
            }
        }

        if let Some(uid) = sweep_uid {
            if let Ok((user_home, user_gid)) = lookup_passwd_home_and_gid(uid) {
                let _ = sweep_anchored_root_owned_webcache_dirs(&user_home, uid, user_gid);
            }
        }
    }

    fn restore_all_to_user_locked(
        &self,
        approved_uid: u32,
        user_gid: u32,
        user_home: &Path,
        restore_user_key_path: Option<&str>,
    ) -> io::Result<()> {
        self.restore_all_to_user_with_expected_custodian_uid(
            0,
            approved_uid,
            user_gid,
            user_home,
            restore_user_key_path,
        )
    }

    fn restore_all_to_user_with_expected_custodian_uid(
        &self,
        custodian_uid: u32,
        approved_uid: u32,
        user_gid: u32,
        user_home: &Path,
        restore_user_key_path: Option<&str>,
    ) -> io::Result<()> {
        let expected_user_m0 = user_home.join(".cache/io.darwin.prefetch/.m0");
        if let Some(p) = restore_user_key_path {
            if Path::new(p) != expected_user_m0 {
                return Err(denied("restore key path outside approved vault container"));
            }
        }
        if let Some(owner_uid) = self.read_vault_meta_uid(custodian_uid)? {
            if owner_uid != approved_uid {
                return Err(denied("vault master key belongs to a different user UID"));
            }
        }

        let mut errors: Vec<String> = Vec::new();
        let mut manifest = self
            .load_manifest_for_owner(approved_uid, custodian_uid)
            .unwrap_or(PersistedFrozenManifest {
                schema: 1,
                uid: approved_uid,
                paths: BTreeSet::new(),
            });
        for raw in manifest.paths.clone() {
            match validate_webcache_slot_rel_path(user_home, Path::new(&raw)) {
                Ok(rel) => match open_anchored_user_dir_optional(user_home, &rel, approved_uid, true)
                {
                    Ok(Some(fd)) => match fchown_and_fchmod_dir_fd(&fd, approved_uid, user_gid, 0o700)
                    {
                        Ok(()) => {
                            manifest.paths.remove(&raw);
                        }
                        Err(e) => errors.push(format!("slot_chown_failed:{e}")),
                    },
                    Ok(None) => {
                        manifest.paths.remove(&raw);
                    }
                    Err(e) => errors.push(format!("slot_open_failed:{e}")),
                },
                Err(e) => errors.push(format!("slot_path_invalid:{e}")),
            }
        }
        if self.vault_dir.is_dir() {
            if let Err(e) = self.save_manifest_with_owner(&manifest, custodian_uid) {
                errors.push(format!("save_manifest_failed:{e}"));
            }
        }
        if custodian_uid == 0 {
            if let Err(e) = sweep_anchored_root_owned_webcache_dirs(user_home, approved_uid, user_gid)
            {
                errors.push(format!("slot_sweep_failed:{e}"));
            }
        }

        match read_exact_key_for_owner(&self.master_key_path(), custodian_uid) {
            Ok(Some(root_key)) => {
                if let Err(e) =
                    restore_anchored_key_to_user_vault(user_home, &root_key, approved_uid, user_gid)
                {
                    errors.push(format!("restore_master_key_failed:{e}"));
                } else {
                    match read_and_validate_anchored_user_key(user_home, approved_uid) {
                        Ok(Some(verified)) if verified == root_key => {}
                        Ok(_) => errors.push("restored_master_key_verification_mismatch".into()),
                        Err(e) => errors.push(format!("restored_master_key_readback_failed:{e}")),
                    }
                }
            }
            Ok(None) => {}
            Err(e) => errors.push(format!("read_custodian_master_key_failed:{e}")),
        }

        if errors.is_empty() && manifest.paths.is_empty() {
            Ok(())
        } else {
            if !manifest.paths.is_empty() && errors.is_empty() {
                errors.push(format!("unfrozen_slots_remaining:{}", manifest.paths.len()));
            }
            Err(io::Error::other(errors.join("; ")))
        }
    }

    fn load_any_manifest_with_owner(&self, custodian_uid: u32) -> Option<PersistedFrozenManifest> {
        let path = self.frozen_manifest_path();
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.uid() != custodian_uid
            || meta.len() > 65536
        {
            return None;
        }
        let bytes = fs::read(&path).ok()?;
        serde_json::from_slice::<PersistedFrozenManifest>(&bytes).ok()
    }

    fn load_manifest_for_owner(
        &self,
        uid: u32,
        custodian_uid: u32,
    ) -> Option<PersistedFrozenManifest> {
        self.load_any_manifest_with_owner(custodian_uid)
            .filter(|doc| doc.uid == uid)
    }

    fn load_manifest(&self, uid: u32) -> PersistedFrozenManifest {
        self.load_manifest_for_owner(uid, 0)
            .unwrap_or(PersistedFrozenManifest {
                schema: 1,
                uid,
                paths: BTreeSet::new(),
            })
    }

    fn save_manifest(&self, doc: &PersistedFrozenManifest) -> io::Result<()> {
        self.save_manifest_with_owner(doc, 0)
    }

    fn save_manifest_with_owner(
        &self,
        doc: &PersistedFrozenManifest,
        custodian_uid: u32,
    ) -> io::Result<()> {
        if custodian_uid == 0 {
            self.ensure_vault_dir()?;
        } else {
            fs::create_dir_all(&self.vault_dir)?;
        }
        atomic_write_root_file(&self.frozen_manifest_path(), &serde_json::to_vec(doc)?, 0o600)
    }
}

pub fn uninstall_cleanup_for_uid(uid: u32) {
    if crate::effective_uid() != 0 || uid == 0 {
        return;
    }
    let pf = PfBrokerController::default();
    pf.flush_and_release_persisted_state();
    let tun = ManagedTunBrokerController::default();
    tun.cleanup_persisted_orphan_tun();
    let custodian = RootVaultCustodian::default();
    let restore_resp = custodian.handle_request(
        uid,
        GatewayVaultRequest::RestoreAllToUser {
            restore_user_key_path: None,
        },
    );
    if restore_resp.ok {
        let root_vault = Path::new(ROOT_VAULT_DIR);
        if let Ok(meta) = fs::symlink_metadata(root_vault) {
            if !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == 0 {
                let _ = scrub_and_unlink_root_file(Path::new(ROOT_MASTER_KEY_PATH));
                let _ = fs::remove_file(ROOT_FROZEN_PATHS_PATH);
                let _ = fs::remove_file(root_vault.join("meta.json"));
                let _ = fs::remove_dir(root_vault);
            }
        }
    }
    let root_vpn_dir = Path::new(ROOT_VPN_CORE_DIR);
    if let Ok(meta) = fs::symlink_metadata(root_vpn_dir) {
        if !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == 0 {
            let _ = fs::remove_file(ROOT_VPN_CORE_BIN);
            let _ = fs::remove_dir(root_vpn_dir);
        }
    }
    let _ = fs::remove_file(TUN_LEASE_STATE_PATH);
}

const TUN_LEASE_TTL: Duration = Duration::from_secs(30);
const TUN_DAEMON_CRASH_GRACE: Duration = Duration::from_secs(4);
const BATCH_PROBE_MAX_TTL: Duration = Duration::from_secs(15);
const MAX_VPN_CORE_BYTES: u64 = 256 * 1024 * 1024;
const ALLOWED_TUN_LOOPBACK_PORTS: std::ops::RangeInclusive<u16> = 18970..=18977;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedTunLease {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<ProcessKernelIdentity>,
    #[serde(default)]
    utun_interface: String,
    #[serde(default)]
    listen_port: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    probes: Vec<ProcessKernelIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GatewayTunRequest {
    StartTun {
        binary_path: String,
        expected_sha256: String,
        listen_port: u16,
        node_id: String,
        config_json: String,
    },
    RenewTun {
        listen_port: u16,
        node_id: String,
    },
    InspectTun,
    StopTun,
    StartBatchProbe {
        binary_path: String,
        expected_sha256: String,
        first_port: u16,
        config_json: String,
    },
    StopBatchProbe {
        probe_id: String,
    },
    ProbeEgress {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
    },
    ProbeServiceStatus {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
    },
    ProbeDnsEcho {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayTunResponse {
    pub ok: bool,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utun_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_mitigated: Option<String>,
}

impl GatewayTunResponse {
    fn err(code: &str, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            running: false,
            pid: None,
            utun_interface: None,
            listen_port: None,
            probe_id: None,
            error_code: Some(code.into()),
            detail: Some(detail.into()),
            geo_json: None,
            http_status: None,
            cf_mitigated: None,
        }
    }
}

struct ActiveRootTunChild {
    child: std::process::Child,
    pid: u32,
    identity: Option<ProcessKernelIdentity>,
    listen_port: u16,
    node_id: String,
    utun_interface: String,
    owner: ProcessKernelIdentity,
    owner_exit_detected_at: Option<Instant>,
    last_renewed: Instant,
}

struct ActiveProbeChild {
    id: String,
    child: std::process::Child,
    identity: Option<ProcessKernelIdentity>,
    started_at: Instant,
}

struct ManagedTunInner {
    active_tun: Option<ActiveRootTunChild>,
    probes: Vec<ActiveProbeChild>,
    next_probe_seq: u64,
}

pub struct ManagedTunBrokerController {
    staging_dir: PathBuf,
    inner: Mutex<ManagedTunInner>,
    watchdog_wake: Condvar,
}

impl Default for ManagedTunBrokerController {
    fn default() -> Self {
        Self::new(PathBuf::from(ROOT_VPN_CORE_DIR))
    }
}

impl ManagedTunBrokerController {
    pub fn new(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            inner: Mutex::new(ManagedTunInner {
                active_tun: None,
                probes: Vec::new(),
                next_probe_seq: 1,
            }),
            watchdog_wake: Condvar::new(),
        }
    }

    fn tun_lease_path(&self) -> PathBuf {
        self.staging_dir
            .parent()
            .unwrap_or(Path::new(ADMIN_STATE_ROOT))
            .join("tun_lease.json")
    }

    fn sync_tun_lease_locked(&self, guard: &ManagedTunInner) {
        let tun_identity = guard
            .active_tun
            .as_ref()
            .and_then(|t| t.identity.clone().or_else(|| crate::inspect_own_uid_process_identity(t.pid)));
        let probes: Vec<ProcessKernelIdentity> = guard
            .probes
            .iter()
            .filter_map(|p| {
                p.identity
                    .clone()
                    .or_else(|| crate::inspect_own_uid_process_identity(p.child.id()))
            })
            .collect();
        if tun_identity.is_none() && probes.is_empty() {
            self.remove_tun_lease();
            return;
        }
        self.watchdog_wake.notify_all();
        let (utun_interface, listen_port) = guard
            .active_tun
            .as_ref()
            .map(|t| (t.utun_interface.clone(), t.listen_port))
            .unwrap_or_default();
        let lease = PersistedTunLease {
            identity: tun_identity,
            utun_interface,
            listen_port,
            probes,
        };
        if let Some(parent) = self.tun_lease_path().parent() {
            let _ = ensure_trusted_root_dir(parent, 0o755);
        }
        if let Ok(bytes) = serde_json::to_vec(&lease) {
            let _ = atomic_write_root_file(&self.tun_lease_path(), &bytes, 0o600);
        }
    }

    fn remove_tun_lease(&self) {
        let _ = fs::remove_file(self.tun_lease_path());
    }

    pub fn cleanup_persisted_orphan_tun(&self) {
        let lease_path = self.tun_lease_path();
        let Ok(meta) = fs::symlink_metadata(&lease_path) else {
            return;
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > 64 * 1024
            || (crate::effective_uid() == 0 && meta.uid() != 0)
        {
            let _ = fs::remove_file(&lease_path);
            return;
        }
        if let Ok(bytes) = fs::read(&lease_path) {
            if let Ok(lease) = serde_json::from_slice::<PersistedTunLease>(&bytes) {
                let expected_staged = self.staging_dir.join("watch-vpn-core");
                let mut candidates: Vec<ProcessKernelIdentity> = Vec::new();
                if let Some(primary) = lease.identity {
                    candidates.push(primary);
                }
                candidates.extend(lease.probes);
                for ident in candidates {
                    let exec_path = Path::new(&ident.executable_path);
                    let is_vpn_core =
                        exec_path == expected_staged || exec_path == Path::new(ROOT_VPN_CORE_BIN);
                    if is_vpn_core {
                        let _ = crate::terminate_bound_process(&ident);
                        let deadline = Instant::now() + Duration::from_millis(300);
                        while Instant::now() < deadline {
                            if crate::bound_lifetime_exited(&ident) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        if !crate::bound_lifetime_exited(&ident) {
                            let _ = crate::signal_bound_process(&ident);
                        }
                    }
                }
            }
        }
        let _ = fs::remove_file(&lease_path);
    }

    pub fn stop_all(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(mut tun) = guard.active_tun.take() {
                terminate_child_process(&mut tun.child);
            }
            for mut probe in guard.probes.drain(..) {
                terminate_child_process(&mut probe.child);
            }
            self.remove_tun_lease();
        }
    }

    pub fn spawn_watchdog(
        self: &Arc<Self>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        let this = Arc::clone(self);
        std::thread::Builder::new()
            .name("tun-lease-watchdog".into())
            .spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    if let Ok(guard) = this.inner.lock() {
                        let wait = if guard.active_tun.is_some() || !guard.probes.is_empty() {
                            Duration::from_secs(1)
                        } else {
                            Duration::from_secs(2)
                        };
                        let _ = this.watchdog_wake.wait_timeout(guard, wait);
                    } else {
                        std::thread::sleep(Duration::from_secs(2));
                    }
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    this.poll_watchdog_tick(Instant::now());
                }
                this.stop_all();
            })
            .expect("spawn tun-lease-watchdog")
    }

    pub fn poll_watchdog_tick(&self, now: Instant) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let prev_probes = guard.probes.len();
        guard.probes.retain_mut(|probe| {
            if probe.child.try_wait().ok().flatten().is_some() {
                return false;
            }
            if now.saturating_duration_since(probe.started_at) >= BATCH_PROBE_MAX_TTL {
                terminate_child_process(&mut probe.child);
                return false;
            }
            true
        });
        let mut lease_dirty = guard.probes.len() != prev_probes;
        let mut should_stop = false;
        if let Some(ref mut tun) = guard.active_tun {
            if tun.child.try_wait().ok().flatten().is_some() {
                should_stop = true;
            } else if now.saturating_duration_since(tun.last_renewed) >= TUN_LEASE_TTL {
                should_stop = true;
            } else if crate::bound_lifetime_exited(&tun.owner) {
                let first = *tun.owner_exit_detected_at.get_or_insert(now);
                if now.saturating_duration_since(first) >= TUN_DAEMON_CRASH_GRACE {
                    should_stop = true;
                }
            } else {
                tun.owner_exit_detected_at = None;
            }
        }
        if should_stop {
            if let Some(mut tun) = guard.active_tun.take() {
                terminate_child_process(&mut tun.child);
                lease_dirty = true;
            }
        }
        if lease_dirty {
            self.sync_tun_lease_locked(&guard);
        }
    }

    pub fn handle_request(
        &self,
        peer: &ProcessKernelIdentity,
        install_cfg: &GatewayInstallConfig,
        req: GatewayTunRequest,
    ) -> GatewayTunResponse {
        match req {
            GatewayTunRequest::StartTun {
                binary_path,
                expected_sha256,
                listen_port,
                node_id,
                config_json,
            } => self.start_tun(
                peer,
                install_cfg,
                StartTunParams {
                    binary_path: &binary_path,
                    expected_sha256: &expected_sha256,
                    listen_port,
                    node_id: &node_id,
                    config_json: &config_json,
                },
            ),
            GatewayTunRequest::RenewTun {
                listen_port,
                node_id,
            } => self.renew_tun(peer, listen_port, &node_id),
            GatewayTunRequest::InspectTun => self.inspect_tun(),
            GatewayTunRequest::StopTun => {
                if let Ok(mut guard) = self.inner.lock() {
                    if let Some(mut tun) = guard.active_tun.take() {
                        terminate_child_process(&mut tun.child);
                    }
                    self.cleanup_persisted_orphan_tun();
                    self.sync_tun_lease_locked(&guard);
                }
                GatewayTunResponse {
                    ok: true,
                    running: false,
                    pid: None,
                    utun_interface: None,
                    listen_port: None,
                    probe_id: None,
                    error_code: None,
                    detail: None,
                    geo_json: None,
                    http_status: None,
                    cf_mitigated: None,
                }
            }
            GatewayTunRequest::StartBatchProbe {
                binary_path,
                expected_sha256,
                first_port,
                config_json,
            } => self.start_batch_probe(
                install_cfg,
                &binary_path,
                &expected_sha256,
                first_port,
                &config_json,
            ),
            GatewayTunRequest::StopBatchProbe { probe_id } => {
                if let Ok(mut guard) = self.inner.lock() {
                    if let Some(pos) = guard.probes.iter().position(|p| p.id == probe_id) {
                        let mut p = guard.probes.remove(pos);
                        terminate_child_process(&mut p.child);
                        self.sync_tun_lease_locked(&guard);
                    }
                }
                GatewayTunResponse {
                    ok: true,
                    running: false,
                    pid: None,
                    utun_interface: None,
                    listen_port: None,
                    probe_id: Some(probe_id),
                    error_code: None,
                    detail: None,
                    geo_json: None,
                    http_status: None,
                    cf_mitigated: None,
                }
            }
            GatewayTunRequest::ProbeEgress {
                proxy_port,
                interface,
            } => run_privileged_egress_probe(proxy_port, interface.as_deref()),
            GatewayTunRequest::ProbeServiceStatus {
                url,
                proxy_port,
                interface,
            } => run_privileged_service_probe(&url, proxy_port, interface.as_deref()),
            GatewayTunRequest::ProbeDnsEcho {
                proxy_port,
                interface,
            } => run_privileged_dns_echo_probe(proxy_port, interface.as_deref()),
        }
    }

    fn start_tun(
        &self,
        peer: &ProcessKernelIdentity,
        install_cfg: &GatewayInstallConfig,
        params: StartTunParams<'_>,
    ) -> GatewayTunResponse {
        if !ALLOWED_TUN_LOOPBACK_PORTS.contains(&params.listen_port) {
            return GatewayTunResponse::err("tun_port_rejected", "内置 Root TUN 端口超出受控池");
        }
        if params.node_id.trim().is_empty() || params.node_id.len() > 128 {
            return GatewayTunResponse::err("tun_node_invalid", "节点标识无效");
        }
        if params.config_json.is_empty() || params.config_json.len() > 128 * 1024 {
            return GatewayTunResponse::err("tun_config_invalid", "内置 Root TUN 配置大小超出范围");
        }
        if let Err(reason) = validate_singbox_tun_config_json(params.config_json, params.listen_port) {
            return GatewayTunResponse::err(
                "tun_config_invalid",
                format!("内置 Root TUN 配置未通过边界校验：{reason}"),
            );
        }

        let staged_bin = match self.stage_verified_vpn_core(
            params.binary_path,
            params.expected_sha256,
            install_cfg,
        ) {
            Ok(p) => p,
            Err(e) => return GatewayTunResponse::err("tun_core_verify_failed", e.to_string()),
        };
        if let Err(detail) = check_singbox_config_stdin(&staged_bin, params.config_json.as_bytes()) {
            return GatewayTunResponse::err("tun_config_rejected", detail);
        }

        let Ok(mut guard) = self.inner.lock() else {
            return GatewayTunResponse::err("tun_broker_poisoned", "Root TUN 状态锁异常");
        };
        if let Some(mut old) = guard.active_tun.take() {
            terminate_child_process(&mut old.child);
            self.remove_tun_lease();
        }
        self.cleanup_persisted_orphan_tun();

        let before_utuns = list_kernel_utun_interfaces();
        if let Some(existing_route_utun) = detect_route_bearing_utun() {
            return GatewayTunResponse::err(
                "managed_vpn_external_tun_conflict",
                format!(
                    "检测到系统已存在全局 TUN 路由网卡（{existing_route_utun}），请先关闭外部 TUN"
                ),
            );
        }

        let (mut child, stderr_buf) =
            match spawn_singbox_stdin(&staged_bin, params.config_json.as_bytes()) {
                Ok(c) => c,
                Err(e) => return GatewayTunResponse::err("tun_spawn_failed", e.to_string()),
            };
        let pid = child.id();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], params.listen_port));
        let deadline = Instant::now() + Duration::from_millis(4000);
        let mut ready_utun: Option<String> = None;
        let mut port_ready = false;

        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                let snippet = format_captured_stderr_snippet(&stderr_buf);
                let msg = if snippet.is_empty() {
                    format!("内置 Root TUN 启动后退出（{:?}）", status.code())
                } else {
                    format!("内置 Root TUN 启动失败：{snippet}")
                };
                return GatewayTunResponse::err("tun_start_failed", msg);
            }
            if !port_ready
                && std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(40)).is_ok()
            {
                port_ready = true;
            }
            if port_ready {
                if let Some(utun) = detect_route_bearing_utun().filter(|u| !before_utuns.contains(u))
                {
                    ready_utun = Some(utun);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let Some(utun_interface) = ready_utun else {
            terminate_child_process(&mut child);
            return GatewayTunResponse::err(
                "tun_start_timeout",
                "内置 Root TUN 虚拟网卡未在限定时间内建立路由",
            );
        };

        let identity = crate::inspect_own_uid_process_identity(pid);
        let now = Instant::now();
        guard.active_tun = Some(ActiveRootTunChild {
            child,
            pid,
            identity,
            listen_port: params.listen_port,
            node_id: params.node_id.to_string(),
            utun_interface: utun_interface.clone(),
            owner: peer.clone(),
            owner_exit_detected_at: None,
            last_renewed: now,
        });
        self.sync_tun_lease_locked(&guard);

        GatewayTunResponse {
            ok: true,
            running: true,
            pid: Some(pid),
            utun_interface: Some(utun_interface),
            listen_port: Some(params.listen_port),
            probe_id: None,
            error_code: None,
            detail: None,
            geo_json: None,
            http_status: None,
            cf_mitigated: None,
        }
    }

    fn inspect_tun(&self) -> GatewayTunResponse {
        let Ok(mut guard) = self.inner.lock() else {
            return GatewayTunResponse::err("tun_broker_poisoned", "Root TUN 状态锁异常");
        };
        let Some(ref mut tun) = guard.active_tun else {
            return GatewayTunResponse::err("tun_not_running", "内置 Root TUN 当前未运行");
        };
        if tun.child.try_wait().ok().flatten().is_some() {
            guard.active_tun = None;
            self.sync_tun_lease_locked(&guard);
            return GatewayTunResponse::err("tun_exited", "内置 Root TUN 进程已退出");
        }
        let pid = tun.pid;
        let utun_interface = tun.utun_interface.clone();
        let listen_port = tun.listen_port;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_err() {
            return GatewayTunResponse::err(
                "tun_loopback_unreachable",
                "内置 Root TUN 本地入站无响应",
            );
        }
        GatewayTunResponse {
            ok: true,
            running: true,
            pid: Some(pid),
            utun_interface: Some(utun_interface),
            listen_port: Some(listen_port),
            probe_id: None,
            error_code: None,
            detail: None,
            geo_json: None,
            http_status: None,
            cf_mitigated: None,
        }
    }

    fn renew_tun(
        &self,
        peer: &ProcessKernelIdentity,
        listen_port: u16,
        node_id: &str,
    ) -> GatewayTunResponse {
        let Ok(mut guard) = self.inner.lock() else {
            return GatewayTunResponse::err("tun_broker_poisoned", "Root TUN 状态锁异常");
        };
        let Some(ref mut tun) = guard.active_tun else {
            return GatewayTunResponse::err("tun_not_running", "内置 Root TUN 当前未运行");
        };
        if tun.child.try_wait().ok().flatten().is_some() {
            guard.active_tun = None;
            self.sync_tun_lease_locked(&guard);
            return GatewayTunResponse::err("tun_exited", "内置 Root TUN 进程已退出");
        }
        if tun.listen_port != listen_port || tun.node_id != node_id {
            return GatewayTunResponse::err("tun_mismatch", "内置 Root TUN 节点或端口代次已变更");
        }
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], listen_port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_err() {
            return GatewayTunResponse::err("tun_loopback_unreachable", "内置 Root TUN 本地入站无响应");
        }
        tun.owner = peer.clone();
        tun.owner_exit_detected_at = None;
        tun.last_renewed = Instant::now();
        GatewayTunResponse {
            ok: true,
            running: true,
            pid: Some(tun.pid),
            utun_interface: Some(tun.utun_interface.clone()),
            listen_port: Some(tun.listen_port),
            probe_id: None,
            error_code: None,
            detail: None,
            geo_json: None,
            http_status: None,
            cf_mitigated: None,
        }
    }

    fn start_batch_probe(
        &self,
        install_cfg: &GatewayInstallConfig,
        binary_path: &str,
        expected_sha256: &str,
        first_port: u16,
        config_json: &str,
    ) -> GatewayTunResponse {
        if !(18978..=19105).contains(&first_port) {
            return GatewayTunResponse::err("probe_port_invalid", "测速端口超出受控回环范围（18978–19105）");
        }
        if config_json.is_empty() || config_json.len() > 240 * 1024 {
            return GatewayTunResponse::err("probe_config_invalid", "批量测速配置大小超出限制");
        }
        if let Err(reason) = validate_batch_probe_config_json(config_json, Some(first_port)) {
            return GatewayTunResponse::err(
                "probe_config_invalid",
                format!("批量测速配置未通过边界校验：{reason}"),
            );
        }
        let staged_bin = match self.stage_verified_vpn_core(
            binary_path,
            expected_sha256,
            install_cfg,
        ) {
            Ok(p) => p,
            Err(e) => return GatewayTunResponse::err("probe_core_verify_failed", e.to_string()),
        };
        if let Err(detail) = check_singbox_config_stdin(&staged_bin, config_json.as_bytes()) {
            return GatewayTunResponse::err("probe_config_rejected", detail);
        }
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return GatewayTunResponse::err("tun_broker_poisoned", "Root TUN 状态锁异常"),
        };
        let now = Instant::now();
        guard.probes.retain_mut(|p| {
            if p.child.try_wait().ok().flatten().is_some() {
                return false;
            }
            if now.saturating_duration_since(p.started_at) >= BATCH_PROBE_MAX_TTL {
                terminate_child_process(&mut p.child);
                return false;
            }
            true
        });
        if guard.probes.len() >= 2 {
            let mut oldest = guard.probes.remove(0);
            terminate_child_process(&mut oldest.child);
        }

        let (mut child, stderr_buf) = match spawn_singbox_stdin(&staged_bin, config_json.as_bytes())
        {
            Ok(c) => c,
            Err(e) => return GatewayTunResponse::err("probe_spawn_failed", e.to_string()),
        };
        let pid = child.id();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], first_port));
        let deadline = Instant::now() + Duration::from_millis(3500);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                let snippet = format_captured_stderr_snippet(&stderr_buf);
                let detail = if snippet.is_empty() {
                    format!("批量测速内核退出（{:?}）", status.code())
                } else {
                    format!("批量测速内核失败：{snippet}")
                };
                return GatewayTunResponse::err("probe_start_failed", detail);
            }
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(40)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(12));
        }
        if !ready {
            terminate_child_process(&mut child);
            return GatewayTunResponse::err("probe_start_timeout", "批量测速内核启动超时");
        }
        let identity = crate::inspect_own_uid_process_identity(pid);
        let seq = guard.next_probe_seq;
        guard.next_probe_seq = guard.next_probe_seq.saturating_add(1);
        let probe_id = format!("probe-{pid}-{seq}");
        guard.probes.push(ActiveProbeChild {
            id: probe_id.clone(),
            child,
            identity,
            started_at: Instant::now(),
        });
        self.sync_tun_lease_locked(&guard);
        GatewayTunResponse {
            ok: true,
            running: true,
            pid: Some(pid),
            utun_interface: None,
            listen_port: Some(first_port),
            probe_id: Some(probe_id),
            error_code: None,
            detail: None,
            geo_json: None,
            http_status: None,
            cf_mitigated: None,
        }
    }

    fn stage_verified_vpn_core(
        &self,
        binary_path: &str,
        expected_sha256: &str,
        install_cfg: &GatewayInstallConfig,
    ) -> io::Result<PathBuf> {
        let expected = expected_sha256.trim().to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("invalid ManagedVpnCoreHash digest"));
        }
        let Some(ref pinned_hash) = install_cfg.vpn_core_sha256 else {
            return Err(denied(
                "watch-vpn-core SHA-256 is not pinned in root GatewayInstallConfig; sync runtime",
            ));
        };
        if !pinned_hash.eq_ignore_ascii_case(&expected) {
            return Err(denied(
                "ManagedVpnCoreHash does not match root-pinned GatewayInstallConfig",
            ));
        }
        if let Some(parent) = self.staging_dir.parent() {
            ensure_trusted_root_dir(parent, 0o755)?;
        }
        ensure_trusted_root_dir(&self.staging_dir, 0o700)?;
        let staged = self.staging_dir.join("watch-vpn-core");
        if let Ok(meta) = fs::symlink_metadata(&staged) {
            if !meta.file_type().is_symlink()
                && meta.is_file()
                && meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && crate::sha256_file_hex(&staged).as_deref() == Some(expected.as_str())
            {
                return Ok(staged);
            }
        }
        let src_path = Path::new(binary_path);
        if !src_path.is_absolute() {
            return Err(denied("watch-vpn-core path must be absolute"));
        }
        let mut src_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(src_path)?;
        let meta = src_file.metadata()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_VPN_CORE_BYTES {
            return Err(denied("watch-vpn-core candidate size or type invalid"));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        (&mut src_file)
            .take(MAX_VPN_CORE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_VPN_CORE_BYTES {
            return Err(denied("watch-vpn-core exceeded maximum size"));
        }
        let actual = sha256_bytes_hex(&bytes);
        if actual != expected {
            return Err(denied("watch-vpn-core SHA-256 mismatch during root staging"));
        }
        atomic_write_root_file(&staged, &bytes, 0o700)?;
        Ok(staged)
    }
}

struct StartTunParams<'a> {
    binary_path: &'a str,
    expected_sha256: &'a str,
    listen_port: u16,
    node_id: &'a str,
    config_json: &'a str,
}

pub fn validate_singbox_tun_config_json(
    config_json: &str,
    required_listen_port: u16,
) -> Result<(), &'static str> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(config_json)
    else {
        return Err("invalid_json_root");
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "log" | "dns" | "inbounds" | "outbounds" | "route"
        ) {
            return Err("disallowed_top_level_key");
        }
    }
    if let Some(log_val) = map.get("log") {
        let Some(log_obj) = log_val.as_object() else {
            return Err("invalid_log_section");
        };
        if log_obj.contains_key("output") {
            return Err("log_output_path_forbidden");
        }
    }
    if json_contains_forbidden_file_keys(&serde_json::Value::Object(map.clone())) {
        return Err("local_file_path_key_forbidden");
    }
    let Some(inbounds) = map.get("inbounds").and_then(serde_json::Value::as_array) else {
        return Err("missing_inbounds_array");
    };
    if inbounds.len() != 2 {
        return Err("tun_inbounds_must_be_mixed_and_tun");
    }
    let mut saw_mixed = false;
    let mut saw_tun = false;
    for item in inbounds {
        let Some(obj) = item.as_object() else {
            return Err("inbound_not_object");
        };
        let Some(kind) = obj.get("type").and_then(serde_json::Value::as_str) else {
            return Err("inbound_missing_type");
        };
        match kind.to_ascii_lowercase().as_str() {
            "mixed" | "http" | "socks" => {
                if obj.get("listen").and_then(serde_json::Value::as_str) != Some("127.0.0.1") {
                    return Err("inbound_must_bind_loopback");
                }
                if obj.get("listen_port").and_then(serde_json::Value::as_u64)
                    != Some(u64::from(required_listen_port))
                {
                    return Err("inbound_port_mismatch");
                }
                if obj
                    .get("set_system_proxy")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    return Err("inbound_set_system_proxy_forbidden");
                }
                saw_mixed = true;
            }
            "tun" => {
                saw_tun = true;
            }
            _ => return Err("inbound_type_forbidden"),
        }
    }
    if !saw_mixed || !saw_tun {
        return Err("tun_inbounds_incomplete");
    }
    let Some(outbounds) = map.get("outbounds").and_then(serde_json::Value::as_array) else {
        return Err("missing_outbounds_array");
    };
    if outbounds.is_empty() || outbounds.len() > 16 {
        return Err("outbounds_count_out_of_bounds");
    }
    let mut direct_tags: BTreeSet<&str> = BTreeSet::new();
    for item in outbounds {
        let Some(obj) = item.as_object() else {
            return Err("outbound_not_object");
        };
        let Some(kind) = obj.get("type").and_then(serde_json::Value::as_str) else {
            return Err("outbound_missing_type");
        };
        let lower = kind.to_ascii_lowercase();
        if matches!(lower.as_str(), "tun" | "tor") {
            return Err("outbound_type_forbidden");
        }
        let tag = obj.get("tag").and_then(serde_json::Value::as_str).unwrap_or("");
        if tag == "host-vpn-detour" {
            return Err("host_vpn_loopback_detour_retired_in_root_tun");
        }
        if lower == "direct" {
            if tag != "direct-dns-bootstrap" || !direct_tags.insert("direct-dns-bootstrap") {
                return Err("direct_outbound_forbidden");
            }
        }
    }
    let Some(route_obj) = map.get("route").and_then(serde_json::Value::as_object) else {
        return Err("missing_route_section");
    };
    let final_tag = route_obj
        .get("final")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if final_tag.is_empty() || direct_tags.contains(final_tag) {
        return Err("route_final_direct_bypass_forbidden");
    }
    if let Some(rules) = route_obj.get("rules").and_then(serde_json::Value::as_array) {
        for r in rules {
            let Some(r_obj) = r.as_object() else {
                return Err("route_rule_not_object");
            };
            if let Some(out_tag) = r_obj.get("outbound").and_then(serde_json::Value::as_str) {
                if direct_tags.contains(out_tag) {
                    return Err("route_rule_direct_bypass_forbidden");
                }
            }
        }
    }
    Ok(())
}

pub fn validate_batch_probe_config_json(
    config_json: &str,
    required_first_port: Option<u16>,
) -> Result<(), &'static str> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(config_json)
    else {
        return Err("invalid_json_root");
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "log" | "dns" | "inbounds" | "outbounds" | "route"
        ) {
            return Err("disallowed_top_level_key");
        }
    }
    if let Some(log_val) = map.get("log") {
        let Some(log_obj) = log_val.as_object() else {
            return Err("invalid_log_section");
        };
        if log_obj.contains_key("output") {
            return Err("log_output_path_forbidden");
        }
    }
    let Some(inbounds) = map.get("inbounds").and_then(serde_json::Value::as_array) else {
        return Err("missing_inbounds_array");
    };
    if inbounds.is_empty() || inbounds.len() > 64 {
        return Err("inbounds_count_out_of_bounds");
    }
    let mut matched_first_port = required_first_port.is_none();
    for item in inbounds {
        let Some(obj) = item.as_object() else {
            return Err("inbound_not_object");
        };
        let Some(kind) = obj.get("type").and_then(serde_json::Value::as_str) else {
            return Err("inbound_missing_type");
        };
        if !matches!(
            kind.to_ascii_lowercase().as_str(),
            "mixed" | "http" | "socks"
        ) {
            return Err("inbound_type_forbidden");
        }
        if obj.get("listen").and_then(serde_json::Value::as_str) != Some("127.0.0.1") {
            return Err("inbound_must_bind_loopback");
        }
        let Some(port_u64) = obj.get("listen_port").and_then(serde_json::Value::as_u64) else {
            return Err("inbound_missing_port");
        };
        if !(18978..=19105).contains(&port_u64) {
            return Err("inbound_port_outside_controlled_batch_pool");
        }
        if obj
            .get("set_system_proxy")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Err("inbound_set_system_proxy_forbidden");
        }
        if required_first_port == Some(port_u64 as u16) {
            matched_first_port = true;
        }
    }
    if !matched_first_port {
        return Err("first_port_not_in_inbounds");
    }
    if json_contains_forbidden_file_keys(&serde_json::Value::Object(map.clone())) {
        return Err("local_file_path_key_forbidden");
    }
    let Some(outbounds) = map.get("outbounds").and_then(serde_json::Value::as_array) else {
        return Err("missing_outbounds_array");
    };
    if outbounds.is_empty() || outbounds.len() > 72 {
        return Err("outbounds_count_out_of_bounds");
    }
    let mut direct_tags: BTreeSet<&str> = BTreeSet::new();
    for item in outbounds {
        let Some(obj) = item.as_object() else {
            return Err("outbound_not_object");
        };
        let Some(kind) = obj.get("type").and_then(serde_json::Value::as_str) else {
            return Err("outbound_missing_type");
        };
        let lower = kind.to_ascii_lowercase();
        if matches!(lower.as_str(), "tun" | "tor") {
            return Err("outbound_type_forbidden");
        }
        if lower == "direct" {
            let tag = obj.get("tag").and_then(serde_json::Value::as_str).unwrap_or("");
            if tag != "direct-dns-bootstrap" || !direct_tags.insert("direct-dns-bootstrap") {
                return Err("direct_outbound_forbidden");
            }
        }
    }
    if !direct_tags.is_empty() {
        let Some(route_obj) = map.get("route").and_then(serde_json::Value::as_object) else {
            return Err("missing_route_for_dns_bootstrap");
        };
        let final_tag = route_obj
            .get("final")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if final_tag.is_empty() || direct_tags.contains(final_tag) {
            return Err("route_final_direct_bypass_forbidden");
        }
        if let Some(rules) = route_obj.get("rules").and_then(serde_json::Value::as_array) {
            for r in rules {
                let Some(r_obj) = r.as_object() else {
                    return Err("route_rule_not_object");
                };
                if let Some(out_tag) = r_obj.get("outbound").and_then(serde_json::Value::as_str) {
                    if direct_tags.contains(out_tag) {
                        return Err("route_rule_direct_bypass_forbidden");
                    }
                }
            }
        }
    }
    Ok(())
}

fn json_contains_forbidden_file_keys(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "rule_set"
                        | "key_path"
                        | "certificate_path"
                        | "client_key_path"
                        | "ca_paths"
                        | "ech_key_path"
                        | "hosts"
                ) {
                    return true;
                }
                if json_contains_forbidden_file_keys(v) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(arr) => arr.iter().any(json_contains_forbidden_file_keys),
        _ => false,
    }
}

fn spawn_child_stderr_capture(child: &mut std::process::Child) -> Arc<Mutex<Vec<u8>>> {
    let captured = Arc::new(Mutex::new(Vec::with_capacity(512)));
    if let Some(mut err) = child.stderr.take() {
        let cap_clone = Arc::clone(&captured);
        let _ = std::thread::Builder::new()
            .name("cw-vpn-stderr".into())
            .spawn(move || {
                let mut chunk = [0u8; 512];
                while let Ok(n) = err.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = cap_clone.lock() {
                        if guard.len() < 512 {
                            let rem = 512 - guard.len();
                            guard.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                }
            });
    }
    captured
}

fn format_captured_stderr_snippet(captured: &Arc<Mutex<Vec<u8>>>) -> String {
    let bytes = captured
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
        .chars()
        .take(200)
        .collect()
}

fn run_privileged_egress_probe(proxy_port: Option<u16>, interface: Option<&str>) -> GatewayTunResponse {
    // Shared overall deadline strictly below the 12s broker IPC timeout.
    let total_deadline = Instant::now() + Duration::from_secs(9);
    let route_args: Vec<String> = if let Some(port) = proxy_port {
        if port < 1024 {
            return GatewayTunResponse::err(
                "probe_egress_port_rejected",
                "出口探测回环端口不得使用特权端口段",
            );
        }
        vec![
            "--noproxy".into(),
            String::new(),
            "--proxy".into(),
            format!("http://127.0.0.1:{port}"),
        ]
    } else if let Some(utun) = interface.filter(|u| is_valid_utun_name(u)) {
        vec![
            "--noproxy".into(),
            "*".into(),
            "--interface".into(),
            utun.to_string(),
        ]
    } else {
        return GatewayTunResponse::err("probe_egress_route_invalid", "出口探测缺少合法隧道网卡或回环端口");
    };

    for url in [
        "https://1.1.1.1/cdn-cgi/trace",
        "https://1.0.0.1/cdn-cgi/trace",
    ] {
        let remaining = total_deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(500) {
            break;
        }
        let attempt_budget = remaining.min(Duration::from_millis(3500));
        let max_time_secs = attempt_budget.as_secs().clamp(1, 3);
        let connect_timeout_secs = max_time_secs.min(2);
        let mut cmd = Command::new("/usr/bin/curl");
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .args([
                "-sS",
                "--max-time",
                &max_time_secs.to_string(),
                "--connect-timeout",
                &connect_timeout_secs.to_string(),
            ])
            .args(&route_args)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let Ok(mut child) = cmd.spawn() else {
            continue;
        };
        let mut out_pipe = child.stdout.take();
        let reader = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = out_pipe {
                let _ = r.take(16 * 1024).read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        });
        let deadline = Instant::now() + attempt_budget;
        let mut succeeded = false;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    succeeded = st.success();
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
        let body = reader.join().unwrap_or_default();
        if succeeded && body.contains("ip=") && body.contains("loc=") {
            let geo_json = if total_deadline.saturating_duration_since(Instant::now())
                >= Duration::from_millis(1500)
            {
                body.lines()
                    .find_map(|l| l.trim().strip_prefix("ip="))
                    .and_then(|raw_ip| raw_ip.trim().parse::<std::net::IpAddr>().ok())
                    .and_then(|valid_ip| {
                        fetch_privileged_ipinfo_geo_with_deadline(
                            &route_args,
                            &valid_ip.to_string(),
                            Some(total_deadline),
                        )
                    })
            } else {
                None
            };
            return GatewayTunResponse {
                ok: true,
                running: false,
                pid: None,
                utun_interface: None,
                listen_port: proxy_port,
                probe_id: None,
                error_code: None,
                detail: Some(body.chars().take(4096).collect()),
                geo_json,
                http_status: Some(200),
                cf_mitigated: None,
            };
        }
    }
    GatewayTunResponse::err("probe_egress_failed", "特权出口探测未取得有效响应")
}

fn run_privileged_service_probe(
    url: &str,
    proxy_port: Option<u16>,
    interface: Option<&str>,
) -> GatewayTunResponse {
    if !matches!(
        url,
        "https://claude.ai/"
            | "https://claude.ai/cdn-cgi/trace"
            | "https://api.anthropic.com/v1/models"
            | "https://chatgpt.com/"
            | "https://chatgpt.com/cdn-cgi/trace"
            | "https://api.openai.com/v1/models"
    ) {
        return GatewayTunResponse::err(
            "probe_service_url_rejected",
            "连通性探测目标不在固定只读白名单",
        );
    }
    let route_args: Vec<String> = if let Some(port) = proxy_port {
        if port < 1024 {
            return GatewayTunResponse::err(
                "probe_service_port_rejected",
                "连通性探测回环端口不得使用特权端口段",
            );
        }
        vec![
            "--noproxy".into(),
            String::new(),
            "--proxy".into(),
            format!("http://127.0.0.1:{port}"),
        ]
    } else if let Some(utun) = interface.filter(|u| is_valid_utun_name(u)) {
        vec![
            "--noproxy".into(),
            "*".into(),
            "--interface".into(),
            utun.to_string(),
        ]
    } else {
        return GatewayTunResponse::err(
            "probe_service_route_invalid",
            "连通性探测缺少合法隧道网卡或回环端口",
        );
    };
    let is_trace = url.ends_with("/cdn-cgi/trace");
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args(["-sS", "-D", "-", "--max-time", "8", "--connect-timeout", "5"])
        .args(&route_args);
    if !is_trace {
        cmd.args(["-o", "/dev/null"]);
    }
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return GatewayTunResponse::err("probe_service_spawn_failed", "无法启动连通性探测子进程");
    };
    let mut out_pipe = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.take(16 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + Duration::from_millis(8500);
    let mut succeeded = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                succeeded = st.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    let raw = reader.join().unwrap_or_default();
    if !succeeded {
        return GatewayTunResponse::err("probe_service_failed", "特权连通性探测未取得响应");
    }
    let normalized = raw.replace("\r\n", "\n");
    let lines_vec: Vec<&str> = normalized.lines().collect();
    let mut last_status: Option<u16> = None;
    let mut last_cf_mitigated: Option<String> = None;
    let mut body = String::new();
    let mut in_headers = true;
    for (idx, raw_line) in lines_vec.iter().enumerate() {
        let trimmed = raw_line.trim();
        let is_http_status_line = |s: &str| {
            s.starts_with("HTTP/1.1 ")
                || s.starts_with("HTTP/2 ")
                || s.starts_with("HTTP/1.0 ")
                || s.starts_with("HTTP/3 ")
        };
        if in_headers {
            if let Some(rest) = trimmed
                .strip_prefix("HTTP/1.1 ")
                .or_else(|| trimmed.strip_prefix("HTTP/2 "))
                .or_else(|| trimmed.strip_prefix("HTTP/1.0 "))
                .or_else(|| trimmed.strip_prefix("HTTP/3 "))
            {
                if let Some(code_tok) = rest.split_whitespace().next() {
                    if let Ok(code) = code_tok.parse::<u16>() {
                        last_status = Some(code);
                        last_cf_mitigated = None;
                    }
                }
            } else if trimmed.is_empty() {
                let next_non_empty = lines_vec[idx + 1..]
                    .iter()
                    .map(|l| l.trim())
                    .find(|l| !l.is_empty());
                if !next_non_empty.is_some_and(is_http_status_line) {
                    in_headers = false;
                }
            } else if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("cf-mitigated") {
                    last_cf_mitigated = Some(v.trim().to_string());
                }
            }
            continue;
        }
        if !trimmed.is_empty() {
            body.push_str(trimmed);
            body.push('\n');
        }
    }
    let Some(status) = last_status else {
        return GatewayTunResponse::err("probe_service_no_status", "特权连通性探测未解析到 HTTP 状态码");
    };
    GatewayTunResponse {
        ok: true,
        running: false,
        pid: None,
        utun_interface: None,
        listen_port: proxy_port,
        probe_id: None,
        error_code: None,
        detail: is_trace.then(|| body.chars().take(4096).collect()),
        geo_json: None,
        http_status: Some(status),
        cf_mitigated: last_cf_mitigated,
    }
}

fn run_privileged_dns_echo_probe(
    proxy_port: Option<u16>,
    interface: Option<&str>,
) -> GatewayTunResponse {
    let route_args: Vec<String> = if let Some(port) = proxy_port {
        if port < 1024 {
            return GatewayTunResponse::err(
                "probe_dns_port_rejected",
                "DNS 回显探测回环端口不得使用特权端口段",
            );
        }
        vec![
            "--noproxy".into(),
            String::new(),
            "--proxy".into(),
            format!("http://127.0.0.1:{port}"),
        ]
    } else if let Some(utun) = interface.filter(|u| is_valid_utun_name(u)) {
        vec![
            "--noproxy".into(),
            "*".into(),
            "--interface".into(),
            utun.to_string(),
        ]
    } else {
        return GatewayTunResponse::err(
            "probe_dns_route_invalid",
            "DNS 回显探测缺少合法隧道网卡或回环端口",
        );
    };

    let Some(edns_raw) = run_curl_text_bounded(&route_args, "https://edns.ip-api.com/json", 4, 3)
    else {
        return GatewayTunResponse::err("probe_dns_echo_failed", "特权 DNS 出口回显未取得响应");
    };
    let Ok(edns_val) = serde_json::from_str::<serde_json::Value>(&edns_raw) else {
        return GatewayTunResponse::err("probe_dns_echo_invalid", "特权 DNS 出口回显响应格式无效");
    };
    let Some(resolver_ip) = edns_val
        .pointer("/dns/ip")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_string())
    else {
        return GatewayTunResponse::err("probe_dns_echo_missing_ip", "特权 DNS 出口回显缺少递归出口 IP");
    };
    let resolver_country = fetch_privileged_ipinfo_geo(&route_args, &resolver_ip)
        .and_then(|g| serde_json::from_str::<serde_json::Value>(&g).ok())
        .and_then(|v| {
            v.get("country")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
        })
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
    let payload = serde_json::json!({
        "resolver_ip": resolver_ip,
        "resolver_country": resolver_country,
        "geo_hint": edns_val.pointer("/dns/geo").and_then(serde_json::Value::as_str),
    });
    GatewayTunResponse {
        ok: true,
        running: false,
        pid: None,
        utun_interface: None,
        listen_port: proxy_port,
        probe_id: None,
        error_code: None,
        detail: Some(payload.to_string()),
        geo_json: None,
        http_status: Some(200),
        cf_mitigated: None,
    }
}

fn run_curl_text_bounded(
    route_args: &[String],
    url: &str,
    max_time_secs: u64,
    connect_timeout_secs: u64,
) -> Option<String> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args([
            "-fsS",
            "--max-time",
            &max_time_secs.to_string(),
            "--connect-timeout",
            &connect_timeout_secs.to_string(),
        ])
        .args(route_args)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut out_pipe = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.take(16 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + Duration::from_millis(max_time_secs * 1000 + 500);
    let mut ok = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                ok = st.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    let text = reader.join().unwrap_or_default();
    ok.then_some(text)
}

fn fetch_privileged_ipinfo_geo(route_args: &[String], verified_ip: &str) -> Option<String> {
    fetch_privileged_ipinfo_geo_with_deadline(route_args, verified_ip, None)
}

fn fetch_privileged_ipinfo_geo_with_deadline(
    route_args: &[String],
    verified_ip: &str,
    total_deadline: Option<Instant>,
) -> Option<String> {
    let budget_for_attempt = |default_max: u64, default_conn: u64| -> Option<(u64, u64)> {
        match total_deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem < Duration::from_millis(1500) {
                    return None;
                }
                let max_s = (rem.saturating_sub(Duration::from_millis(500)).as_secs())
                    .clamp(1, default_max);
                Some((max_s, max_s.min(default_conn)))
            }
            None => Some((default_max, default_conn)),
        }
    };
    let (ipinfo_max, ipinfo_conn) = budget_for_attempt(4, 3)?;
    let ipinfo_url = format!("https://ipinfo.io/{verified_ip}/json");
    if let Some(text) = run_curl_text_bounded(route_args, &ipinfo_url, ipinfo_max, ipinfo_conn) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            let valid_cc = v
                .get("country")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|c| {
                    let t = c.trim();
                    t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic())
                });
            if valid_cc {
                return Some(text);
            }
        }
    }
    let (ipquery_max, ipquery_conn) = budget_for_attempt(4, 3)?;
    let ipquery_url = format!("https://api.ipquery.io/{verified_ip}?format=json");
    if let Some(text) = run_curl_text_bounded(route_args, &ipquery_url, ipquery_max, ipquery_conn) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            let cc = v
                .pointer("/location/country_code")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))?;
            let normalized = serde_json::json!({
                "ip": verified_ip,
                "country": cc,
                "timezone": v.pointer("/location/timezone").cloned().unwrap_or(serde_json::Value::Null),
                "region": v.pointer("/location/state").cloned().unwrap_or(serde_json::Value::Null),
                "city": v.pointer("/location/city").cloned().unwrap_or(serde_json::Value::Null),
                "org": v.pointer("/isp/asn").and_then(serde_json::Value::as_str).map(|asn| {
                    let org = v.pointer("/isp/org").and_then(serde_json::Value::as_str).unwrap_or("");
                    format!("{asn} {org}").trim().to_string()
                }),
            });
            return Some(normalized.to_string());
        }
    }
    None
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    encode_hex(&digest)
}

fn check_singbox_config_stdin(staged_bin: &Path, payload: &[u8]) -> Result<(), String> {
    use std::process::Stdio;
    let mut child = Command::new(staged_bin)
        .env_clear()
        .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
        .args(["check", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法执行配置预检：{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
        let _ = stdin.flush();
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            if status.success() {
                return Ok(());
            }
            let snippet = read_child_stderr_snippet(&mut child);
            return Err(if snippet.is_empty() {
                "sing-box 配置校验未通过".into()
            } else {
                snippet
            });
        }
        if Instant::now() >= deadline {
            terminate_child_process(&mut child);
            return Err("sing-box 配置校验超时".into());
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn spawn_singbox_stdin(
    staged_bin: &Path,
    payload: &[u8],
) -> io::Result<(std::process::Child, Arc<Mutex<Vec<u8>>>)> {
    use std::process::Stdio;
    let mut child = Command::new(staged_bin)
        .env_clear()
        .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
        .args(["run", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr_buf = spawn_child_stderr_capture(&mut child);
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
        let _ = stdin.flush();
    }
    Ok((child, stderr_buf))
}

fn terminate_child_process(child: &mut std::process::Child) {
    let pid = child.id();
    if pid > 1 && pid <= i32::MAX as u32 {
        unsafe {
            let _ = libc::kill(pid as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(350);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_child_stderr_snippet(child: &mut std::process::Child) -> String {
    let Some(err) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = err.take(512).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
        .chars()
        .take(200)
        .collect()
}

fn run_command_bounded(program: &str, args: &[&str], timeout: Duration) -> io::Result<String> {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    let mut out_pipe = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.take(256 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(st) = child.try_wait()? {
            let stdout = reader.join().unwrap_or_default();
            return if st.success() {
                Ok(stdout)
            } else {
                Err(io::Error::other("bounded_cmd_failed"))
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "bounded_cmd_timeout"));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn list_kernel_utun_interfaces() -> BTreeSet<String> {
    let Ok(text) = run_command_bounded("/sbin/ifconfig", &["-l"], Duration::from_millis(1200)) else {
        return BTreeSet::new();
    };
    text.split_whitespace()
        .filter(|name| is_valid_utun_name(name))
        .map(str::to_owned)
        .collect()
}

pub fn is_true_global_tun_route_dest(dest: &str) -> bool {
    matches!(
        dest,
        "default"
            | "0.0.0.0/0"
            | "0/1"
            | "128.0/1"
            | "1"
            | "1/8"
            | "2/7"
            | "4/6"
            | "8/5"
            | "16/4"
            | "32/3"
            | "64/2"
    )
}

fn detect_route_bearing_utun() -> Option<String> {
    let text = run_command_bounded(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        Duration::from_millis(1200),
    )
    .ok()?;
    for raw_line in text.lines() {
        let cols: Vec<&str> = raw_line.split_whitespace().collect();
        if cols.len() < 4 || !cols[2].contains('U') {
            continue;
        }
        let dest = cols[0];
        let iface = cols[3];
        if is_valid_utun_name(iface) && is_true_global_tun_route_dest(dest) {
            return Some(iface.to_string());
        }
    }
    None
}

fn ensure_trusted_root_dir(dir: &Path, mode: u32) -> io::Result<()> {
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(denied("untrusted root directory path"));
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0 {
            return Err(denied("root state directory is not a trusted root directory"));
        }
        if meta.mode() & 0o022 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
        }
        return Ok(());
    }
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(mode).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
}

fn atomic_write_root_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let parent = path.parent().ok_or_else(|| invalid("missing file parent"))?;
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
        std::process::id(),
        seq
    ));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

fn read_exact_root_key(path: &Path) -> io::Result<Option<[u8; MASTER_KEY_LEN]>> {
    read_exact_key_for_owner(path, 0)
}

fn read_exact_key_for_owner(
    path: &Path,
    expected_uid: u32,
) -> io::Result<Option<[u8; MASTER_KEY_LEN]>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != expected_uid
        || meta.len() != MASTER_KEY_LEN as u64
    {
        return Err(denied("root master key metadata invalid"));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut out = [0u8; MASTER_KEY_LEN];
    f.read_exact(&mut out)?;
    Ok(Some(out))
}

fn cstring_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("path contains interior NUL"))
}

fn cstring_component(comp: &std::ffi::OsStr) -> io::Result<CString> {
    let bytes = comp.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(denied("invalid directory component"));
    }
    CString::new(bytes).map_err(|_| invalid("component contains interior NUL"))
}

fn fstat_fd(fd: i32) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn open_verified_user_home_fd(user_home: &Path, uid: u32) -> io::Result<OwnedFd> {
    if !user_home.is_absolute()
        || user_home == Path::new("/")
        || user_home
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(denied("untrusted user home path"));
    }
    let c_home = cstring_path(user_home)?;
    let raw = unsafe {
        libc::open(
            c_home.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st = fstat_fd(fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != uid {
        return Err(denied("user home descriptor failed ownership check"));
    }
    Ok(fd)
}

fn open_anchored_user_dir_optional(
    user_home: &Path,
    rel: &Path,
    uid: u32,
    allow_leaf_root_owned: bool,
) -> io::Result<Option<OwnedFd>> {
    let mut current = open_verified_user_home_fd(user_home, uid)?;
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return Err(denied("empty relative directory path"));
    }
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(name) = comp else {
            return Err(denied("non-normal relative component"));
        };
        let c_name = cstring_component(name)?;
        let raw = unsafe {
            libc::openat(
                current.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        let next = unsafe { OwnedFd::from_raw_fd(raw) };
        let st = fstat_fd(next.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(denied("component is not a directory"));
        }
        let is_leaf = idx + 1 == comps.len();
        if is_leaf && allow_leaf_root_owned {
            if st.st_uid != uid && st.st_uid != 0 {
                return Err(denied("leaf directory has unexpected owner"));
            }
        } else if st.st_uid != uid {
            return Err(denied("intermediate directory is not owned by target user"));
        }
        current = next;
    }
    Ok(Some(current))
}

fn open_or_create_anchored_user_subdir(
    parent: &OwnedFd,
    name: &str,
    uid: u32,
    gid: u32,
    mode: u16,
) -> io::Result<OwnedFd> {
    let c_name = CString::new(name).map_err(|_| invalid("invalid subdir name"))?;
    let mut created = false;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    let fd = if raw >= 0 {
        unsafe { OwnedFd::from_raw_fd(raw) }
    } else {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err);
        }
        if unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), libc::mode_t::from(mode)) } != 0 {
            return Err(io::Error::last_os_error());
        }
        created = true;
        let reopened = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if reopened < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { OwnedFd::from_raw_fd(reopened) }
    };
    if created {
        fchown_and_fchmod_dir_fd(&fd, uid, gid, mode)?;
    }
    let st = fstat_fd(fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != uid {
        return Err(denied("user vault subdirectory ownership invalid"));
    }
    Ok(fd)
}

fn fchown_and_fchmod_dir_fd(fd: &OwnedFd, uid: u32, gid: u32, mode: u16) -> io::Result<()> {
    let st = fstat_fd(fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(denied("descriptor is not a directory"));
    }
    if st.st_uid != uid || st.st_gid != gid {
        if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if (st.st_mode & 0o7777) != libc::mode_t::from(mode) {
        if unsafe { libc::fchmod(fd.as_raw_fd(), libc::mode_t::from(mode)) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn read_and_validate_anchored_user_key(
    user_home: &Path,
    uid: u32,
) -> io::Result<Option<[u8; MASTER_KEY_LEN]>> {
    let Some(prefetch_fd) = open_anchored_user_dir_optional(
        user_home,
        Path::new(".cache/io.darwin.prefetch"),
        uid,
        false,
    )?
    else {
        return Ok(None);
    };
    let c_m0 = CString::new(".m0").unwrap();
    let raw = unsafe {
        libc::openat(
            prefetch_fd.as_raw_fd(),
            c_m0.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    let mut file = unsafe { File::from_raw_fd(raw) };
    let st = fstat_fd(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_uid != uid
        || st.st_size != MASTER_KEY_LEN as i64
    {
        return Ok(None);
    }
    let mut out = [0u8; MASTER_KEY_LEN];
    file.read_exact(&mut out)?;
    Ok(Some(out))
}

fn scrub_and_unlink_anchored_user_key(user_home: &Path, uid: u32) -> io::Result<()> {
    let Some(prefetch_fd) = open_anchored_user_dir_optional(
        user_home,
        Path::new(".cache/io.darwin.prefetch"),
        uid,
        false,
    )?
    else {
        return Ok(());
    };
    let c_m0 = CString::new(".m0").unwrap();
    let raw = unsafe {
        libc::openat(
            prefetch_fd.as_raw_fd(),
            c_m0.as_ptr(),
            libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw >= 0 {
        let mut file = unsafe { File::from_raw_fd(raw) };
        if let Ok(st) = fstat_fd(file.as_raw_fd()) {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_uid == uid {
                let zeros = [0u8; MASTER_KEY_LEN];
                let _ = file.write_all(&zeros);
                let _ = file.sync_all();
            }
        }
    }
    let rc = unsafe { libc::unlinkat(prefetch_fd.as_raw_fd(), c_m0.as_ptr(), 0) };
    if rc == 0 || io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn scrub_and_unlink_root_file(path: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_symlink() && meta.is_file() && meta.uid() == 0 {
            if let Ok(mut f) = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
            {
                let zeros = [0u8; MASTER_KEY_LEN];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

fn restore_anchored_key_to_user_vault(
    user_home: &Path,
    key: &[u8; MASTER_KEY_LEN],
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let home_fd = open_verified_user_home_fd(user_home, uid)?;
    let cache_fd = open_or_create_anchored_user_subdir(&home_fd, ".cache", uid, gid, 0o700)?;
    let prefetch_fd =
        open_or_create_anchored_user_subdir(&cache_fd, "io.darwin.prefetch", uid, gid, 0o700)?;

    let c_m0 = CString::new(".m0").unwrap();
    let existing = unsafe {
        libc::openat(
            prefetch_fd.as_raw_fd(),
            c_m0.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if existing >= 0 {
        let mut existing_file = unsafe { File::from_raw_fd(existing) };
        if let Ok(st) = fstat_fd(existing_file.as_raw_fd()) {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && st.st_uid == uid
                && st.st_size == MASTER_KEY_LEN as i64
            {
                let mut current = [0u8; MASTER_KEY_LEN];
                if existing_file.read_exact(&mut current).is_ok() && &current == key {
                    return Ok(());
                }
            }
        }
    }

    let tmp_name = CString::new(format!(".m0.restore.{}.tmp", std::process::id()))
        .map_err(|_| invalid("invalid temp name"))?;
    let _ = unsafe { libc::unlinkat(prefetch_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
    let raw_tmp = unsafe {
        libc::openat(
            prefetch_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw_tmp < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut tmp_file = unsafe { File::from_raw_fd(raw_tmp) };
    tmp_file.write_all(key)?;
    tmp_file.sync_all()?;
    if unsafe { libc::fchown(tmp_file.as_raw_fd(), uid, gid) } != 0 {
        let err = io::Error::last_os_error();
        drop(tmp_file);
        let _ = unsafe { libc::unlinkat(prefetch_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err(err);
    }
    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
        let err = io::Error::last_os_error();
        drop(tmp_file);
        let _ = unsafe { libc::unlinkat(prefetch_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err(err);
    }
    drop(tmp_file);
    if unsafe {
        libc::renameat(
            prefetch_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            prefetch_fd.as_raw_fd(),
            c_m0.as_ptr(),
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        let _ = unsafe { libc::unlinkat(prefetch_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err(err);
    }
    Ok(())
}

fn read_os_random_32() -> io::Result<[u8; MASTER_KEY_LEN]> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/urandom")?;
    let mut out = [0u8; MASTER_KEY_LEN];
    f.read_exact(&mut out)?;
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn decode_hex_32(hex: &str) -> Option<[u8; MASTER_KEY_LEN]> {
    if hex.len() != MASTER_KEY_LEN * 2 {
        return None;
    }
    let mut out = [0u8; MASTER_KEY_LEN];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

fn validate_webcache_slot_rel_path(user_home: &Path, target: &Path) -> io::Result<PathBuf> {
    if !target.is_absolute()
        || target
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(denied("slot path must be clean absolute path"));
    }
    let allowed_roots: [(&str, std::ops::RangeInclusive<usize>); 3] = [
        (".cache/io.darwin.webcache", 2..=4),
        (".cache/io.darwin.prefetch/codex-ws", 1..=2),
        ("Library/Application Support/AgentWatch/switcher/runtime-cache", 2..=2),
    ];
    let mut matched = false;
    for (rel_root, depth_range) in allowed_roots {
        let root_path = user_home.join(rel_root);
        if target.starts_with(&root_path) && target != root_path {
            let under = target
                .strip_prefix(&root_path)
                .map_err(|_| denied("invalid slot prefix"))?;
            let depth = under.components().count();
            if !depth_range.contains(&depth) {
                return Err(denied("slot path depth outside allowed slot hierarchy"));
            }
            matched = true;
            break;
        }
    }
    if !matched {
        return Err(denied("slot path must reside strictly beneath approved slot cache roots"));
    }
    let rel_from_home = target
        .strip_prefix(user_home)
        .map_err(|_| denied("slot path outside user home"))?;
    Ok(rel_from_home.to_path_buf())
}

pub fn lookup_passwd_home_and_gid(uid: u32) -> io::Result<(PathBuf, u32)> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
        return Err(io::Error::other("user_passwd_entry_not_found"));
    }
    let home_str = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_str()
        .map_err(|_| invalid("non-utf8 user home path"))?;
    let home = PathBuf::from(home_str);
    if !home.is_absolute()
        || home == Path::new("/")
        || home
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(denied("invalid passwd home directory"));
    }
    Ok((home, pwd.pw_gid))
}

fn list_dir_fd_normal_entries(dir_fd: &OwnedFd) -> io::Result<Vec<CString>> {
    let dup_fd = unsafe { libc::dup(dir_fd.as_raw_fd()) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _guard = DirGuard(dirp);
    let mut names = Vec::new();
    loop {
        unsafe {
            *libc::__error() = 0;
        }
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err_no = unsafe { *libc::__error() };
            if err_no != 0 {
                return Err(io::Error::from_raw_os_error(err_no));
            }
            break;
        }
        let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = c_name.to_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            continue;
        }
        names.push(c_name.to_owned());
        if names.len() > 2048 {
            break;
        }
    }
    Ok(names)
}

fn anchored_user_vault_has_encrypted_blobs(user_home: &Path, uid: u32) -> bool {
    let Ok(Some(blobs_fd)) = open_anchored_user_dir_optional(
        user_home,
        Path::new(".cache/io.darwin.prefetch/blobs"),
        uid,
        false,
    ) else {
        return false;
    };
    let Ok(entries) = list_dir_fd_normal_entries(&blobs_fd) else {
        return false;
    };
    entries
        .iter()
        .any(|name| name.to_bytes().ends_with(b".dat"))
}

fn sweep_anchored_root_owned_webcache_dirs(user_home: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let mut first_err: Option<io::Error> = None;
    for rel_root in [
        ".cache/io.darwin.webcache",
        ".cache/io.darwin.prefetch/codex-ws",
        "Library/Application Support/AgentWatch/switcher/runtime-cache",
    ] {
        let Some(root_fd) =
            open_anchored_user_dir_optional(user_home, Path::new(rel_root), uid, true)?
        else {
            continue;
        };
        if let Ok(st) = fstat_fd(root_fd.as_raw_fd()) {
            if st.st_uid == 0 {
                if let Err(e) = fchown_and_fchmod_dir_fd(&root_fd, uid, gid, 0o700) {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Err(e) = sweep_webcache_dir_fd_recursive(&root_fd, uid, gid, 1, 4) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    if let Some(e) = first_err {
        Err(e)
    } else {
        Ok(())
    }
}

fn sweep_webcache_dir_fd_recursive(
    parent_fd: &OwnedFd,
    uid: u32,
    gid: u32,
    depth: usize,
    max_depth: usize,
) -> io::Result<()> {
    if depth > max_depth {
        return Ok(());
    }
    let mut first_err: Option<io::Error> = None;
    for name in list_dir_fd_normal_entries(parent_fd)? {
        let raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            continue;
        }
        let child_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let Ok(st) = fstat_fd(child_fd.as_raw_fd()) else {
            continue;
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || (st.st_uid != uid && st.st_uid != 0) {
            continue;
        }
        if st.st_uid == 0 {
            if let Err(e) = fchown_and_fchmod_dir_fd(&child_fd, uid, gid, 0o700) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if depth < max_depth {
            if let Err(e) =
                sweep_webcache_dir_fd_recursive(&child_fd, uid, gid, depth + 1, max_depth)
            {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(e) = first_err {
        Err(e)
    } else {
        Ok(())
    }
}

fn update_anchored_user_json_file(
    dir_fd: &OwnedFd,
    filename: &str,
    uid: u32,
    gid: u32,
    mutate: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>) -> bool,
) -> io::Result<()> {
    let c_name = CString::new(filename).map_err(|_| invalid("invalid json file name"))?;
    let raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(err);
    }
    let mut file = unsafe { File::from_raw_fd(raw) };
    let st = fstat_fd(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_uid != uid || st.st_size > 512 * 1024 {
        return Err(denied("user json state file ownership or size invalid"));
    }
    let mut bytes = Vec::with_capacity(st.st_size as usize);
    (&mut file).take(512 * 1024 + 1).read_to_end(&mut bytes)?;
    let Ok(serde_json::Value::Object(mut obj)) = serde_json::from_slice(&bytes) else {
        return Ok(());
    };
    if !mutate(&mut obj) {
        return Ok(());
    }
    let encoded = serde_json::to_vec_pretty(&serde_json::Value::Object(obj))?;
    let tmp_name = CString::new(format!(".{filename}.unlock.{}.tmp", std::process::id()))
        .map_err(|_| invalid("invalid temp name"))?;
    let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
    let raw_tmp = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw_tmp < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut tmp_file = unsafe { File::from_raw_fd(raw_tmp) };
    tmp_file.write_all(&encoded)?;
    tmp_file.sync_all()?;
    if unsafe { libc::fchown(tmp_file.as_raw_fd(), uid, gid) } != 0
        || unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0
    {
        let err = io::Error::last_os_error();
        drop(tmp_file);
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err(err);
    }
    drop(tmp_file);
    if unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err(err);
    }
    Ok(())
}

pub fn resolve_installed_target_uid(explicit_uid: Option<u32>) -> Option<u32> {
    if let Some(uid) = explicit_uid.filter(|&u| u > 0) {
        return Some(uid);
    }
    let custodian = RootVaultCustodian::default();
    if let Some(m) = custodian.load_any_manifest_with_owner(0) {
        if m.uid > 0 {
            return Some(m.uid);
        }
    }
    if let Ok(Some(uid)) = custodian.read_vault_meta_uid(0) {
        if uid > 0 {
            return Some(uid);
        }
    }
    if let Ok(cfg) = crate::launchd_gateway::load_gateway_install_config() {
        if cfg.engine_uid > 0 {
            return Some(cfg.engine_uid);
        }
    }
    if let Some(uid) = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&u| u > 0)
    {
        return Some(uid);
    }
    fs::symlink_metadata("/dev/console")
        .ok()
        .map(|m| m.uid())
        .filter(|&u| u > 0)
}

pub fn emergency_unlock_from_root(
    explicit_uid: Option<u32>,
    pause_guard: bool,
) -> Result<u32, String> {
    if crate::effective_uid() != 0 {
        return Err("emergency_unlock_requires_root".into());
    }
    let mut errors: Vec<String> = Vec::new();
    let pf = PfBrokerController::default();
    if !pf.flush_and_release_persisted_state() {
        errors.push("pf_anchor_or_token_flush_failed".into());
    }
    let tun = ManagedTunBrokerController::default();
    tun.cleanup_persisted_orphan_tun();

    let target_uid = resolve_installed_target_uid(explicit_uid);

    if let Some(uid) = target_uid {
        match lookup_passwd_home_and_gid(uid) {
            Ok((user_home, user_gid)) => {
                if let Ok(Some(switcher_fd)) = open_anchored_user_dir_optional(
                    &user_home,
                    Path::new("Library/Application Support/AgentWatch/switcher"),
                    uid,
                    false,
                ) {
                    if pause_guard {
                        if let Err(e) = update_anchored_user_json_file(
                            &switcher_fd,
                            "config.json",
                            uid,
                            user_gid,
                            |obj| {
                                obj.insert("guard_enabled".into(), serde_json::Value::Bool(false));
                                if let Some(mvpn) = obj
                                    .get_mut("managed_vpn")
                                    .and_then(serde_json::Value::as_object_mut)
                                {
                                    mvpn.insert("enabled".into(), serde_json::Value::Bool(false));
                                }
                                true
                            },
                        ) {
                            errors.push(format!("pause_guard_config_failed:{e}"));
                        }
                    }
                }
                if let Ok(Some(state_fd)) = open_anchored_user_dir_optional(
                    &user_home,
                    Path::new("Library/Application Support/AgentWatch/state"),
                    uid,
                    false,
                ) {
                    let _ = update_anchored_user_json_file(
                        &state_fd,
                        "managed-vpn-state.json",
                        uid,
                        user_gid,
                        |obj| {
                            obj.insert("state".into(), serde_json::Value::String("inactive".into()));
                            obj.insert("pid".into(), serde_json::Value::Null);
                            obj.insert("utun_interface".into(), serde_json::Value::Null);
                            obj.insert("upstream_endpoint".into(), serde_json::Value::Null);
                            true
                        },
                    );
                }

                let custodian = RootVaultCustodian::default();
                let resp = custodian.handle_request(
                    uid,
                    GatewayVaultRequest::RestoreAllToUser {
                        restore_user_key_path: None,
                    },
                );
                if !resp.ok {
                    errors.push(
                        resp.error
                            .unwrap_or_else(|| "vault_restore_failed".into()),
                    );
                } else if let Ok(meta) = fs::symlink_metadata(ROOT_FROZEN_PATHS_PATH) {
                    if !meta.file_type().is_symlink() && meta.uid() == 0 {
                        let _ = fs::remove_file(ROOT_FROZEN_PATHS_PATH);
                    }
                }
            }
            Err(e) => {
                if Path::new(ROOT_MASTER_KEY_PATH).exists() {
                    errors.push(format!("passwd_lookup_failed:{e}"));
                }
            }
        }
    } else if Path::new(ROOT_MASTER_KEY_PATH).exists() {
        errors.push("target_uid_unresolved_with_active_vault".into());
    }

    let _ = crate::post_darwin_notification("io.local.watchpanel.channel_update");

    if errors.is_empty() {
        Ok(target_uid.unwrap_or(0))
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_pfctl_enable_tokens_and_hex_keys() {
        let stderr = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 13847291048291\n";
        assert_eq!(
            parse_pf_enable_token(stderr).as_deref(),
            Some("13847291048291")
        );
        let key = [0x5au8; 32];
        let hex = encode_hex(&key);
        assert_eq!(decode_hex_32(&hex), Some(key));
    }

    #[test]
    fn watchdog_grants_5s_crash_grace_and_ignores_unclaimed_cli_exits() {
        let tmp = std::env::temp_dir().join(format!("cw-pf-watchdog-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let ctrl = PfBrokerController::new(tmp.clone());
        let start = Instant::now();

        let mut exited_child = Command::new("/usr/bin/true").spawn().unwrap();
        let dead_pid = exited_child.id();
        let _ = exited_child.wait();

        {
            let mut g = ctrl.inner.lock().unwrap();
            g.armed = true;
            g.owner = None;
            g.last_renewed = Some(start);
        }
        ctrl.poll_watchdog_tick(start + Duration::from_secs(6));
        assert!(ctrl.inner.lock().unwrap().armed);

        {
            let mut g = ctrl.inner.lock().unwrap();
            g.owner = Some(ProcessKernelIdentity {
                pid: dead_pid,
                ppid: std::process::id(),
                uid: crate::effective_uid(),
                start_seconds: 1,
                start_microseconds: 0,
                executable_path: "/usr/bin/true".into(),
                audit_token: [0; 8],
            });
            g.owner_exit_detected_at = None;
        }
        ctrl.poll_watchdog_tick(start + Duration::from_secs(7));
        assert!(ctrl.inner.lock().unwrap().armed);

        ctrl.poll_watchdog_tick(start + Duration::from_secs(13));
        assert!(!ctrl.inner.lock().unwrap().armed);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn descriptor_anchored_walker_rejects_intermediate_symlinks() {
        use std::os::unix::fs::symlink;
        let tmp = std::env::temp_dir().join(format!("cw-pf-openat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let real_target = tmp.join("outside");
        let fake_home = tmp.join("home");
        fs::create_dir_all(&real_target).unwrap();
        fs::create_dir_all(fake_home.join(".cache")).unwrap();
        symlink(&real_target, fake_home.join(".cache/io.darwin.webcache")).unwrap();

        let uid = crate::effective_uid();
        let res = open_anchored_user_dir_optional(
            &fake_home,
            Path::new(".cache/io.darwin.webcache"),
            uid,
            true,
        );
        assert!(res.is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tun_broker_requires_root_pinned_hash_and_validates_batch_probe_boundaries() {
        let ok_probe = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}],"outbounds":[{"type":"vless","tag":"JP-Tunnel-01"}]}"#;
        assert!(validate_batch_probe_config_json(ok_probe, Some(19001)).is_ok());

        let bad_tun = r#"{"inbounds":[{"type":"tun","interface_name":"utun9"}],"outbounds":[]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_tun, None),
            Err("inbound_type_forbidden")
        );

        let bad_wildcard =
            r#"{"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":19001}],"outbounds":[]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_wildcard, Some(19001)),
            Err("inbound_must_bind_loopback")
        );

        let bad_priv_port =
            r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":80}],"outbounds":[]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_priv_port, Some(80)),
            Err("inbound_port_outside_controlled_batch_pool")
        );

        let bad_out_of_pool_port =
            r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":20001}],"outbounds":[{"type":"vless","tag":"JP-Tunnel-01"}]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_out_of_pool_port, Some(20001)),
            Err("inbound_port_outside_controlled_batch_pool")
        );

        let bad_endpoints = r#"{"endpoints":[{"type":"wireguard"}],"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_endpoints, Some(19001)),
            Err("disallowed_top_level_key")
        );

        let bad_experimental = r#"{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_experimental, Some(19001)),
            Err("disallowed_top_level_key")
        );

        let bad_log_output = r#"{"log":{"level":"error","output":"/tmp/pwn.log"},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}]}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_log_output, Some(19001)),
            Err("log_output_path_forbidden")
        );

        let bad_direct_bypass = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}],"outbounds":[{"type":"direct","tag":"direct-escape"}],"route":{"final":"direct-escape"}}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_direct_bypass, Some(19001)),
            Err("direct_outbound_forbidden")
        );

        let bad_dns_bootstrap_routed = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}],"outbounds":[{"type":"direct","tag":"direct-dns-bootstrap"}],"route":{"rules":[{"inbound":["in0"],"outbound":"direct-dns-bootstrap"}],"final":"block"}}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_dns_bootstrap_routed, Some(19001)),
            Err("route_rule_direct_bypass_forbidden")
        );

        let ok_dns_bootstrap = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}],"outbounds":[{"type":"vless","tag":"probe-out-0"},{"type":"direct","tag":"direct-dns-bootstrap"},{"type":"block","tag":"block"}],"route":{"rules":[{"inbound":["probe-in-0"],"outbound":"probe-out-0"}],"final":"block"}}"#;
        assert!(validate_batch_probe_config_json(ok_dns_bootstrap, Some(19001)).is_ok());

        let bad_rule_set_file = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":19001}],"outbounds":[{"type":"vless","tag":"p0"}],"route":{"rule_set":[{"type":"local","path":"/etc/passwd"}],"final":"block"}}"#;
        assert_eq!(
            validate_batch_probe_config_json(bad_rule_set_file, Some(19001)),
            Err("local_file_path_key_forbidden")
        );

        assert_eq!(
            run_privileged_egress_probe(Some(80), None).error_code.as_deref(),
            Some("probe_egress_port_rejected")
        );

        let tmp = std::env::temp_dir().join(format!("cw-tun-pin-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let bin = tmp.join("watch-vpn-core");
        fs::write(&bin, b"fake-vpn-core-binary").unwrap();
        let actual_sha = crate::sha256_file_hex(&bin).unwrap();

        let ctrl = ManagedTunBrokerController::new(tmp.join("staging"));
        let mut cfg = GatewayInstallConfig {
            schema_version: 1,
            gateway_port: 1023,
            engine_uid: 501,
            engine_executable: "/Applications/Agent Watch.app/Contents/Resources/watch-engine".into(),
            engine_sha256: "1".repeat(64),
            engine_cdhash: "2".repeat(40),
            broker_sha256: "3".repeat(64),
            broker_cdhash: "4".repeat(40),
            vpn_core_sha256: None,
        };
        assert!(ctrl
            .stage_verified_vpn_core(bin.to_str().unwrap(), &actual_sha, &cfg)
            .is_err());
        cfg.vpn_core_sha256 = Some("f".repeat(64));
        assert!(ctrl
            .stage_verified_vpn_core(bin.to_str().unwrap(), &actual_sha, &cfg)
            .is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn release_locked_keeps_release_pending_and_token_until_retry_succeeds() {
        static FAIL_FLUSH: AtomicBool = AtomicBool::new(true);
        fn flaky_flush() -> io::Result<()> {
            if FAIL_FLUSH.load(Ordering::Acquire) {
                Err(io::Error::new(io::ErrorKind::TimedOut, "pfctl_timed_out"))
            } else {
                Ok(())
            }
        }

        let tmp = std::env::temp_dir().join(format!("cw-pf-retry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let mut ctrl = PfBrokerController::new(tmp.clone());
        ctrl.flush_nic_op = flaky_flush;
        FAIL_FLUSH.store(true, Ordering::Release);

        let now = Instant::now();
        {
            let mut g = ctrl.inner.lock().unwrap();
            g.armed = true;
            g.pf_token = Some("99887766".into());
            g.last_renewed = Some(now);
        }

        // First expiry attempt hits transient pfctl failure -> must retain token & mark release_pending.
        ctrl.poll_watchdog_tick(now + PF_DAEMON_LEASE_TTL + Duration::from_secs(1));
        {
            let g = ctrl.inner.lock().unwrap();
            assert!(g.armed);
            assert!(g.release_pending);
            assert_eq!(g.pf_token.as_deref(), Some("99887766"));
        }

        // Next watchdog tick succeeds -> clears armed, release_pending, and pf_token.
        FAIL_FLUSH.store(false, Ordering::Release);
        ctrl.poll_watchdog_tick(now + PF_DAEMON_LEASE_TTL + Duration::from_secs(2));
        {
            let g = ctrl.inner.lock().unwrap();
            assert!(!g.armed);
            assert!(!g.release_pending);
            assert!(g.pf_token.is_none());
        }
        assert!(!tmp.join("pf_lease.json").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn vault_restore_fails_closed_when_symlink_blocks_m0_and_succeeds_once_cleared() {
        use std::os::unix::fs::symlink;
        let tmp = std::env::temp_dir().join(format!("cw-vault-restore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let vault_dir = tmp.join("vault");
        let user_home = tmp.join("home");
        fs::create_dir_all(&vault_dir).unwrap();
        fs::create_dir_all(user_home.join(".cache")).unwrap();

        let uid = crate::effective_uid();
        let (_, gid) = lookup_passwd_home_and_gid(uid).unwrap();
        let master_key = [0x42u8; MASTER_KEY_LEN];
        atomic_write_root_file(&vault_dir.join("master.key"), &master_key, 0o600).unwrap();

        // Block `.cache/io.darwin.prefetch` with a symlink so anchored `.m0` restore must fail.
        let trap = tmp.join("trap");
        fs::create_dir_all(&trap).unwrap();
        symlink(&trap, user_home.join(".cache/io.darwin.prefetch")).unwrap();

        let custodian = RootVaultCustodian::new(vault_dir.clone());
        let err = custodian.restore_all_to_user_with_expected_custodian_uid(
            uid,
            uid,
            gid,
            &user_home,
            None,
        );
        assert!(err.is_err(), "symlink obstacle must make restore fail instead of silently succeeding");
        assert!(
            vault_dir.join("master.key").is_file(),
            "custodian master.key must remain intact on failed restore"
        );
        assert!(!trap.join(".m0").exists(), "must never follow symlink into trap dir");

        // Remove symlink obstacle; retry restore must now write and verify exact 32-byte `.m0`.
        fs::remove_file(user_home.join(".cache/io.darwin.prefetch")).unwrap();
        custodian
            .restore_all_to_user_with_expected_custodian_uid(uid, uid, gid, &user_home, None)
            .unwrap();
        assert_eq!(
            fs::read(user_home.join(".cache/io.darwin.prefetch/.m0")).unwrap(),
            master_key
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn peer_paths_tun_config_boundary_and_slot_roots_enforce_v5_contracts() {
        let pinned = "/Users/alice/Library/Application Support/AgentWatch/runtime/watch-engine";
        assert!(crate::launchd_gateway::is_approved_engine_executable_path(pinned, pinned));
        assert!(crate::launchd_gateway::is_approved_engine_executable_path(
            crate::launchd_gateway::BUNDLED_APP_ENGINE_PATH,
            pinned
        ));
        assert!(!crate::launchd_gateway::is_approved_engine_executable_path(
            "/tmp/watch-engine",
            pinned
        ));

        assert!(is_true_global_tun_route_dest("default"));
        assert!(is_true_global_tun_route_dest("0/1"));
        assert!(is_true_global_tun_route_dest("128.0/1"));
        assert!(!is_true_global_tun_route_dest("198.18.0.1"));
        assert!(!is_true_global_tun_route_dest("198.18.0.0/15"));

        let ok_tun = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":18970},{"type":"tun","tag":"watch-tun"}],"outbounds":[{"type":"vless","tag":"proxy-out"},{"type":"direct","tag":"direct-dns-bootstrap"}],"route":{"rules":[{"inbound":["watch-in","watch-tun"],"outbound":"proxy-out"}],"final":"block"}}"#;
        assert!(validate_singbox_tun_config_json(ok_tun, 18970).is_ok());

        let bad_detour = r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":18970},{"type":"tun","tag":"watch-tun"}],"outbounds":[{"type":"vless","tag":"proxy-out"},{"type":"http","tag":"host-vpn-detour"}],"route":{"final":"proxy-out"}}"#;
        assert_eq!(
            validate_singbox_tun_config_json(bad_detour, 18970),
            Err("host_vpn_loopback_detour_retired_in_root_tun")
        );

        let home = Path::new("/Users/alice");
        assert!(validate_webcache_slot_rel_path(
            home,
            Path::new("/Users/alice/.cache/io.darwin.webcache/claude/a")
        )
        .is_ok());
        assert!(validate_webcache_slot_rel_path(
            home,
            Path::new("/Users/alice/.cache/io.darwin.prefetch/codex-ws/b")
        )
        .is_ok());
        assert!(validate_webcache_slot_rel_path(
            home,
            Path::new("/Users/alice/Library/Application Support/AgentWatch/switcher/runtime-cache/claude/C")
        )
        .is_ok());
        assert!(validate_webcache_slot_rel_path(
            home,
            Path::new("/Users/alice/Documents/secret")
        )
        .is_err());
    }
}

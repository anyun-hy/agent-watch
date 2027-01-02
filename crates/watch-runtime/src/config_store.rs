use crate::storage::{sha256, StateStore};
use agent_watch_core::{
    channel::NetworkBackendKind,
    config::Config,
    error::{CoreError, Result},
    vpn::VpnExpectation,
};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct ResolvedRuntimeConfig {
    pub config: Config,
    pub packaged_backend: Option<NetworkBackendKind>,
    pub legacy_migration_required: bool,
    pub package_mismatch: bool,
    pub config_error: Option<String>,
}

impl ResolvedRuntimeConfig {
    pub fn blocking_reason(&self) -> Option<String> {
        if let Some(ref code) = self.config_error {
            return Some(format!("config_invalid:{code}"));
        }
        match self.packaged_backend {
            None => return Some("packaged_network_backend_missing".into()),
            Some(NetworkBackendKind::NetworkExtension | NetworkBackendKind::Seatbelt) => {
                return Some("legacy_network_backend_removed".into());
            }
            Some(NetworkBackendKind::PfKernel) => {}
        }
        if self.legacy_migration_required {
            return Some("legacy_config_migration_required".into());
        }
        if self.package_mismatch {
            return Some("backend_package_config_mismatch".into());
        }
        None
    }
}

type ConfigFileStamp = (u64, u64, i64, i64, i64, i64, u64);

static CONFIG_LOAD_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<std::path::PathBuf, (ConfigFileStamp, Config)>>,
> = std::sync::OnceLock::new();

pub struct ConfigStore {
    pub storage: StateStore,
}
impl ConfigStore {
    pub fn load(&self) -> Result<Config> {
        use std::os::unix::fs::MetadataExt;
        let path = self.storage.paths.config();
        self.storage.guarded(&path)?;
        match std::fs::symlink_metadata(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // R88: When no `config.json` exists yet, all read/matrix/runtime entrypoints
                // share one read-only capability-driven Schema-4 baseline (zero disk writes).
                Ok(Config::default_for_new_install())
            }
            Ok(meta)
                if meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() <= 2_000_000 =>
            {
                let stamp: ConfigFileStamp = (
                    meta.dev(),
                    meta.ino(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                    meta.len(),
                );
                let cache = CONFIG_LOAD_CACHE
                    .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));
                if let Some((prev_stamp, prev_cfg)) = cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&path)
                {
                    if *prev_stamp == stamp {
                        return Ok(prev_cfg.clone());
                    }
                }
                let parsed = Config::from_value(self.storage.read_json(&path, serde_json::json!({}))?)?;
                let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= 32 && !guard.contains_key(&path) {
                    guard.clear();
                }
                guard.insert(path, (stamp, parsed.clone()));
                Ok(parsed)
            }
            _ => Config::from_value(self.storage.read_json(&path, serde_json::json!({}))?),
        }
    }

    pub fn resolve_runtime_config(
        &self,
        packaged_backend: Option<NetworkBackendKind>,
    ) -> Result<(Config, bool)> {
        match packaged_backend {
            Some(NetworkBackendKind::PfKernel) => {}
            Some(NetworkBackendKind::NetworkExtension | NetworkBackendKind::Seatbelt) => {
                return Err(CoreError::new("legacy_network_backend_removed", "旧网络扩展与沙箱后端已移除"));
            }
            None => {
                return Err(CoreError::new("packaged_network_backend_missing", "运行组件缺少有效的受支持网络后端信息"));
            }
        }
        if !self.storage.paths.config().exists() {
            return Ok((Config::default_for_new_install(), false));
        }
        let config = self.load()?;
        let legacy_migration_required = config.requires_backend_migration_setup();
        Ok((config, legacy_migration_required))
    }

    /// Keeps invalid configuration and unavailable package metadata observable.
    /// The fallback object is always a new Seatbelt configuration, but cannot
    /// authorize a channel while `blocking_reason` is present.
    pub fn resolve_runtime_config_state(
        &self,
        packaged_backend: Option<NetworkBackendKind>,
    ) -> ResolvedRuntimeConfig {
        if !self.storage.paths.config().exists() {
            return ResolvedRuntimeConfig {
                config: Config::default_for_new_install(),
                packaged_backend,
                legacy_migration_required: false,
                package_mismatch: packaged_backend.is_some_and(|pkg| !pkg.is_supported()),
                config_error: None,
            };
        }
        match self.load() {
            Ok(config) => {
                let legacy_migration_required = config.requires_backend_migration_setup();
                let package_mismatch = !legacy_migration_required
                    && packaged_backend.is_some_and(|pkg| !pkg.is_supported());
                ResolvedRuntimeConfig {
                    config,
                    packaged_backend,
                    legacy_migration_required,
                    package_mismatch,
                    config_error: None,
                }
            }
            Err(err) => ResolvedRuntimeConfig {
                config: Config::default_for_new_install(),
                packaged_backend,
                legacy_migration_required: false,
                package_mismatch: false,
                config_error: Some(err.code),
            },
        }
    }

    pub fn save(&self, value: Value) -> Result<Config> {
        self.save_with_force_confirmation(value, None)
    }

    /// Deterministically pauses `guard_enabled` (and `managed_vpn.enabled` if present)
    /// for `pf-release --apply`, bypassing pending recovery transaction locks and
    /// falling back to direct atomic replacement if a stalled command holds `operation.lock`.
    pub fn emergency_pause_guard(&self) -> Result<()> {
        let mut maintenance_lock = None;
        for attempt in 0..10 {
            match self.storage.lock("operation", Some("maintenance")) {
                Ok(lock) => {
                    maintenance_lock = Some(lock);
                    break;
                }
                Err(_) if attempt < 9 => {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
        let _held = maintenance_lock;
        let cfg_path = self.storage.paths.config();
        match self.load() {
            Ok(mut cfg) => {
                cfg.guard_enabled = false;
                if let Some(ref mut mvpn) = cfg.managed_vpn {
                    mvpn.enabled = false;
                }
                cfg.schema = cfg.schema.max(3);
                cfg.network_backend = Some(NetworkBackendKind::PfKernel);
                self.storage.atomic_json(&cfg_path, &cfg.value()?)
            }
            Err(_) => {
                let mut raw = self
                    .storage
                    .read_json(&cfg_path, serde_json::json!({}))
                    .unwrap_or_else(|_| serde_json::json!({}));
                if let Some(obj) = raw.as_object_mut() {
                    obj.insert("guard_enabled".into(), serde_json::json!(false));
                    if let Some(mvpn) = obj
                        .get_mut("managed_vpn")
                        .and_then(Value::as_object_mut)
                    {
                        mvpn.insert("enabled".into(), serde_json::json!(false));
                    }
                    self.storage.atomic_json(&cfg_path, &raw)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Save an explicitly user-confirmed `VpnExpectation` into `config.json`
    /// and update `PolicyVersion` (`policy_digest` + `guard_policy_digest`).
    /// Never overwrites `vpn_expectation` from background observations without
    /// explicit user confirmation.
    pub fn save_vpn_expectation(
        &self,
        mut expectation: VpnExpectation,
        user_confirmed: bool,
    ) -> Result<Config> {
        if !user_confirmed {
            return Err(CoreError::new(
                "vpn_expectation_unconfirmed",
                "VPN 预期只能由用户显式确认保存，观测结果不能静默覆盖预期",
            ));
        }
        expectation.configured = true;
        expectation.validate()?;
        if expectation.proxy_mode != "managed-vpn" {
            if !expectation
                .running_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("global"))
            {
                return Err(CoreError::new(
                    "pf_requires_global_mode",
                    "V5 PF 内核原生模式强制要求外部 VPN 监督预期为 Global（全局）模式",
                ));
            }
            if expectation.require_tun == Some(false) {
                return Err(CoreError::new(
                    "pf_tun_disabled_in_controller",
                    "V5 PF 内核原生模式强制要求外部 VPN 开启系统 TUN 虚拟网卡",
                ));
            }
            expectation.require_tun = Some(true);
        }
        let _lock = self.storage.lock("operation", None)?;
        let mut current = self.load()?;
        current.schema = current.schema.max(3);
        current.network_backend = Some(NetworkBackendKind::PfKernel);
        if !expectation.proxy_mode.is_empty() {
            current.proxy_mode = expectation.proxy_mode.clone();
        }
        if !expectation.proxy_url.is_empty() {
            current.proxy_url = expectation.proxy_url.clone();
        }
        if !expectation.proxy_group.is_empty() {
            current.proxy_group = expectation.proxy_group.clone();
        } else if expectation.proxy_mode != "tag" {
            current.proxy_group.clear();
        }
        expectation.bind_top_level_authority(
            &current.proxy_mode,
            &current.proxy_url,
            &current.proxy_group,
        )?;
        current.vpn_expectation = Some(expectation);
        let validated = Config::from_value(current.value()?)?;
        self.storage
            .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
        Ok(validated)
    }

    pub fn save_network_backend(&self, backend: NetworkBackendKind) -> Result<Config> {
        if !backend.is_supported() {
            return Err(CoreError::new(
                "legacy_network_backend_removed",
                "v5.0 仅支持 PF 内核网络后端，旧网络扩展与沙箱后端已退役",
            ));
        }
        let _lock = self.storage.lock("operation", None)?;
        let mut current = self.load()?;
        current.schema = current.schema.max(3);
        current.network_backend = Some(NetworkBackendKind::PfKernel);
        let validated = Config::from_value(current.value()?)?;
        self.storage
            .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
        Ok(validated)
    }

    pub fn set_vpn_source_mode(
        &self,
        mode: agent_watch_core::vpn_profile::VpnSourceMode,
    ) -> Result<Config> {
        let _lock = self.storage.lock("operation", None)?;
        let mut current = self.load()?;
        current.schema = current.schema.max(3);
        current.network_backend = Some(NetworkBackendKind::PfKernel);
        current.vpn_source_mode = Some(mode);
        let mut managed = current.managed_vpn.clone().unwrap_or_default();
        managed.enabled = mode == agent_watch_core::vpn_profile::VpnSourceMode::Managed;
        managed.relay_via_host_vpn = false;
        current.managed_vpn = Some(managed);
        if mode == agent_watch_core::vpn_profile::VpnSourceMode::External {
            if current.proxy_mode == "managed-vpn" {
                current.proxy_mode = "tag".into();
                current.proxy_url = "http://127.0.0.1:7890".into();
            }
            if current
                .vpn_expectation
                .as_ref()
                .is_some_and(|e| e.proxy_mode == "managed-vpn")
            {
                current.vpn_expectation = None;
            }
        }
        let validated = Config::from_value(current.value()?)?;
        self.storage
            .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
        Ok(validated)
    }

    pub fn set_managed_vpn_relay_via_host_vpn(&self, relay_via_host_vpn: bool) -> Result<Config> {
        if relay_via_host_vpn {
            return Err(CoreError::new(
                "managed_vpn_host_relay_retired",
                "V5 全局 Root TUN 架构已退役本地端口借道选项（防止默认路由自环死锁）；内置 Root TUN 统一直绑物理网卡，如需使用外部代理请切换至外部 Global+TUN 模式",
            ));
        }
        let _lock = self.storage.lock("operation", None)?;
        let mut current = self.load()?;
        let mut managed = current.managed_vpn.clone().unwrap_or_default();
        managed.relay_via_host_vpn = false;
        current.managed_vpn = Some(managed);
        let validated = Config::from_value(current.value()?)?;
        self.storage
            .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
        Ok(validated)
    }

    pub fn set_auto_adopt_desktop(&self, family: &str, enabled: bool) -> Result<Config> {
        let catalog = agent_watch_core::microkernel_catalog::CatalogRegistry::production();
        let agent = catalog
            .agent(family)
            .or_else(|| agent_watch_core::agent_registry::lookup_agent_manifest(family))
            .ok_or_else(|| {
                agent_watch_core::error::CoreError::new("invalid_target", "不支持的应用家族")
            })?;
        let _lock = self.storage.lock("operation", None)?;
        let current = self.load()?;
        let (updated, receipt) = agent_watch_core::config::commit_policy_edit(
            &current,
            catalog,
            &agent_watch_core::config::PolicyEditCommitRequest {
                expected_catalog_revision: catalog.catalog_revision().to_owned(),
                expected_revision: current.effective_revision(),
                expected_proposal_digest: None,
                scope: agent_watch_core::config::PolicyEditScope::Cells {
                    patches: vec![agent_watch_core::config::PolicyCellPatch {
                        agent_id: agent.id.to_owned(),
                        policy_id: "adopt_external".into(),
                        value: agent_watch_core::microkernel_catalog::PolicyValue::Bool(enabled),
                    }],
                },
                confirmed_force_cells: Vec::new(),
            },
        )?;
        if !receipt.noop {
            let validated = Config::from_value(updated.value()?)?;
            self.storage
                .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
            return Ok(validated);
        }
        Ok(updated)
    }

    pub fn query_policy_matrix(
        &self,
        filter_agent: Option<&str>,
        filter_policy: Option<&str>,
    ) -> Result<agent_watch_core::config::PolicyMatrixProjection> {
        self.query_policy_matrix_in(
            agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
            filter_agent,
            filter_policy,
        )
    }

    pub fn query_policy_matrix_in(
        &self,
        catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
        filter_agent: Option<&str>,
        filter_policy: Option<&str>,
    ) -> Result<agent_watch_core::config::PolicyMatrixProjection> {
        let cfg = self.load()?;
        cfg.query_policy_matrix(catalog, filter_agent, filter_policy)
    }

    pub fn preview_policy_changes(
        &self,
        request: &agent_watch_core::config::PolicyEditRequest,
    ) -> Result<agent_watch_core::config::PolicyEditPreview> {
        self.preview_policy_changes_in(
            agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
            request,
        )
    }

    pub fn preview_policy_changes_in(
        &self,
        catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
        request: &agent_watch_core::config::PolicyEditRequest,
    ) -> Result<agent_watch_core::config::PolicyEditPreview> {
        let cfg = self.load()?;
        agent_watch_core::config::preview_policy_edit(&cfg, catalog, request)
    }

    pub fn apply_policy_changes(
        &self,
        commit: &agent_watch_core::config::PolicyEditCommitRequest,
    ) -> Result<(Config, agent_watch_core::config::PolicyEditCommitReceipt)> {
        self.apply_policy_changes_in(
            agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
            commit,
        )
    }

    pub fn apply_policy_changes_in(
        &self,
        catalog: &agent_watch_core::microkernel_catalog::CatalogRegistry,
        commit: &agent_watch_core::config::PolicyEditCommitRequest,
    ) -> Result<(Config, agent_watch_core::config::PolicyEditCommitReceipt)> {
        let _lock = self.storage.lock("operation", None)?;
        let current = self.load()?;
        let (updated, receipt) =
            agent_watch_core::config::commit_policy_edit(&current, catalog, commit)?;
        if !receipt.noop {
            let validated = Config::from_value(updated.value()?)?;
            let disabled: Vec<_> = catalog.agents().iter().filter(|agent| {
                current.conversation_sync_enabled_for_agent(agent.id)
                    && !validated.conversation_sync_enabled_for_agent(agent.id)
            }).collect();
            let _sync_locks = disabled.iter().map(|agent| {
                self.storage.lock(&crate::conversation_sync::sync_auth_lock_name(agent.id), None)
            }).collect::<Result<Vec<_>>>()?;
            self.storage.atomic_json(&self.storage.paths.config(), &validated.value()?)?;
            for agent in disabled {
                crate::conversation_sync::suspend_auto_sync_on_policy_disable_locked(&self.storage, agent.id)?;
            }
            return Ok((validated, receipt));
        }
        Ok((updated, receipt))
    }

    pub fn select_managed_vpn_node(
        &self,
        node: &agent_watch_core::vpn_profile::NormalizedOutboundNode,
        activate_managed_mode: bool,
    ) -> Result<Config> {
        node.validate()?;
        let _lock = self.storage.lock("operation", None)?;
        let mut current = self.load()?;
        current.schema = current.schema.max(3);
        current.network_backend = Some(NetworkBackendKind::PfKernel);
        let mut managed = current.managed_vpn.clone().unwrap_or_default();
        managed.selected_node_id = Some(node.id.clone());
        managed.selected_node_name = node.name.clone();
        managed.provider_kind = node.provider_kind;
        if activate_managed_mode {
            current.vpn_source_mode = Some(agent_watch_core::vpn_profile::VpnSourceMode::Managed);
            managed.enabled = true;
        }
        current.managed_vpn = Some(managed);
        let validated = Config::from_value(current.value()?)?;
        self.storage
            .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
        Ok(validated)
    }

    pub fn clear_selected_managed_node_if_matches(&self, node_id: &str) -> Result<Config> {
        let _lock = self.storage.lock("operation", None)?;
        let mut current = self.load()?;
        if let Some(ref mut managed) = current.managed_vpn {
            if managed.selected_node_id.as_deref() == Some(node_id) {
                managed.selected_node_id = None;
                managed.selected_node_name.clear();
                let validated = Config::from_value(current.value()?)?;
                self.storage
                    .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
                return Ok(validated);
            }
        }
        Ok(current)
    }

    /// Read-only migration disclosure for the UI. Loading never edits the
    /// legacy document; the effective config is already downgraded to close.
    pub fn legacy_force_pending(&self) -> Result<Vec<String>> {
        let raw = self.storage.read_json(
            &self.storage.paths.config(), serde_json::json!({}),
        )?;
        let config = Config::from_value(raw.clone())?;
        let openai = agent_watch_core::policy::PolicyCatalog::family("openai")
            .ok_or_else(|| CoreError::new("invalid_config", "OpenAI 策略目录不可用"))?;
        Ok(agent_watch_core::policy::PolicyCatalog::keyed_criteria()
            .filter_map(|criterion| {
                let key = openai.key(criterion.id);
                (raw.get(&key).and_then(Value::as_str) == Some("force")
                    && config.action("openai", criterion.id) != "force")
                    .then_some(key)
            })
            .collect())
    }

    /// A new OpenAI Force grant is a specific, explicit per-key transition.
    /// The ordinary full-document save must never re-authorize a stale force
    /// string, even if an older GUI echoes the raw value during another edit.
    /// The grant and the effective policy are committed in one atomic JSON.
    pub fn save_with_force_confirmation(
        &self,
        mut value: Value,
        confirmation: Option<&str>,
    ) -> Result<Config> {
        let _lock = self.storage.lock("operation", None)?;
        let config_existed = self.storage.paths.config().exists();
        let raw_before = self.storage.read_json(
            &self.storage.paths.config(), serde_json::json!({}),
        )?;
        let mut previous = match Config::from_value(raw_before.clone()) {
            Ok(config) => config,
            Err(error) if confirmation.is_none() => {
                // Keep the original ability to repair invalid stored config
                // without allowing a new Force grant while authority is unknown.
                let _ = error;
                Config::default()
            }
            Err(error) => return Err(error),
        };
        let incoming = value.as_object_mut().ok_or_else(|| {
            CoreError::new("invalid_config", "配置必须是对象")
        })?;
        let stored_before_valid = config_existed
            && raw_before.as_object().is_some_and(|m| !m.is_empty())
            && Config::from_value(raw_before.clone()).is_ok();
        let is_partial_patch =
            !incoming.contains_key("schema") && !incoming.contains_key("proxy_mode");
        if stored_before_valid && is_partial_patch {
            if let Some(existing_obj) = raw_before.as_object() {
                for (k, v) in existing_obj {
                    if k != "gpt_force_approved_v1" && !incoming.contains_key(k) {
                        incoming.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        let new_install_defaults = Config::default_for_new_install();
        let matches_schema4_new_install = incoming.get("schema").and_then(Value::as_u64)
            == Some(4)
            && incoming.get("network_backend").and_then(Value::as_str) == Some("pf_kernel")
            && incoming
                .get("force_approved_cells")
                .unwrap_or(&serde_json::json!({}))
                == &serde_json::json!(new_install_defaults.force_approved_cells)
            && incoming
                .get("policy_cells")
                .unwrap_or(&serde_json::json!({}))
                == &serde_json::json!(new_install_defaults.policy_cells);
        if !config_existed && matches_schema4_new_install {
            previous = new_install_defaults;
        }
        if incoming.get("gpt_force_approved_v1")
            .is_some_and(|v| v != &serde_json::json!(previous.gpt_force_approved_v1))
        {
            return Err(CoreError::new(
                "force_confirmation_invalid", "Force 授权记录不能由配置请求直接修改",
            ));
        }
        // Matrix single-writer authority (§2.2, §4.4, T04):
        // `force_approved_cells` can NEVER be directly mutated via `config set`!
        // And once `previous` is already matrix-authoritative (`schema >= 4`), ordinary `config set`
        // (for global system/VPN/UI settings) MUST preserve the authoritative `policy_cells` and
        // `force_approved_cells` on disk unless unchanged, rejecting any direct cell overwrite attempt
        // that bypasses `config apply-cells` (`matrix_cells_require_apply_cells`).
        if incoming
            .get("force_approved_cells")
            .is_some_and(|v| !v.is_null() && v != &serde_json::json!(previous.force_approved_cells))
        {
            return Err(CoreError::new(
                "force_confirmation_invalid",
                "矩阵逐格 Force 授权记录禁止通过普通 config set 直接篡改，请使用 config apply-cells",
            ));
        }
        if previous.is_matrix_authoritative() {
            if let Some(in_cells) = incoming.get("policy_cells").filter(|v| !v.is_null()) {
                if in_cells != &serde_json::json!(previous.policy_cells) {
                    return Err(CoreError::new(
                        "matrix_cells_require_apply_cells",
                        "当前配置已启用二维权限矩阵权威存储，修改权限单元格请统一通过 config apply-cells 提交（防止旧表单覆盖较新矩阵配置）",
                    ));
                }
            }
            incoming.insert("schema".into(), serde_json::json!(4));
            incoming.insert(
                "policy_cells".into(),
                serde_json::json!(previous.policy_cells),
            );
            incoming.insert(
                "force_approved_cells".into(),
                serde_json::json!(previous.force_approved_cells),
            );
            incoming.insert(
                "conversation_sync_policy_epochs".into(),
                serde_json::json!(previous.conversation_sync_policy_epochs),
            );
        } else if let Some(in_cells_obj) = incoming.get("policy_cells").and_then(Value::as_object) {
            if !in_cells_obj.is_empty() {
                return Err(CoreError::new(
                    "matrix_cells_require_apply_cells",
                    "请通过 config apply-cells 提交并校验二维权限矩阵变更",
                ));
            }
        }
        let openai = agent_watch_core::policy::PolicyCatalog::family("openai")
            .ok_or_else(|| CoreError::new("invalid_config", "OpenAI 策略目录不可用"))?;
        let allowed = agent_watch_core::policy::PolicyCatalog::keyed_criteria()
            .map(|criterion| openai.key(criterion.id))
            .collect::<BTreeSet<_>>();
        let mut approved = previous.gpt_force_approved_v1.iter()
            .cloned().collect::<BTreeSet<_>>();
        if let Some(raw) = confirmation {
            if raw.is_empty() || raw.len() > 512 {
                return Err(CoreError::new("force_confirmation_invalid", "Force 确认参数无效"));
            }
            let mut selected = BTreeSet::new();
            for key in raw.split(',') {
                if !allowed.contains(key)
                    || !selected.insert(key.to_string())
                    || incoming.get(key).and_then(Value::as_str) != Some("force")
                {
                    return Err(CoreError::new(
                        "force_confirmation_invalid", "Force 确认项与本次选择不一致",
                    ));
                }
            }
            approved.extend(selected);
        }
        // A newly requested Force without the explicit CLI confirmation is
        // rejected rather than silently accepted or displayed as successful.
        // A pre-migration, already-stored Force string is the sole exception:
        // it is downgraded to ordinary close when the document is next saved.
        for key in &allowed {
            if incoming.get(key).and_then(Value::as_str) == Some("force")
                && !approved.contains(key)
                && raw_before.get(key).and_then(Value::as_str) != Some("force")
            {
                return Err(CoreError::new(
                    "force_confirmation_required", "新选择的 Force 需要逐项明确确认",
                ));
            }
        }
        // An old, unconfirmed Force value is never inherited. A legitimate
        // existing approval persists only while that exact key stays Force.
        approved.retain(|key| incoming.get(key).and_then(Value::as_str) == Some("force"));
        if previous.is_matrix_authoritative()
            || incoming
                .get("schema")
                .and_then(Value::as_u64)
                .is_some_and(|s| s >= 4)
        {
            incoming.remove("gpt_force_approved_v1");
        } else {
            incoming.insert(
                "gpt_force_approved_v1".into(),
                serde_json::json!(approved.into_iter().collect::<Vec<_>>()),
            );
        }
        let mut validated = Config::from_value(value)?;
        if !validated.network_backend.is_some_and(NetworkBackendKind::is_supported) {
            if config_existed
                && matches!(
                    previous.network_backend,
                    Some(NetworkBackendKind::NetworkExtension | NetworkBackendKind::Seatbelt)
                )
            {
                validated.schema = validated.schema.max(3);
                validated.network_backend = Some(NetworkBackendKind::PfKernel);
            } else if validated.network_backend.is_some() {
                return Err(CoreError::new(
                    "legacy_network_backend_removed",
                    "旧网络扩展与沙箱配置只可读取并迁移，不能重新启用",
                ));
            }
        }
        if validated.network_backend.is_some_and(NetworkBackendKind::is_supported) {
            validated.schema = validated.schema.max(3);
        }
        if previous.is_matrix_authoritative() || validated.is_matrix_authoritative() {
            validated.expand_legacy_to_policy_cells(
                agent_watch_core::microkernel_catalog::CatalogRegistry::production(),
            );
            let next_rev = previous
                .effective_revision()
                .max(validated.effective_revision())
                .saturating_add(1);
            validated.revision = Some(next_rev);
        }
        if !previous.guard_enabled
            && validated.guard_enabled
            && validated.effective_vpn_source_mode()
                == agent_watch_core::vpn_profile::VpnSourceMode::Managed
        {
            if let Some(ref mut mvpn) = validated.managed_vpn {
                mvpn.enabled = true;
            }
        }
        self.storage
            .atomic_json(&self.storage.paths.config(), &validated.value()?)?;
        Ok(validated)
    }
}

/// Python json.dumps(sort_keys=True, ensure_ascii=False), for configuration/plan values.
/// Float formatting is normalized to the Python JSON exponent convention.
pub fn canonical_policy_json(value: &Value) -> Result<String> {
    match value {
        Value::Null => Ok("null".into()),
        Value::Bool(v) => Ok(v.to_string()),
        Value::Number(v) if v.is_i64() || v.is_u64() => Ok(v.to_string()),
        Value::Number(value) => {
            let value = value
                .as_f64()
                .filter(|v| v.is_finite())
                .ok_or_else(|| CoreError::new("invalid_policy_digest", "策略数值必须有限"))?;
            let text = format!("{value:?}");
            if let Some((mantissa, exponent)) = text.split_once('e') {
                let exponent = exponent
                    .parse::<i32>()
                    .map_err(|_| CoreError::new("invalid_policy_digest", "数值指数格式无效"))?;
                Ok(format!(
                    "{mantissa}e{}{:02}",
                    if exponent < 0 { '-' } else { '+' },
                    exponent.abs()
                ))
            } else {
                Ok(text)
            }
        }
        Value::String(v) => serde_json::to_string(v)
            .map_err(|_| CoreError::new("invalid_policy_digest", "策略字符串无法序列化")),
        Value::Array(values) => Ok(format!(
            "[{}]",
            values
                .iter()
                .map(canonical_policy_json)
                .collect::<Result<Vec<_>>>()?
                .join(", ")
        )),
        Value::Object(values) => {
            let mut keys: Vec<_> = values.keys().collect();
            keys.sort();
            let fields = keys
                .into_iter()
                .map(|key| {
                    Ok(format!(
                        "{}: {}",
                        canonical_policy_json(&Value::String(key.clone()))?,
                        canonical_policy_json(&values[key])?
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(format!("{{{}}}", fields.join(", ")))
        }
    }
}
pub fn policy_digest(value: &Value) -> Result<String> {
    Ok(sha256(canonical_policy_json(value)?.as_bytes()))
}

/// Scoped SHA-256 policy digest for a single agent/family (§4.6, T06, T43).
/// Ignores UI-only preferences (`return_to_overview_after_launch`, `auto_check_on_open`,
/// `auto_update`, `timezone_watchdog`), `revision`, and other agents' `policy_cells`.
pub fn effective_agent_policy_digest(config: &Config, family_or_agent: &str) -> Result<String> {
    let catalog = agent_watch_core::microkernel_catalog::CatalogRegistry::production();
    let val = config.effective_agent_policy_value(catalog, family_or_agent)?;
    policy_digest(&val)
}

/// Bind a guard heartbeat to the policy used by the running guard. The
/// timezone service and its saved geographic target are independent of the
/// guard's local proxy/TUN checks and session risk checks. Changing only those
/// three fields must not invalidate a still-fresh guard observation. Full
/// audits, launch authorization and service transactions continue to bind the
/// complete policy with `policy_digest`.
pub fn guard_policy_digest(config: &Config) -> Result<String> {
    let mut policy = config.value()?;
    let fields = policy
        .as_object_mut()
        .ok_or_else(|| CoreError::new("invalid_policy_digest", "保护策略格式无效"))?;
    for key in ["timezone_watchdog", "country", "timezone"] {
        fields.remove(key);
    }
    policy_digest(&policy)
}

/// Old heartbeats have only the full policy digest. New heartbeats explicitly
/// carry the scoped digest; never fall back if that field is present but bad.
pub fn guard_heartbeat_policy_matches(heartbeat: &Value, config: &Config) -> Option<bool> {
    if let Some(actual) = heartbeat.get("guard_policy_v1") {
        return guard_policy_digest(config)
            .ok()
            .map(|expected| actual == &expected);
    }
    let actual = heartbeat.get("policy")?.as_str()?;
    config
        .value()
        .and_then(|v| policy_digest(&v))
        .ok()
        .map(|expected| actual == expected)
}

/// Read only proxy-related CLI settings. Other environment values (including
/// authentication secrets) never leave this local read adapter.
pub(crate) fn cli_proxy_overrides<R: crate::commands::ReadRunner>(
    runner: &R,
    home: &std::path::Path,
) -> Result<Vec<Value>> {
    use crate::commands::ReadCommand;
    let mut sets = Vec::new();
    for managed in [false, true] {
        let path = if managed {
            std::path::PathBuf::from(
                "/Library/Application Support/ClaudeCode/managed-settings.json",
            )
        } else {
            home.join(".claude/settings.json")
        };
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(agent_watch_core::error::CoreError::new(
                    "cli_settings_unavailable",
                    "CLI用户或管理设置无法读取",
                ))
            }
            Ok(_) => {}
        }
        let output = runner.run(
            ReadCommand::ClaudeSettings {
                home: home.into(),
                managed,
            },
            &[],
            std::time::Duration::from_secs(3),
            256 * 1024,
        )?;
        let value = if output.status == 0 {
            crate::storage::strict_json(&output.stdout)?
        } else {
            return Err(agent_watch_core::error::CoreError::new(
                "cli_settings_unavailable",
                "CLI用户或管理设置读取失败",
            ));
        };
        if !value.is_object() {
            return Err(agent_watch_core::error::CoreError::new(
                "cli_settings_unavailable",
                "CLI设置不是有效对象",
            ));
        }
        let mut selected = serde_json::Map::new();
        if let Some(env) = value.get("env") {
            let env = env.as_object().ok_or_else(|| {
                agent_watch_core::error::CoreError::new(
                    "cli_settings_unavailable",
                    "CLI设置环境字段格式无效",
                )
            })?;
            for key in [
                "https_proxy",
                "HTTPS_PROXY",
                "http_proxy",
                "HTTP_PROXY",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                if let Some(v) = env.get(key) {
                    selected.insert(key.into(), v.clone());
                }
            }
        }
        sets.push(Value::Object(selected));
    }
    Ok(sets)
}

#[cfg(test)]
mod cli_settings_contracts {
    use super::*;
    struct Reader;
    impl crate::commands::ReadRunner for Reader {
        fn run(
            &self,
            command: crate::commands::ReadCommand,
            _: &[u8],
            _: std::time::Duration,
            _: usize,
        ) -> Result<crate::commands::Output> {
            let crate::commands::ReadCommand::ClaudeSettings { home, managed } = command else {
                panic!("unexpected read")
            };
            let stdout = if managed {
                b"{}".to_vec()
            } else {
                std::fs::read(home.join(".claude/settings.json")).unwrap()
            };
            Ok(crate::commands::Output {
                status: 0,
                stdout,
                stderr: vec![],
            })
        }
    }
    #[test]
    fn default_policy_digest_is_pinned_so_a_field_reorder_cannot_break_heartbeats() {
        // Heartbeats already on disk carry these digests. Adding, renaming or
        // reordering a config field would invalidate every live heartbeat, so
        // the default document's digest is pinned here. The 2026-11 pin moved
        // when the ChatGPT / Codex family gained the ordinary close action,
        // when the unestablished-session criterion gained its own switch, and
        // when `block_external_bypasses` joined the default sandbox policy.
        let config = Config::default();
        assert_eq!(
            policy_digest(&config.value().unwrap()).unwrap(),
            "77ce058c9f8567892dcae58be37308286f8af07be54ffc4b5fe2c08337d25bdf"
        );
        assert_eq!(
            guard_policy_digest(&config).unwrap(),
            "a9d0d246b8b62fe1057e182327a74e2bc5edc677b9575bcc1ba0787d10c97e0c"
        );
    }
    #[test]
    fn require_residential_asn_persists_and_smoothly_migrates_legacy_backend_on_save() {
        let root = std::env::temp_dir().join(format!("cfg-res-asn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(crate::storage::Paths::new(&root).unwrap());
        let store = ConfigStore {
            storage: storage.clone(),
        };
        storage
            .atomic_json(
                &storage.paths.config(),
                &serde_json::json!({
                    "schema": 1,
                    "network_backend": "ne",
                    "country": "JP",
                    "proxy_mode": "tag",
                    "proxy_url": "http://127.0.0.1:7890"
                }),
            )
            .unwrap();
        // Echoing a legacy document while toggling `require_residential_asn` migrates cleanly
        // to Seatbelt instead of locking out `config set`.
        let mut echoed = store.load().unwrap().value().unwrap();
        echoed["require_residential_asn"] = serde_json::json!(true);
        let saved = store.save(echoed).unwrap();
        assert!(saved.require_residential_asn);
        assert_eq!(saved.schema, 3);
        assert_eq!(saved.network_backend, Some(NetworkBackendKind::PfKernel));
        assert_eq!(saved.country, "JP");

        // Partial `config set` patch preserves existing settings while toggling `require_residential_asn`.
        let patched = store
            .save(serde_json::json!({"require_residential_asn": false}))
            .unwrap();
        assert!(!patched.require_residential_asn);
        assert_eq!(patched.country, "JP");
        assert_eq!(patched.proxy_url, "http://127.0.0.1:7890");
        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn cli_proxy_read_filters_auth_values_and_never_updates_settings() {
        let root = std::env::temp_dir().join(format!("cli-settings-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        let path = root.join(".claude/settings.json");
        let before=br#"{"env":{"HTTP_PROXY":"http://127.0.0.1:7890","ANTHROPIC_API_KEY":"SYNTHETIC_KEY"}}"#;
        std::fs::write(&path, before).unwrap();
        let values = cli_proxy_overrides(&Reader, &root).unwrap();
        let out = serde_json::to_string(&values).unwrap();
        assert!(!out.contains("SYNTHETIC_KEY"));
        assert_eq!(values[0]["HTTP_PROXY"], "http://127.0.0.1:7890");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn emergency_pause_guard_bypasses_stalled_lock_and_reenables_managed_vpn_on_guard_resume() {
        let root = std::env::temp_dir().join(format!("cfg-emg-pause-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let storage = StateStore::new(crate::storage::Paths::new(&root).unwrap());
        let store = ConfigStore {
            storage: storage.clone(),
        };
        let mut initial = Config::default_for_new_install();
        initial.enabled = true;
        initial.guard_enabled = true;
        initial.vpn_source_mode = Some(agent_watch_core::vpn_profile::VpnSourceMode::Managed);
        initial.managed_vpn = Some(agent_watch_core::vpn_profile::ManagedVpnConfig {
            enabled: true,
            selected_node_id: Some("p1".into()),
            ..Default::default()
        });
        storage
            .atomic_json(&storage.paths.config(), &initial.value().unwrap())
            .unwrap();

        let _held_lock = storage.lock("operation", None).unwrap();
        store.emergency_pause_guard().unwrap();
        let paused = store.load().unwrap();
        assert!(!paused.guard_enabled);
        assert!(!paused.managed_vpn.as_ref().unwrap().enabled);
        drop(_held_lock);

        let resumed = store
            .save(serde_json::json!({"guard_enabled": true}))
            .unwrap();
        assert!(resumed.guard_enabled);
        assert!(resumed.managed_vpn.as_ref().unwrap().enabled);

        std::fs::write(storage.paths.config(), b"{corrupt_json").unwrap();
        store.emergency_pause_guard().unwrap();
        let recovered = store.load().unwrap();
        assert!(!recovered.guard_enabled);
        let _ = std::fs::remove_dir_all(root);
    }
}

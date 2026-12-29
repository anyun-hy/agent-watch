//! Owning production bridge for account switching. It builds a short-lived
//! DesktopRuntime per operation, avoiding self-referential borrows.
use crate::{
    accounts::AccountOs,
    audit_store::AuditSystem,
    commands::ReadRunner,
    controlled::Controller,
    desktop_native::{DesktopRuntime, NativeDesktop},
    network_client::{NetworkClient, Transport},
    services::ServiceSystem,
    storage::StateStore,
};
use agent_watch_core::error::{CoreError, Result};
use std::time::Instant;
pub struct AccountRuntimeHost<R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> {
    pub storage: StateStore,
    pub controller: Controller,
    pub desktop: NativeDesktop<R>,
    pub system: S,
    pub network: NetworkClient<T>,
}
impl<R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> AccountRuntimeHost<R, T, S> {
    fn runtime(&mut self) -> DesktopRuntime<'_, R, T, S> {
        DesktopRuntime {
            desktop: &mut self.desktop,
            system: &mut self.system,
            network: self.network.clone(),
            storage: self.storage.clone(),
            started: Instant::now(),
            cli: None,
        }
    }
}
impl<R: ReadRunner, T: Transport, S: AuditSystem + ServiceSystem> AccountOs
    for AccountRuntimeHost<R, T, S>
{
    fn claude_version(&mut self) -> Result<Option<String>> {
        let snapshot = crate::target_discovery::DiscoveryHandle::for_home(&self.storage.paths.home)
            .refresh(&self.desktop.runner, crate::native::now());
        if let Ok(record) = snapshot.select(agent_watch_core::processes::LaunchTarget::ClaudeDesktop, None) {
            if let Some(version) = record.app_version.as_ref().filter(|v| !v.is_empty()) {
                return Ok(Some(version.clone()));
            }
        }
        let v = crate::native::Observer {
            runner: &self.desktop.runner,
        }
        .environment()?;
        Ok(v.pointer("/claude_app/version")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned))
    }
    fn quit_claude(&mut self) -> Result<()> {
        self.desktop.quit(&self.storage.paths)?.confirm()
    }
    fn claude_running(&mut self) -> Result<bool> {
        Ok(!self.desktop.desktops()?.is_empty())
    }
    fn launch_claude(&mut self) -> Result<()> {
        let storage = self.storage.clone();
        let mut r = self.runtime();
        let controller = Controller::new(storage);
        controller.launch(&mut r).map(|_| ())
    }
    fn launch_claude_for_slot(&mut self, slot: &str) -> Result<()> {
        let storage = self.storage.clone();
        let mut r = self.runtime();
        let controller = Controller::new(storage);
        controller.launch_for_claude_slot(&mut r, Some(slot)).map(|_| ())
    }
    fn preflight(&mut self) -> Result<()> {
        let c = crate::config_store::ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        if !c.enabled {
            return Err(CoreError::new("disabled", "Agent Watch 已禁用"));
        }
        if c.effective_network_backend().is_pf_kernel() {
            crate::pf_enforcer::unfreeze_all_slots_temporarily_for_switch(&self.storage);
        }
        let mut r = self.runtime();
        use crate::controlled::DesktopSystem;
        let audit = r.full_audit()?;
        if audit["ready"] != true {
            return Err(CoreError::new(
                "preflight_not_ready",
                "当前环境未通过启动前核验",
            ));
        }
        Ok(())
    }
    fn preflight_for_slot(&mut self, slot: &str) -> Result<()> {
        let c = crate::config_store::ConfigStore {
            storage: self.storage.clone(),
        }
        .load()?;
        if !c.enabled {
            return Err(CoreError::new("disabled", "Agent Watch 已禁用"));
        }
        if c.effective_network_backend().is_pf_kernel() {
            if let Some(slot_dir) =
                crate::accounts::claude_slot_config_dir(&self.storage.paths.home, slot)
            {
                crate::pf_enforcer::unfreeze_webcache_dir_if_frozen(&self.storage, &slot_dir);
            }
        }
        let storage = self.storage.clone();
        let mut r = self.runtime();
        let controller = Controller::new(storage);
        controller.preflight_for_claude_slot(&mut r, slot)
    }
    fn active_cli_pids(&mut self) -> Result<Vec<u32>> {
        crate::process_exit::active_family_cli_pids(
            &self.desktop.runner,
            &self.storage.paths,
            "claude",
            true,
        )
    }
    fn active_standalone_cli_pids(&mut self) -> Result<Vec<u32>> {
        crate::process_exit::active_family_cli_pids(
            &self.desktop.runner,
            &self.storage.paths,
            "claude",
            false,
        )
    }
    fn verify_quiet_switch_passport(&mut self, target: &str) -> Result<()> {
        crate::slot_passport_store::verify_quiet_switch_slot_passport_gate(
            &self.storage,
            "claude",
            target,
        )
    }
    fn clone_file(&mut self, source: &std::path::Path, target: &std::path::Path) -> Result<bool> {
        crate::accounts::clone_regular_file(source, target)
    }
}

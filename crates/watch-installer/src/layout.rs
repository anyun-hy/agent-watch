//! Every path the flow touches, resolved once so tests can relocate all of
//! them to a fixture root.
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub home: PathBuf,
    pub app: PathBuf,
    pub system_root: PathBuf,
    pub system_plist: PathBuf,
    pub project: PathBuf,
    pub temporary: PathBuf,
    pub system_uid: u32,
}

impl Layout {
    pub fn new(
        home: PathBuf,
        app: PathBuf,
        system_root: PathBuf,
        system_plist: PathBuf,
        project: PathBuf,
        temporary: PathBuf,
        system_uid: u32,
    ) -> Self {
        Self {
            home,
            app,
            system_root,
            system_plist,
            project,
            temporary,
            system_uid,
        }
    }
    /// The real layout for the logged-in user, given the project root.
    ///
    /// `uid` is the human running the flow. The system helper is not theirs:
    /// it lives under `/Library` and is owned by root, so ownership checks
    /// must compare against root, never against the caller.
    pub fn for_current_user(project: PathBuf, _uid: u32) -> Self {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/".into()));
        Self::new(
            home,
            PathBuf::from("/Applications/Agent Watch.app"),
            PathBuf::from("/Library/Application Support/AgentWatch"),
            PathBuf::from("/Library/LaunchDaemons/io.local.watchpanel.timezone.plist"),
            project,
            PathBuf::from("/private/tmp"),
            0,
        )
    }
    pub fn base(&self) -> PathBuf {
        self.home.join("Library/Application Support/AgentWatch")
    }
    pub fn trash(&self) -> PathBuf {
        self.home.join(".Trash")
    }
    pub fn agent(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents/io.local.watchpanel.agent.plist")
    }
    pub fn updater(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents/io.local.watchpanel.update.plist")
    }
    pub fn legacy_agent(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents/io.local.claudewatch.agent.plist")
    }
    pub fn legacy_updater(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents/io.local.claudewatch.update.plist")
    }
    pub fn helper(&self) -> PathBuf {
        self.system_root.join("watch-admin.sh")
    }
    /// Everything Watch owns under the user's home. Nothing else is removed.
    pub fn data_paths(&self) -> Vec<PathBuf> {
        vec![
            self.base(),
            self.home.join("Library/Application Support/ClaudeWatch"),
            self.home
                .join("Library/Application Support/Claude Watch Accounts"),
            self.home.join(".cache/io.darwin.prefetch"),
            self.home.join(".cache/io.darwin.webcache"),
            self.home.join("Library/Preferences/io.local.watchpanel.plist"),
            self.home.join("Library/Logs/AgentWatch"),
            self.home.join("Library/Logs/ClaudeWatch"),
            self.home.join("Library/Caches/io.local.watchpanel"),
            self.home.join("Library/WebKit/io.local.watchpanel"),
            self.home.join("Library/HTTPStorages/io.local.watchpanel"),
            self.home
                .join("Library/Saved Application State/io.local.watchpanel.savedState"),
            self.home.join("Library/Containers/io.local.watchpanel"),
            self.home
                .join("Library/Application Scripts/io.local.watchpanel"),
        ]
    }
    pub fn agent_label(&self, uid: u32) -> String {
        format!("gui/{uid}/io.local.watchpanel.agent")
    }
    pub fn updater_label(&self, uid: u32) -> String {
        format!("gui/{uid}/io.local.watchpanel.update")
    }
    pub fn helper_label(&self) -> String {
        "system/io.local.watchpanel.timezone".into()
    }
    pub fn legacy_agent_label(&self, uid: u32) -> String {
        format!("gui/{uid}/io.local.claudewatch.agent")
    }
    pub fn legacy_updater_label(&self, uid: u32) -> String {
        format!("gui/{uid}/io.local.claudewatch.update")
    }
    pub fn legacy_helper_label(&self) -> String {
        "system/io.local.claudewatch.timezone".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_helper_belongs_to_root_not_to_the_caller() {
        let layout = Layout::for_current_user(PathBuf::from("/tmp/project"), 501);
        assert_eq!(
            layout.system_uid, 0,
            "the helper under /Library is root-owned; comparing it with the login uid blocks every reinstall"
        );
        assert_eq!(
            layout.helper(),
            PathBuf::from("/Library/Application Support/AgentWatch/watch-admin.sh")
        );
    }
}

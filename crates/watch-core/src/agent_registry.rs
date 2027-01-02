#![forbid(unsafe_code)]

//! Horizontal Axis (`AgentManifest`) for the Agent Watch Microkernel (§3.1, §3.2, §8.2).
//!
//! Each registered product declares ONLY:
//! - Canonical `AgentId`, display metadata, and non-ambiguous command aliases;
//! - Concrete `clients[]` (`ClientId`, `ClientRole`, bundle/CLI identifiers, shared data domains,
//!   native capabilities, network services, and Web origin if applicable);
//! - Optional `AgentAccountResourceSpec` (omitted completely for pure-CLI products like `example_cli`);
//! - Optional `LegacyAgentCompatSpec` isolated solely for historical config/vault/family migration.
//!
//! Presets, default security tiers, and policy checkboxes do NOT live on `AgentManifest`.
//! Unknown targets NEVER fall back to `CLAUDE_MANIFEST` or `clients.first()`.

use crate::error::{CoreError, Result};
use crate::processes::{LaunchTarget, Provider};
use crate::tag_config::{ANTIGRAVITY_RULE_DOMAINS, OPENAI_RULE_DOMAINS, PINNED_RULE_DOMAINS};
use serde::{Deserialize, Serialize};

/// Role of a client declared under an `AgentManifest` (§3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    Desktop,
    Ide,
    Cli,
    Web,
}

impl ClientRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Ide => "ide",
            Self::Cli => "cli",
            Self::Web => "web",
        }
    }
}

/// Pure native facts and operations a client/adapter can actually provide (§3.2, §3.4).
/// Never encodes `supports_<policy_id>` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeCapability {
    ProcessIdentity,
    SupervisedProcessTermination,
    VersionProbe,
    ClientLanguageFact,
    AccountLiveObserve,
    AccountArchiveReadWrite,
    AccountOAuthInteractive,
    AccountTokenJsonImport,
    AccountHotReload,
    IsolatedConcurrentCli,
    CliOnlyAuthReset,
    ExternalToolCoexistence,
    ControlledWebContainer,
    ConversationListExport,
    ConversationImportView,
    ConversationImportContinue,
}

impl NativeCapability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessIdentity => "process_identity",
            Self::SupervisedProcessTermination => "supervised_process_termination",
            Self::VersionProbe => "version_probe",
            Self::ClientLanguageFact => "client_language_fact",
            Self::AccountLiveObserve => "account_live_observe",
            Self::AccountArchiveReadWrite => "account_archive_read_write",
            Self::AccountOAuthInteractive => "account_oauth_interactive",
            Self::AccountTokenJsonImport => "account_token_json_import",
            Self::AccountHotReload => "account_hot_reload",
            Self::IsolatedConcurrentCli => "isolated_concurrent_cli",
            Self::CliOnlyAuthReset => "cli_only_auth_reset",
            Self::ExternalToolCoexistence => "external_tool_coexistence",
            Self::ControlledWebContainer => "controlled_web_container",
            Self::ConversationListExport => "conversation_list_export",
            Self::ConversationImportView => "conversation_import_view",
            Self::ConversationImportContinue => "conversation_import_continue",
        }
    }
}

/// Summary view of native account capabilities derived strictly from `clients[]` + `account_spec`
/// for UI controls and slot engine dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentSlotCapabilities {
    pub supports_live_capture: bool,
    pub supports_oauth_sheet: bool,
    pub supports_json_token_import: bool,
    pub supports_hot_reload: bool,
    pub supports_isolated_concurrent_cli: bool,
    pub supports_cli_only_reset: bool,
    pub supports_external_coexistence: bool,
    pub supports_controlled_browser: bool,
    pub fingerprint_badge_label: &'static str,
}

/// Declaration of one concrete client within a product (`(agent_id, client_id)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentClientManifest {
    pub client_id: &'static str,
    /// Protocol-boundary compatibility aliases normalized once at entry to `client_id` (§5.1).
    pub aliases: &'static [&'static str],
    pub role: ClientRole,
    pub role_label: &'static str,
    pub launch_target: Option<LaunchTarget>,
    pub provider: Option<Provider>,
    pub bundle_id: Option<&'static str>,
    pub cli_name: Option<&'static str>,
    /// Shared local credential/profile domain identifier when multiple clients share live disk auth.
    pub shared_data_domain: Option<&'static str>,
    pub services: &'static [&'static str],
    pub web_origin: Option<&'static str>,
    pub capabilities: &'static [NativeCapability],
}

/// Optional account & managed-directory specification for products that support account slots.
/// Pure-CLI products (`example_cli`) set `account_spec: None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentAccountResourceSpec {
    pub webcache_ns: &'static str,
    pub runtime_cache_ns: &'static str,
    pub fingerprint_badge_label: &'static str,
    pub extra_managed_rel_roots: &'static [&'static str],
}

/// Historical compatibility metadata separated from active capability matching (§3.2, §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyAgentCompatSpec {
    pub policy_family: &'static str,
    pub config_prefix: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentNetworkSpec {
    pub rule_domains: &'static [&'static str],
    pub probe_services: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentManifest {
    pub id: &'static str,
    pub display_name: &'static str,
    pub icon_key: &'static str,
    pub aliases: &'static [&'static str],
    pub providers: &'static [Provider],
    pub clients: &'static [AgentClientManifest],
    pub account_spec: Option<AgentAccountResourceSpec>,
    pub network: AgentNetworkSpec,
    pub legacy_compat: Option<LegacyAgentCompatSpec>,
}

impl AgentManifest {
    pub fn supports_accounts(&self) -> bool {
        self.account_spec.is_some()
    }

    pub fn has_capability(&self, cap: NativeCapability) -> bool {
        self.clients.iter().any(|c| c.capabilities.contains(&cap))
    }

    pub fn web_client(&self) -> Option<&AgentClientManifest> {
        self.clients.iter().find(|c| c.role == ClientRole::Web)
    }

    pub fn default_browser_url(&self) -> Option<&'static str> {
        self.web_client().and_then(|c| c.web_origin)
    }

    /// Resolves a protocol-boundary client token (`client_id`, `aliases`, `cli_name`,
    /// `launch_target`, or unambiguous `role`) to its unique canonical `AgentClientManifest`.
    /// Never defaults to `clients.first()` (§3.2, §5.1).
    pub fn resolve_client(&self, raw_client: &str) -> Result<&AgentClientManifest> {
        let cid = raw_client.trim();
        if cid.is_empty() {
            return Err(CoreError::new(
                "missing_target",
                &format!("产品 {} 请求缺少客户端标识", self.id),
            ));
        }
        let direct_matches: Vec<&AgentClientManifest> = self
            .clients
            .iter()
            .filter(|c| {
                c.client_id.eq_ignore_ascii_case(cid)
                    || c.aliases.iter().any(|al| al.eq_ignore_ascii_case(cid))
                    || c.cli_name.is_some_and(|n| n.eq_ignore_ascii_case(cid))
                    || c.launch_target
                        .is_some_and(|t| t.as_str().eq_ignore_ascii_case(cid))
            })
            .collect();
        if !direct_matches.is_empty() {
            return match direct_matches.as_slice() {
                [single] => Ok(*single),
                _ => Err(CoreError::new(
                    "ambiguous_client",
                    &format!(
                        "客户端标识 '{}' 在产品 {} 下匹配到多个客户端，请指定精确 client_id",
                        cid, self.id
                    ),
                )),
            };
        }

        let role_matches: Vec<&AgentClientManifest> = self
            .clients
            .iter()
            .filter(|c| c.role.as_str().eq_ignore_ascii_case(cid))
            .collect();
        match role_matches.as_slice() {
            [] => Err(CoreError::new(
                "unknown_client",
                &format!("产品 {} 下不存在客户端 '{}'", self.id, cid),
            )),
            [single] => Ok(*single),
            _ => Err(CoreError::new(
                "ambiguous_client",
                &format!(
                    "客户端角色 '{}' 在产品 {} 下匹配到多个客户端，请指定精确 client_id",
                    cid, self.id
                ),
            )),
        }
    }

    pub fn policy_family_id(&self) -> &'static str {
        self.legacy_compat
            .map(|c| c.policy_family)
            .unwrap_or(self.id)
    }

    pub fn legacy_config_prefix(&self) -> Option<&'static str> {
        self.legacy_compat.map(|c| c.config_prefix)
    }

    pub fn webcache_ns(&self) -> Option<&'static str> {
        self.account_spec
            .map(|a| a.webcache_ns)
            .filter(|s| !s.is_empty())
    }

    pub fn runtime_cache_ns(&self) -> Option<&'static str> {
        self.account_spec
            .map(|a| a.runtime_cache_ns)
            .filter(|s| !s.is_empty())
    }

    pub fn slot_capabilities(&self) -> Option<AgentSlotCapabilities> {
        let acc = self.account_spec?;
        Some(AgentSlotCapabilities {
            supports_live_capture: self.has_capability(NativeCapability::AccountLiveObserve),
            supports_oauth_sheet: self.has_capability(NativeCapability::AccountOAuthInteractive),
            supports_json_token_import: self
                .has_capability(NativeCapability::AccountTokenJsonImport),
            supports_hot_reload: self.has_capability(NativeCapability::AccountHotReload),
            supports_isolated_concurrent_cli: self
                .has_capability(NativeCapability::IsolatedConcurrentCli),
            supports_cli_only_reset: self.has_capability(NativeCapability::CliOnlyAuthReset),
            supports_external_coexistence: self
                .has_capability(NativeCapability::ExternalToolCoexistence),
            supports_controlled_browser: self.web_client().is_some()
                && self.has_capability(NativeCapability::ControlledWebContainer),
            fingerprint_badge_label: acc.fingerprint_badge_label,
        })
    }
}

const CLAUDE_CLIENTS: &[AgentClientManifest] = &[
    AgentClientManifest {
        client_id: "desktop",
        aliases: &["claude", "claude_desktop"],
        role: ClientRole::Desktop,
        role_label: "Claude Desktop",
        launch_target: Some(LaunchTarget::ClaudeDesktop),
        provider: Some(Provider::Claude),
        bundle_id: Some("com.anthropic.claudefordesktop"),
        cli_name: None,
        shared_data_domain: Some("claude_desktop_profile"),
        services: &["claude_web", "anthropic_api"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::ExternalToolCoexistence,
        ],
    },
    AgentClientManifest {
        client_id: "cli",
        aliases: &["claude_cli"],
        role: ClientRole::Cli,
        role_label: "Claude Code CLI",
        launch_target: Some(LaunchTarget::ClaudeCli),
        provider: Some(Provider::Claude),
        bundle_id: None,
        cli_name: Some("claude"),
        shared_data_domain: Some("claude_cli_slot_bucket"),
        services: &["anthropic_api"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::IsolatedConcurrentCli,
            NativeCapability::CliOnlyAuthReset,
            NativeCapability::ExternalToolCoexistence,
            NativeCapability::ConversationListExport,
            NativeCapability::ConversationImportView,
            NativeCapability::ConversationImportContinue,
        ],
    },
    AgentClientManifest {
        client_id: "web",
        aliases: &["claude_web"],
        role: ClientRole::Web,
        role_label: "Claude Isolated Web",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: None,
        shared_data_domain: None,
        services: &["claude_web"],
        web_origin: Some("https://claude.ai"),
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::ControlledWebContainer,
        ],
    },
];

const CHATGPT_CLIENTS: &[AgentClientManifest] = &[
    AgentClientManifest {
        client_id: "chatgpt_desktop",
        aliases: &["chatgpt"],
        role: ClientRole::Desktop,
        role_label: "ChatGPT Desktop",
        launch_target: Some(LaunchTarget::ChatgptDesktop),
        provider: Some(Provider::Chatgpt),
        bundle_id: Some("com.openai.chat"),
        cli_name: None,
        shared_data_domain: Some("codex_shared_home"),
        services: &["chatgpt_web", "openai_api"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::AccountTokenJsonImport,
            NativeCapability::ConversationListExport,
        ],
    },
    AgentClientManifest {
        client_id: "codex_desktop",
        aliases: &["codex_app"],
        role: ClientRole::Desktop,
        role_label: "Codex Desktop",
        launch_target: Some(LaunchTarget::CodexDesktop),
        provider: Some(Provider::Codex),
        bundle_id: Some("com.openai.codex"),
        cli_name: None,
        shared_data_domain: Some("codex_shared_home"),
        services: &["chatgpt_web", "openai_api"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::AccountTokenJsonImport,
            NativeCapability::ConversationListExport,
            NativeCapability::ConversationImportView,
            NativeCapability::ConversationImportContinue,
        ],
    },
    AgentClientManifest {
        client_id: "cli",
        aliases: &["codex_cli"],
        role: ClientRole::Cli,
        role_label: "Codex CLI",
        launch_target: Some(LaunchTarget::CodexCli),
        provider: Some(Provider::Codex),
        bundle_id: None,
        cli_name: Some("codex"),
        shared_data_domain: Some("codex_shared_home"),
        services: &["chatgpt_web", "openai_api"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::AccountTokenJsonImport,
            NativeCapability::ConversationListExport,
            NativeCapability::ConversationImportView,
            NativeCapability::ConversationImportContinue,
        ],
    },
    AgentClientManifest {
        client_id: "web",
        aliases: &["chatgpt_web"],
        role: ClientRole::Web,
        role_label: "ChatGPT Isolated Web",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: None,
        shared_data_domain: None,
        services: &["chatgpt_web"],
        web_origin: Some("https://chatgpt.com"),
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::ControlledWebContainer,
        ],
    },
];

const ANTIGRAVITY_CLIENTS: &[AgentClientManifest] = &[
    AgentClientManifest {
        client_id: "desktop",
        aliases: &["antigravity", "antigravity_desktop"],
        role: ClientRole::Desktop,
        role_label: "Antigravity",
        launch_target: Some(LaunchTarget::AntigravityDesktop),
        provider: Some(Provider::Antigravity),
        bundle_id: Some("com.google.antigravity"),
        cli_name: None,
        shared_data_domain: Some("antigravity_vscdb"),
        services: &["google_antigravity"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::AccountOAuthInteractive,
            NativeCapability::AccountTokenJsonImport,
            NativeCapability::AccountHotReload,
            NativeCapability::ExternalToolCoexistence,
            NativeCapability::ConversationListExport,
        ],
    },
    AgentClientManifest {
        client_id: "ide",
        aliases: &["antigravity_ide"],
        role: ClientRole::Ide,
        role_label: "Antigravity IDE",
        launch_target: Some(LaunchTarget::AntigravityIde),
        provider: Some(Provider::AntigravityIde),
        bundle_id: Some("com.google.antigravity-ide"),
        cli_name: None,
        shared_data_domain: Some("antigravity_ide_vscdb"),
        services: &["google_antigravity"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::AccountOAuthInteractive,
            NativeCapability::AccountTokenJsonImport,
            NativeCapability::AccountHotReload,
            NativeCapability::ExternalToolCoexistence,
        ],
    },
    AgentClientManifest {
        client_id: "cli",
        aliases: &["antigravity_cli", "agy_cli"],
        role: ClientRole::Cli,
        role_label: "agy CLI",
        launch_target: Some(LaunchTarget::AntigravityCli),
        provider: Some(Provider::Antigravity),
        bundle_id: None,
        cli_name: Some("agy"),
        shared_data_domain: Some("antigravity_cli_profile"),
        services: &["google_antigravity"],
        web_origin: None,
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::SupervisedProcessTermination,
            NativeCapability::VersionProbe,
            NativeCapability::ClientLanguageFact,
            NativeCapability::AccountLiveObserve,
            NativeCapability::AccountArchiveReadWrite,
            NativeCapability::IsolatedConcurrentCli,
        ],
    },
    AgentClientManifest {
        client_id: "web",
        aliases: &["antigravity_web"],
        role: ClientRole::Web,
        role_label: "Antigravity OAuth Isolated Web",
        launch_target: None,
        provider: None,
        bundle_id: None,
        cli_name: None,
        shared_data_domain: None,
        services: &["google_antigravity"],
        web_origin: Some("https://accounts.google.com"),
        capabilities: &[
            NativeCapability::ProcessIdentity,
            NativeCapability::ControlledWebContainer,
        ],
    },
];

pub const CLAUDE_MANIFEST: AgentManifest = AgentManifest {
    id: "claude",
    display_name: "Claude",
    icon_key: "claude",
    aliases: &[],
    providers: &[Provider::Claude],
    clients: CLAUDE_CLIENTS,
    account_spec: Some(AgentAccountResourceSpec {
        webcache_ns: "claude",
        runtime_cache_ns: "claude",
        fingerprint_badge_label: "ant-did",
        extra_managed_rel_roots: &[
            ".cache/io.darwin.webcache/claude",
            "Library/Application Support/AgentWatch/switcher/runtime-cache/claude",
        ],
    }),
    network: AgentNetworkSpec {
        rule_domains: &PINNED_RULE_DOMAINS,
        probe_services: &["claude", "api"],
    },
    legacy_compat: Some(LegacyAgentCompatSpec {
        policy_family: "claude",
        config_prefix: "claude",
    }),
};

pub const CHATGPT_MANIFEST: AgentManifest = AgentManifest {
    id: "chatgpt",
    display_name: "ChatGPT / Codex",
    icon_key: "chatgpt",
    aliases: &["openai", "gpt", "codex"],
    providers: &[Provider::Chatgpt, Provider::Codex, Provider::Openai],
    clients: CHATGPT_CLIENTS,
    account_spec: Some(AgentAccountResourceSpec {
        webcache_ns: "openai",
        runtime_cache_ns: "chatgpt",
        fingerprint_badge_label: "inst",
        extra_managed_rel_roots: &[
            ".cache/io.darwin.prefetch/codex-ws",
            "Library/Application Support/AgentWatch/switcher/runtime-cache/chatgpt",
        ],
    }),
    network: AgentNetworkSpec {
        rule_domains: &OPENAI_RULE_DOMAINS,
        probe_services: &["chatgpt", "openai_api"],
    },
    legacy_compat: Some(LegacyAgentCompatSpec {
        policy_family: "openai",
        config_prefix: "gpt",
    }),
};

pub const ANTIGRAVITY_MANIFEST: AgentManifest = AgentManifest {
    id: "antigravity",
    display_name: "Antigravity",
    icon_key: "antigravity",
    aliases: &["agy"],
    providers: &[Provider::Antigravity, Provider::AntigravityIde],
    clients: ANTIGRAVITY_CLIENTS,
    account_spec: Some(AgentAccountResourceSpec {
        webcache_ns: "antigravity",
        runtime_cache_ns: "antigravity",
        fingerprint_badge_label: "mach-id",
        extra_managed_rel_roots: &[
            ".cache/io.darwin.webcache/antigravity/cli_profiles",
            "Library/Application Support/AgentWatch/switcher/runtime-cache/antigravity",
        ],
    }),
    network: AgentNetworkSpec {
        rule_domains: &ANTIGRAVITY_RULE_DOMAINS,
        probe_services: &["antigravity"],
    },
    legacy_compat: Some(LegacyAgentCompatSpec {
        policy_family: "antigravity",
        config_prefix: "agy",
    }),
};

pub const AGENT_MANIFESTS: &[&AgentManifest] = &[
    &CLAUDE_MANIFEST,
    &CHATGPT_MANIFEST,
    &ANTIGRAVITY_MANIFEST,
];

/// Historical `agent_flags` suffixes accepted ONLY by the one-time legacy config migration reader (§8.2).
pub const LEGACY_AGENT_FLAG_SUFFIXES: &[&str] = &[
    "require_guard_lease",
    "require_english",
    "require_exit_before_switch",
    "require_desktop_cli_same_account",
    "require_verified_version",
    "auto_adopt_desktop",
    "require_residential_asn",
    "require_location_off",
    "require_browser_location_off",
    "require_ipv6_off",
    "require_pinned_rules",
    "require_dns",
    "require_stun",
];

/// Parses a legacy `"{prefix}_{suffix}"` key into `(canonical_agent_id, canonical_policy_id)`.
pub fn parse_legacy_agent_flag_key(key: &str) -> Option<(&'static str, &'static str)> {
    for manifest in AGENT_MANIFESTS {
        let Some(prefix) = manifest.legacy_config_prefix() else {
            continue;
        };
        if let Some(rest) = key.strip_prefix(prefix).and_then(|r| r.strip_prefix('_')) {
            if let Some(&static_suf) = LEGACY_AGENT_FLAG_SUFFIXES.iter().find(|&&s| s == rest) {
                return Some((
                    manifest.id,
                    crate::microkernel_catalog::canonical_policy_id(static_suf),
                ));
            }
        }
    }
    None
}

pub fn lookup_agent_manifest(raw: &str) -> Option<&'static AgentManifest> {
    let key = raw.trim();
    if key.is_empty() {
        return None;
    }
    AGENT_MANIFESTS.iter().copied().find(|m| {
        m.id.eq_ignore_ascii_case(key)
            || m.aliases.iter().any(|al| al.eq_ignore_ascii_case(key))
            || m.legacy_compat.is_some_and(|c| {
                c.policy_family.eq_ignore_ascii_case(key)
                    || c.config_prefix.eq_ignore_ascii_case(key)
            })
    })
}

pub fn require_agent_manifest(raw: Option<&str>) -> Result<&'static AgentManifest> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(CoreError::new(
            "missing_target",
            "请求缺少明确的目标 Agent 产品标识",
        ));
    };
    lookup_agent_manifest(trimmed).ok_or_else(|| {
        CoreError::new(
            "unknown_agent",
            &format!("未知或未注册的 Agent 产品标识: '{trimmed}'"),
        )
    })
}

/// Resolves the `AgentManifest` and `AgentClientManifest` for a concrete `LaunchTarget`
/// WITHOUT falling back to `CLAUDE_MANIFEST`.
pub fn try_manifest_for_target(
    target: LaunchTarget,
) -> Option<(&'static AgentManifest, &'static AgentClientManifest)> {
    for manifest in AGENT_MANIFESTS {
        for client in manifest.clients {
            if client.launch_target == Some(target) {
                return Some((manifest, client));
            }
        }
    }
    None
}

pub fn require_manifest_for_target(
    target: LaunchTarget,
) -> Result<(&'static AgentManifest, &'static AgentClientManifest)> {
    try_manifest_for_target(target).ok_or_else(|| {
        CoreError::new(
            "unknown_client",
            &format!("启动目标 {} 未在活动产品目录中注册", target.as_str()),
        )
    })
}

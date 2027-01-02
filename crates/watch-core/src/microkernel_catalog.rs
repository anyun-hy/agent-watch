#![forbid(unsafe_code)]

//! Microkernel Two-Axis Orthogonal Catalog (`AgentManifest` × `FeatureDeclaration` / `PolicyRowDeclaration`)
//! and Preset Proposal Engine (`PresetDeclaration`).
//!
//! Architectural Contracts (§1, §3, §4, §11):
//! 1. Horizontal axis (`AgentManifest`) declares ONLY product identity, clients, roles,
//!    native capabilities, network services, and resource layout — zero policy rows or default tiers.
//! 2. Vertical axis (`FeatureDeclaration` & `PolicyRowDeclaration`) declares ONLY required
//!    roles/capabilities, lifecycle phases, value domains, dependencies, and pure rule bindings —
//!    zero product names.
//! 3. Preset directory (`PresetDeclaration`) produces one-time edit proposals (`PolicyId -> PolicyValue`).
//!    Clearing or mutating presets never alters saved user selections or runtime resolution.
//! 4. Assembly order (`Agent` first vs `Feature` first vs merged in reverse order) and display-name
//!    changes produce identical applicability, `catalog_revision` semantics, and effective policies.

use crate::agent_registry::{
    AgentClientManifest, AgentManifest, ClientRole, NativeCapability, AGENT_MANIFESTS,
};
use crate::error::{CoreError, Result};
use crate::policy::PolicyCatalog;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Canonical lifecycle phases in strict execution order (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecyclePhase {
    Register = 0,
    Match = 1,
    Configure = 2,
    Preflight = 3,
    Launch = 4,
    Runtime = 5,
    Switch = 6,
    Anomaly = 7,
    Recover = 8,
    Exit = 9,
    Retire = 10,
}

impl LifecyclePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Match => "match",
            Self::Configure => "configure",
            Self::Preflight => "preflight",
            Self::Launch => "launch",
            Self::Runtime => "runtime",
            Self::Switch => "switch",
            Self::Anomaly => "anomaly",
            Self::Recover => "recover",
            Self::Exit => "exit",
            Self::Retire => "retire",
        }
    }
}

/// Typed value stored in a `(AgentId, PolicyId)` matrix cell (§4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyValue {
    Bool(bool),
    Text(String),
    Int(i64),
}

impl PolicyValue {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Bool(b) => Value::Bool(*b),
            Self::Text(s) => Value::String(s.clone()),
            Self::Int(n) => json!(*n),
        }
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        match v {
            Value::Bool(b) => Some(Self::Bool(*b)),
            Value::String(s) => Some(Self::Text(s.clone())),
            Value::Number(n) => n.as_i64().map(Self::Int),
            _ => None,
        }
    }
}

/// Value domain constraint for one `PolicyRowDeclaration`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyValueDomain {
    Boolean,
    Enum(&'static [&'static str]),
    IntRange { min: i64, max: i64 },
    BoundedText { max_len: usize },
}

impl PolicyValueDomain {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Boolean => "boolean",
            Self::Enum(_) => "enum",
            Self::IntRange { .. } => "integer",
            Self::BoundedText { .. } => "text",
        }
    }

    pub fn validate(&self, value: &PolicyValue, allowed_subset: Option<&[String]>) -> bool {
        match (self, value) {
            (Self::Boolean, PolicyValue::Bool(_)) => true,
            (Self::Enum(choices), PolicyValue::Text(s)) => {
                if !choices.contains(&s.as_str()) {
                    return false;
                }
                if let Some(sub) = allowed_subset {
                    return sub.iter().any(|a| a == s);
                }
                true
            }
            (Self::IntRange { min, max }, PolicyValue::Int(n)) => n >= min && n <= max,
            (Self::BoundedText { max_len }, PolicyValue::Text(s)) => {
                !s.chars().any(char::is_control) && s.chars().count() <= *max_len
            }
            _ => false,
        }
    }
}

/// UI presentation grouping for vertical policy rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRowGroup {
    Privilege,
    NetworkGate,
    RiskAction,
    Collaboration,
}

impl PolicyRowGroup {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Privilege => "privilege",
            Self::NetworkGate => "network_gate",
            Self::RiskAction => "risk_action",
            Self::Collaboration => "collaboration",
        }
    }
}

/// Pure applicability predicate for a `FeatureDeclaration` or `PolicyRowDeclaration`.
/// Evaluates strictly against an `AgentManifest`'s roles, account support, and native capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityRequirement {
    /// At least one client must match one of these roles (empty = any role).
    pub any_of_roles: &'static [ClientRole],
    /// Product must declare `account_spec` (multi-account slot/archive support).
    pub requires_account_support: bool,
    /// Product must simultaneously declare a GUI client (`Desktop` or `Ide`) AND a `Cli` client.
    pub requires_gui_and_cli_pair: bool,
    /// Every listed capability must be provided by at least one matching client.
    pub all_of_capabilities: &'static [NativeCapability],
    /// At least one of these capabilities must be provided (empty = no disjunction needed).
    pub any_of_capabilities: &'static [NativeCapability],
}

impl CapabilityRequirement {
    pub const ANY_CLIENT: Self = Self {
        any_of_roles: &[
            ClientRole::Desktop,
            ClientRole::Ide,
            ClientRole::Cli,
            ClientRole::Web,
        ],
        requires_account_support: false,
        requires_gui_and_cli_pair: false,
        all_of_capabilities: &[NativeCapability::ProcessIdentity],
        any_of_capabilities: &[],
    };
}

/// Static declaration of one configurable policy row (`PolicyId`) owned by a `FeatureDeclaration`.
#[derive(Debug, Clone)]
pub struct PolicyRowDeclaration {
    pub policy_id: &'static str,
    pub feature_id: &'static str,
    /// Historical `agent_flags` suffix (if any) used ONLY by the one-time legacy config reader.
    pub legacy_flag_suffix: Option<&'static str>,
    /// Historical risk criterion ID (e.g. `"dns"` for `"risk_action.dns"`).
    pub risk_criterion_id: Option<&'static str>,
    pub group: PolicyRowGroup,
    pub title: &'static str,
    pub detail: &'static str,
    pub symbol: &'static str,
    pub domain: PolicyValueDomain,
    /// Unconfigured baseline behavior when the cell is absent in `policy_cells` and no legacy
    /// migration value exists (never auto-written to disk on discovery/registration!).
    pub unset_effective_fallback: PolicyValue,
    pub requirement: CapabilityRequirement,
    pub depends_on_policies: &'static [&'static str],
    pub conflicts_with_policies: &'static [&'static str],
    /// Values that require explicit user confirmation when newly enabled (e.g. `"force"`).
    pub confirm_required_values: &'static [&'static str],
}

/// Mode describing how a feature's support cell is summarized in the feature-applicability table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureSupportMode {
    Standard,
    MandatoryWhenApplicable,
    PerAccountVerified,
    RiskResponseGrading,
}

impl FeatureSupportMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::MandatoryWhenApplicable => "mandatory_when_applicable",
            Self::PerAccountVerified => "per_account_verified",
            Self::RiskResponseGrading => "risk_response_grading",
        }
    }
}

/// A sample owned by a vertical feature during the listed lifecycle phases.
#[derive(Debug, Clone, Serialize)]
pub struct FeatureFactRequirement {
    pub kind: crate::scheduler::FactKind,
    pub phases: &'static [LifecyclePhase],
    pub max_age_secs: u64,
    pub policy: Option<&'static str>,
    pub optional_without_policy_in: Option<LifecyclePhase>,
}

/// Receipts returned by the owning service for a completed operation.
#[derive(Debug, Clone, Serialize)]
pub struct FeatureReceiptRequirement {
    pub phase: LifecyclePhase,
    pub receipts: &'static [&'static str],
}

/// Static declaration of one vertical public feature (`FeatureId`, §3.3).
#[derive(Debug, Clone)]
pub struct FeatureDeclaration {
    pub feature_id: &'static str,
    pub version: &'static str,
    pub title: &'static str,
    pub owner_service: &'static str,
    pub support_mode: FeatureSupportMode,
    pub phases: &'static [LifecyclePhase],
    pub facts: &'static [FeatureFactRequirement],
    pub service_receipts: &'static [FeatureReceiptRequirement],
    pub depends_on_features: &'static [&'static str],
    pub requirement: CapabilityRequirement,
    pub rule_ids: &'static [&'static str],
    pub policy_ids: &'static [&'static str],
}

/// Calculated applicability of a `FeatureDeclaration` for one `AgentManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FeatureApplicability {
    Supported {
        affected_clients: Vec<String>,
    },
    Required {
        affected_clients: Vec<String>,
    },
    PerAccountVerified {
        affected_clients: Vec<String>,
    },
    WarnOnly {
        affected_clients: Vec<String>,
        reason_code: String,
    },
    Unsupported {
        reason_code: String,
    },
    NotApplicable {
        reason_code: String,
    },
}

/// Calculated applicability of a `(AgentId, PolicyId)` cell (§4.2, §10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CellApplicability {
    Supported {
        affected_clients: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_values: Vec<String>,
    },
    PartiallySupported {
        affected_clients: Vec<String>,
        missing_clients: Vec<String>,
        reason_code: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_values: Vec<String>,
    },
    Unsupported {
        reason_code: String,
    },
    NotApplicable {
        reason_code: String,
    },
}

impl CellApplicability {
    pub fn is_editable(&self) -> bool {
        matches!(
            self,
            Self::Supported { .. } | Self::PartiallySupported { .. }
        )
    }

    pub fn allowed_enum_values(&self) -> Option<&[String]> {
        match self {
            Self::Supported { allowed_values, .. }
            | Self::PartiallySupported { allowed_values, .. }
                if !allowed_values.is_empty() =>
            {
                Some(allowed_values.as_slice())
            }
            _ => None,
        }
    }

    pub fn reason_code(&self) -> Option<&str> {
        match self {
            Self::Supported { .. } => None,
            Self::PartiallySupported { reason_code, .. }
            | Self::Unsupported { reason_code }
            | Self::NotApplicable { reason_code } => Some(reason_code.as_str()),
        }
    }

    pub fn affected_clients(&self) -> &[String] {
        match self {
            Self::Supported {
                affected_clients, ..
            }
            | Self::PartiallySupported {
                affected_clients, ..
            } => affected_clients.as_slice(),
            Self::Unsupported { .. } | Self::NotApplicable { .. } => &[],
        }
    }
}

/// One preset template in the Preset Proposal Directory (§4.5).
/// Never contains product names, account IDs, environment values, or runtime branches.
#[derive(Debug, Clone)]
pub struct PresetDeclaration {
    pub preset_id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub symbol: &'static str,
    pub suggestions: &'static [(&'static str, bool)],
    pub suggested_risk_action: &'static str,
}

/// First-run onboarding suggestion pairing (read ONLY by onboarding UI preview, never at runtime).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnboardingPresetHint {
    pub agent_id: &'static str,
    pub recommended_preset_id: &'static str,
}

pub const ONBOARDING_PRESET_HINTS: &[OnboardingPresetHint] = &[
    OnboardingPresetHint {
        agent_id: "claude",
        recommended_preset_id: "strict_s",
    },
    OnboardingPresetHint {
        agent_id: "chatgpt",
        recommended_preset_id: "standard_a",
    },
    OnboardingPresetHint {
        agent_id: "antigravity",
        recommended_preset_id: "lightweight_b",
    },
];

const RISK_ACTION_CHOICES: &[&str] = &["force", "close", "warn"];

pub const POLICY_ROW_DECLARATIONS: &[PolicyRowDeclaration] = &[
    PolicyRowDeclaration {
        policy_id: "strict_heartbeat",
        feature_id: "process_discovery",
        legacy_flag_suffix: Some("require_guard_lease"),
        risk_criterion_id: None,
        group: PolicyRowGroup::Privilege,
        title: "附加严格心跳",
        detail: "守护后台失联或保护心跳未就绪时拦截启动；基础内核身份与 PF 校验始终保留",
        symbol: "shield.lefthalf.filled",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_english",
        feature_id: "host_environment_hygiene",
        legacy_flag_suffix: Some("require_english"),
        risk_criterion_id: None,
        group: PolicyRowGroup::Privilege,
        title: "客户端首选英语",
        detail: "核对系统与客户端首选语言事实为英文 (en-US)",
        symbol: "character.bubble",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: false,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::ClientLanguageFact],
            any_of_capabilities: &[],
        },
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_exit_on_switch",
        feature_id: "account_switching",
        legacy_flag_suffix: Some("require_exit_before_switch"),
        risk_criterion_id: None,
        group: PolicyRowGroup::Privilege,
        title: "切换前完全退出",
        detail: "开启时强制确认客户端进程树完全退出后再切号；关闭且客户端原生支持热重载时允许在线热切",
        symbol: "power.circle",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(true),
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::AccountArchiveReadWrite],
            any_of_capabilities: &[],
        },
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_same_account",
        feature_id: "account_switching",
        legacy_flag_suffix: Some("require_desktop_cli_same_account"),
        risk_criterion_id: None,
        group: PolicyRowGroup::Privilege,
        title: "桌面与 CLI 同号",
        detail: "核对同产品桌面端与 CLI 登录身份一致；客户端无 CLI 时自动标为不适用",
        symbol: "link.badge.plus",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: true,
            requires_gui_and_cli_pair: true,
            all_of_capabilities: &[NativeCapability::AccountLiveObserve],
            any_of_capabilities: &[],
        },
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "confirm_new_version",
        feature_id: "process_discovery",
        legacy_flag_suffix: Some("require_verified_version"),
        risk_criterion_id: None,
        group: PolicyRowGroup::Privilege,
        title: "未验证版本确认",
        detail: "客户端升级至未登记版本时在启动或切号前要求明确确认",
        symbol: "checkmark.seal",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: false,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::VersionProbe],
            any_of_capabilities: &[],
        },
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "adopt_external",
        feature_id: "process_discovery",
        legacy_flag_suffix: Some("auto_adopt_desktop"),
        risk_criterion_id: None,
        group: PolicyRowGroup::Privilege,
        title: "外部启动自动纳管",
        detail: "从 Dock 或终端直接启动客户端时按可信内核身份复核并纳入通道监督",
        symbol: "sparkles.rectangle.stack",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_residential_asn",
        feature_id: "egress_residence",
        legacy_flag_suffix: Some("require_residential_asn"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "住宅 ASN 要求",
        detail: "共享出口观测事实，各产品列独立判定是否要求原生家庭宽带 ASN",
        symbol: "building.2",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_system_location_off",
        feature_id: "host_environment_hygiene",
        legacy_flag_suffix: Some("require_location_off"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "系统定位关闭",
        detail: "核对 macOS CoreLocation 系统地理定位总开关已关闭",
        symbol: "location.slash",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_browser_location_off",
        feature_id: "host_environment_hygiene",
        legacy_flag_suffix: Some("require_browser_location_off"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "浏览器定位关闭",
        detail: "核对宿主浏览器与受控隔离浏览器网站定位权限关闭",
        symbol: "safari",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_ipv6_off",
        feature_id: "host_environment_hygiene",
        legacy_flag_suffix: Some("require_ipv6_off"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "IPv6 关闭",
        detail: "核对目标所在网络上下文已关闭 IPv6 防旁路直连",
        symbol: "network.slash",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_routing",
        feature_id: "routing_verification",
        legacy_flag_suffix: Some("require_pinned_rules"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "代理分流覆盖",
        detail: "仅核对当前产品适用服务的必检域名分流与负载均衡跳 IP 风险",
        symbol: "arrow.triangle.branch",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_dns",
        feature_id: "dns_verification",
        legacy_flag_suffix: Some("require_dns"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "DNS 出口检查",
        detail: "启动前核验符合用途和实际路径的新鲜 DNS 递归出口证据",
        symbol: "server.rack",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "require_webrtc",
        feature_id: "webrtc_verification",
        legacy_flag_suffix: Some("require_stun"),
        risk_criterion_id: None,
        group: PolicyRowGroup::NetworkGate,
        title: "UDP / STUN / WebRTC 检查",
        detail: "启动前核验原生 STUN / WebRTC 公网候选与实测 HTTP 出口一致",
        symbol: "waveform.path.ecg",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "conversation_sync",
        feature_id: "conversation_sync",
        legacy_flag_suffix: None,
        risk_criterion_id: None,
        group: PolicyRowGroup::Collaboration,
        title: "跨账号会话同步",
        detail: "允许在本产品已归档账号间选择指定对话定向同步；默认关闭，勾选本身不自动复制数据",
        symbol: "arrow.left.arrow.right.square",
        domain: PolicyValueDomain::Boolean,
        unset_effective_fallback: PolicyValue::Bool(false),
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::AccountArchiveReadWrite],
            any_of_capabilities: &[
                NativeCapability::ConversationListExport,
                NativeCapability::ConversationImportView,
                NativeCapability::ConversationImportContinue,
            ],
        },
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &[],
    },
    PolicyRowDeclaration {
        policy_id: "risk_action.ip",
        feature_id: "anomaly_response",
        legacy_flag_suffix: None,
        risk_criterion_id: Some("ip"),
        group: PolicyRowGroup::RiskAction,
        title: "出口 IP 变化处置",
        detail: "运行中出口公网 IP 偏离会话基线时的进程响应动作",
        symbol: "globe.badge.chevron.backward",
        domain: PolicyValueDomain::Enum(RISK_ACTION_CHOICES),
        unset_effective_fallback: PolicyValue::Text(String::new()),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &["force"],
    },
    PolicyRowDeclaration {
        policy_id: "risk_action.cn",
        feature_id: "anomaly_response",
        legacy_flag_suffix: None,
        risk_criterion_id: Some("cn"),
        group: PolicyRowGroup::RiskAction,
        title: "地区 / 城市 / 机房漂移处置",
        detail: "运行中命中中国大陆出口、跨城跳变、运营商 ASN 变化或机房标记时的进程响应动作",
        symbol: "mappin.slash.circle",
        domain: PolicyValueDomain::Enum(RISK_ACTION_CHOICES),
        unset_effective_fallback: PolicyValue::Text(String::new()),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &["force"],
    },
    PolicyRowDeclaration {
        policy_id: "risk_action.dns",
        feature_id: "dns_verification",
        legacy_flag_suffix: None,
        risk_criterion_id: Some("dns"),
        group: PolicyRowGroup::RiskAction,
        title: "DNS 风险处置",
        detail: "运行期 DNS 递归出口偏离会话基线或出现泄漏风险时的进程响应动作",
        symbol: "exclamationmark.shield",
        domain: PolicyValueDomain::Enum(RISK_ACTION_CHOICES),
        unset_effective_fallback: PolicyValue::Text(String::new()),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &["force"],
    },
    PolicyRowDeclaration {
        policy_id: "risk_action.webrtc",
        feature_id: "webrtc_verification",
        legacy_flag_suffix: None,
        risk_criterion_id: Some("webrtc"),
        group: PolicyRowGroup::RiskAction,
        title: "WebRTC 风险处置",
        detail: "运行期 STUN / WebRTC 公网候选偏离会话基线时的进程响应动作",
        symbol: "wifi.exclamationmark",
        domain: PolicyValueDomain::Enum(RISK_ACTION_CHOICES),
        unset_effective_fallback: PolicyValue::Text(String::new()),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &["force"],
    },
    PolicyRowDeclaration {
        policy_id: "risk_action.session",
        feature_id: "anomaly_response",
        legacy_flag_suffix: None,
        risk_criterion_id: Some("session"),
        group: PolicyRowGroup::RiskAction,
        title: "受管会话未确认处置",
        detail: "运行中进程未能维持有效受管会话或本地隧道校验失败时的进程响应动作",
        symbol: "lock.trianglebadge.exclamationmark",
        domain: PolicyValueDomain::Enum(RISK_ACTION_CHOICES),
        unset_effective_fallback: PolicyValue::Text(String::new()),
        requirement: CapabilityRequirement::ANY_CLIENT,
        depends_on_policies: &[],
        conflicts_with_policies: &[],
        confirm_required_values: &["force"],
    },
];

const PREFLIGHT_LAUNCH_RUNTIME: &[LifecyclePhase] = &[
    LifecyclePhase::Preflight,
    LifecyclePhase::Launch,
    LifecyclePhase::Runtime,
];
const PREFLIGHT_LAUNCH: &[LifecyclePhase] = &[LifecyclePhase::Preflight, LifecyclePhase::Launch];
const ENVIRONMENT_PHASES: &[LifecyclePhase] = &[
    LifecyclePhase::Preflight,
    LifecyclePhase::Launch,
    LifecyclePhase::Runtime,
    LifecyclePhase::Switch,
];

const fn fact(
    kind: crate::scheduler::FactKind,
    phases: &'static [LifecyclePhase],
    max_age_secs: u64,
    policy: Option<&'static str>,
) -> FeatureFactRequirement {
    FeatureFactRequirement { kind, phases, max_age_secs, policy, optional_without_policy_in: None }
}

use crate::scheduler::FactKind;

pub const FEATURE_DECLARATIONS: &[FeatureDeclaration] = &[
    FeatureDeclaration {
        feature_id: "process_discovery",
        version: "1.0.0",
        title: "进程识别与外部纳管",
        owner_service: "target_discovery",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
            LifecyclePhase::Exit,
        ],
        facts: &[
            fact(FactKind::ProcessInventory, PREFLIGHT_LAUNCH_RUNTIME, 5, None),
            fact(FactKind::ClientVersion, PREFLIGHT_LAUNCH_RUNTIME, 60, Some("confirm_new_version")),
        ],
        service_receipts: &[
            FeatureReceiptRequirement { phase: LifecyclePhase::Launch, receipts: &["daemon_admission_reservation", "pf_enforcement_receipt"] },
            FeatureReceiptRequirement { phase: LifecyclePhase::Runtime, receipts: &["supervised_instance_observed", "pf_enforcement_receipt"] },
        ],
        depends_on_features: &[],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["process_identity_bound", "verified_version_gate"],
        policy_ids: &["strict_heartbeat", "confirm_new_version", "adopt_external"],
    },
    FeatureDeclaration {
        feature_id: "vault_and_recovery",
        version: "1.0.0",
        title: "归档加密与事务恢复",
        owner_service: "encrypted_vault",
        support_mode: FeatureSupportMode::MandatoryWhenApplicable,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Switch,
            LifecyclePhase::Recover,
            LifecyclePhase::Retire,
        ],
        facts: &[],
        service_receipts: &[
            FeatureReceiptRequirement { phase: LifecyclePhase::Recover, receipts: &["account_recovery_readback"] },
        ],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::AccountArchiveReadWrite],
            any_of_capabilities: &[],
        },
        rule_ids: &["vault_aead_integrity", "transaction_journal_idempotency"],
        policy_ids: &[],
    },
    FeatureDeclaration {
        feature_id: "account_switching",
        version: "1.0.0",
        title: "账号切换",
        owner_service: "account_engine",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Preflight,
            LifecyclePhase::Switch,
            LifecyclePhase::Recover,
            LifecyclePhase::Exit,
        ],
        facts: &[
            fact(FactKind::AccountLiveIdentity, &[LifecyclePhase::Preflight, LifecyclePhase::Switch], 15, None),
        ],
        service_receipts: &[
            FeatureReceiptRequirement { phase: LifecyclePhase::Switch, receipts: &["native_apply_readback", "archive_index_v2_commit"] },
        ],
        depends_on_features: &["process_discovery", "vault_and_recovery"],
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::AccountArchiveReadWrite],
            any_of_capabilities: &[],
        },
        rule_ids: &["same_account_consistency", "quiesced_or_hot_reload_switch"],
        policy_ids: &["require_exit_on_switch", "require_same_account"],
    },
    FeatureDeclaration {
        feature_id: "account_environment",
        version: "1.0.0",
        title: "账号独立环境",
        owner_service: "slot_passport_store",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
            LifecyclePhase::Switch,
            LifecyclePhase::Recover,
        ],
        facts: &[
            fact(FactKind::ArchiveEnvironmentPassport, ENVIRONMENT_PHASES, 30, None),
            fact(FactKind::ControlledEgress, ENVIRONMENT_PHASES, 30, None),
        ],
        service_receipts: &[],
        depends_on_features: &["account_switching"],
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli, ClientRole::Web],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::AccountArchiveReadWrite],
            any_of_capabilities: &[],
        },
        rule_ids: &["archive_passport_gate", "archive_environment_isolation"],
        policy_ids: &[],
    },
    FeatureDeclaration {
        feature_id: "controlled_browser",
        version: "1.0.0",
        title: "隔离浏览器与目录托管",
        owner_service: "controlled_browser",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
            LifecyclePhase::Switch,
            LifecyclePhase::Exit,
        ],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Web],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::ControlledWebContainer],
            any_of_capabilities: &[],
        },
        rule_ids: &["web_container_isolation", "resource_custody_serial"],
        policy_ids: &[],
    },
    FeatureDeclaration {
        feature_id: "host_environment_hygiene",
        version: "1.0.0",
        title: "本机环境防漏核验",
        owner_service: "audit",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
        ],
        facts: &[
            fact(FactKind::SystemLocation, PREFLIGHT_LAUNCH, 30, Some("require_system_location_off")),
            fact(FactKind::BrowserLocation, PREFLIGHT_LAUNCH, 30, Some("require_browser_location_off")),
            fact(FactKind::Ipv6State, PREFLIGHT_LAUNCH, 30, Some("require_ipv6_off")),
            fact(FactKind::ClientLanguage, PREFLIGHT_LAUNCH, 60, Some("require_english")),
        ],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &[
            "system_location_off",
            "browser_location_off",
            "ipv6_off",
            "client_preferred_english",
        ],
        policy_ids: &[
            "require_english",
            "require_system_location_off",
            "require_browser_location_off",
            "require_ipv6_off",
        ],
    },
    FeatureDeclaration {
        feature_id: "routing_verification",
        version: "1.0.0",
        title: "代理与隧道分流核验",
        owner_service: "rules",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
        ],
        facts: &[
            fact(FactKind::ProxyRoutingTable, PREFLIGHT_LAUNCH_RUNTIME, 30, Some("require_routing")),
        ],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["service_routing_coverage", "no_load_balance_ip_hop"],
        policy_ids: &["require_routing"],
    },
    FeatureDeclaration {
        feature_id: "egress_residence",
        version: "1.0.0",
        title: "出口归属与住宅 ASN 核验",
        owner_service: "channel_supervisor",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
            LifecyclePhase::Anomaly,
            LifecyclePhase::Recover,
        ],
        facts: &[
            fact(FactKind::ControlledEgress, PREFLIGHT_LAUNCH_RUNTIME, 30, None),
        ],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["egress_residence_stability", "residential_asn_gate"],
        policy_ids: &["require_residential_asn"],
    },
    FeatureDeclaration {
        feature_id: "dns_verification",
        version: "1.0.0",
        title: "DNS 出口核验",
        owner_service: "channel_supervisor",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
            LifecyclePhase::Anomaly,
            LifecyclePhase::Recover,
        ],
        facts: &[
            FeatureFactRequirement { optional_without_policy_in: Some(LifecyclePhase::Runtime), ..fact(FactKind::DnsExit, PREFLIGHT_LAUNCH_RUNTIME, 60, Some("require_dns")) },
        ],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["dns_egress_consistency"],
        policy_ids: &["require_dns", "risk_action.dns"],
    },
    FeatureDeclaration {
        feature_id: "webrtc_verification",
        version: "1.0.0",
        title: "UDP / STUN / WebRTC 核验",
        owner_service: "channel_supervisor",
        support_mode: FeatureSupportMode::Standard,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Preflight,
            LifecyclePhase::Launch,
            LifecyclePhase::Runtime,
            LifecyclePhase::Anomaly,
            LifecyclePhase::Recover,
        ],
        facts: &[
            FeatureFactRequirement { optional_without_policy_in: Some(LifecyclePhase::Runtime), ..fact(FactKind::WebRtcStun, PREFLIGHT_LAUNCH_RUNTIME, 60, Some("require_webrtc")) },
        ],
        service_receipts: &[],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["webrtc_candidate_consistency"],
        policy_ids: &["require_webrtc", "risk_action.webrtc"],
    },
    FeatureDeclaration {
        feature_id: "anomaly_response",
        version: "1.0.0",
        title: "异常响应",
        owner_service: "channel_supervisor",
        support_mode: FeatureSupportMode::RiskResponseGrading,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Runtime,
            LifecyclePhase::Anomaly,
            LifecyclePhase::Recover,
        ],
        facts: &[],
        service_receipts: &[
            FeatureReceiptRequirement { phase: LifecyclePhase::Anomaly, receipts: &["pf_cutoff_receipt", "process_disposition_receipt"] },
        ],
        depends_on_features: &["process_discovery"],
        requirement: CapabilityRequirement::ANY_CLIENT,
        rule_ids: &["criteria_combination_severity", "pf_cutoff_before_process"],
        policy_ids: &["risk_action.ip", "risk_action.cn", "risk_action.session"],
    },
    FeatureDeclaration {
        feature_id: "conversation_sync",
        version: "1.0.0",
        title: "跨账号对话同步",
        owner_service: "conversation_sync",
        support_mode: FeatureSupportMode::PerAccountVerified,
        phases: &[
            LifecyclePhase::Register,
            LifecyclePhase::Match,
            LifecyclePhase::Configure,
            LifecyclePhase::Switch,
            LifecyclePhase::Recover,
            LifecyclePhase::Retire,
        ],
        facts: &[],
        service_receipts: &[],
        depends_on_features: &["account_switching", "vault_and_recovery"],
        requirement: CapabilityRequirement {
            any_of_roles: &[ClientRole::Desktop, ClientRole::Ide, ClientRole::Cli],
            requires_account_support: true,
            requires_gui_and_cli_pair: false,
            all_of_capabilities: &[NativeCapability::AccountArchiveReadWrite],
            any_of_capabilities: &[
                NativeCapability::ConversationListExport,
                NativeCapability::ConversationImportView,
                NativeCapability::ConversationImportContinue,
            ],
        },
        rule_ids: &["conversation_payload_only_no_credentials"],
        policy_ids: &["conversation_sync"],
    },
];

/// Original 13 boolean switches covered by presets (§4.5).
/// `conversation_sync` is deliberately excluded so presets NEVER enable or overwrite it!
const STRICT_S_SWITCHES: &[(&str, bool)] = &[
    ("strict_heartbeat", true),
    ("require_english", true),
    ("require_exit_on_switch", true),
    ("require_same_account", true),
    ("confirm_new_version", true),
    ("adopt_external", true),
    ("require_residential_asn", false),
    ("require_system_location_off", true),
    ("require_browser_location_off", true),
    ("require_ipv6_off", true),
    ("require_routing", true),
    ("require_dns", false),
    ("require_webrtc", false),
];

const STANDARD_A_SWITCHES: &[(&str, bool)] = &[
    ("strict_heartbeat", false),
    ("require_english", false),
    ("require_exit_on_switch", true),
    ("require_same_account", false),
    ("confirm_new_version", false),
    ("adopt_external", true),
    ("require_residential_asn", false),
    ("require_system_location_off", false),
    ("require_browser_location_off", false),
    ("require_ipv6_off", false),
    ("require_routing", false),
    ("require_dns", false),
    ("require_webrtc", false),
];

const LIGHTWEIGHT_B_SWITCHES: &[(&str, bool)] = &[
    ("strict_heartbeat", false),
    ("require_english", false),
    ("require_exit_on_switch", false),
    ("require_same_account", false),
    ("confirm_new_version", false),
    ("adopt_external", true),
    ("require_residential_asn", false),
    ("require_system_location_off", false),
    ("require_browser_location_off", false),
    ("require_ipv6_off", false),
    ("require_routing", false),
    ("require_dns", false),
    ("require_webrtc", false),
];

pub const PRESET_DECLARATIONS: &[PresetDeclaration] = &[
    PresetDeclaration {
        preset_id: "strict_s",
        title: "严格 S",
        summary: "建议开启附加心跳、英文环境、退出切号、双端同号、新版本确认、外部纳管、定位/IPv6关闭与分流覆盖，异常处置建议强退",
        symbol: "shield.checkered",
        suggestions: STRICT_S_SWITCHES,
        suggested_risk_action: "force",
    },
    PresetDeclaration {
        preset_id: "standard_a",
        title: "标准 A",
        summary: "建议开启退出后切号与外部自动纳管，异常处置建议正常退出",
        symbol: "checkmark.shield",
        suggestions: STANDARD_A_SWITCHES,
        suggested_risk_action: "close",
    },
    PresetDeclaration {
        preset_id: "lightweight_b",
        title: "轻量 B",
        summary: "建议开启外部自动纳管，允许受支持客户端热切与轻量开发，异常处置建议正常退出",
        symbol: "bolt.horizontal.circle",
        suggestions: LIGHTWEIGHT_B_SWITCHES,
        suggested_risk_action: "close",
    },
];

/// Validated, order-independent two-axis catalog snapshot (§1.1, §3.2, §3.3, §11.3).
#[derive(Debug, Clone)]
pub struct CatalogRegistry {
    agents: Vec<AgentManifest>,
    features: Vec<FeatureDeclaration>,
    policies: Vec<PolicyRowDeclaration>,
    presets: Vec<PresetDeclaration>,
    catalog_revision: String,
}

impl CatalogRegistry {
    /// Production singleton validated at startup.
    pub fn production() -> &'static Self {
        static PROD: OnceLock<CatalogRegistry> = OnceLock::new();
        PROD.get_or_init(|| {
            let agents: Vec<AgentManifest> = AGENT_MANIFESTS.iter().map(|m| (**m).clone()).collect();
            Self::assemble(
                agents,
                FEATURE_DECLARATIONS.to_vec(),
                POLICY_ROW_DECLARATIONS.to_vec(),
                PRESET_DECLARATIONS.to_vec(),
            )
            .expect("production two-axis CatalogRegistry must pass static contract validation")
        })
    }

    /// Assembles and validates any set of horizontal agents, vertical features/policies,
    /// and optional presets. Supports empty catalogs, reordered declarations, pure-CLI
    /// test agents (`example_cli`), Claude-removed subsets, and 100×200 synthetic matrices.
    pub fn assemble(
        agents: Vec<AgentManifest>,
        features: Vec<FeatureDeclaration>,
        policies: Vec<PolicyRowDeclaration>,
        presets: Vec<PresetDeclaration>,
    ) -> Result<Self> {
        // 1. Validate horizontal AgentManifests (unique IDs, aliases, clients, namespaces)
        let mut seen_agent_ids = BTreeSet::new();
        let mut seen_aliases = BTreeMap::<String, String>::new();
        let mut seen_webcache_ns = BTreeMap::<String, String>::new();
        let mut seen_runtime_ns = BTreeMap::<String, String>::new();

        for agent in &agents {
            let aid = agent.id.trim();
            if aid.is_empty() || !is_clean_identifier(aid) {
                return Err(CoreError::new(
                    "invalid_agent_manifest",
                    &format!("产品 ID 非法: '{aid}'"),
                ));
            }
            if !seen_agent_ids.insert(aid.to_ascii_lowercase()) {
                return Err(CoreError::new(
                    "duplicate_agent_id",
                    &format!("检测到重复注册的产品 ID: {aid}"),
                ));
            }
            if let Some(prev) = seen_aliases.insert(aid.to_ascii_lowercase(), aid.to_owned()) {
                return Err(CoreError::new(
                    "duplicate_agent_alias",
                    &format!("产品 ID '{aid}' 与已注册别名冲突 ({prev})"),
                ));
            }
            for &alias in agent.aliases {
                let norm = alias.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return Err(CoreError::new(
                        "invalid_agent_alias",
                        &format!("产品 {aid} 存在空白别名"),
                    ));
                }
                if let Some(prev) = seen_aliases.insert(norm.clone(), aid.to_owned()) {
                    if !prev.eq_ignore_ascii_case(aid) {
                        return Err(CoreError::new(
                            "duplicate_agent_alias",
                            &format!("别名 '{alias}' 同时指向产品 {prev} 与 {aid}"),
                        ));
                    }
                }
            }
            if agent.clients.is_empty() {
                return Err(CoreError::new(
                    "agent_missing_clients",
                    &format!("产品 {aid} 至少需要声明一个客户端规格"),
                ));
            }
            let mut seen_client_ids = BTreeSet::new();
            let mut seen_client_tokens = BTreeMap::<String, String>::new();
            for client in agent.clients {
                let cid = client.client_id.trim();
                if cid.is_empty() || !is_clean_identifier(cid) {
                    return Err(CoreError::new(
                        "invalid_client_id",
                        &format!("产品 {aid} 的客户端 ID 非法: '{cid}'"),
                    ));
                }
                if !seen_client_ids.insert(cid.to_ascii_lowercase()) {
                    return Err(CoreError::new(
                        "duplicate_client_id",
                        &format!("产品 {aid} 存在重复客户端 ID: {cid}"),
                    ));
                }
                if let Some(prev) =
                    seen_client_tokens.insert(cid.to_ascii_lowercase(), cid.to_owned())
                {
                    return Err(CoreError::new(
                        "duplicate_client_alias",
                        &format!("产品 {aid} 的客户端 ID '{cid}' 与客户端别名冲突 ({prev})"),
                    ));
                }
                for &cal in client.aliases {
                    let norm_al = cal.trim().to_ascii_lowercase();
                    if norm_al.is_empty() {
                        return Err(CoreError::new(
                            "invalid_client_alias",
                            &format!("产品 {aid} 客户端 {cid} 存在空白别名"),
                        ));
                    }
                    if let Some(prev) = seen_client_tokens.insert(norm_al, cid.to_owned()) {
                        if !prev.eq_ignore_ascii_case(cid) {
                            return Err(CoreError::new(
                                "duplicate_client_alias",
                                &format!(
                                    "产品 {aid} 内客户端别名 '{cal}' 同时指向 {prev} 与 {cid}"
                                ),
                            ));
                        }
                    }
                }
                if client.role == ClientRole::Web && client.web_origin.is_none() {
                    return Err(CoreError::new(
                        "web_client_missing_origin",
                        &format!("产品 {aid} 的 Web 客户端 {cid} 缺少合法的 https 源地址声明"),
                    ));
                }
            }
            if let Some(ref acc) = agent.account_spec {
                if !acc.webcache_ns.is_empty() {
                    if let Some(prev) =
                        seen_webcache_ns.insert(acc.webcache_ns.to_owned(), aid.to_owned())
                    {
                        return Err(CoreError::new(
                            "duplicate_resource_namespace",
                            &format!(
                                "webcache 命名空间 '{}' 在 {prev} 与 {aid} 之间冲突",
                                acc.webcache_ns
                            ),
                        ));
                    }
                }
                if !acc.runtime_cache_ns.is_empty() {
                    if let Some(prev) =
                        seen_runtime_ns.insert(acc.runtime_cache_ns.to_owned(), aid.to_owned())
                    {
                        return Err(CoreError::new(
                            "duplicate_resource_namespace",
                            &format!(
                                "runtime-cache 命名空间 '{}' 在 {prev} 与 {aid} 之间冲突",
                                acc.runtime_cache_ns
                            ),
                        ));
                    }
                }
            }
        }

        // 2. Validate vertical FeatureDeclarations (unique IDs, monotonic phases, acyclic dependencies)
        let mut feature_map = BTreeMap::<&str, &FeatureDeclaration>::new();
        for feat in &features {
            let fid = feat.feature_id.trim();
            if fid.is_empty() || !is_clean_identifier(fid) {
                return Err(CoreError::new(
                    "invalid_feature_id",
                    &format!("公共功能 ID 非法: '{fid}'"),
                ));
            }
            if feature_map.insert(fid, feat).is_some() {
                return Err(CoreError::new(
                    "duplicate_feature_id",
                    &format!("检测到重复注册的公共功能 ID: {fid}"),
                ));
            }
            if feat.phases.is_empty() {
                return Err(CoreError::new(
                    "feature_missing_phases",
                    &format!("公共功能 {fid} 未声明参与阶段"),
                ));
            }
            for win in feat.phases.windows(2) {
                if win[0] >= win[1] {
                    return Err(CoreError::new(
                        "catalog_phase_inversion",
                        &format!(
                            "公共功能 {fid} 阶段声明出现倒置或重复: {} -> {}",
                            win[0].as_str(),
                            win[1].as_str()
                        ),
                    ));
                }
            }
            if feat.facts.iter().any(|fact| {
                fact.max_age_secs == 0 || fact.phases.is_empty()
                    || fact.phases.iter().any(|phase| !feat.phases.contains(phase))
                    || fact.policy.is_some_and(|policy| !feat.policy_ids.contains(&policy))
                    || fact.optional_without_policy_in.is_some_and(|phase| !fact.phases.contains(&phase))
            }) || feat.service_receipts.iter().any(|requirement| {
                !feat.phases.contains(&requirement.phase)
                    || requirement.receipts.is_empty()
                    || requirement.receipts.iter().any(|receipt| !is_clean_identifier(receipt))
            }) {
                return Err(CoreError::new("invalid_feature_phase_contract", &format!("公共功能 {fid} 的事实或回执声明无效")));
            }

        }

        for feat in &features {
            for &dep in feat.depends_on_features {
                if !feature_map.contains_key(dep) {
                    return Err(CoreError::new(
                        "missing_feature_dependency",
                        &format!("公共功能 {} 依赖的 {} 未注册", feat.feature_id, dep),
                    ));
                }
            }
        }
        detect_dependency_cycles(
            feature_map.keys().copied(),
            |id| feature_map.get(id).map(|f| f.depends_on_features).unwrap_or(&[]),
            "catalog_feature_dependency_cycle",
        )?;

        // 3. Validate vertical PolicyRowDeclarations (unique IDs, valid domains, owner feature, acyclic deps)
        let mut policy_map = BTreeMap::<&str, &PolicyRowDeclaration>::new();
        for row in &policies {
            let pid = row.policy_id.trim();
            if pid.is_empty() || !is_clean_policy_id(pid) {
                return Err(CoreError::new(
                    "invalid_policy_id",
                    &format!("权限行 ID 非法: '{pid}'"),
                ));
            }
            if policy_map.insert(pid, row).is_some() {
                return Err(CoreError::new(
                    "duplicate_policy_id",
                    &format!("检测到重复注册的权限行 ID: {pid}"),
                ));
            }
            if !features.is_empty() && !feature_map.contains_key(row.feature_id) {
                return Err(CoreError::new(
                    "policy_missing_owner_feature",
                    &format!("权限行 {pid} 归属的公共功能 {} 未注册", row.feature_id),
                ));
            }
            match &row.domain {
                PolicyValueDomain::Enum(choices) if choices.is_empty() => {
                    return Err(CoreError::new(
                        "invalid_policy_domain",
                        &format!("枚举权限行 {pid} 候选值不能为空"),
                    ));
                }
                PolicyValueDomain::IntRange { min, max } if min > max => {
                    return Err(CoreError::new(
                        "invalid_policy_domain",
                        &format!("整数权限行 {pid} 范围 [{min}, {max}] 无效"),
                    ));
                }
                PolicyValueDomain::BoundedText { max_len } if *max_len == 0 || *max_len > 16_384 => {
                    return Err(CoreError::new(
                        "invalid_policy_domain",
                        &format!("文本权限行 {pid} 长度上限 {max_len} 无效"),
                    ));
                }
                _ => {}
            }
        }

        for row in &policies {
            for &dep in row.depends_on_policies {
                if !policy_map.contains_key(dep) {
                    return Err(CoreError::new(
                        "missing_policy_dependency",
                        &format!("权限行 {} 依赖的权限行 {} 未注册", row.policy_id, dep),
                    ));
                }
            }
            for &conf in row.conflicts_with_policies {
                if conf == row.policy_id || !policy_map.contains_key(conf) {
                    return Err(CoreError::new(
                        "invalid_policy_conflict",
                        &format!("权限行 {} 互斥声明 {} 无效", row.policy_id, conf),
                    ));
                }
            }
        }
        detect_dependency_cycles(
            policy_map.keys().copied(),
            |id| policy_map.get(id).map(|p| p.depends_on_policies).unwrap_or(&[]),
            "catalog_policy_dependency_cycle",
        )?;

        // 4. Validate Presets (unique preset IDs; never fail if optional rows were retired, just validate types)
        let mut seen_presets = BTreeSet::new();
        for pre in &presets {
            if pre.preset_id.trim().is_empty() || !seen_presets.insert(pre.preset_id) {
                return Err(CoreError::new(
                    "duplicate_preset_id",
                    &format!("预设模板 ID 重复或无效: '{}'", pre.preset_id),
                ));
            }
        }

        let catalog_revision =
            compute_canonical_catalog_revision(&agents, &features, &policies, &presets);

        Ok(Self {
            agents,
            features,
            policies,
            presets,
            catalog_revision,
        })
    }

    /// Order-independent, display-name-independent semantic revision of the two-axis catalog (§4.6, §11.3, T29).
    pub fn catalog_revision(&self) -> &str {
        &self.catalog_revision
    }

    pub fn agents(&self) -> &[AgentManifest] {
        &self.agents
    }

    pub fn features(&self) -> &[FeatureDeclaration] {
        &self.features
    }

    pub fn policies(&self) -> &[PolicyRowDeclaration] {
        &self.policies
    }

    pub fn presets(&self) -> &[PresetDeclaration] {
        &self.presets
    }

    pub fn agent(&self, raw_id_or_alias: &str) -> Option<&AgentManifest> {
        let key = raw_id_or_alias.trim();
        if key.is_empty() {
            return None;
        }
        self.agents.iter().find(|a| {
            a.id.eq_ignore_ascii_case(key)
                || a.aliases.iter().any(|al| al.eq_ignore_ascii_case(key))
        })
    }

    pub fn require_agent(&self, raw_id_or_alias: Option<&str>) -> Result<&AgentManifest> {
        let Some(raw) = raw_id_or_alias.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(CoreError::new(
                "missing_target",
                "请求缺少明确的目标 Agent 产品标识",
            ));
        };
        self.agent(raw).ok_or_else(|| {
            CoreError::new(
                "unknown_agent",
                &format!("未知或未注册的 Agent 产品标识: '{raw}'"),
            )
        })
    }

    /// Resolves an exact `(AgentManifest, Option<AgentClientManifest>)` without ever
    /// defaulting to `clients.first()` or `claude` (§3.2, §5.1, T02, R24).
    pub fn resolve_target(
        &self,
        raw_agent: Option<&str>,
        raw_client: Option<&str>,
        require_unique_client: bool,
    ) -> Result<(&AgentManifest, Option<&AgentClientManifest>)> {
        let agent = self.require_agent(raw_agent)?;
        if let Some(cid) = raw_client.map(str::trim).filter(|s| !s.is_empty()) {
            let resolved = agent.resolve_client(cid)?;
            return Ok((agent, Some(resolved)));
        }

        if require_unique_client {
            match agent.clients {
                [single] => Ok((agent, Some(single))),
                _ => Err(CoreError::new(
                    "ambiguous_client",
                    &format!(
                        "产品 {} 含多个客户端，当前动作必须显式指定唯一 client_id",
                        agent.id
                    ),
                )),
            }
        } else {
            Ok((agent, None))
        }
    }

    pub fn feature(&self, feature_id: &str) -> Option<&FeatureDeclaration> {
        let key = feature_id.trim();
        self.features.iter().find(|f| f.feature_id == key)
    }

    pub fn policy(&self, policy_id: &str) -> Option<&PolicyRowDeclaration> {
        let key = canonical_policy_id(policy_id);
        self.policies.iter().find(|p| p.policy_id == key)
    }

    pub fn preset(&self, preset_id: &str) -> Option<&PresetDeclaration> {
        let key = preset_id.trim();
        self.presets
            .iter()
            .find(|p| p.preset_id.eq_ignore_ascii_case(key) || legacy_preset_alias(key) == Some(p.preset_id))
    }

    /// Computes feature applicability purely by matching `FeatureDeclaration.requirement`
    /// against `AgentManifest` (§0 Table 1, §3.3).
    pub fn evaluate_feature_applicability(
        &self,
        agent: &AgentManifest,
        feature: &FeatureDeclaration,
    ) -> FeatureApplicability {
        // Check transitive feature dependencies first
        for &dep_id in feature.depends_on_features {
            let Some(dep_feat) = self.feature(dep_id) else {
                return FeatureApplicability::Unsupported {
                    reason_code: "missing_feature_provider".into(),
                };
            };
            match self.evaluate_feature_applicability(agent, dep_feat) {
                FeatureApplicability::NotApplicable { reason_code } => {
                    return FeatureApplicability::NotApplicable { reason_code };
                }
                FeatureApplicability::Unsupported { reason_code } => {
                    return FeatureApplicability::Unsupported { reason_code };
                }
                _ => {}
            }
        }

        let matched = evaluate_requirement(agent, &feature.requirement);
        match matched {
            RequirementOutcome::NotApplicable(code) => FeatureApplicability::NotApplicable {
                reason_code: code.into(),
            },
            RequirementOutcome::Unsupported(code) => FeatureApplicability::Unsupported {
                reason_code: code.into(),
            },
            RequirementOutcome::Matched {
                supporting_clients, ..
            } => match feature.support_mode {
                FeatureSupportMode::MandatoryWhenApplicable => FeatureApplicability::Required {
                    affected_clients: supporting_clients,
                },
                FeatureSupportMode::PerAccountVerified => {
                    FeatureApplicability::PerAccountVerified {
                        affected_clients: supporting_clients,
                    }
                }
                FeatureSupportMode::RiskResponseGrading => {
                    let can_terminate = agent.clients.iter().any(|c| {
                        c.capabilities
                            .contains(&NativeCapability::SupervisedProcessTermination)
                    });
                    if can_terminate {
                        FeatureApplicability::Supported {
                            affected_clients: supporting_clients,
                        }
                    } else {
                        FeatureApplicability::WarnOnly {
                            affected_clients: supporting_clients,
                            reason_code: "client_warn_only_no_process_termination".into(),
                        }
                    }
                }
                FeatureSupportMode::Standard => FeatureApplicability::Supported {
                    affected_clients: supporting_clients,
                },
            },
        }
    }

    /// Computes `(AgentId, PolicyId)` cell applicability purely from `AgentManifest` × `PolicyRowDeclaration` (§4.2).
    pub fn evaluate_cell_applicability(
        &self,
        agent: &AgentManifest,
        row: &PolicyRowDeclaration,
    ) -> CellApplicability {
        if let Some(feat) = self.feature(row.feature_id) {
            match self.evaluate_feature_applicability(agent, feat) {
                FeatureApplicability::NotApplicable { reason_code } => {
                    return CellApplicability::NotApplicable { reason_code };
                }
                FeatureApplicability::Unsupported { reason_code } => {
                    return CellApplicability::Unsupported { reason_code };
                }
                _ => {}
            }
        } else if !self.features.is_empty() {
            return CellApplicability::Unsupported {
                reason_code: "feature_retired_or_missing".into(),
            };
        }

        let allowed_values: Vec<String> = match &row.domain {
            PolicyValueDomain::Enum(choices) if row.risk_criterion_id.is_some() => {
                let can_terminate = agent.clients.iter().any(|c| {
                    c.capabilities
                        .contains(&NativeCapability::SupervisedProcessTermination)
                });
                if can_terminate {
                    choices.iter().map(|s| (*s).to_owned()).collect()
                } else {
                    vec!["warn".to_owned()]
                }
            }
            PolicyValueDomain::Enum(choices) => choices.iter().map(|s| (*s).to_owned()).collect(),
            _ => Vec::new(),
        };

        match evaluate_requirement(agent, &row.requirement) {
            RequirementOutcome::NotApplicable(code) => CellApplicability::NotApplicable {
                reason_code: code.into(),
            },
            RequirementOutcome::Unsupported(code) => CellApplicability::Unsupported {
                reason_code: code.into(),
            },
            RequirementOutcome::Matched {
                supporting_clients,
                missing_role_clients,
            } => {
                if missing_role_clients.is_empty() {
                    CellApplicability::Supported {
                        affected_clients: supporting_clients,
                        allowed_values,
                    }
                } else {
                    CellApplicability::PartiallySupported {
                        affected_clients: supporting_clients,
                        missing_clients: missing_role_clients,
                        reason_code: "partial_client_capability_coverage".into(),
                        allowed_values,
                    }
                }
            }
        }
    }

    /// Resolves the fallback risk action for an agent & criterion when no explicit cell is set.
    pub fn unset_risk_action_fallback(&self, agent: &AgentManifest, criterion_id: &str) -> String {
        let can_terminate = agent.clients.iter().any(|c| {
            c.capabilities
                .contains(&NativeCapability::SupervisedProcessTermination)
        });
        if !can_terminate {
            return "warn".into();
        }
        if let Some(fam) = agent
            .legacy_compat
            .as_ref()
            .and_then(|lc| PolicyCatalog::family(lc.policy_family))
        {
            return PolicyCatalog::fallback_action(fam, criterion_id).to_owned();
        }
        PolicyCatalog::criterion(criterion_id)
            .and_then(|c| c.default_action)
            .unwrap_or("close")
            .to_owned()
    }
}

enum RequirementOutcome {
    Matched {
        supporting_clients: Vec<String>,
        missing_role_clients: Vec<String>,
    },
    NotApplicable(&'static str),
    Unsupported(&'static str),
}

fn evaluate_requirement(
    agent: &AgentManifest,
    req: &CapabilityRequirement,
) -> RequirementOutcome {
    if req.requires_account_support && agent.account_spec.is_none() {
        return RequirementOutcome::NotApplicable("agent_has_no_account_subsystem");
    }
    if req.requires_gui_and_cli_pair {
        let has_gui = agent
            .clients
            .iter()
            .any(|c| matches!(c.role, ClientRole::Desktop | ClientRole::Ide));
        let has_cli = agent.clients.iter().any(|c| c.role == ClientRole::Cli);
        if !(has_gui && has_cli) {
            return RequirementOutcome::NotApplicable("agent_lacks_dual_desktop_and_cli_roles");
        }
    }

    let role_candidates: Vec<&AgentClientManifest> = agent
        .clients
        .iter()
        .filter(|c| req.any_of_roles.is_empty() || req.any_of_roles.contains(&c.role))
        .collect();
    if role_candidates.is_empty() {
        return RequirementOutcome::NotApplicable("no_client_matches_applicable_role");
    }

    let mut supporting = Vec::new();
    let mut missing = Vec::new();
    for client in &role_candidates {
        let has_all = req
            .all_of_capabilities
            .iter()
            .all(|cap| client.capabilities.contains(cap));
        let has_any = req.any_of_capabilities.is_empty()
            || req
                .any_of_capabilities
                .iter()
                .any(|cap| client.capabilities.contains(cap));
        if has_all && has_any {
            supporting.push(client.client_id.to_owned());
        } else if client.role != ClientRole::Web {
            missing.push(client.client_id.to_owned());
        }
    }

    if supporting.is_empty() {
        RequirementOutcome::Unsupported("native_capability_not_provided")
    } else {
        RequirementOutcome::Matched {
            supporting_clients: supporting,
            missing_role_clients: missing,
        }
    }
}

/// Maps both canonical Blueprint §4.3 `PolicyId`s and legacy worktree suffixes to canonical `PolicyId`.
pub fn canonical_policy_id(raw: &str) -> &str {
    match raw.trim() {
        "require_guard_lease" => "strict_heartbeat",
        "require_exit_before_switch" => "require_exit_on_switch",
        "require_desktop_cli_same_account" => "require_same_account",
        "require_verified_version" => "confirm_new_version",
        "auto_adopt_desktop" => "adopt_external",
        "require_location_off" => "require_system_location_off",
        "require_pinned_rules" => "require_routing",
        "require_stun" => "require_webrtc",
        other => other,
    }
}

fn legacy_preset_alias(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tier_s" | "s" | "strict" => Some("strict_s"),
        "tier_a" | "a" | "standard" => Some("standard_a"),
        "tier_b" | "b" | "lightweight" => Some("lightweight_b"),
        _ => None,
    }
}

fn is_clean_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_clean_policy_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn detect_dependency_cycles<'a, I, F>(
    nodes: I,
    edges_of: F,
    err_code: &'static str,
) -> Result<()>
where
    I: IntoIterator<Item = &'a str>,
    F: Fn(&'a str) -> &'a [&'a str],
{
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state = BTreeMap::<&'a str, u8>::new();
    let all_nodes: Vec<&'a str> = nodes.into_iter().collect();

    fn dfs<'a, F: Fn(&'a str) -> &'a [&'a str]>(
        u: &'a str,
        edges_of: &F,
        state: &mut BTreeMap<&'a str, u8>,
        err_code: &'static str,
    ) -> Result<()> {
        state.insert(u, 1);
        for &v in edges_of(u) {
            match state.get(v).copied().unwrap_or(0) {
                1 => {
                    return Err(CoreError::new(
                        err_code,
                        &format!("目录依赖图存在循环引用: {u} -> {v}"),
                    ));
                }
                0 => dfs(v, edges_of, state, err_code)?,
                _ => {}
            }
        }
        state.insert(u, 2);
        Ok(())
    }

    for node in all_nodes {
        if state.get(node).copied().unwrap_or(0) == 0 {
            dfs(node, &edges_of, &mut state, err_code)?;
        }
    }
    Ok(())
}

fn compute_canonical_catalog_revision(
    agents: &[AgentManifest],
    features: &[FeatureDeclaration],
    policies: &[PolicyRowDeclaration],
    presets: &[PresetDeclaration],
) -> String {
    let req_json = |req: &CapabilityRequirement| -> Value {
        let mut roles: Vec<&str> = req.any_of_roles.iter().map(|r| r.as_str()).collect();
        roles.sort_unstable();
        let mut all_caps: Vec<&str> = req.all_of_capabilities.iter().map(|c| c.as_str()).collect();
        all_caps.sort_unstable();
        let mut any_caps: Vec<&str> = req.any_of_capabilities.iter().map(|c| c.as_str()).collect();
        any_caps.sort_unstable();
        json!({
            "roles": roles,
            "accounts": req.requires_account_support,
            "gui_cli_pair": req.requires_gui_and_cli_pair,
            "all_caps": all_caps,
            "any_caps": any_caps,
        })
    };
    let domain_json = |dom: &PolicyValueDomain| -> Value {
        match dom {
            PolicyValueDomain::Boolean => json!({"kind": "boolean"}),
            PolicyValueDomain::Enum(choices) => json!({"kind": "enum", "choices": choices}),
            PolicyValueDomain::IntRange { min, max } => {
                json!({"kind": "int_range", "min": min, "max": max})
            }
            PolicyValueDomain::BoundedText { max_len } => {
                json!({"kind": "bounded_text", "max_len": max_len})
            }
        }
    };

    let mut agent_entries: Vec<Value> = agents
        .iter()
        .map(|a| {
            let mut clients: Vec<Value> = a
                .clients
                .iter()
                .map(|c| {
                    let mut caps: Vec<&str> = c.capabilities.iter().map(|cap| cap.as_str()).collect();
                    caps.sort_unstable();
                    json!({
                        "id": c.client_id,
                        "role": c.role.as_str(),
                        "caps": caps,
                        "shared_domain": c.shared_data_domain,
                    })
                })
                .collect();
            clients.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));
            json!({
                "id": a.id,
                "has_accounts": a.account_spec.is_some(),
                "clients": clients,
            })
        })
        .collect();
    agent_entries.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));

    let mut feature_entries: Vec<Value> = features
        .iter()
        .map(|f| {
            let mut deps = f.depends_on_features.to_vec();
            deps.sort_unstable();
            let phases: Vec<&str> = f.phases.iter().map(|p| p.as_str()).collect();
            json!({
                "id": f.feature_id,
                "version": f.version,
                "support_mode": f.support_mode.as_str(),
                "phases": phases,
                "facts": f.facts,
                "service_receipts": f.service_receipts,
                "requirement": req_json(&f.requirement),
                "deps": deps,
            })
        })
        .collect();
    feature_entries.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));

    let mut policy_entries: Vec<Value> = policies
        .iter()
        .map(|p| {
            let mut deps = p.depends_on_policies.to_vec();
            deps.sort_unstable();
            let mut confs = p.conflicts_with_policies.to_vec();
            confs.sort_unstable();
            json!({
                "id": p.policy_id,
                "feature": p.feature_id,
                "domain": domain_json(&p.domain),
                "fallback": p.unset_effective_fallback,
                "requirement": req_json(&p.requirement),
                "confirm_required": p.confirm_required_values,
                "deps": deps,
                "conflicts": confs,
            })
        })
        .collect();
    policy_entries.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));

    let mut preset_entries: Vec<Value> = presets
        .iter()
        .map(|pr| {
            let mut sugs: Vec<(&str, bool)> = pr.suggestions.to_vec();
            sugs.sort_by(|x, y| x.0.cmp(y.0));
            let sug_vals: Vec<Value> = sugs
                .into_iter()
                .map(|(pid, val)| json!({"policy": pid, "val": val}))
                .collect();
            json!({
                "id": pr.preset_id,
                "risk_action": pr.suggested_risk_action,
                "suggestions": sug_vals,
            })
        })
        .collect();
    preset_entries.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));

    let payload = json!({
        "schema": 1,
        "agents": agent_entries,
        "features": feature_entries,
        "policies": policy_entries,
        "presets": preset_entries,
    });
    let digest = Sha256::digest(payload.to_string().as_bytes());
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("cat-v1-{hex}")
}

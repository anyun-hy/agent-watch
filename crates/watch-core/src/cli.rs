//! Command contract shared by the native engine and thin compatibility launchers.
use crate::error::{CoreError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub command: String,
    pub action: Option<String>,
    pub target: Option<String>,
    pub flags: BTreeSet<String>,
    pub values: BTreeMap<String, String>,
    pub receipt_id: Option<String>,
    /// Opaque child arguments are not included in namespace or logs.
    pub child_args: Vec<String>,
}
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .field("action", &self.action)
            .field("target", &self.target)
            .field("flags", &self.flags)
            .field("value_keys", &self.values.keys().collect::<Vec<_>>())
            .field("child_argument_count", &self.child_args.len())
            .finish()
    }
}
fn invalid() -> CoreError {
    CoreError::new("invalid_arguments", "命令或参数无效")
}

/// Explicit v4 legacy CLI compatibility mapping ONLY for `account` subcommands that historically
/// omitted `--product` before multi-agent expansion (`cli_parse-6a6d05cc52f995a2.json`).
/// Any explicit `--product` bypasses this and resolves strictly through `CatalogRegistry` (§5.2).
fn legacy_omitted_account_product_compat(action: Option<&str>) -> Option<&'static str> {
    match action {
        Some(
            "status"
            | "identity"
            | "current"
            | "save"
            | "unbind"
            | "clear-live"
            | "switch"
            | "check"
            | "bind-env"
            | "unbind-env"
            | "check-slot"
            | "recover"
            | "import"
            | "reconcile"
            | "sync-legacy"
            | "reset-cli"
            | "prune-cli",
        ) => Some("claude"),
        _ => None,
    }
}
impl Request {
    pub fn parse(arguments: &[String]) -> Result<Self> {
        let delimiter = arguments.iter().position(|v| v == "--");
        let (arguments, child) = delimiter
            .map(|i| (&arguments[..i], &arguments[i + 1..]))
            .unwrap_or((arguments, &[]));
        if child.len() > 128 || child.iter().any(|v| v.len() > 16384 || v.contains('\0')) {
            return Err(invalid());
        }
        if arguments.is_empty()
            || arguments.len() > 64
            || arguments
                .iter()
                .any(|v| v.len() > 16384 || v.chars().any(char::is_control))
        {
            return Err(invalid());
        }
        let command = arguments[0].as_str();
        let (actions, flags, values): (&[&str], &[&str], &[&str]) = match command {
            "status" | "self-check" | "service-status" | "guard-tick" => (&[], &[], &[]),
            "protection" => (&["preview", "apply"], &["apply"], &["plan-id"]),
            "environment" => (
                &[],
                &["online", "record", "apply", "confirm-baseline", "refresh-stun"],
                &["mode", "ip", "node"],
            ),
            "dns-leak-record" | "webrtc-risk-record" => (&[], &["apply"], &[]),
            "evidence" => (&["refresh", "inspect"], &["apply"], &[]),
            "process-exit" => (&["prepare", "apply"], &["apply", "force"], &["family", "protect-pid"]),
            "launch" => (&[], &["apply"], &["target", "target-bundle"]),
            "browser-launch" => (&[], &["apply"], &["product", "slot", "url"]),
            "conversation" => (
                &[
                    "list",
                    "auth-show",
                    "auth-preview",
                    "auth-save",
                    "auth-revoke",
                    "history",
                    "preview-sync",
                    "preview-one-shot",
                    "preview-import",
                    "sync",
                    "export",
                    "import",
                ],
                &["apply"],
                &["product", "slot", "from", "to", "file"],
            ),
            "setup" => (
                &["inspect", "detect", "preview", "apply", "recover"],
                &["online", "apply"],
                &["mode", "candidate-id", "plan-id"],
            ),
            "check" | "checkdetail" => {
                (&[], &["online", "require-ready", "no-report"], &["target"])
            }
            "config" => (
                &[
                    "show",
                    "set",
                    "enabled",
                    "matrix",
                    "preview-cells",
                    "apply-cells",
                    "vpn-expectation-preview",
                    "vpn-expectation-save",
                    "ipapi-key-status",
                    "ipapi-key-save",
                    "ipapi-key-clear",
                ],
                &["apply"],
                &["confirm-force", "agent", "policy"],
            ),
            "vpn" => (
                &[
                    "status",
                    "nodes",
                    "import",
                    "select",
                    "delete",
                    "probe",
                    "probe-batch",
                    "sub-sync",
                    "sub-delete",
                    "mode",
                    "egress-route",
                    "service-set",
                    "service-sync",
                    "service-clear",
                ],
                &["apply", "preview", "no-wait", "relay-via-host-vpn"],
                &["id", "mode", "provider", "label"],
            ),
            "account" => (
                &[
                    "status",
                    "current",
                    "identity",
                    "prepare-confirm",
                    "save",
                    "unbind",
                    "clear-live",
                    "reconcile",
                    "sync-legacy",
                    "reset-cli",
                    "switch",
                    "check",
                    "bind-env",
                    "unbind-env",
                    "check-slot",
                    "recover",
                    "import",
                    "prune-cli",
                    "oauth-login",
                ],
                &[
                    "apply",
                    "ack-unverified-version",
                    "no-launch",
                    "allow-overwrite",
                    "sync-legacy",
                    "hot-reload",
                    "isolated-cli",
                    "copy-only",
                    "no-browser",
                    "online",
                    "purge-live",
                ],
                &["product", "client", "mode", "action", "scope"],
            ),
            "repair" | "fix" => (&[], &["apply"], &["plan-id", "allow-country"]),
            "set-region" => (
                &[],
                &["apply", "no-system-sync"],
                &["plan-id", "allow-country", "country", "timezone"],
            ),
            "restore-settings" => (&[], &["apply"], &[]),
            "pf-release" => (&[], &["apply", "keep-guard-setting"], &[]),
            "services" => (
                &[
                    "update-on",
                    "update-off",
                    "disable-legacy",
                    "refresh-admin",
                    "recover",
                ],
                &["apply"],
                &[],
            ),
            "update" => (
                &[],
                &["apply", "auto", "recover", "relaunch", "detach", "stage-only"],
                &["install-staged"],
            ),
            "app-install" => (&[], &["apply"], &["source"]),
            "install-runtime" => (&[], &["apply"], &[]),
            "reinstall" => (&[], &["dry-run"], &["version", "build", "project"]),
            "app-uninstall" => (&[], &["apply"], &[]),
            "install" => (&[], &["apply"], &["source"]),
            "preflight" | "audit" => (&[], &["online", "require-ready", "no-report"], &["target"]),
            "proxy-check" => (&[], &[], &[]),
            "dns-check" => (&[], &["online"], &[]),
            "launch-desktop" => (&[], &["apply"], &[]),
            "uninstall" => (
                &[],
                &[
                    "apply",
                    "purge-accounts",
                    "confirm-data-removal",
                    "remove-managed-rules",
                ],
                &[],
            ),
            "logs" | "diagnostic-export" => (&[], &[], &["export"]),
            "current-review" => (&[], &[], &[]),
            "event-history" => (&[], &[], &[]),
            "event-diagnostic" => (&[], &["apply"], &[]),
            "guard-diagnostic" => (&[], &["apply"], &[]),
            "receipt-diagnostic" => (&[], &["apply"], &[]),
            "diagnose-proxy" => (&[], &["stdin-config"], &["proxy", "config"]),
            "observe" => (&[], &["json", "processes-only"], &["home"]),
            "snapshot" => (&[], &["full", "without-channel-events"], &[]),
            "ai-probe" => (&[], &[], &["service"]),
            "ip-intel" => (&[], &["refresh"], &["ip"]),
            "bgp-topology" => (&[], &["refresh"], &["ip", "date"]),
            "dns-probe" => (&[], &[], &[]),
            "server-reference" => (&[], &[], &["host", "ip"]),
            "coffee" => (
                &["lookup", "geoip", "risk", "dns", "trace"],
                &[],
                &["record-har"],
            ),
            "daemon" => (&[], &["apply", "once", "observe-only"], &[]),
            "arm" | "pause" | "test-alert" => (&[], &[], &[]),
            "snooze" => (&[], &[], &["minutes"]),
            _ => return Err(CoreError::new("unknown_command", "未知操作")),
        };
        let mut request = Self {
            command: command.into(),
            action: None,
            target: None,
            flags: BTreeSet::new(),
            values: BTreeMap::new(),
            receipt_id: None,
            child_args: child.to_vec(),
        };
        let mut positionals = Vec::new();
        let mut index = 1;
        while index < arguments.len() {
            let token = &arguments[index];
            if let Some(option) = token.strip_prefix("--") {
                let (key, inline) = option
                    .split_once('=')
                    .map(|(k, v)| (k, Some(v)))
                    .unwrap_or((option, None));
                if flags.contains(&key) {
                    if inline.is_some() {
                        return Err(invalid());
                    }
                    request.flags.insert(key.into());
                } else if values.contains(&key) {
                    let value = if let Some(value) = inline {
                        value
                    } else {
                        index += 1;
                        arguments
                            .get(index)
                            .filter(|s| !s.starts_with("--"))
                            .ok_or_else(invalid)?
                    };
                    request.values.insert(key.into(), value.into());
                } else {
                    return Err(invalid());
                }
            } else if token.starts_with('-') {
                return Err(invalid());
            } else {
                positionals.push(token.clone());
            }
            index += 1;
        }
        if !actions.is_empty() {
            let action = positionals
                .first()
                .filter(|v| actions.contains(&v.as_str()))
                .ok_or_else(invalid)?;
            request.action = Some(action.clone());
            positionals.remove(0);
        }
        if command == "account" {
            use crate::agent_registry::{lookup_agent_manifest, NativeCapability};
            let action = request.action.as_deref();
            let raw_product = match request.value("product") {
                Some(explicit) => explicit,
                None => legacy_omitted_account_product_compat(action).ok_or_else(invalid)?,
            };
            let manifest = lookup_agent_manifest(raw_product).ok_or_else(invalid)?;
            if !manifest.supports_accounts() {
                return Err(invalid());
            }

            let supports_oauth = manifest.has_capability(NativeCapability::AccountOAuthInteractive);
            let supports_hot_reload = manifest.has_capability(NativeCapability::AccountHotReload);
            let supports_ext_coexist =
                manifest.has_capability(NativeCapability::ExternalToolCoexistence);
            let supports_cli_reset = manifest.has_capability(NativeCapability::CliOnlyAuthReset);
            let has_cli = manifest
                .clients
                .iter()
                .any(|c| c.role == crate::agent_registry::ClientRole::Cli);

            match action {
                Some(
                    "status"
                    | "prepare-confirm"
                    | "save"
                    | "unbind"
                    | "clear-live"
                    | "switch"
                    | "check"
                    | "bind-env"
                    | "unbind-env"
                    | "check-slot"
                    | "recover",
                ) => {}
                Some("oauth-login") if supports_oauth => {}
                Some("import") if supports_oauth || supports_ext_coexist => {}
                Some("current" | "sync-legacy") if supports_ext_coexist => {}
                Some("reset-cli") if supports_cli_reset => {}
                Some("identity" | "reconcile" | "prune-cli")
                    if !supports_oauth && has_cli => {}
                _ => return Err(invalid()),
            }

            if let Some(mode) = request.value("mode") {
                if action != Some("oauth-login")
                    || !supports_oauth
                    || !matches!(mode, "unified" | "legacy")
                {
                    return Err(invalid());
                }
            }
            if request.flag("no-browser") && (action != Some("oauth-login") || !supports_oauth) {
                return Err(invalid());
            }
            if request.flag("online") && (action != Some("status") || !supports_oauth) {
                return Err(invalid());
            }
            if (request.flag("hot-reload")
                || request.flag("isolated-cli")
                || request.flag("copy-only"))
                && (!supports_hot_reload || action != Some("switch"))
            {
                return Err(invalid());
            }
            if let Some(client) = request.value("client") {
                if action != Some("switch") || manifest.resolve_client(client).is_err() {
                    return Err(invalid());
                }
            }
            if request.flag("purge-live") && action != Some("unbind") {
                return Err(invalid());
            }

            if let Some(target) = positionals.first() {
                if supports_oauth {
                    let ok = !target.is_empty()
                        && target.len() <= 128
                        && target.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
                        });
                    if !ok {
                        return Err(invalid());
                    }
                    if action == Some("oauth-login")
                        && crate::account::canonical_account_slot(target).is_none()
                    {
                        return Err(invalid());
                    }
                    request.target = Some(target.clone());
                } else {
                    let Some(canon) = crate::account::canonical_account_slot(target) else {
                        return Err(invalid());
                    };
                    request.target = Some(canon.to_owned());
                }
                positionals.remove(0);
            }

            let target_required = if supports_oauth {
                matches!(
                    action,
                    Some(
                        "unbind"
                            | "switch"
                            | "bind-env"
                            | "unbind-env"
                            | "check-slot"
                            | "oauth-login"
                    )
                )
            } else {
                matches!(
                    action,
                    Some(
                        "save"
                            | "unbind"
                            | "reconcile"
                            | "reset-cli"
                            | "bind-env"
                            | "unbind-env"
                            | "check-slot"
                    )
                ) || (request.value("product").is_some()
                    && !supports_ext_coexist
                    && action == Some("switch"))
            };
            let target_forbidden = matches!(
                action,
                Some(
                    "status"
                        | "identity"
                        | "current"
                        | "check"
                        | "prune-cli"
                        | "sync-legacy"
                        | "clear-live"
                        | "import"
                        | "recover"
                )
            );
            if target_required && action != Some("prepare-confirm") && request.target.is_none()
                || (target_forbidden && request.target.is_some())
            {
                return Err(invalid());
            }
            if action == Some("prepare-confirm") && request.flag("apply") {
                return Err(invalid());
            }
        }
        if command == "coffee" {
            if let Some(query) = positionals.first() {
                request.target = Some(query.clone());
                positionals.remove(0);
            }
            if request.action.as_deref() == Some("trace") {
                if request.target.as_deref().is_some_and(|v| !v.is_empty()) {
                    return Err(invalid());
                }
            } else if request.target.as_deref().is_none_or(str::is_empty) {
                return Err(invalid());
            }
        }
        if command == "snooze" && request.value("minutes").is_none() && positionals.len() == 1 {
            request
                .values
                .insert("minutes".into(), positionals.remove(0));
        }
        if command == "restore-settings" {
            request.receipt_id = Some(positionals.first().ok_or_else(invalid)?.clone());
            positionals.remove(0);
        }
        if !positionals.is_empty() {
            return Err(invalid());
        }
        if command == "snapshot" && request.flag("full") && request.flag("without-channel-events") {
            return Err(invalid());
        }
        if command == "config" {
            if request.value("confirm-force").is_some()
                && (request.action.as_deref() != Some("set") || !request.flag("apply"))
            {
                return Err(invalid());
            }
            if (request.value("agent").is_some() || request.value("policy").is_some())
                && request.action.as_deref() != Some("matrix")
            {
                return Err(invalid());
            }
            if request.flag("apply")
                && matches!(
                    request.action.as_deref(),
                    Some("show" | "enabled" | "matrix" | "preview-cells" | "vpn-expectation-preview" | "ipapi-key-status")
                )
            {
                return Err(invalid());
            }
        }
        if command == "ai-probe" && !matches!(request.value("service"), Some("claude" | "gpt" | "all")) {
            return Err(invalid());
        }
        if command == "server-reference" && request.value("host").is_none() {
            return Err(invalid());
        }
        if command == "app-install" && request.value("source").is_none() {
            return Err(invalid());
        }
        if command == "conversation" {
            let action = request.action.as_deref();
            if request.value("product").is_none() {
                return Err(invalid());
            }
            match action {
                Some("list") => {
                    if request.flag("apply")
                        || request.value("slot").is_none()
                        || request.value("from").is_some()
                        || request.value("to").is_some()
                        || request.value("file").is_some()
                    {
                        return Err(invalid());
                    }
                }
                Some("auth-show") => {
                    if request.flag("apply")
                        || request.value("slot").is_some()
                        || request.value("file").is_some()
                        || (request.value("from").is_some() != request.value("to").is_some())
                    {
                        return Err(invalid());
                    }
                }
                Some("history") => {
                    if request.flag("apply")
                        || request.value("slot").is_some()
                        || request.value("from").is_some()
                        || request.value("to").is_some()
                        || request.value("file").is_some()
                    {
                        return Err(invalid());
                    }
                }
                Some("auth-preview" | "preview-sync" | "preview-one-shot") => {
                    if request.flag("apply")
                        || request.value("from").is_none()
                        || request.value("to").is_none()
                        || request.value("slot").is_some()
                        || request.value("file").is_some()
                    {
                        return Err(invalid());
                    }
                }
                Some("auth-save" | "auth-revoke" | "sync") => {
                    if request.value("from").is_none()
                        || request.value("to").is_none()
                        || request.value("slot").is_some()
                        || request.value("file").is_some()
                    {
                        return Err(invalid());
                    }
                }
                Some("export" | "import" | "preview-import") => {
                    if request.value("slot").is_none()
                        || request.value("file").is_none()
                        || request.value("from").is_some()
                        || request.value("to").is_some()
                        || (request.action.as_deref() == Some("preview-import") && request.flag("apply"))
                    {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
        }
        if command == "browser-launch" {
            let valid_slot = request
                .value("product")
                .and_then(crate::agent_registry::lookup_agent_manifest)
                .is_some()
                && request
                    .value("slot")
                    .and_then(crate::account::canonical_account_slot)
                    .is_some();
            if !valid_slot {
                return Err(invalid());
            }
            if let Some(raw_url) = request.value("url") {
                if raw_url.is_empty()
                    || raw_url.len() > 2048
                    || raw_url.chars().any(|c| c.is_control() || c.is_whitespace())
                    || !raw_url.starts_with("https://")
                    || raw_url["https://".len()..].is_empty()
                {
                    return Err(invalid());
                }
            }
        }
        if request
            .value("target")
            .is_some_and(|value| crate::processes::LaunchTarget::parse(value).is_none())
        {
            return Err(invalid());
        }
        if delimiter.is_some() && (command != "launch" || !request.launch_target().cli()) {
            return Err(invalid());
        }
        if request.value("target-bundle").is_some_and(|path|request.launch_target().cli()
            || !std::path::Path::new(path).is_absolute() || path.chars().any(char::is_control)) {
            return Err(invalid());
        }
        if matches!(command, "setup" | "environment") {
            request.values.entry("mode".into()).or_insert("auto".into());
        }
        if request
            .values
            .get("allow-country")
            .is_some_and(|v| v != "CN")
        {
            return Err(invalid());
        }
        if command == "diagnose-proxy"
            && usize::from(request.values.contains_key("proxy"))
                + usize::from(request.values.contains_key("config"))
                + usize::from(request.flags.contains("stdin-config"))
                != 1
        {
            return Err(invalid());
        }
        Ok(request)
    }
    /// Command names select a view of the same services; they do not own an
    /// alternate baseline, policy evaluator, network probe or launch gate.
    pub fn execution(mut self) -> Self {
        match self.command.as_str() {
            "preflight" => {
                self.command = "checkdetail".into();
                self.flags.extend(["online".into(), "require-ready".into()]);
            }
            "audit" => {
                self.command = "checkdetail".into();
                self.flags.insert("online".into());
            }
            "launch-desktop" => self.command = "launch".into(),
            _ => {}
        }
        self
    }
    pub fn flag(&self, key: &str) -> bool {
        self.flags.contains(key)
    }
    pub fn value(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    /// Resolves the canonical `AgentId` for an `account` command at the CLI protocol boundary.
    /// Explicit `--product` values are validated strictly via `CatalogRegistry`; omitted `--product`
    /// is accepted ONLY for documented v4 legacy CLI forms (§3.2, §5.2).
    pub fn resolved_account_agent_id(&self) -> Result<&'static str> {
        let raw = match self.value("product") {
            Some(explicit) => explicit,
            None => legacy_omitted_account_product_compat(self.action.as_deref()).ok_or_else(
                || CoreError::new("missing_target", "请求缺少明确的目标 Agent 产品标识 (--product)"),
            )?,
        };
        crate::agent_registry::require_agent_manifest(Some(raw)).map(|m| m.id)
    }

    /// Resolves the optional `--client` argument to its canonical `ClientId` once at the protocol boundary (§5.1).
    pub fn resolved_client_id(&self, agent_id: &str) -> Result<Option<&'static str>> {
        let Some(raw_client) = self.value("client").map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let manifest = crate::agent_registry::require_agent_manifest(Some(agent_id))?;
        let client = manifest.resolve_client(raw_client)?;
        Ok(Some(client.client_id))
    }
    pub fn launch_target(&self) -> crate::processes::LaunchTarget {
        self.value("target")
            .and_then(crate::processes::LaunchTarget::parse)
            .unwrap_or_default()
    }
    pub fn require_apply(&self) -> Result<()> {
        if self.flag("apply") {
            Ok(())
        } else {
            Err(CoreError::new(
                "explicit_apply_required",
                "此操作需要明确的--apply，预览不会执行",
            ))
        }
    }
    pub fn input_limit(&self) -> usize {
        if self.command == "config"
            && matches!(
                self.action.as_deref(),
                Some("set" | "preview-cells" | "apply-cells")
            )
        {
            2 * 1024 * 1024
        } else if matches!(
            self.command.as_str(),
            "dns-leak-record" | "webrtc-risk-record"
        ) {
            768 * 1024
        } else {
            64 * 1024
        }
    }
    pub fn namespace(&self) -> Value {
        let mut value = json!({"command":self.command});
        if let Some(action) = &self.action {
            value["action"] = json!(action)
        }
        if self.command == "account" {
            value["target"] = json!(self.target);
            if let Some(product) = self.value("product") {
                value["product"] = json!(product);
            }
            if let Some(client) = self.value("client") {
                value["client"] = json!(client);
            }
        }
        if let Some(id) = &self.receipt_id {
            value["receipt_id"] = json!(id)
        }
        if let Some(target) = self.value("target") {
            value["target"] = json!(target);
        }
        let boolean_defaults: &[&str] = match self.command.as_str() {
            "protection" | "dns-leak-record" | "webrtc-risk-record" | "config" | "launch"
            | "browser-launch" | "conversation" | "restore-settings" | "services" => &["apply"],
            "environment" => &["online", "record"],
            "setup" => &["online", "apply"],
            "check" | "checkdetail" => &["online", "require-ready", "no-report"],
            "account" => &[
                "apply",
                "ack-unverified-version",
                "no-launch",
                "allow-overwrite",
                "sync-legacy",
            ],
            "repair" | "fix" | "set-region" => &["apply"],
            "update" => &["apply", "auto", "recover", "relaunch", "detach"],
            "uninstall" => &[
                "apply",
                "purge-accounts",
                "confirm-data-removal",
                "remove-managed-rules",
            ],
            "pf-release" => &["apply", "keep-guard-setting"],
            _ => &[],
        };
        for key in boolean_defaults {
            value[key.replace('-', "_")] = json!(self.flag(key));
        }
        let optional: &[&str] = match self.command.as_str() {
            "protection" => &["plan-id"],
            "browser-launch" => &["product", "slot", "url"],
            "setup" => &["mode", "candidate-id", "plan-id"],
            "environment" => &["mode"],
            "repair" | "fix" | "set-region" => &["plan-id", "allow-country"],
            "logs" | "diagnostic-export" => &["export"],
            "update" => &["install-staged"],
            "config" => &["agent", "policy"],
            "conversation" => &["product", "slot", "from", "to", "file"],
            _ => &[],
        };
        for key in optional {
            value[key.replace('-', "_")] = json!(self.value(key));
        }
        value
    }
}

#[cfg(test)]
mod cli_target_contracts {
    use super::*;
    #[test]
    fn chatgpt_account_accepts_verified_reads_and_explicit_a_b_writes() {
        let parse = |args: &[&str]| Request::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let switch = parse(&["account", "switch", "B", "--product", "chatgpt", "--apply"]).unwrap();
        assert_eq!(switch.target.as_deref(), Some("B"));
        switch.require_apply().unwrap();
        assert_eq!(switch.namespace()["product"], "chatgpt");
        let preview = parse(&["account", "switch", "A", "--product", "chatgpt"]).unwrap();
        assert_eq!(preview.require_apply().unwrap_err().code, "explicit_apply_required");
        assert!(parse(&["account", "status", "--product", "chatgpt"]).is_ok());
        assert!(parse(&["account", "identity", "--product", "chatgpt"]).is_ok());
        assert!(parse(&["account", "identity", "--product", "claude"]).is_ok());
        assert!(parse(&["account", "identity"]).is_ok());
        assert!(parse(&["account", "current", "--product", "claude"]).is_ok());
        assert!(parse(&["account", "prune-cli"]).is_ok());
        let prune_apply = parse(&["account", "prune-cli", "--apply"]).unwrap();
        prune_apply.require_apply().unwrap();
        let prune_chatgpt = parse(&["account", "prune-cli", "--product", "chatgpt", "--apply"]).unwrap();
        assert_eq!(prune_chatgpt.namespace()["product"], "chatgpt");
        prune_chatgpt.require_apply().unwrap();
        assert!(parse(&["account", "prune-cli", "A"]).is_err());
        assert!(parse(&["account", "prune-cli", "A", "--product", "chatgpt"]).is_err());
        for product in ["chatgpt", "claude"] {
            let save = parse(&["account", "save", "B", "--product", product, "--apply"]).unwrap();
            assert_eq!(save.target.as_deref(), Some("B"));
            save.require_apply().unwrap();
            assert!(parse(&["account", "save", "--product", product]).is_err());
            let unbind = parse(&["account", "unbind", "B", "--product", product, "--apply"]).unwrap();
            assert_eq!(unbind.target.as_deref(), Some("B"));
            unbind.require_apply().unwrap();
            let unbind_preview = parse(&["account", "unbind", "A", "--product", product]).unwrap();
            assert_eq!(unbind_preview.require_apply().unwrap_err().code, "explicit_apply_required");
            assert!(parse(&["account", "unbind", "--product", product, "--apply"]).is_err());
            assert!(parse(&["account", "unbind", "C", "--product", product, "--apply"]).is_ok());
            assert!(parse(&["account", "unbind", "D", "--product", product, "--apply"]).is_ok());
            assert!(parse(&["account", "unbind", "E", "--product", product, "--apply"]).is_ok());
            assert!(parse(&["account", "unbind", "AAA", "--product", product, "--apply"]).is_ok());
            let reconcile = parse(&[
                "account",
                "reconcile",
                "C",
                "--product",
                product,
                "--allow-overwrite",
                "--sync-legacy",
                "--apply",
            ])
            .unwrap();
            assert_eq!(reconcile.target.as_deref(), Some("C"));
            assert!(reconcile.flag("allow-overwrite"));
            assert!(reconcile.flag("sync-legacy"));
            reconcile.require_apply().unwrap();
            assert!(parse(&["account", "reconcile", "--product", product, "--apply"]).is_err());
        }
        let sync_leg = parse(&["account", "sync-legacy", "--product", "claude", "--apply"]).unwrap();
        assert_eq!(sync_leg.action.as_deref(), Some("sync-legacy"));
        sync_leg.require_apply().unwrap();
        assert!(parse(&["account", "sync-legacy", "B", "--product", "claude", "--apply"]).is_err());
        assert!(parse(&["account", "sync-legacy", "--product", "chatgpt", "--apply"]).is_err());
        assert!(parse(&["account", "switch", "E", "--product", "chatgpt"]).is_ok());
        assert!(parse(&["account", "switch", "aa", "--product", "chatgpt"]).is_ok());
        assert!(parse(&["account", "switch", "AAA", "--product", "chatgpt"]).is_ok());
        assert!(parse(&["account", "unbind", "A", "--product", "claude", "--purge-live", "--apply"]).is_ok());
        assert!(parse(&["account", "recover", "--product", "chatgpt", "--apply"]).is_ok());
        assert!(parse(&["account", "recover", "--product", "antigravity", "--apply"]).is_ok());
        for args in [&["account","recover","A","--product","chatgpt"][..],
                     &["account","identity","B","--product","chatgpt"],
                     &["account","identity","A","--product","claude"],
                     &["account","current","--product","chatgpt"],
                     &["account","switch","--product","chatgpt"],
                     &["account","switch","AAAAA","--product","chatgpt"],
                     &["account","switch","1","--product","claude"],
                     &["account","switch","B","--product","other"]] {
            assert!(parse(args).is_err());
        }
    }
    #[test]
    fn snapshot_history_is_included_unless_explicitly_omitted() {
        for (args, omit_events) in [
            (vec!["snapshot"], false),
            (vec!["snapshot", "--full"], false),
            (vec!["snapshot", "--without-channel-events"], true),
        ] {
            let request = Request::parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).unwrap();
            assert_eq!(request.flag("without-channel-events"), omit_events);
        }
        let conflicting = ["snapshot", "--full", "--without-channel-events"].map(str::to_owned);
        assert!(Request::parse(&conflicting).is_err());
    }

    #[test]
    fn process_exit_requires_explicit_apply_and_has_no_force_fallback() {
        let prepare = Request::parse(&["process-exit", "prepare", "--family", "claude"].map(str::to_owned)).unwrap();
        assert_eq!(prepare.value("family"), Some("claude"));
        assert!(!prepare.flag("apply"));
        let apply = Request::parse(&["process-exit", "apply"].map(str::to_owned)).unwrap();
        assert_eq!(apply.require_apply().unwrap_err().code, "explicit_apply_required");
        Request::parse(&["process-exit", "apply", "--apply"].map(str::to_owned)).unwrap().require_apply().unwrap();
        assert!(Request::parse(&["process-exit", "apply", "--force"].map(str::to_owned)).unwrap().require_apply().is_err());
    }
    #[test]
    fn opaque_tail_keeps_parent_authorization_and_debug_separate() {
        let request = Request::parse(
            &[
                "launch",
                "--target",
                "claude-cli",
                "--",
                "--apply",
                "SYNTHETIC_SECRET\nline",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        assert!(!request.flag("apply"));
        assert_eq!(request.child_args.len(), 2);
        assert!(!format!("{request:?}").contains("SYNTHETIC_SECRET"));
    }
    #[test]
    fn reinstall_requires_the_caller_to_name_version_and_build() {
        let request = Request::parse(
            &[
                "reinstall",
                "--version",
                "3.0.0",
                "--build",
                "367",
                "--project",
                "/Users/test/project",
                "--dry-run",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(request.value("version").as_deref(), Some("3.0.0"));
        assert_eq!(request.value("build").as_deref(), Some("367"));
        assert!(request.flag("dry-run"));
        assert!(!request.flag("apply"));
        assert!(Request::parse(&["reinstall".to_string()]).is_ok());
        assert!(Request::parse(
            &["reinstall", "--version", "3.0.0", "--apply"].map(str::to_owned)
        )
        .is_err());
    }
    #[test]
    fn browser_launch_validates_product_slot_https_url_and_requires_apply() {
        let parse = |args: &[&str]| Request::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let ok_claude = parse(&["browser-launch", "--product", "claude", "--slot", "A", "--apply"]).unwrap();
        ok_claude.require_apply().unwrap();
        assert_eq!(ok_claude.value("product"), Some("claude"));
        assert_eq!(ok_claude.value("slot"), Some("A"));
        assert_eq!(ok_claude.namespace()["product"], "claude");
        assert_eq!(ok_claude.namespace()["slot"], "A");

        let ok_url = parse(&[
            "browser-launch",
            "--product",
            "chatgpt",
            "--slot",
            "B",
            "--url",
            "https://auth.openai.com/authorize?client_id=test",
            "--apply",
        ])
        .unwrap();
        ok_url.require_apply().unwrap();
        assert_eq!(
            ok_url.value("url"),
            Some("https://auth.openai.com/authorize?client_id=test")
        );

        let no_apply = parse(&["browser-launch", "--product", "claude", "--slot", "B"]).unwrap();
        assert_eq!(no_apply.require_apply().unwrap_err().code, "explicit_apply_required");

        assert!(parse(&["browser-launch", "--product", "claude", "--slot", "C", "--apply"]).is_ok());
        assert!(parse(&["browser-launch", "--product", "chatgpt", "--slot", "D", "--apply"]).is_ok());

        assert!(parse(&["browser-launch", "--product", "claude", "--slot", "E", "--apply"]).is_ok());
        assert!(parse(&["browser-launch", "--product", "chatgpt", "--slot", "G", "--apply"]).is_ok());
        assert!(parse(&["browser-launch", "--product", "claude", "--slot", "AAA", "--apply"]).is_ok());
        assert!(parse(&["browser-launch", "--product", "chatgpt", "--slot", "ZZZZ", "--apply"]).is_ok());

        for bad in [
            &["browser-launch", "--product", "other", "--slot", "A", "--apply"][..],
            &["browser-launch", "--product", "claude", "--slot", "AAAAA", "--apply"],
            &["browser-launch", "--product", "claude", "--slot", "1", "--apply"],
            &["browser-launch", "--product", "claude", "--apply"],
            &["browser-launch", "--slot", "A", "--apply"],
            &["browser-launch", "--product", "claude", "--slot", "A", "--url", "http://claude.ai", "--apply"],
            &["browser-launch", "--product", "claude", "--slot", "A", "--url", "https://", "--apply"],
            &["browser-launch", "--product", "claude", "--slot", "A", "--url", "https://claude.ai/bad space", "--apply"],
        ] {
            assert!(parse(bad).is_err(), "expected invalid: {bad:?}");
        }
    }

    #[test]
    fn antigravity_oauth_login_accepts_unified_and_legacy_modes_and_requires_slot_and_apply() {
        let parse = |args: &[&str]| Request::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let ok_unified = parse(&[
            "account",
            "oauth-login",
            "D",
            "--product",
            "antigravity",
            "--mode",
            "unified",
            "--no-browser",
            "--apply",
        ])
        .unwrap();
        ok_unified.require_apply().unwrap();
        assert_eq!(ok_unified.action.as_deref(), Some("oauth-login"));
        assert_eq!(ok_unified.target.as_deref(), Some("D"));
        assert_eq!(ok_unified.value("mode"), Some("unified"));
        assert!(ok_unified.flag("no-browser"));

        let ok_legacy = parse(&[
            "account",
            "oauth-login",
            "H",
            "--product",
            "antigravity",
            "--mode",
            "legacy",
            "--apply",
        ])
        .unwrap();
        ok_legacy.require_apply().unwrap();
        assert_eq!(ok_legacy.value("mode"), Some("legacy"));
        assert!(!ok_legacy.flag("no-browser"));

        let missing_apply = parse(&["account", "oauth-login", "D", "--product", "antigravity"]).unwrap();
        assert_eq!(
            missing_apply.require_apply().unwrap_err().code,
            "explicit_apply_required"
        );

        let pf_rel_preview = parse(&["pf-release"]).unwrap();
        assert_eq!(
            pf_rel_preview.require_apply().unwrap_err().code,
            "explicit_apply_required"
        );
        let pf_rel_apply = parse(&["pf-release", "--apply", "--keep-guard-setting"]).unwrap();
        pf_rel_apply.require_apply().unwrap();
        assert!(pf_rel_apply.flag("keep-guard-setting"));
        assert_eq!(pf_rel_apply.namespace()["apply"], true);
        assert_eq!(pf_rel_apply.namespace()["keep_guard_setting"], true);
        assert!(parse(&["pf-release", "extra", "--apply"]).is_err());

        let agy_online = parse(&["account", "status", "--product", "antigravity", "--online"]).unwrap();
        assert!(agy_online.flag("online"));

        for bad in [
            &["account", "oauth-login", "--product", "antigravity", "--apply"][..],
            &["account", "oauth-login", "12", "--product", "antigravity", "--apply"],
            &["account", "oauth-login", "D", "--product", "antigravity", "--mode", "other", "--apply"],
            &["account", "oauth-login", "A", "--product", "claude", "--apply"],
            &["account", "oauth-login", "A", "--product", "chatgpt", "--apply"],
            &["account", "status", "--product", "antigravity", "--no-browser"],
            &["account", "status", "--product", "claude", "--online"],
            &["account", "check", "--product", "antigravity", "--online"],
        ] {
            assert!(parse(bad).is_err(), "expected invalid: {bad:?}");
        }
    }
}

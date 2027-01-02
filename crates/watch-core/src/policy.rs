//! Disposition policy families, declared as data.
//!
//! Every AI service that can be supervised declares one row here: which
//! processes belong to it, which actions it is able to perform, and what to
//! assume when a key is absent. The config keys, their defaults, the
//! validation and the resolution of a risk code all read this table, so
//! adding a service is one entry and never a second copy of the rows.

use crate::processes::Provider;
use std::collections::BTreeMap;

/// One drift criterion of a disposition policy.
pub struct PolicyCriterion {
    /// Suffix of the config key: a family stores `{prefix}_close_{id}`.
    pub id: &'static str,
    /// Risk codes resolved by this criterion's configured action.
    pub codes: &'static [&'static str],
    /// Criteria combined into one code: the strictest configured action of
    /// the parts wins. A criterion with parts owns no config key of its own,
    /// so it is neither defaulted nor validated — it only resolves codes.
    pub combines: &'static [&'static str],
    /// Default action for this criterion, overriding the family default.
    /// A criterion whose historical behaviour was the normal exit keeps that
    /// behaviour even when its family defaults to something stricter.
    pub default_action: Option<&'static str>,
}

/// The criteria every family is configured by, in the order they are shown.
pub const CRITERIA: &[PolicyCriterion] = &[
    PolicyCriterion {
        id: "ip",
        codes: &["egress_ip_changed"],
        combines: &[],
        default_action: None,
    },
    PolicyCriterion {
        id: "cn",
        codes: &[
            "egress_country_cn",
            "egress_country_changed",
            "egress_city_changed",
            "egress_asn_changed",
            "egress_hosting_risk",
        ],
        combines: &[],
        default_action: None,
    },
    PolicyCriterion {
        id: "dns",
        codes: &["dns_egress_changed", "dns_risk"],
        combines: &[],
        default_action: None,
    },
    PolicyCriterion {
        id: "webrtc",
        codes: &["webrtc_egress_changed", "webrtc_risk"],
        combines: &[],
        default_action: None,
    },
    // Both probe families drifted: one code, resolved from the two criteria
    // that own keys. A leak risk that names no single probe family is judged
    // by both, so it can never be handled more leniently than the strictest
    // configured probe criterion.
    PolicyCriterion {
        id: "probe_drift",
        codes: &["dns_and_webrtc_egress_changed", "network_leak_risk"],
        combines: &["dns", "webrtc"],
        default_action: None,
    },
    // A supervised desktop is running but its protection state could not be
    // confirmed: no session was established, the sampled identity no longer
    // matches, the local proxy/TUN could not be verified, or a sampling round
    // never completed. None of these is a confirmed drift, so they carry their
    // own switch instead of an implicit close. The default stays the
    // historical normal exit — this guard fails closed — but because the row
    // is configurable, a user who prefers a notice can now actually get one
    // instead of being closed by a rule they never saw.
    PolicyCriterion {
        id: "session",
        codes: &[
            // These codes select an action only after the controller receives
            // a risk/locked outcome. Healthy Pending rounds keep observing.
            "session_pending",
            "launch_failed",
            "session_missing",
            "session_identity_unconfirmed",
            "session_identity_changed",
            "session_state_invalid",
            "revalidation_context_changed",
            "guard_sampling_failed",
            "revalidation_timeout",
            "proxy_or_tun_failed",
            "proxy_or_tun_unconfirmed",
            "egress_unconfirmed",
        ],
        combines: &[],
        default_action: Some("close"),
    },
];

/// One AI service's disposition policy.
///
/// Each service declares the actions it can perform; the default is what it
/// assumes when a key is absent. Everything that renders, validates or
/// resolves a policy reads `actions`, so no caller can offer an action the
/// service cannot perform.
pub struct PolicyFamily {
    /// Logical family, matching the panel that edits it.
    pub id: &'static str,
    /// Prefix of this family's config keys. It is the on-disk name and can
    /// differ from the id: the ChatGPT / Codex family is stored as `gpt_*`.
    pub key_prefix: &'static str,
    /// Processes supervised under this family's policy.
    pub providers: &'static [Provider],
    /// Actions this service can perform, most severe first. The last one is
    /// what a stored-but-unperformable value degrades to.
    pub actions: &'static [&'static str],
    /// Action assumed when this family's key is absent.
    pub default_action: &'static str,
}
impl PolicyFamily {
    pub fn key(&self, criterion: &str) -> String {
        format!("{}_close_{criterion}", self.key_prefix)
    }
    /// The action a stored value degrades to when this service cannot perform
    /// it: the mildest one the service can do.
    pub fn fallback(&self) -> &'static str {
        self.actions.last().copied().unwrap_or("warn")
    }
    /// Rank of an action, higher is stricter. An unknown action ranks as the
    /// mildest so it can never win a comparison.
    pub fn severity(&self, action: &str) -> usize {
        self.actions
            .iter()
            .position(|a| *a == action)
            .map(|index| self.actions.len() - 1 - index)
            .unwrap_or(0)
    }
    pub fn performable(&self, action: &str) -> bool {
        self.actions.contains(&action)
    }
}

const CLAUDE: PolicyFamily = PolicyFamily {
    id: "claude",
    key_prefix: "claude",
    providers: &[Provider::Claude],
    actions: &["force", "close", "warn"],
    default_action: "force",
};
const OPENAI: PolicyFamily = PolicyFamily {
    id: "openai",
    key_prefix: "gpt",
    providers: &[Provider::Codex, Provider::Chatgpt, Provider::Openai],
    // Force is available for every supervised family. The helper issues
    // SIGKILL to the process tree it has already identity-verified, so the
    // same bounded force path serves Claude and ChatGPT / Codex alike; the
    // per-product rule lives only in the policy table.
    actions: &["force", "close", "warn"],
    default_action: "close",
};
const ANTIGRAVITY: PolicyFamily = PolicyFamily {
    id: "antigravity",
    key_prefix: "agy",
    providers: &[Provider::Antigravity, Provider::AntigravityIde],
    actions: &["force", "close", "warn"],
    default_action: "close",
};
pub const FAMILIES: &[PolicyFamily] = &[CLAUDE, OPENAI, ANTIGRAVITY];

/// Lookup over the declared families. Nothing outside this table knows a
/// family's keys or capabilities.
pub struct PolicyCatalog;
impl PolicyCatalog {
    pub const fn families() -> &'static [PolicyFamily] {
        FAMILIES
    }
    pub const fn criteria() -> &'static [PolicyCriterion] {
        CRITERIA
    }
    pub fn family(id: &str) -> Option<&'static PolicyFamily> {
        FAMILIES.iter().find(|family| family.id == id)
    }
    pub fn family_for(provider: Provider) -> Option<&'static PolicyFamily> {
        FAMILIES
            .iter()
            .find(|family| family.providers.contains(&provider))
    }
    /// The representative desktop target a family supervises. The guard's
    /// process scope is derived from `provider()`, not from the specific
    /// desktop kind, so one target per family is enough: `family_desktop_scopes`
    /// expands it to every bundle the family covers. CLI families have no
    /// desktop representative and return `None`.
    pub fn guard_target(family: &PolicyFamily) -> Option<crate::processes::LaunchTarget> {
        match family.id {
            "claude" => Some(crate::processes::LaunchTarget::ClaudeDesktop),
            "openai" => Some(crate::processes::LaunchTarget::CodexDesktop),
            "antigravity" => Some(crate::processes::LaunchTarget::AntigravityDesktop),
            _ => None,
        }
    }
    /// The criteria that own a config key. Combined codes own none.
    pub fn keyed_criteria() -> impl Iterator<Item = &'static PolicyCriterion> {
        CRITERIA.iter().filter(|criterion| criterion.combines.is_empty())
    }
    pub fn criterion_for(code: &str) -> Option<&'static PolicyCriterion> {
        CRITERIA.iter().find(|criterion| criterion.codes.contains(&code))
    }
    pub fn criterion(id: &str) -> Option<&'static PolicyCriterion> {
        CRITERIA.iter().find(|criterion| criterion.id == id)
    }
    /// Action assumed for a key that is absent. A criterion may pin its own
    /// default (the historical normal exit for an unestablished session, for
    /// example); a pinned value the family cannot perform degrades to the
    /// family default so the table can never name an impossible action.
    pub fn fallback_action(family: &PolicyFamily, criterion: &str) -> &'static str {
        Self::criterion(criterion)
            .and_then(|value| value.default_action)
            .filter(|action| family.performable(action))
            .unwrap_or(family.default_action)
    }
    /// Every key a config may carry, with the value assumed when it is
    /// absent. Adding a family extends this without touching any caller.
    pub fn default_actions() -> BTreeMap<String, String> {
        let mut actions = BTreeMap::new();
        for family in FAMILIES {
            for criterion in Self::keyed_criteria() {
                actions.insert(
                    family.key(criterion.id),
                    Self::fallback_action(family, criterion.id).to_string(),
                );
            }
        }
        actions
    }
}

/// Baseline residence expectation for an active session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResidenceBaseline<'a> {
    pub ip: Option<&'a str>,
    pub country: Option<&'a str>,
    pub city: Option<&'a str>,
    pub region: Option<&'a str>,
    pub asn: Option<&'a str>,
}

/// Live observed egress attributes evaluated against `ResidenceBaseline`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResidenceObservation<'a> {
    pub ip: Option<&'a str>,
    pub country: Option<&'a str>,
    pub city: Option<&'a str>,
    pub region: Option<&'a str>,
    pub asn: Option<&'a str>,
    pub is_hosting: bool,
}

/// Evaluates canonical residence drift risk codes (`egress_country_cn`,
/// `egress_hosting_risk`, `egress_country_changed`, `egress_city_changed`,
/// `egress_asn_changed`, `egress_ip_changed`) with a Same-IP guard so ward-vs-city
/// GeoIP granularity differences (`Hatsudai` vs `Tokyo`) on the exact same public IP
/// never trigger `egress_city_changed`.
pub fn evaluate_egress_residence(
    baseline: &ResidenceBaseline<'_>,
    live: &ResidenceObservation<'_>,
) -> Vec<&'static str> {
    use crate::slot_passport::{geo_locations_compatible, normalize_asn, normalize_city_key};

    let mut codes = Vec::new();
    let base_ip = baseline.ip.map(str::trim).filter(|s| !s.is_empty());
    let live_ip = live.ip.map(str::trim).filter(|s| !s.is_empty());
    let base_cc = baseline.country.map(str::trim).filter(|s| !s.is_empty());
    let live_cc = live.country.map(str::trim).filter(|s| !s.is_empty());

    if live_cc.is_some_and(|cc| cc.eq_ignore_ascii_case("CN")) {
        codes.push("egress_country_cn");
    }
    if live.is_hosting {
        codes.push("egress_hosting_risk");
    }
    if let (Some(bcc), Some(lcc)) = (base_cc, live_cc) {
        if !lcc.eq_ignore_ascii_case(bcc) && !lcc.eq_ignore_ascii_case("CN") {
            codes.push("egress_country_changed");
        }
    }

    let same_ip = matches!((base_ip, live_ip), (Some(b), Some(l)) if b == l);
    if !same_ip
        && normalize_city_key(baseline.city).is_some()
        && normalize_city_key(live.city).is_some()
        && !geo_locations_compatible(
            base_cc,
            baseline.city,
            baseline.region,
            live_cc,
            live.city,
            live.region,
        )
    {
        codes.push("egress_city_changed");
    }

    if let (Some(ba), Some(la)) = (normalize_asn(baseline.asn), normalize_asn(live.asn)) {
        if ba != la {
            codes.push("egress_asn_changed");
        }
    }
    if let (Some(b), Some(l)) = (base_ip, live_ip) {
        if b != l {
            codes.push("egress_ip_changed");
        }
    }
    codes
}

/// Pure rule classifying whether a revocation reason code represents a confirmed security/PF breach
/// vs an unknown/transient observation (`vpn_observation_unknown`, `vpn_observation_stale`, etc.) (§6.2, T35).
/// Executors (`ChannelEnforcer`) must delegate here instead of maintaining private string heuristics.
pub fn is_confirmed_pf_breach_reason(reason: &str) -> bool {
    let r = reason.trim();
    if r.is_empty() {
        return false;
    }
    if PolicyCatalog::criterion_for(r).is_some() {
        // Unestablished/unknown session sampling codes under `session` criterion are NOT confirmed PF breaches.
        if matches!(
            r,
            "session_pending"
                | "session_missing"
                | "session_identity_unconfirmed"
                | "guard_sampling_failed"
                | "revalidation_timeout"
                | "proxy_or_tun_unconfirmed"
                | "egress_unconfirmed"
        ) {
            return false;
        }
        return true;
    }
    if matches!(
        r,
        "egress_ip_changed"
            | "egress_country_cn"
            | "egress_country_changed"
            | "egress_country_mismatch"
            | "egress_cn_blocked"
            | "egress_city_changed"
            | "egress_asn_changed"
            | "egress_hosting_risk"
            | "china_egress"
            | "dns_leak_detected"
            | "webrtc_leak_detected"
            | "stun_leak_detected"
    ) {
        return true;
    }
    if r.starts_with("vpn_")
        && !matches!(
            r,
            "vpn_observation_stale"
                | "vpn_observation_unavailable"
                | "vpn_refresh_pending"
                | "vpn_observation_unknown"
                | "vpn_mode_switching"
        )
    {
        return true;
    }
    r.starts_with("slot_passport_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_egress_residence_suppresses_ward_vs_city_variance_on_same_ip_but_flags_cross_city_jump() {
        let baseline = ResidenceBaseline {
            ip: Some("222.10.88.38"),
            country: Some("JP"),
            city: Some("Hatsudai"),
            region: Some("Tokyo"),
            asn: Some("AS2516"),
        };

        // Exact same public IP (`222.10.88.38`): `Hatsudai` vs `Tokyo` MUST NOT trigger `egress_city_changed`!
        let same_ip_live = ResidenceObservation {
            ip: Some("222.10.88.38"),
            country: Some("JP"),
            city: Some("Tokyo"),
            region: None,
            asn: Some("AS2516"),
            is_hosting: false,
        };
        assert!(
            evaluate_egress_residence(&baseline, &same_ip_live).is_empty(),
            "same public IP must never trigger egress_city_changed on ward vs city GeoIP strings"
        );

        // Redial within Tokyo (`222.10.91.12`): `egress_ip_changed` only, NOT `egress_city_changed`
        let metro_redial = ResidenceObservation {
            ip: Some("222.10.91.12"),
            country: Some("JP"),
            city: Some("Tokyo"),
            region: Some("Tokyo"),
            asn: Some("AS2516"),
            is_hosting: false,
        };
        assert_eq!(
            evaluate_egress_residence(&baseline, &metro_redial),
            vec!["egress_ip_changed"]
        );

        // Real cross-city jump (`Tokyo` -> `Osaka` on a different IP) MUST trigger `egress_city_changed`
        let osaka_jump = ResidenceObservation {
            ip: Some("133.200.10.5"),
            country: Some("JP"),
            city: Some("Osaka"),
            region: Some("Osaka"),
            asn: Some("AS2516"),
            is_hosting: false,
        };
        let codes = evaluate_egress_residence(&baseline, &osaka_jump);
        assert!(codes.contains(&"egress_city_changed"));
        assert!(codes.contains(&"egress_ip_changed"));
        assert_eq!(
            PolicyCatalog::criterion_for("egress_city_changed").map(|c| c.id),
            Some("cn")
        );
    }
}

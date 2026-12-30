#![forbid(unsafe_code)]

//! Pure account ownership and coexistence evaluation.
//! No I/O, no filesystem mutation, no process signaling.

use serde::{Deserialize, Serialize};

pub const ACCOUNT_SLOTS: [&str; 4] = ["A", "B", "C", "D"];

pub fn is_valid_account_slot(id: &str) -> bool {
    matches!(id, "A" | "B" | "C" | "D")
}

/// Computes the minimal visible slot list following the "grow as used + 1 empty slot" rule:
/// - 0 occupied slots -> `["A"]`
/// - contiguous occupied slots (e.g. `A`, `B`) -> `["A", "B", "C"]`
/// - sparse occupied slots (e.g. `A`, `C`) -> `["A", "B", "C"]` (already contains an empty slot)
/// Bounded to `ACCOUNT_SLOTS` while legacy storage remains A–D.
pub fn dynamic_display_slots<'a>(
    occupied: impl IntoIterator<Item = &'a str>,
) -> Vec<&'static str> {
    let mut max_idx: Option<usize> = None;
    let mut filled = [false; 4];
    for id in occupied {
        if let Some(idx) = ACCOUNT_SLOTS.iter().position(|&s| s == id) {
            filled[idx] = true;
            max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
        }
    }
    match max_idx {
        None => vec![ACCOUNT_SLOTS[0]],
        Some(max) => {
            let needed = max + 1;
            let all_filled = (0..needed).all(|i| filled[i]);
            let count = if all_filled && needed < ACCOUNT_SLOTS.len() {
                needed + 1
            } else {
                needed
            };
            ACCOUNT_SLOTS[..count].to_vec()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountOwnershipState {
    /// No external switcher is active; active directory matches Watch baseline.
    ExclusiveWatch,
    /// External switcher state matches Watch current slot and metadata anchor.
    AlignedCoexistence,
    /// An external switcher operation lock is active.
    ExternalLocked,
    /// Watch current and external switcher current disagree, or an external
    /// switch occurred between Watch transactions (e.g. A -> B -> A).
    SplitBrainConflict {
        watch_current: Option<String>,
        legacy_current: Option<String>,
    },
    /// Active profile directory was replaced or mutated externally while Claude was idle.
    UntrackedActiveMutation,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacySwitcherAnchor {
    pub current: Option<String>,
    pub mtime_ns: Option<u64>,
    pub ino: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccountOwnershipObservation {
    pub watch_current: Option<String>,
    pub recorded_anchor: Option<LegacySwitcherAnchor>,
    pub current_anchor: Option<LegacySwitcherAnchor>,
    pub external_locked: bool,
    pub active_mutated: bool,
}

/// Evaluates cross-system ownership state between Agent Watch and legacy claude-switcher.
pub fn evaluate_account_ownership(obs: &AccountOwnershipObservation) -> AccountOwnershipState {
    if obs.external_locked {
        return AccountOwnershipState::ExternalLocked;
    }

    match &obs.current_anchor {
        None => {
            if obs.active_mutated {
                AccountOwnershipState::UntrackedActiveMutation
            } else {
                AccountOwnershipState::ExclusiveWatch
            }
        }
        Some(current) => {
            let legacy_str = current.current.as_deref();
            // 1. Reject non-standard slots outside A..D immediately.
            if !matches!(legacy_str, Some("A" | "B" | "C" | "D")) {
                return AccountOwnershipState::SplitBrainConflict {
                    watch_current: obs.watch_current.clone(),
                    legacy_current: current.current.clone(),
                };
            }
            // 2. When Watch previously recorded an anchor of ~/.claude-switcher/current,
            // check whether the legacy file changed at all since Watch's last commit.
            // If `prev == current`, the upstream switcher has been completely idle
            // (even if Watch itself moved from A to B while leaving ~/.claude-switcher/current untouched).
            if let Some(prev) = &obs.recorded_anchor {
                if prev.current != current.current
                    || prev.mtime_ns != current.mtime_ns
                    || prev.ino != current.ino
                {
                    return AccountOwnershipState::SplitBrainConflict {
                        watch_current: obs.watch_current.clone(),
                        legacy_current: current.current.clone(),
                    };
                }
            } else {
                // 3. When no anchor was recorded yet (first-ever switch or pre-anchor state),
                // compare against Watch's current slot (or default first-save slot "A").
                let expected_slot = obs.watch_current.as_deref().unwrap_or("A");
                if legacy_str != Some(expected_slot) {
                    return AccountOwnershipState::SplitBrainConflict {
                        watch_current: obs.watch_current.clone(),
                        legacy_current: current.current.clone(),
                    };
                }
            }
            if obs.active_mutated {
                AccountOwnershipState::UntrackedActiveMutation
            } else {
                AccountOwnershipState::AlignedCoexistence
            }
        }
    }
}

/// Returns `true` when an active local account identity (`active_uuid` / `active_email`)
/// provably belongs to a *different* account than a slot's archived identity
/// (`stored_uuid` / `stored_email`).
///
/// Only returns `true` when both sides provide a non-empty comparable identifier
/// (`uuid` checked first, falling back to `email` case-insensitively) and they disagree.
/// When either side lacks identity metadata (e.g. legacy byte-only test fixtures), returns `false`.
pub fn is_distinct_account_identity(
    stored_uuid: Option<&str>,
    stored_email: Option<&str>,
    active_uuid: Option<&str>,
    active_email: Option<&str>,
) -> bool {
    fn norm(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }
    if let (Some(s_u), Some(a_u)) = (norm(stored_uuid), norm(active_uuid)) {
        return !s_u.eq_ignore_ascii_case(a_u);
    }
    if let (Some(s_e), Some(a_e)) = (norm(stored_email), norm(active_email)) {
        return !s_e.eq_ignore_ascii_case(a_e);
    }
    false
}

/// Returns `true` when two account identities positively refer to the *same* account:
/// either both supply non-empty matching `uuid`s, or neither disagrees on `uuid` and
/// both supply non-empty matching `email`s (case-insensitive).
pub fn is_same_account_identity(
    a_uuid: Option<&str>,
    a_email: Option<&str>,
    b_uuid: Option<&str>,
    b_email: Option<&str>,
) -> bool {
    fn norm(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }
    if let (Some(au), Some(bu)) = (norm(a_uuid), norm(b_uuid)) {
        return au.eq_ignore_ascii_case(bu);
    }
    if let (Some(ae), Some(be)) = (norm(a_email), norm(b_email)) {
        return ae.eq_ignore_ascii_case(be);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_and_same_account_identity_compare_uuid_then_email() {
        assert!(is_distinct_account_identity(
            Some("5fdc8356-1111-2222-3333-444444444444"),
            Some("old@example.com"),
            Some("96135c64-aaaa-bbbb-cccc-dddddddddddd"),
            Some("old@example.com"),
        ));
        assert!(!is_same_account_identity(
            Some("5fdc8356-1111-2222-3333-444444444444"),
            Some("old@example.com"),
            Some("96135c64-aaaa-bbbb-cccc-dddddddddddd"),
            Some("old@example.com"),
        ));
        assert!(!is_distinct_account_identity(
            Some("5fdc8356-1111-2222-3333-444444444444"),
            Some("old@example.com"),
            Some("5FDC8356-1111-2222-3333-444444444444"),
            Some("changed-alias@example.com"),
        ));
        assert!(is_same_account_identity(
            Some("5fdc8356-1111-2222-3333-444444444444"),
            Some("old@example.com"),
            Some("5FDC8356-1111-2222-3333-444444444444"),
            Some("changed-alias@example.com"),
        ));
        assert!(is_same_account_identity(
            None,
            Some("Slot-A@Example.com"),
            None,
            Some("slot-a@example.com"),
        ));
        assert!(!is_same_account_identity(None, None, None, None));
        assert!(is_distinct_account_identity(
            None,
            Some("slot-a@example.com"),
            None,
            Some("slot-b@example.com"),
        ));
        assert!(!is_distinct_account_identity(None, None, None, None));
        assert!(!is_distinct_account_identity(
            Some("5fdc8356"),
            None,
            None,
            None,
        ));
    }

    #[test]
    fn exclusive_watch_when_no_legacy() {
        let obs = AccountOwnershipObservation {
            watch_current: Some("A".into()),
            recorded_anchor: None,
            current_anchor: None,
            external_locked: false,
            active_mutated: false,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::ExclusiveWatch
        );
    }

    #[test]
    fn locked_takes_precedence() {
        let obs = AccountOwnershipObservation {
            watch_current: Some("A".into()),
            recorded_anchor: None,
            current_anchor: Some(LegacySwitcherAnchor {
                current: Some("A".into()),
                mtime_ns: Some(100),
                ino: Some(200),
            }),
            external_locked: true,
            active_mutated: false,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::ExternalLocked
        );
    }

    #[test]
    fn slot_mismatch_is_split_brain() {
        let obs = AccountOwnershipObservation {
            watch_current: Some("A".into()),
            recorded_anchor: None,
            current_anchor: Some(LegacySwitcherAnchor {
                current: Some("B".into()),
                mtime_ns: Some(100),
                ino: Some(200),
            }),
            external_locked: false,
            active_mutated: false,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::SplitBrainConflict {
                watch_current: Some("A".into()),
                legacy_current: Some("B".into()),
            }
        );
    }

    #[test]
    fn aba_roundtrip_mtime_change_is_split_brain() {
        let obs = AccountOwnershipObservation {
            watch_current: Some("A".into()),
            recorded_anchor: Some(LegacySwitcherAnchor {
                current: Some("A".into()),
                mtime_ns: Some(100),
                ino: Some(200),
            }),
            current_anchor: Some(LegacySwitcherAnchor {
                current: Some("A".into()),
                mtime_ns: Some(150), // Changed mtime from upstream switch
                ino: Some(200),
            }),
            external_locked: false,
            active_mutated: false,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::SplitBrainConflict {
                watch_current: Some("A".into()),
                legacy_current: Some("A".into()),
            }
        );
    }

    #[test]
    fn aligned_coexistence_when_anchors_match() {
        let obs = AccountOwnershipObservation {
            watch_current: Some("A".into()),
            recorded_anchor: Some(LegacySwitcherAnchor {
                current: Some("A".into()),
                mtime_ns: Some(100),
                ino: Some(200),
            }),
            current_anchor: Some(LegacySwitcherAnchor {
                current: Some("A".into()),
                mtime_ns: Some(100),
                ino: Some(200),
            }),
            external_locked: false,
            active_mutated: false,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::AlignedCoexistence
        );
    }

    #[test]
    fn watch_evolution_with_untouched_legacy_anchor_stays_aligned() {
        let anchor = LegacySwitcherAnchor {
            current: Some("A".into()),
            mtime_ns: Some(100),
            ino: Some(200),
        };
        let obs = AccountOwnershipObservation {
            watch_current: Some("B".into()),
            recorded_anchor: Some(anchor.clone()),
            current_anchor: Some(anchor),
            external_locked: false,
            active_mutated: false,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::AlignedCoexistence
        );
    }

    #[test]
    fn untracked_active_mutation_detected_when_directory_replaced() {
        let obs = AccountOwnershipObservation {
            watch_current: Some("B".into()),
            recorded_anchor: None,
            current_anchor: None,
            external_locked: false,
            active_mutated: true,
        };
        assert_eq!(
            evaluate_account_ownership(&obs),
            AccountOwnershipState::UntrackedActiveMutation
        );
    }

    #[test]
    fn dynamic_display_slots_grow_as_used_plus_one_empty_slot() {
        assert_eq!(dynamic_display_slots([]), vec!["A"]);
        assert_eq!(dynamic_display_slots(["A"]), vec!["A", "B"]);
        assert_eq!(dynamic_display_slots(["A", "B"]), vec!["A", "B", "C"]);
        assert_eq!(dynamic_display_slots(["A", "C"]), vec!["A", "B", "C"]);
        assert_eq!(
            dynamic_display_slots(["A", "B", "C", "D"]),
            vec!["A", "B", "C", "D"]
        );
    }
}
